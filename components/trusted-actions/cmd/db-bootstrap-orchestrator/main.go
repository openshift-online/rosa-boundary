// Command db-bootstrap-orchestrator is an AWS Lambda function invoked by
// Terraform (aws_lambda_invocation) in place of the former null_resource /
// local-exec bootstrap driver.
//
// It applies the idempotent bootstrap SQL itself: fetches the cluster's
// RDS-managed master secret with the AWS SDK (never the CLI — the CLI had
// to be present on whatever machine ran the apply, which is exactly why
// the local-exec could not run from HCP), composes the master DSN, and
// connects to Aurora through the function's VPC attachment. A failing
// bootstrap fails the invocation — and therefore the apply.
//
// The master secret is fetched at runtime into memory only, used for this
// one connection, and never logged, persisted, or returned. The invocation
// input and result carry identifiers and coordinates only.
//
// Concurrency: a single-run lock (conditional DynamoDB put + delete) makes
// retried or interrupted applies fail loudly instead of running overlapping
// bootstraps. See lock.go and README.md in this directory for the operator
// recovery path.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/masterdsn"
	"github.com/openshift-online/rosa-trusted-actions/internal/store"
)

// invocationTimeout bounds one invocation end to end: secret fetch and SQL
// application. Lambda's own timeout must be set at or above this (Terraform
// sets 900s, the maximum). The bootstrap is a handful of SQL statements;
// anything longer is treated as stuck.
const invocationTimeout = 15 * time.Minute

// request is the invocation payload. It carries only identifiers and
// coordinates — never the master secret or any credential value. The
// secret's ARN is an identifier; its value is fetched by the function's own
// role at runtime.
type request struct {
	ClusterName       string `json:"cluster_name"`
	MasterSecretArn   string `json:"master_secret_arn"`
	LockTableName     string `json:"lock_table_name"`
	DBHost            string `json:"db_host"`
	DBPort            string `json:"db_port"`
	DBName            string `json:"db_name"`
	SSLRootCertPath   string `json:"ssl_rootcert_path"`
}

func (r *request) validate() error {
	if r.ClusterName == "" {
		return errors.New("cluster_name is required")
	}
	if r.MasterSecretArn == "" {
		return errors.New("master_secret_arn is required")
	}
	if r.LockTableName == "" {
		return errors.New("lock_table_name is required")
	}
	if r.DBHost == "" {
		return errors.New("db_host is required")
	}
	if r.DBPort == "" {
		return errors.New("db_port is required")
	}
	if r.DBName == "" {
		return errors.New("db_name is required")
	}
	return nil
}

// response is the invocation result persisted by Terraform. Identifiers
// only — never the secret or DSN.
type response struct {
	ClusterName string `json:"cluster_name"`
	DBName      string `json:"db_name"`
}

// secretFetcher is the SDK dependency of the handler; an interface so tests
// can supply a fake instead of AWS.
type secretFetcher interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

func handler(ctx context.Context, req request) (response, error) {
	ctx, cancel := context.WithTimeout(ctx, invocationTimeout)
	defer cancel()

	if err := req.validate(); err != nil {
		return response{}, fmt.Errorf("invalid bootstrap invocation request: %w", err)
	}

	lock, err := acquireLock(ctx, req)
	if err != nil {
		return response{}, err
	}

	if err := runBootstrap(ctx, req); err != nil {
		// A failed bootstrap is a confirmed outcome (the SQL errored or the
		// connection was refused), not an uncertain one: the SQL is
		// idempotent, so a re-run from a clean slate is safe. Release the
		// lock and fail the apply.
		lock.release(context.WithoutCancel(ctx))
		return response{}, err
	}

	lock.release(context.WithoutCancel(ctx))
	log.Printf("database bootstrap of %s/%s complete (idempotent — safe to re-run)", req.ClusterName, req.DBName)
	return response{ClusterName: req.ClusterName, DBName: req.DBName}, nil
}

// buildAndApply is the fetch+DSN+connect path, separated from runBootstrap's
// constructor wiring so tests can drive it with a fake fetcher. The DSN is
// returned to the caller only in-memory (tests assert on it); the handler
// never logs or returns it.
func buildAndApply(ctx context.Context, fetcher secretFetcher, req request) (string, error) {
	out, err := fetcher.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: &req.MasterSecretArn})
	if err != nil {
		return "", fmt.Errorf("fetching the master secret %s: %w", req.MasterSecretArn, err)
	}
	dsn, err := masterdsn.FromMasterSecret(deref(out.SecretString), masterdsn.Coordinates{
		Host:    req.DBHost,
		Port:    req.DBPort,
		DBName:  req.DBName,
		SSLMode: "verify-full",
		SSLRoot: req.SSLRootCertPath,
	})
	if err != nil {
		return "", err
	}
	if err := store.BootstrapDatabase(ctx, dsn, bootstrapLogger()); err != nil {
		return dsn, err
	}
	return dsn, nil
}

// bootstrapLogger is a seam: production builds a logrus logger; tests can
// swap it for a silent one.
var bootstrapLogger = func() *logrus.Logger {
	logger := logrus.New()
	logger.SetFormatter(&logrus.TextFormatter{FullTimestamp: true, TimestampFormat: "2006-01-02T15:04:05Z07:00"})
	return logger
}

func runBootstrap(ctx context.Context, req request) error {
	_, err := buildAndApply(ctx, newSecretFetcher(), req)
	return err
}


func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func main() {
	lambda.Start(handler)
}

var _ = json.Marshal // used by tests asserting on the invocation payload shape
