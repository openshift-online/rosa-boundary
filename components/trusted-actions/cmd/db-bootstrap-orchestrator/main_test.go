package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// fakeFetcher serves a canned secret (or error) without AWS.
type fakeFetcher struct {
	secretJSON   string
	err          error
	gotSecretID  string
}

func (f *fakeFetcher) GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	if in.SecretId != nil {
		f.gotSecretID = *in.SecretId
	}
	if f.err != nil {
		return nil, f.err
	}
	s := f.secretJSON
	return &secretsmanager.GetSecretValueOutput{SecretString: &s}, nil
}

// The SQL half dials Postgres; tests replace store.BootstrapDatabase's
// logger with a silent one and assert only on the fetch+DSN path, which
// never connects when the DSN is malformed or the fetch fails.
func TestRequestValidation(t *testing.T) {
	valid := request{
		ClusterName: "c", MasterSecretArn: "arn:a", LockTableName: "t",
		DBHost: "h", DBPort: "5432", DBName: "db",
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	for name, mutate := range map[string]func(*request){
		"no cluster":    func(r *request) { r.ClusterName = "" },
		"no secret arn": func(r *request) { r.MasterSecretArn = "" },
		"no lock table": func(r *request) { r.LockTableName = "" },
		"no host":       func(r *request) { r.DBHost = "" },
		"no port":       func(r *request) { r.DBPort = "" },
		"no dbname":     func(r *request) { r.DBName = "" },
	} {
		r := valid
		mutate(&r)
		if err := r.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuildAndApplyFetchesSecretAndBuildsDSN(t *testing.T) {
	fetcher := &fakeFetcher{secretJSON: `{"username":"master","password":"pw"}`}
	dsn, err := buildAndApply(context.Background(), fetcher, request{
		ClusterName: "c", MasterSecretArn: "arn:secret", LockTableName: "t",
		DBHost: "db.example.com", DBPort: "5432", DBName: "app",
		SSLRootCertPath: "/ca.pem",
	})
	// A connection failure here is expected in tests (no Postgres); the
	// fetch and DSN composition are what's under test, so accept a
	// connection-refused-shaped error but not a fetch/parse error.
	if err != nil {
		if !strings.Contains(err.Error(), "connecting with master credentials") &&
			!strings.Contains(err.Error(), "connection refused") &&
			!strings.Contains(err.Error(), "dial tcp") {
			t.Fatalf("unexpected error before/while connecting: %v", err)
		}
	}
	if fetcher.gotSecretID != "arn:secret" {
		t.Errorf("fetched wrong secret: %q", fetcher.gotSecretID)
	}
	for _, want := range []string{
		"host='db.example.com'", "port='5432'", "dbname='app'",
		"user='master'", "password='pw'", "sslmode='verify-full'", "sslrootcert='/ca.pem'",
	} {
		if !strings.Contains(dsn, want) {
			t.Errorf("DSN missing %s (got %s)", want, dsn)
		}
	}
}

func TestBuildAndApplyRejectsBadSecret(t *testing.T) {
	fetcher := &fakeFetcher{secretJSON: `not json`}
	if _, err := buildAndApply(context.Background(), fetcher, request{
		ClusterName: "c", MasterSecretArn: "arn", LockTableName: "t",
		DBHost: "h", DBPort: "1", DBName: "d",
	}); err == nil {
		t.Error("invalid secret JSON accepted")
	}
}

func TestInvocationPayloadShape(t *testing.T) {
	// Terraform builds the payload from bootstrap.tf; it must round-trip
	// into request without lossy renames.
	in := `{"cluster_name":"c","master_secret_arn":"arn","lock_table_name":"t","db_host":"h","db_port":"5432","db_name":"d","ssl_rootcert_path":"/ca.pem"}`
	var req request
	if err := json.Unmarshal([]byte(in), &req); err != nil {
		t.Fatalf("payload does not unmarshal: %v", err)
	}
	if req.SSLRootCertPath != "/ca.pem" || req.MasterSecretArn != "arn" {
		t.Errorf("payload fields lost: %+v", req)
	}
}
