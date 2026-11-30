// Command db-bootstrap-orchestrator is an AWS Lambda function invoked by
// Terraform (aws_lambda_invocation) in place of the former null_resource /
// local-exec bootstrap driver.
//
// It runs the image's `bootstrap` subcommand as a Fargate task using the AWS
// SDK (never the CLI — the CLI had to be present on whatever machine ran the
// apply, which is exactly why the local-exec could not run from HCP), polls
// the task to completion, and fails the invocation — and therefore the apply
// — when the task fails to launch, times out, stops with a non-zero exit
// code, or stops without one.
//
// The master secret never passes through this function: ECS injects it into
// the bootstrap task's environment from the RDS-managed secret; this
// function only ever passes ARNs and connection coordinates forward.
//
// Concurrency: a single-run lock (conditional DynamoDB put + delete) makes
// retried or interrupted applies fail loudly instead of launching
// overlapping bootstrap tasks. See lock.go and README.md in this directory
// for the operator recovery path.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
)

// invocationTimeout bounds one invocation end to end: launch, polling, and
// exit-code verification. Lambda's own timeout must be set at or above this
// (Terraform sets 900s, the maximum). The bootstrap task is a handful of SQL
// statements; anything longer is treated as stuck.
const invocationTimeout = 15 * time.Minute

// pollInterval is the interval between DescribeTasks calls while the
// bootstrap task runs.
const pollInterval = 10 * time.Second

// request is the invocation payload. It carries only identifiers and
// coordinates — never the master secret or any credential value.
type request struct {
	ClusterName       string   `json:"cluster_name"`
	TaskDefinitionArn string   `json:"task_definition_arn"`
	SubnetIDs         []string `json:"subnet_ids"`
	SecurityGroupIDs  []string `json:"security_group_ids"`
	LockTableName     string   `json:"lock_table_name"`
}

func (r *request) validate() error {
	if r.ClusterName == "" {
		return errors.New("cluster_name is required")
	}
	if r.TaskDefinitionArn == "" {
		return errors.New("task_definition_arn is required")
	}
	if len(r.SubnetIDs) == 0 {
		return errors.New("subnet_ids is required")
	}
	if len(r.SecurityGroupIDs) == 0 {
		return errors.New("security_group_ids is required")
	}
	if r.LockTableName == "" {
		return errors.New("lock_table_name is required")
	}
	return nil
}

// response is the invocation result persisted by Terraform. The task ARN is
// an identifier, not secret material; the master secret stays inside the
// bootstrap task's environment.
type response struct {
	TaskArn string `json:"task_arn"`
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

	runner := newTaskRunner()
	taskArn, runErr := runBootstrapTask(ctx, runner, req)
	if runErr != nil {
		// The task never started — no uncertain outcome, release the lock.
		lock.release(context.WithoutCancel(ctx))
		return response{}, runErr
	}
	waitErr := waitForTask(ctx, runner, req, taskArn)
	if waitErr == nil {
		lock.release(context.WithoutCancel(ctx))
		log.Printf("database bootstrap task %s completed with exit code 0", taskArn)
		return response{TaskArn: taskArn}, nil
	}
	// Hold the lock when the outcome is uncertain (task still RUNNING at
	// timeout) so the next apply fails loudly; release it when ECS confirmed
	// the task stopped and only the exit code was wrong — a re-run from a
	// clean slate is then safe because the SQL is idempotent.
	var timeout *uncertainTimeoutError
	if errors.As(waitErr, &timeout) {
		return response{TaskArn: taskArn}, waitErr
	}
	lock.release(context.WithoutCancel(ctx))
	return response{TaskArn: taskArn}, waitErr
}

func main() {
	lambda.Start(handler)
}

// uncertainTimeoutError marks an invocation that ended while the bootstrap
// task was still RUNNING. The lock stays held; see handler.
type uncertainTimeoutError struct {
	TaskArn    string
	LastStatus string
}

func (e *uncertainTimeoutError) Error() string {
	return fmt.Sprintf("timed out waiting for bootstrap task %s (last status %s) — the lock is held; resolve per the operator runbook before re-applying", e.TaskArn, e.LastStatus)
}

var _ = json.Marshal // used by tests asserting on the invocation payload shape
