package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

// fakeRunner is an in-memory taskRunner. Each describe step is consumed once
// per poll; the run output is returned first.
type fakeRunner struct {
	runOut  *ecs.RunTaskOutput
	runErr  error

	describeOuts []*ecs.DescribeTasksOutput
	describeErr  error
	describeCalls int
}

func (f *fakeRunner) runTask(ctx context.Context, params *ecs.RunTaskInput) (*ecs.RunTaskOutput, error) {
	return f.runOut, f.runErr
}

func (f *fakeRunner) describeTask(ctx context.Context, params *ecs.DescribeTasksInput) (*ecs.DescribeTasksOutput, error) {
	if f.describeErr != nil {
		return nil, f.describeErr
	}
	if f.describeCalls < len(f.describeOuts) {
		out := f.describeOuts[f.describeCalls]
		f.describeCalls++
		return out, nil
	}
	if len(f.describeOuts) == 0 {
		return nil, errors.New("no describe outputs configured")
	}
	// Repeat the last output forever.
	return f.describeOuts[len(f.describeOuts)-1], nil
}

func validRequest() request {
	return request{
		ClusterName:       "rosa-trusted-actions",
		TaskDefinitionArn: "arn:aws:ecs:us-east-1:123:task-definition/x:1",
		SubnetIDs:         []string{"subnet-1", "subnet-2"},
		SecurityGroupIDs:  []string{"sg-1"},
		LockTableName:     "locks",
	}
}

func runningTask() *ecstypes.Task {
	return &ecstypes.Task{
		TaskArn:    aws.String("arn:aws:ecs:us-east-1:123:task/bootstrap"),
		LastStatus: aws.String("RUNNING"),
	}
}

func stoppedTask(exitCode *int32, reason string) *ecstypes.Task {
	c := ecstypes.Container{
		Name:     aws.String("bootstrap"),
		ExitCode: exitCode,
	}
	return &ecstypes.Task{
		TaskArn:       c.TaskArn,
		LastStatus:    aws.String("STOPPED"),
		StoppedReason: aws.String(reason),
		Containers:    []ecstypes.Container{c},
	}
}

func TestRunBootstrapTask_Success(t *testing.T) {
	runner := &fakeRunner{runOut: &ecs.RunTaskOutput{
		Tasks: []ecstypes.Task{*runningTask()},
	}}
	arn, err := runBootstrapTask(context.Background(), runner, validRequest())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if arn != "arn:aws:ecs:us-east-1:123:task/bootstrap" {
		t.Errorf("got task ARN %q", arn)
	}
}

func TestRunBootstrapTask_LaunchError(t *testing.T) {
	runner := &fakeRunner{runErr: errors.New("AccessDenied")}
	if _, err := runBootstrapTask(context.Background(), runner, validRequest()); err == nil {
		t.Fatal("expected error on run-task failure")
	}
}

func TestRunBootstrapTask_LaunchFailure(t *testing.T) {
	runner := &fakeRunner{runOut: &ecs.RunTaskOutput{
		Failures: []ecstypes.Failure{{
			Arn:    aws.String("arn:aws:ecs:us-east-1:123:task-definition/x:1"),
			Reason: aws.String("TASK_DEFINITION_NOT_FOUND"),
			Detail: aws.String(""),
		}},
	}}
	_, err := runBootstrapTask(context.Background(), runner, validRequest())
	if err == nil || !strings.Contains(err.Error(), "TASK_DEFINITION_NOT_FOUND") {
		t.Fatalf("expected launch-failure error with reason, got %v", err)
	}
}

func TestRunBootstrapTask_EmptyResponse(t *testing.T) {
	runner := &fakeRunner{runOut: &ecs.RunTaskOutput{}}
	if _, err := runBootstrapTask(context.Background(), runner, validRequest()); err == nil {
		t.Fatal("expected error for empty run-task response")
	}
}

func exitCode(v int32) *int32 { return &v }

func TestWaitForTask_Success(t *testing.T) {
	runner := &fakeRunner{describeOuts: []*ecs.DescribeTasksOutput{
		{Tasks: []ecstypes.Task{*runningTask()}},
		{Tasks: []ecstypes.Task{*stoppedTask(exitCode(0), "Essential container exited")}},
	}}
	if err := waitForTask(context.Background(), runner, validRequest(), "arn"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWaitForTask_NonZeroExit(t *testing.T) {
	runner := &fakeRunner{describeOuts: []*ecs.DescribeTasksOutput{
		{Tasks: []ecstypes.Task{*stoppedTask(exitCode(1), "Essential container exited")}},
	}}
	err := waitForTask(context.Background(), runner, validRequest(), "arn")
	if err == nil || !strings.Contains(err.Error(), "exited with code 1") {
		t.Fatalf("expected non-zero exit error, got %v", err)
	}
}

func TestWaitForTask_MissingExitCode(t *testing.T) {
	runner := &fakeRunner{describeOuts: []*ecs.DescribeTasksOutput{
		{Tasks: []ecstypes.Task{*stoppedTask(nil, "CannotPullContainerError")}},
	}}
	err := waitForTask(context.Background(), runner, validRequest(), "arn")
	if err == nil || !strings.Contains(err.Error(), "without an exit code") {
		t.Fatalf("expected missing-exit-code error, got %v", err)
	}
}

func TestWaitForTask_TimeoutIsUncertain(t *testing.T) {
	// The task stays RUNNING forever; the context expires first.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	// pollInterval is 10s, far longer than the context; the first describe
	// returns RUNNING and the select hits ctx.Done.
	runner := &fakeRunner{describeOuts: []*ecs.DescribeTasksOutput{
		{Tasks: []ecstypes.Task{*runningTask()}},
	}}
	err := waitForTask(ctx, runner, validRequest(), "arn")
	var ute *uncertainTimeoutError
	if !errors.As(err, &ute) {
		t.Fatalf("expected uncertainTimeoutError, got %v", err)
	}
}

func TestWaitForTask_DescribeError(t *testing.T) {
	runner := &fakeRunner{describeErr: errors.New("throttled")}
	err := waitForTask(context.Background(), runner, validRequest(), "arn")
	if err == nil || !strings.Contains(err.Error(), "describe-tasks failed") {
		t.Fatalf("expected describe error, got %v", err)
	}
}

func TestRequest_Validate(t *testing.T) {
	cases := []struct {
		name string
		req  request
		want string
	}{
		{"valid", validRequest(), ""},
		{"no cluster", func() request { r := validRequest(); r.ClusterName = ""; return r }(), "cluster_name"},
		{"no taskdef", func() request { r := validRequest(); r.TaskDefinitionArn = ""; return r }(), "task_definition_arn"},
		{"no subnets", func() request { r := validRequest(); r.SubnetIDs = nil; return r }(), "subnet_ids"},
		{"no sgs", func() request { r := validRequest(); r.SecurityGroupIDs = nil; return r }(), "security_group_ids"},
		{"no lock table", func() request { r := validRequest(); r.LockTableName = ""; return r }(), "lock_table_name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.req.validate()
			if tc.want == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("expected error mentioning %q, got %v", tc.want, err)
			}
		})
	}
}
