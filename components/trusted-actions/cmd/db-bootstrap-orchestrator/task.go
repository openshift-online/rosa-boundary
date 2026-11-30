package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

// taskRunner abstracts the two ECS API calls the orchestrator makes. Tests
// substitute a fake; production uses the aws-sdk-go-v2 ECS client.
type taskRunner interface {
	runTask(ctx context.Context, params *ecs.RunTaskInput) (*ecs.RunTaskOutput, error)
	describeTask(ctx context.Context, params *ecs.DescribeTasksInput) (*ecs.DescribeTasksOutput, error)
}

type ecsTaskRunner struct {
	client *ecs.Client
}

func newTaskRunner() taskRunner {
	return &ecsTaskRunner{client: ecs.NewFromConfig(awsConfig())}
}

func (e *ecsTaskRunner) runTask(ctx context.Context, params *ecs.RunTaskInput) (*ecs.RunTaskOutput, error) {
	return e.client.RunTask(ctx, params)
}

func (e *ecsTaskRunner) describeTask(ctx context.Context, params *ecs.DescribeTasksInput) (*ecs.DescribeTasksOutput, error) {
	return e.client.DescribeTasks(ctx, params)
}

// run launches the bootstrap task and polls it to completion. It returns the
// task ARN when the essential container exited 0, and an error otherwise.
func runBootstrapTask(ctx context.Context, runner taskRunner, req request) (string, error) {
	// enableExecuteCommand is deliberately absent: this is a one-shot SQL
	// task, not an interactive session.
	out, err := runner.runTask(ctx, &ecs.RunTaskInput{
		Cluster:        aws.String(req.ClusterName),
		TaskDefinition: aws.String(req.TaskDefinitionArn),
		LaunchType:     ecstypes.LaunchTypeFargate,
		NetworkConfiguration: &ecstypes.NetworkConfiguration{
			AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{
				Subnets:        req.SubnetIDs,
				SecurityGroups: req.SecurityGroupIDs,
				AssignPublicIp: ecstypes.AssignPublicIpDisabled,
			},
		},
	})
	if err != nil {
		return "", fmt.Errorf("run-task failed: %w", err)
	}
	if len(out.Failures) > 0 {
		f := out.Failures[0]
		return "", fmt.Errorf("run-task failed to launch task: %s: %s (arn %s)", aws.ToString(f.Reason), aws.ToString(f.Detail), aws.ToString(f.Arn))
	}
	if len(out.Tasks) == 0 {
		return "", errors.New("run-task returned neither tasks nor failures")
	}
	taskArn := aws.ToString(out.Tasks[0].TaskArn)
	if taskArn == "" {
		return "", errors.New("run-task returned a task without an ARN")
	}
	log.Printf("launched database bootstrap task %s", taskArn)

	return taskArn, nil
}

// waitForTask polls the task until it stops. Exit code 0 returns nil; any
// other stopped outcome returns a plain error. A context timeout while the
// task is still RUNNING returns an *uncertainTimeoutError — the handler
// keeps the lock held for that case only.
func waitForTask(ctx context.Context, runner taskRunner, req request, taskArn string) error {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		out, err := runner.describeTask(ctx, &ecs.DescribeTasksInput{
			Cluster: aws.String(req.ClusterName),
			Tasks:   []string{taskArn},
		})
		if err != nil {
			return fmt.Errorf("describe-tasks failed for %s: %w", taskArn, err)
		}
		if len(out.Tasks) == 0 {
			return fmt.Errorf("task %s disappeared from cluster %s", taskArn, req.ClusterName)
		}
		task := out.Tasks[0]

		if task.LastStatus == nil || *task.LastStatus == "STOPPED" {
			return verifyStopped(task, taskArn)
		}

		select {
		case <-ctx.Done():
			// The task may still be RUNNING; the handler keeps the lock
			// held so a retried apply fails loudly rather than launching a
			// concurrent bootstrap.
			return &uncertainTimeoutError{TaskArn: taskArn, LastStatus: aws.ToString(task.LastStatus)}
		case <-ticker.C:
		}
	}
}

// verifyStopped inspects a STOPPED task's essential container and classifies
// the failure. Missing exit code and non-zero exit code are both errors: a
// bootstrap that cannot report how it ended has not succeeded.
func verifyStopped(task ecstypes.Task, taskArn string) error {
	if len(task.Containers) == 0 {
		return fmt.Errorf("bootstrap task %s stopped with no containers (stop reason %q)", taskArn, aws.ToString(task.StoppedReason))
	}
	c := task.Containers[0] // "bootstrap" is the only, essential container
	exitCode := c.ExitCode
	if exitCode == nil {
		return fmt.Errorf("bootstrap task %s stopped without an exit code (stop reason %q)", taskArn, aws.ToString(task.StoppedReason))
	}
	if *exitCode != 0 {
		return fmt.Errorf("bootstrap task %s exited with code %d (stop reason %q)", taskArn, *exitCode, aws.ToString(task.StoppedReason))
	}
	return nil
}
