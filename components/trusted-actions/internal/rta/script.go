package rta

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
)

// ErrReported indicates that the command already wrote its error as JSON.
var ErrReported = errors.New("command failed; see JSON output")

const maxScriptBytes = 1 << 20

// Action identifiers are path segments, not URLs or commands.
var scriptActionName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

type scriptSpec struct {
	ParallelGroups map[string][]*scriptAction `yaml:"parallel_groups"`
}

type scriptAction struct {
	Name    string            `yaml:"name"`
	Action  string            `yaml:"action"`
	OnError string            `yaml:"on_error"`
	Params  map[string]string `yaml:"params"`
}

type scriptResult struct {
	Name      string                   `json:"name"`
	Result    string                   `json:"result"`
	Execution *openapi.Execution       `json:"execution,omitempty"`
	Output    *openapi.ExecutionOutput `json:"output"`
	Error     string                   `json:"error,omitempty"`

	outcomeUnknown bool
}

func (g *commandGroup) scriptCommands() *cobra.Command {
	script := parent("script", "Run groups of trusted actions from YAML", "", "")
	script.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		_ = writeJSON(cmd.OutOrStdout(), map[string]string{"help": cmd.UsageString()})
	})
	script.SetFlagErrorFunc(reportScriptError)
	script.Args = func(cmd *cobra.Command, args []string) error {
		if err := rejectUnknownArgsAndSuggestSimilar(cmd, args); err != nil {
			return reportScriptError(cmd, err)
		}
		return nil
	}

	run := &cobra.Command{
		Use:   "run <file>",
		Short: "Run a YAML script and report results as JSON",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requiredArgs("YAML file")(cmd, args); err != nil {
				return reportScriptError(cmd, err)
			}
			cluster, reference := fromFlag(cmd, "cluster"), fromFlag(cmd, auditReferenceFlag)
			if strings.TrimSpace(cluster) == "" || strings.TrimSpace(reference) == "" {
				return reportScriptError(cmd, errors.New("--cluster and --audit-reference-link are required"))
			}
			spec, err := readScript(args[0])
			if err != nil {
				return reportScriptError(cmd, err)
			}
			client, err := g.newClient(cmd, true)
			if err != nil {
				return reportScriptError(cmd, err)
			}
			defer client.Close()

			ctx, cancel := g.requestContext(cmd)
			defer cancel()
			results := runScript(ctx, client, spec, openapi.ExecutionRequest{TargetCluster: cluster, AuditReferenceLink: reference})
			if err := writeJSON(cmd.OutOrStdout(), map[string]any{"parallel_groups": results}); err != nil {
				return err
			}
			for _, group := range results {
				for _, result := range group {
					if result.Result != "succeeded" {
						return ErrReported
					}
				}
			}
			return nil
		},
	}
	run.Flags().String("cluster", "", "Target cluster ID (required)")
	run.Flags().StringP(auditReferenceFlag, "l", "", auditReferenceHelp)
	script.AddCommand(run)
	return script
}

func reportScriptError(cmd *cobra.Command, cause error) error {
	if err := writeJSON(cmd.OutOrStdout(), map[string]string{"error": cause.Error()}); err != nil {
		return err
	}
	return ErrReported
}

func readScript(path string) (scriptSpec, error) {
	var spec scriptSpec
	file, err := os.Open(path) //nolint:gosec // the operator chooses the script file
	if err != nil {
		return spec, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxScriptBytes+1))
	if err != nil {
		return spec, fmt.Errorf("read script: %w", err)
	}
	if len(data) > maxScriptBytes {
		return spec, errors.New("script exceeds the 1 MiB limit")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&spec); err != nil {
		return spec, fmt.Errorf("read YAML document: %w", err)
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return spec, errors.New("script must contain exactly one YAML document")
	}
	return spec, spec.validate()
}

func (spec scriptSpec) validate() error {
	if len(spec.ParallelGroups) == 0 {
		return errors.New("parallel_groups must contain at least one group")
	}
	seen := make(map[string]bool)
	for _, group := range slices.Sorted(maps.Keys(spec.ParallelGroups)) {
		actions := spec.ParallelGroups[group]
		if strings.TrimSpace(group) == "" || len(actions) == 0 {
			return fmt.Errorf("group %q must have a nonempty name and at least one action", group)
		}
		for i, a := range actions {
			if a == nil || strings.TrimSpace(a.Name) == "" || seen[a.Name] {
				return fmt.Errorf("group %q entry %d: name must be nonempty and unique", group, i+1)
			}
			seen[a.Name] = true
			if !scriptActionName.MatchString(a.Action) {
				return fmt.Errorf("group %q entry %q: action must be a trusted action identifier", group, a.Name)
			}
			if a.OnError != "stop" && a.OnError != "continue" {
				return fmt.Errorf("group %q entry %q: on_error must be stop or continue", group, a.Name)
			}
		}
	}
	return nil
}

func runScript(ctx context.Context, client *Client, spec scriptSpec, request openapi.ExecutionRequest) map[string][]scriptResult {
	results := make(map[string][]scriptResult, len(spec.ParallelGroups))
	var workers sync.WaitGroup
	for group, actions := range spec.ParallelGroups {
		groupResults := make([]scriptResult, len(actions))
		results[group] = groupResults
		workers.Go(func() {
			var skip string
			for i, a := range actions {
				if skip == "" && ctx.Err() != nil {
					skip = ctx.Err().Error()
				}
				if skip != "" {
					groupResults[i] = scriptResult{Name: a.Name, Result: "skipped", Error: skip}
					continue
				}
				result := runScriptAction(ctx, client, request, *a)
				groupResults[i] = result
				if result.outcomeUnknown {
					skip = fmt.Sprintf("entry %q may still be running", a.Name)
				} else if result.Result != "succeeded" && a.OnError == "stop" {
					skip = fmt.Sprintf("entry %q stopped this group", a.Name)
				}
			}
		})
	}
	workers.Wait()
	return results
}

func runScriptAction(ctx context.Context, client *Client, request openapi.ExecutionRequest, a scriptAction) scriptResult {
	request.Params = executionParams(a.Action, a.Params)
	result := scriptResult{Name: a.Name, Result: "error"}
	execution, err := client.CreateExecution(ctx, a.Action, request)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 && apiErr.StatusCode != http.StatusRequestTimeout {
			result.Error = err.Error()
			return result
		}
		// The server may have accepted the POST before the client got an error.
		result.outcomeUnknown = true
		result.Error = fmt.Sprintf("submission outcome unknown: %s", err)
		return result
	}
	result.Execution, err = waitForCompletion(ctx, io.Discard, client, execution)
	if err != nil {
		result.outcomeUnknown = true
		result.Error = fmt.Sprintf("execution outcome unknown: %s", err)
		return result
	}

	result.Output, err = client.GetExecutionOutput(ctx, result.Execution.Id.String())
	switch {
	case result.Execution.Status != "succeeded":
		result.Result = "failed"
		result.Error = fmt.Sprintf("execution %s: %s", result.Execution.Id, result.Execution.Status)
	case err != nil:
		result.Error = fmt.Sprintf("fetch output: %s", err)
	default:
		result.Result = "succeeded"
	}
	return result
}
