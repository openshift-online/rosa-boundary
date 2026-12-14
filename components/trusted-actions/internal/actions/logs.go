package actions

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
)

func init() {
	RegisterActionFactory(NewLogsAction)
}

// Bounds on what one logs execution may fetch and return. Every execution's
// output is stored, so these keep a single run from writing megabytes of log
// text into the database.
const (
	// LogsDefaultTailLines applies when the caller sets no tail_lines.
	LogsDefaultTailLines int64 = 500
	// LogsMaxTailLines is the largest tail_lines accepted.
	LogsMaxTailLines int64 = 5000
	// LogsMaxSinceSeconds is the largest since_seconds accepted (7 days).
	LogsMaxSinceSeconds int64 = 7 * 24 * 60 * 60
	// LogsMaxOutputBytes is the most log text returned. When the fetched
	// window is larger, the newest lines are kept.
	LogsMaxOutputBytes = 512 * 1024
	// logsMaxReadBytes caps what the kubelet is asked to send and what is
	// read from the stream, so a pod with very long lines cannot make the
	// worker buffer an unbounded amount.
	logsMaxReadBytes int64 = 8 * 1024 * 1024
)

type LogsAction struct{}

func NewLogsAction() *LogsAction {
	return &LogsAction{}
}

func (a *LogsAction) Name() string      { return "logs" }
func (a *LogsAction) UsesPodExec() bool { return false }
func (a *LogsAction) UsesPodLogs() bool { return true }

// RequiredRBAC grants get on pods/log for the one named pod in its namespace,
// and nothing else: not get on the pod itself, not list. A container is
// chosen by the API server when the pod has only one, so reading the pod spec
// is not needed.
//
// An incomplete or malformed target gets no rules at all rather than a rule
// that is broader than intended (an empty namespace would otherwise turn the
// rule into a cluster-wide one). Execute then rejects the request with the
// reason.
func (a *LogsAction) RequiredRBAC(target ResourceTarget) []backplane.RBACRule {
	if err := validateLogsTarget(target); err != nil {
		return nil
	}
	return []backplane.RBACRule{
		{
			Namespace:     target.Namespace,
			APIGroups:     []string{""},
			Resources:     []string{"pods/log"},
			ResourceNames: []string{target.Name},
			Verbs:         []string{"get"},
		},
	}
}

func (a *LogsAction) Execute(ctx context.Context, clients KubeClients, req KubeActionRequest) (*ActionResult, error) {
	if err := validateLogsTarget(req.Target); err != nil {
		return nil, err
	}
	opts, err := parseLogsParams(req.Params)
	if err != nil {
		return nil, err
	}
	if clients.PodLogs == nil {
		return nil, fmt.Errorf("pod log reader is not available")
	}

	namespace, pod := req.Target.Namespace, req.Target.Name
	stream, err := clients.PodLogs.StreamLogs(ctx, namespace, pod, opts)
	if err != nil {
		if apierrors.IsMethodNotSupported(err) {
			// The API server allows GET on pods/log, so a 405 comes from the
			// kubelet: its debugging handlers (enableDebuggingHandlers) are
			// disabled on the pod's node. The API server drops the kubelet's
			// own explanation, so say what it means instead of leaving a
			// message that reads like an RBAC or verb problem.
			return nil, fmt.Errorf("cannot read logs for pod %s/%s: the kubelet on its node refused the request, most likely because kubelet debugging handlers are disabled on this cluster; use the cluster's log forwarding instead: %w", namespace, pod, err)
		}
		// StreamLogs already wraps with pod context (and, for a multi-container
		// pod, the "choose one of: [...]" list); return it as-is rather than
		// wrapping again, which doubled the message as "failed to get logs ...
		// failed to stream logs ..." (ROSAENG-77550).
		return nil, err
	}
	defer stream.Close()

	raw, err := io.ReadAll(io.LimitReader(stream, logsMaxReadBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to read logs for pod %s/%s: %w", namespace, pod, err)
	}

	text, truncated := keepNewest(raw, LogsMaxOutputBytes)
	lines := splitLogLines(text)

	result := map[string]interface{}{
		"namespace":  namespace,
		"pod":        pod,
		"previous":   opts.Previous,
		"tail_lines": *opts.TailLines,
		"line_count": len(lines),
		"truncated":  truncated,
		"lines":      lines,
	}
	if opts.Container != "" {
		result["container"] = opts.Container
	}
	if opts.SinceSeconds != nil {
		result["since_seconds"] = *opts.SinceSeconds
	}

	message := fmt.Sprintf("retrieved %d log lines from pod %s/%s", len(lines), namespace, pod)
	if truncated {
		message += fmt.Sprintf(" (truncated to the newest %d bytes)", LogsMaxOutputBytes)
	}

	return &ActionResult{
		Resources: []map[string]interface{}{result},
		Message:   message,
	}, nil
}

// validateLogsTarget checks the namespace and pod name the request was
// authorized against. They are validated as Kubernetes names so a malformed
// value is rejected here rather than turned into a request path.
func validateLogsTarget(target ResourceTarget) error {
	if target.Resource != "" && target.Resource != "pods" {
		return fmt.Errorf("logs reads pods only; resource %q is not accepted", target.Resource)
	}
	if target.ClusterScoped {
		return fmt.Errorf("logs requires a namespaced pod target")
	}
	if target.Namespace == "" {
		return fmt.Errorf("namespace is required")
	}
	if errs := validation.IsDNS1123Label(target.Namespace); len(errs) > 0 {
		return fmt.Errorf("invalid namespace %q: %s", target.Namespace, strings.Join(errs, "; "))
	}
	if target.Name == "" {
		return fmt.Errorf("name (pod name) is required")
	}
	if errs := validation.IsDNS1123Subdomain(target.Name); len(errs) > 0 {
		return fmt.Errorf("invalid pod name %q: %s", target.Name, strings.Join(errs, "; "))
	}
	return nil
}

func parseLogsParams(params map[string]string) (backplane.PodLogOptions, error) {
	tailLines := LogsDefaultTailLines
	opts := backplane.PodLogOptions{
		TailLines:  &tailLines,
		LimitBytes: int64Ptr(logsMaxReadBytes),
	}

	if container := params["container"]; container != "" {
		if errs := validation.IsDNS1123Label(container); len(errs) > 0 {
			return opts, fmt.Errorf("invalid container %q: %s", container, strings.Join(errs, "; "))
		}
		opts.Container = container
	}

	if raw := params["tail_lines"]; raw != "" {
		value, err := parseBoundedInt("tail_lines", raw, LogsMaxTailLines)
		if err != nil {
			return opts, err
		}
		tailLines = value
	}

	if raw := params["since_seconds"]; raw != "" {
		value, err := parseBoundedInt("since_seconds", raw, LogsMaxSinceSeconds)
		if err != nil {
			return opts, err
		}
		opts.SinceSeconds = &value
	}

	if raw := params["previous"]; raw != "" {
		previous, err := strconv.ParseBool(raw)
		if err != nil {
			return opts, fmt.Errorf("invalid previous %q: must be true or false", raw)
		}
		opts.Previous = previous
	}

	return opts, nil
}

func parseBoundedInt(name, raw string, maxValue int64) (int64, error) {
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: must be a whole number", name, raw)
	}
	if value < 1 || value > maxValue {
		return 0, fmt.Errorf("invalid %s %d: must be between 1 and %d", name, value, maxValue)
	}
	return value, nil
}

// keepNewest returns at most limit bytes from the end of data. When the cut
// lands inside a line, that partial line is dropped too, so the result starts
// on a line boundary. A window with no line break at all is returned as is.
func keepNewest(data []byte, limit int) ([]byte, bool) {
	if len(data) <= limit {
		return data, false
	}
	cut := len(data) - limit
	kept := data[cut:]
	if data[cut-1] != '\n' {
		if i := bytes.IndexByte(kept, '\n'); i >= 0 {
			kept = kept[i+1:]
		}
	}
	return kept, true
}

func splitLogLines(data []byte) []string {
	text := strings.TrimRight(string(data), "\n")
	if text == "" {
		return []string{}
	}
	return strings.Split(text, "\n")
}

func int64Ptr(v int64) *int64 { return &v }
