package actions

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
)

type fakePodLogReader struct {
	body string
	err  error
	// readErr makes reading the stream fail after it was opened.
	readErr error

	calls     int
	namespace string
	pod       string
	opts      backplane.PodLogOptions
	closed    bool
}

func (f *fakePodLogReader) StreamLogs(_ context.Context, namespace, pod string, opts backplane.PodLogOptions) (io.ReadCloser, error) {
	f.calls++
	f.namespace, f.pod, f.opts = namespace, pod, opts
	if f.err != nil {
		return nil, f.err
	}
	var r io.Reader = strings.NewReader(f.body)
	if f.readErr != nil {
		r = &failingReader{err: f.readErr}
	}
	return &trackingCloser{Reader: r, closed: &f.closed}, nil
}

type failingReader struct{ err error }

func (r *failingReader) Read([]byte) (int, error) { return 0, r.err }

type trackingCloser struct {
	io.Reader
	closed *bool
}

func (c *trackingCloser) Close() error {
	*c.closed = true
	return nil
}

func logsRequest(params map[string]string) KubeActionRequest {
	return KubeActionRequest{
		Target: ResourceTarget{Namespace: "openshift-monitoring", Name: "prometheus-k8s-0"},
		Params: params,
	}
}

func TestLogsAction_Identity(t *testing.T) {
	a := NewLogsAction()
	if a.Name() != "logs" {
		t.Errorf("Name() = %q, want logs", a.Name())
	}
	if a.UsesPodExec() {
		t.Error("UsesPodExec() = true, want false")
	}
	if !a.UsesPodLogs() {
		t.Error("UsesPodLogs() = false, want true")
	}
	var _ PodLogAction = a
	if CreateAction("logs") == nil {
		t.Error("logs action is not registered")
	}
}

func TestLogsAction_RequiredRBAC(t *testing.T) {
	rules := NewLogsAction().RequiredRBAC(ResourceTarget{Namespace: "openshift-monitoring", Name: "prometheus-k8s-0"})
	if len(rules) != 1 {
		t.Fatalf("len(rules) = %d, want 1", len(rules))
	}
	r := rules[0]
	if r.Namespace != "openshift-monitoring" {
		t.Errorf("Namespace = %q, want openshift-monitoring", r.Namespace)
	}
	if len(r.Resources) != 1 || r.Resources[0] != "pods/log" {
		t.Errorf("Resources = %v, want [pods/log]", r.Resources)
	}
	if len(r.ResourceNames) != 1 || r.ResourceNames[0] != "prometheus-k8s-0" {
		t.Errorf("ResourceNames = %v, want [prometheus-k8s-0]", r.ResourceNames)
	}
	if len(r.Verbs) != 1 || r.Verbs[0] != "get" {
		t.Errorf("Verbs = %v, want [get]", r.Verbs)
	}
	if len(r.APIGroups) != 1 || r.APIGroups[0] != "" {
		t.Errorf("APIGroups = %v, want [\"\"]", r.APIGroups)
	}
}

// An incomplete target must never widen into a cluster-scoped or unnamed rule.
func TestLogsAction_RequiredRBAC_InvalidTargetGrantsNothing(t *testing.T) {
	for name, target := range map[string]ResourceTarget{
		"no namespace":   {Name: "p"},
		"no name":        {Namespace: "ns"},
		"cluster scoped": {Name: "p", ClusterScoped: true},
		"bad name":       {Namespace: "ns", Name: "../secrets"},
		"other resource": {Namespace: "ns", Name: "p", Resource: "secrets"},
	} {
		t.Run(name, func(t *testing.T) {
			if rules := NewLogsAction().RequiredRBAC(target); rules != nil {
				t.Errorf("RequiredRBAC() = %v, want nil", rules)
			}
		})
	}
}

func TestLogsAction_Execute_DefaultOptions(t *testing.T) {
	reader := &fakePodLogReader{body: "line one\nline two\n"}
	if _, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: reader}, logsRequest(nil)); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if reader.namespace != "openshift-monitoring" || reader.pod != "prometheus-k8s-0" {
		t.Errorf("read %s/%s, want openshift-monitoring/prometheus-k8s-0", reader.namespace, reader.pod)
	}
	if reader.opts.TailLines == nil || *reader.opts.TailLines != LogsDefaultTailLines {
		t.Errorf("TailLines = %v, want %d", reader.opts.TailLines, LogsDefaultTailLines)
	}
	if reader.opts.LimitBytes == nil || *reader.opts.LimitBytes != logsMaxReadBytes {
		t.Errorf("LimitBytes = %v, want %d", reader.opts.LimitBytes, logsMaxReadBytes)
	}
	if reader.opts.SinceSeconds != nil || reader.opts.Previous || reader.opts.Container != "" {
		t.Errorf("unexpected options %+v", reader.opts)
	}
	if !reader.closed {
		t.Error("log stream was not closed")
	}
}

func TestLogsAction_Execute_DefaultOutput(t *testing.T) {
	reader := &fakePodLogReader{body: "line one\nline two\n"}
	result, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: reader}, logsRequest(nil))
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if len(result.Resources) != 1 {
		t.Fatalf("len(Resources) = %d, want 1", len(result.Resources))
	}

	out := result.Resources[0]
	lines, ok := out["lines"].([]string)
	if !ok || len(lines) != 2 || lines[0] != "line one" || lines[1] != "line two" {
		t.Errorf("lines = %v, want [line one line two]", out["lines"])
	}
	if out["line_count"] != 2 || out["truncated"] != false || out["pod"] != "prometheus-k8s-0" {
		t.Errorf("unexpected output %v", out)
	}
	for _, key := range []string{"container", "since_seconds"} {
		if _, ok := out[key]; ok {
			t.Errorf("%s set in output although none was requested", key)
		}
	}
	if result.Message != "retrieved 2 log lines from pod openshift-monitoring/prometheus-k8s-0" {
		t.Errorf("Message = %q", result.Message)
	}
}

func TestLogsAction_Execute_AllParams(t *testing.T) {
	reader := &fakePodLogReader{body: "boom\n"}
	result, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: reader}, logsRequest(map[string]string{
		"container":     "prometheus",
		"tail_lines":    "50",
		"since_seconds": "600",
		"previous":      "true",
	}))
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if reader.opts.Container != "prometheus" || !reader.opts.Previous {
		t.Errorf("options = %+v", reader.opts)
	}
	if *reader.opts.TailLines != 50 || reader.opts.SinceSeconds == nil || *reader.opts.SinceSeconds != 600 {
		t.Errorf("tail/since = %v/%v, want 50/600", reader.opts.TailLines, reader.opts.SinceSeconds)
	}
	out := result.Resources[0]
	if out["container"] != "prometheus" || out["since_seconds"] != int64(600) || out["previous"] != true || out["tail_lines"] != int64(50) {
		t.Errorf("unexpected output %v", out)
	}
}

func TestLogsAction_Execute_EmptyLog(t *testing.T) {
	result, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: &fakePodLogReader{}}, logsRequest(nil))
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	lines, ok := result.Resources[0]["lines"].([]string)
	if !ok || len(lines) != 0 {
		t.Errorf("lines = %v, want an empty list", result.Resources[0]["lines"])
	}
}

func TestLogsAction_Execute_TruncatesToNewest(t *testing.T) {
	old := strings.Repeat("o", LogsMaxOutputBytes) + "\n"
	body := old + "newest line\n"
	result, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: &fakePodLogReader{body: body}}, logsRequest(nil))
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	out := result.Resources[0]
	if out["truncated"] != true {
		t.Fatalf("truncated = %v, want true", out["truncated"])
	}
	lines, ok := out["lines"].([]string)
	if !ok || len(lines) != 1 || lines[0] != "newest line" {
		t.Errorf("lines = %v, want [newest line]", lines)
	}
	if !strings.Contains(result.Message, "truncated") {
		t.Errorf("Message = %q, want it to mention truncation", result.Message)
	}
}

func TestKeepNewest(t *testing.T) {
	tests := []struct {
		name          string
		data          string
		limit         int
		want          string
		wantTruncated bool
	}{
		{"under limit", "a\nb\n", 10, "a\nb\n", false},
		{"exactly limit", "a\nb\n", 4, "a\nb\n", false},
		{"cut inside a line drops it", "aaaa\nbb\ncc\n", 4, "cc\n", true},
		{"cut on a boundary keeps the line", "aaaa\nbb\ncc\n", 6, "bb\ncc\n", true},
		{"no newline in window", "aaaaaaaa", 3, "aaa", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, truncated := keepNewest([]byte(tt.data), tt.limit)
			if string(got) != tt.want || truncated != tt.wantTruncated {
				t.Errorf("keepNewest(%q, %d) = %q, %v; want %q, %v", tt.data, tt.limit, got, truncated, tt.want, tt.wantTruncated)
			}
		})
	}
}

func TestLogsAction_Execute_InvalidInput(t *testing.T) {
	tests := []struct {
		name    string
		target  ResourceTarget
		params  map[string]string
		wantErr string
	}{
		{"missing namespace", ResourceTarget{Name: "p"}, nil, "namespace is required"},
		{"missing name", ResourceTarget{Namespace: "ns"}, nil, "name (pod name) is required"},
		{"bad namespace", ResourceTarget{Namespace: "NS!", Name: "p"}, nil, "invalid namespace"},
		{"bad pod name", ResourceTarget{Namespace: "ns", Name: "a/b"}, nil, "invalid pod name"},
		{"cluster scoped", ResourceTarget{Namespace: "ns", Name: "p", ClusterScoped: true}, nil, "namespaced pod target"},
		{"other resource", ResourceTarget{Namespace: "ns", Name: "p", Resource: "secrets"}, nil, "reads pods only"},
		{"bad container", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"container": "Bad_Name"}, "invalid container"},
		{"tail not a number", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"tail_lines": "ten"}, "invalid tail_lines"},
		{"tail zero", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"tail_lines": "0"}, "between 1 and"},
		{"tail negative", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"tail_lines": "-5"}, "between 1 and"},
		{"tail too large", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"tail_lines": "5001"}, "between 1 and 5000"},
		{"since too large", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"since_seconds": "604801"}, "invalid since_seconds"},
		{"since not a number", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"since_seconds": "1h"}, "invalid since_seconds"},
		{"previous not a bool", ResourceTarget{Namespace: "ns", Name: "p"}, map[string]string{"previous": "maybe"}, "invalid previous"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := &fakePodLogReader{body: "x\n"}
			_, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: reader}, KubeActionRequest{Target: tt.target, Params: tt.params})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Execute() error = %v, want it to contain %q", err, tt.wantErr)
			}
			if reader.calls != 0 {
				t.Error("logs were fetched for an invalid request")
			}
		})
	}
}

func TestLogsAction_Execute_NilReader(t *testing.T) {
	_, err := NewLogsAction().Execute(context.Background(), KubeClients{}, logsRequest(nil))
	if err == nil || !strings.Contains(err.Error(), "pod log reader is not available") {
		t.Fatalf("Execute() error = %v", err)
	}
}

func TestLogsAction_Execute_StreamError(t *testing.T) {
	// StreamLogs already wraps with pod context and the container list; the
	// action must pass it through, not wrap it again (ROSAENG-77550).
	reader := &fakePodLogReader{err: errors.New("failed to stream logs for pod openshift-monitoring/prometheus-k8s-0: a container name must be specified, choose one of: [config-reloader prometheus thanos-sidecar]")}
	_, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: reader}, logsRequest(nil))
	if err == nil || !strings.Contains(err.Error(), "a container name must be specified") {
		t.Fatalf("Execute() error = %v, want the API error passed through", err)
	}
	if strings.Contains(err.Error(), "failed to get logs") {
		t.Fatalf("Execute() error = %v, must not re-wrap the stream error (ROSAENG-77550)", err)
	}
}

func TestLogsAction_Execute_ReadError(t *testing.T) {
	reader := &fakePodLogReader{readErr: errors.New("connection reset")}
	_, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: reader}, logsRequest(nil))
	if err == nil || !strings.Contains(err.Error(), "failed to read logs") {
		t.Fatalf("Execute() error = %v", err)
	}
	if !reader.closed {
		t.Error("log stream was not closed after a read error")
	}
}

func TestLogsAction_Execute_KubeletDebugHandlersDisabled(t *testing.T) {
	// The API server's response checker turns the kubelet's 405
	// ("Debug endpoints are disabled.") into this generic error.
	reader := &fakePodLogReader{err: apierrors.NewGenericServerResponse(
		405, "get", schema.GroupResource{Resource: "pods"}, "prometheus-k8s-0",
		"Debug endpoints are disabled.", 0, false)}

	_, err := NewLogsAction().Execute(context.Background(), KubeClients{PodLogs: reader}, logsRequest(nil))
	if err == nil || !strings.Contains(err.Error(), "debugging handlers are disabled") {
		t.Fatalf("Execute() error = %v, want the kubelet debug-handlers explanation", err)
	}
	if !apierrors.IsMethodNotSupported(err) {
		t.Error("the API error must stay wrapped so callers can still check its reason")
	}
}
