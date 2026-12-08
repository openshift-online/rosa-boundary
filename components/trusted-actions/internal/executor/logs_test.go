package executor

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/openshift-online/rosa-trusted-actions/internal/actions"
	"github.com/openshift-online/rosa-trusted-actions/internal/audit"
	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
)

type stubPodLogReader struct{ body string }

func (r *stubPodLogReader) StreamLogs(context.Context, string, string, backplane.PodLogOptions) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(r.body)), nil
}

// fakeLogClientProvider adds PodLogProvider to the shared fake, recording what
// it was asked for so the tests can check the session's scope.
type fakeLogClientProvider struct {
	fakeClientProvider
	reader  backplane.PodLogReader
	logErr  error
	calls   int
	rules   []backplane.RBACRule
	cluster string
}

func (f *fakeLogClientProvider) GetPodLogReader(_ context.Context, clusterID, _ string, rules []backplane.RBACRule) (backplane.PodLogReader, error) {
	f.calls++
	f.cluster, f.rules = clusterID, rules
	if f.logErr != nil {
		return nil, f.logErr
	}
	return f.reader, nil
}

var logsTarget = actions.ResourceTarget{Namespace: "openshift-monitoring", Name: "prometheus-k8s-0"}

func runLogs(t *testing.T, bp backplane.ClientProvider, namespaces []string, target actions.ResourceTarget) (*Result, *audit.MockLogger) {
	t.Helper()
	exec, auditor := newTestExecutor(namespaces, nil, bp)
	result := exec.Execute(context.Background(), Request{
		CallerID:  "test-user",
		ClusterID: "cluster-123",
		Action:    actions.NewLogsAction(),
		Target:    target,
	})
	return result, auditor
}

func TestKubeScope_Logs_HappyPath(t *testing.T) {
	bp := &fakeLogClientProvider{
		fakeClientProvider: fakeClientProvider{client: newFakeClient()},
		reader:             &stubPodLogReader{body: "ready\n"},
	}
	result, auditor := runLogs(t, bp, []string{"openshift-monitoring"}, logsTarget)

	if !result.Allowed || result.Error != nil {
		t.Fatalf("result = allowed %v, error %v; want allowed with no error", result.Allowed, result.Error)
	}
	if bp.calls != 1 || bp.cluster != "cluster-123" {
		t.Errorf("GetPodLogReader calls = %d for cluster %q, want 1 for cluster-123", bp.calls, bp.cluster)
	}
	if len(bp.rules) != 1 || bp.rules[0].Resources[0] != "pods/log" || bp.rules[0].ResourceNames[0] != "prometheus-k8s-0" {
		t.Errorf("session RBAC = %+v, want get pods/log on prometheus-k8s-0 only", bp.rules)
	}
	lines, _ := result.Output.Resources[0]["lines"].([]string)
	if len(lines) != 1 || lines[0] != "ready" {
		t.Errorf("lines = %v, want [ready]", result.Output.Resources[0]["lines"])
	}
	if len(auditor.Records) != 1 || auditor.Records[0].Outcome != audit.OutcomeSuccess {
		t.Errorf("audit = %+v, want one success record", auditor.Records)
	}
}

func TestKubeScope_Logs_DeniedNamespaceNeverOpensASession(t *testing.T) {
	bp := &fakeLogClientProvider{
		fakeClientProvider: fakeClientProvider{client: newFakeClient()},
		reader:             &stubPodLogReader{},
	}
	result, auditor := runLogs(t, bp, []string{"openshift-logging"}, logsTarget)

	if result.Allowed {
		t.Fatal("expected the request to be denied")
	}
	if bp.calls != 0 {
		t.Errorf("GetPodLogReader called %d times for a denied request", bp.calls)
	}
	if len(auditor.Records) != 1 || auditor.Records[0].Decision == audit.DecisionAllowed {
		t.Errorf("audit = %+v, want one denied record", auditor.Records)
	}
}

func TestKubeScope_Logs_ProviderWithoutLogSupport(t *testing.T) {
	bp := &fakeClientProvider{client: newFakeClient()}
	result, auditor := runLogs(t, bp, []string{"openshift-monitoring"}, logsTarget)

	if result.Error == nil || !strings.Contains(result.Error.Error(), "cannot read pod logs") {
		t.Fatalf("error = %v, want a failure naming the missing capability", result.Error)
	}
	if len(auditor.Records) != 1 || auditor.Records[0].Outcome != audit.OutcomeFailure {
		t.Errorf("audit = %+v, want one failure record", auditor.Records)
	}
}

func TestKubeScope_Logs_ReaderError(t *testing.T) {
	bp := &fakeLogClientProvider{
		fakeClientProvider: fakeClientProvider{client: newFakeClient()},
		logErr:             errors.New("backplane refused"),
	}
	result, _ := runLogs(t, bp, []string{"openshift-monitoring"}, logsTarget)

	if result.Error == nil || !strings.Contains(result.Error.Error(), "failed to get pod log reader") {
		t.Fatalf("error = %v, want a pod log reader failure", result.Error)
	}
}

// Actions that do not ask for pod logs must not open the extra session.
func TestKubeScope_NonLogActionDoesNotGetLogReader(t *testing.T) {
	bp := &fakeLogClientProvider{
		fakeClientProvider: fakeClientProvider{client: newFakeClient(newConfigMap("openshift-monitoring", "cluster-config"))},
		reader:             &stubPodLogReader{},
	}
	exec, _ := newTestExecutor([]string{"openshift-monitoring"}, nil, bp)
	result := exec.Execute(context.Background(), Request{
		CallerID:  "test-user",
		ClusterID: "cluster-123",
		Action:    actions.NewGetAction(),
		Target:    testTarget,
	})
	if result.Error != nil {
		t.Fatalf("unexpected error: %v", result.Error)
	}
	if bp.calls != 0 {
		t.Errorf("GetPodLogReader called %d times for the get action", bp.calls)
	}
}
