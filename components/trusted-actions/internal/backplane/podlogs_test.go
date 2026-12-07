package backplane

import (
	"context"
	"io"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func int64Ptr(v int64) *int64 { return &v }

func TestPodLogReader_StreamLogs(t *testing.T) {
	clientset := fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "openshift-monitoring", Name: "prometheus-k8s-0"},
	})
	reader := newPodLogReader(clientset)

	stream, err := reader.StreamLogs(context.Background(), "openshift-monitoring", "prometheus-k8s-0", PodLogOptions{
		Container:    "prometheus",
		TailLines:    int64Ptr(100),
		SinceSeconds: int64Ptr(60),
		Previous:     true,
		LimitBytes:   int64Ptr(4096),
	})
	if err != nil {
		t.Fatalf("StreamLogs() error = %v", err)
	}
	defer stream.Close()

	body, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("reading stream: %v", err)
	}
	// The fake clientset always answers a log request with this body.
	if string(body) != "fake logs" {
		t.Errorf("body = %q, want %q", body, "fake logs")
	}

	got := recordedLogOptions(t, clientset.Actions())
	if got.Container != "prometheus" || !got.Previous || got.Follow {
		t.Errorf("options = %+v, want container=prometheus previous=true follow=false", got)
	}
	if !int64PtrEquals(got.TailLines, 100) || !int64PtrEquals(got.SinceSeconds, 60) || !int64PtrEquals(got.LimitBytes, 4096) {
		t.Errorf("tail/since/limit = %v/%v/%v, want 100/60/4096", got.TailLines, got.SinceSeconds, got.LimitBytes)
	}
}

func int64PtrEquals(p *int64, want int64) bool { return p != nil && *p == want }

// recordedLogOptions returns the PodLogOptions of the pods/log request the
// fake clientset recorded, failing the test if there is none.
func recordedLogOptions(t *testing.T, recorded []k8stesting.Action) *corev1.PodLogOptions {
	t.Helper()
	for _, action := range recorded {
		if action.GetSubresource() != "log" {
			continue
		}
		if action.GetNamespace() != "openshift-monitoring" {
			t.Errorf("namespace = %q, want openshift-monitoring", action.GetNamespace())
		}
		generic, ok := action.(k8stesting.GenericAction)
		if !ok {
			t.Fatalf("log action is %T, want a GenericAction", action)
		}
		if opts, ok := generic.GetValue().(*corev1.PodLogOptions); ok {
			return opts
		}
	}
	t.Fatal("no pods/log request recorded with PodLogOptions")
	return nil
}
