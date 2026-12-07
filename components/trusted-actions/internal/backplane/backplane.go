package backplane

import (
	"context"
	"io"

	"k8s.io/client-go/dynamic"
)

type RBACRule struct {
	Namespace     string   `json:"namespace,omitempty"`
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	ResourceNames []string `json:"resourceNames,omitempty"`
	Verbs         []string `json:"verbs"`
}

type PodExecutor interface {
	Exec(ctx context.Context, namespace, pod, container string, command []string) ([]byte, error)
}

type ClientProvider interface {
	GetClient(ctx context.Context, clusterID, actionName string, rbacRules []RBACRule) (dynamic.Interface, error)
	GetPodExecutor(ctx context.Context, clusterID, actionName string, rbacRules []RBACRule) (PodExecutor, error)
}

// PodLogOptions is the subset of corev1.PodLogOptions a Trusted Action may
// set. It is deliberately narrower than the upstream type: there is no Follow,
// because an action is a single bounded fetch, never a live stream.
type PodLogOptions struct {
	Container    string
	TailLines    *int64
	SinceSeconds *int64
	Previous     bool
	// LimitBytes caps what the kubelet sends. It truncates the end of the
	// window, so callers that want the newest lines should set it well above
	// what they intend to keep and trim on their side.
	LimitBytes *int64
}

// PodLogReader streams a container's logs through the pods/log subresource.
// The caller must close the returned stream.
type PodLogReader interface {
	StreamLogs(ctx context.Context, namespace, pod string, opts PodLogOptions) (io.ReadCloser, error)
}

// PodLogProvider is implemented by client providers that can hand out a
// PodLogReader. It is kept separate from ClientProvider so that providers and
// test fakes that never serve the logs action do not have to implement it; the
// Kube scope type-asserts for it only when an action asks for pod logs.
type PodLogProvider interface {
	GetPodLogReader(ctx context.Context, clusterID, actionName string, rbacRules []RBACRule) (PodLogReader, error)
}
