package actions

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
)

type RolloutRestartAction struct{}

func init()                                     { RegisterActionFactory(func() *RolloutRestartAction { return &RolloutRestartAction{} }) }
func (*RolloutRestartAction) Name() string      { return "rollout-restart" }
func (*RolloutRestartAction) UsesPodExec() bool { return false }

func restartTarget(t ResourceTarget) (schema.GroupVersionResource, error) {
	if t.ClusterScoped || len(validation.IsDNS1123Label(t.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(t.Name)) != 0 {
		return schema.GroupVersionResource{}, fmt.Errorf("rollout-restart requires a valid namespace and workload name")
	}
	switch t.Resource {
	case "":
		t.Resource = "deployments"
	case "deployments", "daemonsets", "statefulsets":
	default:
		return schema.GroupVersionResource{}, fmt.Errorf("resource must be deployments, daemonsets or statefulsets")
	}
	return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: t.Resource}, nil
}

func (*RolloutRestartAction) RequiredRBAC(t ResourceTarget) []backplane.RBACRule {
	gvr, err := restartTarget(t)
	if err != nil {
		return nil
	}
	return []backplane.RBACRule{{Namespace: t.Namespace, APIGroups: []string{gvr.Group}, Resources: []string{gvr.Resource}, ResourceNames: []string{t.Name}, Verbs: []string{"patch"}}}
}

func (*RolloutRestartAction) Execute(ctx context.Context, clients KubeClients, req KubeActionRequest) (*ActionResult, error) {
	t := req.Target
	gvr, err := restartTarget(t)
	if err != nil {
		return nil, err
	}
	restartedAt := time.Now().UTC().Format(time.RFC3339Nano)
	patch := fmt.Sprintf(`{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"%s"}}}}}`, restartedAt)
	_, err = clients.Dynamic.Resource(gvr).Namespace(t.Namespace).Patch(ctx, t.Name, types.MergePatchType, []byte(patch), metav1.PatchOptions{})
	if err != nil {
		return nil, fmt.Errorf("request rollout restart: %w", err)
	}
	return &ActionResult{Message: fmt.Sprintf("Restart requested (restartedAt=%s). Check status: rta action run get --cluster <same-cluster> -l <audit-reference> --param group=apps --param version=v1 --param resource=%s --param namespace=%s --param name=%s", restartedAt, gvr.Resource, t.Namespace, t.Name)}, nil
}
