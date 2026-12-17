package actions

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
)

func init() {
	RegisterActionFactory(NewDeleteAction)
}

type DeleteAction struct{}

func NewDeleteAction() *DeleteAction { return &DeleteAction{} }

func (d *DeleteAction) Name() string      { return "delete" }
func (d *DeleteAction) UsesPodExec() bool { return false }

func (d *DeleteAction) RequiredRBAC(target ResourceTarget) []backplane.RBACRule {
	return []backplane.RBACRule{targetRule(target, "delete")}
}

func (d *DeleteAction) Execute(ctx context.Context, clients KubeClients, req KubeActionRequest) (*ActionResult, error) {
	if req.Target.Name == "" {
		return nil, fmt.Errorf("delete action requires a resource name")
	}

	rc, err := resourceClient(clients, req.Target)
	if err != nil {
		return nil, err
	}

	err = rc.Delete(ctx, req.Target.Name, metav1.DeleteOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to delete %s/%s in %s: %w", req.Target.Resource, req.Target.Name, scopeLabel(req.Target.Namespace), err)
	}

	return &ActionResult{
		Message: fmt.Sprintf("deleted %s/%s in %s", req.Target.Resource, req.Target.Name, scopeLabel(req.Target.Namespace)),
	}, nil
}
