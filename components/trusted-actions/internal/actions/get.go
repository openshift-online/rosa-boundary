package actions

import (
	"context"
	"fmt"

	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func init() {
	RegisterActionFactory(NewGetAction)
}

type GetAction struct{}

func NewGetAction() *GetAction { return &GetAction{} }

func (g *GetAction) Name() string      { return "get" }
func (g *GetAction) UsesPodExec() bool { return false }

func (g *GetAction) RequiredRBAC(target ResourceTarget) []backplane.RBACRule {
	if target.Name == "" {
		return []backplane.RBACRule{targetRule(target, "list")}
	}
	return []backplane.RBACRule{targetRule(target, "get")}
}

func (g *GetAction) Execute(ctx context.Context, clients KubeClients, req KubeActionRequest) (*ActionResult, error) {
	rc, err := resourceClient(clients, req.Target)
	if err != nil {
		return nil, err
	}

	if req.Target.Name == "" {
		list, err := rc.List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("failed to list %s in %s: %w", req.Target.Resource, scopeLabel(req.Target.Namespace), err)
		}
		return &ActionResult{
			Resources: resourcesFrom(list.Items...),
			Message:   fmt.Sprintf("listed %d %s in %s", len(list.Items), req.Target.Resource, scopeLabel(req.Target.Namespace)),
		}, nil
	}

	obj, err := rc.Get(ctx, req.Target.Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get %s/%s in %s: %w", req.Target.Resource, req.Target.Name, scopeLabel(req.Target.Namespace), err)
	}
	return &ActionResult{
		Resources: resourcesFrom(*obj),
		Message:   fmt.Sprintf("got %s/%s in %s", req.Target.Resource, req.Target.Name, scopeLabel(req.Target.Namespace)),
	}, nil
}
