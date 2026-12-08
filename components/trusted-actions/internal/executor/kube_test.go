package executor

import (
	"context"
	"io"
	"testing"

	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/actions"
	"github.com/openshift-online/rosa-trusted-actions/internal/authorization"
	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
)

// bareKubeAction is a KubeAction with none of the optional scope interfaces,
// standing in for the generic get/patch/delete actions whose target is shaped
// only by params.
type bareKubeAction struct{}

func (bareKubeAction) Name() string                                             { return "bare" }
func (bareKubeAction) RequiredRBAC(actions.ResourceTarget) []backplane.RBACRule { return nil }
func (bareKubeAction) UsesPodExec() bool                                        { return false }
func (bareKubeAction) Execute(context.Context, actions.KubeClients, actions.KubeActionRequest) (*actions.ActionResult, error) {
	return nil, nil
}

func TestKubeScope_DeriveTarget(t *testing.T) {
	tests := []struct {
		name   string
		action actions.Action
		params map[string]string
		want   actions.ResourceTarget
	}{
		{
			name:   "generic action takes every field from params",
			action: bareKubeAction{},
			params: map[string]string{
				"group": "apps", "version": "v1", "resource": "deployments",
				"namespace": "openshift-monitoring", "name": "prometheus",
			},
			want: actions.ResourceTarget{
				Group: "apps", Version: "v1", Resource: "deployments",
				Namespace: "openshift-monitoring", Name: "prometheus",
			},
		},
		{
			name:   "generic action without a namespace stays namespaced and empty",
			action: bareKubeAction{},
			params: map[string]string{"version": "v1", "resource": "pods", "name": "foo"},
			want:   actions.ResourceTarget{Version: "v1", Resource: "pods", Name: "foo"},
		},
		{
			name:   "describe-nodes is cluster-scoped",
			action: actions.NewDescribeNodesAction(),
			params: map[string]string{"name": "ip-10-0-1-2"},
			want:   actions.ResourceTarget{Name: "ip-10-0-1-2", ClusterScoped: true},
		},
		{
			name:   "cluster-scoped action ignores a caller-supplied namespace",
			action: actions.NewDescribeNodesAction(),
			params: map[string]string{"namespace": "kube-system"},
			want:   actions.ResourceTarget{ClusterScoped: true},
		},
		{
			name:   "list-alerts falls back to the monitoring namespace",
			action: actions.NewListAlertsAction(),
			params: map[string]string{"severity": "critical"},
			want:   actions.ResourceTarget{Namespace: "openshift-monitoring"},
		},
		{
			name:   "list-alerts keeps an explicit namespace",
			action: actions.NewListAlertsAction(),
			params: map[string]string{"namespace": "customer-monitoring"},
			want:   actions.ResourceTarget{Namespace: "customer-monitoring"},
		},
		{
			name:   "get-pull-secret-email uses its fixed secret target, not caller params",
			action: actions.NewGetPullSecretEmailAction(),
			params: map[string]string{
				"group": "apps", "version": "v1", "resource": "pods",
				"namespace": "openshift-monitoring", "name": "prometheus-k8s",
			},
			want: actions.ResourceTarget{
				Version: "v1", Resource: "secrets",
				Namespace: "openshift-config", Name: "pull-secret",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope := NewKubeScope(nil, nil)
			target, err := scope.DeriveTarget(context.Background(), Request{Action: tt.action, Params: tt.params})
			if err != nil {
				t.Fatalf("DeriveTarget() error = %v", err)
			}
			got, ok := target.(actions.ResourceTarget)
			if !ok {
				t.Fatalf("DeriveTarget() returned %T, want actions.ResourceTarget", target)
			}
			if got != tt.want {
				t.Errorf("DeriveTarget() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestKubeScope_DeriveTarget_Authorization pins the behavior the derived
// target exists for: authorization must judge the action's real target, not
// an empty namespace and not a caller-supplied one.
func TestKubeScope_DeriveTarget_Authorization(t *testing.T) {
	logger := logrus.New()
	logger.SetOutput(io.Discard)

	tests := []struct {
		name        string
		action      actions.Action
		params      map[string]string
		namespaces  []string
		secrets     []string
		wantAllowed bool
	}{
		{
			name:        "generic action without a namespace is denied",
			action:      bareKubeAction{},
			params:      map[string]string{"resource": "pods", "name": "foo"},
			namespaces:  []string{"openshift-monitoring"},
			wantAllowed: false,
		},
		{
			name:        "describe-nodes needs no namespace",
			action:      actions.NewDescribeNodesAction(),
			namespaces:  []string{"openshift-monitoring"},
			wantAllowed: true,
		},
		{
			name:        "describe-nodes ignores a namespace outside the allowlist",
			action:      actions.NewDescribeNodesAction(),
			params:      map[string]string{"namespace": "kube-system"},
			namespaces:  []string{"openshift-monitoring"},
			wantAllowed: true,
		},
		{
			name:        "list-alerts is judged in its default namespace",
			action:      actions.NewListAlertsAction(),
			namespaces:  []string{"openshift-monitoring"},
			wantAllowed: true,
		},
		{
			name:        "list-alerts still enforces the allowlist for a caller namespace",
			action:      actions.NewListAlertsAction(),
			params:      map[string]string{"namespace": "kube-system"},
			namespaces:  []string{"openshift-monitoring"},
			wantAllowed: false,
		},
		{
			name:   "get-pull-secret-email checks the fixed secret regardless of caller params",
			action: actions.NewGetPullSecretEmailAction(),
			params: map[string]string{
				"resource": "pods", "namespace": "kube-system", "name": "prometheus-k8s",
			},
			namespaces:  []string{"openshift-config"},
			secrets:     []string{"openshift-config/pull-secret"},
			wantAllowed: true,
		},
		{
			name:        "get-pull-secret-email is denied when the fixed secret is not allowlisted",
			action:      actions.NewGetPullSecretEmailAction(),
			namespaces:  []string{"openshift-config"},
			wantAllowed: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope := NewKubeScope(authorization.New(logger, tt.namespaces, tt.secrets), nil)
			req := Request{Action: tt.action, Params: tt.params}
			target, err := scope.DeriveTarget(context.Background(), req)
			if err != nil {
				t.Fatalf("DeriveTarget() error = %v", err)
			}
			req.Target = target

			got := scope.Authorize(req)
			if got.Allowed != tt.wantAllowed {
				t.Errorf("Authorize() allowed = %v (%s), want %v",
					got.Allowed, got.Reason, tt.wantAllowed)
			}
		})
	}
}
