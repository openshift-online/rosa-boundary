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
		name         string
		action       actions.Action
		params       map[string]string
		namespaces   []string
		readSecrets  []string
		writeSecrets []string
		wantAllowed  bool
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
			readSecrets: []string{"openshift-config/pull-secret"},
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
			scope := NewKubeScope(authorization.New(logger, tt.namespaces, tt.readSecrets, tt.writeSecrets), nil)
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

type secretAccessKubeAction struct{}

func (secretAccessKubeAction) Name() string { return "secret-access" }
func (secretAccessKubeAction) UsesPodExec() bool {
	return false
}
func (secretAccessKubeAction) RequiredRBAC(actions.ResourceTarget) []backplane.RBACRule {
	return []backplane.RBACRule{{
		Namespace:     "openshift-config",
		APIGroups:     []string{""},
		Resources:     []string{"secrets"},
		ResourceNames: []string{"pull-secret"},
		Verbs:         []string{"get"},
	}}
}
func (secretAccessKubeAction) Execute(context.Context, actions.KubeClients, actions.KubeActionRequest) (*actions.ActionResult, error) {
	return nil, nil
}

func TestKubeScope_AuthorizeSecretPermissions(t *testing.T) {
	const key = "openshift-config/pull-secret"
	tests := []struct {
		name         string
		action       actions.Action
		params       map[string]string
		namespaces   []string
		readSecrets  []string
		writeSecrets []string
		wantAllowed  bool
	}{
		{
			name:   "generic get can read the full Secret with read permission",
			action: actions.NewGetAction(),
			params: map[string]string{
				"resource": "secrets", "namespace": "openshift-config", "name": "pull-secret",
			},
			namespaces:  []string{"openshift-config"},
			readSecrets: []string{key},
			wantAllowed: true,
		},
		{
			name:   "read permission does not authorize patch",
			action: actions.NewPatchAction(),
			params: map[string]string{
				"resource": "secrets", "namespace": "openshift-config", "name": "pull-secret",
			},
			namespaces:  []string{"openshift-config"},
			readSecrets: []string{key},
		},
		{
			name:   "write permission authorizes patch",
			action: actions.NewPatchAction(),
			params: map[string]string{
				"resource": "secrets", "namespace": "openshift-config", "name": "pull-secret",
			},
			namespaces:   []string{"openshift-config"},
			writeSecrets: []string{key},
			wantAllowed:  true,
		},
		{
			name:   "write permission authorizes delete",
			action: actions.NewDeleteAction(),
			params: map[string]string{
				"resource": "secrets", "namespace": "openshift-config", "name": "pull-secret",
			},
			namespaces:   []string{"openshift-config"},
			writeSecrets: []string{key},
			wantAllowed:  true,
		},
		{
			name:   "write permission does not authorize get",
			action: actions.NewGetAction(),
			params: map[string]string{
				"resource": "secrets", "namespace": "openshift-config", "name": "pull-secret",
			},
			namespaces:   []string{"openshift-config"},
			writeSecrets: []string{key},
		},
		{
			name:   "generic Secret list is denied without exact RBAC resource names",
			action: actions.NewGetAction(),
			params: map[string]string{
				"resource": "secrets", "namespace": "openshift-config",
			},
			namespaces:  []string{"openshift-config"},
			readSecrets: []string{key},
		},
		{
			name:   "read permission still applies without a namespace allowlist",
			action: actions.NewGetAction(),
			params: map[string]string{
				"resource": "secrets", "namespace": "openshift-config", "name": "pull-secret",
			},
			readSecrets: []string{key},
			wantAllowed: true,
		},
		{
			name:   "secret RBAC outside the action target requires a read permission",
			action: secretAccessKubeAction{},
			params: map[string]string{
				"resource": "configmaps", "namespace": "openshift-monitoring", "name": "cluster-config",
			},
			namespaces:  []string{"openshift-config", "openshift-monitoring"},
			readSecrets: []string{key},
			wantAllowed: true,
		},
		{
			name:   "secret RBAC outside the action target is checked",
			action: secretAccessKubeAction{},
			params: map[string]string{
				"resource": "configmaps", "namespace": "openshift-monitoring", "name": "cluster-config",
			},
			namespaces: []string{"openshift-config", "openshift-monitoring"},
		},
		{
			name:   "secret RBAC still respects the namespace allowlist",
			action: secretAccessKubeAction{},
			params: map[string]string{
				"resource": "configmaps", "namespace": "openshift-monitoring", "name": "cluster-config",
			},
			namespaces:  []string{"openshift-monitoring"},
			readSecrets: []string{key},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := logrus.New()
			logger.SetOutput(io.Discard)
			authz := authorization.New(logger, tt.namespaces, tt.readSecrets, tt.writeSecrets)
			scope := NewKubeScope(authz, nil)
			req := Request{Action: tt.action, Params: tt.params}
			target, err := scope.DeriveTarget(context.Background(), req)
			if err != nil {
				t.Fatalf("DeriveTarget() error = %v", err)
			}
			req.Target = target

			got := scope.Authorize(req)
			if got.Allowed != tt.wantAllowed {
				t.Errorf("Authorize() allowed = %v (%s), want %v", got.Allowed, got.Reason, tt.wantAllowed)
			}
		})
	}
}

type wildcardSecretRBACAction struct{}

func (wildcardSecretRBACAction) Name() string { return "wildcard-secret-rbac" }
func (wildcardSecretRBACAction) UsesPodExec() bool {
	return false
}
func (wildcardSecretRBACAction) RequiredRBAC(target actions.ResourceTarget) []backplane.RBACRule {
	return []backplane.RBACRule{{
		Namespace:     target.Namespace,
		APIGroups:     []string{"*"},
		Resources:     []string{"*"},
		ResourceNames: []string{target.Name},
		Verbs:         []string{"get"},
	}}
}
func (wildcardSecretRBACAction) Execute(context.Context, actions.KubeClients, actions.KubeActionRequest) (*actions.ActionResult, error) {
	return nil, nil
}

func TestKubeScope_AuthorizeWildcardRBACThatIncludesSecrets(t *testing.T) {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	scope := NewKubeScope(authorization.New(logger, []string{"openshift-config"}, nil, nil), nil)
	req := Request{
		Action: wildcardSecretRBACAction{},
		Params: map[string]string{
			"resource": "configmaps", "namespace": "openshift-config", "name": "pull-secret",
		},
	}
	target, err := scope.DeriveTarget(context.Background(), req)
	if err != nil {
		t.Fatalf("DeriveTarget() error = %v", err)
	}
	req.Target = target

	got := scope.Authorize(req)
	if got.Allowed {
		t.Fatal("expected a wildcard rule that includes Secrets to require Secret read permission")
	}
}
