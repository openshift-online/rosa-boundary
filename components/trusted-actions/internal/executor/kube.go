package executor

import (
	"context"
	"fmt"
	"slices"

	"github.com/openshift-online/rosa-trusted-actions/internal/actions"
	"github.com/openshift-online/rosa-trusted-actions/internal/authorization"
	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
	"github.com/openshift-online/rosa-trusted-actions/internal/catalog"
	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
)

// KubeScope runs actions against the Kubernetes API of a managed cluster,
// reaching it through a backplane session scoped to the action's RBAC.
type KubeScope struct {
	authorizer authorization.Authorizer
	backplane  backplane.ClientProvider
	catalog    *catalog.Catalog
}

var _ Scope = (*KubeScope)(nil)

func NewKubeScope(authorizer authorization.Authorizer, bp backplane.ClientProvider, actionCatalog *catalog.Catalog) *KubeScope {
	return &KubeScope{
		authorizer: authorizer,
		backplane:  bp,
		catalog:    actionCatalog,
	}
}

func (s *KubeScope) Supports(action actions.Action) bool {
	_, ok := action.(actions.KubeAction)
	return ok
}

// DeriveTarget builds a Kubernetes target from the request. Generic
// get/patch/delete targets come purely from params and are always namespaced,
// so authorization rejects one that names no namespace. Actions with fixed
// scope declare it via optional interfaces:
//
//   - actions.ClusterScopedAction (e.g. describe-nodes): always cluster-scoped,
//     bypassing the namespace allowlist by code, not by caller input.
//   - actions.NamespacedDefaultAction (e.g. list-alerts): falls back to the
//     action's default namespace when none is supplied, so authorization sees
//     the real namespace rather than an empty one.
func (s *KubeScope) DeriveTarget(_ context.Context, req Request) (actions.Target, error) {
	if a, ok := req.Action.(actions.FixedTargetAction); ok {
		return a.FixedTarget(), nil
	}
	params := req.Params
	ns := params["namespace"]
	clusterScoped := false
	if a, ok := req.Action.(actions.ClusterScopedAction); ok && a.IsClusterScoped() {
		// Drop a caller-supplied namespace: a cluster-scoped resource has
		// none, and letting one through would make the namespace allowlist
		// judge a target that does not exist.
		clusterScoped = true
		ns = ""
	} else if a, ok := req.Action.(actions.NamespacedDefaultAction); ok && ns == "" {
		ns = a.DefaultNamespace()
	}
	return actions.ResourceTarget{
		Group:         params["group"],
		Version:       params["version"],
		Resource:      params["resource"],
		Name:          params["name"],
		Namespace:     ns,
		ClusterScoped: clusterScoped,
	}, nil
}

func (s *KubeScope) Authorize(req Request) authorization.Result {
	target, ok := req.Target.(actions.ResourceTarget)
	if !ok {
		return authorization.Result{
			Allowed: false,
			Reason:  fmt.Sprintf("target %T is not a Kubernetes resource target", req.Target),
		}
	}

	fixedSecretRead := false
	if def, ok := s.catalog.Get(req.Action.Name()); ok && def.FixedSecretRead != nil {
		if _, err := fixedSecretReadRBAC(def, req.Action, target); err != nil {
			return authorization.Result{Allowed: false, Reason: err.Error()}
		}
		fixedSecretRead = true
	}
	return s.authorizer.Authorize(authorization.Request{
		Namespace:       target.Namespace,
		ResourceType:    target.Resource,
		ResourceName:    target.Name,
		ClusterScoped:   target.ClusterScoped,
		FixedSecretRead: fixedSecretRead,
	})
}

func fixedSecretReadRBAC(def *catalog.ActionDefinition, action actions.Action, target actions.ResourceTarget) ([]backplane.RBACRule, error) {
	fixed, ok := action.(actions.FixedTargetAction)
	if def.Type != openapi.Read || def.Scope != openapi.KubeApi || !ok ||
		target != *def.FixedSecretRead || target != fixed.FixedTarget() ||
		target.Group != "" || target.Version != "v1" || target.Resource != "secrets" ||
		target.Namespace == "" || target.Name == "" || target.Name == "*" || target.ClusterScoped {
		return nil, fmt.Errorf("action %q does not match its fixed Secret read grant", def.Name)
	}

	rules := fixed.RequiredRBAC(target)
	if len(rules) != 1 || rules[0].Namespace != target.Namespace ||
		!slices.Equal(rules[0].APIGroups, []string{""}) ||
		!slices.Equal(rules[0].Resources, []string{"secrets"}) ||
		!slices.Equal(rules[0].ResourceNames, []string{target.Name}) ||
		!slices.Equal(rules[0].Verbs, []string{"get"}) {
		return nil, fmt.Errorf("action %q must request only get on its fixed Secret", def.Name)
	}
	return rules, nil
}

func (s *KubeScope) Run(ctx context.Context, req Request) (*actions.ActionResult, error) {
	action, ok := req.Action.(actions.KubeAction)
	if !ok {
		return nil, fmt.Errorf("action %q is not a Kubernetes action", req.Action.Name())
	}
	target, ok := req.Target.(actions.ResourceTarget)
	if !ok {
		return nil, fmt.Errorf("target %T is not a Kubernetes resource target", req.Target)
	}

	// Each primitive action gets its own backplane session scoped to exactly the
	// RBAC it needs (least-privilege). Composite actions could merge RBAC rules
	// from all sub-actions and call GetClient once to reuse a single session.
	// (possible design decision for later)
	var rbacRules []backplane.RBACRule
	if def, ok := s.catalog.Get(action.Name()); ok && def.FixedSecretRead != nil {
		var err error
		rbacRules, err = fixedSecretReadRBAC(def, action, target)
		if err != nil {
			return nil, err
		}
	} else {
		rbacRules = action.RequiredRBAC(target)
	}
	client, err := s.backplane.GetClient(ctx, req.ClusterID, req.Action.Name(), rbacRules)
	if err != nil {
		return nil, &Failure{Message: "failed to get cluster client", Cause: err}
	}

	clients := actions.KubeClients{Dynamic: client}

	if action.UsesPodExec() {
		podExec, podErr := s.backplane.GetPodExecutor(ctx, req.ClusterID, req.Action.Name(), rbacRules)
		if podErr != nil {
			return nil, &Failure{Message: "failed to get pod executor", Cause: podErr}
		}
		clients.PodExecutor = podExec
	}

	if logAction, ok := action.(actions.PodLogAction); ok && logAction.UsesPodLogs() {
		logProvider, ok := s.backplane.(backplane.PodLogProvider)
		if !ok {
			return nil, &Failure{Message: "failed to get pod log reader", Cause: fmt.Errorf("client provider %T cannot read pod logs", s.backplane)}
		}
		logs, logErr := logProvider.GetPodLogReader(ctx, req.ClusterID, req.Action.Name(), rbacRules)
		if logErr != nil {
			return nil, &Failure{Message: "failed to get pod log reader", Cause: logErr}
		}
		clients.PodLogs = logs
	}

	output, err := action.Execute(ctx, clients, actions.KubeActionRequest{
		Target:         target,
		ClusterVersion: req.ClusterVersion,
		Params:         req.Params,
	})
	if err != nil {
		return nil, &Failure{Message: "action execution failed", Cause: err}
	}

	return output, nil
}
