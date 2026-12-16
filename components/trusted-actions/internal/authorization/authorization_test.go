package authorization

import (
	"testing"

	"github.com/sirupsen/logrus"
)

func newTestAuthorizer(namespaces, readSecrets []string) Authorizer {
	return New(logrus.New(), namespaces, readSecrets, nil)
}

func TestAuthorize_AllowedNamespace(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-monitoring", "openshift-logging"}, nil)

	result := authz.Authorize(Request{
		Namespace:    "openshift-monitoring",
		ResourceType: "configmaps",
		ResourceName: "cluster-config",
	})

	if !result.Allowed {
		t.Errorf("expected allowed, got denied: %s", result.Reason)
	}
}

func TestAuthorize_DeniedNamespace(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-monitoring"}, nil)

	result := authz.Authorize(Request{
		Namespace:    "customer-namespace",
		ResourceType: "pods",
		ResourceName: "my-pod",
	})

	if result.Allowed {
		t.Error("expected denied for customer namespace, got allowed")
	}
	if result.Reason == "" {
		t.Error("expected denial reason, got empty string")
	}
}

func TestAuthorize_ClusterScoped(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-monitoring"}, nil)

	result := authz.Authorize(Request{
		Namespace:     "",
		ResourceType:  "namespaces",
		ResourceName:  "kube-system",
		ClusterScoped: true,
	})

	if !result.Allowed {
		t.Errorf("expected cluster-scoped request to be allowed, got denied: %s", result.Reason)
	}
}

func TestAuthorize_EmptyNamespace_NamespacedResource(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-monitoring"}, nil)

	result := authz.Authorize(Request{
		Namespace:    "",
		ResourceType: "configmaps",
		ResourceName: "cluster-config",
	})

	if result.Allowed {
		t.Error("expected denied for namespaced resource with empty namespace, got allowed")
	}
}

func TestAuthorize_SecretDeniedByDefault(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-monitoring"}, nil)

	result := authz.Authorize(secretRequest("openshift-monitoring", "alertmanager-config", "get"))
	if result.Allowed {
		t.Error("expected secrets to be denied by default, got allowed")
	}
}

func TestAuthorize_SecretAllowed(t *testing.T) {
	authz := newTestAuthorizer(
		[]string{"openshift-monitoring"},
		[]string{"openshift-monitoring/alertmanager-config"},
	)

	result := authz.Authorize(secretRequest("openshift-monitoring", "alertmanager-config", "get"))

	if !result.Allowed {
		t.Errorf("expected secret in allowlist to be allowed, got denied: %s", result.Reason)
	}
}

func TestAuthorize_SecretInWrongNamespace(t *testing.T) {
	authz := newTestAuthorizer(
		[]string{"openshift-monitoring", "openshift-logging"},
		[]string{"openshift-monitoring/alertmanager-config"},
	)

	result := authz.Authorize(secretRequest("openshift-logging", "alertmanager-config", "get"))

	if result.Allowed {
		t.Error("expected secret in wrong namespace to be denied, got allowed")
	}
}

func TestAuthorize_ListSecretsDenied(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-monitoring"}, nil)

	result := authz.Authorize(secretRequest("openshift-monitoring", "", "list"))
	if result.Allowed {
		t.Error("expected listing secrets to be denied, got allowed")
	}
}

// TestAuthorize_EmptyAllowlists verifies the permissive-mode contract:
// when ROSA_TA_ALLOWED_NAMESPACES is not configured (empty slice) the
// authorizer allows all requests so that local-dev / CI environments work
// without a namespace allowlist. Production deployments MUST set the env var
// to enforce access restrictions.
func TestAuthorize_EmptyAllowlists(t *testing.T) {
	authz := newTestAuthorizer(nil, nil)

	result := authz.Authorize(Request{
		Namespace:    "openshift-monitoring",
		ResourceType: "pods",
		ResourceName: "my-pod",
	})

	if !result.Allowed {
		t.Errorf("expected permissive allow with empty allowlists, got denied: %s", result.Reason)
	}
	if result.Reason == "" {
		t.Error("expected a reason string even in permissive mode")
	}
}

func TestAuthorize_ClusterScoped_EmptyAllowlists(t *testing.T) {
	authz := newTestAuthorizer(nil, nil)

	result := authz.Authorize(Request{
		Namespace:     "",
		ResourceType:  "nodes",
		ResourceName:  "node-1",
		ClusterScoped: true,
	})

	if !result.Allowed {
		t.Errorf("expected cluster-scoped request allowed even with empty allowlists, got denied: %s", result.Reason)
	}
}

func TestAuthorize_ClusterScoped_SecretsBlocked(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-monitoring"}, []string{"openshift-monitoring/my-secret"})

	result := authz.Authorize(Request{
		Namespace:     "",
		ResourceType:  "secrets",
		ResourceName:  "my-secret",
		ClusterScoped: true,
	})

	if result.Allowed {
		t.Error("expected cluster-scoped secret request to be denied, got allowed")
	}
}

func TestAuthorize_NonSecretInAllowedNamespace(t *testing.T) {
	authz := newTestAuthorizer([]string{"openshift-logging"}, nil)

	tests := []struct {
		name         string
		resourceType string
	}{
		{"pods", "pods"},
		{"configmaps", "configmaps"},
		{"deployments", "deployments"},
		{"services", "services"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := authz.Authorize(Request{
				Namespace:    "openshift-logging",
				ResourceType: tt.resourceType,
				ResourceName: "test-resource",
			})
			if !result.Allowed {
				t.Errorf("expected %s to be allowed, got denied: %s", tt.resourceType, result.Reason)
			}
		})
	}
}

func secretRequest(namespace, name string, verbs ...string) Request {
	return Request{
		Namespace:    namespace,
		ResourceType: "secrets",
		ResourceName: name,
		SecretAccesses: []SecretAccess{{
			Namespace:     namespace,
			ResourceNames: []string{name},
			Verbs:         verbs,
		}},
	}
}

func TestAuthorize_SecretPermissionsByVerb(t *testing.T) {
	const key = "openshift-monitoring/alertmanager-config"
	tests := []struct {
		name         string
		readSecrets  []string
		writeSecrets []string
		verbs        []string
		wantAllowed  bool
	}{
		{name: "read grant permits get", readSecrets: []string{key}, verbs: []string{"get"}, wantAllowed: true},
		{name: "read grant permits list", readSecrets: []string{key}, verbs: []string{"list"}, wantAllowed: true},
		{name: "read grant permits watch", readSecrets: []string{key}, verbs: []string{"watch"}, wantAllowed: true},
		{name: "read grant does not permit patch", readSecrets: []string{key}, verbs: []string{"patch"}},
		{name: "write grant does not permit create", writeSecrets: []string{key}, verbs: []string{"create"}},
		{name: "write grant permits update", writeSecrets: []string{key}, verbs: []string{"update"}, wantAllowed: true},
		{name: "write grant permits patch", writeSecrets: []string{key}, verbs: []string{"patch"}, wantAllowed: true},
		{name: "write grant permits delete", writeSecrets: []string{key}, verbs: []string{"delete"}, wantAllowed: true},
		{name: "write grant does not permit deletecollection", writeSecrets: []string{key}, verbs: []string{"deletecollection"}},
		{name: "write grant does not permit get", writeSecrets: []string{key}, verbs: []string{"get"}},
		{name: "unknown verbs are denied", readSecrets: []string{key}, writeSecrets: []string{key}, verbs: []string{"bind"}},
		{name: "wildcard verb is denied with read permission only", readSecrets: []string{key}, verbs: []string{"*"}},
		{name: "wildcard verb is denied even with both grants", readSecrets: []string{key}, writeSecrets: []string{key}, verbs: []string{"*"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authz := New(logrus.New(), []string{"openshift-monitoring"}, tt.readSecrets, tt.writeSecrets)
			result := authz.Authorize(secretRequest("openshift-monitoring", "alertmanager-config", tt.verbs...))
			if result.Allowed != tt.wantAllowed {
				t.Errorf("Authorize() allowed = %v (%s), want %v", result.Allowed, result.Reason, tt.wantAllowed)
			}
		})
	}
}

func TestAuthorize_SecretPolicyAppliesWithoutNamespaceAllowlist(t *testing.T) {
	const key = "openshift-config/pull-secret"
	authz := New(logrus.New(), nil, []string{key}, nil)

	result := authz.Authorize(secretRequest("openshift-config", "pull-secret", "get"))
	if !result.Allowed {
		t.Fatalf("expected exact Secret read to be allowed without a namespace list: %s", result.Reason)
	}

	authz = New(logrus.New(), nil, nil, nil)
	result = authz.Authorize(secretRequest("openshift-config", "pull-secret", "get"))
	if result.Allowed {
		t.Error("expected Secret policy to deny when no read grant is configured")
	}
}

func TestAuthorize_CustomResourceNamedSecretsIsNotCoreSecret(t *testing.T) {
	authz := New(logrus.New(), []string{"openshift-monitoring"}, nil, nil)

	result := authz.Authorize(Request{
		Namespace:    "openshift-monitoring",
		APIGroup:     "example.com",
		ResourceType: "secrets",
		ResourceName: "custom-resource",
	})
	if !result.Allowed {
		t.Errorf("expected non-core resource named secrets to use namespace policy only, got denied: %s", result.Reason)
	}
}

func TestAuthorize_SecretWildcardNameDenied(t *testing.T) {
	authz := New(logrus.New(), []string{"openshift-monitoring"}, []string{"openshift-monitoring/alertmanager-config"}, nil)

	result := authz.Authorize(Request{
		Namespace:    "openshift-monitoring",
		ResourceType: "secrets",
		ResourceName: "alertmanager-config",
		SecretAccesses: []SecretAccess{{
			Namespace:     "openshift-monitoring",
			ResourceNames: []string{"*"},
			Verbs:         []string{"get"},
		}},
	})
	if result.Allowed {
		t.Error("expected wildcard Secret RBAC to be denied even with a matching read grant")
	}
}

func TestAuthorize_SecretTargetMustMatchRequiredRBAC(t *testing.T) {
	authz := New(
		logrus.New(),
		[]string{"openshift-monitoring"},
		[]string{"openshift-monitoring/alertmanager-config"},
		nil,
	)

	result := authz.Authorize(Request{
		Namespace:    "openshift-monitoring",
		ResourceType: "secrets",
		ResourceName: "pull-secret",
		SecretAccesses: []SecretAccess{{
			Namespace:     "openshift-monitoring",
			ResourceNames: []string{"alertmanager-config"},
			Verbs:         []string{"get"},
		}},
	})
	if result.Allowed {
		t.Error("expected a Secret target outside RequiredRBAC to be denied")
	}
}
