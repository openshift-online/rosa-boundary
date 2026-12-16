package authorization

import "github.com/sirupsen/logrus"

type Result struct {
	Allowed bool
	Reason  string
}

type Request struct {
	Namespace      string
	APIGroup       string
	ResourceType   string
	ResourceName   string
	ClusterScoped  bool
	SecretAccesses []SecretAccess
}

// SecretAccess is a Secret-bearing rule declared by a Kubernetes action.
type SecretAccess struct {
	Namespace     string
	ResourceNames []string
	Verbs         []string
}

type Authorizer interface {
	Authorize(req Request) Result
}

type authorizer struct {
	logger            *logrus.Logger
	allowedNamespaces map[string]bool
	readSecrets       map[string]bool
	writeSecrets      map[string]bool
}

var _ Authorizer = (*authorizer)(nil)

func New(logger *logrus.Logger, allowedNamespaces, readSecrets, writeSecrets []string) Authorizer {
	nsSet := make(map[string]bool, len(allowedNamespaces))
	for _, ns := range allowedNamespaces {
		nsSet[ns] = true
	}
	readSet := make(map[string]bool, len(readSecrets))
	for _, secret := range readSecrets {
		readSet[secret] = true
	}
	writeSet := make(map[string]bool, len(writeSecrets))
	for _, secret := range writeSecrets {
		writeSet[secret] = true
	}
	return &authorizer{
		logger:            logger,
		allowedNamespaces: nsSet,
		readSecrets:       readSet,
		writeSecrets:      writeSet,
	}
}

func (a *authorizer) Authorize(req Request) Result {
	if len(a.allowedNamespaces) == 0 {
		a.logger.Debug("no namespace allowlist configured — skipping namespace restrictions")
	} else {
		if req.Namespace == "" && !req.ClusterScoped {
			return Result{Allowed: false, Reason: "namespace is required for namespaced resources"}
		}
		if req.Namespace != "" && !a.allowedNamespaces[req.Namespace] {
			a.logger.WithField("namespace", req.Namespace).Debug("namespace not in allowlist")
			return Result{Allowed: false, Reason: "namespace not in allowlist: " + req.Namespace}
		}
	}

	targetSecretCovered := req.APIGroup != "" || req.ResourceType != "secrets"
	for _, access := range req.SecretAccesses {
		if access.Namespace == "" || len(access.ResourceNames) == 0 || len(access.Verbs) == 0 {
			return Result{Allowed: false, Reason: "secret RBAC must name a namespace, Secret, and verb"}
		}
		if len(a.allowedNamespaces) != 0 && !a.allowedNamespaces[access.Namespace] {
			a.logger.WithField("namespace", access.Namespace).Debug("secret namespace not in allowlist")
			return Result{Allowed: false, Reason: "namespace not in allowlist: " + access.Namespace}
		}

		for _, name := range access.ResourceNames {
			if name == "" || name == "*" {
				return Result{Allowed: false, Reason: "secret RBAC must name an exact Secret"}
			}
			key := access.Namespace + "/" + name
			if req.APIGroup == "" && req.ResourceType == "secrets" && access.Namespace == req.Namespace && name == req.ResourceName {
				targetSecretCovered = true
			}
			for _, verb := range access.Verbs {
				var allowed bool
				switch verb {
				case "get", "list", "watch":
					allowed = a.readSecrets[key]
				case "update", "patch", "delete":
					allowed = a.writeSecrets[key]
				case "*":
					return Result{Allowed: false, Reason: "wildcard Secret verbs are not permitted"}
				}
				if !allowed {
					a.logger.WithField("secret", key).Debug("secret access denied")
					return Result{Allowed: false, Reason: "secrets " + verb + " access denied: " + key + " is not permitted"}
				}
			}
		}
	}

	if !targetSecretCovered {
		key := req.Namespace + "/" + req.ResourceName
		a.logger.WithField("secret", key).Debug("secret target is not covered by RequiredRBAC")
		return Result{Allowed: false, Reason: "secret access denied: RequiredRBAC does not cover target " + key}
	}

	return Result{Allowed: true, Reason: "authorized"}
}
