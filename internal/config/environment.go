package config

import (
	"fmt"
	"strings"
)

// deploymentEnvironments maps deployment environment aliases to the stage token
// Boundary uses in resource names. Canonical values match the Terraform stage
// variable (dev, stage, prod); production and staging are accepted the same way
// the OCM environment resolver accepts their OCM spellings.
var deploymentEnvironments = map[string]string{
	"production": "prod",
	"prod":       "prod",
	"prd":        "prod",
	"staging":    "stage",
	"stage":      "stage",
	"stg":        "stage",
	"dev":        "dev",
}

// NormalizeEnvironment resolves a deployment environment alias to the canonical
// stage token used to derive Boundary resource names. It is case-insensitive and
// rejects values that do not name a deployed stage, so a mistyped environment
// cannot derive a nonexistent role or Lambda.
func NormalizeEnvironment(value string) (string, error) {
	environment, ok := deploymentEnvironments[strings.ToLower(strings.TrimSpace(value))]
	if !ok {
		return "", fmt.Errorf("unsupported environment %q; use prod, stage, or dev (aliases: production, prd, staging, stg)", value)
	}
	return environment, nil
}
