// Package masterdsn composes master-credentials DSNs from the RDS-managed
// master secret. Shared by the server's `bootstrap` subcommand and the
// db-bootstrap-orchestrator Lambda: both must turn the secret's raw JSON
// plus connection coordinates into a pgx keyword/value DSN, and both must
// do it with pgx's single-quoted keyword arguments — single quotes,
// backslashes, or spaces in the RDS-generated password break any
// shell-quoted URL form.
package masterdsn

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Secret is the JSON shape of an RDS-managed master secret.
type Secret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Coordinates are the non-secret connection coordinates of the master DSN.
// Only the secret is secret; these travel as plain values (task-definition
// environment or Lambda invocation input).
type Coordinates struct {
	Host     string
	Port     string
	DBName   string
	SSLMode  string
	SSLRoot  string
}

// FromMasterSecret parses the secret JSON and composes the keyword/value
// DSN. The secret is used for the composed DSN only — callers must not log
// or persist the input or the result.
func FromMasterSecret(secretJSON string, coords Coordinates) (string, error) {
	var secret Secret
	if err := json.Unmarshal([]byte(secretJSON), &secret); err != nil {
		return "", fmt.Errorf("parsing the master secret as JSON (is it the raw RDS master secret?): %w", err)
	}
	if secret.Username == "" || secret.Password == "" {
		return "", fmt.Errorf("master secret is missing username or password")
	}

	q := func(v string) string {
		return "'" + strings.ReplaceAll(v, "\\", "\\\\") + "'"
	}

	dsn := fmt.Sprintf("host=%s port=%s dbname=%s user=%s password=%s",
		q(coords.Host), q(coords.Port), q(coords.DBName), q(secret.Username), q(secret.Password))
	if coords.SSLMode != "" {
		dsn += " sslmode=" + q(coords.SSLMode)
	}
	if coords.SSLRoot != "" {
		dsn += " sslrootcert=" + q(coords.SSLRoot)
	}
	return dsn, nil
}
