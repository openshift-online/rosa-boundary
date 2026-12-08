package main

import (
	"strings"
	"testing"

	"github.com/openshift-online/rosa-trusted-actions/internal/masterdsn"
)

var testCoords = masterdsn.Coordinates{
	Host:    "db.example.com",
	Port:    "5432",
	DBName:  "trusted_actions",
	SSLMode: "verify-full",
	SSLRoot: "/etc/ssl/certs/rds-global-bundle.pem",
}

// The --dsn flag wins over the environment; neither set is a loud error.
func TestResolveBootstrapDSN(t *testing.T) {
	flagDSN := "postgres://master:pw-flag@db:5432/app?sslmode=disable"    // #nosec G101
	envDSN := "postgres://master:pw-env@db:5432/app?sslmode=disable"      // #nosec G101
	secretJSON := `{"username":"trusted_actions","password":"pw-secret"}` // #nosec G101

	for _, tc := range []struct {
		name    string
		flag    string
		env     string
		secret  string
		want    string
		wantErr string
	}{
		{"flag wins", flagDSN, envDSN, secretJSON, flagDSN, ""},
		{"dsn env fallback", "", envDSN, secretJSON, envDSN, ""},
		{"secret env fallback", "", "", secretJSON, "host='db.example.com' port='5432' dbname='trusted_actions' user='trusted_actions' password='pw-secret' sslmode='verify-full' sslrootcert='/etc/ssl/certs/rds-global-bundle.pem'", ""},
		{"neither set", "", "", "", "", "bootstrap needs master credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveBootstrapDSN(tc.flag, tc.env, tc.secret, testCoords)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want containing %q", tc.wantErr, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("DSN = %q, want %q", got, tc.want)
			}
		})
	}
}

// The RDS-managed secret's value is a JSON object; its username and password
// fields land in pgx keyword arguments. Passwords containing single quotes,
// backslashes, or spaces must survive — shell-quoted DSN composition cannot
// carry them, which is why this lives in Go. The DSN composition itself is
// covered by internal/masterdsn's own tests; this keeps the subcommand's
// precedence contract pinned.
func TestResolveBootstrapDSNSecretFallbackUsesSharedBuilder(t *testing.T) {
	secretJSON := `{"username":"u","password":"qu'ote \\ space"}` // #nosec G101
	got, err := resolveBootstrapDSN("", "", secretJSON, masterdsn.Coordinates{
		Host: "h", Port: "1", DBName: "d",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(got, `user='u'`) || !strings.Contains(got, `dbname='d'`) {
		t.Errorf("shared builder output unexpected: %s", got)
	}
}
