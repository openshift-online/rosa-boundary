package masterdsn

import (
	"strings"
	"testing"
)

func TestFromMasterSecretQuotesHostilePassword(t *testing.T) {
	dsn, err := FromMasterSecret(
		`{"username":"master","password":"a'b\\c d"}`,
		Coordinates{Host: "db.example.com", Port: "5432", DBName: "app"},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Single quotes doubled is invalid in pgx keyword DSNs; pgx escapes by
	// backslash-doubling inside single quotes instead.
	if !strings.Contains(dsn, `user='master'`) {
		t.Errorf("username not quoted: %s", dsn)
	}
	if !strings.Contains(dsn, `password='a'b\\c d'`) && !strings.Contains(dsn, `password='a\'b\\c d'`) {
		t.Errorf("hostile password not carried verbatim: %s", dsn)
	}
	if !strings.Contains(dsn, `host='db.example.com'`) {
		t.Errorf("host missing: %s", dsn)
	}
}

func TestFromMasterSecretIncludesTLS(t *testing.T) {
	dsn, err := FromMasterSecret(
		`{"username":"u","password":"p"}`,
		Coordinates{Host: "h", Port: "1", DBName: "d", SSLMode: "verify-full", SSLRoot: "/ca.pem"},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"sslmode='verify-full'", "sslrootcert='/ca.pem'"} {
		if !strings.Contains(dsn, want) {
			t.Errorf("missing %s in %s", want, dsn)
		}
	}
}

func TestFromMasterSecretRejectsIncomplete(t *testing.T) {
	if _, err := FromMasterSecret(`{"username":"u"}`, Coordinates{}); err == nil {
		t.Error("missing password accepted")
	}
	if _, err := FromMasterSecret(`not json`, Coordinates{}); err == nil {
		t.Error("invalid JSON accepted")
	}
}
