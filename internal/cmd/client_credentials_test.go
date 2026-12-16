package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/auth"
	"github.com/openshift-online/rosa-boundary/internal/config"
)

// TestLoginWithClientSecretIsNonInteractive pins the CI contract end to end at
// the command layer: with ROSA_BOUNDARY_OIDC_CLIENT_SECRET set, `login` mints
// a token via the client_credentials grant — no browser, no device code — and
// reports the saved profile.
func TestLoginWithClientSecretIsNonInteractive(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(oidcClientSecretEnv, "ci-secret")
	t.Cleanup(func() { t.Setenv(oidcClientSecretEnv, "") })

	token := testJWT(time.Now().Add(time.Hour))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/realms/EmployeeIDP/protocol/openid-connect/token" {
			t.Errorf("unexpected endpoint: %s", r.URL.Path)
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if gt := r.Form.Get("grant_type"); gt != "client_credentials" {
			t.Errorf("grant_type = %s", gt)
		}
		if id, secret, ok := r.BasicAuth(); !ok || id != "rosa-boundary-sre" || secret != "ci-secret" {
			t.Errorf("basic auth = %q/%q ok=%t", id, secret, ok)
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q}`, token)
	}))
	defer server.Close()

	if err := saveTestProfile("ci", config.Config{AccountID: "123456789012", KeycloakURL: server.URL + "/auth", KeycloakRealm: "EmployeeIDP", OIDCClientID: "rosa-boundary-sre", OIDCUseDeviceCode: false}, true, false); err != nil {
		t.Fatal(err)
	}

	root := buildRootCommand()
	root.SetArgs([]string{"--profile", "ci", "login"})
	var stderr strings.Builder
	root.SetOut(&stderr)
	root.SetErr(&stderr)
	if err := root.Execute(); err != nil {
		t.Fatalf("login with client secret: %v", err)
	}
	if strings.Contains(stderr.String(), "browser") && strings.Contains(stderr.String(), "visit") {
		t.Errorf("login printed browser guidance under client credentials: %q", stderr.String())
	}
	cached, err := auth.CachedTokenForConfig(auth.PKCEConfig{KeycloakURL: server.URL + "/auth", Realm: "EmployeeIDP", ClientID: "rosa-boundary-sre"})
	if err != nil || cached != token {
		t.Fatalf("minted token not cached: cached=%t err=%v", cached != "", err)
	}
}
