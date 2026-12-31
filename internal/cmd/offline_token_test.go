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

// TestLoginWithOfflineTokenIsNonInteractive pins the CI contract end to end at
// the command layer: with ROSA_BOUNDARY_OIDC_OFFLINE_TOKEN set, `login`
// exchanges it for an ID token — no browser, no device code — and caches the
// result.
func TestLoginWithOfflineTokenIsNonInteractive(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(oidcOfflineTokenEnv, "offline-abc")

	token := testJWT(time.Now().Add(time.Hour))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/realms/EmployeeIDP/protocol/openid-connect/token" {
			t.Errorf("unexpected endpoint: %s", r.URL.Path)
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if gt := r.Form.Get("grant_type"); gt != "refresh_token" {
			t.Errorf("grant_type = %s", gt)
		}
		if got := r.Form.Get("refresh_token"); got != "offline-abc" {
			t.Errorf("refresh_token = %q", got)
		}
		if got := r.Form.Get("client_id"); got != "rosa-boundary-sre" {
			t.Errorf("client_id = %q", got)
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q}`, token)
	}))
	defer server.Close()

	pkce := auth.PKCEConfig{KeycloakURL: server.URL + "/auth", Realm: "EmployeeIDP", ClientID: "rosa-boundary-sre"}
	if err := saveTestProfile("ci", config.Config{AccountID: "123456789012", KeycloakURL: pkce.KeycloakURL, KeycloakRealm: pkce.Realm, OIDCClientID: pkce.ClientID, OIDCUseDeviceCode: false}, true, false); err != nil {
		t.Fatal(err)
	}

	root := buildRootCommand()
	root.SetArgs([]string{"--profile", "ci", "login"})
	var out strings.Builder
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.Execute(); err != nil {
		t.Fatalf("login with offline token: %v", err)
	}
	if strings.Contains(out.String(), "offline-abc") {
		t.Errorf("login echoed the offline token: %q", out.String())
	}
	cached, err := auth.CachedTokenForConfig(pkce)
	if err != nil || cached != token {
		t.Fatalf("exchanged token not cached: cached=%t err=%v", cached != "", err)
	}
}

// A secret read from a mounted file with a command substitution routinely
// carries a trailing newline; it must not reach the token endpoint.
func TestOfflineTokenEnvIsTrimmed(t *testing.T) {
	t.Setenv(oidcOfflineTokenEnv, "  offline-abc\n")
	if got := offlineTokenFromEnv(); got != "offline-abc" {
		t.Errorf("offlineTokenFromEnv() = %q, want the trimmed value", got)
	}
	t.Setenv(oidcOfflineTokenEnv, "   \n\t ")
	if got := offlineTokenFromEnv(); got != "" {
		t.Errorf("whitespace-only value = %q, want empty so the flow is not selected", got)
	}
}

// Without the variable the unattended grant must not be selected, so the
// interactive flows keep their existing behaviour.
func TestAuthOptionsOmitsOfflineTokenWhenUnset(t *testing.T) {
	t.Setenv(oidcOfflineTokenEnv, "")
	opts := authOptions(&config.Config{OIDCUseDeviceCode: true})
	if opts.OfflineToken != "" {
		t.Errorf("OfflineToken = %q, want empty", opts.OfflineToken)
	}
	if !opts.UseDeviceCode {
		t.Error("device preference lost")
	}
}

// The mint path prints the offline token on stdout only, so it can be piped
// into a secret store without the surrounding guidance.
func TestLoginMintOfflineTokenPrintsTokenOnStdout(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(oidcOfflineTokenEnv, "")

	var sawScope string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if strings.HasSuffix(r.URL.Path, "/auth/device") {
			sawScope = r.Form.Get("scope")
			_, _ = fmt.Fprint(w, `{"device_code":"dc","user_code":"UC","verification_uri":"https://example.test/activate","expires_in":600,"interval":1}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q,"refresh_token":"minted-offline-token"}`, testJWT(time.Now().Add(time.Hour)))
	}))
	defer server.Close()

	if err := saveTestProfile("mint", config.Config{AccountID: "123456789012", KeycloakURL: server.URL + "/auth", KeycloakRealm: "EmployeeIDP", OIDCClientID: "rosa-boundary-sre"}, true, false); err != nil {
		t.Fatal(err)
	}

	root := buildRootCommand()
	root.SetArgs([]string{"--profile", "mint", "login", "--mint-offline-token"})
	var stdout, stderr strings.Builder
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	if err := root.Execute(); err != nil {
		t.Fatalf("mint-offline-token: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != "minted-offline-token" {
		t.Errorf("stdout = %q, want the bare offline token", stdout.String())
	}
	if !strings.Contains(sawScope, "offline_access") {
		t.Errorf("device scope = %q, want offline_access", sawScope)
	}
	// The minted token is a credential for a secret store, not a session: it
	// must not land in the token cache.
	cached, err := auth.CachedTokenForConfig(auth.PKCEConfig{KeycloakURL: server.URL + "/auth", Realm: "EmployeeIDP", ClientID: "rosa-boundary-sre"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cached, "minted-offline-token") {
		t.Error("minted offline token leaked into the token cache")
	}
}
