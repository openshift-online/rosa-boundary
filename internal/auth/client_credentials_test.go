package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestClientCredentialsTokenMintedAndCached(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	token := testJWT(t, time.Now().Add(10*time.Minute))
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost {
			t.Errorf("token endpoint method = %s, want POST", r.Method)
		}
		if got := r.URL.Path; got != "/auth/realms/test/protocol/openid-connect/token" {
			t.Errorf("token endpoint path = %s", got)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			t.Errorf("content type = %s", ct)
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if gt := r.Form.Get("grant_type"); gt != "client_credentials" {
			t.Errorf("grant_type = %s", gt)
		}
		if scope := r.Form.Get("scope"); scope != "openid" {
			t.Errorf("scope = %s", scope)
		}
		// RFC 6749 §2.3.1: credentials in Basic auth, urlencoded, not the body.
		if id, secret, ok := r.BasicAuth(); !ok || id != "ci-client" || secret != "ci-secret" {
			t.Errorf("basic auth = %q/%q ok=%t", id, secret, ok)
		}
		if body := r.Form.Get("client_secret"); body != "" {
			t.Error("client secret leaked into the form body")
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q,"access_token":"not-the-id-token"}`, token)
	}))
	defer server.Close()

	cfg := PKCEConfig{KeycloakURL: server.URL + "/auth", Realm: "test", ClientID: "ci-client"}
	opts := Options{ClientSecret: "ci-secret"}
	deps := oidcDependencies{
		browserOpener: func(context.Context, string) error { t.Error("client credentials flow opened a browser"); return nil },
		callbackServerStarter: func(context.Context, string) (string, error) {
			t.Error("client credentials flow started a local callback listener")
			return "", nil
		},
	}
	got, err := getTokenWithOptionsAndDeps(context.Background(), cfg, false, opts, deps)
	if err != nil || got != token {
		t.Fatalf("client credentials mint: token match=%t err=%v", got == token, err)
	}
	if requests != 1 {
		t.Errorf("mint requests = %d, want 1", requests)
	}
	// Second call must reuse the cache without a new request.
	if _, err := GetTokenWithOptions(context.Background(), cfg, false, opts); err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Errorf("cache reuse requests = %d, want 1", requests)
	}
	// Forced refresh re-mints silently.
	if _, err := GetTokenWithOptions(context.Background(), cfg, true, opts); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Errorf("forced refresh requests = %d, want 2", requests)
	}
}

func TestClientCredentialsOverridesDevicePreference(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	token := testJWT(t, time.Now().Add(time.Hour))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/auth/device") {
			t.Error("device authorization requested despite client secret")
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q}`, token)
	}))
	defer server.Close()

	cfg := PKCEConfig{KeycloakURL: server.URL + "/auth", Realm: "test", ClientID: "ci-client"}
	// Both UseDeviceCode and ClientSecret set: the secret wins.
	opts := Options{UseDeviceCode: true, ClientSecret: "ci-secret", challengeWriter: &strings.Builder{}}
	got, err := GetTokenWithOptions(context.Background(), cfg, true, opts)
	if err != nil || got != token {
		t.Fatalf("precedence mint: token match=%t err=%v", got == token, err)
	}
}

func TestClientCredentialsFailuresDoNotCacheOrLeak(t *testing.T) {
	for _, tc := range []struct {
		name, reply, wantText string
		status                int
	}{
		{"unauthorized", `{"error":"invalid_client","error_description":"SECRET-body"}`, "rejected by the OIDC provider", http.StatusUnauthorized},
		{"rejected", `{"error":"invalid_grant"}`, "rejected by the OIDC provider", http.StatusBadRequest},
		{"non-json-error", `not-json`, "HTTP 400", http.StatusBadRequest},
		{"no-id-token", `{"access_token":"SECRET-body"}`, "no id_token", http.StatusOK},
		{"bad-json", `not-json`, "invalid JSON", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.reply)
			}))
			defer server.Close()
			cfg := PKCEConfig{KeycloakURL: server.URL, Realm: "test", ClientID: "ci-client"}
			got, err := getTokenWithOptionsAndDeps(context.Background(), cfg, true, Options{ClientSecret: "ci-secret"}, oidcDependencies{})
			if err == nil || got != "" {
				t.Fatalf("expected failure, got token=%t err=%v", got != "", err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantText)
			}
			if strings.Contains(err.Error(), "ci-secret") || strings.Contains(err.Error(), "SECRET-body") {
				t.Errorf("error leaks secret material: %q", err)
			}
			if cached, cacheErr := CachedTokenForConfig(cfg); cacheErr != nil || cached != "" {
				t.Errorf("failed mint cached a token: %v", cacheErr)
			}
		})
	}
}

func TestClientCredentialsMissingConfiguration(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	// No secret: the grant must not run; the device flow (no browser, no
	// callback listener) is exercised instead and fails on its own terms
	// without any HTTP request to the fake issuer. This pins the dispatch
	// rule: secret presence selects the grant.
	_, err := acquireClientCredentialsToken(context.Background(),
		PKCEConfig{KeycloakURL: "https://example.test", Realm: "test", ClientID: "ci-client"},
		Options{UseDeviceCode: true})
	if err == nil || !strings.Contains(err.Error(), "client secret not set") {
		t.Fatalf("expected missing-secret error, err = %v", err)
	}
}

func TestBasicAuthHeaderEncodesCredentials(t *testing.T) {
	header := BasicAuthHeader("ci client", "s3cr3t+/%")
	want := "Basic " + base64.RawStdEncoding.EncodeToString([]byte(url.QueryEscape("ci client")+":"+url.QueryEscape("s3cr3t+/%")))
	if header != want {
		t.Errorf("BasicAuthHeader = %q, want %q", header, want)
	}
	if strings.Contains(header, "s3cr3t") {
		t.Error("header must be base64-encoded")
	}
}
