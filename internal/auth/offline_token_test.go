package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOfflineTokenMintedAndCached(t *testing.T) {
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
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if gt := r.Form.Get("grant_type"); gt != "refresh_token" {
			t.Errorf("grant_type = %s", gt)
		}
		if got := r.Form.Get("refresh_token"); got != "offline-abc" {
			t.Errorf("refresh_token = %q", got)
		}
		// Boundary's OIDC client is public: the client ID travels in the body
		// and no client secret is ever sent.
		if got := r.Form.Get("client_id"); got != "ci-client" {
			t.Errorf("client_id = %q", got)
		}
		if _, _, ok := r.BasicAuth(); ok {
			t.Error("public client must not send HTTP Basic credentials")
		}
		if got := r.Form.Get("client_secret"); got != "" {
			t.Error("public client must not send a client secret")
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q,"access_token":"not-the-id-token"}`, token)
	}))
	defer server.Close()

	cfg := PKCEConfig{KeycloakURL: server.URL + "/auth", Realm: "test", ClientID: "ci-client"}
	opts := Options{OfflineToken: "offline-abc"}
	deps := oidcDependencies{
		browserOpener: func(context.Context, string) error { t.Error("offline flow opened a browser"); return nil },
		callbackServerStarter: func(context.Context, string) (string, error) {
			t.Error("offline flow started a local callback listener")
			return "", nil
		},
	}
	got, err := getTokenWithOptionsAndDeps(context.Background(), cfg, false, opts, deps)
	if err != nil || got != token {
		t.Fatalf("offline exchange: token match=%t err=%v", got == token, err)
	}
	if requests != 1 {
		t.Errorf("exchange requests = %d, want 1", requests)
	}
	// Second call must reuse the cache without a new request.
	if _, err := GetTokenWithOptions(context.Background(), cfg, false, opts); err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Errorf("cache reuse requests = %d, want 1", requests)
	}
	// Forced refresh re-exchanges silently.
	if _, err := GetTokenWithOptions(context.Background(), cfg, true, opts); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Errorf("forced refresh requests = %d, want 2", requests)
	}
}

// The offline token must never be written to the token cache; only the
// short-lived ID token it produces is cached.
func TestOfflineTokenItselfIsNeverCached(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	token := testJWT(t, time.Now().Add(time.Hour))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"id_token":%q}`, token)
	}))
	defer server.Close()

	cfg := PKCEConfig{KeycloakURL: server.URL, Realm: "test", ClientID: "ci-client"}
	if _, err := GetTokenWithOptions(context.Background(), cfg, true, Options{OfflineToken: "offline-secret-value"}); err != nil {
		t.Fatal(err)
	}
	cached, err := CachedTokenForConfig(cfg)
	if err != nil || cached != token {
		t.Fatalf("ID token not cached: %v", err)
	}
	if strings.Contains(cached, "offline-secret-value") {
		t.Error("offline token leaked into the cached value")
	}
}

func TestOfflineTokenOverridesDevicePreference(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	token := testJWT(t, time.Now().Add(time.Hour))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/auth/device") {
			t.Error("device authorization requested despite an offline token")
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q}`, token)
	}))
	defer server.Close()

	cfg := PKCEConfig{KeycloakURL: server.URL + "/auth", Realm: "test", ClientID: "ci-client"}
	// Both UseDeviceCode and OfflineToken set: the offline token wins.
	opts := Options{UseDeviceCode: true, OfflineToken: "offline-abc", challengeWriter: &strings.Builder{}}
	got, err := GetTokenWithOptions(context.Background(), cfg, true, opts)
	if err != nil || got != token {
		t.Fatalf("precedence exchange: token match=%t err=%v", got == token, err)
	}
}

func TestOfflineTokenFailuresDoNotCacheOrLeak(t *testing.T) {
	for _, tc := range []struct {
		name, reply, wantText string
		status                int
	}{
		{"revoked", `{"error":"invalid_grant","error_description":"LEAK-body"}`, "expired, been revoked", http.StatusBadRequest},
		{"wrong-client", `{"error":"invalid_client"}`, "oidc_client_id", http.StatusUnauthorized},
		{"grant-disabled", `{"error":"unauthorized_client"}`, "not allowed the refresh_token grant", http.StatusBadRequest},
		{"unknown-code", `{"error":"teapot_error"}`, "rejected by the OIDC provider", http.StatusBadRequest},
		{"non-json-error", `not-json`, "HTTP 400", http.StatusBadRequest},
		{"no-id-token", `{"access_token":"LEAK-body"}`, "no id_token", http.StatusOK},
		{"bad-json", `not-json`, "invalid JSON", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.reply)
			}))
			defer server.Close()
			cfg := PKCEConfig{KeycloakURL: server.URL, Realm: "test", ClientID: "ci-client"}
			got, err := getTokenWithOptionsAndDeps(context.Background(), cfg, true,
				Options{OfflineToken: "offline-secret-value"}, oidcDependencies{})
			if err == nil || got != "" {
				t.Fatalf("expected failure, got token=%t err=%v", got != "", err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantText)
			}
			if strings.Contains(err.Error(), "offline-secret-value") || strings.Contains(err.Error(), "LEAK-body") {
				t.Errorf("error leaks credential material: %q", err)
			}
			if cached, cacheErr := CachedTokenForConfig(cfg); cacheErr != nil || cached != "" {
				t.Errorf("failed exchange cached a token: %v", cacheErr)
			}
		})
	}
}

// Keycloak returns a fresh refresh token from nearly every offline exchange,
// so a rotated value is the normal case and must not produce user-facing
// output: warning on it would fire on every unattended run and train
// operators to ignore the one message that matters.
func TestOfflineTokenRotationIsSilent(t *testing.T) {
	for _, tc := range []struct{ name, returned string }{
		{"rotated", `,"refresh_token":"rotated-successor"`},
		{"unchanged", `,"refresh_token":"offline-abc"`},
		{"absent", ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			token := testJWT(t, time.Now().Add(time.Hour))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"id_token":%q%s}`, token, tc.returned)
			}))
			defer server.Close()

			var challenges strings.Builder
			cfg := PKCEConfig{KeycloakURL: server.URL, Realm: "test", ClientID: "ci-client"}
			got, err := GetTokenWithOptions(context.Background(), cfg, true,
				Options{OfflineToken: "offline-abc", challengeWriter: &challenges})
			if err != nil || got != token {
				t.Fatalf("exchange: token match=%t err=%v", got == token, err)
			}
			if challenges.Len() != 0 {
				t.Errorf("unexpected user-facing output: %q", challenges.String())
			}
		})
	}
}

func TestOfflineTokenRequiresConfiguration(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	// No token: the grant must refuse rather than send an empty refresh_token.
	_, err := acquireOfflineToken(context.Background(),
		PKCEConfig{KeycloakURL: "https://example.test", Realm: "test", ClientID: "ci-client"},
		Options{UseDeviceCode: true})
	if err == nil || !strings.Contains(err.Error(), "offline token not set") {
		t.Fatalf("expected missing-token error, err = %v", err)
	}
	// No issuer: refuse before building a request against an empty URL.
	_, err = acquireOfflineToken(context.Background(), PKCEConfig{ClientID: "ci-client"}, Options{OfflineToken: "x"})
	if err == nil || !strings.Contains(err.Error(), "requires an OIDC URL") {
		t.Fatalf("expected missing-issuer error, err = %v", err)
	}
}

// MintOfflineToken must ask for offline_access and hand back the refresh
// token, not the ID token.
func TestMintOfflineTokenRequestsOfflineAccess(t *testing.T) {
	var sawScope string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if strings.HasSuffix(r.URL.Path, "/auth/device") {
			sawScope = r.Form.Get("scope")
			_, _ = io.WriteString(w, `{"device_code":"dc","user_code":"UC","verification_uri":"https://example.test/activate","expires_in":600,"interval":1}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q,"refresh_token":"the-offline-token"}`, testJWT(t, time.Now().Add(time.Hour)))
	}))
	defer server.Close()

	cfg := PKCEConfig{KeycloakURL: server.URL, Realm: "test", ClientID: "ci-client"}
	opts := Options{
		challengeWriter: &strings.Builder{},
		wait:            func(context.Context, time.Duration) error { return nil },
	}
	got, err := MintOfflineToken(context.Background(), cfg, opts)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if got != "the-offline-token" {
		t.Errorf("minted value = %q, want the refresh token", got)
	}
	if !strings.Contains(sawScope, "offline_access") {
		t.Errorf("device authorization scope = %q, want it to include offline_access", sawScope)
	}
}

// A provider that grants no offline_access must fail loudly rather than
// hand back an empty secret for an operator to store.
func TestMintOfflineTokenWithoutRefreshTokenFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/auth/device") {
			_, _ = io.WriteString(w, `{"device_code":"dc","user_code":"UC","verification_uri":"https://example.test/activate","expires_in":600,"interval":1}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id_token":%q}`, testJWT(t, time.Now().Add(time.Hour)))
	}))
	defer server.Close()

	cfg := PKCEConfig{KeycloakURL: server.URL, Realm: "test", ClientID: "ci-client"}
	_, err := MintOfflineToken(context.Background(), cfg, Options{
		challengeWriter: &strings.Builder{},
		wait:            func(context.Context, time.Duration) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "no offline token") {
		t.Fatalf("expected a missing offline_access error, err = %v", err)
	}
}
