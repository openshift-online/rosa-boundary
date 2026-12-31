package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/output"
)

const refreshTokenGrant = "refresh_token"

// offlineError mirrors deviceError: bounded, local descriptions that never
// include provider response bodies or credential material.
type offlineError struct {
	reason string
	text   string
}

func (e *offlineError) Error() string  { return e.text }
func (e *offlineError) Reason() string { return e.reason }

// offlineGrantGuidance maps the RFC 6749 §5.2 error codes the refresh grant
// can return to local, actionable text. The codes are a fixed enum and carry
// no credential material; the provider's error_description never is used,
// because it can echo request input back into output and logs.
var offlineGrantGuidance = map[string]string{
	"invalid_grant":       "offline token rejected; it has expired, been revoked, or already been rotated by the provider — mint a new one with 'rosa-boundary login --offline-token'",
	"invalid_client":      "OIDC client rejected the offline token; verify the profile's oidc_client_id matches the client the token was issued for",
	"unauthorized_client": "OIDC client is not allowed the refresh_token grant; the deployment operator must enable it for this client",
	"invalid_scope":       "the openid scope was refused for this offline token; the client may not grant offline_access",
	"invalid_request":     "the OIDC provider rejected the refresh request as malformed",
}

// acquireOfflineToken exchanges a long-lived offline token for a fresh ID
// token using the RFC 6749 §6 refresh_token grant. Boundary's OIDC client is
// public, so the client ID travels in the form body and no client secret is
// involved. The offline token is never placed in a URL, logged, or cached.
func acquireOfflineToken(ctx context.Context, cfg PKCEConfig, opts Options) (string, error) {
	if cfg.KeycloakURL == "" || cfg.Realm == "" || cfg.ClientID == "" {
		return "", &offlineError{"invalid_response", "offline token authentication requires an OIDC URL, realm and client ID"}
	}
	offline := opts.OfflineToken
	if offline == "" {
		return "", &offlineError{"invalid_request", "offline token not set; the caller resolved no token for this flow"}
	}
	client := opts.httpClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	form := url.Values{
		"grant_type":    {refreshTokenGrant},
		"client_id":     {cfg.ClientID},
		"refresh_token": {offline},
		"scope":         {"openid"},
	}
	endpoint := issuerForConfig(cfg) + "/protocol/openid-connect/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", &offlineError{"invalid_response", "cannot construct offline token refresh request"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", offlineContextError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var reply struct {
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		Error        string `json:"error"`
	}
	// Decode before branching so an OAuth error object is recognized even on a
	// non-200 response; the body itself is never surfaced in errors.
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&reply)
	if decodeErr != nil {
		if resp.StatusCode != http.StatusOK {
			return "", &offlineError{"denied", fmt.Sprintf("offline token refresh returned HTTP %d", resp.StatusCode)}
		}
		return "", &offlineError{"invalid_response", "offline token refresh returned invalid JSON"}
	}
	if reply.Error != "" {
		if guidance, known := offlineGrantGuidance[reply.Error]; known {
			return "", &offlineError{"denied", guidance}
		}
		return "", &offlineError{"denied", "offline token refresh rejected by the OIDC provider"}
	}
	if resp.StatusCode != http.StatusOK {
		return "", &offlineError{"denied", fmt.Sprintf("offline token refresh returned HTTP %d", resp.StatusCode)}
	}
	if reply.IDToken == "" {
		return "", &offlineError{"invalid_response", "no id_token in the offline token refresh response; the client may not map the openid scope"}
	}
	// Keycloak returns a fresh refresh token from nearly every exchange, whether
	// or not "Revoke Refresh Token" is enabled, so a changed value here says
	// nothing about whether the stored copy still works. Only reuse proves
	// that, which a single exchange cannot observe — so record it for a debug
	// run and stay silent otherwise. When revocation really is enabled, the
	// next run fails with invalid_grant, whose guidance names this cause.
	if reply.RefreshToken != "" && reply.RefreshToken != offline {
		if err := output.Debug("OIDC provider returned a rotated offline token; the stored copy still works unless refresh-token revocation is enabled"); err != nil {
			return "", fmt.Errorf("debug output failed: %w", err)
		}
	}
	return reply.IDToken, nil
}

// MintOfflineToken runs the device authorization grant with the
// offline_access scope and returns the resulting offline token. A human
// approves once, interactively — including any MFA the realm enforces — and
// the returned token then drives unattended refreshes. The result is a
// long-lived credential: callers must hand it straight to a secret store and
// must not cache, log, or echo it.
//
// The device grant is used rather than the browser flow so that the mint
// works over SSH and in any terminal, with no loopback listener.
func MintOfflineToken(ctx context.Context, cfg PKCEConfig, opts Options) (string, error) {
	if cfg.KeycloakURL == "" || cfg.Realm == "" || cfg.ClientID == "" {
		return "", &offlineError{"invalid_response", "minting an offline token requires an OIDC URL, realm and client ID"}
	}
	reply, err := runDeviceFlow(ctx, cfg, opts, deviceOfflineScope)
	if err != nil {
		return "", err
	}
	if reply.RefreshToken == "" {
		return "", &offlineError{"invalid_response", "the OIDC provider returned no offline token; the client may not grant the offline_access scope"}
	}
	return reply.RefreshToken, nil
}

func offlineContextError(parent context.Context, err error) error {
	if errors.Is(parent.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return &offlineError{"canceled", "offline token authentication canceled"}
	}
	if errors.Is(parent.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return &offlineError{"expired", "offline token authentication timed out"}
	}
	return &offlineError{"network", "offline token network request failed"}
}
