package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const clientCredentialsGrant = "client_credentials"

// clientCredentialsError mirrors deviceError: bounded, local descriptions
// that never include provider response bodies or secret material.
type clientCredentialsError struct {
	reason string
	text   string
}

func (e *clientCredentialsError) Error() string  { return e.text }
func (e *clientCredentialsError) Reason() string { return e.reason }

// acquireClientCredentialsToken exchanges the client secret for an ID token
// using the RFC 6749 client_credentials grant against the realm's token
// endpoint. The secret is sent as HTTP Basic authentication per RFC 6749
// §2.3.1; it never appears in URLs, form bodies, or error output.
func acquireClientCredentialsToken(ctx context.Context, cfg PKCEConfig, opts Options) (string, error) {
	if cfg.KeycloakURL == "" || cfg.Realm == "" || cfg.ClientID == "" {
		return "", &clientCredentialsError{"invalid_response", "client credentials authentication requires an OIDC URL, realm and client ID"}
	}
	secret := opts.ClientSecret
	if secret == "" {
		return "", &clientCredentialsError{"invalid_request", "client secret not set; the caller resolved no secret for this flow"}
	}
	client := opts.httpClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	form := url.Values{"grant_type": {clientCredentialsGrant}, "scope": {"openid"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, issuerForConfig(cfg)+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", &clientCredentialsError{"invalid_response", "cannot construct client credentials token request"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(secret))
	resp, err := client.Do(req)
	if err != nil {
		return "", clientCredentialsContextError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var reply struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	// Decode before branching so an OAuth error object is recognized even on
	// non-200 responses; the body itself is never surfaced in errors.
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&reply)
	if decodeErr != nil && resp.StatusCode != http.StatusOK {
		return "", &clientCredentialsError{"denied", fmt.Sprintf("client credentials token endpoint returned HTTP %d; verify the client ID and secret", resp.StatusCode)}
	}
	if decodeErr != nil {
		return "", &clientCredentialsError{"invalid_response", "client credentials token endpoint returned invalid JSON"}
	}
	if reply.Error != "" {
		return "", &clientCredentialsError{"denied", "client credentials grant rejected by the OIDC provider; verify the client ID and secret"}
	}
	if resp.StatusCode != http.StatusOK {
		return "", &clientCredentialsError{"denied", fmt.Sprintf("client credentials token endpoint returned HTTP %d; verify the client ID and secret", resp.StatusCode)}
	}
	if reply.IDToken == "" {
		return "", &clientCredentialsError{"invalid_response", "no id_token in client credentials response; the client may lack service-account role mappers"}
	}
	return reply.IDToken, nil
}

func clientCredentialsContextError(parent context.Context, err error) error {
	if parent.Err() == context.Canceled || err == context.Canceled {
		return &clientCredentialsError{"canceled", "client credentials authentication canceled"}
	}
	if parent.Err() == context.DeadlineExceeded || err == context.DeadlineExceeded {
		return &clientCredentialsError{"expired", "client credentials authentication timed out"}
	}
	return &clientCredentialsError{"network", "client credentials network request failed"}
}

// BasicAuthHeader returns the RFC 6749 §2.3.1 application/x-www-form-urlencoded
// Basic authorization header value for the given client credentials. Exported
// for tests that verify request construction.
func BasicAuthHeader(clientID, clientSecret string) string {
	return "Basic " + base64.RawStdEncoding.EncodeToString([]byte(url.QueryEscape(clientID)+":"+url.QueryEscape(clientSecret)))
}
