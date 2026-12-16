package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/config"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

const (
	tokenCacheFile = "token-cache"
	// expirationBuffer is the time before actual expiration when we consider a token expired.
	// This prevents race conditions where a token expires between validation and use.
	expirationBuffer = 30 * time.Second
)

// CachedToken reads the token from cache if it is still valid.
// Returns empty string and nil error if there is no valid cached token.
// Validates the token by parsing the JWT exp claim and checking expiration.
func CachedToken() (string, error) {
	return cachedTokenForIssuer("", "")
}

// CachedTokenForConfig returns only tokens cached for this exact OIDC issuer and client.
// Legacy, unscoped caches are deliberately not trusted for configured clients.
func CachedTokenForConfig(cfg PKCEConfig) (string, error) {
	return cachedTokenForIssuer(issuerForConfig(cfg), cfg.ClientID)
}

type scopedToken struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	Token    string `json:"token"`
}

func issuerForConfig(cfg PKCEConfig) string {
	if cfg.KeycloakURL == "" && cfg.Realm == "" {
		return ""
	}
	return strings.TrimRight(cfg.KeycloakURL, "/") + "/realms/" + cfg.Realm
}

func cachedTokenForIssuer(issuer, clientID string) (result string, retErr error) {
	cacheDir, err := config.CacheDir()
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(cacheDir)
	if err != nil {
		return "", fmt.Errorf("open token cache directory: %w", err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			result = ""
			retErr = errors.Join(retErr, fmt.Errorf("close token cache directory: %w", err))
		}
	}()
	data, err := root.ReadFile(tokenCacheFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("cannot read token cache: %w", err)
	}

	token := string(data)
	var entry scopedToken
	if json.Unmarshal(data, &entry) == nil && entry.Token != "" {
		if entry.Issuer != issuer || entry.ClientID != clientID {
			return "", nil
		}
		token = entry.Token
	} else if issuer != "" || clientID != "" {
		return "", nil
	}
	if token == "" {
		return "", nil
	}

	refreshAt, err := TokenRefreshTime(token)
	if err != nil {
		// Invalid token format — clean up corrupted cache so it does not keep failing.
		if debugErr := output.Debug("Cached token invalid"); debugErr != nil {
			return "", fmt.Errorf("debug output failed: %w", debugErr)
		}
		if removeErr := root.Remove(tokenCacheFile); removeErr != nil && !os.IsNotExist(removeErr) {
			return "", fmt.Errorf("cached token invalid: %w; cannot remove token cache: %w", err, removeErr)
		}
		return "", nil
	}

	if !time.Now().Before(refreshAt) {
		if debugErr := output.Debug("Cached token expired"); debugErr != nil {
			return "", fmt.Errorf("debug output failed: %w", debugErr)
		}
		return "", nil
	}

	remaining := time.Until(refreshAt) + expirationBuffer
	if debugErr := output.Debug("Using cached token (%d seconds remaining)", int(remaining.Seconds())); debugErr != nil {
		return "", fmt.Errorf("debug output failed: %w", debugErr)
	}
	return token, nil
}

// SaveToken writes the token to the cache file.
func SaveToken(token string) error {
	return saveToken(token, "", "")
}

// SaveTokenForConfig persists the ID token bound to its configured issuer and client.
func SaveTokenForConfig(token string, cfg PKCEConfig) error {
	return saveToken(token, issuerForConfig(cfg), cfg.ClientID)
}

func saveToken(token, issuer, clientID string) (retErr error) {
	cacheDir, err := config.CacheDir()
	if err != nil {
		return err
	}
	cachePath := filepath.Join(cacheDir, tokenCacheFile)

	data := []byte(token)
	if issuer != "" || clientID != "" {
		data, err = json.Marshal(scopedToken{Issuer: issuer, ClientID: clientID, Token: token})
		if err != nil {
			return fmt.Errorf("cannot encode token cache: %w", err)
		}
	}
	// Replace the directory entry instead of following links or reusing an insecure mode.
	tmp, err := os.CreateTemp(cacheDir, ".token-cache-*")
	if err != nil {
		return fmt.Errorf("create token cache: %w", err)
	}
	defer func() {
		if retErr != nil {
			if err := os.Remove(tmp.Name()); err != nil && !os.IsNotExist(err) {
				retErr = errors.Join(retErr, fmt.Errorf("remove temporary token cache: %w", err))
			}
		}
	}()
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if writeErr != nil {
		return fmt.Errorf("write token cache: %w", errors.Join(writeErr, closeErr))
	}
	if closeErr != nil {
		return fmt.Errorf("close token cache: %w", closeErr)
	}
	if err := os.Rename(tmp.Name(), cachePath); err != nil {
		return fmt.Errorf("replace token cache: %w", err)
	}
	return nil
}

// ClearToken removes the cached token.
func ClearToken() error {
	cacheDir, err := config.CacheDir()
	if err != nil {
		return err
	}
	cachePath := filepath.Join(cacheDir, tokenCacheFile)
	if err := os.Remove(cachePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cannot remove token cache: %w", err)
	}
	return nil
}

// TokenRefreshTime reports when the token should no longer be reused, using
// the same expiry buffer as the token cache. It does not validate the token.
func TokenRefreshTime(token string) (time.Time, error) {
	expiry, err := parseTokenExpiration(token)
	if err != nil {
		return time.Time{}, err
	}
	return expiry.Add(-expirationBuffer), nil
}

// parseTokenExpiration extracts the expiration time from a JWT token.
// Returns an error if the token is malformed or the exp claim is missing/invalid.
func parseTokenExpiration(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, fmt.Errorf("invalid JWT format: expected 3 parts, got %d", len(parts))
	}

	// Decode the payload (middle part)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to decode JWT payload: %w", err)
	}

	// Parse the JSON claims
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, fmt.Errorf("failed to parse JWT claims: %w", err)
	}

	if claims.Exp == 0 {
		return time.Time{}, fmt.Errorf("JWT missing exp claim")
	}

	return time.Unix(claims.Exp, 0), nil
}
