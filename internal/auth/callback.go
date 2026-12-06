package auth

import (
	"context"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"time"
)

const callbackPort = "8400"

// callbackResult holds the result from the OAuth callback.
type callbackResult struct {
	code  string
	state string
	err   error
}

var callbackPage = template.Must(template.New("callback").Parse(`<html><body>{{if .}}<h2>Authentication failed</h2><p>{{.}}</p><p>You may close this tab.</p>{{else}}<h2>Authentication successful</h2><p>You may close this tab and return to the terminal.</p>{{end}}</body></html>`))

func writeCallbackPage(w http.ResponseWriter, failure string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The connection may already be closing.
	_ = callbackPage.Execute(w, failure)
}

// sanitizeOAuthParam strips ASCII control characters (< 0x20, including ESC) and
// caps length to prevent terminal escape injection and log flooding. OAuth error
// and error_description values are untrusted input from the redirect URL.
func sanitizeOAuthParam(s string) string {
	runes := []rune(s)
	filtered := runes[:0]
	for _, r := range runes {
		if r >= 0x20 && r != 0x7f {
			filtered = append(filtered, r)
		}
	}
	if len(filtered) > 200 {
		filtered = filtered[:200]
	}
	return string(filtered)
}

// startCallbackServer starts a local HTTP server that handles the OAuth callback.
// It returns the authorization code and state, or an error.
// The server shuts down after the first successful callback or after timeout.
func startCallbackServer(ctx context.Context, expectedState string) (string, error) {
	resultCh := make(chan callbackResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()

		if errMsg := q.Get("error"); errMsg != "" {
			desc := q.Get("error_description")
			safeMsg := sanitizeOAuthParam(errMsg)
			safeDesc := sanitizeOAuthParam(desc)
			resultCh <- callbackResult{err: fmt.Errorf("auth error: %s: %s", safeMsg, safeDesc)}
			writeCallbackPage(w, safeMsg+": "+safeDesc)
			return
		}

		code := q.Get("code")
		state := q.Get("state")

		if code == "" {
			resultCh <- callbackResult{err: fmt.Errorf("no authorization code in callback")}
			writeCallbackPage(w, "No code received.")
			return
		}

		if state != expectedState {
			resultCh <- callbackResult{err: fmt.Errorf("state mismatch (possible CSRF)")}
			writeCallbackPage(w, "State mismatch.")
			return
		}

		resultCh <- callbackResult{code: code, state: state}
		writeCallbackPage(w, "")
	})

	server := &http.Server{
		Addr:              "127.0.0.1:" + callbackPort,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return "", fmt.Errorf("cannot start callback server on port %s: %w", callbackPort, err)
	}

	go func() {
		_ = server.Serve(listener)
	}()

	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	select {
	case result := <-resultCh:
		if result.err != nil {
			return "", result.err
		}
		return result.code, nil
	case <-ctx.Done():
		return "", fmt.Errorf("authentication timed out waiting for callback")
	}
}
