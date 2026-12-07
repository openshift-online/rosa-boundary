package auth

import (
	"net/http/httptest"
	"testing"
)

func TestWriteCallbackPage(t *testing.T) {
	for _, tc := range []struct{ name, failure, body string }{
		{"success", "", `<html><body><h2>Authentication successful</h2><p>You may close this tab and return to the terminal.</p></body></html>`},
		{"failure", `<error>: "details" & more`, `<html><body><h2>Authentication failed</h2><p>&lt;error&gt;: &#34;details&#34; &amp; more</p><p>You may close this tab.</p></body></html>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writeCallbackPage(w, tc.failure)
			if got := w.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Errorf("Content-Type = %q", got)
			}
			if got := w.Body.String(); got != tc.body {
				t.Errorf("body = %q, want %q", got, tc.body)
			}
		})
	}
}
