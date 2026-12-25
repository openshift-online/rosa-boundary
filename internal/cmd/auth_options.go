package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/openshift-online/rosa-boundary/internal/auth"
	"github.com/openshift-online/rosa-boundary/internal/config"
	"github.com/spf13/cobra"
)

// addOutputFlag is local to auth-bearing leaf commands. Authentication
// guidance always goes to stderr; JSON results go to stdout.
func addOutputFlag(cmd *cobra.Command, binding ...*string) {
	help := "Output: text or json; json emits results on stdout; authentication guidance goes to stderr"
	if len(binding) != 0 {
		cmd.Flags().StringVarP(binding[0], "output", "o", "text", help)
	} else {
		cmd.Flags().StringP("output", "o", "text", help)
	}
}

func commandOutput(cmd *cobra.Command) (string, error) {
	if cmd.Flags().Lookup("output") == nil {
		return "text", nil
	}
	value, err := cmd.Flags().GetString("output")
	if err != nil {
		return "", err
	}
	if value != "text" && value != "json" {
		return "", fmt.Errorf("invalid --output %q: must be text or json", value)
	}
	return value, nil
}

// oidcOfflineTokenEnv names the environment variable carrying a long-lived
// OIDC offline token for unattended use. When set, every command exchanges it
// for a fresh ID token with the refresh_token grant: no browser, no device
// approval. A human mints the value once with `rosa-boundary login
// --mint-offline-token`; CI supplies it from a secret store.
//
// The value is read only by the local CLI process. It is never written to the
// token cache, never passed to a session container, and is scrubbed from the
// environment of the session-manager-plugin subprocess.
const oidcOfflineTokenEnv = "ROSA_BOUNDARY_OIDC_OFFLINE_TOKEN"

// offlineTokenFromEnv resolves the offline token for this invocation.
// Surrounding whitespace is trimmed because the value usually arrives from a
// mounted secret file read with a shell command substitution, and a stray
// newline would otherwise be sent to the token endpoint verbatim.
func offlineTokenFromEnv() string {
	return strings.TrimSpace(os.Getenv(oidcOfflineTokenEnv))
}

// authOptions builds the auth options every authenticated command uses, so
// the unattended path is resolved in exactly one place.
func authOptions(cfg *config.Config) auth.Options {
	return auth.Options{UseDeviceCode: cfg.OIDCUseDeviceCode, OfflineToken: offlineTokenFromEnv()}
}

func tokenOptions(cmd *cobra.Command, cfg *config.Config) (auth.Options, error) {
	if _, err := commandOutput(cmd); err != nil {
		return auth.Options{}, err
	}
	return authOptions(cfg), nil
}

// configure never inherits an existing file or environment for the flow it
// persists; an explicit true is the only way to select device bootstrap.
func configureDeviceCode(cmd *cobra.Command) bool {
	flag := cmd.Flag("use-device-code")
	return flag != nil && flag.Changed && flag.Value.String() == "true"
}
