package cmd

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/openshift-online/rosa-boundary/internal/config"
	"golang.org/x/term"
)

// Plain UTF-8 block letters, deliberately without ANSI colour so session
// transcripts stay readable. Stacked rather than side by side: the two words
// together would be wider than a typical terminal.
const sessionBannerArt = `██████╗  ██████╗ ███████╗ █████╗
██╔══██╗██╔═══██╗██╔════╝██╔══██╗
██████╔╝██║   ██║███████╗███████║
██╔══██╗██║   ██║╚════██║██╔══██║
██║  ██║╚██████╔╝███████║██║  ██║
╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝
██████╗  ██████╗ ██╗   ██╗███╗   ██╗██████╗  █████╗ ██████╗ ██╗   ██╗
██╔══██╗██╔═══██╗██║   ██║████╗  ██║██╔══██╗██╔══██╗██╔══██╗╚██╗ ██╔╝
██████╔╝██║   ██║██║   ██║██╔██╗ ██║██║  ██║███████║██████╔╝ ╚████╔╝
██╔══██╗██║   ██║██║   ██║██║╚██╗██║██║  ██║██╔══██║██╔══██╗  ╚██╔╝
██████╔╝╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝██║  ██║██║  ██║   ██║
╚═════╝  ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝`

const sessionBannerArtWidth = 70

// sessionBanner carries only non-secret facts about the session being
// entered. It is rendered at attach time from live task data, so a rejoin
// never shows stale values.
type sessionBanner struct {
	Operator        string
	Profile         string
	Region          string
	ECSCluster      string
	SessionID       string
	ClusterID       string
	InvestigationID string
	JoinCommand     string
	CloseCommand    string
	// Width is the terminal width; zero means unknown (art is shown).
	Width int
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

func (b sessionBanner) render() string {
	var s strings.Builder
	operator := orUnknown(b.Operator)
	s.WriteString("\n")
	if b.Width == 0 || b.Width >= sessionBannerArtWidth+2 {
		s.WriteString(sessionBannerArt + "\n\n")
		fmt.Fprintf(&s, "Hello, %s\n\n", operator)
	}
	s.WriteString("==> Rosa Boundary session\n")
	fmt.Fprintf(&s, "    Operator:       %s\n", operator)
	fmt.Fprintf(&s, "    Profile:        %s\n", orUnknown(b.Profile))
	fmt.Fprintf(&s, "    Region:         %s\n", orUnknown(b.Region))
	fmt.Fprintf(&s, "    ECS cluster:    %s\n", orUnknown(b.ECSCluster))
	fmt.Fprintf(&s, "    Session:        %s\n", orUnknown(b.SessionID))
	fmt.Fprintf(&s, "    Cluster:        %s\n", orUnknown(b.ClusterID))
	fmt.Fprintf(&s, "    Investigation:  %s\n", orUnknown(b.InvestigationID))
	s.WriteString("\n" +
		"    This is an audited shell in the Boundary environment. The cluster and\n" +
		"    investigation above identify this session; they do not limit what your\n" +
		"    access allows. Use only what the investigation requires.\n\n")
	s.WriteString("==> Leaving this session\n")
	s.WriteString("    Disconnect (task keeps running):   exit   (or Ctrl-D)\n")
	if b.JoinCommand != "" {
		fmt.Fprintf(&s, "    Re-join this session:              %s\n", b.JoinCommand)
	}
	if b.CloseCommand != "" {
		fmt.Fprintf(&s, "    Stop the task when finished:       %s\n", b.CloseCommand)
	}
	s.WriteString("\n")
	return s.String()
}

// operatorFromToken names the operator from display claims only. The token
// was already validated at login; nothing from it other than these labels is
// shown, and a malformed token yields an empty name rather than an error.
func operatorFromToken(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	if json.Unmarshal(data, &claims) != nil {
		return ""
	}
	for _, v := range []string{claims.Email, claims.PreferredUsername, claims.Name} {
		if v != "" {
			return v
		}
	}
	return ""
}

// sessionCommands builds the re-join and stop commands, adding --region and
// --ecs-cluster only when the saved profile would not reproduce them.
func sessionCommands(sessionID, region, ecsCluster string) (join, closeCmd string) {
	suffix := ""
	if _, saved, err := config.ReadSavedProfile(selectedProfile); err == nil {
		if joinNeedsOverride(region, saved.AWSRegion, "ROSA_BOUNDARY_AWS_REGION") {
			suffix += fmt.Sprintf(" --region %q", region)
		}
		if joinNeedsOverride(ecsCluster, saved.ClusterName, "ROSA_BOUNDARY_ECS_CLUSTER_NAME") {
			suffix += fmt.Sprintf(" --ecs-cluster %q", ecsCluster)
		}
	} else {
		suffix = fmt.Sprintf(" --region %q --ecs-cluster %q", region, ecsCluster)
	}
	base := fmt.Sprintf("rosa-boundary --profile %q session", selectedProfile)
	return fmt.Sprintf("%s join %q%s", base, sessionID, suffix),
		fmt.Sprintf("%s close %q%s", base, sessionID, suffix)
}

// newSessionBanner returns nil when the banner must not be shown: JSON
// output, a dumb terminal or --no-wait (no shell is attached).
func newSessionBanner(format string, noWait bool, idToken, region, ecsCluster, sessionID, clusterID, investigationID string) *sessionBanner {
	if format != "text" || noWait || os.Getenv("TERM") == "dumb" {
		return nil
	}
	join, closeCmd := sessionCommands(sessionID, region, ecsCluster)
	return &sessionBanner{
		Operator:        operatorFromToken(idToken),
		Profile:         selectedProfile,
		Region:          region,
		ECSCluster:      ecsCluster,
		SessionID:       sessionID,
		ClusterID:       clusterID,
		InvestigationID: investigationID,
		JoinCommand:     join,
		CloseCommand:    closeCmd,
	}
}

// cachedIDToken returns the authenticated ID token, or "" when none is cached.
// The banner only needs it for a display name, so its absence is not an error.
func cachedIDToken() string {
	if cachedAuthResult == nil {
		return ""
	}
	return cachedAuthResult.IDToken
}

func terminalWidth(f *os.File) int {
	w, _, err := term.GetSize(int(f.Fd()))
	if err != nil {
		return 0
	}
	return w
}
