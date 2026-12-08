package cmd

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/openshift-online/rosa-boundary/internal/config"
	"github.com/openshift-online/rosa-boundary/internal/output"
	"github.com/spf13/cobra"
)

var bearerTokenPattern = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

func buildConfigSyncCommand() *cobra.Command {
	cmd := commandLeaf("sync-profiles", "Import deployment profiles from a trusted HTTPS catalog", cobra.NoArgs, runConfigSync)
	cmd.Flags().String("url", "", "Direct HTTPS URL of the YAML catalog (required)")
	cmd.Flags().Bool("dry-run", false, "Report changes and conflicts without saving")
	cmd.Flags().Bool("overwrite", false, "Approve all listed conflicts and deployment identity changes")
	cmd.Flags().Bool("token-stdin", false, "Read a catalog access token from stdin for HTTPS Bearer authentication")
	return cmd
}

func runConfigSync(cmd *cobra.Command, _ []string) error {
	rawURL := flagString(cmd, "url")
	if rawURL == "" {
		return inputError(cmd, fmt.Errorf("--url is required and must point directly to the catalog YAML"))
	}
	if selectedProfile != "" {
		return inputError(cmd, fmt.Errorf("--profile is not used by config sync-profiles; the whole catalog is imported"))
	}
	var token string
	if flagBool(cmd, "token-stdin") {
		const maxTokenSize = 8192
		data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxTokenSize+1))
		token = strings.TrimSpace(string(data))
		if err != nil || len(data) > maxTokenSize || !bearerTokenPattern.MatchString(token) {
			return inputError(cmd, fmt.Errorf("--token-stdin requires exactly one bearer token"))
		}
	}
	catalog, err := config.FetchCatalog(cmd.Context(), rawURL, token)
	if err != nil {
		return err
	}
	file, err := config.LoadProfiles()
	if err != nil {
		return err
	}
	changes := catalog.Plan(file)
	dryRun, overwrite := flagBool(cmd, "dry-run"), flagBool(cmd, "overwrite")
	newCount, updated, blocked := 0, 0, false
	for _, change := range changes {
		if change.New {
			newCount++
		} else {
			updated++
		}
		blocked = blocked || (change.Approval != "" && !overwrite)
	}
	format, _ := commandOutput(cmd)
	w := cmd.OutOrStdout()
	if format != "json" {
		var plan strings.Builder
		fmt.Fprintf(&plan, "Found %d new profiles and %d changes to existing profiles.\n", newCount, updated)
		for _, change := range changes {
			status := "update"
			if change.New {
				status = "new"
			}
			fmt.Fprintf(&plan, "  %s: %s\n", change.Name, status)
			if len(change.Identity) > 0 {
				fmt.Fprintf(&plan, "    changes %s\n", strings.Join(change.Identity, " and "))
			}
			if change.Approval != "" {
				fmt.Fprintf(&plan, "    %s (requires --overwrite)\n", change.Approval)
			}
		}
		if _, err := io.WriteString(w, plan.String()); err != nil {
			return err
		}
	}
	if blocked && !dryRun {
		return fmt.Errorf("no profiles were saved; review the conflicts with --dry-run, then rerun with --overwrite to approve them")
	}
	saved := false
	if !dryRun && len(changes) > 0 {
		catalog.Apply(file, changes)
		if err := config.SaveProfiles(file); err != nil {
			return err
		}
		saved = true
	}
	if format == "json" {
		return output.JSONTo(w, map[string]any{
			"new": newCount, "updated": updated, "changes": changes, "dry_run": dryRun, "blocked": blocked, "saved": saved,
		})
	}
	if dryRun {
		_, err := fmt.Fprintln(w, "Dry run: no profiles were saved.")
		return err
	}
	if saved {
		message := "Saved deployment profiles.\n"
		if file.ActiveProfile == "" {
			message += "No active profile selected. Run 'rosa-boundary config use-profile <name>' to select one.\n"
		}
		_, err := io.WriteString(w, message)
		return err
	}
	return nil
}
