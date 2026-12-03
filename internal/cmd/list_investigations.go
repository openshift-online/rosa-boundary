package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	awsclient "github.com/openshift-online/rosa-boundary/internal/aws"
	"github.com/openshift-online/rosa-boundary/internal/output"
)

var (
	listInvClusterID    string
	listInvOutputFormat string
)

// invalidOutputFormatError is returned when --output is not text or json.
type invalidOutputFormatError struct {
	format string
}

func (e *invalidOutputFormatError) Error() string {
	return fmt.Sprintf("invalid --output %q: must be text or json", e.format)
}

// validateTextOrJSONOutputFormat accepts only text or json --output values.
func validateTextOrJSONOutputFormat(format string) error {
	switch format {
	case "text", "json":
		return nil
	default:
		return &invalidOutputFormatError{format: format}
	}
}

func runListInvestigations(cmd *cobra.Command, args []string) error {
	if err := validateTextOrJSONOutputFormat(listInvOutputFormat); err != nil {
		return err
	}

	authRes := cachedAuthResult

	if authRes.Config.EFSFilesystemID == "" {
		return fmt.Errorf("EFS filesystem ID is required; set --efs-filesystem-id, ROSA_BOUNDARY_EFS_FILESYSTEM_ID, or efs_filesystem_id in config")
	}

	credProvider := awsclient.StaticCredentialsProvider(authRes.Credentials)
	efsClient := awsclient.NewEFSClient(authRes.Config.AWSRegion, authRes.Config.EFSFilesystemID, credProvider)

	progress := progressFor(cmd.Context())
	progress.phase(2, "Listing investigation workspaces")
	investigations, err := efsClient.ListInvestigations(cmd.Context(), listInvClusterID)
	if err != nil {
		return fmt.Errorf("failed to list investigations; verify the selected profile's account, region, EFS filesystem and access permissions: %w", err)
	}

	progress.pause()
	if listInvOutputFormat == "json" {
		type jsonRow struct {
			InvestigationID string `json:"investigation_id"`
			ClusterID       string `json:"cluster_id"`
			Owner           string `json:"owner"`
			AccessPointID   string `json:"access_point_id"`
			State           string `json:"state"`
		}
		rows := make([]jsonRow, len(investigations))
		for i, inv := range investigations {
			owner := inv.Tags["uuid"]
			if owner == "" {
				owner = inv.Tags["username"]
			}
			rows[i] = jsonRow{
				InvestigationID: inv.Tags["InvestigationID"],
				ClusterID:       inv.Tags["ClusterID"],
				Owner:           owner,
				AccessPointID:   inv.AccessPointID,
				State:           inv.LifeCycleState,
			}
		}
		return output.JSON(map[string]any{"profile": selectedProfile, "investigations": rows})
	}

	tbl := output.NewTable("INVESTIGATION", "CLUSTER", "CREATOR", "ACCESS POINT", "EFS STATE")
	tbl.PrintHeader()
	for _, inv := range investigations {
		tbl.PrintRow(
			inv.Tags["InvestigationID"],
			inv.Tags["ClusterID"],
			investigationCreatorLabel(inv.Tags),
			inv.AccessPointID,
			inv.LifeCycleState,
		)
	}
	tbl.Flush()

	if len(investigations) == 0 {
		output.Status("No investigations found")
	}

	return nil
}

func investigationCreatorLabel(tags map[string]string) string {
	if incidentID := tags["PagerDutyIncidentID"]; incidentID != "" {
		return "PagerDuty (" + incidentID + ")"
	}
	if owner := tags["uuid"]; owner != "" {
		return owner
	}
	return tags["username"]
}
