package cmd

import (
	_ "embed"
	"io"

	"github.com/spf13/cobra"
)

//go:embed rosa-boundary/SKILL.md
var agentSkill string

func buildSkillCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "skill",
		Short: "Print the Boundary agent skill as Markdown",
		Args:  commandArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), agentSkill)
			return err
		},
	}
}
