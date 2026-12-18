package cmd

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

//go:embed rosa-boundary/SKILL.md
var agentSkill string

func buildSkillCommand() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "skill",
		Short: "Print or save the Boundary agent skill as Markdown",
		Example: `  rosa-boundary skill
  rosa-boundary skill -o .agents/skills/rosa-boundary/SKILL.md`,
		Args: commandArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output == "-" {
				_, err := io.WriteString(cmd.OutOrStdout(), agentSkill)
				return err
			}
			if output == "" {
				return errors.New("--output requires a file path or - for stdout")
			}
			path := filepath.Clean(output)
			dir := filepath.Dir(path)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create skill output directory: %w", err)
			}
			file, err := os.CreateTemp(dir, ".rosa-boundary-skill-*")
			if err != nil {
				return fmt.Errorf("create temporary skill file: %w", err)
			}
			defer func() { _ = os.Remove(file.Name()) }() // Best-effort cleanup of the temporary file only.
			_, writeErr := io.WriteString(file, agentSkill)
			if err := errors.Join(writeErr, file.Close()); err != nil {
				return fmt.Errorf("write temporary skill file: %w", err)
			}
			// A hard link publishes the complete file without replacing an existing destination.
			if err := os.Link(file.Name(), path); err != nil {
				return fmt.Errorf("publish skill output file: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "-", "Write to a new file at this path, or use - for stdout")
	return cmd
}
