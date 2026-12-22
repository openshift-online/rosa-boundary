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
	const path = ".agents/skills/rosa-boundary/SKILL.md"
	var install bool
	cmd := &cobra.Command{
		Use:   "skill",
		Short: "Print or install the Boundary agent skill",
		Example: `  rosa-boundary skill
  rosa-boundary skill --install`,
		Args: commandArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !install {
				_, err := io.WriteString(cmd.OutOrStdout(), agentSkill)
				return err
			}
			return installAgentSkill(path, os.Remove)
		},
	}
	cmd.Flags().BoolVar(&install, "install", false, "Install to "+path+" relative to the current directory (does not overwrite)")
	return cmd
}

func installAgentSkill(path string, removeTemp func(string) error) (resultErr error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create skill output directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".rosa-boundary-skill-*")
	if err != nil {
		return fmt.Errorf("create temporary skill file: %w", err)
	}
	defer func() {
		if err := removeTemp(file.Name()); err != nil {
			cleanupErr := fmt.Errorf("remove temporary skill file %s: %w", file.Name(), err)
			if resultErr == nil {
				resultErr = fmt.Errorf("installed skill at %s, but cleanup failed: %w", path, cleanupErr)
			} else {
				resultErr = errors.Join(resultErr, cleanupErr)
			}
		}
	}()
	_, writeErr := io.WriteString(file, agentSkill)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("write temporary skill file: %w", err)
	}
	// A hard link publishes the complete file without replacing an existing destination.
	if err := os.Link(file.Name(), path); err != nil {
		return fmt.Errorf("publish skill output file: %w", err)
	}
	return nil
}
