package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAgentHelpOnlyAtRoot(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, args := range [][]string{{"--help"}, {"help"}, {}} {
		out, err := runTestCLI(t, args...)
		usage, guidance, found := strings.Cut(out, "\nFor AI agents:\n")
		if err != nil || !found || !strings.Contains(usage, "skill ") ||
			!strings.Contains(guidance, "run 'rosa-boundary skill'") ||
			!strings.Contains(guidance, "already in context") {
			t.Fatalf("root help %v missing skill discovery: %v\n%s", args, err, out)
		}
	}
	for _, args := range [][]string{{"session", "--help"}, {"skill", "--help"}} {
		out, err := runTestCLI(t, args...)
		if err != nil || strings.Contains(out, "For AI agents:") || strings.HasPrefix(out, "---\n") {
			t.Fatalf("subcommand help %v: %v\n%s", args, err, out)
		}
	}
}

func TestSkillPrintsMarkdownOffline(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))

	root := buildRootCommand()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"--profile", "not-configured", "skill"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != agentSkill || stderr.Len() != 0 {
		t.Fatalf("expected only the embedded skill on stdout; stdout=%q stderr=%q", &stdout, &stderr)
	}
	out, hasStart := strings.CutPrefix(stdout.String(), "---\n")
	frontmatter, body, hasEnd := strings.Cut(out, "\n---\n")
	if !hasStart || !hasEnd || !strings.HasPrefix(strings.TrimSpace(body), "# ROSA Boundary CLI\n") {
		t.Fatalf("expected YAML frontmatter followed by Markdown: %q", out)
	}
	var metadata struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}
	if err := yaml.Unmarshal([]byte(frontmatter), &metadata); err != nil || metadata.Name != "rosa-boundary" || strings.TrimSpace(metadata.Description) == "" {
		t.Fatalf("invalid skill metadata %q: %v", frontmatter, err)
	}
	if out, err := runTestCLI(t, "skill", "extra"); err == nil || out != "" {
		t.Fatalf("skill must reject unexpected arguments: stdout=%q, err=%v", out, err)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("skill must not write files: %v, err=%v", entries, err)
	}
}
