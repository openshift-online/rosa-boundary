package cmd

import (
	"bytes"
	"errors"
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
	if out, err := runTestCLI(t, "skill", "--install=false"); err != nil || out != agentSkill {
		t.Fatalf("expected --install=false to print the embedded skill: %v", err)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("skill must not write files: %v, err=%v", entries, err)
	}
}

func TestSkillInstallsInCurrentDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Chdir(t.TempDir())
	path := filepath.Join(".agents", "skills", "rosa-boundary", "SKILL.md")

	out, err := runTestCLI(t, "--profile", "not-configured", "skill", "--install")
	if err != nil || out != "" {
		t.Fatalf("expected a quiet file write: stdout=%q, err=%v", out, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != agentSkill {
		t.Fatalf("expected embedded skill at %s: %v", path, err)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("expected no writes to home: %v, err=%v", entries, err)
	}
}

func TestSkillDoesNotOverwriteExistingFile(t *testing.T) {
	t.Chdir(t.TempDir())
	dir := filepath.Join(".agents", "skills", "rosa-boundary")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "SKILL.md")
	const original = "locally customized skill"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runTestCLI(t, "skill", "--install"); !errors.Is(err, os.ErrExist) || out != "" {
		t.Fatalf("expected existing-file error: stdout=%q, err=%v", out, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != original {
		t.Fatalf("expected existing file to be unchanged: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "SKILL.md" {
		t.Fatalf("expected only the existing skill file: %v, err=%v", entries, err)
	}
}

func TestSkillReportsCleanupFailureAfterInstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SKILL.md")
	err := installAgentSkill(path, func(string) error { return os.ErrPermission })
	if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "installed skill at "+path) {
		t.Fatalf("expected cleanup error to confirm installation at %s: %v", path, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != agentSkill {
		t.Fatalf("expected the published skill to remain intact: %v", err)
	}
}

func TestSkillPreservesPublishAndCleanupErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SKILL.md")
	if err := os.WriteFile(path, []byte("existing skill"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := installAgentSkill(path, func(string) error { return os.ErrPermission })
	if !errors.Is(err, os.ErrExist) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected both publish and cleanup errors: %v", err)
	}
}

func TestSkillRejectsOutputFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, flag := range []string{"--output", "-o"} {
		if out, err := runTestCLI(t, "skill", flag, "SKILL.md"); err == nil || out != "" {
			t.Fatalf("expected %s to be rejected: stdout=%q, err=%v", flag, out, err)
		}
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Fatalf("rejected flags must not write files: %v, err=%v", entries, err)
	}
}
