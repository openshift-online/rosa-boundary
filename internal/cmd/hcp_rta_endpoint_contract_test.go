package cmd

import (
	"regexp"
	"strings"
	"testing"
)

// Contract: the RTA_SERVER URL Boundary injects into investigation tasks must
// match the Trusted Actions deployment for the same environment.
//
// These are two independent HCP Terraform roots (hcp-terraform/rosa-boundary
// and hcp-terraform/rosa-trusted-actions), so nothing at plan time compares
// their values. A regression here is not hypothetical: all four regional
// workspaces once shared the stage FQDN, so production tasks pointed rta at
// stage and callers had to pass --server.
//
// NOTE: This test reads Terraform source, not live HCP state. Moving the
// workspace definitions or renaming the variables breaks the parser first,
// which is the intended alert.

var (
	hclWorkspaceStartRE = regexp.MustCompile(`^ {4}([A-Za-z0-9_-]+)\s*=\s*\{\s*$`)
	hclVariableKeyRE    = regexp.MustCompile(`^\s*key\s*=\s*"([^"]*)"`)
	hclVariableValueRE  = regexp.MustCompile(`^\s*value\s*=\s*(.+?)\s*$`)
	hclMapEntryRE       = regexp.MustCompile(`^\s+([A-Za-z0-9_]+)\s*=\s*"([^"]*)"\s*$`)
	boundaryRegionalRE  = regexp.MustCompile(`^rosa-boundary-(stage|prod)-regional(?:-|$)`)
)

func TestContractBoundaryRTAEndpointMatchesTrustedActions(t *testing.T) {
	boundary := readTerraformFile(t, "hcp-terraform", "rosa-boundary", "main.tf")
	trustedActions := strings.Join([]string{
		readTerraformFile(t, "hcp-terraform", "rosa-trusted-actions", "main.tf"),
		readTerraformFile(t, "hcp-terraform", "rosa-trusted-actions", "stage.tf"),
		readTerraformFile(t, "hcp-terraform", "rosa-trusted-actions", "prod.tf"),
	}, "\n")

	// TA publishes one private FQDN per environment. Both regional entries in
	// an environment must agree with its global entry; the regional root
	// enforces the same equality only at apply time.
	taFQDNs := map[string]string{}
	for name, block := range terraformWorkspaceBlocks(t, trustedActions) {
		fqdn, ok := terraformVariableValue(block, "internal_fqdn")
		if !ok {
			continue
		}
		env, ok := terraformVariableValue(block, "environment")
		if !ok {
			t.Fatalf("%s declares internal_fqdn without an environment variable", name)
		}
		if previous, ok := taFQDNs[env]; ok && previous != fqdn {
			t.Errorf("%s: internal_fqdn = %q, but another %s workspace uses %q",
				name, fqdn, env, previous)
		}
		taFQDNs[env] = fqdn
	}
	for _, env := range []string{"stage", "prod"} {
		fqdn, ok := taFQDNs[env]
		if !ok {
			t.Fatalf("no Trusted Actions workspace declares internal_fqdn for %q; "+
				"check that hcp-terraform/rosa-trusted-actions/main.tf still declares it per environment", env)
		}
		if fqdn == "" {
			t.Errorf("Trusted Actions %q internal_fqdn is empty", env)
		}
	}

	urls := terraformLocalStringMap(t, boundary, "rta_server_url")
	for env, fqdn := range taFQDNs {
		want := "https://" + fqdn
		if got := urls[env]; got != want {
			t.Errorf("rta_server_url[%q] = %q, want %q to match the Trusted Actions %q deployment",
				env, got, want, env)
		}
	}

	// Every Boundary regional workspace must select its own environment's
	// entry. A workspace pointed at a different environment is the exact
	// production regression this test exists for.
	seen := map[string]int{}
	for name, block := range terraformWorkspaceBlocks(t, boundary) {
		match := boundaryRegionalRE.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		env := match[1]
		got, ok := terraformVariableValue(block, "rta_server_url")
		if !ok {
			t.Errorf("%s: no rta_server_url variable; the task would have no RTA_SERVER", name)
			continue
		}
		if want := "local.rta_server_url." + env; got != want {
			t.Errorf("%s: rta_server_url = %q, want %q", name, got, want)
		}
		seen[env]++
	}
	for env := range taFQDNs {
		if seen[env] == 0 {
			t.Errorf("no Boundary %q regional workspace found; the parser or the workspace map is stale", env)
		}
	}
}

// terraformWorkspaceBlocks returns each `workspaces` map entry keyed by name.
// Workspace entries are the only blocks indented exactly four spaces in these
// roots; an entry ends at the matching four-space closing brace.
func terraformWorkspaceBlocks(t *testing.T, content string) map[string]string {
	t.Helper()
	lines := strings.Split(content, "\n")
	blocks := map[string]string{}
	name := ""
	start := 0
	for i, line := range lines {
		if match := hclWorkspaceStartRE.FindStringSubmatch(line); match != nil {
			name, start = match[1], i
			continue
		}
		if name != "" && line == "    }" {
			blocks[name] = strings.Join(lines[start:i+1], "\n")
			name = ""
		}
	}
	if name != "" {
		blocks[name] = strings.Join(lines[start:], "\n")
	}
	if len(blocks) == 0 {
		t.Fatal("no four-space Terraform blocks found; workspace indentation or layout changed")
	}
	return blocks
}

// terraformVariableValue returns the value of a `{ key = ..., value = ... }`
// entry in a workspace's variables list. Quoted and bare expressions are both
// returned as written, without surrounding quotes.
func terraformVariableValue(block, key string) (string, bool) {
	lines := strings.Split(block, "\n")
	for i, line := range lines {
		match := hclVariableKeyRE.FindStringSubmatch(line)
		if match == nil || match[1] != key {
			continue
		}
		for j := i + 1; j < len(lines) && j <= i+6; j++ {
			if hclVariableKeyRE.MatchString(lines[j]) {
				break
			}
			if value := hclVariableValueRE.FindStringSubmatch(lines[j]); value != nil {
				return strings.Trim(value[1], `"`), true
			}
		}
	}
	return "", false
}

// terraformLocalStringMap returns the string entries of a two-space local map.
func terraformLocalStringMap(t *testing.T, content, name string) map[string]string {
	t.Helper()
	lines := strings.Split(content, "\n")
	start := regexp.MustCompile(`^ {2}` + regexp.QuoteMeta(name) + `\s*=\s*\{\s*$`)
	entries := map[string]string{}
	for i, line := range lines {
		if !start.MatchString(line) {
			continue
		}
		for _, entry := range lines[i+1:] {
			if strings.TrimSpace(entry) == "}" {
				return entries
			}
			if match := hclMapEntryRE.FindStringSubmatch(entry); match != nil {
				entries[match[1]] = match[2]
			}
		}
		t.Fatalf("local %q map is not closed", name)
	}
	t.Fatalf("cannot find local %q map", name)
	return nil
}
