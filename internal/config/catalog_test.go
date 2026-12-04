package config

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exampleCatalog(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDecodeCatalog(t *testing.T) {
	data := exampleCatalog(t)
	got, err := decodeCatalog(data)
	if err != nil || len(got) != 1 || got["stage-east"].AccountID != "123456789012" {
		t.Fatalf("decodeCatalog: %+v, %v", got, err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"version", "version: 1", "version: 2"},
		{"duplicate root", "version: 1", "version: 1\nversion: 1"},
		{"local-only root field", "version: 1", "version: 1\nactive_profile: stage-east"},
		{"duplicate profile", "  stage-east:", "  stage-east: {}\n  stage-east:"},
		{"profile type", "  stage-east:", "  123:"},
		{"profile name", "  stage-east:", "  invalid/name:"},
		{"credential material", "    environment: stage", "    environment: stage\n    access_token: do-not-echo"},
		{"duplicate setting", "    environment: stage", "    environment: stage\n    environment: stage"},
		{"string type", `"123456789012"`, "123456789012"},
		{"boolean type", "device_code: false", `device_code: "false"`},
		{"alias", "    environment: stage\n    project: rosa-boundary", "    environment: &name stage\n    project: *name"},
		{"missing setting", "    efs_filesystem_id:", "    unknown:"},
		{"role account", "iam::123456789012:role/example-sre", "iam::999999999999:role/example-sre"},
		{"issuer credentials", "https://sso.example.com/auth", "https://alice:do-not-echo@sso.example.com/auth"},
		{"issuer path", "https://sso.example.com/auth", "https://sso.example.com/../auth"},
		{"ocm", "https://api.stage.openshift.com", "https://unapproved.example.com"},
		{"second document", "efs_filesystem_id: fs-0123456789abcdef0", "efs_filesystem_id: fs-0123456789abcdef0\n---\n{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeCatalog([]byte(strings.Replace(string(data), tc.old, tc.replacement, 1)))
			if err == nil || strings.Contains(err.Error(), "do-not-echo") {
				t.Fatalf("expected non-disclosing validation error, got %v", err)
			}
		})
	}
}

func TestFetchCatalogRejectsNonDirectURLs(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/profiles.yaml", "https://example.com/", "https://example.com/dir/",
		"https://example.com/c?token=do-not-echo", "https://example.com/c#fragment",
		"https://alice:do-not-echo@example.com/c",
	} {
		if _, err := FetchCatalog(context.Background(), raw, "do-not-echo"); err == nil || strings.Contains(err.Error(), "do-not-echo") {
			t.Errorf("expected non-disclosing URL validation error, got %v", err)
		}
	}
}

func TestCatalogMerge(t *testing.T) {
	profiles, err := decodeCatalog(exampleCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	c := &Catalog{source: digest([]byte("https://example.com/catalog.yaml")), profiles: profiles}
	const name = "stage-east"
	local := Profile{Project: "local"}
	f := &ProfilesFile{ActiveProfile: "dev", Profiles: map[string]Profile{"dev": local}}
	plan := c.Plan(f)
	if len(plan) != 1 || !plan[0].New || plan[0].Approval != "" {
		t.Fatalf("unexpected new profile plan: %+v", plan)
	}
	c.Apply(f, plan)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := WriteProfiles(path, f); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode: %v, %v", info, err)
	}
	f, err = ReadProfiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Profiles["dev"] != local || f.ActiveProfile != "dev" || len(c.Plan(f)) != 0 {
		t.Fatal("sync did not preserve the personal profile, selection or catalog baseline")
	}
	if got := (&Catalog{source: c.source, profiles: map[string]Profile{}}).Plan(f); len(got) != 0 {
		t.Fatal("profiles missing from the catalog must not be removed")
	}
	revised := maps.Clone(profiles)
	remote := profiles[name]
	remote.ClusterName = "new-cluster"
	revised[name] = remote
	update := &Catalog{source: c.source, profiles: revised}
	if plan := update.Plan(f); len(plan) != 1 || plan[0].New || plan[0].Approval != "" {
		t.Fatalf("clean update should not require approval: %+v", plan)
	}
	otherSource := &Catalog{source: digest([]byte("https://other.example.com/catalog.yaml")), profiles: profiles}
	if plan := otherSource.Plan(f); len(plan) != 1 || plan[0].Approval != "managed by another catalog URL" {
		t.Fatalf("expected source conflict: %+v", plan)
	}
	remote.KeycloakRealm = "DifferentRealm"
	revised[name] = remote
	if plan := update.Plan(f); len(plan) != 1 || plan[0].Approval != "deployment identity change" || strings.Join(plan[0].Identity, ",") != "OIDC issuer" {
		t.Fatalf("unexpected identity change: %+v", plan)
	}
	if err := f.AddProfile(name, local, true, false); err != nil {
		t.Fatal(err)
	}
	if plan := c.Plan(f); len(plan) != 1 || plan[0].Approval != "locally modified profile" {
		t.Fatalf("expected local changes to require approval: %+v", plan)
	}
	delete(f.ManagedProfiles, name)
	f.Profiles[name] = profiles[name]
	if plan := c.Plan(f); len(plan) != 1 || plan[0].Approval != "unmanaged local profile" {
		t.Fatalf("expected identical unmanaged profile to require adoption approval: %+v", plan)
	}
}
