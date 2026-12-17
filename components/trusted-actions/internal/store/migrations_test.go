package store

import (
	"sort"
	"strings"
	"testing"
)

func TestMigrations_DialectParity(t *testing.T) {
	// migrationDialects lists every dialect that ships embedded migrations. The
	// runner in migrations.go reads from the same embed.FS, so these tests need
	// no database, network, or container.
	migrationDialects := []string{"sqlite", "postgres"}

	ups := make(map[string]map[string]bool, len(migrationDialects))
	downs := make(map[string]map[string]bool, len(migrationDialects))

	for _, dialect := range migrationDialects {
		t.Run(dialect, func(t *testing.T) {
			ups[dialect] = migrationVersions(t, dialect, ".up.sql")
			downs[dialect] = migrationVersions(t, dialect, ".down.sql")

			for _, version := range sortedVersions(ups[dialect]) {
				if !downs[dialect][version] {
					t.Errorf("dialect %q: migration version %q has no down migration (missing migrations/%s/%s.down.sql)", dialect, version, dialect, version)
				}
			}
			for _, version := range sortedVersions(downs[dialect]) {
				if !ups[dialect][version] {
					t.Errorf("dialect %q: down migration version %q has no up migration (missing migrations/%s/%s.up.sql)", dialect, version, dialect, version)
				}
			}
		})
	}

	// Every version that appears in any dialect must appear in all of them.
	all := make(map[string]bool)
	for _, dialect := range migrationDialects {
		for version := range ups[dialect] {
			all[version] = true
		}
	}
	if len(all) == 0 {
		t.Fatalf("no up migrations found for dialects %v; the embedded migration directories are empty or misnamed", migrationDialects)
	}

	for _, version := range sortedVersions(all) {
		for _, dialect := range migrationDialects {
			if !ups[dialect][version] {
				t.Errorf("dialect %q: migration version %q is missing (present in another dialect but has no migrations/%s/%s.up.sql)", dialect, version, dialect, version)
			}
		}
	}
}

// migrationVersions returns the set of versions for the given dialect and
// filename suffix, using the same listing helper as the migration runner.
func migrationVersions(t *testing.T, dialect, suffix string) map[string]bool {
	t.Helper()

	names, err := listMigrations(dialect, suffix)
	if err != nil {
		t.Fatalf("listing %q migrations for dialect %q: %v", suffix, dialect, err)
	}

	versions := make(map[string]bool, len(names))
	for _, name := range names {
		versions[strings.TrimSuffix(name, suffix)] = true
	}
	return versions
}

func sortedVersions(versions map[string]bool) []string {
	sorted := make([]string, 0, len(versions))
	for version := range versions {
		sorted = append(sorted, version)
	}
	sort.Strings(sorted)
	return sorted
}
