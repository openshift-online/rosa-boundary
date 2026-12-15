package config

import (
	"strings"
	"testing"
)

func TestNormalizeEnvironmentAliases(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"prod", "prod"},
		{"production", "prod"},
		{"PRD", "prod"},
		{" stage ", "stage"},
		{"staging", "stage"},
		{"Stg", "stage"},
		{"dev", "dev"},
	} {
		got, err := NormalizeEnvironment(tc.value)
		if err != nil {
			t.Errorf("NormalizeEnvironment(%q) error = %v", tc.value, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeEnvironment(%q) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestNormalizeEnvironmentRejectsUndeployedStages(t *testing.T) {
	for _, value := range []string{"", "integration", "production-east"} {
		if _, err := NormalizeEnvironment(value); err == nil || !strings.Contains(err.Error(), "use prod, stage, or dev") {
			t.Errorf("NormalizeEnvironment(%q) error = %v, want unsupported environment error", value, err)
		}
	}
}
