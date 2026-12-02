package cmd

import "testing"

func TestInvestigationCreatorLabel(t *testing.T) {
	for _, tt := range []struct {
		name string
		tags map[string]string
		want string
	}{
		{"PagerDuty incident", map[string]string{"PagerDutyIncidentID": "P123456"}, "PagerDuty (P123456)"},
		{"empty incident tag", map[string]string{"PagerDutyIncidentID": "", "username": "alice"}, "alice"},
		{"legacy UUID", map[string]string{"uuid": "legacy-id", "username": "alice"}, "legacy-id"},
		{"human username", map[string]string{"username": "alice"}, "alice"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := investigationCreatorLabel(tt.tags); got != tt.want {
				t.Fatalf("creator label = %q, want %q", got, tt.want)
			}
		})
	}
}
