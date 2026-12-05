package app

import (
	"strings"
	"testing"
)

func TestValidateAppliedMigrations(t *testing.T) {
	tests := []struct {
		name      string
		applied   []int64
		available map[int64]string
		wantError string
	}{
		{
			name:    "all applied migrations are present",
			applied: []int64{1, 2},
			available: map[int64]string{
				1: "001_initial_schema.sql",
				2: "002_add_feature.sql",
			},
		},
		{
			name:      "deleted applied migration is rejected",
			applied:   []int64{1, 2},
			available: map[int64]string{1: "001_initial_schema.sql"},
			wantError: "applied migration version 2 has no matching embedded SQL file",
		},
		{
			name:      "empty migration history is valid",
			available: map[int64]string{1: "001_initial_schema.sql"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAppliedMigrations(tt.applied, tt.available)
			if tt.wantError == "" {
				if err != nil {
					t.Fatalf("validateAppliedMigrations() error = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("validateAppliedMigrations() error = %v, want substring %q", err, tt.wantError)
			}
		})
	}
}
