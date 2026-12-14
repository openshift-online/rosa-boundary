package store

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

// TestPostgresStore runs the full Store contract against the PostgreSQL
// implementation. It requires a running Postgres instance pointed to by the
// TEST_POSTGRES_URL environment variable and is skipped when that variable is
// absent, keeping the default `go test ./...` fast without Docker.
//
// Example:
//
//	TEST_POSTGRES_URL="postgres://postgres:postgres@localhost:5432/trusted_actions_test?sslmode=disable" \
//	    go test ./internal/store/...
func TestPostgresStore(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_URL not set — skipping Postgres integration tests")
	}

	runStoreTestSuite(t, func(t *testing.T) Store {
		t.Helper()
		ctx := context.Background()
		s, err := NewPostgresStore(ctx, dsn, PostgresConfig{
			MaxOpenConns: 5,
			MaxIdleConns: 2,
		}, logrus.New())
		if err != nil {
			t.Fatalf("failed to create PostgresStore: %v", err)
		}
		t.Cleanup(func() {
			_, _ = s.db.ExecContext(ctx, `
				DROP TABLE IF EXISTS audit_entries;
				DROP TABLE IF EXISTS executions_output;
				DROP TABLE IF EXISTS executions;
				DROP TABLE IF EXISTS schema_migrations;
			`)
			if err := s.Close(); err != nil {
				t.Errorf("failed to close PostgresStore: %v", err)
			}
		})
		return s
	})
}

// TestPostgresStore_ClaimNextExecutionConcurrent proves that concurrent
// claimants against the same Postgres database never receive the same
// execution: FOR UPDATE SKIP LOCKED hands each worker a distinct pending row.
// It requires TEST_POSTGRES_URL and is skipped otherwise.
func TestPostgresStore_ClaimNextExecutionConcurrent(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_URL not set — skipping Postgres integration tests")
	}

	const claimants = 8

	ctx := context.Background()
	s, err := NewPostgresStore(ctx, dsn, PostgresConfig{
		MaxOpenConns: claimants + 1,
		MaxIdleConns: claimants + 1,
	}, logrus.New())
	if err != nil {
		t.Fatalf("failed to create PostgresStore: %v", err)
	}
	defer func() {
		_, _ = s.db.ExecContext(ctx, `
			DROP TABLE IF EXISTS audit_entries;
			DROP TABLE IF EXISTS executions_output;
			DROP TABLE IF EXISTS executions;
			DROP TABLE IF EXISTS schema_migrations;
		`)
		if err := s.Close(); err != nil {
			t.Errorf("failed to close PostgresStore: %v", err)
		}
	}()

	for range claimants {
		if err := s.CreateExecution(ctx, testExecution("cluster-info", "cluster-1")); err != nil {
			t.Fatalf("CreateExecution failed: %v", err)
		}
	}

	var wg sync.WaitGroup
	claimed := make([]uuid.UUID, claimants)
	errs := make([]error, claimants)
	for i := range claimants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			exec, err := s.ClaimNextExecution(ctx)
			if err != nil {
				errs[i] = err
				return
			}
			claimed[i] = exec.ID
		}()
	}
	wg.Wait()

	seen := make(map[uuid.UUID]int, claimants)
	for i := range claimants {
		if errs[i] != nil {
			t.Errorf("claim %d failed: %v", i, errs[i])
			continue
		}
		if claimed[i] == uuid.Nil {
			t.Errorf("claim %d returned an empty id", i)
			continue
		}
		if prev, ok := seen[claimed[i]]; ok {
			t.Errorf("claims %d and %d returned the same execution %s", prev, i, claimed[i])
		}
		seen[claimed[i]] = i
	}
	if len(seen) != claimants {
		t.Fatalf("claimed %d distinct executions, want %d", len(seen), claimants)
	}

	if _, err := s.ClaimNextExecution(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound after all executions are claimed, got %v", err)
	}
}

// TestPostgresStore_MigrationsIdempotent verifies that running migrations
// twice against Postgres does not error.
func TestPostgresStore_MigrationsIdempotent(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_URL not set — skipping Postgres integration tests")
	}

	ctx := context.Background()
	s, err := NewPostgresStore(ctx, dsn, PostgresConfig{}, logrus.New())
	if err != nil {
		t.Fatalf("NewPostgresStore failed: %v", err)
	}
	defer func() {
		_, _ = s.db.ExecContext(ctx, `
			DROP TABLE IF EXISTS audit_entries;
			DROP TABLE IF EXISTS executions_output;
			DROP TABLE IF EXISTS executions;
			DROP TABLE IF EXISTS schema_migrations;
		`)
		_ = s.Close()
	}()

	if err := runMigrations(ctx, s.db, "postgres"); err != nil {
		t.Fatalf("running migrations a second time should not error: %v", err)
	}
}
