package app

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestPostgreSQLMigrationChecksumMismatchFailsClosed(t *testing.T) {
	dsn := os.Getenv("S5M_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("S5M_TEST_DATABASE_URL is not configured")
	}

	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	var checksum string
	if err := store.db.QueryRowContext(ctx, `SELECT checksum FROM schema_migrations WHERE version=1`).Scan(&checksum); err != nil {
		t.Fatalf("read initial migration checksum: %v", err)
	}
	if checksum == "" {
		t.Fatal("initial migration checksum must be recorded")
	}

	if _, err := store.db.ExecContext(ctx, `UPDATE schema_migrations SET checksum=$1 WHERE version=1`, "intentionally-corrupted"); err != nil {
		t.Fatalf("corrupt checksum fixture: %v", err)
	}
	defer func() {
		if _, err := store.db.ExecContext(ctx, `UPDATE schema_migrations SET checksum=$1 WHERE version=1`, checksum); err != nil {
			t.Errorf("restore migration checksum fixture: %v", err)
		}
	}()

	err = store.migrate(ctx)
	if err == nil || !strings.Contains(err.Error(), "migration checksum mismatch") {
		t.Fatalf("migrate() error = %v, want checksum mismatch", err)
	}
}
