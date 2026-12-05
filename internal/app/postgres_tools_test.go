package app

import (
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestPostgresToolDSNDoesNotExposePassword(t *testing.T) {
	const secret = "p@ss:word\\tail"
	raw := "postgresql://admin:" + url.QueryEscape(secret) + "@db.example:5433/s5m?sslmode=require"
	sanitized, passwordFile, cleanup, err := postgresToolDSN(raw)
	if err != nil {
		t.Fatalf("postgresToolDSN: %v", err)
	}
	defer cleanup()

	if strings.Contains(sanitized, secret) || strings.Contains(sanitized, url.QueryEscape(secret)) {
		t.Fatalf("sanitized DSN exposes the password: %q", sanitized)
	}
	parsed, err := url.Parse(sanitized)
	if err != nil {
		t.Fatalf("parse sanitized DSN: %v", err)
	}
	if _, hasPassword := parsed.User.Password(); hasPassword {
		t.Fatal("sanitized DSN still contains a password")
	}
	if parsed.Query().Get("sslmode") != "require" {
		t.Fatalf("connection options were not preserved: %q", sanitized)
	}
	if passwordFile == "" {
		t.Fatal("expected a pgpass file for a password-protected URL")
	}
	info, err := os.Stat(passwordFile)
	if err != nil {
		t.Fatalf("stat pgpass file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("pgpass permissions = %o, want 600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(passwordFile)
	if err != nil {
		t.Fatalf("read pgpass file: %v", err)
	}
	if !strings.Contains(string(contents), "db.example:5433:s5m:admin:p@ss\\:word\\\\tail") {
		t.Fatalf("pgpass contents do not contain correctly escaped credentials: %q", contents)
	}
}

func TestPostgresToolDSNWithoutPasswordNeedsNoPasswordFile(t *testing.T) {
	sanitized, passwordFile, cleanup, err := postgresToolDSN("postgres://admin@localhost/s5m?sslmode=disable")
	if err != nil {
		t.Fatalf("postgresToolDSN: %v", err)
	}
	defer cleanup()
	if passwordFile != "" {
		t.Fatalf("password file = %q, want empty", passwordFile)
	}
	if strings.Contains(sanitized, "admin:") {
		t.Fatalf("unexpected credential separator in sanitized DSN: %q", sanitized)
	}
}

func TestPostgresToolDSNRedactsQueryPassword(t *testing.T) {
	raw := "postgresql://db.example/s5m?user=admin&password=query-secret&sslmode=require"
	sanitized, passwordFile, cleanup, err := postgresToolDSN(raw)
	if err != nil {
		t.Fatalf("postgresToolDSN: %v", err)
	}
	defer cleanup()
	if strings.Contains(sanitized, "query-secret") || strings.Contains(sanitized, "password=") {
		t.Fatalf("sanitized DSN exposes query credentials: %q", sanitized)
	}
	if passwordFile == "" {
		t.Fatal("expected a pgpass file for query password")
	}
	contents, err := os.ReadFile(passwordFile)
	if err != nil {
		t.Fatalf("read pgpass file: %v", err)
	}
	if !strings.Contains(string(contents), "db.example:5432:s5m:admin:query-secret") {
		t.Fatalf("pgpass file does not contain query credentials: %q", contents)
	}
}

func TestSetPostgresToolPasswordFileOverridesInheritedValue(t *testing.T) {
	t.Setenv("PGPASSFILE", "/unsafe/inherited.pgpass")
	cmd := exec.Command("pg_dump")
	setPostgresToolPasswordFile(cmd, "/private/generated.pgpass")
	count := 0
	for _, entry := range cmd.Env {
		if strings.HasPrefix(entry, "PGPASSFILE=") {
			count++
			if entry != "PGPASSFILE=/private/generated.pgpass" {
				t.Fatalf("PGPASSFILE = %q, want generated file", entry)
			}
		}
	}
	if count != 1 {
		t.Fatalf("PGPASSFILE entries = %d, want exactly one", count)
	}
}
