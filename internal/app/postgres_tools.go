package app

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// postgresToolDSN removes credentials from the process argument and, when needed,
// writes the password to a private libpq password file for pg_dump/pg_restore.
func postgresToolDSN(databaseURL string) (string, string, func(), error) {
	u, err := url.Parse(databaseURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", "", func() {}, fmt.Errorf("S5M_DATABASE_URL must be a valid PostgreSQL URL")
	}
	if u.User == nil {
		return u.String(), "", func() {}, nil
	}
	username := u.User.Username()
	password, hasPassword := u.User.Password()
	if !hasPassword || password == "" {
		u.User = url.User(username)
		return u.String(), "", func() {}, nil
	}
	if username == "" {
		return "", "", func() {}, fmt.Errorf("PostgreSQL URL username is required when a password is configured")
	}

	host := u.Hostname()
	if host == "" {
		host = "*"
	}
	port := u.Port()
	if port == "" {
		port = strconv.Itoa(5432)
	}
	database, err := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/"))
	if err != nil {
		return "", "", func() {}, fmt.Errorf("invalid PostgreSQL database path")
	}
	if database == "" {
		database = "*"
	}

	file, err := os.CreateTemp("", "s5m-pgpass-*")
	if err != nil {
		return "", "", func() {}, fmt.Errorf("create PostgreSQL password file: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		cleanup()
		return "", "", func() {}, fmt.Errorf("secure PostgreSQL password file: %w", err)
	}
	// Escape colons and backslashes in each pgpass field, not the separators.
	fields := []string{host, port, database, username, password}
	for _, field := range fields {
		if strings.ContainsAny(field, "\\r\\n") {
			file.Close()
			cleanup()
			return "", "", func() {}, fmt.Errorf("PostgreSQL connection fields cannot contain newlines")
		}
	}
	for i := range fields {
		fields[i] = strings.ReplaceAll(fields[i], "\\", "\\\\")
		fields[i] = strings.ReplaceAll(fields[i], ":", "\\:")
	}
	line := strings.Join(fields, ":") + "\n"
	if _, err := file.WriteString(line); err != nil {
		file.Close()
		cleanup()
		return "", "", func() {}, fmt.Errorf("write PostgreSQL password file: %w", err)
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", "", func() {}, fmt.Errorf("close PostgreSQL password file: %w", err)
	}

	u.User = url.User(username)
	return u.String(), path, cleanup, nil
}
