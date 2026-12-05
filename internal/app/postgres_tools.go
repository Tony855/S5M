package app

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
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

	query := u.Query()
	username := query.Get("user")
	password := query.Get("password")
	hasPassword := password != ""
	if u.User != nil {
		username = u.User.Username()
		if userPassword, ok := u.User.Password(); ok {
			password, hasPassword = userPassword, true
		}
	}
	query.Del("password")
	u.RawQuery = query.Encode()
	if !hasPassword || password == "" {
		if u.User != nil {
			u.User = url.User(username)
		}
		return u.String(), "", func() {}, nil
	}
	if username == "" {
		return "", "", func() {}, fmt.Errorf("PostgreSQL URL username is required when a password is configured")
	}

	host := u.Hostname()
	if host == "" {
		host = query.Get("host")
	}
	if host == "" {
		host = "*"
	}
	port := u.Port()
	if port == "" {
		port = query.Get("port")
	}
	if port == "" {
		port = strconv.Itoa(5432)
	}
	database, err := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/"))
	if err != nil {
		return "", "", func() {}, fmt.Errorf("invalid PostgreSQL database path")
	}
	if database == "" {
		database = query.Get("dbname")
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
	fields := []string{host, port, database, username, password}
	for _, field := range fields {
		if strings.ContainsAny(field, "\r\n") {
			file.Close()
			cleanup()
			return "", "", func() {}, fmt.Errorf("PostgreSQL connection fields cannot contain newlines")
		}
	}
	// Escape colons and backslashes in each pgpass field, not the separators.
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

	if u.User != nil {
		u.User = url.User(username)
	}
	return u.String(), path, cleanup, nil
}

func setPostgresToolPasswordFile(cmd *exec.Cmd, passwordFile string) {
	if passwordFile == "" {
		return
	}
	env := os.Environ()
	filtered := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if strings.HasPrefix(entry, "PGPASSFILE=") {
			continue
		}
		filtered = append(filtered, entry)
	}
	cmd.Env = append(filtered, "PGPASSFILE="+passwordFile)
}
