package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

type Store struct{ db *sql.DB }

type User struct {
	ID int64 `json:"id"`
	Username string `json:"username"`
	PasswordHash string `json:"-"`
	Role string `json:"role"`
	Enabled bool `json:"enabled"`
}

type Proxy struct {
	ID int64 `json:"id"`
	Name string `json:"name"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	Server string `json:"server"`
	Port int `json:"port"`
	SourceCIDR string `json:"source_cidr"`
	Extra map[string]any `json:"extra"`
	Enabled bool `json:"enabled"`
}

type ConfigVersion struct {
	ID int64 `json:"id"`
	Version int `json:"version"`
	SHA256 string `json:"sha256"`
	Status string `json:"status"`
	CreatedAt string `json:"created_at"`
}

func OpenStore(databaseURL string) (*Store, error) {
	if databaseURL == "" { return nil, fmt.Errorf("S5M_DATABASE_URL is required") }
	db, err := sql.Open("pgx", databaseURL)
	if err != nil { return nil, fmt.Errorf("open PostgreSQL: %w", err) }
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil { db.Close(); return nil, fmt.Errorf("connect PostgreSQL: %w", err) }
	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil { db.Close(); return nil, err }
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(734921805)`); err != nil { return fmt.Errorf("lock migrations: %w", err) }
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT PRIMARY KEY, checksum TEXT, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil { return err }
	if _, err = tx.ExecContext(ctx, `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT`); err != nil { return fmt.Errorf("add migration checksum column: %w", err) }

	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil { return fmt.Errorf("list migrations: %w", err) }
	seenVersions := make(map[int64]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") { continue }
		parts := strings.SplitN(entry.Name(), "_", 2)
		if len(parts) != 2 { return fmt.Errorf("invalid migration filename %q", entry.Name()) }
		version, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || version <= 0 { return fmt.Errorf("invalid migration version in %q", entry.Name()) }
		if previous, exists := seenVersions[version]; exists {
			return fmt.Errorf("duplicate migration version %d in %q and %q", version, previous, entry.Name())
		}
		seenVersions[version] = entry.Name()

		migration, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil { return fmt.Errorf("read migration %s: %w", entry.Name(), err) }
		sum := sha256.Sum256(migration)
		checksum := hex.EncodeToString(sum[:])

		var appliedChecksum sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT checksum FROM schema_migrations WHERE version=$1`, version).Scan(&appliedChecksum)
		if err != nil && err != sql.ErrNoRows { return fmt.Errorf("read migration %s status: %w", entry.Name(), err) }
		if err == nil {
			// Existing databases created before checksums were introduced are
			// adopted once; subsequent changes to an applied migration fail closed.
			if !appliedChecksum.Valid || appliedChecksum.String == "" {
				if _, err := tx.ExecContext(ctx, `UPDATE schema_migrations SET checksum=$1 WHERE version=$2`, checksum, version); err != nil {
					return fmt.Errorf("record legacy migration checksum %s: %w", entry.Name(), err)
				}
			} else if appliedChecksum.String != checksum {
				return fmt.Errorf("migration checksum mismatch for %s: applied=%s current=%s; add a new migration instead of editing an applied migration", entry.Name(), appliedChecksum.String, checksum)
			}
			continue
		}

		for _, statement := range strings.Split(string(migration), ";") {
			statement = strings.TrimSpace(statement)
			if statement == "" { continue }
			if _, err := tx.ExecContext(ctx, statement); err != nil { return fmt.Errorf("migration %s: %w", entry.Name(), err) }
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, checksum) VALUES ($1, $2)`, version, checksum); err != nil {
			return fmt.Errorf("record migration %s: %w", entry.Name(), err)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("list applied migrations: %w", err)
	}
	var appliedVersions []int64
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			rows.Close()
			return fmt.Errorf("read applied migration version: %w", err)
		}
		appliedVersions = append(appliedVersions, version)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate applied migrations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close applied migrations: %w", err)
	}
	if err := validateAppliedMigrations(appliedVersions, seenVersions); err != nil {
		return err
	}
	return tx.Commit()
}

func validateAppliedMigrations(applied []int64, available map[int64]string) error {
	for _, version := range applied {
		if _, ok := available[version]; !ok {
			return fmt.Errorf("applied migration version %d has no matching embedded SQL file; restore the migration file instead of deleting migration history", version)
		}
	}
	return nil
}

func (s *Store) GetSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key,value FROM settings`)
	if err != nil { return nil, err }
	defer rows.Close()
	res := make(map[string]string)
	for rows.Next() { var k,v string; if err := rows.Scan(&k,&v); err != nil { return nil, err }; res[k]=v }
	return res, rows.Err()
}

func (s *Store) UpdateSettings(updates map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	for k,v := range updates {
		if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`,k,v); err != nil { return err }
	}
	return tx.Commit()
}

func (s *Store) CountUsers() (int,error) { var n int; err:=s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); return n,err }

// CreateInitialAdminIfEmpty serializes first-admin bootstrap across all application replicas.
// The transaction-scoped advisory lock protects the empty-table check and insert as one operation.
func (s *Store) CreateInitialAdminIfEmpty(username, passwordHash string) (bool, error) {
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil { return false, fmt.Errorf("begin initial administrator transaction: %w", err) }
	defer tx.Rollback()
	if _, err := tx.ExecContext(context.Background(), `SELECT pg_advisory_xact_lock(734921806)`); err != nil {
		return false, fmt.Errorf("lock initial administrator bootstrap: %w", err)
	}
	var count int
	if err := tx.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return false, fmt.Errorf("check initial administrator: %w", err)
	}
	if count > 0 {
		if err := tx.Commit(); err != nil { return false, fmt.Errorf("finish initial administrator check: %w", err) }
		return false, nil
	}
	if passwordHash == "" { return false, fmt.Errorf("S5M_ADMIN_PASSWORD is required when initializing the first administrator") }
	if _, err := tx.ExecContext(context.Background(), `INSERT INTO users(username,password_hash,role) VALUES($1,$2,'admin')`, username, passwordHash); err != nil {
		return false, fmt.Errorf("insert initial administrator: %w", err)
	}
	if err := tx.Commit(); err != nil { return false, fmt.Errorf("commit initial administrator: %w", err) }
	return true, nil
}

func (s *Store) CreateUser(username,hash,role string) error {
	_,err:=s.db.Exec(`INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3)`,username,hash,role); return err
}

func (s *Store) UserByUsername(name string) (*User,error) {
	u:=&User{}
	err:=s.db.QueryRow(`SELECT id,username,password_hash,role,enabled FROM users WHERE username=$1`,name).Scan(&u.ID,&u.Username,&u.PasswordHash,&u.Role,&u.Enabled)
	if err!=nil{return nil,err}; return u,nil
}

func (s *Store) UpdatePassword(id int64,hash string) error {
	res,err:=s.db.Exec(`UPDATE users SET password_hash=$1 WHERE id=$2`,hash,id); if err!=nil{return err}
	n,err:=res.RowsAffected(); if err!=nil{return err}; if n==0{return sql.ErrNoRows}; return nil
}

func (s *Store) ListProxies() ([]Proxy,error) {
	rows,err:=s.db.Query(`SELECT id,name,mode,type,server,port,source_cidr,config_json,enabled FROM proxies ORDER BY id`)
	if err!=nil{return nil,err}; defer rows.Close()
	out:=make([]Proxy,0)
	for rows.Next(){
		var p Proxy; var extra []byte
		if err:=rows.Scan(&p.ID,&p.Name,&p.Mode,&p.Type,&p.Server,&p.Port,&p.SourceCIDR,&extra,&p.Enabled);err!=nil{return nil,err}
		p.Extra=map[string]any{}
		if len(extra)>0 { if err:=json.Unmarshal(extra,&p.Extra);err!=nil{return nil,fmt.Errorf("decode proxy %d config: %w",p.ID,err)} }
		out=append(out,p)
	}
	return out,rows.Err()
}

func (s *Store) CreateProxy(p *Proxy) error {
	extra,err:=json.Marshal(p.Extra); if err!=nil{return err}
	err=s.db.QueryRow(`INSERT INTO proxies(name,mode,type,server,port,source_cidr,config_json,enabled) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8) RETURNING id`,p.Name,p.Mode,p.Type,p.Server,p.Port,p.SourceCIDR,string(extra),p.Enabled).Scan(&p.ID)
	return err
}

func (s *Store) UpdateProxy(p *Proxy) error {
	extra,err:=json.Marshal(p.Extra); if err!=nil{return err}
	res,err:=s.db.Exec(`UPDATE proxies SET name=$1,mode=$2,type=$3,server=$4,port=$5,source_cidr=$6,config_json=$7::jsonb,enabled=$8 WHERE id=$9`,p.Name,p.Mode,p.Type,p.Server,p.Port,p.SourceCIDR,string(extra),p.Enabled,p.ID)
	if err!=nil{return err}; n,err:=res.RowsAffected(); if err!=nil{return err}; if n==0{return sql.ErrNoRows}; return nil
}

func (s *Store) DeleteProxy(id int64) error {
	res,err:=s.db.Exec(`DELETE FROM proxies WHERE id=$1`,id); if err!=nil{return err}
	n,err:=res.RowsAffected(); if err!=nil{return err}; if n==0{return sql.ErrNoRows}; return nil
}

func (s *Store) NextVersion() (int,error) {
	var v int
	err:=s.db.QueryRow(`SELECT nextval('config_version_seq')`).Scan(&v); return v,err
}

func (s *Store) InsertVersion(v int,sha,yml,status string) error {
	_,err:=s.db.Exec(`INSERT INTO config_versions(version,sha256,yaml_text,status) VALUES($1,$2,$3,$4)`,v,sha,yml,status); return err
}

func (s *Store) CreateConfigVersion(sha, yml, status string) (int, error) {
	var version int
	err := s.db.QueryRow(`INSERT INTO config_versions(version,sha256,yaml_text,status) VALUES(nextval('config_version_seq'),$1,$2,$3) RETURNING version`, sha, yml, status).Scan(&version)
	if err != nil { return 0, fmt.Errorf("insert config version: %w", err) }
	return version, nil
}

func (s *Store) UpdateConfigVersionStatus(version int, status string) error {
	result, err := s.db.Exec(`UPDATE config_versions SET status=$1 WHERE version=$2`, status, version)
	if err != nil { return err }
	rows, err := result.RowsAffected()
	if err != nil { return err }
	if rows == 0 { return sql.ErrNoRows }
	return nil
}

func (s *Store) ListVersions(limit int) ([]ConfigVersion,error) {
	rows,err:=s.db.Query(`SELECT id,version,sha256,status,created_at FROM config_versions ORDER BY version DESC LIMIT $1`,limit)
	if err!=nil{return nil,err}; defer rows.Close()
	out:=make([]ConfigVersion,0)
	for rows.Next(){var v ConfigVersion; if err:=rows.Scan(&v.ID,&v.Version,&v.SHA256,&v.Status,&v.CreatedAt);err!=nil{return nil,err}; out=append(out,v)}
	return out,rows.Err()
}

func (s *Store) VersionYAML(version int) (string,error) {
	var y string; err:=s.db.QueryRow(`SELECT yaml_text FROM config_versions WHERE version=$1`,version).Scan(&y); return y,err
}
