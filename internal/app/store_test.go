package app

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPostgreSQLStoreCRUD(t *testing.T) {
	dsn := os.Getenv("S5M_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("S5M_TEST_DATABASE_URL is not configured")
	}

	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := store.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	reopened, err := OpenStore(dsn)
	if err != nil {
		t.Fatalf("idempotent OpenStore: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("close reopened store: %v", err)
	}

	suffix := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
	settingsKey := "integration_test_" + suffix
	username := "integration-test-user-" + suffix
	proxyName := "integration-test-proxy-" + suffix

	t.Cleanup(func() {
		if _, err := store.db.Exec(`DELETE FROM config_versions WHERE sha256 IN ($1,$2)`, "integration-test-"+suffix, "integration-test-"+suffix+"-tracked"); err != nil {
			t.Errorf("clean config version: %v", err)
		}
		if _, err := store.db.Exec(`DELETE FROM proxies WHERE name=$1`, proxyName); err != nil {
			t.Errorf("clean proxy: %v", err)
		}
		if _, err := store.db.Exec(`DELETE FROM users WHERE username=$1`, username); err != nil {
			t.Errorf("clean user: %v", err)
		}
		if _, err := store.db.Exec(`DELETE FROM settings WHERE key=$1`, settingsKey); err != nil {
			t.Errorf("clean setting: %v", err)
		}
	})

	if err := store.UpdateSettings(map[string]string{settingsKey: "value"}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	settings, err := store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings[settingsKey] != "value" {
		t.Fatalf("unexpected setting value: %#v", settings[settingsKey])
	}

	if err := store.CreateUser(username, "hash", "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := store.UserByUsername(username)
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	if user.Username != username || !user.Enabled {
		t.Fatalf("unexpected user: %#v", user)
	}

	proxy := &Proxy{
		Name: proxyName, Mode: "proxy", Type: "socks5",
		Server: "127.0.0.1", Port: 1080, SourceCIDR: "0.0.0.0/0",
		Extra: map[string]any{"udp": true}, Enabled: true,
	}
	if err := store.CreateProxy(proxy); err != nil {
		t.Fatalf("CreateProxy: %v", err)
	}
	if proxy.ID <= 0 {
		t.Fatalf("expected returned proxy id, got %d", proxy.ID)
	}
	proxies, err := store.ListProxies()
	if err != nil {
		t.Fatalf("ListProxies: %v", err)
	}
	found := false
	for _, p := range proxies {
		if p.ID == proxy.ID {
			found = true
			if p.Extra["udp"] != true {
				t.Fatalf("JSONB config not preserved: %#v", p.Extra)
			}
		}
	}
	if !found {
		t.Fatal("created proxy not found")
	}

	version, err := store.NextVersion()
	if err != nil {
		t.Fatalf("NextVersion: %v", err)
	}
	checksum := "integration-test-" + suffix
	if err := store.InsertVersion(version, checksum, "mode: rule", "published"); err != nil {
		t.Fatalf("InsertVersion: %v", err)
	}
	trackedVersion, err := store.CreateConfigVersion(checksum+"-tracked", "mode: rule\n", "publish_pending")
	if err != nil { t.Fatalf("CreateConfigVersion: %v", err) }
	if trackedVersion <= version { t.Fatalf("tracked version = %d, want > %d", trackedVersion, version) }
	if err := store.UpdateConfigVersionStatus(trackedVersion, "published"); err != nil {
		t.Fatalf("UpdateConfigVersionStatus: %v", err)
	}
	var status string
	if err := store.db.QueryRow(`SELECT status FROM config_versions WHERE version=$1`, trackedVersion).Scan(&status); err != nil {
		t.Fatalf("read tracked version status: %v", err)
	}
	if status != "published" { t.Fatalf("tracked version status = %q, want published", status) }
	yaml, err := store.VersionYAML(version)
	if err != nil || yaml != "mode: rule" {
		t.Fatalf("VersionYAML = %q, %v", yaml, err)
	}
}
