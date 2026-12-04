package app

import (
	"context"
	"os"
	"testing"
)

func TestPostgreSQLStoreCRUD(t *testing.T) {
	dsn := os.Getenv("S5M_TEST_DATABASE_URL")
	if dsn == "" { t.Skip("S5M_TEST_DATABASE_URL is not configured") }
	store, err := OpenStore(dsn)
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.Close()
	if err := store.Ping(context.Background()); err != nil { t.Fatalf("Ping: %v", err) }
	reopened, err := OpenStore(dsn)
	if err != nil { t.Fatalf("idempotent OpenStore: %v", err) }
	if err := reopened.Close(); err != nil { t.Fatalf("close reopened store: %v", err) }

	if err := store.UpdateSettings(map[string]string{"tun_enable":"true","test_key":"value"}); err != nil { t.Fatalf("UpdateSettings: %v",err) }
	settings,err:=store.GetSettings()
	if err!=nil { t.Fatalf("GetSettings: %v",err) }
	if settings["tun_enable"]!="true" || settings["test_key"]!="value" { t.Fatalf("unexpected settings: %#v",settings) }

	username:="integration-test-user"
	_,_ = store.db.Exec(`DELETE FROM users WHERE username=$1`,username)
	if err:=store.CreateUser(username,"hash","admin");err!=nil { t.Fatalf("CreateUser: %v",err) }
	user,err:=store.UserByUsername(username)
	if err!=nil { t.Fatalf("UserByUsername: %v",err) }
	if user.Username!=username || !user.Enabled { t.Fatalf("unexpected user: %#v",user) }

	proxy:=&Proxy{Name:"integration-test-proxy",Mode:"proxy",Type:"socks5",Server:"127.0.0.1",Port:1080,SourceCIDR:"0.0.0.0/0",Extra:map[string]any{"udp":true},Enabled:true}
	_,_ = store.db.Exec(`DELETE FROM proxies WHERE name=$1`,proxy.Name)
	if err:=store.CreateProxy(proxy);err!=nil { t.Fatalf("CreateProxy: %v",err) }
	if proxy.ID<=0 { t.Fatalf("expected returned proxy id, got %d",proxy.ID) }
	proxies,err:=store.ListProxies()
	if err!=nil { t.Fatalf("ListProxies: %v",err) }
	found:=false
	for _,p:=range proxies { if p.ID==proxy.ID { found=true; if p.Extra["udp"]!=true { t.Fatalf("JSONB config not preserved: %#v",p.Extra) } } }
	if !found { t.Fatal("created proxy not found") }

	version,err:=store.NextVersion()
	if err!=nil { t.Fatalf("NextVersion: %v",err) }
	if err:=store.InsertVersion(version,"sha","mode: rule","published");err!=nil { t.Fatalf("InsertVersion: %v",err) }
	yaml,err:=store.VersionYAML(version)
	if err!=nil || yaml!="mode: rule" { t.Fatalf("VersionYAML = %q, %v",yaml,err) }
}
