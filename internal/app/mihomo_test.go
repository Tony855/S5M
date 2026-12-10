package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReloadMihomoUsesConfiguredPathAndBearerToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/configs" || r.URL.Query().Get("force") != "true" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-secret" {
			t.Errorf("Authorization = %q", got)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		if body["path"] != "/shared/mihomo/config.yaml" {
			t.Errorf("config path = %q", body["path"])
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	a := &App{cfg: Config{MihomoAPI: server.URL, MihomoSecret: "test-secret", MihomoConfigPath: "/shared/mihomo/config.yaml"}}
	if err := a.ReloadMihomo(); err != nil {
		t.Fatalf("ReloadMihomo: %v", err)
	}
}

func TestReloadMihomoReturnsBoundedAPIError(t *testing.T) {
	const message = "invalid config"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, message, http.StatusBadRequest)
	}))
	defer server.Close()

	a := &App{cfg: Config{MihomoAPI: server.URL, MihomoConfigPath: "/config.yaml"}}
	err := a.ReloadMihomo()
	if err == nil || !strings.Contains(err.Error(), message) || !strings.Contains(err.Error(), "400") {
		t.Fatalf("ReloadMihomo error = %v, want HTTP 400 with response body", err)
	}
}

func TestReloadMihomoContextCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := &App{cfg: Config{MihomoAPI: server.URL, MihomoConfigPath: "/config.yaml"}}
	if err := a.ReloadMihomoContext(ctx); err == nil {
		t.Fatal("ReloadMihomoContext with canceled context should fail")
	}
}
