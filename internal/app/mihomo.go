package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const mihomoRequestTimeout = 10 * time.Second

func (a *App) mihomoReqContext(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	url := strings.TrimRight(a.cfg.MihomoAPI, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.cfg.MihomoSecret != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.MihomoSecret)
	}
	return (&http.Client{Timeout: mihomoRequestTimeout}).Do(req)
}

func (a *App) mihomoReq(method, path string, body io.Reader) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), mihomoRequestTimeout)
	defer cancel()
	return a.mihomoReqContext(ctx, method, path, body)
}

func (a *App) ReloadMihomo() error {
	ctx, cancel := context.WithTimeout(context.Background(), mihomoRequestTimeout)
	defer cancel()
	return a.ReloadMihomoContext(ctx)
}

func (a *App) ReloadMihomoContext(ctx context.Context) error {
	body := fmt.Sprintf(`{"path":%q}`, a.cfg.MihomoConfigPath)
	resp, err := a.mihomoReqContext(ctx, http.MethodPut, "/configs?force=true", strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("请求 Mihomo 重载配置失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return fmt.Errorf("Mihomo 重载配置失败，HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (a *App) MihomoInfo() map[string]any {
	out := map[string]any{"online": false}
	resp, err := a.mihomoReq(http.MethodGet, "/version", nil)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		out["error"] = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return out
	}
	var version map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&version); err == nil {
		out["online"] = true
		out["version"] = version
	} else {
		out["error"] = fmt.Sprintf("decode Mihomo version response: %v", err)
	}
	return out
}
