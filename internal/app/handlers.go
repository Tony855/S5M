package app

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	slog.Error("API 报错", "code", code, "msg", msg)
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, "参数错误")
		return
	}
	u, err := a.store.UserByUsername(in.Username)
	if err != nil || !u.Enabled || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Password)) != nil {
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	tok, _ := a.signToken(u)
	writeJSON(w, 200, map[string]any{"token": tok, "user": u})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, currentUser(r))
}

func (a *App) handlePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := decode(r, &in); err != nil || len(in.New) < 6 {
		writeErr(w, 400, "新密码至少 6 位")
		return
	}
	cu := currentUser(r)
	u, err := a.store.UserByUsername(cu.Username)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Old)) != nil {
		writeErr(w, 401, "原密码错误")
		return
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(in.New), bcrypt.DefaultCost)
	if err := a.store.UpdatePassword(u.ID, string(h)); err != nil { writeErr(w, 500, "密码更新失败"); return }
	writeJSON(w, 200, map[string]string{"message": "密码已更新"})
}

func (a *App) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, 500, "读取设置失败"); return }
	writeJSON(w, 200, settings)
}

func (a *App) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, "参数错误")
		return
	}
	if err := a.store.UpdateSettings(in); err != nil { writeErr(w, 500, "保存设置失败"); return }
	writeJSON(w, 200, map[string]string{"message": "设置已保存"})
}

func (a *App) handleListProxies(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListProxies()
	if err != nil { writeErr(w, 500, "读取代理节点失败"); return }
	writeJSON(w, 200, list)
}

func (a *App) validateProxy(p *Proxy) string {
	if p.Name == "" {
		return "名称不能为空"
	}
	if p.Mode == "" {
		p.Mode = "proxy"
	}
	switch p.Mode {
	case "proxy", "china", "game":
		if p.Type == "" || p.Server == "" {
			return "代理模式必须填写类型和服务器"
		}
	case "direct", "reject":
		// These modes do not emit a proxy entry, but the persisted port
		// column still has a strict PostgreSQL range constraint.
	default:
		return "不支持的节点模式"
	}
	if p.Port < 1 || p.Port > 65535 {
		return "端口必须在 1 到 65535 之间"
	}
	if p.SourceCIDR == "" {
		p.SourceCIDR = "0.0.0.0/0"
	}
	if _, _, err := net.ParseCIDR(p.SourceCIDR); err != nil {
		return "源 IP 必须是合法 CIDR"
	}
	return ""
}

func (a *App) handleCreateProxy(w http.ResponseWriter, r *http.Request) {
	var p Proxy
	if err := decode(r, &p); err != nil {
		writeErr(w, 400, "参数错误")
		return
	}
	if msg := a.validateProxy(&p); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if p.Extra == nil {
		p.Extra = map[string]any{}
	}
	if err := a.store.CreateProxy(&p); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (a *App) handleUpdateProxy(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var p Proxy
	if err := decode(r, &p); err != nil {
		writeErr(w, 400, "参数错误")
		return
	}
	p.ID = id
	if msg := a.validateProxy(&p); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if p.Extra == nil {
		p.Extra = map[string]any{}
	}
	if err := a.store.UpdateProxy(&p); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (a *App) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := a.store.DeleteProxy(id); err != nil { if err == sql.ErrNoRows { writeErr(w, 404, "节点不存在") } else { writeErr(w, 500, "删除节点失败") }; return }
	writeJSON(w, 200, map[string]string{"message": "已删除"})
}

func (a *App) handlePreview(w http.ResponseWriter, r *http.Request) {
	yml, err := a.BuildConfig()
	if err != nil { writeErr(w, 500, "生成配置失败"); return }
	writeJSON(w, 200, map[string]string{"yaml": yml})
}

func (a *App) handlePublish(w http.ResponseWriter, r *http.Request) {
	cv, err := a.Publish()
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "message": err.Error(), "version": cv})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "发布成功", "version": cv})
}

func (a *App) handleVersions(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListVersions(30)
	if err != nil { writeErr(w, 500, "读取配置版本失败"); return }
	writeJSON(w, 200, list)
}

func (a *App) handleRollback(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Version int `json:"version"`
	}
	if err := decode(r, &in); err != nil || in.Version <= 0 {
		writeErr(w, 400, "无效")
		return
	}
	cv, err := a.Rollback(in.Version)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "message": err.Error(), "version": cv})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "回滚成功", "version": cv})
}

func (a *App) handleOverview(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListProxies()
	if err != nil { writeErr(w, 500, "读取代理节点失败"); return }
	enabled := 0
	for _, p := range list {
		if p.Enabled {
			enabled++
		}
	}
	writeJSON(w, 200, map[string]any{"mihomo": a.MihomoInfo(), "proxy_total": len(list), "proxy_enabled": enabled})
}

// ================= 更新内核逻辑 =================
func (a *App) handleUpdateMihomo(w http.ResponseWriter, r *http.Request) {
	const binaryPath = "/opt/mihomo/mihomo"
	ctx := r.Context()

	currentOutput, err := exec.CommandContext(ctx, binaryPath, "-v").CombinedOutput()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取当前 Mihomo 版本失败: "+strings.TrimSpace(string(currentOutput)))
		return
	}
	versionPattern := regexp.MustCompile(`Mihomo Meta (v[0-9]+\.[0-9]+\.[0-9]+)`)
	currentMatches := versionPattern.FindStringSubmatch(string(currentOutput))
	if len(currentMatches) != 2 {
		writeErr(w, http.StatusInternalServerError, "无法识别当前 Mihomo 版本")
		return
	}
	currentVersion := currentMatches[1]

	client := &http.Client{Timeout: 5 * time.Minute}
	metadataRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest", nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建版本检查请求失败")
		return
	}
	metadataRequest.Header.Set("User-Agent", "S5M-Next")
	metadataRequest.Header.Set("Accept", "application/vnd.github+json")
	response, err := client.Do(metadataRequest)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "检查 Mihomo 更新失败: "+err.Error())
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("GitHub 版本接口返回 HTTP %d", response.StatusCode))
		return
	}

	var release struct {
		TagName string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&release); err != nil {
		writeErr(w, http.StatusBadGateway, "解析 Mihomo 版本信息失败")
		return
	}
	if !versionPattern.MatchString("Mihomo Meta "+release.TagName) {
		writeErr(w, http.StatusBadGateway, "GitHub 返回了无效的 Mihomo 版本号")
		return
	}
	if currentVersion == release.TagName {
		writeJSON(w, http.StatusOK, map[string]string{"message": "当前已是最新版本 " + release.TagName, "status": "latest"})
		return
	}

	expectedName := "mihomo-linux-amd64-compatible-" + release.TagName + ".gz"
	var assetURL, assetDigest string
	for _, asset := range release.Assets {
		if asset.Name == expectedName {
			assetURL, assetDigest = asset.BrowserDownloadURL, asset.Digest
			break
		}
	}
	if assetURL == "" || assetDigest == "" {
		writeErr(w, http.StatusBadGateway, "未找到带 SHA256 摘要的 Linux amd64 兼容版安装包")
		return
	}
	parsedAssetURL, err := url.Parse(assetURL)
	if err != nil || parsedAssetURL.Scheme != "https" || parsedAssetURL.Host != "github.com" || !strings.HasPrefix(parsedAssetURL.Path, "/MetaCubeX/mihomo/releases/download/") {
		writeErr(w, http.StatusBadGateway, "GitHub 返回了不受信任的 Mihomo 下载地址")
		return
	}

	stagedPath, err := downloadVerifiedMihomo(ctx, client, assetURL, assetDigest, filepath.Dir(binaryPath))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "下载或校验 Mihomo 更新包失败: "+err.Error())
		return
	}
	defer os.Remove(stagedPath)

	stagedOutput, err := exec.CommandContext(ctx, stagedPath, "-v").CombinedOutput()
	if err != nil {
		writeErr(w, http.StatusBadGateway, "更新程序无法启动: "+strings.TrimSpace(string(stagedOutput)))
		return
	}
	stagedMatches := versionPattern.FindStringSubmatch(string(stagedOutput))
	if len(stagedMatches) != 2 || stagedMatches[1] != release.TagName {
		writeErr(w, http.StatusBadGateway, "更新程序版本与 GitHub 发布版本不匹配")
		return
	}

	if output, err := runMihomoSystemctl("stop"); err != nil {
		writeErr(w, http.StatusInternalServerError, "停止 Mihomo 服务失败: "+strings.TrimSpace(string(output)))
		return
	}
	if err := os.Rename(stagedPath, binaryPath); err != nil {
		_, _ = runMihomoSystemctl("start")
		writeErr(w, http.StatusInternalServerError, "替换 Mihomo 程序失败: "+err.Error())
		return
	}
	if output, err := runMihomoSystemctl("start"); err != nil {
		writeErr(w, http.StatusInternalServerError, "新版本已安装，但 Mihomo 服务启动失败: "+strings.TrimSpace(string(output)))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已验证并更新至 " + release.TagName, "status": "updated"})
}

// ================= 批量导入解析器 =================
func parseProxyLine(line string) (*Proxy, error) {
	p := &Proxy{Mode: "proxy", SourceCIDR: "0.0.0.0/0", Enabled: true, Extra: map[string]any{}}
	if idx := strings.Index(line, "#"); idx != -1 {
		if unescaped, err := url.QueryUnescape(line[idx+1:]); err == nil {
			p.Name = unescaped
		} else {
			p.Name = line[idx+1:]
		}
		line = line[:idx]
	}
	schemeIdx := strings.Index(line, "://")
	if schemeIdx == -1 {
		return nil, fmt.Errorf("缺少协议前缀")
	}
	p.Type = line[:schemeIdx]
	line = line[schemeIdx+3:]

	var hostport string
	if atIdx := strings.LastIndex(line, "@"); atIdx != -1 {
		auth := line[:atIdx]
		hostport = line[atIdx+1:]
		if auth != ":" && auth != "" {
			parts := strings.SplitN(auth, ":", 2)
			if len(parts) > 0 && parts[0] != "" {
				p.Extra["username"] = parts[0]
			}
			if len(parts) > 1 && parts[1] != "" {
				p.Extra["password"] = parts[1]
			}
		}
	} else {
		hostport = line
	}

	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		if lastColon := strings.LastIndex(hostport, ":"); lastColon != -1 {
			host = hostport[:lastColon]
			portStr = hostport[lastColon+1:]
		} else {
			return nil, fmt.Errorf("无法解析主机和端口: %s", err)
		}
	}

	p.Server = host
	p.Port, err = strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("端口不合法: %s", portStr)
	}

	if p.Name == "" {
		p.Name = fmt.Sprintf("%s-%s:%d", p.Type, p.Server, p.Port)
	}
	if p.Type == "vless" || p.Type == "vmess" || p.Type == "trojan" || p.Type == "socks5" {
		p.Extra["udp"] = true
	}
	return p, nil
}

func (a *App) handleImportProxies(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Content string `json:"content"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, "参数错误")
		return
	}

	successCount := 0
	var failReasons []string
	content := strings.TrimSpace(in.Content)

	type jsonImportServer struct {
		Server   string `json:"server"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
		UDP      bool   `json:"udp"`
	}
	type jsonImportConfig struct {
		Protocol string             `json:"protocol"`
		Servers  []jsonImportServer `json:"servers"`
	}
	var jsonCfg jsonImportConfig

	if err := json.Unmarshal([]byte(content), &jsonCfg); err == nil && len(jsonCfg.Servers) > 0 {
		for _, s := range jsonCfg.Servers {
			p := Proxy{Name: fmt.Sprintf("%s-%d", s.Server, s.Port), Mode: "proxy", Type: "socks5", Server: s.Server, Port: s.Port, SourceCIDR: "0.0.0.0/0", Enabled: true, Extra: map[string]any{"udp": s.UDP}}
			if s.Username != "" {
				p.Extra["username"] = s.Username
			}
			if s.Password != "" {
				p.Extra["password"] = s.Password
			}
			if err := a.store.CreateProxy(&p); err != nil {
				p.Name = fmt.Sprintf("%s-%d-%d", s.Server, s.Port, time.Now().UnixNano())
				if err := a.store.CreateProxy(&p); err != nil {
					failReasons = append(failReasons, fmt.Sprintf("节点 %s 存入失败: %v", p.Name, err))
					continue
				}
			}
			successCount++
		}
	} else {
		lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
		for i, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "//") {
				continue
			}
			p, err := parseProxyLine(line)
			if err != nil {
				failReasons = append(failReasons, fmt.Sprintf("第 %d 行解析失败: %v", i+1, err))
				continue
			}
			if err := a.store.CreateProxy(p); err != nil {
				p.Name = p.Name + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
				if err := a.store.CreateProxy(p); err != nil {
					failReasons = append(failReasons, fmt.Sprintf("节点 %s 存入失败: %v", p.Name, err))
					continue
				}
			}
			successCount++
		}
	}

	msg := "导入完成"
	if len(failReasons) > 0 {
		msg = strings.Join(failReasons, "; ")
	}
	writeJSON(w, 200, map[string]any{"success": successCount, "fail": len(failReasons), "message": msg})
}

// ================= 系统日志 =================


// ================= 客户端订阅 =================
func (a *App) handleSubscribe(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, 500, "读取订阅配置失败"); return }
	expectedToken := settings["sub_token"]

	if expectedToken == "" || token != expectedToken {
		writeErr(w, 403, "无效的订阅 token")
		return
	}

	proxies, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, 500, "获取节点失败")
		return
	}

	var outs []proxyOut
	for _, p := range proxies {
		if !p.Enabled || p.Mode == "direct" || p.Mode == "reject" {
			continue
		}
		ex := map[string]any{}
		for k, v := range p.Extra {
			switch k {
			case "name", "type", "server", "port":
				continue
			}
			ex[k] = v
		}
		outs = append(outs, proxyOut{Name: p.Name, Type: p.Type, Server: p.Server, Port: p.Port, Extra: ex})
	}

	res := map[string]any{
		"proxies": outs,
		"rules":   []string{"MATCH,DIRECT"},
	}
	b, _ := yaml.Marshal(res)
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.WriteHeader(200)
	w.Write(b)
}

// ================= 实时流量监控 =================
var trafficMu sync.Mutex
var lastUp, lastDown uint64
var lastTime time.Time

func (a *App) handleMonitorTraffic(w http.ResponseWriter, r *http.Request) {
	resp, err := a.mihomoReq(http.MethodGet, "/connections", nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"up": 0, "down": 0, "conns": 0})
		return
	}
	defer resp.Body.Close()

	var data struct {
		DownloadTotal uint64 `json:"downloadTotal"`
		UploadTotal   uint64 `json:"uploadTotal"`
		Connections   []any  `json:"connections"`
	}
	json.NewDecoder(resp.Body).Decode(&data)

	now := time.Now()
	trafficMu.Lock()
	upSpeed := uint64(0)
	downSpeed := uint64(0)

	if !lastTime.IsZero() {
		diff := now.Sub(lastTime).Seconds()
		if diff > 0 {
			if data.UploadTotal >= lastUp {
				upSpeed = uint64(float64(data.UploadTotal-lastUp) / diff)
			}
			if data.DownloadTotal >= lastDown {
				downSpeed = uint64(float64(data.DownloadTotal-lastDown) / diff)
			}
		}
	}
	lastUp = data.UploadTotal
	lastDown = data.DownloadTotal
	lastTime = now
	trafficMu.Unlock()

	writeJSON(w, 200, map[string]any{
		"up":    upSpeed,
		"down":  downSpeed,
		"conns": len(data.Connections),
	})
}

// ================= 数据库备份与恢复 =================
func (a *App) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) == nil {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}

	tmp, err := os.CreateTemp("", "s5m-backup-*.dump")
	if err != nil { writeErr(w, 500, "创建备份文件失败"); return }
	name := tmp.Name()
	defer os.Remove(name)
	tmp.Close()
	databaseURL, passwordFile, cleanupCredentials, err := postgresToolDSN(a.cfg.DatabaseURL)
	if err != nil { writeErr(w, http.StatusInternalServerError, "PostgreSQL 连接配置无效"); return }
	defer cleanupCredentials()
	cmd := exec.CommandContext(r.Context(), "pg_dump", "--format=custom", "--no-owner", "--dbname", databaseURL)
	setPostgresToolPasswordFile(cmd, passwordFile)
	out, err := os.Create(name)
	if err != nil { writeErr(w, 500, "创建备份文件失败"); return }
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	runErr := cmd.Run()
	closeErr := out.Close()
	if runErr != nil || closeErr != nil { writeErr(w, 500, "PostgreSQL 备份失败，请检查 pg_dump 和数据库连接"); return }
	w.Header().Set("Content-Disposition", "attachment; filename=s5m_backup.dump")
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, name)
}

func (a *App) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<30)
	file, _, err := r.FormFile("file")
	if err != nil { writeErr(w, 400, "上传备份文件失败: "+err.Error()); return }
	defer file.Close()
	tmp, err := os.CreateTemp("", "s5m-restore-*.dump")
	if err != nil { writeErr(w, 500, "创建临时文件失败"); return }
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := io.Copy(tmp, file); err != nil { tmp.Close(); writeErr(w, 400, "读取备份文件失败"); return }
	if err := tmp.Close(); err != nil { writeErr(w, 500, "保存备份文件失败"); return }
	databaseURL, passwordFile, cleanupCredentials, err := postgresToolDSN(a.cfg.DatabaseURL)
	if err != nil { writeErr(w, http.StatusInternalServerError, "PostgreSQL 连接配置无效"); return }
	defer cleanupCredentials()
	cmd := exec.CommandContext(r.Context(), "pg_restore", "--single-transaction", "--clean", "--if-exists", "--no-owner", "--dbname", databaseURL, name)
	setPostgresToolPasswordFile(cmd, passwordFile)
	output, err := cmd.CombinedOutput()
	if err != nil { slog.Error("PostgreSQL restore failed", "error", err, "output", string(output)); writeErr(w, 500, "PostgreSQL 恢复失败，请检查备份文件和数据库权限"); return }
	writeJSON(w, 200, map[string]string{"message": "PostgreSQL 数据库恢复成功"})
}

func (a *App) handleGetLogs(w http.ResponseWriter, r *http.Request) {
cmd := exec.Command("journalctl", "-u", "s5m-next", "-n", "100", "--no-pager", "-o", "short-iso")
output, _ := cmd.CombinedOutput()

lines := strings.Split(string(output), "\n")
var result []string

for _, line := range lines {
if strings.TrimSpace(line) == "" { continue }

// 1. 清理服务器主机名
reHost := regexp.MustCompile(`\s+[a-zA-Z0-9.-]+\.bytevirt\.com\s+`)
line = reHost.ReplaceAllString(line, " ")

// 2. 清理 systemd 的冗余信息
line = strings.ReplaceAll(line, " systemd[1]: ", " ")
line = strings.ReplaceAll(line, "s5m-next.service:", "S5M:")

// 3. 关键修复：强制删除日志内部的 time=2026-10-21T07:47:15.966Z 格式
reTime := regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?\s*`)
line = reTime.ReplaceAllString(line, "")

// 4. 整理最前面的系统时间格式
if len(line) >= 25 && line[10] == 'T' {
timeStr := line[:19]
timeStr = strings.Replace(timeStr, "T", " ", 1)
rest := line[25:]
line = timeStr + " " + strings.TrimSpace(rest)
}

result = append(result, line)
}

writeJSON(w, 200, map[string]string{"logs": strings.Join(result, "\n")})
}
