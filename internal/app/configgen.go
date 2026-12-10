package app

import (
"crypto/sha256"
"encoding/hex"
"fmt"
"os"
"path/filepath"
"strings"
"time"

"gopkg.in/yaml.v3"
)

const baseTemplate = `mode: rule
log-level: info
external-controller: 127.0.0.1:8088
secret: __MIHOMO_SECRET__
allow-lan: true
find-process-mode: "off"
tcp-concurrent: true
ipv6: false
unified-delay: true
tcp-fast-open: true

# === 防泄漏核心 ===
sniffer:
    enable: true
    sniff:
        HTTP:
            ports: [80]
            override-destination: true
        TLS:
            ports: [443]
        QUIC:
            ports: [443]
            override-destination: true
tun:
    enable: __TUN_ENABLE__
    tcp-concurrent: true
    bind-address: '*'
    stack: mixed
    dns-hijack:
        - 'any:53'
        - 'tcp://any:53'
    auto-detect-interface: true
    auto-route: true
    strict-route: true
dns:
    enable: true
    listen: 0.0.0.0:5353
    enhanced-mode: fake-ip
    fake-ip-range: 198.18.0.1/16
    fake-ip-filter:
        - '*.lan'
        - '*.local'
        - '*.msftconnecttest.com'
        - '*.msftncsi.com'
    default-nameserver:
        - 223.5.5.5
        - 119.29.29.29
    nameserver:
        - https://dns.alidns.com/dns-query
        - https://doh.pub/dns-query
    fallback:
        - https://dns.cloudflare.com/dns-query
        - https://dns.google/dns-query
    fallback-filter:
        geoip: true
        geoip-code: CN
        ipcidr:
            - 240.0.0.0/4

proxies:__PROXIES__
rules:__RULES__
`

type proxyOut struct {
Name   string         `yaml:"name"`
Type   string         `yaml:"type"`
Server string         `yaml:"server"`
Port   int            `yaml:"port"`
Extra  map[string]any `yaml:",inline"`
}

func indent(s, prefix string) string {
lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
for i, l := range lines {
lines[i] = prefix + l
}
return strings.Join(lines, "\n") + "\n"
}

func (a *App) BuildConfig() (string, error) {
proxies, err := a.store.ListProxies()
if err != nil { return "", err }
settings, err := a.store.GetSettings()
if err != nil { return "", fmt.Errorf("读取系统设置失败: %w", err) }
tunEnable := settings["tun_enable"]
if tunEnable != "true" { tunEnable = "false" }

var outs []proxyOut
for _, p := range proxies {
// 如果是直连或拦截，不需要写入 proxies
if !p.Enabled || p.Mode == "direct" || p.Mode == "reject" { continue }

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

proxiesYAML := " []"
if len(outs) > 0 {
b, err := yaml.Marshal(outs)
if err != nil { return "", err }
proxiesYAML = "\n" + indent(string(b), "    ")
}

// 基础拦截规则
rules := []string{
"DOMAIN-KEYWORD,221111cdn,REJECT",
"DOMAIN-SUFFIX,221111cdn,REJECT",
"DOMAIN-REGEX,^abc.*2222com,REJECT",
}

// 遍历所有规则，包括直连、代理、回国等
for _, p := range proxies {
if !p.Enabled { continue }
cidr := p.SourceCIDR
if cidr == "" { cidr = "0.0.0.0/0" }

target := p.Name
if p.Mode == "direct" { target = "DIRECT" }
if p.Mode == "reject" { target = "REJECT" }

// 对于回国、游戏模式，底层依然分配该节点，但可以在后面追加特殊规则
// 这里简化为直接指向目标
rules = append(rules, fmt.Sprintf("SRC-IP-CIDR,%s,%s", cidr, target))
}

// 兜底规则
rules = append(rules, "NETWORK,UDP,DIRECT", "MATCH,REJECT")

rb, err := yaml.Marshal(rules)
if err != nil { return "", err }
rulesYAML := "\n" + indent(string(rb), "    ")

out := strings.Replace(baseTemplate, "__PROXIES__", proxiesYAML, 1)
out = strings.Replace(out, "__RULES__", rulesYAML, 1)
out = strings.Replace(out, "__TUN_ENABLE__", tunEnable, 1)
	secretYAML, err := mihomoSecretYAML(a.cfg.MihomoSecret)
	if err != nil {
		return "", fmt.Errorf("序列化 Mihomo API 密钥失败: %w", err)
	}
	out = strings.Replace(out, "__MIHOMO_SECRET__", secretYAML, 1)
	return out, nil
}

func (a *App) writeConfigAtomically(yml string) error {
	dir := filepath.Dir(a.cfg.ConfigPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建配置目录失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".s5m-config-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时配置文件失败: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("设置配置文件权限失败: %w", err)
	}
	if _, err := tmp.WriteString(yml); err != nil {
		tmp.Close()
		return fmt.Errorf("写入临时配置文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("同步临时配置文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时配置文件失败: %w", err)
	}
	if err := os.Rename(name, a.cfg.ConfigPath); err != nil {
		return fmt.Errorf("替换活动配置文件失败: %w", err)
	}
	return nil
}

func (a *App) backupCurrentConfig(prefix string) error {
	if err := os.MkdirAll(a.cfg.BackupDir, 0o700); err != nil {
		return fmt.Errorf("创建备份目录失败: %w", err)
	}
	current, err := os.ReadFile(a.cfg.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) { return nil }
		return fmt.Errorf("读取当前配置失败: %w", err)
	}
	name := prefix + time.Now().Format("20060102-150405.000000000") + ".yaml"
	if err := os.WriteFile(filepath.Join(a.cfg.BackupDir, name), current, 0o600); err != nil {
		return fmt.Errorf("备份当前配置失败: %w", err)
	}
	return nil
}

func (a *App) Publish() (*ConfigVersion, error) {
	yml, err := a.BuildConfig()
	if err != nil { return nil, err }
	var chk any
	if err := yaml.Unmarshal([]byte(yml), &chk); err != nil { return nil, fmt.Errorf("YAML 语法错误: %w", err) }
	sum := sha256.Sum256([]byte(yml))
	sha := hex.EncodeToString(sum[:])

	// Persist the version before changing the active file. A database failure
	// must never leave an untracked configuration on disk.
	v, err := a.store.CreateConfigVersion(sha, yml, "publish_pending")
	if err != nil { return nil, fmt.Errorf("记录待发布配置版本失败: %w", err) }
	cv := &ConfigVersion{Version: v, SHA256: sha, Status: "publish_pending"}
	if err := a.backupCurrentConfig(""); err != nil {
		_ = a.store.UpdateConfigVersionStatus(v, "publish_backup_failed")
		return cv, err
	}
	if err := a.writeConfigAtomically(yml); err != nil {
		_ = a.store.UpdateConfigVersionStatus(v, "publish_file_failed")
		return cv, err
	}
	if err := a.store.UpdateConfigVersionStatus(v, "published"); err != nil {
		return cv, fmt.Errorf("配置文件已更新，但版本状态写入失败: %w", err)
	}
	cv.Status = "published"
	if err := a.ReloadMihomo(); err != nil {
		_ = a.store.UpdateConfigVersionStatus(v, "published_reload_failed")
		cv.Status = "published_reload_failed"
		return cv, fmt.Errorf("配置已写入，但 Mihomo 重载失败: %w", err)
	}
	return cv, nil
}

func (a *App) Rollback(version int) (*ConfigVersion, error) {
	yml, err := a.store.VersionYAML(version)
	if err != nil { return nil, fmt.Errorf("版本不存在: %w", err) }
	var chk any
	if err := yaml.Unmarshal([]byte(yml), &chk); err != nil { return nil, fmt.Errorf("历史 YAML 损坏: %w", err) }
	sum := sha256.Sum256([]byte(yml))
	sha := hex.EncodeToString(sum[:])

	// A rollback is a new immutable history event, not an in-place rewrite of
	// the old version. This keeps the active file and version history aligned.
	newVersion, err := a.store.CreateConfigVersion(sha, yml, "rollback_pending")
	if err != nil { return nil, fmt.Errorf("记录回滚版本失败: %w", err) }
	cv := &ConfigVersion{Version: newVersion, SHA256: sha, Status: "rollback_pending"}
	if err := a.backupCurrentConfig("before-rollback-"); err != nil {
		_ = a.store.UpdateConfigVersionStatus(newVersion, "rollback_backup_failed")
		return cv, err
	}
	if err := a.writeConfigAtomically(yml); err != nil {
		_ = a.store.UpdateConfigVersionStatus(newVersion, "rollback_file_failed")
		return cv, err
	}
	if err := a.store.UpdateConfigVersionStatus(newVersion, "rolled_back"); err != nil {
		return cv, fmt.Errorf("回滚配置已写入，但版本状态写入失败: %w", err)
	}
	cv.Status = "rolled_back"
	if err := a.ReloadMihomo(); err != nil {
		_ = a.store.UpdateConfigVersionStatus(newVersion, "rolled_back_reload_failed")
		cv.Status = "rolled_back_reload_failed"
		return cv, fmt.Errorf("配置已回滚，但 Mihomo 重载失败: %w", err)
	}
	return cv, nil
}

func mihomoSecretYAML(secret string) (string, error) {
	encoded, err := yaml.Marshal(secret)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(encoded)), nil
}
