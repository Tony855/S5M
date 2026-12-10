package app

import "testing"

func TestValidateProxyRejectsUnsupportedMode(t *testing.T) {
	p := &Proxy{Name: "node-1", Mode: "unknown", Port: 443, SourceCIDR: "192.0.2.1/32"}
	if got := (&App{}).validateProxy(p); got != "不支持的节点模式" {
		t.Fatalf("validateProxy() = %q, want unsupported mode error", got)
	}
}

func TestValidateProxyAcceptsSupportedModes(t *testing.T) {
	for _, mode := range []string{"proxy", "china", "game", "direct", "reject"} {
		t.Run(mode, func(t *testing.T) {
			p := &Proxy{Name: "node-1", Mode: mode, Type: "vless", Server: "example.com", Port: 443, SourceCIDR: "192.0.2.1/32"}
			if got := (&App{}).validateProxy(p); got != "" {
				t.Fatalf("validateProxy() = %q, want success", got)
			}
		})
	}
}

func TestValidateProxyDefaultsEmptyModeToProxy(t *testing.T) {
	p := &Proxy{Name: "node-1", Type: "vless", Server: "example.com", Port: 443, SourceCIDR: "192.0.2.1/32"}
	if got := (&App{}).validateProxy(p); got != "" {
		t.Fatalf("validateProxy() = %q, want success", got)
	}
	if p.Mode != "proxy" {
		t.Fatalf("mode = %q, want proxy", p.Mode)
	}
}

func TestValidateProxyRejectsPortOutsidePostgreSQLConstraint(t *testing.T) {
	for _, port := range []int{0, -1, 65536} {
		p := &Proxy{Name: "node-1", Mode: "proxy", Type: "vless", Server: "example.com", Port: port, SourceCIDR: "192.0.2.1/32"}
		if got := (&App{}).validateProxy(p); got != "端口必须在 1 到 65535 之间" {
			t.Errorf("port %d: validateProxy() = %q", port, got)
		}
	}
}
