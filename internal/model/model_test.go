package model

import (
	"errors"
	"strings"
	"testing"
)

func validHost() Host {
	return Host{
		Domains: []string{"Jellyfin.Example.com."}, Upstream: Upstream{Scheme: "http", Host: "192.168.1.10", Port: 8096},
		TLS:      HostTLS{Mode: "auto", Challenge: "http", ForceHTTPS: true, HSTS: true},
		Security: HostSecurity{GeoMode: Inherit, WAF: Inherit, RateMode: Inherit},
	}
}

func TestHostIsNormalised(t *testing.T) {
	h := validHost()
	h.Domains = append(h.Domains, "jellyfin.example.com", " ")
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(h.Domains) != 1 || h.Domains[0] != "jellyfin.example.com" || h.Name != "jellyfin.example.com" {
		t.Errorf("%+v", h)
	}
}

func TestInvalidHostsNameTheField(t *testing.T) {
	for field, edit := range map[string]func(*Host){
		"domains":                func(h *Host) { h.Domains = nil },
		"upstream.port":          func(h *Host) { h.Upstream.Port = 0 },
		"upstream.host":          func(h *Host) { h.Upstream.Host = "a b" },
		"upstream.scheme":        func(h *Host) { h.Upstream.Scheme = "file" },
		"tls.challenge":          func(h *Host) { h.Domains = []string{"*.example.com"} },
		"tls.certificate_id":     func(h *Host) { h.TLS.Mode = "custom" },
		"paths":                  func(h *Host) { h.Paths = []PathRule{{Path: "/a/../b", Action: "deny"}} },
		"request_headers":        func(h *Host) { h.RequestHeaders = []Header{{Name: "X-Forwarded-For", Value: "1.2.3.4"}} },
		"response_headers":       func(h *Host) { h.ResponseHeaders = []Header{{Name: "X-A", Value: "a\r\nSet-Cookie: b"}} },
		"security.geo.countries": func(h *Host) { h.Security.GeoMode, h.Security.Geo.Mode = Custom, GeoAllow },
	} {
		h := validHost()
		edit(&h)
		var fe *FieldError
		if err := h.Validate(); !errors.As(err, &fe) || fe.Field != field {
			t.Errorf("%s: got %v (%+v)", field, err, fe)
		}
	}
}

func TestDomains(t *testing.T) {
	for in, want := range map[string]string{"https://A.example.com": "a.example.com", "*.Example.com": "*.example.com", "bücher.example": "xn--bcher-kva.example", "my_app.example.com": "my_app.example.com"} {
		if got, err := NormalizeDomain(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "localhost", "192.168.1.1", "a..b", "exa mple.com", "*.*.example.com", "example.com/path", "-a.example.com", strings.Repeat("a", 64) + ".com"} {
		if got, err := NormalizeDomain(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestPrefixes(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4": "1.2.3.4/32", "1.2.3.4/24": "1.2.3.0/24", "::ffff:1.2.3.4": "1.2.3.4/32", "::ffff:1.2.3.0/120": "1.2.3.0/24", "2001:db8::1/64": "2001:db8::/64"} {
		if p, err := ParsePrefix(in); err != nil || p.String() != want {
			t.Errorf("%s: %v %v", in, p, err)
		}
	}
	for _, in := range []string{"", "1.2.3", "1.2.3.4/33", "::ffff:0:0/90", "fe80::1%eth0"} {
		if p, err := ParsePrefix(in); err == nil {
			t.Errorf("%q accepted as %v", in, p)
		}
	}
}

func TestStreamAndSettings(t *testing.T) {
	s := Stream{Protocol: "udp", ListenPort: 25565, TargetHost: "mc", TargetPort: 25565, GeoMode: Inherit, MaxConns: 10, MaxConnsPerIP: 2, IdleSeconds: 60, ProxyProtocol: true}
	if err := s.Validate(); err == nil {
		t.Error("PROXY protocol accepted for UDP")
	}
	d := DefaultSettings()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	d.NeverBlock = []string{"0.0.0.0/0"}
	if err := d.Validate(); err == nil {
		t.Error("the whole internet was accepted as never blocked")
	}
}

func TestSecretsAreMaskedAndKept(t *testing.T) {
	old := Channel{Type: "gotify", Config: map[string]string{"url": "https://g.example", "token": "secret"}, Events: []string{"ban"}}
	shown := old.Redacted()
	if shown.Config["token"] != SecretMask || shown.Config["url"] != "https://g.example" || old.Config["token"] != "secret" {
		t.Fatalf("%+v", shown)
	}
	if err := shown.KeepSecrets(old); err != nil || shown.Config["token"] != "secret" {
		t.Errorf("%v %+v", err, shown)
	}
	moved := old.Redacted()
	moved.Config["url"] = "https://evil.example"
	if err := moved.KeepSecrets(old); err == nil {
		t.Error("a stored token would be sent to a new address")
	}
	acct := DNSAccount{Provider: "cloudflare", Credentials: map[string]string{"api_token": "t"}}
	if acct.Redacted().Credentials["api_token"] != SecretMask {
		t.Error("DNS token shown")
	}
}
