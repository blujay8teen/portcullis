package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/blujay8teen/portcullis/internal/auth"
	"github.com/blujay8teen/portcullis/internal/core"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/netid"
	"github.com/blujay8teen/portcullis/internal/store"
)

const (
	token = "abcd-efgh"
	pw    = "purple tractor moon"
)

type client struct {
	t      *testing.T
	app    *core.App
	h      http.Handler
	from   string
	cookie string
	header http.Header
}

func newServer(t *testing.T) *client {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	app, err := core.New(context.Background(), core.Options{DataDir: t.TempDir(), HTTPPort: 8080, HTTPSPort: 8443, AdminPort: 8181, Offline: true,
		Classifier: netid.New(netip.MustParseAddr("172.17.0.1")), Log: log, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	web := fstest.MapFS{"index.html": {Data: []byte("<title>app</title>")}, "assets/a.js": {Data: []byte("1")}}
	h := New(app, Options{Allow: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}, SetupToken: token, Web: web}, log)
	return &client{t: t, app: app, h: h, from: "192.168.1.5", header: http.Header{}}
}

func (c *client) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://tower:8181"+path, r)
	req.RemoteAddr = net.JoinHostPort(c.from, "1000")
	req.Header = c.header.Clone()
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, req)
	for _, k := range w.Result().Cookies() {
		if !k.HttpOnly || k.SameSite != http.SameSiteStrictMode {
			c.t.Errorf("weak cookie: %+v", k)
		}
		c.cookie = k.Name + "=" + k.Value
	}
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (c *client) want(code int, method, path string, body any) map[string]any {
	c.t.Helper()
	got, out := c.do(method, path, body)
	if got != code {
		c.t.Fatalf("%s %s: got %d %v, want %d", method, path, got, out, code)
	}
	return out
}

func (c *client) setup() {
	c.t.Helper()
	c.want(200, "POST", "/api/setup", map[string]string{"token": token, "username": "sam", "password": pw})
}

func TestOnlyTheHomeNetworkGetsIn(t *testing.T) {
	c := newServer(t)
	for from, want := range map[string]int{"192.168.1.5": 200, "172.17.0.1": 200, "127.0.0.1": 200, "100.90.1.1": 200, "8.8.8.8": 403, "2001:4860::1": 403} {
		c.from = from
		c.want(want, "GET", "/api/status", nil)
		c.want(want, "GET", "/", nil)
	}
	c.from = "192.168.1.5"
	for xff, want := range map[string]int{"192.168.1.9": 200, "8.8.8.8": 403, "192.168.1.9, 8.8.8.8": 403, "8.8.8.8, 192.168.1.9": 403, "nonsense": 403} {
		c.header.Set("X-Forwarded-For", xff)
		c.want(want, "GET", "/api/status", nil)
	}
}

func TestSetupNeedsTheCode(t *testing.T) {
	c := newServer(t)
	if out := c.want(200, "GET", "/api/status", nil); out["setup_needed"] != true {
		t.Fatal(out)
	}
	c.want(422, "POST", "/api/setup", map[string]string{"token": "wrong", "username": "sam", "password": pw})
	c.want(422, "POST", "/api/setup", map[string]string{"token": token, "username": "sam", "password": "short"})
	c.setup()
	c.want(200, "GET", "/api/me", nil)
	c.want(409, "POST", "/api/setup", map[string]string{"token": token, "username": "eve", "password": pw})
}

func TestEverythingPrivateNeedsASession(t *testing.T) {
	c := newServer(t)
	c.setup()
	c.cookie = ""
	for _, p := range []string{"/api/meta", "/api/overview", "/api/settings", "/api/log", "/api/audit", "/api/bans", "/api/lookup?ip=1.1.1.1", "/api/live", "/api/me",
		"/api/hosts", "/api/streams", "/api/access-lists", "/api/blocklists", "/api/dns-accounts", "/api/certificates", "/api/channels"} {
		c.want(401, "GET", p, nil)
	}
	c.want(401, "POST", "/api/hosts", map[string]string{})
	c.cookie = "portcullis=made-up"
	c.want(401, "GET", "/api/hosts", nil)
}

func TestOtherWebsitesCannotMakeChanges(t *testing.T) {
	c := newServer(t)
	c.setup()
	c.header.Set("Sec-Fetch-Site", "cross-site")
	c.want(403, "POST", "/api/bans", map[string]string{"address": "8.8.8.8"})
	c.header = http.Header{"Origin": {"https://evil.example"}}
	c.want(403, "POST", "/api/bans", map[string]string{"address": "8.8.8.8"})
}

func TestLoginThrottleAndTwoFactor(t *testing.T) {
	c := newServer(t)
	c.setup()
	c.want(422, "POST", "/api/me/totp", map[string]string{"current": "wrong"})
	secret := c.want(200, "POST", "/api/me/totp", map[string]string{"current": pw})["secret"].(string)
	c.want(422, "PUT", "/api/me/totp", map[string]string{"code": "000000"})
	codes := c.want(200, "PUT", "/api/me/totp", map[string]string{"code": auth.Code(secret, time.Now())})["recovery"].([]any)
	c.want(200, "POST", "/api/logout", nil)
	c.want(401, "GET", "/api/me", nil)

	login := map[string]string{"username": "SAM", "password": pw}
	if out := c.want(200, "POST", "/api/login", login); out["code_needed"] != true {
		t.Fatal(out)
	}
	c.want(401, "GET", "/api/me", nil)
	login["code"] = auth.Code(secret, time.Now())
	c.want(422, "POST", "/api/login", login) // already used to turn it on
	login["code"] = codes[0].(string)
	c.want(200, "POST", "/api/login", login)
	c.want(200, "GET", "/api/me", nil)
	c.want(422, "POST", "/api/login", login) // recovery codes work once

	c.from = "192.168.1.66"
	for range 5 {
		c.want(401, "POST", "/api/login", map[string]string{"username": "sam", "password": "guess"})
	}
	login["code"] = codes[1].(string)
	c.want(429, "POST", "/api/login", login)
	c.from = "192.168.1.5" // other computers aren't affected
	c.want(200, "POST", "/api/login", login)
}

func TestPasswordChangeSignsOutOthers(t *testing.T) {
	c := newServer(t)
	c.setup()
	first := c.cookie
	c.want(200, "POST", "/api/login", map[string]string{"username": "sam", "password": pw})
	c.want(200, "PUT", "/api/me/password", map[string]string{"current": pw, "password": "a different long one"})
	c.want(200, "GET", "/api/me", nil)
	c.cookie = first
	c.want(401, "GET", "/api/me", nil)
}

func hostBody(domain string) map[string]any {
	return map[string]any{"enabled": true, "domains": []string{domain}, "upstream": map[string]any{"scheme": "http", "host": "10.0.0.5", "port": 8096},
		"tls": map[string]any{"mode": "off"}, "security": map[string]any{"geo_mode": "inherit", "waf": "inherit", "rate_mode": "inherit"}}
}

func TestConfigurationRules(t *testing.T) {
	c := newServer(t)
	c.setup()
	h := c.want(200, "POST", "/api/hosts", hostBody("a.example.com"))
	if out := c.want(422, "POST", "/api/hosts", hostBody("A.example.com")); out["field"] != "domains" {
		t.Error(out)
	}
	c.want(200, "PUT", "/api/hosts/"+num(h["id"]), hostBody("a.example.com"))
	c.want(404, "PUT", "/api/hosts/999", hostBody("b.example.com"))

	stream := func(proto string, port int) map[string]any {
		return map[string]any{"protocol": proto, "listen_port": port, "target_host": "10.0.0.5", "target_port": 1, "geo_mode": "inherit", "max_conns": 5, "max_conns_per_ip": 5, "idle_seconds": 60}
	}
	c.want(422, "POST", "/api/streams", stream("tcp", 8443))
	c.want(200, "POST", "/api/streams", stream("tcp", 25565))
	c.want(200, "POST", "/api/streams", stream("udp", 25565))
	c.want(422, "POST", "/api/streams", stream("both", 25565))

	list := c.want(200, "POST", "/api/access-lists", map[string]any{"name": "Home", "allow": []string{"192.168.1.0/24"}})
	body := hostBody("c.example.com")
	body["security"].(map[string]any)["access_list_id"] = list["id"]
	c.want(200, "POST", "/api/hosts", body)
	if out := c.want(409, "DELETE", "/api/access-lists/"+num(list["id"]), nil); !strings.Contains(out["error"].(string), "c.example.com") {
		t.Error(out)
	}
	c.want(422, "POST", "/api/bans", map[string]any{"address": "192.168.1.5"})
	c.want(422, "POST", "/api/bans", map[string]any{"address": "0.0.0.0/0"})
	b := c.want(200, "POST", "/api/bans", map[string]any{"address": "8.8.8.8", "minutes": 5})
	look := c.want(200, "GET", "/api/lookup?ip=8.8.8.8", nil)
	if r := look["results"].([]any)[0].(map[string]any)["reason"]; r != "banned" {
		t.Error(look)
	}
	c.want(200, "DELETE", "/api/bans/"+num(b["id"]), nil)
}

func num(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestSecretsNeverLeave(t *testing.T) {
	c := newServer(t)
	c.setup()
	a := c.want(200, "POST", "/api/dns-accounts", map[string]any{"provider": "cloudflare", "credentials": map[string]string{"api_token": "top-secret"}})
	if a["credentials"].(map[string]any)["api_token"] != model.SecretMask {
		t.Errorf("%v", a)
	}
	c.want(200, "PUT", "/api/dns-accounts/"+num(a["id"]), map[string]any{"name": "Renamed", "provider": "cloudflare", "credentials": map[string]string{"api_token": model.SecretMask}})
	s := c.want(200, "GET", "/api/settings", nil)
	s["geo_source"], s["maxmind_account"], s["maxmind_license"] = "maxmind", "12345", "licence"
	if out := c.want(200, "PUT", "/api/settings", s); out["maxmind_license"] != model.SecretMask {
		t.Errorf("%v", out["maxmind_license"])
	}
	s["maxmind_license"], s["log_days"] = model.SecretMask, 30
	c.want(200, "PUT", "/api/settings", s)
	s["log_days"] = 0
	if out := c.want(422, "PUT", "/api/settings", s); out["field"] != "log_days" {
		t.Error(out)
	}
}

func TestSettingsPartialUpdateKeepsTheRest(t *testing.T) {
	c := newServer(t)
	c.setup()
	c.want(200, "PUT", "/api/settings", map[string]any{"never_block": []string{"8.8.8.8"}})
	out := c.want(200, "PUT", "/api/settings", map[string]any{"waf_mode": "block"})
	if out["waf_mode"] != "block" || len(out["never_block"].([]any)) != 1 || out["rate_enabled"] != true {
		t.Errorf("%v", out)
	}
	if out := c.want(200, "PUT", "/api/settings", map[string]any{"never_block": []string{}}); len(out["never_block"].([]any)) != 0 {
		t.Errorf("%v", out)
	}
}

func TestInterfaceFiles(t *testing.T) {
	c := newServer(t)
	for path, want := range map[string]string{"/": "<title>", "/hosts": "<title>", "/assets/a.js": "1"} {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "192.168.1.5:1"
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Errorf("%s: %d %q", path, w.Code, w.Body)
		}
	}
	c.want(404, "GET", "/api/nothing", nil)
}

func TestSplitTLS(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, p := SplitTLS(l)
	for first, from := range map[string]net.Listener{"\x16\x03": s, "GET": p} {
		c, _ := net.Dial("tcp", l.Addr().String())
		io.WriteString(c, first)
		got, err := from.Accept()
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(first))
		got.SetReadDeadline(time.Now().Add(time.Second))
		if io.ReadFull(got, b); string(b) != first {
			t.Errorf("%q", b)
		}
		c.Close()
		got.Close()
	}
	s.Close()
	if _, err := p.Accept(); err == nil {
		t.Error("still accepting after close")
	}
}

func TestAdviceAboutSuspiciousHomeAddress(t *testing.T) {
	c := newServer(t)
	c.setup()
	find := func() bool {
		for _, a := range c.want(200, "GET", "/api/overview", nil)["advice"].([]any) {
			if strings.Contains(a.(map[string]any)["title"].(string), "behaving like an attacker") {
				return true
			}
		}
		return false
	}
	for range 10 {
		c.app.Book.Add(store.LogEntry{Kind: "tls", IP: "192.168.1.1", Action: "blocked", Reason: "unknown_host"})
	}
	time.Sleep(1200 * time.Millisecond) // the log is written once a second
	if !find() {
		t.Error("no warning about a home address that probes for sites")
	}
	c.want(200, "PUT", "/api/settings", map[string]any{"hiding_addresses": []string{"192.168.1.1"}})
	if find() {
		t.Error("still warning after the address was marked")
	}
}
