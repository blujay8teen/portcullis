package core_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blujay8teen/portcullis/internal/core"
	"github.com/blujay8teen/portcullis/internal/geo"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/netid"
	"github.com/blujay8teen/portcullis/internal/store"
)

// places stands in for the location data.
type places map[string]geo.Info

func (p places) Lookup(a netip.Addr) geo.Info { return p[a.String()] }

const (
	au      = "1.1.1.1"
	us      = "8.8.8.8"
	nowhere = "203.0.113.50"
	gateway = "172.17.0.1"
	lan     = "192.168.1.20"
)

type world struct {
	t           *testing.T
	app         *core.App
	http, https string
	seen        chan *http.Request // what the app behind the proxy received
	appHandler  http.HandlerFunc
	upstream    model.Upstream
	cert        model.Certificate
	settings    model.Settings
}

// start runs the whole program with an app behind it. Connections come from
// 127.0.0.1, which is made a trusted proxy so that tests can choose the
// visitor's address with a header.
func start(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, seen: make(chan *http.Request, 100)}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.seen <- r.Clone(context.Background())
		if w.appHandler != nil {
			w.appHandler(rw, r)
			return
		}
		rw.Header().Set("Server", "SecretApp/1.0")
		io.WriteString(rw, "hello from the app")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	w.upstream = model.Upstream{Scheme: "http", Host: u.Hostname(), Port: port}

	plain, _ := net.Listen("tcp", "127.0.0.1:0")
	secure, _ := net.Listen("tcp", "127.0.0.1:0")
	w.http, w.https = plain.Addr().String(), secure.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	app, err := core.New(ctx, core.Options{
		DataDir: t.TempDir(), HTTPPort: port80(w.http), HTTPSPort: port80(w.https), AdminPort: 1, Offline: true,
		Classifier: netid.New(netip.MustParseAddr(gateway)), Log: slog.New(slog.DiscardHandler),
		Locator: places{au: {Country: "AU", ASN: 13335, Network: "Example AU"}, us: {Country: "US", ASN: 15169, Network: "Example US"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.app = app
	w.settings = model.DefaultSettings()
	w.settings.TrustedProxies = []string{"127.0.0.1"}
	w.save(func(*model.Settings) {})
	c, err := store.Save(app.Store, 0, selfSigned(t, "app.example.com", "*.wild.example.com", "other.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	w.cert = c
	done := make(chan struct{})
	go func() { app.Engine.Serve(ctx, plain, secure); close(done) }()
	t.Cleanup(func() { cancel(); <-done; app.Close() })
	return w
}

func port80(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return n
}

func selfSigned(t *testing.T, names ...string) model.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	return model.Certificate{Name: "test", CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))}
}

func (w *world) save(edit func(*model.Settings)) {
	w.t.Helper()
	edit(&w.settings)
	if err := w.settings.Validate(); err != nil {
		w.t.Fatal(err)
	}
	if err := w.app.Store.SaveSettings(w.settings); err != nil {
		w.t.Fatal(err)
	}
	w.reload()
}

func (w *world) reload() {
	w.t.Helper()
	if err := w.app.Reload(); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) host(edit func(*model.Host)) model.Host {
	w.t.Helper()
	h := model.Host{Enabled: true, Domains: []string{"app.example.com"}, Upstream: w.upstream, TLS: model.HostTLS{Mode: "custom", CertificateID: w.cert.ID},
		Security: model.HostSecurity{GeoMode: model.Inherit, WAF: model.WAFOff, RateMode: model.Inherit, SecurityHeaders: true, BlockExploits: true}}
	if edit != nil {
		edit(&h)
	}
	if err := h.Validate(); err != nil {
		w.t.Fatal(err)
	}
	out, err := store.Save(w.app.Store, 0, h)
	if err != nil {
		w.t.Fatal(err)
	}
	w.reload()
	return out
}

func (w *world) client() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				to := w.http
				if strings.HasSuffix(addr, ":443") {
					to = w.https
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", to)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
}

// get returns the status of a request from an address, or 0 if the connection
// was closed without an answer.
func (w *world) get(from, url string, edit ...func(*http.Request)) (int, *http.Response, string) {
	w.t.Helper()
	r, err := http.NewRequest("GET", url, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	r.Header.Set("X-Forwarded-For", from)
	r.Header.Set("User-Agent", "Mozilla/5.0")
	for _, e := range edit {
		e(r)
	}
	res, err := w.client().Do(r)
	if err != nil {
		return 0, nil, ""
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res, string(b)
}

func (w *world) want(code int, from, url string, edit ...func(*http.Request)) {
	w.t.Helper()
	if got, _, _ := w.get(from, url, edit...); got != code {
		w.t.Errorf("%s from %s: got %d, want %d", url, from, got, code)
	}
}

func (w *world) lastLog() store.LogEntry {
	w.t.Helper()
	time.Sleep(1200 * time.Millisecond) // the log is written once a second
	rows, err := w.app.Store.Log(store.LogFilter{Limit: 1})
	if err != nil || len(rows) == 0 {
		w.t.Fatalf("no log entries: %v", err)
	}
	return rows[0]
}

func TestProxyingAndHeaders(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(func(h *model.Host) { h.TLS.ForceHTTPS, h.TLS.HSTS = true, true })
	code, res, body := w.get(au, "https://app.example.com/a%2Fb?api_key=secret", func(r *http.Request) {
		r.Header.Set("X-Real-IP", "6.6.6.6")
		r.Header.Set("CF-Connecting-IP", "6.6.6.6")
		r.Header.Set("X-Original-URL", "/admin")
		r.Header.Set("Forwarded", "for=6.6.6.6")
	})
	if code != 200 || body != "hello from the app" || res.ProtoMajor != 2 {
		t.Fatalf("%d %q %v", code, body, res)
	}
	got := <-w.seen
	for k, v := range map[string]string{"X-Forwarded-For": au, "X-Real-Ip": au, "X-Forwarded-Proto": "https", "X-Forwarded-Host": "app.example.com", "Cf-Connecting-Ip": "", "X-Original-Url": "", "Forwarded": ""} {
		if got.Header.Get(k) != v {
			t.Errorf("app saw %s: %q, want %q", k, got.Header.Get(k), v)
		}
	}
	if got.Host != "app.example.com" || got.RequestURI != "/a%2Fb?api_key=secret" {
		t.Errorf("app saw %s %s", got.Host, got.RequestURI)
	}
	if res.Header.Get("Server") != "" || res.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(res.Header.Get("Strict-Transport-Security"), "max-age=31536000") {
		t.Errorf("response headers: %v", res.Header)
	}
	e := w.lastLog()
	if e.Country != "AU" || e.Status != 200 || e.Action != "allowed" || strings.Contains(e.Path, "secret") {
		t.Errorf("%+v", e)
	}
	_, res, _ = w.get(au, "http://app.example.com/x?y=1")
	if res.StatusCode != 308 || res.Header.Get("Location") != "https://app.example.com/x?y=1" {
		t.Errorf("redirect: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestGeofilter(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.save(func(s *model.Settings) {
		s.Geo = model.GeoPolicy{Mode: model.GeoAllow, Countries: []string{"AU"}, BlockUnknown: true}
	})
	w.host(nil)
	u := "https://app.example.com/"
	w.want(200, au, u)
	w.want(0, us, u)
	w.want(0, nowhere, u)
	w.want(200, lan, u)
	w.want(0, gateway, u) // hides the real visitor, so it must not count as local

	// Pretending to be somewhere else doesn't help: only the last hop counts.
	w.want(0, lan+", "+us, u)
	w.want(0, au+", "+us, u)

	w.save(func(s *model.Settings) { s.BlockResponse = "page" })
	w.want(403, us, u)
	w.save(func(s *model.Settings) { s.NeverBlock = []string{us} })
	w.want(200, us, u)
	w.save(func(s *model.Settings) {
		s.NeverBlock = nil
		s.Geo = model.GeoPolicy{Mode: model.GeoBlock, Countries: []string{"US"}, BlockUnknown: false, BlockedASNs: []uint32{13335}}
	})
	w.want(403, us, u)
	w.want(403, au, u) // by network
	w.want(200, nowhere, u)
	w.save(func(s *model.Settings) { s.GatewayTreatment = "lan" })
	w.want(200, gateway, u)

	// A router that stands in for visitors can be marked as one.
	w.save(func(s *model.Settings) {
		s.GatewayTreatment, s.HidingAddresses = "visitor", []string{"192.168.1.1"}
		s.Geo = model.GeoPolicy{Mode: model.GeoAllow, Countries: []string{"AU"}, BlockUnknown: true}
	})
	w.want(403, "192.168.1.1", u)
	w.want(200, lan, u)
}

func TestPerHostGeoAndAccessList(t *testing.T) {
	t.Parallel()
	w := start(t)
	list, err := store.Save(w.app.Store, 0, model.AccessList{Name: "Home", Allow: []string{"192.168.1.0/24", us}})
	if err != nil {
		t.Fatal(err)
	}
	w.save(func(s *model.Settings) { s.Geo = model.GeoPolicy{Mode: model.GeoAllow, Countries: []string{"AU"}} })
	w.host(func(h *model.Host) { h.Security.GeoMode, h.Security.AccessListID = model.Off, list.ID })
	w.host(func(h *model.Host) {
		h.Domains = []string{"other.example.com"}
		h.Security.GeoMode, h.Security.Geo = model.Custom, model.GeoPolicy{Mode: model.GeoAllow, Countries: []string{"US"}}
	})
	w.want(200, us, "https://app.example.com/")
	w.want(0, au, "https://app.example.com/")
	w.want(200, lan, "https://app.example.com/")
	w.want(0, "10.0.0.9", "https://app.example.com/") // access lists apply to local addresses too
	w.want(200, us, "https://other.example.com/")
	w.want(0, au, "https://other.example.com/")

	// Deleting a list that is still referenced must close the site, not open it.
	store.Delete[model.AccessList](w.app.Store, list.ID)
	w.reload()
	w.want(0, us, "https://app.example.com/")
}

func TestUnknownHostsGetNothing(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(nil)
	w.want(0, au, "http://203.0.113.1/")
	w.want(0, au, "https://nope.example.com/")
	c, err := tls.Dial("tcp", w.https, &tls.Config{InsecureSkipVerify: true, ServerName: "nope.example.com"})
	if err == nil {
		t.Errorf("a certificate for %v was shown to a scanner", c.ConnectionState().PeerCertificates[0].DNSNames)
	}
	// Asking for one site during the handshake and another afterwards still
	// applies the second site's rules.
	w.want(0, au, "https://app.example.com/", func(r *http.Request) { r.Host = "nope.example.com" })
}

func TestPathRules(t *testing.T) {
	t.Parallel()
	w := start(t)
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, "api") }))
	defer other.Close()
	w.host(func(h *model.Host) {
		h.Paths = []model.PathRule{{Path: "/admin", Action: "deny"}, {Path: "/system", Action: "lan_only"},
			{Path: "/api", Action: "proxy", Upstream: &model.Upstream{Scheme: "http", Host: "127.0.0.1", Port: port80(other.Listener.Addr().String())}}}
	})
	b := "https://app.example.com"
	for _, p := range []string{"/admin", "/admin/", "/admin/users", "/ADMIN", "/%61dmin", "//admin", "/x/../admin", "/./admin", "/admin;x=1/y", "/x/..%2fadmin", "/%5cadmin"} {
		w.want(403, au, b+p)
	}
	w.want(200, au, b+"/administrator") // a different page that starts the same way
	w.want(403, au, b+"/System/Info")
	w.want(200, lan, b+"/System/Info")
	w.want(403, gateway, b+"/system")
	if _, _, body := w.get(au, b+"/api/v1"); body != "api" {
		t.Errorf("path not sent to its own app: %q", body)
	}
}

func TestAutomaticBans(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.save(func(s *model.Settings) { s.Ban.LoginFailures, s.Ban.Probes = 3, 3 })
	w.appHandler = func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" || r.URL.Path == "/token" {
			rw.WriteHeader(401)
		}
	}
	w.host(func(h *model.Host) {
		h.Security.LoginGuard, h.Security.LoginPaths = true, []string{"/Users/AuthenticateByName"}
	})
	u := "https://app.example.com"
	post := func(r *http.Request) { r.Method = "POST" }
	for range 5 {
		w.want(401, au, u+"/token")       // an expired token isn't a password guess
		w.want(401, au, u+"/other", post) // nor is another address
	}
	for range 3 {
		w.want(401, au, u+"/users/authenticatebyname", post)
	}
	w.want(0, au, u+"/")
	w.want(200, us, u+"/")
	for range 5 {
		w.want(401, lan, u+"/Users/AuthenticateByName", post)
		w.want(401, gateway, u+"/Users/AuthenticateByName", post)
	}
	w.want(200, lan, u+"/")
	w.want(200, gateway, u+"/") // banning it would shut everyone out

	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
		w.want(404, us, u+p)
	}
	w.want(0, us, u+"/")

	w.app.Guard.Wait()
	bans, _ := w.app.Store.Bans(time.Now())
	if len(bans) != 2 {
		t.Fatalf("%+v", bans)
	}
	for _, b := range bans {
		if b.Source != "auto" || b.ExpiresAt == nil || b.ExpiresAt.Sub(b.CreatedAt) != time.Hour {
			t.Errorf("%+v", b)
		}
		if b.Prefix.Addr().String() == us {
			if _, err := w.app.Guard.Unban(b.ID); err != nil {
				t.Error(err)
			}
		}
	}
	w.want(200, us, u+"/")
	w.want(0, au, u+"/")
}

func TestRepeatBansGetLonger(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.save(func(s *model.Settings) { s.Ban.Probes = 2 })
	v := w.app.Guard.Identify(netip.MustParseAddr("2001:db8:1:2::3"))
	for _, want := range []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour} {
		w.app.Guard.Record(v, 1)
		w.app.Guard.Record(v, 1)
		w.app.Guard.Wait()
		bans, _ := w.app.Store.Bans(time.Now())
		if len(bans) != 1 || bans[0].ExpiresAt.Sub(bans[0].CreatedAt) != want || bans[0].Prefix.String() != "2001:db8:1:2::/64" {
			t.Fatalf("want %v: %+v", want, bans)
		}
	}
	if r, _ := w.app.Guard.CheckAddress(w.app.Guard.Identify(netip.MustParseAddr("2001:db8:1:2:ffff::1"))); r != "banned" {
		t.Error("another address in the same IPv6 network got through")
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(func(h *model.Host) {
		h.Security.RateMode, h.Security.Rate = model.Custom, model.RateLimit{PerSecond: 0.1, Burst: 3}
	})
	u := "https://app.example.com/"
	for range 3 {
		w.want(200, au, u)
	}
	w.want(429, au, u)
	w.want(200, us, u)
	for range 6 {
		w.want(200, lan, u)
	}
}

func TestAttackFilterModes(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(func(h *model.Host) { h.Security.WAF = model.WAFDetect })
	w.host(func(h *model.Host) { h.Domains, h.Security.WAF = []string{"other.example.com"}, model.WAFBlock })
	q := "/?q=" + url.QueryEscape("<script>alert(1)</script>")
	w.want(200, au, "https://app.example.com"+q)
	if e := w.lastLog(); e.Action != "flagged" || e.Reason != "attack_filter" || !strings.Contains(e.Detail, `"id":941`) || strings.Contains(e.Detail, "alert(1)") {
		t.Errorf("%+v", e)
	}
	w.want(403, au, "https://other.example.com"+q)
	body := `{"name":"Sam"}`
	w.want(200, au, "https://other.example.com/", func(r *http.Request) {
		r.Method, r.Body, r.ContentLength = "POST", io.NopCloser(strings.NewReader(body)), int64(len(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "*/*")
	})
}

func TestBodyLimitAndDeadApp(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.appHandler = func(rw http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }
	w.host(func(h *model.Host) { h.MaxBodyMB = 1 })
	send := func(n int, chunked bool) func(*http.Request) {
		return func(r *http.Request) {
			r.Method, r.Body = "POST", io.NopCloser(strings.NewReader(strings.Repeat("a", n)))
			if r.ContentLength = int64(n); chunked {
				r.ContentLength = -1
			}
		}
	}
	w.want(200, au, "http://app.example.com/", send(1<<20, false))
	w.want(413, au, "http://app.example.com/", send(1<<20+1, false))
	w.want(413, au, "http://app.example.com/", send(20<<20, false)) // the visitor sees why, not a dropped connection
	w.want(413, lan, "http://app.example.com/", send(20<<20, false))
	// Without a declared size the limit is only noticed on the way through. Stay
	// close to it, so that the client has finished sending when it is refused.
	w.want(413, au, "http://app.example.com/", send(1<<20+1000, true))
	w.host(func(h *model.Host) {
		h.Domains, h.Upstream.Port = []string{"other.example.com"}, 2
	})
	code, _, page := w.get(au, "https://other.example.com/")
	if code != 502 || strings.Contains(page, "127.0.0.1") {
		t.Errorf("%d %s", code, page)
	}
}

func TestOwnAdminPageCannotBePublished(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(func(h *model.Host) { h.Upstream = model.Upstream{Scheme: "http", Host: "127.0.0.1", Port: 1} })
	w.want(502, au, "https://app.example.com/")
	if e := w.lastLog(); !strings.Contains(e.Detail, "own admin page") {
		t.Errorf("%+v", e)
	}
}

func TestWebSocketsSurviveReload(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.appHandler = func(rw http.ResponseWriter, r *http.Request) {
		c, buf, err := http.NewResponseController(rw).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		for {
			line, err := buf.ReadString('\n')
			if err != nil {
				return
			}
			io.WriteString(c, "echo "+line)
		}
	}
	w.host(func(h *model.Host) { h.Security.WAF = model.WAFBlock })
	c, err := net.Dial("tcp", w.http)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /socket HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nX-Forwarded-For: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", au)
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 101 {
		t.Fatalf("%v %v", res, err)
	}
	for i := range 3 {
		fmt.Fprintf(c, "%d\n", i)
		if s, err := br.ReadString('\n'); s != fmt.Sprintf("echo %d\n", i) {
			t.Fatalf("%q %v", s, err)
		}
		w.reload()
	}
}

func TestWildcardHosts(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(func(h *model.Host) { h.Domains = []string{"*.wild.example.com"} })
	w.want(200, au, "https://any.wild.example.com/")
	w.want(0, au, "https://two.levels.wild.example.com/")
	w.want(0, au, "https://wild.example.com/")
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return port80(l.Addr().String())
}

func TestPortForwards(t *testing.T) {
	t.Parallel()
	w := start(t)
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	uecho, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer uecho.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := uecho.ReadFrom(b)
			if err != nil {
				return
			}
			uecho.WriteTo(b[:n], a)
		}
	}()
	uport := uecho.LocalAddr().(*net.UDPAddr).Port
	add := func(proto string, target int, edit func(*model.Stream)) model.Stream {
		s := model.Stream{Enabled: true, Protocol: proto, ListenPort: freePort(t), TargetHost: "127.0.0.1", TargetPort: target, GeoMode: model.Inherit, MaxConns: 10, MaxConnsPerIP: 2, IdleSeconds: 30}
		if edit != nil {
			edit(&s)
		}
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		out, err := store.Save(w.app.Store, 0, s)
		if err != nil {
			t.Fatal(err)
		}
		w.reload()
		if st := w.app.Streams.Statuses()[out.ID]; !st.Listening {
			t.Fatalf("not listening: %+v", st)
		}
		return out
	}
	talk := func(network string, port int) (net.Conn, string) {
		c, err := net.Dial(network, fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return nil, ""
		}
		c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		io.WriteString(c, "ping")
		b := make([]byte, 64)
		n, _ := c.Read(b)
		return c, string(b[:n])
	}
	tcp := add("tcp", port80(echo.Addr().String()), nil)
	udp := add("udp", uport, nil)
	c1, got := talk("tcp", tcp.ListenPort)
	if got != "ping" {
		t.Fatalf("tcp: %q", got)
	}
	c2, _ := talk("tcp", tcp.ListenPort)
	if c3, got := talk("tcp", tcp.ListenPort); got != "" {
		t.Error("the connection limit wasn't applied")
	} else if c3 != nil {
		c3.Close()
	}
	c1.Close()
	c2.Close()
	if c, got := talk("udp", udp.ListenPort); got != "ping" {
		t.Errorf("udp: %q", got)
	} else {
		c.Close()
	}

	// An access list that leaves this machine out closes both.
	list, _ := store.Save(w.app.Store, 0, model.AccessList{Name: "Others", Allow: []string{us}})
	for _, s := range []model.Stream{tcp, udp} {
		s.AccessListID = list.ID
		store.Save(w.app.Store, s.ID, s)
	}
	w.reload()
	if _, got := talk("tcp", tcp.ListenPort); got != "" {
		t.Error("tcp ignored the access list")
	}
	if _, got := talk("udp", udp.ListenPort); got != "" {
		t.Error("udp ignored the access list")
	}

	store.Delete[model.Stream](w.app.Store, tcp.ID)
	w.reload()
	if c, _ := talk("tcp", tcp.ListenPort); c != nil {
		t.Error("still listening after being deleted")
	}
	pp := add("tcp", port80(echo.Addr().String()), func(s *model.Stream) { s.ProxyProtocol = true })
	if _, got := talk("tcp", pp.ListenPort); !strings.HasPrefix(got, "PROXY TCP4 127.0.0.1 127.0.0.1 ") {
		t.Errorf("PROXY header: %q", got)
	}
}

func TestSecretsAreEncryptedOnDisk(t *testing.T) {
	t.Parallel()
	w := start(t)
	if _, err := store.Save(w.app.Store, 0, model.DNSAccount{Name: "cf", Provider: "cloudflare", Credentials: map[string]string{"api_token": "super-secret-token"}}); err != nil {
		t.Fatal(err)
	}
	p, err := w.app.Store.Backup(1)
	if err != nil {
		t.Fatal(err)
	}
	if raw := readFile(t, p); strings.Contains(raw, "super-secret-token") || strings.Contains(raw, "BEGIN PRIVATE KEY") {
		t.Error("a secret is readable in the database")
	}
	l, err := store.List[model.DNSAccount](w.app.Store)
	if err != nil || l[0].Credentials["api_token"] != "super-secret-token" {
		t.Errorf("%v %v", l, err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
