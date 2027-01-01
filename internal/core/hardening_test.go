package core_test

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/store"
)

// send writes a request exactly as given, which Go's own client would tidy up,
// and returns the status line.
func (w *world) send(target, headers, body string) string {
	w.t.Helper()
	c, err := tls.Dial("tcp", w.https, &tls.Config{InsecureSkipVerify: true, ServerName: "app.example.com", NextProtos: []string{"http/1.1"}})
	if err != nil {
		w.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if !strings.Contains(headers, "Host: ") {
		headers += "Host: app.example.com\r\n"
	}
	if !strings.Contains(headers, "X-Forwarded-For: ") {
		headers += "X-Forwarded-For: " + au + "\r\n"
	}
	method := "GET"
	if body != "" {
		method = "POST"
		headers += fmt.Sprintf("Content-Length: %d\r\n", len(body))
	}
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\n%sUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n%s", method, target, headers, body)
	b, _ := io.ReadAll(c)
	line, _, _ := strings.Cut(string(b), "\r\n")
	return strings.TrimPrefix(line, "HTTP/1.1 ")
}

func (w *world) reached() bool {
	select {
	case <-w.seen:
		return true
	default:
		return false
	}
}

func TestPrivatePathsCannotBeDisguised(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(func(h *model.Host) {
		h.Paths = []model.PathRule{{Path: "/admin", Action: "deny"}, {Path: "/admin/public", Action: "proxy", Upstream: &w.upstream}, {Path: "/admin.php", Action: "lan_only"}}
	})
	for _, p := range []string{"/admin/..;/x", "/admin/..%2fx", "/admin/..%5cx", `/admin/..\x`, "/%2561dmin", "/admin%20", "/admin.", "/x/..%252fadmin", "/admin.php/..;/x", "/admin/secret/..;/public"} {
		if got := w.send(p, "", ""); !strings.HasPrefix(got, "403") || w.reached() {
			t.Errorf("%s: %s", p, got)
		}
	}
	for _, p := range []string{"/admin/%2e%2e/x", "/admin/../x", "/a/..;/b", "/admin%00", "/a%0d%0ab"} {
		if got := w.send(p, "", ""); !strings.HasPrefix(got, "40") || w.reached() {
			t.Errorf("%s: %s", p, got)
		}
	}
	for _, p := range []string{"/admin/public", "/files/a%2Fb%20100%25.pdf", "/a;v=1/b"} {
		if got := w.send(p, "", ""); got != "200 OK" || !w.reached() {
			t.Errorf("%s: %s", p, got)
		}
	}
}

func TestVisitorsCannotForgeIdentity(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(nil)
	w.send("/", "X_Forwarded_For: 192.168.1.9\r\nX_Real_IP: 192.168.1.9\r\nRemote-User: admin\r\nX-Forwarded-User: admin\r\nX-Webauth-User: admin\r\nX-Forwarded-Uri: /x\r\nX-Api-Key: mine\r\n", "")
	got := <-w.seen
	for k := range got.Header {
		switch k {
		case "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "X-Api-Key", "User-Agent", "Accept":
		default:
			t.Errorf("the app saw %s: %v", k, got.Header[k])
		}
	}
	if got.Header.Get("X-Forwarded-For") != au || got.Header.Get("X-Api-Key") != "mine" {
		t.Errorf("%v", got.Header)
	}

	// The site name ends up in links that apps send to people.
	for _, h := range []string{"app.example.com:evil.com", "app.example.com:99999"} {
		if got := w.send("/", "Host: "+h+"\r\n", ""); got != "" || w.reached() {
			t.Errorf("%s: %s", h, got)
		}
	}
	w.send("/", "Host: APP.example.com.:443\r\n", "")
	if got := <-w.seen; got.Host != "app.example.com:443" {
		t.Errorf("the app saw the site name %q", got.Host)
	}
}

func TestAttackFilterCannotBeSwitchedOff(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(func(h *model.Host) { h.Security.WAF = model.WAFBlock })
	body := `{"q":"1' UNION SELECT password FROM users--"}`
	for name, headers := range map[string]string{"plain": "", "upgrade": "Upgrade: x\r\n", "websocket": "Upgrade: websocket\r\n"} {
		if got := w.send("/login", "Content-Type: application/json\r\n"+headers, body); !strings.HasPrefix(got, "403") || w.reached() {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestTrustedProxyThatDoesNotNameTheVisitor(t *testing.T) {
	t.Parallel()
	w := start(t)
	list, _ := store.Save(w.app.Store, 0, model.AccessList{Name: "Home", Allow: []string{"127.0.0.0/8", "192.168.0.0/16"}})
	w.save(func(s *model.Settings) {
		s.Geo = model.GeoPolicy{Mode: model.GeoAllow, Countries: []string{"AU"}, BlockUnknown: true}
		s.TrustedProxies = []string{"127.0.0.1", "203.0.113.0/24"}
		s.HidingAddresses = []string{"192.168.1.1"}
	})
	w.host(func(h *model.Host) { h.Paths = []model.PathRule{{Path: "/private", Action: "lan_only"}} })
	w.host(func(h *model.Host) {
		h.Domains = []string{"other.example.com"}
		h.Security.GeoMode, h.Security.AccessListID = model.Off, list.ID
	})
	u := "https://app.example.com/"
	for _, xff := range []string{"", "garbage", "unknown", us, us + ":1234", lan + ", " + us, lan + ", 203.0.113.9"} {
		w.want(0, xff, u)
		w.want(0, xff, "https://other.example.com/")
	}
	w.want(200, au, u)
	w.want(200, au+":1234", u)
	w.want(200, lan, u+"private")
	w.want(200, lan, "https://other.example.com/")
	w.want(0, "192.168.1.1", "https://other.example.com/") // a router inside the allowed range
}

func TestFailedSignInsAreCountedOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.save(func(s *model.Settings) { s.Ban.LoginFailures = 3 })
	w.appHandler = func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(401) }
	h := w.host(func(h *model.Host) { h.App, h.Security.LoginPaths = "jellyfin", []string{"/Users/AuthenticateByName"} })
	post := func(r *http.Request) { r.Method = "POST" }
	for range 6 {
		w.want(401, au, "https://app.example.com/Users/AuthenticateByName", post)
	}
	h.Security.LoginGuard = true
	store.Save(w.app.Store, h.ID, h)
	w.reload()
	for _, p := range []string{"/emby/Users/AuthenticateByName", "/mediabrowser/Users/AuthenticateByName", "/Users//AuthenticateByName"} {
		w.want(401, au, "https://app.example.com"+p, post)
	}
	w.want(0, au, "https://app.example.com/")
}

func TestAnotherWebsiteCannotGetSomebodyBannedForLong(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.save(func(s *model.Settings) { s.Ban.Probes = 3 })
	w.host(nil)
	cross := func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }
	for range 3 {
		w.want(404, au, "https://app.example.com/.env", cross)
	}
	w.want(0, au, "https://app.example.com/")
	w.want(404, us, "https://app.example.com/.env") // one honest request makes it an ordinary ban
	for range 2 {
		w.want(404, us, "https://app.example.com/.env", cross)
	}
	w.app.Guard.Wait()
	bans, _ := w.app.Store.Bans(time.Now())
	got := map[string]time.Duration{}
	for _, b := range bans {
		got[b.Prefix.Addr().String()] = b.ExpiresAt.Sub(b.CreatedAt)
		n, _ := w.app.Store.PriorBans(b.Prefix, time.Now().Add(-time.Hour))
		if want := map[string]int{au: 0, us: 1}[b.Prefix.Addr().String()]; n != want {
			t.Errorf("%s: %d in the history, want %d", b.Prefix, n, want)
		}
	}
	if got[au] != 5*time.Minute || got[us] != time.Hour {
		t.Errorf("%v", got)
	}
}

func TestBansEndOpenConnections(t *testing.T) {
	t.Parallel()
	w := start(t)
	stop := make(chan struct{})
	defer close(stop)
	w.appHandler = func(rw http.ResponseWriter, r *http.Request) {
		for {
			if _, err := io.WriteString(rw, "x"); err != nil || http.NewResponseController(rw).Flush() != nil {
				return
			}
			select {
			case <-time.After(20 * time.Millisecond):
			case <-r.Context().Done():
				return
			case <-stop:
				return
			}
		}
	}
	w.host(nil)
	open := func(from string) chan error {
		r, _ := http.NewRequest("GET", "https://app.example.com/stream", nil)
		r.Header.Set("X-Forwarded-For", from)
		res, err := w.client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { defer res.Body.Close(); _, err := io.Copy(io.Discard, res.Body); done <- err }()
		return done
	}
	bad, good := open(au), open(us)
	if _, err := w.app.Guard.Ban(netip.MustParsePrefix(au+"/32"), 0, "manual", "test"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bad:
	case <-good:
		t.Fatal("the wrong visitor was cut off")
	case <-time.After(4 * time.Second):
		t.Fatal("a banned visitor's download carried on")
	}
	select {
	case <-good:
		t.Error("somebody else's download ended too")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestRuleChangesEndPortForwards(t *testing.T) {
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
	s, err := store.Save(w.app.Store, 0, model.Stream{Enabled: true, Protocol: "tcp", ListenPort: freePort(t), TargetHost: "127.0.0.1", TargetPort: port80(echo.Addr().String()), GeoMode: model.Inherit, MaxConns: 10, MaxConnsPerIP: 2, IdleSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	w.reload()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", s.ListenPort))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 1)
	io.WriteString(c, "a")
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	list, _ := store.Save(w.app.Store, 0, model.AccessList{Name: "Nobody here", Deny: []string{"127.0.0.1"}})
	s.AccessListID = list.ID
	store.Save(w.app.Store, s.ID, s)
	w.reload()
	if _, err := c.Read(b); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("the connection is still open: %v", err)
	}
	if n := w.app.Streams.Statuses()[s.ID].Active; n != 0 {
		time.Sleep(100 * time.Millisecond)
		if n = w.app.Streams.Statuses()[s.ID].Active; n != 0 {
			t.Errorf("%d connections still counted", n)
		}
	}
}

func TestPosingAsACertificateCheckShowsNothing(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(nil)
	c, err := tls.Dial("tcp", w.https, &tls.Config{InsecureSkipVerify: true, ServerName: "app.example.com", NextProtos: []string{"acme-tls/1"}})
	if err == nil {
		c.Close()
		t.Error("a certificate was shown")
	}
}

func TestTotalConnectionLimit(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.host(nil)
	w.save(func(s *model.Settings) { s.MaxConns = 100 }) // 127.0.0.1 is a trusted proxy here, so the limit applies to it
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for range 100 {
		c, err := net.Dial("tcp", w.http)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	for start := time.Now(); w.app.Engine.Connections() < 100 && time.Since(start) < 2*time.Second; {
		time.Sleep(10 * time.Millisecond)
	}
	w.want(0, au, "https://app.example.com/")
	w.save(func(s *model.Settings) { s.TrustedProxies = nil })
	w.want(200, "", "https://app.example.com/") // the home network still gets in
}
