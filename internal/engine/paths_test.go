package engine

import (
	"net/http"
	"slices"
	"testing"
)

func TestReadingsSeeThroughDisguises(t *testing.T) {
	for _, sent := range []string{"/admin", "/ADMIN/", "//admin", "/%61dmin", "/%2561dmin", "/%252561dmin", "/admin;x=1", "/admin%3Bx=1", "/admin%20", "/admin.", "/admin%2e", "/x/../admin",
		"/x/%2e%2e/admin", "/x/..%2fadmin", "/x/..%252fadmin", "/x/..;/admin", `/x\..\admin`, "/%5cadmin", "/admin%00", "/admin%2fx"} {
		got, _ := readings(sent)
		if !slices.ContainsFunc(got, func(p string) bool { return under(p, "/admin") || p == "/admin\x00" }) {
			t.Errorf("%s: %q", sent, got)
		}
	}
	for _, sent := range []string{"/admin/..;/x", "/admin/..%2fx", "/admin/..%5cx", "/admin/%2e%2e/x", "/admin/%252e%252e%252fx", "/a%00b", "/a%0ab", "/%2525252525252e"} {
		if _, hostile := readings(sent); !hostile {
			t.Errorf("%s was not recognised as hostile", sent)
		}
	}
	for _, sent := range []string{"/", "/Items/abc/Images/Primary", "/files/100%25%20done.pdf", "/repo/a%2Fb/tree", "/wiki/C%2B%2B", "/a;v=1/b", "/caf%C3%A9", "/...and-more", "/x/..hidden", "/a..b"} {
		if _, hostile := readings(sent); hostile {
			t.Errorf("%s is ordinary, but was called hostile", sent)
		}
	}
}

func TestProbesOneFolderDown(t *testing.T) {
	for p, want := range map[string]bool{
		"/.env": true, "/.env.local": true, "/api/.env": true, "/app/.git/config": true, "/.git": true, "/wp-login.php": true,
		"/.environment": false, "/.well-known/security.txt": false, "/remote.php/dav/files/sam/project/.git/config": false, "/sam/repo/src/branch/main/.env.example": false,
	} {
		if isProbe(p, "other") != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}

func TestSplitHost(t *testing.T) {
	for in, want := range map[string]string{"App.Example.com": "app.example.com", "app.example.com.:8443": "app.example.com", "my_app.example.com": "my_app.example.com"} {
		if got, _, ok := splitHost(in); !ok || got != want {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "app.example.com:evil.com", "app.example.com:99999", "app.example.com:0", "app.example.com:", "a%2f.example.com", "a/b.example.com", "a@b.example.com", "[::1]:80"} {
		if got, _, ok := splitHost(in); ok {
			t.Errorf("%q was accepted as %q", in, got)
		}
	}
}

func TestStripSpoofed(t *testing.T) {
	h := http.Header{}
	for _, k := range []string{"X_Forwarded_For", "X_Real_Ip", "X.Real.Ip", "Remote-User", "remote_user", "X-Forwarded-User", "X-Forwarded-Uri", "X-Webauth-User", "X-Authentik-Username", "X-Middleware-Subrequest", "Client-Ip"} {
		h[k] = []string{"forged"}
	}
	keep := []string{"Authorization", "Cookie", "X-Emby-Authorization", "X-Api-Key", "X-Requested-With", "Cf-Access-Jwt-Assertion"}
	for _, k := range keep {
		h.Set(k, "real")
	}
	stripSpoofed(h, true)
	if len(h) != len(keep) {
		t.Errorf("%v", h)
	}
	if stripSpoofed(h, false); h.Get("Cf-Access-Jwt-Assertion") != "" || h.Get("Cookie") == "" {
		t.Errorf("%v", h)
	}
}
