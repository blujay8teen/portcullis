package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/blujay8teen/portcullis/internal/model"
)

func TestParse(t *testing.T) {
	set, n, err := Parse(strings.NewReader(`# comment
; another
203.0.113.7
198.51.100.0/24 ; note
{"cidr":"192.0.2.0/24","sblid":"x"}
{"type":"metadata"}
192.168.0.0/16
10.1.2.3
0.0.0.0/0
not an address
2001:db8:bad::/48
`))
	if err != nil || n != 6 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for in, want := range map[string]bool{"203.0.113.7": true, "198.51.100.9": true, "192.0.2.1": true, "2001:db8:bad::1": true,
		"192.168.1.1": false, "10.1.2.3": false, "8.8.8.8": false} {
		if set.Contains(netip.MustParseAddr(in)) != want {
			t.Errorf("%s: want %v", in, want)
		}
	}
}

func TestFailedDownloadKeepsOldCopy(t *testing.T) {
	ok := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !ok {
			http.Error(w, "down", 500)
			return
		}
		w.Write([]byte("203.0.113.7\n"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	conf := []model.Blocklist{{ID: 1, Enabled: true, Name: "Test", URL: srv.URL}}
	bad := netip.MustParseAddr("203.0.113.7")
	m, _ := New(dir, srv.Client())
	m.Configure(conf)
	if err := m.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	ok = false
	if err := m.Refresh(context.Background(), true); err == nil {
		t.Error("failure not reported")
	}
	if name, hit := m.Match(bad); !hit || name != "Test" {
		t.Error("old copy lost after a failed download")
	}
	if m.Statuses()[1].LastError == "" {
		t.Error("status doesn't show the failure")
	}
	// A restart uses the saved copy without the network.
	m2, _ := New(dir, srv.Client())
	m2.Configure(conf)
	if _, hit := m2.Match(bad); !hit {
		t.Error("saved copy not loaded")
	}
	conf[0].Enabled = false
	m2.Configure(conf)
	if _, hit := m2.Match(bad); hit {
		t.Error("disabled list still matches")
	}
}
