package netid

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestClassify(t *testing.T) {
	c := New(netip.MustParseAddr("172.17.0.1"))
	for in, want := range map[string]Kind{
		"172.17.0.1": Gateway, "::ffff:172.17.0.1": Gateway, "172.17.0.2": LAN, "192.168.1.5": LAN, "::ffff:192.168.1.5": LAN,
		"127.0.0.1": LAN, "fe80::1%eth0": LAN, "fd00::1": LAN, "8.8.8.8": Public, "2001:4860::1": Public,
		"100.64.1.1": Public, // shared provider addresses can belong to strangers
	} {
		if got := c.Classify(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
}

func TestRoutes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "route")
	os.WriteFile(p, []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"), 0o600)
	if got := routes4(p); len(got) != 1 || got[0].String() != "172.17.0.1" {
		t.Errorf("%v", got)
	}
	p6 := filepath.Join(t.TempDir(), "route6")
	z := "00000000000000000000000000000000"
	os.WriteFile(p6, []byte(z+" 00 "+z+" 00 fd000000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"+z+" 00 "+z+" 00 "+z+" ffffffff 00000001 00000000 00200200 lo\n"), 0o600)
	if got := routes6(p6); len(got) != 1 || got[0].String() != "fd00::1" {
		t.Errorf("%v", got)
	}
}
