// Package dial opens connections to the apps behind the proxy.
package dial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ErrSelf is returned when a target turns out to be this program's own
// administration page. Publishing that through the proxy would make every
// visitor look like a computer on the home network.
var ErrSelf = errors.New("this address is Portcullis's own admin page, which can't be published")

// Dialer connects to apps, refusing the administration port of this machine.
type Dialer struct {
	d         net.Dialer
	adminPort uint16
}

// New returns a dialer.
func New(adminPort int) *Dialer {
	x := &Dialer{adminPort: uint16(adminPort)}
	// Control runs after the name has been resolved, so a DNS name pointing
	// at this machine is caught as well.
	x.d = net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err == nil && ap.Port() == x.adminPort && isSelf(ap.Addr()) {
			return ErrSelf
		}
		return nil
	}}
	return x
}

func isSelf(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if own, ok := netip.AddrFromSlice(n.IP); ok && own.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// DialContext connects to an app.
func (x *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return x.d.DialContext(ctx, network, address)
}
