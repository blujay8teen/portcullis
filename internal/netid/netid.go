// Package netid works out what kind of address a connection came from.
//
// Getting this right matters more than anything else in the program. If Docker
// or a router hides the visitor's address behind its own, that address looks
// like a computer on the home network, and a naive filter would let everyone in.
package netid

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
)

// Kind is where an address sits relative to the server.
type Kind int

const (
	Public  Kind = iota // an address on the internet
	LAN                 // the home network or this machine
	Gateway             // an address known to hide the real visitor
)

// Classifier sorts addresses into kinds.
type Classifier struct {
	gateways map[netip.Addr]bool
}

// New builds a classifier for the given gateway addresses.
func New(gateways ...netip.Addr) *Classifier {
	c := &Classifier{gateways: map[netip.Addr]bool{}}
	for _, g := range gateways {
		c.gateways[g.Unmap().WithZone("")] = true
	}
	return c
}

// Detect builds a classifier using the default routes of this machine.
func Detect() *Classifier {
	return New(append(routes4("/proc/net/route"), routes6("/proc/net/ipv6_route")...)...)
}

// Gateways lists the known gateway addresses.
func (c *Classifier) Gateways() []string {
	out := []string{}
	for a := range c.gateways {
		out = append(out, a.String())
	}
	return out
}

// Classify sorts one address.
func (c *Classifier) Classify(a netip.Addr) Kind {
	a = a.Unmap().WithZone("")
	switch {
	case c.gateways[a]:
		return Gateway
	case IsLocal(a):
		return LAN
	default:
		return Public
	}
}

// IsLocal reports whether an address can only belong to a local network.
// 100.64.0.0/10 is left out on purpose: internet providers use it for shared
// addresses, so it can belong to strangers.
func IsLocal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

func routes4(path string) []netip.Addr {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 8 || p[1] != "00000000" || p[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(p[2])
		if err != nil || len(b) != 4 {
			continue
		}
		a := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}) // little endian
		if !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
}

func routes6(path string) []netip.Addr {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 5 || p[0] != strings.Repeat("0", 32) || p[1] != "00" {
			continue
		}
		b, err := hex.DecodeString(p[4])
		if err != nil || len(b) != 16 {
			continue
		}
		a := netip.AddrFrom16([16]byte(b))
		if !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
}
