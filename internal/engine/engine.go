// Package engine carries website traffic: it accepts connections, applies
// every protection in order, and passes what is left to the right app.
package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blujay8teen/portcullis/internal/certs"
	"github.com/blujay8teen/portcullis/internal/dial"
	"github.com/blujay8teen/portcullis/internal/guard"
	"github.com/blujay8teen/portcullis/internal/logbook"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/store"
	"github.com/blujay8teen/portcullis/internal/waf"
)

// Config is everything the engine needs to serve traffic.
type Config struct {
	Settings    model.Settings
	Hosts       []model.Host
	AccessLists []model.AccessList
	Certs       []model.Certificate
}

// Engine serves websites.
type Engine struct {
	guard *guard.Guard
	certs *certs.Manager
	book  *logbook.Logbook
	log   *slog.Logger
	wafs  *waf.Cache
	conns *guard.Counter
	// inspecting counts uploads the attack filter is working on.
	inspecting *guard.Counter
	tls        *tls.Config
	snap       atomic.Pointer[snapshot]
	strict     *http.Transport // checks the app's certificate
	loose      *http.Transport // accepts any certificate

	liveMu sync.Mutex
	live   map[*request]context.CancelFunc // requests an app is answering now
}

type route struct {
	path   string // lower case
	action string
	proxy  *httputil.ReverseProxy
}

type site struct {
	host   model.Host
	target string
	policy guard.Policy
	filter *waf.Filter
	rate   *model.RateLimit
	proxy  *httputil.ReverseProxy
	routes []route // longest path first
	cert   *tls.Certificate
	login  []string
}

type snapshot struct {
	settings model.Settings
	exact    map[string]*site
	wild     map[string]*site // keyed by the part after "*."
}

func (s *snapshot) find(host string) *site {
	if x := s.exact[host]; x != nil {
		return x
	}
	if _, parent, ok := strings.Cut(host, "."); ok {
		return s.wild[parent]
	}
	return nil
}

// New creates an engine that serves nothing until Apply is called.
func New(g *guard.Guard, cm *certs.Manager, book *logbook.Logbook, d *dial.Dialer, log *slog.Logger) *Engine {
	e := &Engine{guard: g, certs: cm, book: book, log: log, wafs: waf.NewCache(), conns: guard.NewCounter(), inspecting: guard.NewCounter(), live: map[*request]context.CancelFunc{}}
	e.strict = &http.Transport{
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass responses through exactly as sent
	}
	e.loose = e.strict.Clone()
	e.loose.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // chosen per app, for self-signed certificates
	e.tls = &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{ // TLS 1.2 only; TLS 1.3 suites are fixed
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos:     []string{"h2", "http/1.1", "acme-tls/1"},
		GetCertificate: e.certificate,
	}
	e.snap.Store(&snapshot{settings: model.DefaultSettings(), exact: map[string]*site{}, wild: map[string]*site{}})
	return e
}

// EffectiveGeo picks the geofilter for a host or port forward.
func EffectiveGeo(mode string, own model.GeoPolicy, s model.Settings) model.GeoPolicy {
	switch mode {
	case model.Custom:
		return own
	case model.Off:
		return model.GeoPolicy{Mode: model.GeoOff}
	}
	return s.Geo
}

// PolicyFor builds the address rules for a host or port forward. An access
// list that no longer exists refuses everyone, so that deleting one can never
// open something up.
func PolicyFor(mode string, own model.GeoPolicy, listID int64, s model.Settings, lists []model.AccessList) guard.Policy {
	p := guard.Policy{Geo: EffectiveGeo(mode, own, s)}
	if listID != 0 {
		p.Access = guard.CompileAccess(model.AccessList{Deny: []string{"0.0.0.0/0", "::/0"}})
		for _, l := range lists {
			if l.ID == listID {
				p.Access = guard.CompileAccess(l)
			}
		}
	}
	return p
}

// Apply switches to a new configuration in one step. If anything is wrong the
// old configuration stays in use. Call Recheck afterwards to end requests the
// new one doesn't allow.
func (e *Engine) Apply(c Config) error {
	next := &snapshot{settings: c.Settings, exact: map[string]*site{}, wild: map[string]*site{}}
	used := map[*waf.Filter]bool{}
	for _, h := range c.Hosts {
		if !h.Enabled {
			continue
		}
		s := &site{
			host: h, target: fmt.Sprintf("host:%d", h.ID),
			policy: PolicyFor(h.Security.GeoMode, h.Security.Geo, h.Security.AccessListID, c.Settings, c.AccessLists),
		}
		ignore := h.Security.WAFExclusions
		if h.App == "nextcloud" {
			// It saves files by sending them whole, and a large text file looks
			// the same as a form that is too large to inspect.
			ignore = append(slices.Clone(ignore), waf.RuleTooLarge)
		}
		if o, on := waf.ModeOptions(h.Security.WAF, c.Settings, ignore); on {
			f, err := e.wafs.Get(o)
			if err != nil {
				return err
			}
			s.filter, used[f] = f, true
		}
		switch {
		case h.Security.RateMode == model.Custom:
			r := h.Security.Rate
			s.rate = &r
		case h.Security.RateMode == model.Inherit && c.Settings.RateEnabled:
			r := c.Settings.Rate
			s.rate = &r
		}
		s.proxy = e.reverseProxy(s, h.Upstream)
		for _, p := range h.Paths {
			r := route{path: strings.ToLower(p.Path), action: p.Action}
			if p.Upstream != nil {
				r.proxy = e.reverseProxy(s, *p.Upstream)
			}
			s.routes = append(s.routes, r)
		}
		slices.SortStableFunc(s.routes, func(a, b route) int { return len(b.path) - len(a.path) })
		for _, p := range h.Security.LoginPaths {
			p = strings.ToLower(p)
			s.login = append(s.login, p)
			if h.App == "jellyfin" || h.App == "emby" {
				// Both answer at these older addresses as well.
				s.login = append(s.login, "/emby"+p, "/mediabrowser"+p)
			}
		}
		if h.TLS.Mode == "custom" {
			for _, crt := range c.Certs {
				if crt.ID != h.TLS.CertificateID {
					continue
				}
				pair, err := tls.X509KeyPair([]byte(crt.CertPEM), []byte(crt.KeyPEM))
				if err != nil {
					return fmt.Errorf("certificate %q: %w", crt.Name, err)
				}
				s.cert = &pair
			}
		}
		for _, d := range h.Domains {
			if parent, ok := strings.CutPrefix(d, "*."); ok {
				next.wild[parent] = s
			} else {
				next.exact[d] = s
			}
		}
	}
	e.snap.Store(next)
	e.wafs.Retain(used)
	return nil
}

// Connections is the number of open website connections.
func (e *Engine) Connections() int { return e.conns.Total() }

// track notes that an app is answering a request, so that it can be ended
// early. Call the result when it is finished.
func (e *Engine) track(q *request, cancel context.CancelFunc) func() {
	e.liveMu.Lock()
	e.live[q] = cancel
	e.liveMu.Unlock()
	return func() {
		e.liveMu.Lock()
		delete(e.live, q)
		e.liveMu.Unlock()
	}
}

// Recheck ends requests whose visitor may no longer connect, or whose site has
// gone. It matters for downloads and WebSockets, which can stay open for hours.
func (e *Engine) Recheck() {
	snap := e.snap.Load()
	type item struct {
		q      *request
		cancel context.CancelFunc
	}
	e.liveMu.Lock()
	all := make([]item, 0, len(e.live))
	for q, cancel := range e.live {
		all = append(all, item{q, cancel})
	}
	e.liveMu.Unlock()
	for _, x := range all {
		host, _, _ := splitHost(x.q.host)
		s := snap.find(host)
		if s == nil {
			x.cancel()
			continue
		}
		if reason, _ := e.guard.Check(e.guard.Again(x.q.visitor), s.policy); reason != "" {
			x.cancel()
		}
	}
}

// ---- listening ----

type trackedConn struct {
	net.Conn
	release func()
	done    atomic.Bool
}

func (c *trackedConn) Close() error {
	if c.done.CompareAndSwap(false, true) {
		c.release()
	}
	return c.Conn.Close()
}

// CloseWrite lets the server finish a response before hanging up. Without it,
// a visitor who is still sending would see an error instead of the response.
func (c *trackedConn) CloseWrite() error {
	if t, ok := c.Conn.(*net.TCPConn); ok {
		return t.CloseWrite()
	}
	return errors.ErrUnsupported
}

// listener refuses banned and blocklisted addresses before spending any more
// effort on them.
type listener struct {
	net.Listener
	e    *Engine
	kind string
}

func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap()
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := addrOf(c.RemoteAddr())
		trusted := l.e.guard.IsTrustedProxy(ip)
		v := l.e.guard.Identify(ip)
		if reason, detail := l.e.guard.CheckAddress(v); reason != "" && !trusted {
			l.e.refuse(l.kind, "", "", v, reason, detail)
			c.Close()
			continue
		}
		// The home network is never turned away, so that an attack from outside
		// can't shut out the people inside.
		set := l.e.snap.Load().settings
		limit, total := set.MaxConnsPerIP, set.MaxConns
		if trusted {
			limit = 0
		} else if v.Exempt() {
			limit, total = 0, 0
		}
		if !l.e.conns.Acquire(ip, limit, total) {
			l.e.refuse(l.kind, "", "", v, guard.ReasonConnections, "")
			c.Close()
			continue
		}
		return &trackedConn{Conn: c, release: func() { l.e.conns.Release(ip) }}, nil
	}
}

func (e *Engine) refuse(kind, target, host string, v guard.Visitor, reason, detail string) {
	e.book.Add(store.LogEntry{
		Kind: kind, Target: target, Host: host, IP: v.Addr.String(), Country: v.Country, ASN: v.ASN, Network: v.Network,
		Action: "blocked", Reason: reason, Detail: detail,
	})
}

type quietLog struct{ log *slog.Logger }

func (q quietLog) Write(p []byte) (int, error) {
	q.log.Debug(strings.TrimSpace(string(p)))
	return len(p), nil
}

func (e *Engine) server(secure bool) *http.Server {
	return &http.Server{
		Handler:           e.handler(secure),
		ReadHeaderTimeout: 10 * time.Second, // stops slow-header attacks
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 100},
		ErrorLog:          slog.NewLogLogger(slog.NewTextHandler(quietLog{e.log}, nil), slog.LevelDebug),
	}
}

// Serve accepts traffic until ctx ends, then gives open requests a moment to
// finish.
func (e *Engine) Serve(ctx context.Context, plain, secure net.Listener) error {
	hs, ts := e.server(false), e.server(true)
	ts.TLSConfig = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	tl := tls.NewListener(&listener{secure, e, "tls"}, &tls.Config{
		MinVersion: tls.VersionTLS12, GetConfigForClient: e.hello,
		NextProtos: []string{"h2", "http/1.1"},
	})
	errc := make(chan error, 2)
	go func() { errc <- hs.Serve(&listener{plain, e, "http"}) }()
	go func() { errc <- ts.Serve(tl) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	hs.Shutdown(sctx)
	ts.Shutdown(sctx)
	hs.Close()
	ts.Close()
	return nil
}

// isACMECheck reports whether a connection claims to be a certificate
// authority's check.
func isACMECheck(h *tls.ClientHelloInfo) bool {
	return len(h.SupportedProtos) == 1 && h.SupportedProtos[0] == "acme-tls/1"
}

var errRefused = errors.New("connection refused")

// hello runs as soon as a visitor names the site they want, before any
// certificate is shown. Refusing here means a scanner that guesses at
// addresses never learns which sites exist.
func (e *Engine) hello(h *tls.ClientHelloInfo) (*tls.Config, error) {
	if isACMECheck(h) {
		return e.tls, nil // a certificate authority's check; only real ones get an answer
	}
	snap := e.snap.Load()
	name := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
	ip := addrOf(h.Conn.RemoteAddr())
	trusted := e.guard.IsTrustedProxy(ip)
	s := snap.find(name)
	if s == nil || s.host.TLS.Mode == "off" {
		v := e.guard.Identify(ip)
		if trusted {
			// Not held against the proxy.
		} else if name != "" {
			e.guard.RecordPlanted(v, guard.StrikeProbe) // a web page can make a browser ask for any name
		} else {
			e.guard.Record(v, guard.StrikeProbe)
		}
		e.refuse("tls", "", name, v, guard.ReasonUnknownHost, "")
		h.Conn.Close()
		return nil, errRefused
	}
	if !trusted && snap.settings.BlockResponse == "drop" {
		v := e.guard.Identify(ip)
		if reason, detail := e.guard.Check(v, s.policy); reason != "" {
			e.refuse("tls", s.target, name, v, reason, detail)
			h.Conn.Close()
			return nil, errRefused
		}
	}
	return e.tls, nil
}

func (e *Engine) certificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
	// These checks skip the geofilter, so they never see an ordinary certificate.
	if s := e.snap.Load().find(name); s != nil && s.host.TLS.Mode == "custom" && !isACMECheck(h) {
		if s.cert == nil {
			return nil, errors.New("the certificate for this site is missing")
		}
		return s.cert, nil
	}
	return e.certs.GetCertificate(h)
}
