// Package stream forwards raw TCP and UDP ports to apps, applying the same
// address rules as websites.
package stream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/blujay8teen/portcullis/internal/dial"
	"github.com/blujay8teen/portcullis/internal/guard"
	"github.com/blujay8teen/portcullis/internal/logbook"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/store"
)

// Rule is a port forward with its address rules worked out.
type Rule struct {
	Stream model.Stream
	Policy guard.Policy
}

// Status is the live state of a port forward.
type Status struct {
	Listening bool   `json:"listening"`
	Error     string `json:"error"`
	Active    int    `json:"active"`
}

// Manager runs the port forwards.
type Manager struct {
	guard *guard.Guard
	book  *logbook.Logbook
	dial  *dial.Dialer
	log   *slog.Logger

	mu      sync.Mutex
	running map[int64]*forward
	errs    map[int64]string
}

type forward struct {
	m      *Manager
	rule   atomic.Pointer[Rule]
	conns  *guard.Counter
	ctx    context.Context
	cancel context.CancelFunc
	close  []io.Closer

	liveMu sync.Mutex
	live   map[io.Closer]guard.Visitor // open connections, by what ends them
}

// New creates a manager with nothing running.
func New(g *guard.Guard, b *logbook.Logbook, d *dial.Dialer, log *slog.Logger) *Manager {
	return &Manager{guard: g, book: b, dial: d, log: log, running: map[int64]*forward{}, errs: map[int64]string{}}
}

// socket is the part of a forward that can't change without reopening it.
func socket(s model.Stream) string {
	return fmt.Sprintf("%s/%d/%s/%d/%t", s.Protocol, s.ListenPort, s.TargetHost, s.TargetPort, s.ProxyProtocol)
}

// Apply starts, stops and updates forwards to match the rules. Changing only
// the protection leaves open connections alone until Recheck.
func (m *Manager) Apply(rules []Rule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[int64]Rule{}
	for _, r := range rules {
		if r.Stream.Enabled {
			want[r.Stream.ID] = r
		}
	}
	for id, f := range m.running {
		r, ok := want[id]
		if ok && socket(r.Stream) == socket(f.rule.Load().Stream) {
			if !reflect.DeepEqual(*f.rule.Load(), r) {
				f.rule.Store(&r)
			}
			continue
		}
		f.stop()
		delete(m.running, id)
	}
	m.errs = map[int64]string{}
	for id, r := range want {
		if m.running[id] != nil {
			continue
		}
		f, err := m.start(r)
		if err != nil {
			m.errs[id] = explain(err, r.Stream.ListenPort)
			m.log.Error("port forward not started", "name", r.Stream.Name, "err", err)
			continue
		}
		m.running[id] = f
	}
}

func explain(err error, port int) string {
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return fmt.Sprintf("Port %d is already used by another program", port)
	case errors.Is(err, os.ErrPermission):
		return fmt.Sprintf("Not allowed to use port %d. In host network mode, ports below 1024 can't be used", port)
	}
	return err.Error()
}

// Statuses reports on every enabled forward.
func (m *Manager) Statuses() map[int64]Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[int64]Status{}
	for id, e := range m.errs {
		out[id] = Status{Error: e}
	}
	for id, f := range m.running {
		out[id] = Status{Listening: true, Active: f.conns.Total()}
	}
	return out
}

// Close stops every forward.
func (m *Manager) Close() { m.Apply(nil) }

// Recheck ends connections whose visitor may no longer connect, because of a
// new ban or a change to the rules.
func (m *Manager) Recheck() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.running {
		policy := f.rule.Load().Policy
		f.liveMu.Lock()
		for c, v := range f.live {
			if reason, _ := m.guard.Check(m.guard.Again(v), policy); reason != "" {
				c.Close()
			}
		}
		f.liveMu.Unlock()
	}
}

// track notes an open connection. Call the result when it ends.
func (f *forward) track(c io.Closer, v guard.Visitor) func() {
	f.liveMu.Lock()
	defer f.liveMu.Unlock()
	f.live[c] = v
	return func() {
		f.liveMu.Lock()
		defer f.liveMu.Unlock()
		delete(f.live, c)
	}
}

func (m *Manager) start(r Rule) (*forward, error) {
	f := &forward{m: m, conns: guard.NewCounter(), live: map[io.Closer]guard.Visitor{}}
	f.rule.Store(&r)
	f.ctx, f.cancel = context.WithCancel(context.Background())
	addr := fmt.Sprintf(":%d", r.Stream.ListenPort)
	for _, n := range r.Stream.Networks() {
		if n == "tcp" {
			l, err := net.Listen("tcp", addr)
			if err != nil {
				f.stop()
				return nil, err
			}
			f.close = append(f.close, l)
			go f.serveTCP(l)
			continue
		}
		ua, _ := net.ResolveUDPAddr("udp", addr)
		c, err := net.ListenUDP("udp", ua)
		if err != nil {
			f.stop()
			return nil, err
		}
		f.close = append(f.close, c)
		go f.serveUDP(c)
	}
	return f, nil
}

func (f *forward) stop() {
	f.cancel()
	for _, c := range f.close {
		c.Close()
	}
}

func (f *forward) entry(kind string, v guard.Visitor) store.LogEntry {
	s := f.rule.Load().Stream
	return store.LogEntry{
		At: time.Now(), Kind: kind, Target: fmt.Sprintf("stream:%d", s.ID), Host: fmt.Sprintf("port %d", s.ListenPort),
		IP: v.Addr.String(), Country: v.Country, ASN: v.ASN, Network: v.Network, Action: "allowed",
	}
}

// admit applies the rules to a new connection and takes a place for it.
func (f *forward) admit(kind string, v guard.Visitor) bool {
	r := f.rule.Load()
	reason, detail := f.m.guard.Check(v, r.Policy)
	if reason == "" && r.Stream.NewPerMinute > 0 {
		limit := model.RateLimit{PerSecond: float64(r.Stream.NewPerMinute) / 60, Burst: r.Stream.NewPerMinute}
		if !f.m.guard.Allow(fmt.Sprintf("stream:%d", r.Stream.ID), v, limit) {
			reason = guard.ReasonRate
			if kind == "tcp" { // a UDP source address can be forged, so it is never held against anyone
				f.m.guard.Record(v, guard.StrikeRate)
			}
		}
	}
	if reason == "" && !f.conns.Acquire(v.Addr, r.Stream.MaxConnsPerIP, r.Stream.MaxConns) {
		reason = guard.ReasonConnections
	}
	if reason == "" {
		return true
	}
	e := f.entry(kind, v)
	e.Action, e.Reason, e.Detail = "blocked", reason, detail
	f.m.book.Add(e)
	return false
}

// ---- TCP ----

func (f *forward) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if f.ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond) // out of file handles, for example
			continue
		}
		go f.handleTCP(c.(*net.TCPConn))
	}
}

func (f *forward) handleTCP(in *net.TCPConn) {
	defer in.Close()
	src := in.RemoteAddr().(*net.TCPAddr).AddrPort()
	v := f.m.guard.Identify(src.Addr())
	if !f.admit("tcp", v) {
		in.SetLinger(0) // refuse without leaving a half-open connection behind
		return
	}
	defer f.conns.Release(v.Addr)
	s := f.rule.Load().Stream
	e := f.entry("tcp", v)
	defer func() {
		e.DurationMS = time.Since(e.At).Milliseconds()
		f.m.book.Add(e)
	}()

	conn, err := f.m.dial.DialContext(f.ctx, "tcp", model.JoinHostPort(s.TargetHost, s.TargetPort))
	if err != nil {
		e.Reason, e.Detail = guard.ReasonDown, err.Error()
		return
	}
	defer conn.Close()
	out := conn.(*net.TCPConn)
	stop := context.AfterFunc(f.ctx, func() { in.Close(); out.Close() })
	defer stop()
	defer f.track(in, v)()

	if s.ProxyProtocol {
		if _, err := out.Write(proxyHeader(src, in.LocalAddr().(*net.TCPAddr).AddrPort())); err != nil {
			return
		}
	}
	idle := time.Duration(s.IdleSeconds) * time.Second
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var sent, received int64
	var wg sync.WaitGroup
	wg.Go(func() { received = pump(out, in, idle, &last) })
	wg.Go(func() { sent = pump(in, out, idle, &last) })
	wg.Wait()
	e.Bytes = sent + received
}

// pump copies one direction. Traffic either way counts as activity, so a long
// download isn't cut off because the visitor has nothing to say.
func pump(dst, src *net.TCPConn, idle time.Duration, last *atomic.Int64) (total int64) {
	buf := make([]byte, 32<<10)
	for {
		src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
			last.Store(time.Now().UnixNano())
			dst.SetWriteDeadline(time.Now().Add(idle))
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if werr != nil {
				src.Close()
				return total
			}
		}
		if err == nil {
			continue
		}
		if errors.Is(err, os.ErrDeadlineExceeded) && time.Since(time.Unix(0, last.Load())) < idle {
			continue
		}
		if errors.Is(err, io.EOF) {
			dst.CloseWrite() // the other direction may still have data
		} else {
			dst.Close()
			src.Close()
		}
		return total
	}
}

// proxyHeader is version 1 of the PROXY protocol, which tells the app the
// visitor's real address.
func proxyHeader(src, dst netip.AddrPort) []byte {
	s, d := src.Addr().Unmap(), dst.Addr().Unmap()
	fam := "TCP4"
	if s.Is6() || d.Is6() {
		fam = "TCP6"
	}
	return fmt.Appendf(nil, "PROXY %s %s %s %d %d\r\n", fam, s, d, src.Port(), dst.Port())
}

// ---- UDP ----

type session struct {
	out   net.Conn
	last  atomic.Int64
	bytes atomic.Int64
	entry store.LogEntry
}

// serveUDP keeps one connection to the app for each visitor, so replies can be
// sent back to the right one.
func (f *forward) serveUDP(in *net.UDPConn) {
	var mu sync.Mutex
	sessions := map[netip.AddrPort]*session{}
	refused := map[netip.Addr]time.Time{}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range sessions {
			s.out.Close()
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, src, err := in.ReadFromUDPAddrPort(buf)
		if err != nil {
			if f.ctx.Err() != nil {
				return
			}
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		mu.Lock()
		s := sessions[src]
		mu.Unlock()
		if s == nil {
			// Each packet from a refused visitor would otherwise be checked
			// and logged separately.
			if t, ok := refused[src.Addr()]; ok && time.Since(t) < 5*time.Second {
				continue
			}
			v := f.m.guard.Identify(src.Addr())
			if !f.admit("udp", v) {
				if len(refused) > 10000 {
					clear(refused)
				}
				refused[src.Addr()] = time.Now()
				continue
			}
			delete(refused, src.Addr())
			st := f.rule.Load().Stream
			out, err := f.m.dial.DialContext(f.ctx, "udp", model.JoinHostPort(st.TargetHost, st.TargetPort))
			if err != nil {
				f.conns.Release(v.Addr)
				e := f.entry("udp", v)
				e.Reason, e.Detail = guard.ReasonDown, err.Error()
				f.m.book.Add(e)
				continue
			}
			s = &session{out: out, entry: f.entry("udp", v)}
			s.last.Store(time.Now().UnixNano())
			mu.Lock()
			sessions[src] = s
			mu.Unlock()
			untrack := f.track(out, v)
			go func() {
				defer untrack()
				f.replies(in, src, s, time.Duration(st.IdleSeconds)*time.Second)
				mu.Lock()
				delete(sessions, src)
				mu.Unlock()
				f.conns.Release(v.Addr)
				s.entry.Bytes = s.bytes.Load()
				s.entry.DurationMS = time.Since(s.entry.At).Milliseconds()
				f.m.book.Add(s.entry)
			}()
		}
		s.last.Store(time.Now().UnixNano())
		w, _ := s.out.Write(buf[:n])
		s.bytes.Add(int64(w))
	}
}

func (f *forward) replies(in *net.UDPConn, dst netip.AddrPort, s *session, idle time.Duration) {
	defer s.out.Close()
	buf := make([]byte, 64<<10)
	for {
		s.out.SetReadDeadline(time.Unix(0, s.last.Load()).Add(idle))
		n, err := s.out.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Since(time.Unix(0, s.last.Load())) < idle {
				continue
			}
			if errors.Is(err, syscall.ECONNREFUSED) && f.ctx.Err() == nil {
				continue // the app isn't listening yet; keep the session until it goes idle
			}
			return
		}
		s.last.Store(time.Now().UnixNano())
		s.bytes.Add(int64(n))
		in.WriteToUDPAddrPort(buf[:n], dst)
	}
}
