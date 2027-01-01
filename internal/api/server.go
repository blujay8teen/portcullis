// Package api serves the administration interface and the JSON API behind it.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blujay8teen/portcullis/internal/alert"
	"github.com/blujay8teen/portcullis/internal/auth"
	"github.com/blujay8teen/portcullis/internal/core"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/netid"
	"github.com/blujay8teen/portcullis/internal/store"
)

const (
	sessionIdle = 24 * time.Hour
	sessionMax  = 7 * 24 * time.Hour
	maxFails    = 5
	failWindow  = 15 * time.Minute
)

// Options configure who may reach the interface.
type Options struct {
	Allow      []netip.Prefix // networks allowed besides the home network
	SetupToken string         // required to create the account
	TLS        bool
	Web        fs.FS
}

// Server handles the administration interface.
type Server struct {
	app *core.App
	opt Options
	log *slog.Logger

	loginMu  sync.Mutex
	fails    map[netip.Prefix][]time.Time
	hashing  chan struct{} // password hashing uses 64 MB, so only a few run at once
	fakeHash string
	setupMu  sync.Mutex
	writeMu  sync.Mutex // configuration changes happen one at a time
	hidden   sync.Once  // warns once about connections that hide their address
}

// New builds the handler for the administration port.
func New(app *core.App, opt Options, log *slog.Logger) http.Handler {
	s := &Server{app: app, opt: opt, log: log, fails: map[netip.Prefix][]time.Time{}, hashing: make(chan struct{}, 2), fakeHash: auth.Hash("a password nobody has")}
	mux := http.NewServeMux()
	open := func(p string, h func(http.ResponseWriter, *http.Request) error) { mux.Handle(p, s.wrap(h)) }
	open("GET /api/status", s.status)
	open("POST /api/setup", s.setup)
	open("POST /api/login", s.login)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })

	private := func(p string, h func(http.ResponseWriter, *http.Request) error) { mux.Handle(p, s.private(s.wrap(h))) }
	s.routes(private)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, http.StatusNotFound, "Not found", "") })
	mux.Handle("/", s.static())

	cross := http.NewCrossOriginProtection() // refuses changes sent by other websites
	cross.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "This request came from another website", "")
	}))
	return s.gate(cross.Handler(mux))
}

// permitted reports whether an address may use the interface. One that hides
// the real visitor, such as Docker's own, is refused: over IPv6 it can be
// standing in for anyone on the internet.
func (s *Server) permitted(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if s.app.Guard.Identify(a).Kind == netid.LAN {
		return true
	}
	for _, p := range s.opt.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func remote(r *http.Request) netip.Addr {
	ap, _ := netip.ParseAddrPort(r.RemoteAddr)
	return ap.Addr().Unmap().WithZone("")
}

// gate keeps the interface on the home network. If it has been published
// through a proxy, the forwarding header gives the visitor's real address
// away, and every address in it must be allowed too.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := s.permitted(remote(r))
		for _, h := range r.Header.Values("X-Forwarded-For") {
			for _, x := range strings.Split(h, ",") {
				a, err := netip.ParseAddr(strings.TrimSpace(x))
				ok = ok && err == nil && s.permitted(a)
			}
		}
		if !ok {
			msg := "This page is only available from the home network."
			if a := remote(r); s.app.Guard.Identify(a).Kind == netid.Gateway {
				msg += fmt.Sprintf("\n\nYour connection arrived as %s, which is Docker or your router rather than your own device, so Portcullis can't tell whether you are at home."+
					"\nOpen this page using the server's IPv4 address, such as https://192.168.1.10:2181, instead of its name."+
					"\nIf that doesn't help, add %s to \"Extra admin networks\" (ADMIN_ALLOW) in the container's settings. Only do so if your router doesn't let the internet reach this port.", a, a)
				s.hidden.Do(func() {
					s.log.Warn("admin page refused a connection whose real address is hidden; open it by the server's IPv4 address, or add this one to ADMIN_ALLOW", "address", a)
				})
			}
			http.Error(w, msg, http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) static() http.Handler {
	files := http.FileServerFS(s.opt.Web)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			files.ServeHTTP(w, r)
			return
		}
		if fi, err := fs.Stat(s.opt.Web, name); name != "" && err == nil && !fi.IsDir() {
			files.ServeHTTP(w, r)
			return
		}
		// Any other address is a page inside the interface.
		w.Header().Set("Cache-Control", "no-cache")
		b, err := fs.ReadFile(s.opt.Web, "index.html")
		if err != nil {
			http.Error(w, "The interface wasn't included in this build.", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(b)
	})
}

// ---- requests and responses ----

type httpError struct {
	code  int
	msg   string
	field string
}

func (e *httpError) Error() string { return e.msg }

func fail(code int, msg string) error { return &httpError{code: code, msg: msg} }

func failField(field, msg string) error {
	return &httpError{code: http.StatusUnprocessableEntity, msg: msg, field: field}
}

func writeJSON(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	return json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg, field string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg, "field": field})
}

func (s *Server) wrap(h func(http.ResponseWriter, *http.Request) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		err := h(w, r)
		if err == nil {
			return
		}
		var he *httpError
		var fe *model.FieldError
		switch {
		case errors.As(err, &he):
			writeError(w, he.code, he.msg, he.field)
		case errors.As(err, &fe):
			writeError(w, http.StatusUnprocessableEntity, fe.Message, fe.Field)
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "This item no longer exists. Reload the page", "")
		default:
			s.log.Error("request failed", "path", r.URL.Path, "err", err)
			writeError(w, http.StatusInternalServerError, "Something went wrong. The container log has the details", "")
		}
	})
}

func decode(r *http.Request, v any) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return fail(http.StatusUnsupportedMediaType, "Send JSON")
	}
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			return fail(http.StatusRequestEntityTooLarge, "The request is too large")
		}
		return fail(http.StatusBadRequest, "The request couldn't be read")
	}
	return nil
}

func idOf(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, store.ErrNotFound
	}
	return id, nil
}

// ---- account ----

type account struct {
	Username     string   `json:"username"`
	PasswordHash string   `json:"password_hash"`
	TOTPSecret   string   `json:"totp_secret"` // encrypted
	TOTPEnabled  bool     `json:"totp_enabled"`
	TOTPStep     int64    `json:"totp_step"`
	Recovery     []string `json:"recovery"`
}

func (s *Server) account() (*account, error) {
	raw, err := s.app.Store.Get("account")
	if err != nil || raw == "" {
		return nil, err
	}
	var a account
	return &a, json.Unmarshal([]byte(raw), &a)
}

func (s *Server) saveAccount(a *account) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return s.app.Store.Set("account", string(b))
}

func (s *Server) cookieName() string {
	if s.opt.TLS {
		return "__Host-portcullis"
	}
	return "portcullis"
}

type sessionKey struct{}

func (s *Server) session(r *http.Request) (store.Session, bool) {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return store.Session{}, false
	}
	v, err := s.app.Store.FindSession(auth.HashToken(c.Value))
	now := time.Now()
	if err != nil || now.After(v.ExpiresAt) || now.Sub(v.LastSeen) > sessionIdle {
		return store.Session{}, false
	}
	if now.Sub(v.LastSeen) > time.Minute {
		s.app.Store.TouchSession(v.TokenHash, now)
	}
	return v, true
}

func (s *Server) private(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := s.session(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "Sign in to continue", "")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, v)))
	})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request) error {
	token, hash := auth.Token()
	now := time.Now()
	ua := r.UserAgent()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	s.app.Store.PruneSessions(now, sessionIdle)
	if err := s.app.Store.AddSession(store.Session{TokenHash: hash, CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(sessionMax), IP: remote(r).String(), UserAgent: ua}); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: token, Path: "/", MaxAge: int(sessionMax.Seconds()), HttpOnly: true, Secure: s.opt.TLS, SameSite: http.SameSiteStrictMode})
	return nil
}

func (s *Server) audit(r *http.Request, action, target, detail string) {
	actor := ""
	if a, err := s.account(); err == nil && a != nil {
		actor = a.Username
	}
	if err := s.app.Store.AddAudit(store.AuditEntry{At: time.Now(), Actor: actor, IP: remote(r).String(), Action: action, Target: target, Detail: detail}); err != nil {
		s.log.Error("write audit entry", "err", err)
	}
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) error {
	a, err := s.account()
	if err != nil {
		return err
	}
	_, in := s.session(r)
	return writeJSON(w, map[string]any{"setup_needed": a == nil, "signed_in": in && a != nil})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Token, Username, Password string }
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.throttled(r); err != nil {
		return err
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if a, err := s.account(); err != nil {
		return err
	} else if a != nil {
		return fail(http.StatusConflict, "An account already exists. Sign in instead")
	}
	if s.opt.SetupToken == "" || auth.HashToken(strings.ToLower(strings.TrimSpace(in.Token))) != auth.HashToken(s.opt.SetupToken) {
		s.failed(r)
		return failField("token", "That setup code isn't right. Copy it from the container's log")
	}
	in.Username = strings.TrimSpace(in.Username)
	if in.Username == "" || len(in.Username) > 64 {
		return failField("username", "Enter a username of up to 64 characters")
	}
	if err := auth.CheckPassword(in.Password, in.Username); err != nil {
		return failField("password", err.Error())
	}
	if err := s.saveAccount(&account{Username: in.Username, PasswordHash: s.hash(in.Password)}); err != nil {
		return err
	}
	s.audit(r, "setup", "Account", "Created the administrator account")
	if err := s.startSession(w, r); err != nil {
		return err
	}
	return writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) hash(pw string) string {
	s.hashing <- struct{}{}
	defer func() { <-s.hashing }()
	return auth.Hash(pw)
}

func (s *Server) verify(pw, hash string) bool {
	s.hashing <- struct{}{}
	defer func() { <-s.hashing }()
	return len(pw) <= 1024 && auth.Verify(pw, hash)
}

func loginKey(r *http.Request) netip.Prefix {
	a := remote(r)
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked()
	}
	return netip.PrefixFrom(a, a.BitLen())
}

func (s *Server) throttled(r *http.Request) error {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	cut := time.Now().Add(-failWindow)
	for k, ts := range s.fails {
		if ts[len(ts)-1].Before(cut) {
			delete(s.fails, k)
		}
	}
	n := 0
	for _, t := range s.fails[loginKey(r)] {
		if t.After(cut) {
			n++
		}
	}
	if n >= maxFails {
		return fail(http.StatusTooManyRequests, "Too many attempts. Wait 15 minutes, then try again")
	}
	return nil
}

func (s *Server) failed(r *http.Request) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	k := loginKey(r)
	s.fails[k] = append(s.fails[k], time.Now())
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Username, Password, Code string }
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.throttled(r); err != nil {
		return err
	}
	// One at a time, so parallel guesses can't slip past the attempt limit or
	// use the same one-time code twice.
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if err := s.throttled(r); err != nil {
		return err
	}
	a, err := s.account()
	if err != nil {
		return err
	}
	ip := remote(r).String()
	hash := s.fakeHash // spend the same time on a wrong username
	match := a != nil && strings.EqualFold(strings.TrimSpace(in.Username), a.Username)
	if match {
		hash = a.PasswordHash
	}
	if ok := s.verify(in.Password, hash); !ok || !match {
		s.failed(r)
		s.log.Warn("failed sign-in", "address", ip)
		s.audit(r, "login_failed", "Account", "Wrong username or password")
		s.app.Alerts.Send(alert.Alert{Event: "login_failed", Severity: alert.Warning, Title: "Failed sign-in to Portcullis", Message: "From " + ip + "."})
		return fail(http.StatusUnauthorized, "Wrong username or password")
	}
	if a.TOTPEnabled {
		if strings.TrimSpace(in.Code) == "" {
			return writeJSON(w, map[string]bool{"code_needed": true})
		}
		if err := s.useCode(a, in.Code); err != nil {
			s.failed(r)
			s.audit(r, "login_failed", "Account", "Wrong code")
			s.app.Alerts.Send(alert.Alert{Event: "login_failed", Severity: alert.Problem, Title: "Failed sign-in to Portcullis", Message: "From " + ip + ". The password was right but the code was wrong."})
			return err
		}
	}
	s.loginMu.Lock()
	delete(s.fails, loginKey(r))
	s.loginMu.Unlock()
	if err := s.startSession(w, r); err != nil {
		return err
	}
	s.audit(r, "login", "Account", "Signed in")
	s.app.Alerts.Send(alert.Alert{Event: "login", Severity: alert.Info, Title: "Sign-in to Portcullis", Message: "From " + ip + "."})
	return writeJSON(w, map[string]bool{"ok": true})
}

// useCode checks a one-time or recovery code and marks it as used.
func (s *Server) useCode(a *account, code string) error {
	secret, err := s.app.Store.Unseal(a.TOTPSecret)
	if err != nil {
		return err
	}
	if step, ok := auth.CheckTOTP(secret, code, time.Now(), a.TOTPStep); ok {
		a.TOTPStep = step
		return s.saveAccount(a)
	}
	if left, ok := auth.UseRecoveryCode(a.Recovery, code); ok {
		a.Recovery = left
		return s.saveAccount(a)
	}
	return failField("code", "That code isn't right. Codes change every 30 seconds")
}

// ---- listener ----

// SplitTLS accepts HTTPS and plain HTTP on one port. Plain requests are
// answered with a redirect, so typing the address without https:// works.
func SplitTLS(l net.Listener) (secure, plain net.Listener) {
	a, b := &chanListener{l, make(chan net.Conn), make(chan struct{}), sync.Once{}}, &chanListener{l, make(chan net.Conn), make(chan struct{}), sync.Once{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					a.Close()
					b.Close()
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go func() {
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				var first [1]byte
				if _, err := io.ReadFull(c, first[:]); err != nil {
					c.Close()
					return
				}
				c.SetReadDeadline(time.Time{})
				dst := b
				if first[0] == 0x16 { // a TLS handshake record
					dst = a
				}
				select {
				case dst.ch <- &peekedConn{Conn: c, first: first[:]}:
				case <-dst.done:
					c.Close()
				}
			}()
		}
	}()
	return a, b
}

type chanListener struct {
	net.Listener
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done); l.Listener.Close() })
	return nil
}

type peekedConn struct {
	net.Conn
	first []byte
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if len(c.first) > 0 && len(p) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
