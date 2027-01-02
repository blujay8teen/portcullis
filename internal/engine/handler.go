package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blujay8teen/portcullis/internal/guard"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/netid"
	"github.com/blujay8teen/portcullis/internal/store"
)

type ctxKey struct{}

// request is what the engine learns about one request on its way through.
type request struct {
	site    *site
	visitor guard.Visitor
	secure  bool
	trusted bool   // came through a proxy the administrator trusts
	host    string // the site name and port, tidied up
	path    string // as it was sent, still encoded
	entry   store.LogEntry
}

func from(r *http.Request) *request {
	q, _ := r.Context().Value(ctxKey{}).(*request)
	return q
}

// recorder notes the status and size of a response. Streaming and WebSockets
// keep working because the standard library finds the original through Unwrap.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *recorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *recorder) WriteHeader(code int) {
	if w.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *recorder) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// bodyWatch drops an upload that stalls, without limiting how long a slow but
// steady one may take.
type bodyWatch struct {
	io.ReadCloser
	rc *http.ResponseController
}

const bodyIdle = 60 * time.Second

func (b *bodyWatch) Read(p []byte) (int, error) {
	b.rc.SetReadDeadline(time.Now().Add(bodyIdle))
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (b *bodyWatch) Close() error {
	b.rc.SetReadDeadline(time.Time{})
	return b.ReadCloser.Close()
}

// drain reads the rest of an upload that is about to be refused, within
// limits. Browsers don't look at the response until they finish sending, so
// hanging up early would show them a connection error instead.
func drain(w http.ResponseWriter, r *http.Request, body io.Reader) {
	if r.ProtoMajor != 1 || body == nil { // HTTP/2 can refuse one request by itself
		return
	}
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
	io.CopyN(io.Discard, body, 32<<20)
}

// clientAddr works out who sent a request. Forwarding headers count only when
// the connection comes from a proxy the administrator trusts, and are read
// from the right, because everything further left can be made up.
//
// The second result is false when a trusted proxy didn't say who the visitor
// is. The address is then the proxy's own, and must not be taken for a device
// on the home network.
func (e *Engine) clientAddr(r *http.Request) (addr netip.Addr, known bool) {
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	ip := peer.Addr().Unmap().WithZone("")
	if !e.guard.IsTrustedProxy(ip) {
		return ip, true
	}
	viaInternet := !netid.IsLocal(ip)
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := parseHop(hops[i])
		if !ok {
			return ip, false
		}
		// A proxy out on the internet has no visitors from this home network,
		// so a home address beyond one is made up.
		if viaInternet && netid.IsLocal(a) {
			return ip, false
		}
		if !e.guard.IsTrustedProxy(a) || i == 0 {
			return a, true
		}
		viaInternet = viaInternet || !netid.IsLocal(a)
	}
	return ip, false
}

// parseHop reads one X-Forwarded-For entry. Some proxies add the port.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return a, false
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone(""), true
}

// splitHost separates the site name from the port. It refuses anything that
// isn't a plain name and number, because apps put this text in the links they
// send people, such as the one in a password reset email.
func splitHost(s string) (host, port string, ok bool) {
	host = s
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host, port = s[:i], s[i+1:]
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return "", "", false
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for i := 0; i < len(host); i++ {
		if c := host[i]; c != '.' && c != '-' && c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
			return "", "", false
		}
	}
	return host, port, host != ""
}

func (e *Engine) handler(secure bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !secure && e.certs.HandleHTTPChallenge(w, r) {
			return
		}
		start := time.Now()
		raw := r.Body // before any wrapper that extends its deadline
		snap := e.snap.Load()
		ip, known := e.clientAddr(r)
		v := e.guard.Identify(ip)
		if !known {
			v = e.guard.Hidden(ip)
		}
		host, port, ok := splitHost(r.Host)
		q := &request{site: snap.find(host), visitor: v, secure: secure, host: host, path: r.URL.EscapedPath()}
		if port != "" {
			q.host += ":" + port
		}
		shown := host
		if !ok {
			shown = r.Host
		}
		peer, _ := netip.ParseAddrPort(r.RemoteAddr)
		q.trusted = e.guard.IsTrustedProxy(peer.Addr())
		q.entry = store.LogEntry{
			At: start, Kind: "http", Host: shown, Method: r.Method, Path: r.URL.Path, IP: ip.String(),
			Country: v.Country, ASN: v.ASN, Network: v.Network, UserAgent: r.UserAgent(), Action: "allowed",
		}
		rec := &recorder{ResponseWriter: w}
		defer func() {
			q.entry.Status, q.entry.Bytes = rec.status, rec.bytes
			q.entry.DurationMS = time.Since(start).Milliseconds()
			e.book.Add(q.entry)
		}()
		block := func(reason, detail string) {
			q.entry.Action, q.entry.Reason, q.entry.Detail = "blocked", reason, detail
		}
		drop := func() { panic(http.ErrAbortHandler) } // closes the connection without an answer
		strike := func(kind guard.Strike) {
			if planted(r, secure, ok) {
				e.guard.RecordPlanted(v, kind)
			} else {
				e.guard.Record(v, kind)
			}
		}

		if q.site == nil || (secure && q.site.host.TLS.Mode == "off") {
			if reason, detail := e.guard.CheckAddress(v); reason != "" {
				block(reason, detail)
				drop()
			}
			strike(guard.StrikeProbe)
			block(guard.ReasonUnknownHost, "")
			drop()
		}
		s := q.site
		q.entry.Target = s.target

		if reason, detail := e.guard.Check(v, s.policy); reason != "" {
			block(reason, detail)
			if snap.settings.BlockResponse == "drop" || reason == guard.ReasonBanned || reason == guard.ReasonBlocklist {
				drop()
			}
			errorPage(rec, http.StatusForbidden)
			return
		}
		if s.rate != nil && !e.guard.Allow(s.target, v, *s.rate) {
			block(guard.ReasonRate, "")
			strike(guard.StrikeRate)
			rec.Header().Set("Retry-After", "5")
			errorPage(rec, http.StatusTooManyRequests)
			return
		}
		if r.Method == http.MethodTrace || r.Method == http.MethodConnect || r.URL.Path == "" || (r.URL.Path[0] != '/' && r.URL.Path != "*") {
			block(guard.ReasonProbe, "")
			errorPage(rec, http.StatusMethodNotAllowed)
			return
		}
		paths, hostile := readings(r.URL.EscapedPath())
		if s.host.Security.BlockExploits && slices.ContainsFunc(paths, func(p string) bool { return isProbe(p, s.host.App) }) {
			block(guard.ReasonProbe, "")
			strike(guard.StrikeProbe)
			errorPage(rec, http.StatusNotFound)
			return
		}
		if !secure && s.host.TLS.ForceHTTPS {
			http.Redirect(rec, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		for _, p := range paths {
			if rt := s.match(p); rt != nil && (rt.action == "deny" || (rt.action == "lan_only" && v.Kind != netid.LAN)) {
				block(guard.ReasonPath, rt.path)
				errorPage(rec, http.StatusForbidden)
				return
			}
		}
		if hostile {
			block(guard.ReasonProbe, "")
			errorPage(rec, http.StatusBadRequest)
			return
		}
		proxy := s.proxy
		if rt := s.match(canonicalPath(r.URL.Path)); rt != nil && rt.proxy != nil {
			proxy = rt.proxy
		}
		if limit := int64(s.host.MaxBodyMB) << 20; limit > 0 {
			if r.ContentLength > limit {
				block(guard.ReasonBody, "")
				drain(w, r, raw)
				errorPage(rec, http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(rec, r.Body, limit)
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &bodyWatch{r.Body, http.NewResponseController(w)}
		}
		if s.filter != nil {
			upload := r.Body != nil && r.Body != http.NoBody
			if upload {
				limit := maxInspections
				if v.Exempt() {
					limit = 0
				}
				if !e.inspecting.Acquire(ip, limit, 0) {
					block(guard.ReasonRate, "")
					strike(guard.StrikeRate)
					rec.Header().Set("Retry-After", "5")
					errorPage(rec, http.StatusTooManyRequests)
					return
				}
			}
			res, err := s.filter.Inspect(r, ip, int(peer.Port()))
			if upload {
				e.inspecting.Release(ip)
			}
			if err != nil {
				// The body couldn't be read or parsed, so it can't be passed on whole.
				var tooBig *http.MaxBytesError
				code := http.StatusBadRequest
				if errors.As(err, &tooBig) {
					code = http.StatusRequestEntityTooLarge
				}
				block(guard.ReasonBody, "")
				errorPage(rec, code)
				return
			}
			if res.Hit {
				d, _ := json.Marshal(res.Matches)
				block(guard.ReasonWAF, string(d))
				if !res.Blocked {
					q.entry.Action = "flagged"
				} else {
					strike(guard.StrikeWAF)
					drain(w, r, raw)
					errorPage(rec, http.StatusForbidden)
					return
				}
			}
		}
		ctx, cancel := context.WithCancel(context.WithValue(r.Context(), ctxKey{}, q))
		defer cancel()
		defer e.track(q, cancel)()
		proxy.ServeHTTP(rec, r.WithContext(ctx))
	})
}

// maxInspections is how many uploads from one visitor the attack filter works
// on at once. Inspecting a large one takes about a second of processor time.
const maxInspections = 16

// planted reports whether a request may have been sent by a page on another
// website that the visitor happened to open, rather than by choice. Such a page
// could otherwise get somebody banned. Browsers don't say where a plain http
// request came from, so any that names a site might be one.
func planted(r *http.Request, secure, named bool) bool {
	if !secure {
		host, _, _ := splitHost(r.Host)
		_, err := netip.ParseAddr(host)
		return named && err != nil
	}
	return r.Header.Get("Sec-Fetch-Site") == "cross-site"
}

func (e *Engine) reverseProxy(s *site, up model.Upstream) *httputil.ReverseProxy {
	target := up.URL()
	tr := e.strict
	if up.Scheme == "https" && !up.VerifyTLS {
		tr = e.loose
	}
	return &httputil.ReverseProxy{
		Transport: tr,
		ErrorLog:  nil,
		Rewrite: func(pr *httputil.ProxyRequest) {
			q := from(pr.In)
			pr.SetURL(target)
			pr.Out.Host = q.host
			h := pr.Out.Header
			stripSpoofed(h, q.trusted)
			ip := q.visitor.Addr.String()
			h.Set("X-Forwarded-For", ip)
			h.Set("X-Real-Ip", ip)
			h.Set("X-Forwarded-Host", q.host)
			h.Set("X-Forwarded-Proto", map[bool]string{true: "https", false: "http"}[q.secure])
			setHeaders(h, s.host.RequestHeaders)
		},
		ModifyResponse: func(res *http.Response) error {
			q := from(res.Request)
			e.watchLogin(q, res)
			decorate(res.Header, s.host, q.secure)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			q := from(r)
			var tooBig *http.MaxBytesError
			switch {
			case errors.As(err, &tooBig):
				q.entry.Action, q.entry.Reason = "blocked", guard.ReasonBody
				errorPage(w, http.StatusRequestEntityTooLarge)
			case errors.Is(err, context.Canceled):
				w.WriteHeader(499) // the visitor went away
			default:
				q.entry.Reason, q.entry.Detail = guard.ReasonDown, err.Error()
				e.log.Debug("app did not answer", "host", s.host.Name, "err", err)
				errorPage(w, http.StatusBadGateway)
			}
		},
	}
}

func setHeaders(h http.Header, list []model.Header) {
	for _, x := range list {
		if x.Value == "" {
			h.Del(x.Name)
		} else {
			h.Set(x.Name, x.Value)
		}
	}
}

// watchLogin notices failed sign-ins, which apps report with 401 or 403.
func (e *Engine) watchLogin(q *request, res *http.Response) {
	s := q.site
	if !s.host.Security.LoginGuard || (res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden) {
		return
	}
	// A browser's first request to a password-protected page is always
	// refused, so only requests that carried a password count.
	attempt := q.entry.Method == http.MethodPost || strings.HasPrefix(strings.ToLower(res.Request.Header.Get("Authorization")), "basic ")
	if len(s.login) > 0 {
		paths, _ := readings(q.path)
		attempt = attempt && slices.ContainsFunc(paths, func(p string) bool {
			return slices.ContainsFunc(s.login, func(l string) bool { return under(p, l) })
		})
	}
	if !attempt {
		return
	}
	q.entry.Action, q.entry.Reason = "flagged", guard.ReasonLogin
	e.guard.Record(q.visitor, guard.StrikeLogin)
}

// decorate adds protective headers the app didn't set itself, and removes
// ones that reveal what software it runs.
func decorate(h http.Header, host model.Host, secure bool) {
	h.Del("Alt-Svc") // would send browsers to a port that isn't ours
	if host.Security.SecurityHeaders {
		for _, k := range []string{"Server", "X-Powered-By", "X-Aspnet-Version", "X-Aspnetmvc-Version"} {
			h.Del(k)
		}
		for k, v := range map[string]string{
			"X-Content-Type-Options":     "nosniff",
			"Referrer-Policy":            "strict-origin-when-cross-origin",
			"X-Frame-Options":            "SAMEORIGIN",
			"Permissions-Policy":         "browsing-topics=()",
			"Cross-Origin-Opener-Policy": "same-origin-allow-popups",
		} {
			if h.Get(k) != "" {
				continue
			}
			if k == "X-Frame-Options" && strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors") {
				continue
			}
			h.Set(k, v)
		}
	}
	if secure && host.TLS.HSTS {
		v := "max-age=31536000"
		if host.TLS.HSTSSubdomains {
			v += "; includeSubDomains"
		}
		h.Set("Strict-Transport-Security", v)
	}
	setHeaders(h, host.ResponseHeaders)
}

var pageText = map[int][2]string{
	http.StatusForbidden:             {"Access denied", "This request isn't allowed."},
	http.StatusNotFound:              {"Not found", "There is nothing at this address."},
	http.StatusBadRequest:            {"Bad request", "The request couldn't be read."},
	http.StatusMethodNotAllowed:      {"Not allowed", "This kind of request isn't allowed."},
	http.StatusTooManyRequests:       {"Too many requests", "Wait a few seconds, then try again."},
	http.StatusRequestEntityTooLarge: {"File too large", "The upload is larger than this site accepts."},
	http.StatusBadGateway:            {"The app isn't responding", "It may be starting up. Try again in a minute."},
}

// errorPage sends a small page that says nothing about what is behind it.
func errorPage(w http.ResponseWriter, code int) {
	t := pageText[code]
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.WriteHeader(code)
	io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>`+t[0]+`</title>`+
		`<style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;display:grid;place-content:center;min-height:90vh;margin:0;padding:24px;text-align:center}h1{font-size:22px;margin:0 0 4px}p{margin:0;opacity:.7}</style>`+
		`<h1>`+t[0]+`</h1><p>`+t[1]+`</p><p><small>`+strconv.Itoa(code)+`</small></p></html>`)
}
