package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"path"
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
func (e *Engine) clientAddr(r *http.Request) netip.Addr {
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	ip := peer.Addr().Unmap().WithZone("")
	if !e.guard.IsTrustedProxy(ip) {
		return ip
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return ip
		}
		if a = a.Unmap().WithZone(""); !e.guard.IsTrustedProxy(a) {
			return a
		}
	}
	return ip
}

func hostName(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// canonicalPath undoes the tricks used to slip past path rules: doubled
// slashes, dot segments, backslashes, parameters and upper case.
func canonicalPath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.Contains(p, ";") {
		segs := strings.Split(p, "/")
		for i, s := range segs {
			segs[i], _, _ = strings.Cut(s, ";")
		}
		p = strings.Join(segs, "/")
	}
	return strings.ToLower(path.Clean("/" + p))
}

// under reports whether p is prefix or inside it, comparing whole segments.
func under(p, prefix string) bool {
	return prefix == "/" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// Paths no app behind this proxy should ever be asked for. Requests for them
// come from scanners looking for leaked files or well-known holes.
var probePrefixes = []string{
	"/.env", "/.git", "/.svn", "/.hg", "/.aws", "/.ssh", "/.docker", "/.kube", "/.vscode", "/.idea", "/.ds_store", "/.htpasswd", "/.htaccess", "/.bash_history", "/.npmrc",
	"/cgi-bin", "/boaform", "/hnap1", "/goform", "/setup.cgi", "/phpmyadmin", "/pma", "/myadmin", "/vendor/phpunit", "/_ignition",
	"/solr/admin", "/actuator/env", "/actuator/heapdump", "/autodiscover/autodiscover.xml", "/owa/auth", "/ecp", "/geoserver", "/server-status",
	"/telescope/requests", "/eval-stdin.php", "/shell.php", "/config.php.bak", "/id_rsa", "/dump.sql", "/backup.sql",
}

var wordpressPrefixes = []string{"/wp-login.php", "/wp-admin", "/wp-content", "/wp-includes", "/wp-config.php", "/xmlrpc.php"}

func isProbe(p, app string) bool {
	for _, x := range probePrefixes {
		if under(p, x) || (strings.HasPrefix(x, "/.") && strings.HasPrefix(p, x+".")) {
			return true
		}
	}
	if app != "wordpress" {
		for _, x := range wordpressPrefixes {
			if under(p, x) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) handler(secure bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !secure && e.certs.HandleHTTPChallenge(w, r) {
			return
		}
		start := time.Now()
		raw := r.Body // before any wrapper that extends its deadline
		snap := e.snap.Load()
		ip := e.clientAddr(r)
		host := hostName(r.Host)
		q := &request{site: snap.find(host), visitor: e.guard.Identify(ip), secure: secure}
		v := q.visitor
		q.entry = store.LogEntry{
			At: start, Kind: "http", Host: host, Method: r.Method, Path: r.URL.Path, IP: ip.String(),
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

		if q.site == nil || (secure && q.site.host.TLS.Mode == "off") {
			if reason, detail := e.guard.CheckAddress(v); reason != "" {
				block(reason, detail)
				drop()
			}
			e.guard.Record(v, guard.StrikeProbe)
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
			e.guard.Record(v, guard.StrikeRate)
			rec.Header().Set("Retry-After", "5")
			errorPage(rec, http.StatusTooManyRequests)
			return
		}
		if r.Method == http.MethodTrace || r.Method == http.MethodConnect || r.URL.Path == "" || (r.URL.Path[0] != '/' && r.URL.Path != "*") {
			block(guard.ReasonProbe, "")
			errorPage(rec, http.StatusMethodNotAllowed)
			return
		}
		canon := canonicalPath(r.URL.Path)
		if s.host.Security.BlockExploits && isProbe(canon, s.host.App) {
			block(guard.ReasonProbe, "")
			e.guard.Record(v, guard.StrikeProbe)
			errorPage(rec, http.StatusNotFound)
			return
		}
		if !secure && s.host.TLS.ForceHTTPS {
			http.Redirect(rec, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		proxy := s.proxy
		for _, rt := range s.routes {
			if !under(canon, rt.path) {
				continue
			}
			if rt.action == "deny" || (rt.action == "lan_only" && v.Kind != netid.LAN) {
				block(guard.ReasonPath, rt.path)
				errorPage(rec, http.StatusForbidden)
				return
			}
			if rt.proxy != nil {
				proxy = rt.proxy
			}
			break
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
			peer, _ := netip.ParseAddrPort(r.RemoteAddr)
			res, err := s.filter.Inspect(r, ip, int(peer.Port()))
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
					e.guard.Record(v, guard.StrikeWAF)
					drain(w, r, raw)
					errorPage(rec, http.StatusForbidden)
					return
				}
			}
		}
		proxy.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), ctxKey{}, q)))
	})
}

// Headers a visitor could use to pretend to be someone else, or to make an app
// answer for a different path than the one that was checked.
var spoofable = []string{"X-Real-Ip", "X-Client-Ip", "X-Cluster-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "Fastly-Client-Ip",
	"X-Original-Url", "X-Rewrite-Url", "X-Original-Forwarded-For", "X-Forwarded", "X-Forwarded-Port", "X-Forwarded-Server", "X-Forwarded-Prefix", "X-Forwarded-Ssl", "Proxy"}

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
			pr.Out.Host = pr.In.Host
			h := pr.Out.Header
			for _, k := range spoofable {
				h.Del(k)
			}
			ip := q.visitor.Addr.String()
			h.Set("X-Forwarded-For", ip)
			h.Set("X-Real-Ip", ip)
			h.Set("X-Forwarded-Host", pr.In.Host)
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
		canon, hit := canonicalPath(q.entry.Path), false
		for _, p := range s.login {
			hit = hit || under(canon, p)
		}
		attempt = attempt && hit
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
