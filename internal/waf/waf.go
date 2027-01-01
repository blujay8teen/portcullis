// Package waf inspects requests for common attacks using the OWASP Core Rule
// Set. Only requests are examined, never responses, so streaming is unaffected.
package waf

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/blujay8teen/portcullis/internal/model"
)

// BodyLimit is how much of a request body is inspected. The rest of a file is
// passed on without being held in memory. A form that is larger is refused,
// because an attack could be hidden behind the part that was looked at.
const BodyLimit = 128 << 10

// RuleTooLarge is the rule number reported for such a form. The Core Rule Set
// has no rule for it, so this is one of our own.
const RuleTooLarge = 200900

// bodyRules catch requests written so that the filter and the app would read
// them differently. They come from Coraza's recommended settings and aren't
// part of the Core Rule Set. They only make a note here; Inspect decides.
const bodyRules = `
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200004,phase:2,pass,t:none,log,msg:'More values than can be inspected'"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,pass,t:none,log,msg:'The form is malformed, so it can\'t be inspected'"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,pass,t:none,log,msg:'The upload is malformed in a way that can hide an attack'"
SecRule MULTIPART_FILENAME_CHARSET "!@rx ^(?:utf-8|iso-8859-1|us-ascii)$" "id:200007,phase:2,pass,t:none,t:lowercase,log,msg:'The uploaded file name uses an unusual character set'"
SecRule MULTIPART_PART_HEADERS "@rx (?i)\bname\s*=\s*\x22(?:[^\x22\x5c]|\x5c.)*?\x5c?\bfilename\*?\s*=" "id:200016,phase:2,pass,t:none,log,msg:'A file name is hidden inside a form field'"
`

// Of those, the ones that a file cut short at BodyLimit sets off by itself.
var cutShort = map[int]bool{200002: true, 200003: true}

// Rules that report the final score rather than a specific attack.
var scoringRules = map[int]bool{949110: true, 949111: true, 980170: true}

// Options select how strict a filter is.
type Options struct {
	Block      bool
	Paranoia   int
	Threshold  int
	Exclusions []int
}

func (o Options) key() string {
	return fmt.Sprintf("%t/%d/%d/%v", o.Block, o.Paranoia, o.Threshold, o.Exclusions)
}

// Match is one rule that fired.
type Match struct {
	ID      int    `json:"id"`
	Message string `json:"message"`
	Where   string `json:"where"` // which part of the request matched, never its content
}

// Result is the outcome of inspecting one request.
type Result struct {
	Hit     bool // the score reached the threshold
	Blocked bool
	Matches []Match
}

// Filter is a compiled rule set.
type Filter struct {
	waf   coraza.WAF
	block bool
	large bool          // refuse forms too large to inspect
	slots chan struct{} // limits how many uploads are inspected at once
}

// Cache shares compiled filters, which are slow to build and use memory.
type Cache struct {
	mu      sync.Mutex
	filters map[string]*Filter
	slots   chan struct{}
}

// NewCache returns an empty cache.
//
// Inspecting a large upload takes about a second of processor time, so only
// half the processors work on them at once. The rest stay free for everyone
// else, whatever is being thrown at the filter.
func NewCache() *Cache {
	return &Cache{filters: map[string]*Filter{}, slots: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))}
}

// Get returns a filter for the options, building it when needed.
func (c *Cache) Get(o Options) (*Filter, error) {
	o.Exclusions = slices.Clone(o.Exclusions)
	slices.Sort(o.Exclusions)
	c.mu.Lock()
	defer c.mu.Unlock()
	if f := c.filters[o.key()]; f != nil {
		return f, nil
	}
	f, err := build(o)
	if err == nil {
		f.slots = c.slots
		c.filters[o.key()] = f
	}
	return f, err
}

// Retain drops filters no longer in use.
func (c *Cache) Retain(used map[*Filter]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, f := range c.filters {
		if !used[f] {
			delete(c.filters, k)
		}
	}
}

func build(o Options) (*Filter, error) {
	engine := "DetectionOnly"
	if o.Block {
		engine = "On"
	}
	var ex strings.Builder
	for _, id := range o.Exclusions {
		fmt.Fprintf(&ex, "SecRuleRemoveById %d\n", id)
	}
	directives := fmt.Sprintf(`
SecRuleEngine %s
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecArgumentsLimit 4000
SecRequestBodyLimitAction ProcessPartial
SecAuditEngine Off
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*(?:application/(?:[a-z0-9.+-]+\+)?|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*application/(?:[a-z0-9.+-]+\+)?json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=1000"
SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE| |PROPFIND| |PROPPATCH| |MKCOL| |COPY| |MOVE| |LOCK| |UNLOCK| |REPORT| |SEARCH| |CHECKOUT| |MERGE|'"
SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/x-ndjson| |application/octet-stream| |application/grpc| |text/plain| |text/calendar| |text/vcard| |application/offset+octet-stream|'"
SecAction "id:900990,phase:1,pass,t:none,nolog,setvar:tx.crs_setup_version=4320"
Include @owasp_crs/*.conf
%s
%s`, engine, o.Paranoia, o.Paranoia, o.Threshold, bodyRules, ex.String())

	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithRequestBodyLimit(BodyLimit).
		WithRequestBodyInMemoryLimit(BodyLimit).
		WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("load attack filter rules: %w", err)
	}
	return &Filter{waf: w, block: o.Block, large: !slices.Contains(o.Exclusions, RuleTooLarge)}, nil
}

type bodyReader struct {
	io.Reader
	io.Closer
}

// Inspect examines a request. The request can still be forwarded afterwards:
// its body is put back together from the part that was read and the rest.
func (f *Filter) Inspect(r *http.Request, client netip.Addr, clientPort int) (Result, error) {
	tx := f.waf.NewTransaction()
	defer tx.Close()
	defer tx.ProcessLogging()

	tx.ProcessConnection(client.String(), clientPort, "", 0)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)
	tx.SetServerName(r.Host)
	if r.ContentLength >= 0 && r.Header.Get("Content-Length") == "" {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	if len(r.TransferEncoding) > 0 {
		tx.AddRequestHeader("Transfer-Encoding", r.TransferEncoding[0])
	}

	cut := false // the body is longer than the part inspected
	it := tx.ProcessRequestHeaders()
	if it == nil && !tx.IsRuleEngineOff() {
		if r.Body != nil && r.Body != http.NoBody { // a WebSocket request has no body
			orig := r.Body
			head, err := io.ReadAll(io.LimitReader(orig, BodyLimit+1))
			r.Body = bodyReader{io.MultiReader(strings.NewReader(string(head)), orig), orig}
			if err != nil {
				return Result{}, err
			}
			if cut = len(head) > BodyLimit; cut {
				head = head[:BodyLimit]
			}
			if len(head) > smallBody {
				select {
				case f.slots <- struct{}{}:
					defer func() { <-f.slots }()
				case <-r.Context().Done():
					return Result{}, r.Context().Err()
				}
			}
			if it, _, err = tx.WriteRequestBody(head); err != nil {
				return Result{}, err
			}
		}
		if it == nil {
			var err error
			if it, err = tx.ProcessRequestBody(); err != nil {
				return Result{}, err
			}
		}
	}

	res := Result{Blocked: f.block && it != nil, Hit: it != nil}
	evasive := false // one of our own rules fired
	if cut && f.large && isForm(r) {
		evasive = true
		res.Matches = append(res.Matches, Match{ID: RuleTooLarge, Message: "The form is too large to inspect in full", Where: "REQUEST_BODY"})
	}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if scoringRules[id] {
			res.Hit = true
			continue
		}
		if id >= 200000 && id < 201000 && m.Message() != "" && !(cut && cutShort[id]) {
			evasive = true
			res.Matches = append(res.Matches, Match{ID: id, Message: m.Message(), Where: where(m)})
			continue
		}
		if id < 910000 || m.Message() == "" || len(res.Matches) >= 10 { // lower numbers are set-up steps
			continue
		}
		res.Matches = append(res.Matches, Match{ID: id, Message: m.Message(), Where: where(m)})
	}
	if evasive {
		res.Hit, res.Blocked = true, f.block
	}
	return res, nil
}

// smallBody is the size up to which a body is quick to inspect.
const smallBody = 8 << 10

// isForm reports whether a body holds values an app will read, rather than a
// file it will store. Files are often large, and forms hardly ever are.
func isForm(r *http.Request) bool {
	t, _, _ := strings.Cut(strings.ToLower(r.Header.Get("Content-Type")), ";")
	t = strings.TrimSpace(t)
	return t == "" || t == "application/x-www-form-urlencoded" || strings.HasSuffix(t, "json") || strings.HasSuffix(t, "xml") || (t == "text/plain" && r.Method == http.MethodPost)
}

func where(m types.MatchedRule) string {
	for _, d := range m.MatchedDatas() {
		name := d.Variable().Name()
		if name == "TX" || name == "UNKNOWN" {
			continue
		}
		if k := d.Key(); k != "" && len(k) <= 60 {
			return name + ":" + k
		}
		return name
	}
	return ""
}

// ModeOptions turns a mode and the global settings into filter options. The
// second result is false when the filter is off.
func ModeOptions(mode string, s model.Settings, exclusions []int) (Options, bool) {
	if mode == model.Inherit || mode == "" {
		mode = s.WAFMode
	}
	if mode == model.WAFOff {
		return Options{}, false
	}
	return Options{Block: mode == model.WAFBlock, Paranoia: s.WAFParanoia, Threshold: s.WAFThreshold, Exclusions: exclusions}, true
}
