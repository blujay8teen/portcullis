// Package waf inspects requests for common attacks using the OWASP Core Rule
// Set. Only requests are examined, never responses, so streaming is unaffected.
package waf

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/blujay8teen/portcullis/internal/model"
)

// BodyLimit is how much of a request body is inspected. Anything beyond it is
// passed on without being held in memory.
const BodyLimit = 128 << 10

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
}

// Cache shares compiled filters, which are slow to build and use memory.
type Cache struct {
	mu      sync.Mutex
	filters map[string]*Filter
}

// NewCache returns an empty cache.
func NewCache() *Cache { return &Cache{filters: map[string]*Filter{}} }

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
SecRequestBodyLimitAction ProcessPartial
SecAuditEngine Off
SecRule REQUEST_HEADERS:Content-Type "^application/(?:[a-z0-9.+-]+\+)?xml|^text/xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/(?:[a-z0-9.+-]+\+)?json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=1000"
SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE| |PROPFIND| |PROPPATCH| |MKCOL| |COPY| |MOVE| |LOCK| |UNLOCK| |REPORT| |SEARCH| |CHECKOUT| |MERGE|'"
SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/x-ndjson| |application/octet-stream| |application/grpc| |text/plain| |text/calendar| |text/vcard| |application/offset+octet-stream|'"
SecAction "id:900990,phase:1,pass,t:none,nolog,setvar:tx.crs_setup_version=4320"
Include @owasp_crs/*.conf
%s`, engine, o.Paranoia, o.Paranoia, o.Threshold, ex.String())

	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithRequestBodyLimit(BodyLimit).
		WithRequestBodyInMemoryLimit(BodyLimit).
		WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("load attack filter rules: %w", err)
	}
	return &Filter{waf: w, block: o.Block}, nil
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

	it := tx.ProcessRequestHeaders()
	if it == nil && !tx.IsRuleEngineOff() {
		if r.Body != nil && r.Body != http.NoBody && r.Header.Get("Upgrade") == "" {
			orig := r.Body
			head, err := io.ReadAll(io.LimitReader(orig, BodyLimit))
			r.Body = bodyReader{io.MultiReader(strings.NewReader(string(head)), orig), orig}
			if err != nil {
				return Result{}, err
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
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if scoringRules[id] {
			res.Hit = true
			continue
		}
		if id < 910000 || m.Message() == "" || len(res.Matches) >= 10 { // lower numbers are set-up steps
			continue
		}
		res.Matches = append(res.Matches, Match{ID: id, Message: m.Message(), Where: where(m)})
	}
	return res, nil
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
