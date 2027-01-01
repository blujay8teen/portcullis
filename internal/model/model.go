// Package model defines the configuration documents an administrator edits and
// the rules that decide whether they are valid. Nothing here touches the
// network or the database, so every rule can be tested on its own.
package model

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"
)

// SecretMask stands in for a stored secret in API responses. Sending it back
// unchanged on an update means "keep the value you have".
const SecretMask = "••••••••"

// Per-host choices that either follow the global default or replace it.
const (
	Inherit = "inherit"
	Custom  = "custom"
	Off     = "off"
)

// Geofilter modes.
const (
	GeoOff   = "off"
	GeoAllow = "allow" // only the listed countries may connect
	GeoBlock = "block" // the listed countries may not connect
)

// Web attack filter modes.
const (
	WAFOff    = "off"
	WAFDetect = "detect" // log what would have been blocked
	WAFBlock  = "block"
)

// GeoPolicy decides which locations and networks may connect.
type GeoPolicy struct {
	Mode         string   `json:"mode"`
	Countries    []string `json:"countries"`
	BlockUnknown bool     `json:"block_unknown"`
	BlockedASNs  []uint32 `json:"blocked_asns"`
}

// RateLimit is a token bucket: a steady rate plus a burst allowance.
type RateLimit struct {
	PerSecond float64 `json:"per_second"`
	Burst     int     `json:"burst"`
}

// Upstream is the application a request is sent on to.
type Upstream struct {
	Scheme    string `json:"scheme"` // http or https
	Host      string `json:"host"`
	Port      int    `json:"port"`
	VerifyTLS bool   `json:"verify_tls"`
}

// Address returns host:port, bracketing IPv6 literals.
func (u Upstream) Address() string { return JoinHostPort(u.Host, u.Port) }

// URL returns the base URL of the upstream.
func (u Upstream) URL() *url.URL { return &url.URL{Scheme: u.Scheme, Host: u.Address()} }

// JoinHostPort is net.JoinHostPort for an integer port.
func JoinHostPort(host string, port int) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// HostTLS controls how a proxy host is served over HTTPS.
type HostTLS struct {
	Mode           string `json:"mode"`      // auto, custom or off
	Challenge      string `json:"challenge"` // http or dns, for auto
	DNSAccountID   int64  `json:"dns_account_id"`
	CertificateID  int64  `json:"certificate_id"` // for custom
	ForceHTTPS     bool   `json:"force_https"`
	HSTS           bool   `json:"hsts"`
	HSTSSubdomains bool   `json:"hsts_subdomains"`
}

// PathRule treats one part of a site differently from the rest.
type PathRule struct {
	Path     string    `json:"path"`   // prefix, matched on whole segments
	Action   string    `json:"action"` // deny, lan_only or proxy
	Upstream *Upstream `json:"upstream,omitempty"`
}

// Header is a request or response header set by the administrator. An empty
// value removes the header.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HostSecurity is the protection applied to one proxy host.
type HostSecurity struct {
	GeoMode         string    `json:"geo_mode"` // inherit, custom or off
	Geo             GeoPolicy `json:"geo"`
	AccessListID    int64     `json:"access_list_id"`
	WAF             string    `json:"waf"` // inherit, off, detect or block
	WAFExclusions   []int     `json:"waf_exclusions"`
	RateMode        string    `json:"rate_mode"` // inherit, custom or off
	Rate            RateLimit `json:"rate"`
	SecurityHeaders bool      `json:"security_headers"`
	BlockExploits   bool      `json:"block_exploits"`
	LoginGuard      bool      `json:"login_guard"`
	LoginPaths      []string  `json:"login_paths"`
}

// Host is a website served by domain name.
type Host struct {
	ID              int64        `json:"id"`
	Enabled         bool         `json:"enabled"`
	Name            string       `json:"name"`
	App             string       `json:"app"` // preset the host was created from
	Domains         []string     `json:"domains"`
	Upstream        Upstream     `json:"upstream"`
	TLS             HostTLS      `json:"tls"`
	Paths           []PathRule   `json:"paths"`
	RequestHeaders  []Header     `json:"request_headers"`
	ResponseHeaders []Header     `json:"response_headers"`
	MaxBodyMB       int          `json:"max_body_mb"` // 0 means unlimited
	Security        HostSecurity `json:"security"`
	Monitor         bool         `json:"monitor"`
	CreatedAt       time.Time    `json:"created_at"`
	UpdatedAt       time.Time    `json:"updated_at"`
}

// Stream is a raw TCP or UDP port forward.
type Stream struct {
	ID            int64     `json:"id"`
	Enabled       bool      `json:"enabled"`
	Name          string    `json:"name"`
	Protocol      string    `json:"protocol"` // tcp, udp or both
	ListenPort    int       `json:"listen_port"`
	TargetHost    string    `json:"target_host"`
	TargetPort    int       `json:"target_port"`
	GeoMode       string    `json:"geo_mode"`
	Geo           GeoPolicy `json:"geo"`
	AccessListID  int64     `json:"access_list_id"`
	MaxConnsPerIP int       `json:"max_conns_per_ip"`
	MaxConns      int       `json:"max_conns"`
	NewPerMinute  int       `json:"new_per_minute"` // new connections per visitor, 0 = unlimited
	IdleSeconds   int       `json:"idle_seconds"`
	ProxyProtocol bool      `json:"proxy_protocol"`
	Monitor       bool      `json:"monitor"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AccessList limits who may connect by address. Deny entries always win; when
// any allow entry exists, everyone not on it is refused.
type AccessList struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Allow     []string  `json:"allow"`
	Deny      []string  `json:"deny"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Blocklist is a downloaded list of addresses to refuse.
type Blocklist struct {
	ID          int64     `json:"id"`
	Enabled     bool      `json:"enabled"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	URL         string    `json:"url"`
	Builtin     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// DNSAccount holds the credentials used to prove ownership of a domain by DNS.
type DNSAccount struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	Provider    string            `json:"provider"`
	Credentials map[string]string `json:"credentials"` // every value is a secret
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// Certificate is one the administrator uploaded.
type Certificate struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CertPEM   string    `json:"cert_pem"`
	KeyPEM    string    `json:"key_pem"` // secret
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Channel is somewhere alerts are sent.
type Channel struct {
	ID        int64             `json:"id"`
	Enabled   bool              `json:"enabled"`
	Name      string            `json:"name"`
	Type      string            `json:"type"`   // discord, ntfy, gotify, telegram or webhook
	Config    map[string]string `json:"config"` // see ChannelFields for which are secret
	Events    []string          `json:"events"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// Settings are the options that apply to the whole server.
type Settings struct {
	ACMEEmail   string `json:"acme_email"`
	ACMEStaging bool   `json:"acme_staging"`

	Geo              GeoPolicy `json:"geo"`
	GeoSource        string    `json:"geo_source"` // dbip or maxmind
	MaxMindAccount   string    `json:"maxmind_account"`
	MaxMindLicense   string    `json:"maxmind_license"`   // secret
	BlockResponse    string    `json:"block_response"`    // drop or page
	GatewayTreatment string    `json:"gateway_treatment"` // visitor or lan
	HidingAddresses  []string  `json:"hiding_addresses"`  // more addresses known to stand in for visitors, such as a router

	WAFMode      string `json:"waf_mode"`
	WAFParanoia  int    `json:"waf_paranoia"`
	WAFThreshold int    `json:"waf_threshold"`

	RateEnabled   bool      `json:"rate_enabled"`
	Rate          RateLimit `json:"rate"`
	MaxConnsPerIP int       `json:"max_conns_per_ip"`
	MaxConns      int       `json:"max_conns"` // open website connections from the internet, in total

	Ban BanSettings `json:"ban"`

	NeverBlock     []string `json:"never_block"`
	TrustedProxies []string `json:"trusted_proxies"`

	LogDays     int  `json:"log_days"`
	LogRequests bool `json:"log_requests"` // false keeps only blocked and flagged
}

// BanSettings control automatic bans.
type BanSettings struct {
	Enabled       bool `json:"enabled"`
	WindowMinutes int  `json:"window_minutes"`
	BanMinutes    int  `json:"ban_minutes"`
	Escalate      bool `json:"escalate"` // double the length for each repeat
	LoginFailures int  `json:"login_failures"`
	Probes        int  `json:"probes"`
	WAFHits       int  `json:"waf_hits"`
	RateHits      int  `json:"rate_hits"`
}

// DefaultSettings are used on a new installation.
func DefaultSettings() Settings {
	return Settings{
		Geo:              GeoPolicy{Mode: GeoOff, Countries: []string{}, BlockUnknown: true, BlockedASNs: []uint32{}},
		GeoSource:        "dbip",
		BlockResponse:    "drop",
		GatewayTreatment: "visitor",
		HidingAddresses:  []string{},
		WAFMode:          WAFDetect,
		WAFParanoia:      1,
		WAFThreshold:     5,
		RateEnabled:      true,
		Rate:             RateLimit{PerSecond: 50, Burst: 300},
		MaxConnsPerIP:    200,
		MaxConns:         5000,
		Ban: BanSettings{
			Enabled: true, WindowMinutes: 10, BanMinutes: 60, Escalate: true,
			LoginFailures: 8, Probes: 10, WAFHits: 10, RateHits: 200,
		},
		NeverBlock:     []string{},
		TrustedProxies: []string{},
		LogDays:        14,
		LogRequests:    true,
	}
}

// FieldError reports a problem with one field, so the interface can put the
// message beside it.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e *FieldError) Error() string { return e.Message }

func bad(field, format string, args ...any) error {
	return &FieldError{Field: field, Message: fmt.Sprintf(format, args...)}
}

var (
	labelRE    = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	hostnameRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?$`)
	countryRE  = regexp.MustCompile(`^[A-Z]{2}$`)
)

// NormalizeDomain lowercases a domain, converts it to its ASCII form and
// checks it. A leading "*." wildcard is allowed.
func NormalizeDomain(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if s == "" {
		return "", fmt.Errorf("enter a domain name")
	}
	base, wild := strings.CutPrefix(s, "*.")
	ascii, err := idna.Lookup.ToASCII(base)
	if err != nil {
		ascii = base // underscores are refused by IDNA but legal here
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", fmt.Errorf("%q is an IP address; use a domain name", s)
	}
	labels := strings.Split(ascii, ".")
	if len(ascii) > 253 || len(labels) < 2 {
		return "", fmt.Errorf("%q is not a full domain name, such as jellyfin.example.com", s)
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return "", fmt.Errorf("%q is not a valid domain name", s)
		}
	}
	if wild {
		return "*." + ascii, nil
	}
	return ascii, nil
}

// ParsePrefix accepts a single address or a CIDR range.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not a valid address range", s)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("%q is not a valid address range", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid IP address", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func cleanPrefixes(field string, in []string) ([]string, error) {
	out := []string{}
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, bad(field, "%s", err)
		}
		v := p.String()
		if p.IsSingleIP() {
			v = p.Addr().String()
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

func validUpstreamHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return hostnameRE.MatchString(h)
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

// Validate checks and normalises an upstream.
func (u *Upstream) Validate(field string) error {
	u.Host = strings.Trim(strings.TrimSpace(u.Host), "[]")
	if u.Scheme != "http" && u.Scheme != "https" {
		return bad(field+".scheme", "Choose http or https")
	}
	if !validUpstreamHost(u.Host) {
		return bad(field+".host", "Enter the app's IP address or container name")
	}
	if !validPort(u.Port) {
		return bad(field+".port", "Enter a port from 1 to 65535")
	}
	return nil
}

// Validate checks and normalises a geofilter policy.
func (g *GeoPolicy) Validate(field string) error {
	if g.Mode == "" {
		g.Mode = GeoOff
	}
	if g.Mode != GeoOff && g.Mode != GeoAllow && g.Mode != GeoBlock {
		return bad(field+".mode", "Unknown geofilter mode")
	}
	out := []string{}
	for _, c := range g.Countries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if !countryRE.MatchString(c) {
			return bad(field+".countries", "%q is not a country code", c)
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	g.Countries = out
	if g.Mode == GeoAllow && len(out) == 0 {
		return bad(field+".countries", "Choose at least one country to allow, or nobody outside your network can connect")
	}
	if g.BlockedASNs == nil {
		g.BlockedASNs = []uint32{}
	}
	slices.Sort(g.BlockedASNs)
	g.BlockedASNs = slices.Compact(g.BlockedASNs)
	return nil
}

func (r *RateLimit) validate(field string) error {
	if r.PerSecond < 0.1 || r.PerSecond > 100000 {
		return bad(field+".per_second", "Enter a rate of at least 0.1 requests a second")
	}
	if r.Burst < 1 || r.Burst > 1000000 {
		return bad(field+".burst", "Enter a burst of at least 1")
	}
	return nil
}

func validateMode(field, v string, allowed ...string) error {
	if !slices.Contains(allowed, v) {
		return bad(field, "Unknown option %q", v)
	}
	return nil
}

func cleanPath(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#\x00 ") || strings.Contains(p, "..") || strings.Contains(p, "//") {
		return "", false
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p, true
}

// hopHeaders control the connection itself, so letting them be set by hand
// would break proxying or open a request smuggling hole.
var hopHeaders = []string{"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "content-length", "host",
	"x-forwarded-for", "x-real-ip", "forwarded"}

func validateHeaders(field string, hs []Header) error {
	for i := range hs {
		hs[i].Name = strings.TrimSpace(hs[i].Name)
		if !httpguts.ValidHeaderFieldName(hs[i].Name) {
			return bad(field, "%q is not a valid header name", hs[i].Name)
		}
		if !httpguts.ValidHeaderFieldValue(hs[i].Value) {
			return bad(field, "The value for %s contains characters that aren't allowed", hs[i].Name)
		}
		if slices.Contains(hopHeaders, strings.ToLower(hs[i].Name)) {
			return bad(field, "%s is managed by the proxy and can't be changed here", hs[i].Name)
		}
	}
	return nil
}

// Validate checks and normalises a proxy host.
func (h *Host) Validate() error {
	h.Name = strings.TrimSpace(h.Name)
	if len(h.Name) > 80 {
		return bad("name", "Use 80 characters or fewer")
	}
	domains := []string{}
	for _, d := range h.Domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		n, err := NormalizeDomain(d)
		if err != nil {
			return bad("domains", "%s", err)
		}
		if !slices.Contains(domains, n) {
			domains = append(domains, n)
		}
	}
	if len(domains) == 0 {
		return bad("domains", "Enter at least one domain name")
	}
	if len(domains) > 50 {
		return bad("domains", "Use 50 domain names or fewer for one host")
	}
	h.Domains = domains
	if h.Name == "" {
		h.Name = domains[0]
	}
	if err := h.Upstream.Validate("upstream"); err != nil {
		return err
	}
	if err := h.TLS.validate(domains); err != nil {
		return err
	}
	if h.Paths == nil {
		h.Paths = []PathRule{}
	}
	seen := map[string]bool{}
	for i := range h.Paths {
		p := &h.Paths[i]
		clean, ok := cleanPath(p.Path)
		if !ok {
			return bad("paths", "%q is not a valid path; start it with /", p.Path)
		}
		p.Path = clean
		if seen[strings.ToLower(clean)] {
			return bad("paths", "%s is listed twice", clean)
		}
		seen[strings.ToLower(clean)] = true
		switch p.Action {
		case "deny", "lan_only":
			p.Upstream = nil
		case "proxy":
			if p.Upstream == nil {
				return bad("paths", "Enter where %s should be sent", clean)
			}
			if err := p.Upstream.Validate("paths"); err != nil {
				return err
			}
		default:
			return bad("paths", "Choose what to do with %s", clean)
		}
	}
	if h.RequestHeaders == nil {
		h.RequestHeaders = []Header{}
	}
	if h.ResponseHeaders == nil {
		h.ResponseHeaders = []Header{}
	}
	if err := validateHeaders("request_headers", h.RequestHeaders); err != nil {
		return err
	}
	if err := validateHeaders("response_headers", h.ResponseHeaders); err != nil {
		return err
	}
	if h.MaxBodyMB < 0 || h.MaxBodyMB > 1<<20 {
		return bad("max_body_mb", "Enter a size in MB, or 0 for no limit")
	}
	return h.Security.validate()
}

func (t *HostTLS) validate(domains []string) error {
	if err := validateMode("tls.mode", t.Mode, "auto", "custom", "off"); err != nil {
		return err
	}
	switch t.Mode {
	case "off":
		t.ForceHTTPS, t.HSTS, t.HSTSSubdomains = false, false, false
		t.CertificateID, t.DNSAccountID = 0, 0
	case "custom":
		if t.CertificateID == 0 {
			return bad("tls.certificate_id", "Choose a certificate")
		}
	case "auto":
		if err := validateMode("tls.challenge", t.Challenge, "http", "dns"); err != nil {
			return err
		}
		if t.Challenge == "dns" && t.DNSAccountID == 0 {
			return bad("tls.dns_account_id", "Choose a DNS account")
		}
		if t.Challenge == "http" {
			for _, d := range domains {
				if strings.HasPrefix(d, "*.") {
					return bad("tls.challenge", "A wildcard certificate for %s needs the DNS method", d)
				}
			}
		}
	}
	if !t.ForceHTTPS {
		t.HSTS = false
	}
	if !t.HSTS {
		t.HSTSSubdomains = false
	}
	return nil
}

func (s *HostSecurity) validate() error {
	if err := validateMode("security.geo_mode", s.GeoMode, Inherit, Custom, Off); err != nil {
		return err
	}
	if s.GeoMode == Custom {
		if err := s.Geo.Validate("security.geo"); err != nil {
			return err
		}
	} else {
		s.Geo = GeoPolicy{Mode: GeoOff, Countries: []string{}, BlockUnknown: true, BlockedASNs: []uint32{}}
	}
	if err := validateMode("security.waf", s.WAF, Inherit, WAFOff, WAFDetect, WAFBlock); err != nil {
		return err
	}
	if s.WAFExclusions == nil {
		s.WAFExclusions = []int{}
	}
	for _, id := range s.WAFExclusions {
		if (id < 900000 || id > 999999) && (id < 200000 || id > 200999) {
			return bad("security.waf_exclusions", "%d is not a rule number; they run from 900000 to 999999, or 200000 to 200999", id)
		}
	}
	slices.Sort(s.WAFExclusions)
	s.WAFExclusions = slices.Compact(s.WAFExclusions)
	if err := validateMode("security.rate_mode", s.RateMode, Inherit, Custom, Off); err != nil {
		return err
	}
	if s.RateMode == Custom {
		if err := s.Rate.validate("security.rate"); err != nil {
			return err
		}
	}
	paths := []string{}
	for _, p := range s.LoginPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		c, ok := cleanPath(p)
		if !ok {
			return bad("security.login_paths", "%q is not a valid path; start it with /", p)
		}
		paths = append(paths, c)
	}
	s.LoginPaths = paths
	return nil
}

// Validate checks and normalises a port forward.
func (s *Stream) Validate() error {
	s.Name = strings.TrimSpace(s.Name)
	s.TargetHost = strings.Trim(strings.TrimSpace(s.TargetHost), "[]")
	if len(s.Name) > 80 {
		return bad("name", "Use 80 characters or fewer")
	}
	if err := validateMode("protocol", s.Protocol, "tcp", "udp", "both"); err != nil {
		return err
	}
	if !validPort(s.ListenPort) {
		return bad("listen_port", "Enter a port from 1 to 65535")
	}
	if !validUpstreamHost(s.TargetHost) {
		return bad("target_host", "Enter the app's IP address or container name")
	}
	if !validPort(s.TargetPort) {
		return bad("target_port", "Enter a port from 1 to 65535")
	}
	if s.Name == "" {
		s.Name = fmt.Sprintf("Port %d", s.ListenPort)
	}
	if err := validateMode("geo_mode", s.GeoMode, Inherit, Custom, Off); err != nil {
		return err
	}
	if s.GeoMode == Custom {
		if err := s.Geo.Validate("geo"); err != nil {
			return err
		}
	} else {
		s.Geo = GeoPolicy{Mode: GeoOff, Countries: []string{}, BlockUnknown: true, BlockedASNs: []uint32{}}
	}
	if s.MaxConnsPerIP < 1 || s.MaxConnsPerIP > 65535 {
		return bad("max_conns_per_ip", "Enter a number from 1 to 65535")
	}
	if s.MaxConns < 1 || s.MaxConns > 65535 {
		return bad("max_conns", "Enter a number from 1 to 65535")
	}
	if s.NewPerMinute < 0 || s.NewPerMinute > 100000 {
		return bad("new_per_minute", "Enter a number from 0 to 100000")
	}
	if s.IdleSeconds < 5 || s.IdleSeconds > 86400 {
		return bad("idle_seconds", "Enter a time from 5 seconds to 24 hours")
	}
	if s.ProxyProtocol && s.Protocol != "tcp" {
		return bad("proxy_protocol", "The PROXY protocol only works with TCP")
	}
	return nil
}

// Networks returns the transports a stream listens on.
func (s Stream) Networks() []string {
	if s.Protocol == "both" {
		return []string{"tcp", "udp"}
	}
	return []string{s.Protocol}
}

// Validate checks and normalises an access list.
func (a *AccessList) Validate() error {
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" || len(a.Name) > 80 {
		return bad("name", "Enter a name of up to 80 characters")
	}
	var err error
	if a.Allow, err = cleanPrefixes("allow", a.Allow); err != nil {
		return err
	}
	if a.Deny, err = cleanPrefixes("deny", a.Deny); err != nil {
		return err
	}
	if len(a.Allow)+len(a.Deny) == 0 {
		return bad("allow", "Add at least one address")
	}
	return nil
}

// Validate checks a blocklist subscription.
func (b *Blocklist) Validate() error {
	b.Name = strings.TrimSpace(b.Name)
	b.URL = strings.TrimSpace(b.URL)
	if b.Name == "" || len(b.Name) > 80 {
		return bad("name", "Enter a name of up to 80 characters")
	}
	u, err := url.Parse(b.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return bad("url", "Enter an address that starts with https://")
	}
	return nil
}

// ProviderField describes one credential a DNS or alert provider needs.
type ProviderField struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Help     string `json:"help,omitempty"`
	Secret   bool   `json:"secret"`
	Optional bool   `json:"optional,omitempty"`
	URL      bool   `json:"url,omitempty"`
}

// Provider is a DNS host or alert service the interface can offer.
type Provider struct {
	ID     string          `json:"id"`
	Label  string          `json:"label"`
	Help   string          `json:"help"`
	Fields []ProviderField `json:"fields"`
}

// DNSProviders lists the DNS hosts that can prove domain ownership.
var DNSProviders = []Provider{
	{ID: "cloudflare", Label: "Cloudflare", Help: "Create an API token with Zone, DNS, Edit permission for your domain only.",
		Fields: []ProviderField{{Key: "api_token", Label: "API token", Secret: true}}},
	{ID: "duckdns", Label: "DuckDNS", Help: "Your token is shown at the top of duckdns.org after you sign in.",
		Fields: []ProviderField{{Key: "api_token", Label: "Token", Secret: true}}},
	{ID: "porkbun", Label: "Porkbun", Help: "Turn on API access for the domain, then create a key pair.",
		Fields: []ProviderField{{Key: "api_key", Label: "API key", Secret: true}, {Key: "api_secret_key", Label: "Secret key", Secret: true}}},
	{ID: "namecheap", Label: "Namecheap", Help: "Turn on API access and add your public IP address to its allowlist.",
		Fields: []ProviderField{{Key: "user", Label: "API user", Secret: true}, {Key: "api_key", Label: "API key", Secret: true}, {Key: "client_ip", Label: "Your public IP address", Secret: true}}},
	{ID: "digitalocean", Label: "DigitalOcean", Help: "Create a personal access token with access to domains.",
		Fields: []ProviderField{{Key: "auth_token", Label: "API token", Secret: true}}},
	{ID: "desec", Label: "deSEC", Help: "Create a token in your deSEC account.",
		Fields: []ProviderField{{Key: "token", Label: "Token", Secret: true}}},
}

// AlertProviders lists the services alerts can be sent to.
var AlertProviders = []Provider{
	{ID: "discord", Label: "Discord", Help: "In your server: Channel settings, Integrations, Webhooks, then copy the webhook URL.",
		Fields: []ProviderField{{Key: "url", Label: "Webhook URL", Secret: true, URL: true}}},
	{ID: "ntfy", Label: "ntfy", Help: "Use ntfy.sh or your own server. Anyone who knows a public topic's name can read it, so choose one that is hard to guess.",
		Fields: []ProviderField{{Key: "url", Label: "Topic URL", Help: "For example https://ntfy.sh/your-topic", URL: true}, {Key: "token", Label: "Access token", Secret: true, Optional: true}}},
	{ID: "gotify", Label: "Gotify", Help: "Create an application in Gotify and copy its token.",
		Fields: []ProviderField{{Key: "url", Label: "Server URL", URL: true}, {Key: "token", Label: "Application token", Secret: true}}},
	{ID: "telegram", Label: "Telegram", Help: "Create a bot with @BotFather, then send it a message so it can reply to you.",
		Fields: []ProviderField{{Key: "token", Label: "Bot token", Secret: true}, {Key: "chat_id", Label: "Chat ID"}}},
	{ID: "webhook", Label: "Webhook", Help: "Sends a JSON POST request with event, title, message, severity and time.",
		Fields: []ProviderField{{Key: "url", Label: "URL", Secret: true, URL: true}, {Key: "token", Label: "Bearer token", Secret: true, Optional: true}}},
}

// AlertEvents are the things a channel can subscribe to.
var AlertEvents = []struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}{
	{"ban", "An address is banned automatically"},
	{"login", "Someone signs in to Portcullis"},
	{"login_failed", "Failed sign-ins to Portcullis"},
	{"cert", "A certificate can't be issued or renewed"},
	{"service_down", "An app stops or starts responding"},
	{"update_failed", "Location data or a blocklist can't be updated"},
}

func findProvider(list []Provider, id string) *Provider {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

func validateFields(p *Provider, prefix string, vals map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range p.Fields {
		v := strings.TrimSpace(vals[f.Key])
		if v == "" {
			if !f.Optional {
				return nil, bad(prefix+"."+f.Key, "Enter the %s", strings.ToLower(f.Label[:1])+f.Label[1:])
			}
			continue
		}
		if f.URL {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return nil, bad(prefix+"."+f.Key, "Enter a full address that starts with https:// or http://")
			}
		}
		out[f.Key] = v
	}
	return out, nil
}

func maskFields(p *Provider, vals map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range vals {
		secret := true // anything unrecognised is treated as secret
		if p != nil {
			for _, f := range p.Fields {
				if f.Key == k {
					secret = f.Secret
				}
			}
		}
		if secret && v != "" {
			v = SecretMask
		}
		out[k] = v
	}
	return out
}

func keepMasked(next, old map[string]string) {
	for k, v := range next {
		if v == SecretMask {
			next[k] = old[k]
		}
	}
}

// Validate checks a DNS account.
func (d *DNSAccount) Validate() error {
	p := findProvider(DNSProviders, d.Provider)
	if p == nil {
		return bad("provider", "Choose a DNS provider")
	}
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" {
		d.Name = p.Label
	}
	var err error
	d.Credentials, err = validateFields(p, "credentials", d.Credentials)
	return err
}

// Redacted returns a copy that is safe to show.
func (d DNSAccount) Redacted() DNSAccount {
	d.Credentials = maskFields(findProvider(DNSProviders, d.Provider), d.Credentials)
	return d
}

// KeepSecrets fills in secrets the client sent back masked.
func (d *DNSAccount) KeepSecrets(old DNSAccount) {
	if d.Provider == old.Provider {
		keepMasked(d.Credentials, old.Credentials)
	}
}

// Validate checks an alert channel.
func (c *Channel) Validate() error {
	p := findProvider(AlertProviders, c.Type)
	if p == nil {
		return bad("type", "Choose where to send alerts")
	}
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		c.Name = p.Label
	}
	var err error
	if c.Config, err = validateFields(p, "config", c.Config); err != nil {
		return err
	}
	if c.Events == nil {
		c.Events = []string{}
	}
	for _, e := range c.Events {
		if !slices.ContainsFunc(AlertEvents, func(a struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		}) bool {
			return a.ID == e
		}) {
			return bad("events", "Unknown event %q", e)
		}
	}
	if len(c.Events) == 0 {
		return bad("events", "Choose at least one event")
	}
	return nil
}

// Redacted returns a copy that is safe to show.
func (c Channel) Redacted() Channel {
	c.Config = maskFields(findProvider(AlertProviders, c.Type), c.Config)
	return c
}

// KeepSecrets fills in secrets the client sent back masked. A secret is only
// carried over while the destination stays the same; otherwise changing the
// URL would send a stored token to a different server.
func (c *Channel) KeepSecrets(old Channel) error {
	if c.Type != old.Type {
		return nil
	}
	if c.Config["url"] != SecretMask && c.Config["url"] != old.Config["url"] && c.Config["token"] == SecretMask {
		return bad("config.token", "Enter the token again, because the address changed")
	}
	keepMasked(c.Config, old.Config)
	return nil
}

// Validate checks and normalises the global settings.
func (s *Settings) Validate() error {
	s.ACMEEmail = strings.TrimSpace(s.ACMEEmail)
	if s.ACMEEmail != "" && (!strings.Contains(s.ACMEEmail, "@") || strings.ContainsAny(s.ACMEEmail, " \r\n,<>")) {
		return bad("acme_email", "Enter a valid email address")
	}
	if err := s.Geo.Validate("geo"); err != nil {
		return err
	}
	if err := validateMode("geo_source", s.GeoSource, "dbip", "maxmind"); err != nil {
		return err
	}
	if s.GeoSource == "maxmind" {
		if _, err := strconv.ParseUint(strings.TrimSpace(s.MaxMindAccount), 10, 64); err != nil {
			return bad("maxmind_account", "Enter your MaxMind account ID, which is a number")
		}
		if s.MaxMindLicense == "" {
			return bad("maxmind_license", "Enter your MaxMind licence key")
		}
	}
	if err := validateMode("block_response", s.BlockResponse, "drop", "page"); err != nil {
		return err
	}
	if err := validateMode("gateway_treatment", s.GatewayTreatment, "visitor", "lan"); err != nil {
		return err
	}
	if err := validateMode("waf_mode", s.WAFMode, WAFOff, WAFDetect, WAFBlock); err != nil {
		return err
	}
	if s.WAFParanoia < 1 || s.WAFParanoia > 4 {
		return bad("waf_paranoia", "Choose a level from 1 to 4")
	}
	if s.WAFThreshold < 3 || s.WAFThreshold > 100 {
		return bad("waf_threshold", "Enter a score from 3 to 100")
	}
	if err := s.Rate.validate("rate"); err != nil {
		return err
	}
	if s.MaxConnsPerIP < 10 || s.MaxConnsPerIP > 65535 {
		return bad("max_conns_per_ip", "Enter a number from 10 to 65535")
	}
	if s.MaxConns < 100 || s.MaxConns > 1000000 {
		return bad("max_conns", "Enter a number from 100 to 1000000")
	}
	b := s.Ban
	for _, f := range []struct {
		name      string
		v, lo, hi int
	}{
		{"window_minutes", b.WindowMinutes, 1, 1440}, {"ban_minutes", b.BanMinutes, 1, 525600},
		{"login_failures", b.LoginFailures, 2, 10000}, {"probes", b.Probes, 2, 10000},
		{"waf_hits", b.WAFHits, 1, 10000}, {"rate_hits", b.RateHits, 1, 100000},
	} {
		if f.v < f.lo || f.v > f.hi {
			return bad("ban."+f.name, "Enter a number from %d to %d", f.lo, f.hi)
		}
	}
	var err error
	if s.HidingAddresses, err = cleanPrefixes("hiding_addresses", s.HidingAddresses); err != nil {
		return err
	}
	if s.NeverBlock, err = cleanPrefixes("never_block", s.NeverBlock); err != nil {
		return err
	}
	for _, p := range append(slices.Clone(s.NeverBlock), s.TrustedProxies...) {
		if strings.HasSuffix(p, "/0") {
			return bad("never_block", "%s covers the whole internet, which would switch off protection", p)
		}
	}
	if s.TrustedProxies, err = cleanPrefixes("trusted_proxies", s.TrustedProxies); err != nil {
		return err
	}
	if s.LogDays < 1 || s.LogDays > 365 {
		return bad("log_days", "Enter a number of days from 1 to 365")
	}
	return nil
}

// Redacted returns a copy that is safe to show.
func (s Settings) Redacted() Settings {
	if s.MaxMindLicense != "" {
		s.MaxMindLicense = SecretMask
	}
	return s
}
