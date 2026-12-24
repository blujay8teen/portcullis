// Package certs obtains, renews and serves HTTPS certificates.
package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/cloudflare"
	"github.com/libdns/desec"
	"github.com/libdns/digitalocean"
	"github.com/libdns/duckdns"
	"github.com/libdns/namecheap"
	"github.com/libdns/porkbun"
	"go.uber.org/zap"

	"github.com/blujay8teen/portcullis/internal/model"
)

// Options configure the manager.
type Options struct {
	Dir       string
	HTTPPort  int
	HTTPSPort int
	// CA overrides Let's Encrypt with another ACME directory, and CARoot is a
	// PEM file to trust when talking to it.
	CA, CARoot string
	Log        *slog.Logger
	// OnFailure is called when a certificate can't be issued or renewed.
	OnFailure func(domain, message string)
}

// Domain states.
const (
	StatePending = "pending"
	StateValid   = "valid"
	StateFailed  = "failed"
)

// Status describes the certificate for one domain.
type Status struct {
	Domain    string     `json:"domain"`
	State     string     `json:"state"`
	Issuer    string     `json:"issuer"`
	NotAfter  *time.Time `json:"not_after"`
	Error     string     `json:"error"`
	Hint      string     `json:"hint"`
	Challenge string     `json:"challenge"`
}

type managed struct {
	key    string // identifies the settings it was started with
	cfg    *certmagic.Config
	issuer *certmagic.ACMEIssuer
	how    string
	cancel context.CancelFunc
}

// Manager owns every automatic certificate.
type Manager struct {
	opt   Options
	roots *x509.CertPool
	cache *certmagic.Cache
	ctx   context.Context
	stop  context.CancelFunc

	mu      sync.RWMutex
	domains map[string]*managed
	errs    map[string]string
	applied applied
}

type applied struct {
	settings model.Settings
	hosts    []model.Host
	accounts map[int64]model.DNSAccount
}

// New creates a manager. Nothing is requested until Apply is called.
func New(opt Options) (*Manager, error) {
	m := &Manager{opt: opt, domains: map[string]*managed{}, errs: map[string]string{}}
	if opt.CARoot != "" {
		pem, err := os.ReadFile(opt.CARoot)
		if err != nil {
			return nil, err
		}
		m.roots = x509.NewCertPool()
		if !m.roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificates", opt.CARoot)
		}
	}
	m.ctx, m.stop = context.WithCancel(context.Background())
	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		Logger: zap.NewNop(),
		GetConfigForCert: func(c certmagic.Certificate) (*certmagic.Config, error) {
			m.mu.RLock()
			defer m.mu.RUnlock()
			for _, n := range c.Names {
				if d := m.domains[n]; d != nil {
					return d.cfg, nil
				}
			}
			return nil, fmt.Errorf("no configuration for %v", c.Names)
		},
	})
	return m, nil
}

// Close stops all background work.
func (m *Manager) Close() {
	m.stop()
	m.cache.Stop()
}

func dnsProvider(a model.DNSAccount) (certmagic.DNSProvider, error) {
	c := a.Credentials
	switch a.Provider {
	case "cloudflare":
		return &cloudflare.Provider{APIToken: c["api_token"]}, nil
	case "duckdns":
		return &duckdns.Provider{APIToken: c["api_token"]}, nil
	case "porkbun":
		return &porkbun.Provider{APIKey: c["api_key"], APISecretKey: c["api_secret_key"]}, nil
	case "namecheap":
		return &namecheap.Provider{APIKey: c["api_key"], User: c["user"], ClientIP: c["client_ip"]}, nil
	case "digitalocean":
		return &digitalocean.Provider{APIToken: c["auth_token"]}, nil
	case "desec":
		return &desec.Provider{Token: c["token"]}, nil
	}
	return nil, fmt.Errorf("unknown DNS provider %q", a.Provider)
}

func (m *Manager) build(s model.Settings, account *model.DNSAccount) (*certmagic.Config, *certmagic.ACMEIssuer, error) {
	cfg := certmagic.New(m.cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: m.opt.Dir},
		Logger:  zap.NewNop(),
		OnEvent: m.event,
	})
	ca := certmagic.LetsEncryptProductionCA
	test := certmagic.LetsEncryptStagingCA
	if s.ACMEStaging {
		ca = certmagic.LetsEncryptStagingCA
	}
	if m.opt.CA != "" {
		ca, test = m.opt.CA, m.opt.CA
	}
	tpl := certmagic.ACMEIssuer{
		CA: ca, TestCA: test, Email: s.ACMEEmail, Agreed: true,
		AltHTTPPort: m.opt.HTTPPort, AltTLSALPNPort: m.opt.HTTPSPort,
		TrustedRoots: m.roots, Logger: zap.NewNop(),
	}
	if account != nil {
		p, err := dnsProvider(*account)
		if err != nil {
			return nil, nil, err
		}
		tpl.DisableHTTPChallenge, tpl.DisableTLSALPNChallenge = true, true
		tpl.DNS01Solver = &certmagic.DNS01Solver{DNSManager: certmagic.DNSManager{
			DNSProvider: p,
			// Home networks often answer their own domains locally, which
			// would hide the record from the check, so ask public servers.
			Resolvers: []string{"1.1.1.1:53", "8.8.8.8:53"},
			Logger:    zap.NewNop(),
		}}
	}
	iss := certmagic.NewACMEIssuer(cfg, tpl)
	cfg.Issuers = []certmagic.Issuer{iss}
	return cfg, iss, nil
}

func (m *Manager) event(_ context.Context, event string, data map[string]any) error {
	id, _ := data["identifier"].(string)
	switch event {
	case "cert_failed":
		err, _ := data["error"].(error)
		if err == nil || m.ctx.Err() != nil {
			return nil
		}
		m.mu.Lock()
		_, active := m.domains[id]
		first := m.errs[id] == ""
		if active {
			m.errs[id] = err.Error()
		}
		m.mu.Unlock()
		if active {
			m.opt.Log.Warn("certificate not issued", "domain", id, "err", err)
			if first && m.opt.OnFailure != nil {
				m.opt.OnFailure(id, err.Error())
			}
		}
	case "cert_obtained":
		m.mu.Lock()
		delete(m.errs, id)
		m.mu.Unlock()
		m.opt.Log.Info("certificate issued", "domain", id)
	}
	return nil
}

// Apply starts managing certificates for new domains and stops for ones no
// longer needed. Domains whose settings haven't changed are left alone.
func (m *Manager) Apply(s model.Settings, hosts []model.Host, accounts []model.DNSAccount) {
	byID := map[int64]model.DNSAccount{}
	for _, a := range accounts {
		byID[a.ID] = a
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applied = applied{s, hosts, byID}
	m.reconcile()
}

func (m *Manager) reconcile() {
	s := m.applied.settings
	want := map[string]*model.DNSAccount{}
	keys := map[string]string{}
	for _, h := range m.applied.hosts {
		if !h.Enabled || h.TLS.Mode != "auto" {
			continue
		}
		var acct *model.DNSAccount
		key := fmt.Sprintf("http|%s|%t", s.ACMEEmail, s.ACMEStaging)
		if h.TLS.Challenge == "dns" {
			a, ok := m.applied.accounts[h.TLS.DNSAccountID]
			if !ok {
				continue
			}
			acct = &a
			key = fmt.Sprintf("dns|%s|%t|%d|%d|%v", s.ACMEEmail, s.ACMEStaging, a.ID, a.UpdatedAt.Unix(), a.Credentials)
		}
		for _, d := range h.Domains {
			want[d], keys[d] = acct, key
		}
	}
	for d, cur := range m.domains {
		if k, ok := keys[d]; !ok || k != cur.key {
			m.dropLocked(d)
		}
	}
	type built struct {
		cfg *certmagic.Config
		iss *certmagic.ACMEIssuer
	}
	shared := map[string]built{}
	for d, acct := range want {
		if m.domains[d] != nil {
			continue
		}
		b, ok := shared[keys[d]]
		if !ok {
			cfg, iss, err := m.build(s, acct)
			if err != nil {
				m.errs[d] = err.Error()
				continue
			}
			b = built{cfg, iss}
			shared[keys[d]] = b
		}
		ctx, cancel := context.WithCancel(m.ctx)
		how := "http"
		if acct != nil {
			how = "dns"
		}
		m.domains[d] = &managed{key: keys[d], cfg: b.cfg, issuer: b.iss, how: how, cancel: cancel}
		go func() {
			if err := b.cfg.ManageAsync(ctx, []string{d}); err != nil && ctx.Err() == nil {
				m.mu.Lock()
				m.errs[d] = err.Error()
				m.mu.Unlock()
			}
		}()
	}
}

func (m *Manager) dropLocked(d string) {
	if cur := m.domains[d]; cur != nil {
		cur.cancel()
		delete(m.domains, d)
		delete(m.errs, d)
		m.cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: d}})
	}
}

// Retry asks for a certificate again now instead of waiting for the next try.
func (m *Manager) Retry(domain string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domains[domain] == nil {
		return false
	}
	m.dropLocked(domain)
	m.reconcile()
	return true
}

// GetCertificate finds the certificate for a connection.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	d := m.find(hello.ServerName)
	if d == nil {
		return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
	}
	return d.cfg.GetCertificateWithContext(hello.Context(), hello)
}

func (m *Manager) find(name string) *managed {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	m.mu.RLock()
	defer m.mu.RUnlock()
	if d := m.domains[name]; d != nil {
		return d
	}
	if _, parent, ok := strings.Cut(name, "."); ok {
		return m.domains["*."+parent]
	}
	return nil
}

// HandleHTTPChallenge answers a certificate authority's check. It returns
// false for anything else, including made-up challenge requests, so it can
// safely run before the geofilter. That order matters: Let's Encrypt checks
// from several countries and doesn't publish its addresses.
func (m *Manager) HandleHTTPChallenge(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	d := m.find(host)
	return d != nil && d.issuer.HandleHTTPChallenge(w, r)
}

// Statuses lists every managed domain.
func (m *Manager) Statuses() map[string]Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]Status{}
	for d, cur := range m.domains {
		st := Status{Domain: d, State: StatePending, Challenge: cur.how, Error: m.errs[d]}
		for _, c := range m.cache.AllMatchingCertificates(d) {
			if c.Leaf == nil || !contains(c.Names, d) {
				continue
			}
			t := c.Leaf.NotAfter.UTC()
			st.NotAfter = &t
			st.Issuer = strings.TrimSpace(strings.Join(c.Leaf.Issuer.Organization, " ") + " " + c.Leaf.Issuer.CommonName)
			if time.Now().Before(t) {
				st.State = StateValid
			}
		}
		if st.State != StateValid && st.Error != "" {
			st.State = StateFailed
		}
		if st.Error != "" {
			st.Hint = Hint(st.Error, cur.how)
		}
		out[d] = st
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Hint turns a certificate error into something to try.
func Hint(msg, how string) string {
	l := strings.ToLower(msg)
	has := func(parts ...string) bool {
		for _, p := range parts {
			if strings.Contains(l, p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("ratelimited", "too many certificates", "too many failed"):
		return "Let's Encrypt is limiting requests for this domain. Wait an hour before trying again, and use test mode while you get things working."
	case has("nxdomain", "no valid a records", "no valid ip addresses"):
		return "The domain name has no public DNS record. Add an A record that points to your home's public IP address."
	case has("caa"):
		return "The domain has a CAA record that doesn't allow Let's Encrypt."
	case how == "dns":
		return "Check that the DNS account's token is correct and can edit records for this domain."
	case has("timeout", "timed out", "connection refused", "error getting validation data", "no route"):
		return "Let's Encrypt couldn't reach this server. Check that your router forwards port 80 to this container's HTTP port and port 443 to its HTTPS port, and that your internet provider doesn't block them."
	case has("unauthorized", "invalid response"):
		return "Something else answered for this domain. Check that its DNS record points to your home, and that port 80 is forwarded to this container rather than to Unraid's own web page."
	case has("invalid contact", "contact email"):
		return "Let's Encrypt refused the email address in Settings."
	}
	return "Check that the domain points to your home's public IP address and that ports 80 and 443 are forwarded to this container."
}
