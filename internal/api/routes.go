package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/blujay8teen/portcullis/internal/alert"
	"github.com/blujay8teen/portcullis/internal/auth"
	"github.com/blujay8teen/portcullis/internal/certs"
	"github.com/blujay8teen/portcullis/internal/core"
	"github.com/blujay8teen/portcullis/internal/dial"
	"github.com/blujay8teen/portcullis/internal/engine"
	"github.com/blujay8teen/portcullis/internal/guard"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/netid"
	"github.com/blujay8teen/portcullis/internal/store"
)

type handler = func(http.ResponseWriter, *http.Request) error

func (s *Server) routes(on func(string, handler)) {
	on("GET /api/meta", s.meta)
	on("GET /api/overview", s.overview)
	on("GET /api/settings", s.getSettings)
	on("PUT /api/settings", s.putSettings)
	on("GET /api/log", s.getLog)
	on("GET /api/audit", s.getAudit)
	on("GET /api/bans", s.getBans)
	on("POST /api/bans", s.addBan)
	on("DELETE /api/bans/{id}", s.deleteBan)
	on("GET /api/lookup", s.lookup)
	on("GET /api/live", s.live)
	on("POST /api/certificates/retry", s.retryCert)
	on("POST /api/geo/update", s.updateGeo)
	on("POST /api/blocklists/refresh", s.refreshLists)
	on("POST /api/channels/{id}/test", s.testChannel)
	on("POST /api/upstream/test", s.testUpstream)
	on("POST /api/backup", s.backup)

	on("GET /api/me", s.me)
	on("PUT /api/me/password", s.changePassword)
	on("POST /api/me/totp", s.startTOTP)
	on("PUT /api/me/totp", s.confirmTOTP)
	on("DELETE /api/me/totp", s.disableTOTP)
	on("POST /api/logout", s.logout)
	on("DELETE /api/sessions/{id}", s.endSession)
	on("DELETE /api/sessions", s.endOthers)

	crud(s, on, "hosts", "Proxy host", s.checkHost, func(h model.Host) string { return h.Name }, nil, nil)
	crud(s, on, "streams", "Port forward", s.checkStream, func(x model.Stream) string { return x.Name }, nil, nil)
	crud(s, on, "access-lists", "Access list", func(a *model.AccessList, _ *model.AccessList) error { return a.Validate() },
		func(a model.AccessList) string { return a.Name }, nil, s.accessListUsers)
	crud(s, on, "blocklists", "Blocklist", func(b *model.Blocklist, old *model.Blocklist) error {
		b.Builtin = old != nil && old.Builtin
		return b.Validate()
	}, func(b model.Blocklist) string { return b.Name }, nil, nil)
	crud(s, on, "dns-accounts", "DNS account", func(d *model.DNSAccount, old *model.DNSAccount) error {
		if old != nil {
			d.KeepSecrets(*old)
		}
		return d.Validate()
	}, func(d model.DNSAccount) string { return d.Name }, model.DNSAccount.Redacted, s.dnsAccountUsers)
	crud(s, on, "certificates", "Certificate", s.checkCertificate, func(c model.Certificate) string { return c.Name },
		func(c model.Certificate) model.Certificate {
			c.KeyPEM = model.SecretMask
			return c
		}, s.certificateUsers)
	crud(s, on, "channels", "Alert channel", func(c *model.Channel, old *model.Channel) error {
		if old != nil {
			if err := c.KeepSecrets(*old); err != nil {
				return err
			}
		}
		return c.Validate()
	}, func(c model.Channel) string { return c.Name }, model.Channel.Redacted, nil)
}

// crud registers list, create, update and delete for one kind of document.
// check normalises the new version and sees the old one, if any. users lists
// whatever would break if the document were deleted.
func crud[T store.Doc](s *Server, on func(string, handler), name, label string, check func(v, old *T) error, title func(T) string, show func(T) T, users func(id int64) ([]string, error)) {
	if show == nil {
		show = func(v T) T { return v }
	}
	path := "/api/" + name
	on("GET "+path, func(w http.ResponseWriter, _ *http.Request) error {
		list, err := store.List[T](s.app.Store)
		if err != nil {
			return err
		}
		for i := range list {
			list[i] = show(list[i])
		}
		return writeJSON(w, list)
	})
	save := func(w http.ResponseWriter, r *http.Request, id int64) error {
		var v T
		if err := decode(r, &v); err != nil {
			return err
		}
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		var old *T
		if id != 0 {
			o, err := store.Load[T](s.app.Store, id)
			if err != nil {
				return err
			}
			old = &o
		}
		if err := check(&v, old); err != nil {
			return err
		}
		out, err := store.Save(s.app.Store, id, v)
		if err != nil {
			return err
		}
		if err := s.app.Reload(); err != nil {
			// Put things back so that the saved configuration always works.
			if old != nil {
				store.Save(s.app.Store, id, *old)
			} else {
				store.Delete[T](s.app.Store, docID(out))
			}
			s.app.Reload()
			s.log.Error("configuration rejected", "err", err)
			return fail(http.StatusUnprocessableEntity, "This couldn't be applied, so nothing was changed: "+err.Error())
		}
		verb := "Changed"
		if id == 0 {
			verb = "Added"
		}
		s.audit(r, name+".save", label+": "+title(out), verb)
		return writeJSON(w, show(out))
	}
	on("POST "+path, func(w http.ResponseWriter, r *http.Request) error { return save(w, r, 0) })
	on("PUT "+path+"/{id}", func(w http.ResponseWriter, r *http.Request) error {
		id, err := idOf(r)
		if err != nil {
			return err
		}
		return save(w, r, id)
	})
	on("DELETE "+path+"/{id}", func(w http.ResponseWriter, r *http.Request) error {
		id, err := idOf(r)
		if err != nil {
			return err
		}
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		old, err := store.Load[T](s.app.Store, id)
		if err != nil {
			return err
		}
		if users != nil {
			used, err := users(id)
			if err != nil {
				return err
			}
			if len(used) > 0 {
				return fail(http.StatusConflict, title(old)+" is used by "+strings.Join(used, ", ")+". Change that first")
			}
		}
		if err := store.Delete[T](s.app.Store, id); err != nil {
			return err
		}
		if err := s.app.Reload(); err != nil {
			return err
		}
		s.audit(r, name+".delete", label+": "+title(old), "Deleted")
		return writeJSON(w, map[string]bool{"ok": true})
	})
}

func docID(v any) int64 {
	switch d := v.(type) {
	case model.Host:
		return d.ID
	case model.Stream:
		return d.ID
	case model.AccessList:
		return d.ID
	case model.Blocklist:
		return d.ID
	case model.DNSAccount:
		return d.ID
	case model.Certificate:
		return d.ID
	case model.Channel:
		return d.ID
	}
	return 0
}

// ---- checks that involve other documents ----

func exists[T store.Doc](s *Server, id int64, field, msg string) error {
	if id == 0 {
		return nil
	}
	if _, err := store.Load[T](s.app.Store, id); errors.Is(err, store.ErrNotFound) {
		return failField(field, msg)
	} else if err != nil {
		return err
	}
	return nil
}

func (s *Server) checkHost(h, old *model.Host) error {
	if err := h.Validate(); err != nil {
		return err
	}
	if err := exists[model.AccessList](s, h.Security.AccessListID, "security.access_list_id", "That access list no longer exists"); err != nil {
		return err
	}
	if err := exists[model.DNSAccount](s, h.TLS.DNSAccountID, "tls.dns_account_id", "That DNS account no longer exists"); err != nil {
		return err
	}
	if h.TLS.Mode == "custom" {
		c, err := store.Load[model.Certificate](s.app.Store, h.TLS.CertificateID)
		if err != nil {
			return failField("tls.certificate_id", "That certificate no longer exists")
		}
		leaf, err := core.Leaf(c)
		if err != nil {
			return failField("tls.certificate_id", "That certificate can't be used: "+err.Error())
		}
		for _, d := range h.Domains {
			if !slices.Contains(leaf.DNSNames, d) && leaf.VerifyHostname(strings.TrimPrefix(d, "*.")) != nil {
				return failField("tls.certificate_id", "That certificate doesn't cover "+d)
			}
		}
	}
	hosts, err := store.List[model.Host](s.app.Store)
	if err != nil {
		return err
	}
	for _, o := range hosts {
		if old != nil && o.ID == old.ID {
			continue
		}
		for _, d := range h.Domains {
			if slices.Contains(o.Domains, d) {
				return failField("domains", d+" is already used by "+o.Name)
			}
		}
	}
	return nil
}

func (s *Server) checkStream(x, old *model.Stream) error {
	if err := x.Validate(); err != nil {
		return err
	}
	if err := exists[model.AccessList](s, x.AccessListID, "access_list_id", "That access list no longer exists"); err != nil {
		return err
	}
	o := s.app.Opt
	if x.Protocol != "udp" && (x.ListenPort == o.HTTPPort || x.ListenPort == o.HTTPSPort || x.ListenPort == o.AdminPort) {
		return failField("listen_port", fmt.Sprintf("Portcullis itself uses port %d. Choose another", x.ListenPort))
	}
	list, err := store.List[model.Stream](s.app.Store)
	if err != nil {
		return err
	}
	for _, y := range list {
		if (old != nil && y.ID == old.ID) || y.ListenPort != x.ListenPort {
			continue
		}
		for _, n := range x.Networks() {
			if slices.Contains(y.Networks(), n) {
				return failField("listen_port", fmt.Sprintf("Port %d is already used by %s", x.ListenPort, y.Name))
			}
		}
	}
	return nil
}

func (s *Server) checkCertificate(c, old *model.Certificate) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.KeyPEM == model.SecretMask && old != nil {
		c.KeyPEM = old.KeyPEM
	}
	leaf, err := core.Leaf(*c)
	if err != nil {
		return failField("cert_pem", "The certificate and private key can't be used together. Paste both in PEM format")
	}
	if time.Now().After(leaf.NotAfter) {
		return failField("cert_pem", "This certificate expired on "+leaf.NotAfter.Format("2 January 2006"))
	}
	if len(leaf.DNSNames) == 0 {
		return failField("cert_pem", "This certificate doesn't list any domain names, so browsers won't accept it")
	}
	if c.Name == "" {
		c.Name = leaf.DNSNames[0]
	}
	return nil
}

func (s *Server) accessListUsers(id int64) ([]string, error) {
	out := []string{}
	hosts, err := store.List[model.Host](s.app.Store)
	if err != nil {
		return nil, err
	}
	streams, err := store.List[model.Stream](s.app.Store)
	for _, h := range hosts {
		if h.Security.AccessListID == id {
			out = append(out, h.Name)
		}
	}
	for _, x := range streams {
		if x.AccessListID == id {
			out = append(out, x.Name)
		}
	}
	return out, err
}

func (s *Server) hostsWhere(match func(model.Host) bool) ([]string, error) {
	hosts, err := store.List[model.Host](s.app.Store)
	out := []string{}
	for _, h := range hosts {
		if match(h) {
			out = append(out, h.Name)
		}
	}
	return out, err
}

func (s *Server) dnsAccountUsers(id int64) ([]string, error) {
	return s.hostsWhere(func(h model.Host) bool { return h.TLS.DNSAccountID == id })
}

func (s *Server) certificateUsers(id int64) ([]string, error) {
	return s.hostsWhere(func(h model.Host) bool { return h.TLS.CertificateID == id })
}

// ---- settings and status ----

func (s *Server) meta(w http.ResponseWriter, _ *http.Request) error {
	o := s.app.Opt
	return writeJSON(w, map[string]any{
		"version": o.Version, "http_port": o.HTTPPort, "https_port": o.HTTPSPort, "admin_port": o.AdminPort,
		"dns_providers": model.DNSProviders, "alert_providers": model.AlertProviders, "alert_events": model.AlertEvents,
		"defaults": model.DefaultSettings(),
	})
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) error {
	v, err := s.app.Store.Settings()
	if err != nil {
		return err
	}
	return writeJSON(w, v.Redacted())
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	old, err := s.app.Store.Settings()
	if err != nil {
		return err
	}
	v := old // fields the client leaves out keep their value
	v.Geo.Countries, v.Geo.BlockedASNs, v.NeverBlock, v.TrustedProxies, v.HidingAddresses = nil, nil, nil, nil, nil
	if err := decode(r, &v); err != nil {
		return err
	}
	for _, x := range []struct{ next, old *[]string }{{&v.Geo.Countries, &old.Geo.Countries}, {&v.NeverBlock, &old.NeverBlock}, {&v.TrustedProxies, &old.TrustedProxies}, {&v.HidingAddresses, &old.HidingAddresses}} {
		if *x.next == nil {
			*x.next = *x.old
		}
	}
	if v.Geo.BlockedASNs == nil {
		v.Geo.BlockedASNs = old.Geo.BlockedASNs
	}
	if v.MaxMindLicense == model.SecretMask {
		v.MaxMindLicense = old.MaxMindLicense
	}
	if err := v.Validate(); err != nil {
		return err
	}
	if err := s.app.Store.SaveSettings(v); err != nil {
		return err
	}
	if err := s.app.Reload(); err != nil {
		s.app.Store.SaveSettings(old)
		s.app.Reload()
		return fail(http.StatusUnprocessableEntity, "This couldn't be applied, so nothing was changed: "+err.Error())
	}
	s.audit(r, "settings.save", "Settings", describeChange(old, v))
	return writeJSON(w, v.Redacted())
}

func describeChange(a, b model.Settings) string {
	var out []string
	add := func(changed bool, name string) {
		if changed {
			out = append(out, name)
		}
	}
	geoDiff := a.Geo.Mode != b.Geo.Mode || a.Geo.BlockUnknown != b.Geo.BlockUnknown || !slices.Equal(a.Geo.Countries, b.Geo.Countries) || !slices.Equal(a.Geo.BlockedASNs, b.Geo.BlockedASNs)
	add(geoDiff, "geofilter")
	add(a.GeoSource != b.GeoSource || a.MaxMindAccount != b.MaxMindAccount || a.MaxMindLicense != b.MaxMindLicense, "location data source")
	add(a.WAFMode != b.WAFMode || a.WAFParanoia != b.WAFParanoia || a.WAFThreshold != b.WAFThreshold, "attack filter")
	add(a.RateEnabled != b.RateEnabled || a.Rate != b.Rate || a.MaxConnsPerIP != b.MaxConnsPerIP || a.MaxConns != b.MaxConns, "rate limits")
	add(a.Ban != b.Ban, "automatic bans")
	add(!slices.Equal(a.NeverBlock, b.NeverBlock), "never-block list")
	add(!slices.Equal(a.TrustedProxies, b.TrustedProxies), "trusted proxies")
	add(a.ACMEEmail != b.ACMEEmail || a.ACMEStaging != b.ACMEStaging, "certificates")
	add(a.BlockResponse != b.BlockResponse, "response to blocked visitors")
	add(a.GatewayTreatment != b.GatewayTreatment || !slices.Equal(a.HidingAddresses, b.HidingAddresses), "hidden addresses")
	add(a.LogDays != b.LogDays || a.LogRequests != b.LogRequests, "logging")
	if len(out) == 0 {
		return "Saved without changes"
	}
	return "Changed " + strings.Join(out, ", ")
}

type certInfo struct {
	certs.Status
	HostID int64  `json:"host_id"`
	Host   string `json:"host"`
}

// live returns everything that changes on its own, for the interface to poll.
func (s *Server) live(w http.ResponseWriter, _ *http.Request) error {
	hosts, err := store.List[model.Host](s.app.Store)
	if err != nil {
		return err
	}
	uploaded, err := store.List[model.Certificate](s.app.Store)
	if err != nil {
		return err
	}
	st := s.app.Certs.Statuses()
	list := []certInfo{}
	for _, h := range hosts {
		for _, d := range h.Domains {
			if c, ok := st[d]; ok {
				list = append(list, certInfo{c, h.ID, h.Name})
			}
		}
	}
	type upload struct {
		Domains  []string  `json:"domains"`
		NotAfter time.Time `json:"not_after"`
		Issuer   string    `json:"issuer"`
	}
	ups := map[int64]upload{}
	for _, c := range uploaded {
		if leaf, err := core.Leaf(c); err == nil {
			ups[c.ID] = upload{leaf.DNSNames, leaf.NotAfter.UTC(), leaf.Issuer.CommonName}
		}
	}
	return writeJSON(w, map[string]any{
		"health": s.app.Health.Statuses(), "streams": s.app.Streams.Statuses(), "certs": list, "uploaded": ups,
		"geo": s.app.Geo.Status(), "blocklists": s.app.Lists.Statuses(), "channels": s.app.Alerts.Results(),
		"connections": s.app.Engine.Connections(),
	})
}

type advice struct {
	Level  string `json:"level"` // problem, warning or tip
	Title  string `json:"title"`
	Text   string `json:"text"`
	Link   string `json:"link"`
	Action string `json:"action"`
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) error {
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours < 1 || hours > 24*90 {
		hours = 24
	}
	since := time.Now().Add(-time.Duration(hours-1) * time.Hour)
	out := map[string]any{"since": since.Truncate(time.Hour).Unix(), "hours": hours}
	for _, g := range []string{"hour", "country", "reason", "target"} {
		rows, err := s.app.Store.Stats(since, g)
		if err != nil {
			return err
		}
		out[g] = rows
	}
	bans, err := s.app.Store.Bans(time.Now())
	if err != nil {
		return err
	}
	recent, err := s.app.Store.Log(store.LogFilter{Action: "security", Limit: 8})
	if err != nil {
		return err
	}
	adv, err := s.advice()
	if err != nil {
		return err
	}
	out["bans"], out["recent"], out["advice"], out["started"] = len(bans), recent, adv, s.app.Started.UTC()
	return writeJSON(w, out)
}

// advice looks for settings and symptoms that leave the server less protected
// than its owner probably thinks.
func (s *Server) advice() ([]advice, error) {
	out := []advice{}
	set, err := s.app.Store.Settings()
	if err != nil {
		return nil, err
	}
	hosts, err := store.List[model.Host](s.app.Store)
	if err != nil {
		return nil, err
	}
	streams, err := store.List[model.Stream](s.app.Store)
	if err != nil {
		return nil, err
	}
	acct, err := s.account()
	if err != nil {
		return nil, err
	}
	if set.GatewayTreatment == "visitor" {
		for _, g := range s.app.Class.Gateways() {
			hits, err := s.app.Store.Log(store.LogFilter{IP: g, Limit: 1})
			if err != nil {
				return nil, err
			}
			if len(hits) > 0 && time.Since(hits[0].At) < 24*time.Hour {
				out = append(out, advice{"problem", "Some visitors' real addresses are hidden",
					"Connections are arriving from " + g + ", which is Docker or your router rather than the visitor. Portcullis can't tell which country they are from, and can't ban them.", "/settings", "See what to do"})
				break
			}
		}
	}
	if ip, err := s.suspiciousLocal(); err != nil {
		return nil, err
	} else if ip != "" {
		out = append(out, advice{"problem", "A home address is behaving like an attacker",
			ip + " asked for unknown sites or attack paths. Either that device is infected, or it is your router standing in for visitors from the internet, who then skip every filter.", "/settings", "See what to do"})
	}
	usesGeo := set.Geo.Mode != model.GeoOff
	for _, h := range hosts {
		usesGeo = usesGeo || h.Security.GeoMode == model.Custom && h.Security.Geo.Mode != model.GeoOff
	}
	for _, x := range streams {
		usesGeo = usesGeo || x.GeoMode == model.Custom && x.Geo.Mode != model.GeoOff
	}
	if g := s.app.Geo.Status(); !g.CountryReady {
		text := "Countries can't be recognised until the location data has been downloaded."
		if g.LastError != "" {
			text += " The last attempt failed: " + g.LastError + "."
		}
		level := "warning"
		if usesGeo {
			level = "problem"
		}
		out = append(out, advice{level, "Location data isn't ready", text, "/geofilter", "Open geofilter"})
	}
	failed, hint := []string{}, ""
	for d, c := range s.app.Certs.Statuses() {
		if c.State == certs.StateFailed {
			failed, hint = append(failed, d), c.Hint
		}
	}
	if len(failed) == 1 {
		out = append(out, advice{"problem", "No certificate for " + failed[0], hint, "/certificates", "Open certificates"})
	} else if len(failed) > 1 {
		out = append(out, advice{"problem", fmt.Sprintf("%d domains have no certificate", len(failed)), "Browsers can't open them safely. " + hint, "/certificates", "Open certificates"})
	}
	for id, x := range s.app.Streams.Statuses() {
		if x.Error != "" {
			out = append(out, advice{"problem", fmt.Sprintf("A port forward isn't running (%d)", id), x.Error + ".", "/ports", "Open port forwards"})
		}
	}
	if acct != nil && !acct.TOTPEnabled {
		out = append(out, advice{"warning", "Two-factor sign-in is off", "Anyone on your network who learns your password could change these settings.", "/settings/account", "Turn it on"})
	}
	if len(hosts)+len(streams) > 0 && !usesGeo {
		out = append(out, advice{"tip", "The geofilter is off", "Allowing only the countries you and your users connect from stops most attacks before they start.", "/geofilter", "Choose countries"})
	}
	if set.ACMEStaging {
		out = append(out, advice{"warning", "Certificates are in test mode", "Browsers will warn about every site until you turn test mode off.", "/certificates", "Open certificates"})
	}
	for _, h := range hosts {
		if h.Enabled && h.TLS.Mode == "off" {
			out = append(out, advice{"warning", h.Name + " doesn't use HTTPS", "Passwords sent to it over the internet can be read along the way.", "/hosts", "Open proxy hosts"})
		}
	}
	return out, nil
}

// suspiciousLocal finds an address that is being trusted as part of the home
// network but looks for weaknesses, which a real home device doesn't do.
func (s *Server) suspiciousLocal() (string, error) {
	seen := map[string]int{}
	for _, reason := range []string{guard.ReasonUnknownHost, guard.ReasonProbe} {
		rows, err := s.app.Store.Log(store.LogFilter{Action: "blocked", Reason: reason, Limit: 200})
		if err != nil {
			return "", err
		}
		for _, e := range rows {
			if a, err := netip.ParseAddr(e.IP); err == nil && time.Since(e.At) < 24*time.Hour && !a.IsLoopback() && s.app.Guard.Identify(a).Kind == netid.LAN {
				if seen[e.IP]++; seen[e.IP] >= 10 {
					return e.IP, nil
				}
			}
		}
	}
	return "", nil
}

// ---- log, bans, lookup ----

func (s *Server) getLog(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	rows, err := s.app.Store.Log(store.LogFilter{
		Before: before, Limit: 100, Action: q.Get("action"), Reason: q.Get("reason"), Target: q.Get("target"),
		Country: strings.ToUpper(q.Get("country")), IP: strings.TrimSpace(q.Get("ip")), Search: strings.TrimSpace(q.Get("search")),
	})
	if err != nil {
		return err
	}
	return writeJSON(w, rows)
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) error {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	rows, err := s.app.Store.Audit(before, 100)
	if err != nil {
		return err
	}
	return writeJSON(w, rows)
}

func (s *Server) getBans(w http.ResponseWriter, _ *http.Request) error {
	rows, err := s.app.Store.Bans(time.Now())
	if err != nil {
		return err
	}
	return writeJSON(w, rows)
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Address string `json:"address"`
		Minutes int    `json:"minutes"` // 0 means until lifted
		Reason  string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	p, err := model.ParsePrefix(in.Address)
	if err != nil {
		return failField("address", err.Error())
	}
	if p.Addr().Is6() && p.IsSingleIP() {
		p = guard.Key(p.Addr())
	}
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
		return failField("address", "That range is too large to ban")
	}
	if s.app.Class.Classify(p.Addr()) != netid.Public {
		return failField("address", "Addresses on your own network can't be banned. Use an access list instead")
	}
	if in.Minutes < 0 || in.Minutes > 5256000 {
		return failField("minutes", "Choose a shorter time")
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "Banned by hand"
	}
	if len(reason) > 200 {
		return failField("reason", "Use 200 characters or fewer")
	}
	b, err := s.app.Guard.Ban(p, time.Duration(in.Minutes)*time.Minute, "manual", reason)
	if err != nil {
		return err
	}
	s.audit(r, "ban.add", p.String(), reason)
	return writeJSON(w, b)
}

func (s *Server) deleteBan(w http.ResponseWriter, r *http.Request) error {
	id, err := idOf(r)
	if err != nil {
		return err
	}
	p, err := s.app.Guard.Unban(id)
	if err != nil {
		return err
	}
	s.audit(r, "ban.delete", p.String(), "Lifted")
	return writeJSON(w, map[string]bool{"ok": true})
}

// lookup answers "what would happen if this address connected?".
func (s *Server) lookup(w http.ResponseWriter, r *http.Request) error {
	a, err := netip.ParseAddr(strings.TrimSpace(r.URL.Query().Get("ip")))
	if err != nil {
		return failField("ip", "Enter an IP address, such as 203.0.113.7")
	}
	v := s.app.Guard.Identify(a)
	set, err := s.app.Store.Settings()
	if err != nil {
		return err
	}
	access, err := store.List[model.AccessList](s.app.Store)
	if err != nil {
		return err
	}
	type result struct {
		Target string `json:"target"`
		Name   string `json:"name"`
		Reason string `json:"reason"`
		Detail string `json:"detail"`
	}
	out := []result{}
	check := func(target, name, mode string, own model.GeoPolicy, list int64) {
		reason, detail := s.app.Guard.Check(v, engine.PolicyFor(mode, own, list, set, access))
		out = append(out, result{target, name, reason, detail})
	}
	hosts, err := store.List[model.Host](s.app.Store)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if h.Enabled {
			check(fmt.Sprintf("host:%d", h.ID), h.Name, h.Security.GeoMode, h.Security.Geo, h.Security.AccessListID)
		}
	}
	streams, err := store.List[model.Stream](s.app.Store)
	if err != nil {
		return err
	}
	for _, x := range streams {
		if x.Enabled {
			check(fmt.Sprintf("stream:%d", x.ID), x.Name, x.GeoMode, x.Geo, x.AccessListID)
		}
	}
	return writeJSON(w, map[string]any{
		"ip": v.Addr, "kind": []string{"public", "lan", "gateway"}[v.Kind], "never_block": v.Never,
		"country": v.Country, "asn": v.ASN, "network": v.Network, "results": out,
	})
}

// ---- actions ----

func (s *Server) retryCert(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Domain string }
	if err := decode(r, &in); err != nil {
		return err
	}
	if !s.app.Certs.Retry(in.Domain) {
		return store.ErrNotFound
	}
	s.audit(r, "certificate.retry", in.Domain, "Asked for a certificate again")
	return writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) updateGeo(w http.ResponseWriter, r *http.Request) error {
	set, err := s.app.Store.Settings()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	if err := s.app.Geo.Update(ctx, set); err != nil {
		return fail(http.StatusBadGateway, err.Error())
	}
	s.audit(r, "geo.update", "Location data", "Updated")
	return writeJSON(w, s.app.Geo.Status())
}

func (s *Server) refreshLists(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	if err := s.app.Lists.Refresh(ctx, true); err != nil {
		return fail(http.StatusBadGateway, err.Error())
	}
	s.audit(r, "blocklists.refresh", "Blocklists", "Updated")
	return writeJSON(w, s.app.Lists.Statuses())
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := idOf(r)
	if err != nil {
		return err
	}
	c, err := store.Load[model.Channel](s.app.Store, id)
	if err != nil {
		return err
	}
	if err := s.app.Alerts.SendTo(r.Context(), c, alert.Alert{Event: "test", Severity: alert.Info, Title: "Test from Portcullis", Message: "Alerts are working.", Time: time.Now().UTC()}); err != nil {
		return fail(http.StatusBadGateway, "The test wasn't delivered: "+err.Error())
	}
	return writeJSON(w, map[string]bool{"ok": true})
}

// testUpstream tries to reach an app and explains what went wrong.
func (s *Server) testUpstream(w http.ResponseWriter, r *http.Request) error {
	var u model.Upstream
	if err := decode(r, &u); err != nil {
		return err
	}
	if err := u.Validate("upstream"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	client := &http.Client{
		Transport:     &http.Transport{DialContext: s.app.Dialer.DialContext, DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: !u.VerifyTLS}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.URL().String()+"/", nil)
	if err != nil {
		return err
	}
	start := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return writeJSON(w, map[string]any{"ok": false, "message": explainDial(err, u)})
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	msg := fmt.Sprintf("The app answered in %d ms.", time.Since(start).Milliseconds())
	if res.StatusCode == http.StatusBadRequest && u.Scheme == "http" {
		msg = "Something answered, but it refused the request. The app may expect https."
	}
	return writeJSON(w, map[string]any{"ok": true, "message": msg, "status": res.StatusCode})
}

func explainDial(err error, u model.Upstream) string {
	var dns *net.DNSError
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, dial.ErrSelf):
		return "That is Portcullis's own admin page, which can't be published."
	case errors.As(err, &dns):
		return "There is no container or computer called " + u.Host + ". Container names only work when both containers are on the same custom Docker network."
	case errors.As(err, &unknown), errors.As(err, &name):
		return "The app answered, but its certificate isn't trusted. That's normal for a self-signed certificate: turn off \"Check the app's certificate\"."
	case errors.As(err, &record), strings.Contains(err.Error(), "server gave HTTP response"):
		return "The app answered, but not with HTTPS. Choose http instead."
	case strings.Contains(err.Error(), "malformed HTTP response"):
		return "The app answered, but not with plain HTTP. Choose https instead."
	case strings.Contains(err.Error(), "refused"):
		return "Nothing is listening on " + u.Address() + ". Check the port number, and that the app is running."
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(err.Error(), "timeout"), strings.Contains(err.Error(), "no route"):
		return u.Address() + " didn't answer. If the app uses its own address on br0, turn on \"Host access to custom networks\" in Unraid's Docker settings."
	}
	return "The app couldn't be reached: " + err.Error()
}

func (s *Server) backup(w http.ResponseWriter, r *http.Request) error {
	p, err := s.app.Store.Backup(7)
	if err != nil {
		return err
	}
	s.audit(r, "backup", "Database", "Backed up by hand")
	return writeJSON(w, map[string]string{"path": p})
}

// ---- account ----

func (s *Server) current(r *http.Request) store.Session {
	v, _ := r.Context().Value(sessionKey{}).(store.Session)
	return v
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) error {
	a, err := s.account()
	if err != nil {
		return err
	}
	if a == nil {
		return fail(http.StatusUnauthorized, "Sign in to continue")
	}
	list, err := s.app.Store.Sessions()
	if err != nil {
		return err
	}
	cur := s.current(r)
	for i := range list {
		list[i].Current = list[i].TokenHash == cur.TokenHash
	}
	return writeJSON(w, map[string]any{"username": a.Username, "totp": a.TOTPEnabled, "recovery_left": len(a.Recovery), "sessions": list})
}

// confirmPassword protects changes to the account itself, so that a browser
// left signed in isn't enough to take it over. Callers hold setupMu.
func (s *Server) confirmPassword(r *http.Request, pw string) (*account, error) {
	if err := s.throttled(r); err != nil {
		return nil, err
	}
	a, err := s.account()
	if err != nil {
		return nil, err
	}
	if a == nil || !s.verify(pw, a.PasswordHash) {
		s.failed(r)
		return nil, failField("current", "That isn't your current password")
	}
	return a, nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Current, Password string }
	if err := decode(r, &in); err != nil {
		return err
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	a, err := s.confirmPassword(r, in.Current)
	if err != nil {
		return err
	}
	if err := auth.CheckPassword(in.Password, a.Username); err != nil {
		return failField("password", err.Error())
	}
	a.PasswordHash = s.hash(in.Password)
	if err := s.saveAccount(a); err != nil {
		return err
	}
	if err := s.app.Store.DeleteSessionsExcept(s.current(r).TokenHash); err != nil {
		return err
	}
	s.audit(r, "password", "Account", "Changed the password and signed out other browsers")
	return writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) startTOTP(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Current string }
	if err := decode(r, &in); err != nil {
		return err
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	a, err := s.confirmPassword(r, in.Current)
	if err != nil {
		return err
	}
	if a.TOTPEnabled {
		return fail(http.StatusConflict, "Two-factor sign-in is already on")
	}
	secret := auth.NewTOTPSecret()
	a.TOTPSecret = s.app.Store.Seal(secret)
	if err := s.saveAccount(a); err != nil {
		return err
	}
	qr, err := qrcode.New(auth.TOTPURL(secret, a.Username), qrcode.Medium)
	if err != nil {
		return err
	}
	qr.DisableBorder = true
	return writeJSON(w, map[string]any{"secret": secret, "qr": qr.Bitmap()})
}

func (s *Server) confirmTOTP(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Code string }
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.throttled(r); err != nil {
		return err
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	a, err := s.account()
	if err != nil {
		return err
	}
	if a == nil || a.TOTPSecret == "" || a.TOTPEnabled {
		return fail(http.StatusConflict, "Start again from the beginning")
	}
	secret, err := s.app.Store.Unseal(a.TOTPSecret)
	if err != nil {
		return err
	}
	step, ok := auth.CheckTOTP(secret, in.Code, time.Now(), 0)
	if !ok {
		s.failed(r)
		return failField("code", "That code isn't right. Check that your phone's clock is correct")
	}
	codes, hashes := auth.RecoveryCodes()
	a.TOTPEnabled, a.TOTPStep, a.Recovery = true, step, hashes
	if err := s.saveAccount(a); err != nil {
		return err
	}
	if err := s.app.Store.DeleteSessionsExcept(s.current(r).TokenHash); err != nil {
		return err
	}
	s.audit(r, "totp.on", "Account", "Turned on two-factor sign-in")
	return writeJSON(w, map[string]any{"recovery": codes})
}

func (s *Server) disableTOTP(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Current string }
	if err := decode(r, &in); err != nil {
		return err
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	a, err := s.confirmPassword(r, in.Current)
	if err != nil {
		return err
	}
	a.TOTPEnabled, a.TOTPSecret, a.Recovery = false, "", nil
	if err := s.saveAccount(a); err != nil {
		return err
	}
	s.audit(r, "totp.off", "Account", "Turned off two-factor sign-in")
	return writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if err := s.app.Store.DeleteSession(s.current(r).TokenHash); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.opt.TLS, SameSite: http.SameSiteStrictMode})
	return writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) endSession(w http.ResponseWriter, r *http.Request) error {
	if len(r.PathValue("id")) != 12 {
		return store.ErrNotFound
	}
	if err := s.app.Store.DeleteSession(r.PathValue("id")); err != nil {
		return err
	}
	s.audit(r, "session.end", "Account", "Signed out a browser")
	return writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) endOthers(w http.ResponseWriter, r *http.Request) error {
	if err := s.app.Store.DeleteSessionsExcept(s.current(r).TokenHash); err != nil {
		return err
	}
	s.audit(r, "session.end", "Account", "Signed out every other browser")
	return writeJSON(w, map[string]bool{"ok": true})
}
