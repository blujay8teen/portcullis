// Package core connects the parts: it loads the configuration, applies it to
// everything that carries traffic, and runs the regular housekeeping.
package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blujay8teen/portcullis/internal/alert"
	"github.com/blujay8teen/portcullis/internal/blocklist"
	"github.com/blujay8teen/portcullis/internal/certs"
	"github.com/blujay8teen/portcullis/internal/dial"
	"github.com/blujay8teen/portcullis/internal/engine"
	"github.com/blujay8teen/portcullis/internal/geo"
	"github.com/blujay8teen/portcullis/internal/guard"
	"github.com/blujay8teen/portcullis/internal/health"
	"github.com/blujay8teen/portcullis/internal/logbook"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/netid"
	"github.com/blujay8teen/portcullis/internal/store"
	"github.com/blujay8teen/portcullis/internal/stream"
)

// Options are set when the container starts.
type Options struct {
	DataDir    string
	HTTPPort   int
	HTTPSPort  int
	AdminPort  int
	ACMECA     string
	ACMERoot   string
	Offline    bool // skip downloads, for tests
	Classifier *netid.Classifier
	Locator    guard.Locator // replaces the downloaded location data, for tests
	Log        *slog.Logger
	Version    string
}

const (
	maxLogRows  = 500_000
	backupsKept = 7
)

// App is the running program.
type App struct {
	Opt     Options
	Store   *store.Store
	Geo     *geo.Manager
	Lists   *blocklist.Manager
	Guard   *guard.Guard
	Certs   *certs.Manager
	Engine  *engine.Engine
	Streams *stream.Manager
	Alerts  *alert.Sender
	Health  *health.Monitor
	Book    *logbook.Logbook
	Dialer  *dial.Dialer
	Class   *netid.Classifier
	Started time.Time

	log    *slog.Logger
	ctx    context.Context
	reload sync.Mutex
	kick   chan struct{}
	review chan struct{}
}

// New builds the program and applies the saved configuration.
func New(ctx context.Context, o Options) (*App, error) {
	if o.Classifier == nil {
		o.Classifier = netid.Detect()
	}
	st, err := store.Open(o.DataDir)
	if err != nil {
		return nil, err
	}
	a := &App{Opt: o, Store: st, Class: o.Classifier, log: o.Log, ctx: ctx, Started: time.Now(), kick: make(chan struct{}, 1), review: make(chan struct{}, 1)}
	client := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     time.Minute,
	}}
	if a.Geo, err = geo.New(filepath.Join(o.DataDir, "geo"), client); err != nil {
		return nil, err
	}
	if a.Lists, err = blocklist.New(filepath.Join(o.DataDir, "blocklists"), client); err != nil {
		return nil, err
	}
	if o.Locator == nil {
		o.Locator = a.Geo
	}
	if a.Guard, err = guard.New(a.Class, o.Locator, a.Lists, st, o.Log); err != nil {
		return nil, err
	}
	a.Alerts = alert.New(ctx, client, o.Log)
	a.Certs, err = certs.New(certs.Options{
		Dir: filepath.Join(o.DataDir, "certs"), HTTPPort: o.HTTPPort, HTTPSPort: o.HTTPSPort, CA: o.ACMECA, CARoot: o.ACMERoot, Log: o.Log,
		OnFailure: func(domain, msg string) {
			a.Alerts.Send(alert.Alert{Event: "cert", Severity: alert.Problem, Title: "Certificate problem for " + domain, Message: msg})
		},
	})
	if err != nil {
		return nil, err
	}
	a.Dialer = dial.New(o.AdminPort)
	a.Book = logbook.New(st, o.Log)
	a.Engine = engine.New(a.Guard, a.Certs, a.Book, a.Dialer, o.Log)
	a.Streams = stream.New(a.Guard, a.Book, a.Dialer, o.Log)
	a.Health = health.New(a.Dialer.DialContext, a.healthChanged)
	a.Guard.OnChange = a.Recheck
	go a.reviews(ctx)
	a.Guard.OnBan = func(b store.Ban, v guard.Visitor) {
		until := "until you lift it"
		if b.ExpiresAt != nil {
			until = "for " + humanize(b.ExpiresAt.Sub(b.CreatedAt))
		}
		msg := fmt.Sprintf("%s. Banned %s.", b.Reason, until)
		if v.Country != "" {
			msg += " Country: " + v.Country + "."
		}
		if v.Network != "" {
			msg += " Network: " + v.Network + "."
		}
		a.Alerts.Send(alert.Alert{Event: "ban", Severity: alert.Warning, Title: "Banned " + b.Prefix.Addr().String(), Message: msg})
	}
	if err := a.seed(); err != nil {
		return nil, err
	}
	if err := a.Reload(); err != nil {
		return nil, err
	}
	return a, nil
}

func humanize(d time.Duration) string {
	unit := func(n int, s string) string {
		if n == 1 {
			return "1 " + s
		}
		return fmt.Sprintf("%d %ss", n, s)
	}
	switch m := int(d.Round(time.Minute).Minutes()); {
	case m < 120:
		return unit(m, "minute")
	case m < 48*60:
		return unit(m/60, "hour")
	default:
		return unit(m/1440, "day")
	}
}

// seed adds the default blocklists once. Deleting one is remembered.
func (a *App) seed() error {
	done, err := a.Store.Get("seeded")
	if err != nil || done != "" {
		return err
	}
	for _, l := range blocklist.Defaults() {
		if _, err := store.Save(a.Store, 0, l); err != nil {
			return err
		}
	}
	return a.Store.Set("seeded", "1")
}

// Reload reads the configuration and applies it everywhere.
func (a *App) Reload() error {
	a.reload.Lock()
	defer a.reload.Unlock()
	s, err := a.Store.Settings()
	hosts, err1 := store.List[model.Host](a.Store)
	streams, err2 := store.List[model.Stream](a.Store)
	access, err3 := store.List[model.AccessList](a.Store)
	lists, err4 := store.List[model.Blocklist](a.Store)
	accounts, err5 := store.List[model.DNSAccount](a.Store)
	uploaded, err6 := store.List[model.Certificate](a.Store)
	channels, err7 := store.List[model.Channel](a.Store)
	if err := errors.Join(err, err1, err2, err3, err4, err5, err6, err7); err != nil {
		return err
	}
	a.Guard.Configure(s)
	if err := a.Engine.Apply(engine.Config{Settings: s, Hosts: hosts, AccessLists: access, Certs: uploaded}); err != nil {
		return err
	}
	rules := make([]stream.Rule, 0, len(streams))
	targets := []health.Target{}
	for _, h := range hosts {
		if h.Enabled && h.Monitor {
			targets = append(targets, health.Target{Key: fmt.Sprintf("host:%d", h.ID), Name: h.Name, Address: h.Upstream.Address()})
		}
	}
	for _, x := range streams {
		rules = append(rules, stream.Rule{Stream: x, Policy: engine.PolicyFor(x.GeoMode, x.Geo, x.AccessListID, s, access)})
		if x.Enabled && x.Monitor && x.Protocol != "udp" {
			targets = append(targets, health.Target{Key: fmt.Sprintf("stream:%d", x.ID), Name: x.Name, Address: model.JoinHostPort(x.TargetHost, x.TargetPort)})
		}
	}
	a.Streams.Apply(rules)
	a.Certs.Apply(s, hosts, accounts)
	a.Lists.Configure(lists)
	a.Alerts.Configure(channels)
	a.Health.Configure(targets)
	a.Book.KeepAll(s.LogRequests)
	a.Kick()
	a.Recheck()
	return nil
}

// Recheck asks for connections that are already open to be checked against the
// current rules and bans.
func (a *App) Recheck() {
	select {
	case a.review <- struct{}{}:
	default:
	}
}

// reviews does what Recheck asks for. It waits a moment first, so that many
// bans cost one review, and so that the request that led to a ban still gets
// its answer.
func (a *App) reviews(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.review:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		a.Engine.Recheck()
		a.Streams.Recheck()
	}
}

// Kick asks for any downloads that are due to start now.
func (a *App) Kick() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

func (a *App) healthChanged(t health.Target, up bool, msg string) {
	if up {
		a.Alerts.Send(alert.Alert{Event: "service_down", Severity: alert.Info, Title: t.Name + " is responding again", Message: t.Address})
		return
	}
	a.Alerts.Send(alert.Alert{Event: "service_down", Severity: alert.Problem, Title: t.Name + " isn't responding", Message: t.Address + ": " + msg})
}

// Run does the housekeeping until ctx ends.
func (a *App) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { a.Health.Run(ctx) })
	if !a.Opt.Offline {
		wg.Go(func() { a.updates(ctx) })
	}
	wg.Go(func() {
		minute, hour := time.NewTicker(time.Minute), time.NewTicker(time.Hour)
		defer minute.Stop()
		defer hour.Stop()
		a.hourly()
		for {
			select {
			case <-ctx.Done():
				return
			case <-minute.C:
				a.Guard.Sweep()
				a.Recheck() // blocklists and location data may have been updated
			case <-hour.C:
				a.hourly()
			}
		}
	})
	wg.Wait()
}

// updates keeps location data and blocklists current. A failed download is
// retried after a delay that grows, so a server having trouble isn't hammered.
func (a *App) updates(ctx context.Context) {
	fails, alerted := 0, false
	retry := time.Time{}
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.kick:
		case <-t.C:
		}
		if time.Now().Before(retry) {
			continue
		}
		s, err := a.Store.Settings()
		if err != nil {
			a.log.Error("read settings", "err", err)
			continue
		}
		var errs []error
		if a.Geo.NeedsUpdate(s.GeoSource, time.Now()) {
			if err := a.Geo.Update(ctx, s); err != nil {
				errs = append(errs, err)
			} else {
				a.log.Info("location data updated", "source", s.GeoSource)
			}
		}
		if err := a.Lists.Refresh(ctx, false); err != nil {
			errs = append(errs, err)
		}
		if err := errors.Join(errs...); err != nil && ctx.Err() == nil {
			fails++
			retry = time.Now().Add(min(time.Duration(fails*fails)*time.Minute, 6*time.Hour))
			a.log.Warn("update failed", "err", err, "next_try", retry.Format(time.RFC3339))
			if fails >= 3 && !alerted {
				alerted = true
				a.Alerts.Send(alert.Alert{Event: "update_failed", Severity: alert.Warning, Title: "Security data can't be updated", Message: err.Error() + "\nThe last good copy is still in use."})
			}
			continue
		}
		fails, alerted, retry = 0, false, time.Time{}
	}
}

func (a *App) hourly() {
	s, err := a.Store.Settings()
	if err != nil {
		a.log.Error("read settings", "err", err)
		return
	}
	now := time.Now()
	if err := a.Store.Prune(now, s.LogDays, maxLogRows); err != nil {
		a.log.Error("remove old records", "err", err)
	}
	today := now.UTC().Format("2006-01-02")
	if last, _ := a.Store.Get("last_daily"); last != today {
		if _, err := a.Store.Backup(backupsKept); err != nil {
			a.log.Error("daily backup", "err", err)
		}
		a.checkUploaded(now)
		a.Store.Set("last_daily", today)
	}
}

// Leaf returns the first certificate in a PEM pair, checking that the key fits.
func Leaf(c model.Certificate) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

func (a *App) checkUploaded(now time.Time) {
	list, err := store.List[model.Certificate](a.Store)
	if err != nil {
		return
	}
	for _, c := range list {
		leaf, err := Leaf(c)
		if err != nil || leaf.NotAfter.Sub(now) > 14*24*time.Hour {
			continue
		}
		a.Alerts.Send(alert.Alert{Event: "cert", Severity: alert.Problem, Title: "Uploaded certificate " + c.Name + " is about to expire",
			Message: "It covers " + strings.Join(leaf.DNSNames, ", ") + " and ends on " + leaf.NotAfter.Format("2 January 2006") + ". Upload a new one."})
	}
}

// Close stops everything and saves what is left.
func (a *App) Close() {
	a.Streams.Close()
	a.Certs.Close()
	a.Guard.Wait()
	a.Book.Close()
	a.Store.Close()
}
