// Package guard decides whether an address may connect. Websites and raw port
// forwards both go through it, so a rule means the same thing everywhere.
package guard

import (
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/blujay8teen/portcullis/internal/blocklist"
	"github.com/blujay8teen/portcullis/internal/geo"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/netid"
	"github.com/blujay8teen/portcullis/internal/store"
)

// Reasons a connection can be refused. They are stored in the log and shown
// in the interface, which holds the wording.
const (
	ReasonBanned      = "banned"
	ReasonBlocklist   = "blocklist"
	ReasonAccess      = "access_list"
	ReasonCountry     = "country"
	ReasonNetwork     = "network"
	ReasonUnknown     = "unknown_location"
	ReasonHidden      = "hidden_address"
	ReasonRate        = "rate_limit"
	ReasonConnections = "too_many_connections"
	ReasonWAF         = "attack_filter"
	ReasonProbe       = "probe"
	ReasonPath        = "path_rule"
	ReasonUnknownHost = "unknown_host"
	ReasonBody        = "body_too_large"
	ReasonLogin       = "failed_login"
	ReasonDown        = "app_unreachable"
)

// Strike is a kind of misbehaviour that counts towards a ban.
type Strike int

const (
	StrikeLogin Strike = iota
	StrikeProbe
	StrikeWAF
	StrikeRate
)

var strikeText = map[Strike]string{
	StrikeLogin: "Too many failed sign-ins",
	StrikeProbe: "Searching for weaknesses",
	StrikeWAF:   "Repeated attack attempts",
	StrikeRate:  "Far too many requests",
}

// Visitor is an address and everything known about it.
type Visitor struct {
	Addr  netip.Addr
	Kind  netid.Kind
	Never bool // on the never-block list
	geo.Info
	unnamed bool // came through a proxy that didn't say who they are
}

// Exempt reports whether bans, blocklists, geofilters and rate limits are
// skipped for this visitor. Access lists still apply.
func (v Visitor) Exempt() bool { return v.Kind == netid.LAN || v.Never }

// Access is a compiled access list.
type Access struct{ allow, deny []netip.Prefix }

// CompileAccess prepares an access list for matching.
func CompileAccess(a model.AccessList) *Access {
	return &Access{prefixes(a.Allow), prefixes(a.Deny)}
}

func prefixes(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		if p, err := model.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Permits applies the list: deny wins, and any allow entry excludes the rest.
// An address that hides the real visitor is covered only by an entry for
// exactly that address. Otherwise allowing the home network's range would also
// allow every stranger the router or a proxy there stands in for.
func (a *Access) Permits(v Visitor) bool {
	if contains(a.deny, v.Addr) {
		return false
	}
	if v.Kind == netid.Gateway && len(a.allow) > 0 {
		return slices.Contains(a.allow, netip.PrefixFrom(v.Addr, v.Addr.BitLen()))
	}
	return len(a.allow) == 0 || contains(a.allow, v.Addr)
}

// Policy is the set of rules for one website or port.
type Policy struct {
	Geo    model.GeoPolicy
	Access *Access
}

type config struct {
	never, proxies []netip.Prefix
	hiding         []netip.Prefix
	gatewayIsLAN   bool
	ban            model.BanSettings
}

type strikeKey struct {
	key  netip.Prefix
	kind Strike
}

// Locator finds the country and network of an address.
type Locator interface{ Lookup(netip.Addr) geo.Info }

// Guard holds the state shared by every rule.
type Guard struct {
	class *netid.Classifier
	geo   Locator
	lists *blocklist.Manager
	store *store.Store
	log   *slog.Logger
	cfg   atomic.Pointer[config]

	banMu  sync.RWMutex
	exact  map[netip.Prefix]time.Time // /32 and /64; zero time means forever
	ranges map[netip.Prefix]time.Time

	strikeMu sync.Mutex
	strikes  map[strikeKey][]strike

	rateMu  sync.Mutex
	buckets map[bucketKey]*bucket

	// OnBan is called after an automatic ban has been stored.
	OnBan func(store.Ban, Visitor)
	// OnChange is called when an address that may be connected has been
	// banned. It must not block.
	OnChange func()
	now      func() time.Time
	wg       sync.WaitGroup
}

type strike struct {
	at      time.Time
	planted bool // may have been caused by another website; see RecordPlanted
}

type bucketKey struct {
	scope string
	key   netip.Prefix
}

type bucket struct {
	lim  *rate.Limiter
	seen time.Time
}

// New creates a guard and loads the bans in force.
func New(class *netid.Classifier, g Locator, lists *blocklist.Manager, st *store.Store, log *slog.Logger) (*Guard, error) {
	gd := &Guard{
		class: class, geo: g, lists: lists, store: st, log: log, now: time.Now,
		exact: map[netip.Prefix]time.Time{}, ranges: map[netip.Prefix]time.Time{},
		strikes: map[strikeKey][]strike{}, buckets: map[bucketKey]*bucket{},
	}
	gd.Configure(model.DefaultSettings())
	bans, err := st.Bans(time.Now())
	if err != nil {
		return nil, err
	}
	for _, b := range bans {
		gd.remember(b.Prefix, b.ExpiresAt)
	}
	return gd, nil
}

// Configure applies the global settings.
func (g *Guard) Configure(s model.Settings) {
	g.cfg.Store(&config{
		never: prefixes(s.NeverBlock), proxies: prefixes(s.TrustedProxies), hiding: prefixes(s.HidingAddresses),
		gatewayIsLAN: s.GatewayTreatment == "lan", ban: s.Ban,
	})
}

// Key is the unit that bans and limits apply to: one IPv4 address, or the /64
// that a single IPv6 connection is normally given.
func Key(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	return netip.PrefixFrom(a, 64).Masked()
}

// Identify gathers what is known about an address.
func (g *Guard) Identify(a netip.Addr) Visitor {
	a = a.Unmap().WithZone("")
	c := g.cfg.Load()
	v := Visitor{Addr: a, Kind: g.class.Classify(a), Never: contains(c.never, a)}
	if v.Kind == netid.LAN && contains(c.hiding, a) {
		v.Kind = netid.Gateway
	}
	if v.Kind == netid.Gateway && c.gatewayIsLAN {
		v.Kind = netid.LAN
	}
	if v.Kind == netid.Public {
		v.Info = g.geo.Lookup(a)
	}
	return v
}

// Hidden describes a visitor whose trusted proxy didn't say who they are. All
// that is known is the proxy's address, which earns them nothing.
func (g *Guard) Hidden(proxy netip.Addr) Visitor {
	return Visitor{Addr: proxy.Unmap().WithZone(""), Kind: netid.Gateway, unnamed: true}
}

// Again looks up a visitor who is already connected, in case the settings or
// the location data have changed.
func (g *Guard) Again(v Visitor) Visitor {
	if v.unnamed {
		return v
	}
	return g.Identify(v.Addr)
}

// IsTrustedProxy reports whether an address may tell us who the visitor is.
func (g *Guard) IsTrustedProxy(a netip.Addr) bool {
	return contains(g.cfg.Load().proxies, a.Unmap())
}

// CheckAddress applies the rules that are the same for every website: bans
// and blocklists.
func (g *Guard) CheckAddress(v Visitor) (reason, detail string) {
	if v.Exempt() || v.Kind != netid.Public {
		return "", ""
	}
	if g.banned(v.Addr) {
		return ReasonBanned, ""
	}
	if name, ok := g.lists.Match(v.Addr); ok {
		return ReasonBlocklist, name
	}
	return "", ""
}

// Check applies every address rule for one website or port. An empty reason
// means the visitor may connect.
func (g *Guard) Check(v Visitor, p Policy) (reason, detail string) {
	if reason, detail = g.CheckAddress(v); reason != "" {
		return reason, detail
	}
	if p.Access != nil && !p.Access.Permits(v) {
		return ReasonAccess, ""
	}
	if v.Exempt() || p.Geo.Mode == model.GeoOff && len(p.Geo.BlockedASNs) == 0 {
		return "", ""
	}
	if v.ASN != 0 && slices.Contains(p.Geo.BlockedASNs, v.ASN) {
		return ReasonNetwork, v.Network
	}
	if p.Geo.Mode == model.GeoOff {
		return "", ""
	}
	if v.Country == "" {
		if !p.Geo.BlockUnknown {
			return "", ""
		}
		if v.Kind == netid.Gateway {
			return ReasonHidden, ""
		}
		return ReasonUnknown, ""
	}
	if slices.Contains(p.Geo.Countries, v.Country) != (p.Geo.Mode == model.GeoAllow) {
		return ReasonCountry, ""
	}
	return "", ""
}

// Allow takes one token from a visitor's bucket for a website.
func (g *Guard) Allow(scope string, v Visitor, r model.RateLimit) bool {
	if v.Exempt() {
		return true
	}
	k := bucketKey{scope, Key(v.Addr)}
	now := g.now()
	g.rateMu.Lock()
	b := g.buckets[k]
	if b == nil {
		b = &bucket{lim: rate.NewLimiter(rate.Limit(r.PerSecond), r.Burst)}
		g.buckets[k] = b
	}
	b.seen = now
	g.rateMu.Unlock()
	if b.lim.Burst() != r.Burst || b.lim.Limit() != rate.Limit(r.PerSecond) {
		b.lim.SetLimitAt(now, rate.Limit(r.PerSecond))
		b.lim.SetBurstAt(now, r.Burst)
	}
	return b.lim.AllowN(now, 1)
}

// ---- bans ----

func (g *Guard) banned(a netip.Addr) bool {
	now := g.now()
	live := func(t time.Time) bool { return t.IsZero() || t.After(now) }
	g.banMu.RLock()
	defer g.banMu.RUnlock()
	if t, ok := g.exact[Key(a)]; ok && live(t) {
		return true
	}
	for p, t := range g.ranges {
		if p.Contains(a) && live(t) {
			return true
		}
	}
	return false
}

func (g *Guard) remember(p netip.Prefix, expires *time.Time) {
	var t time.Time
	if expires != nil {
		t = *expires
	}
	g.banMu.Lock()
	defer g.banMu.Unlock()
	if p == Key(p.Addr()) {
		g.exact[p] = t
	} else {
		g.ranges[p] = t
	}
}

// Ban refuses an address or range. A zero duration means until lifted.
func (g *Guard) Ban(p netip.Prefix, d time.Duration, source, reason string) (store.Ban, error) {
	b := store.Ban{Prefix: p, Source: source, Reason: reason, CreatedAt: g.now().UTC()}
	if d > 0 {
		t := b.CreatedAt.Add(d)
		b.ExpiresAt = &t
	}
	if g.class.Classify(p.Addr()) == netid.Public {
		b.Country = g.geo.Lookup(p.Addr()).Country
	}
	return g.put(b)
}

func (g *Guard) put(b store.Ban) (store.Ban, error) {
	g.remember(b.Prefix, b.ExpiresAt)
	if g.OnChange != nil {
		g.OnChange()
	}
	return g.store.PutBan(b)
}

// Unban lifts a ban.
func (g *Guard) Unban(id int64) (netip.Prefix, error) {
	p, err := g.store.DeleteBan(id)
	if err != nil {
		return p, err
	}
	g.banMu.Lock()
	delete(g.exact, p)
	delete(g.ranges, p)
	g.banMu.Unlock()
	g.strikeMu.Lock()
	for k := range g.strikes {
		if p.Overlaps(k.key) {
			delete(g.strikes, k)
		}
	}
	g.strikeMu.Unlock()
	return p, nil
}

const (
	maxBan = 30 * 24 * time.Hour
	// plantedBan is long enough to slow an attacker down, and short enough not
	// to matter much to somebody who was tricked.
	plantedBan = 5 * time.Minute
)

// Record counts misbehaviour and bans the address once it passes the limit.
// Local addresses are never banned, and neither is a gateway, because that
// would shut out every visitor behind it.
func (g *Guard) Record(v Visitor, kind Strike) { g.record(v, kind, false) }

// RecordPlanted is Record for a request that a page on another website may have
// made the visitor's browser send. It counts, because an attacker can make any
// request look like that, but a ban that rests only on such requests is short
// and doesn't make later ones longer.
func (g *Guard) RecordPlanted(v Visitor, kind Strike) { g.record(v, kind, true) }

func (g *Guard) record(v Visitor, kind Strike, planted bool) {
	c := g.cfg.Load()
	if !c.ban.Enabled || v.Exempt() || v.Kind != netid.Public || contains(c.proxies, v.Addr) {
		return
	}
	limit := map[Strike]int{StrikeLogin: c.ban.LoginFailures, StrikeProbe: c.ban.Probes, StrikeWAF: c.ban.WAFHits, StrikeRate: c.ban.RateHits}[kind]
	now := g.now()
	k := strikeKey{Key(v.Addr), kind}

	g.strikeMu.Lock()
	times := append(g.strikes[k], strike{now, planted})
	cut := now.Add(-time.Duration(c.ban.WindowMinutes) * time.Minute)
	for len(times) > 0 && times[0].at.Before(cut) {
		times = times[1:]
	}
	if len(times) < limit {
		g.strikes[k] = times
		g.strikeMu.Unlock()
		return
	}
	delete(g.strikes, k)
	g.strikeMu.Unlock()

	// Refuse the address at once, then work out the final length without
	// making the request wait for the database.
	base := time.Duration(c.ban.BanMinutes) * time.Minute
	brief := !slices.ContainsFunc(times, func(s strike) bool { return !s.planted })
	if brief {
		base = min(base, plantedBan)
	}
	t := now.Add(base)
	g.remember(k.key, &t)
	g.wg.Go(func() {
		d := base
		if c.ban.Escalate && !brief {
			n, err := g.store.PriorBans(k.key, now.AddDate(0, 0, -30))
			if err != nil {
				g.log.Error("read ban history", "err", err)
			}
			d = time.Duration(math.Min(float64(base)*math.Pow(2, float64(n)), float64(max(base, maxBan))))
		}
		until := now.UTC().Add(d)
		b, err := g.put(store.Ban{Prefix: k.key, Source: "auto", Reason: strikeText[kind], Country: v.Country, CreatedAt: now.UTC(), ExpiresAt: &until, Brief: brief})
		if err != nil {
			g.log.Error("save ban", "err", err)
			return
		}
		g.log.Info("address banned", "address", k.key, "for", d, "reason", strikeText[kind])
		if g.OnBan != nil {
			g.OnBan(b, v)
		}
	})
}

// Wait blocks until bans in progress have been stored.
func (g *Guard) Wait() { g.wg.Wait() }

// Sweep forgets state that no longer matters. Call it every minute.
func (g *Guard) Sweep() {
	now := g.now()
	g.banMu.Lock()
	for _, m := range []map[netip.Prefix]time.Time{g.exact, g.ranges} {
		for p, t := range m {
			if !t.IsZero() && t.Before(now) {
				delete(m, p)
			}
		}
	}
	g.banMu.Unlock()

	cut := now.Add(-time.Duration(g.cfg.Load().ban.WindowMinutes) * time.Minute)
	g.strikeMu.Lock()
	for k, ts := range g.strikes {
		if ts[len(ts)-1].at.Before(cut) {
			delete(g.strikes, k)
		}
	}
	g.strikeMu.Unlock()

	g.rateMu.Lock()
	for k, b := range g.buckets {
		// A bucket that has refilled is the same as a new one.
		if now.Sub(b.seen) > time.Minute && b.lim.TokensAt(now) >= float64(b.lim.Burst()) {
			delete(g.buckets, k)
		}
	}
	g.rateMu.Unlock()
}

// ---- connection counting ----

// Counter limits simultaneous connections per address.
type Counter struct {
	mu    sync.Mutex
	n     map[netip.Prefix]int
	total int
}

// NewCounter returns an empty counter.
func NewCounter() *Counter { return &Counter{n: map[netip.Prefix]int{}} }

// Acquire takes a place, or returns false when a limit is reached. A limit of
// zero is not applied.
func (c *Counter) Acquire(a netip.Addr, perAddr, total int) bool {
	k := Key(a)
	c.mu.Lock()
	defer c.mu.Unlock()
	if (perAddr > 0 && c.n[k] >= perAddr) || (total > 0 && c.total >= total) {
		return false
	}
	c.n[k]++
	c.total++
	return true
}

// Release gives a place back.
func (c *Counter) Release(a netip.Addr) {
	k := Key(a)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total--
	if c.n[k]--; c.n[k] <= 0 {
		delete(c.n, k)
	}
}

// Total is the number of places in use.
func (c *Counter) Total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}
