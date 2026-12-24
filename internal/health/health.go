// Package health watches whether the apps behind the proxy are reachable.
package health

import (
	"context"
	"maps"
	"net"
	"sync"
	"time"
)

// Target is one app to watch.
type Target struct {
	Key     string // "host:3" or "stream:4"
	Name    string
	Address string
}

// Status is what the last check found.
type Status struct {
	Up        bool      `json:"up"`
	Since     time.Time `json:"since"`
	CheckedAt time.Time `json:"checked_at"`
	LatencyMS int64     `json:"latency_ms"`
	Error     string    `json:"error"`
	failures  int
	address   string
}

// Monitor checks apps on a schedule.
type Monitor struct {
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
	onChange func(t Target, up bool, err string)

	mu      sync.Mutex
	targets []Target
	status  map[string]Status
	kick    chan struct{}
}

// Interval is the time between checks. An app counts as down after Failures
// checks in a row, so a quick restart doesn't raise an alert.
const (
	Interval = 30 * time.Second
	Failures = 3
)

// New creates a monitor.
func New(dial func(ctx context.Context, network, address string) (net.Conn, error), onChange func(Target, bool, string)) *Monitor {
	return &Monitor{dial: dial, onChange: onChange, status: map[string]Status{}, kick: make(chan struct{}, 1)}
}

// Configure replaces the list of apps and checks new ones straight away.
func (m *Monitor) Configure(ts []Target) {
	m.mu.Lock()
	m.targets = ts
	keep := map[string]Status{}
	for _, t := range ts {
		if s, ok := m.status[t.Key]; ok && s.address == t.Address {
			keep[t.Key] = s
		}
	}
	m.status = keep
	m.mu.Unlock()
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Statuses returns the last result for every app.
func (m *Monitor) Statuses() map[string]Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.status)
}

// Run checks apps until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(Interval)
	defer t.Stop()
	for {
		m.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.kick:
		}
	}
}

func (m *Monitor) round(ctx context.Context) {
	m.mu.Lock()
	ts := m.targets
	m.mu.Unlock()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16)
	for _, t := range ts {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			m.check(ctx, t)
		})
	}
	wg.Wait()
}

func (m *Monitor) check(ctx context.Context, t Target) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := m.dial(cctx, "tcp", t.Address)
	took := time.Since(start)
	if err == nil {
		c.Close()
	}
	if ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	old, known := m.status[t.Key]
	now := time.Now().UTC()
	s := Status{Up: err == nil, Since: old.Since, CheckedAt: now, address: t.Address}
	if err == nil {
		s.LatencyMS = took.Milliseconds()
	} else {
		s.Error, s.failures = err.Error(), old.failures+1
		// The first check decides at once; later ones need several failures.
		s.Up = known && old.Up && s.failures < Failures
	}
	changed := known && s.Up != old.Up
	if !known || changed {
		s.Since = now
	}
	current := false
	for _, x := range m.targets {
		current = current || x == t
	}
	if current {
		m.status[t.Key] = s
	}
	m.mu.Unlock()
	if changed && current && m.onChange != nil {
		m.onChange(t, s.Up, s.Error)
	}
}
