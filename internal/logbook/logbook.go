// Package logbook records traffic without slowing it down. Entries are queued
// and written in batches; if the queue fills up during an attack, individual
// entries are dropped but the totals stay correct.
package logbook

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blujay8teen/portcullis/internal/store"
)

// Logbook queues traffic records.
type Logbook struct {
	st      *store.Store
	log     *slog.Logger
	queue   chan store.LogEntry
	all     atomic.Bool // also keep ordinary allowed requests
	dropped atomic.Int64
	done    chan struct{}
	stopped chan struct{}
	mu      sync.Mutex
	stats   map[store.StatKey]store.StatVal
	repeats map[string]time.Time
}

// New starts a logbook.
func New(st *store.Store, log *slog.Logger) *Logbook {
	l := &Logbook{
		st: st, log: log, queue: make(chan store.LogEntry, 8192),
		done: make(chan struct{}), stopped: make(chan struct{}),
		stats: map[store.StatKey]store.StatVal{}, repeats: map[string]time.Time{},
	}
	l.all.Store(true)
	go l.run()
	return l
}

// KeepAll chooses whether ordinary allowed requests are kept.
func (l *Logbook) KeepAll(v bool) { l.all.Store(v) }

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Add records one request or connection.
func (l *Logbook) Add(e store.LogEntry) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	// Everything here came from a stranger, so nothing is stored unbounded.
	e.Host, e.Path, e.UserAgent = clip(e.Host, 253), clip(e.Path, 1024), clip(e.UserAgent, 300)
	e.Method, e.Detail = clip(e.Method, 16), clip(e.Detail, 4000)

	k := store.StatKey{Hour: e.At.Truncate(time.Hour).Unix(), Target: e.Target, Country: e.Country, Action: e.Action, Reason: e.Reason}
	l.mu.Lock()
	v := l.stats[k]
	v.Count++
	v.Bytes += e.Bytes
	l.stats[k] = v
	keep := l.all.Load() || e.Action != "allowed"
	if keep && (e.Reason == "banned" || e.Reason == "blocklist") {
		// A banned address can retry thousands of times; once a minute is
		// enough to show that it is still trying.
		id := e.IP + e.Reason
		if t, ok := l.repeats[id]; ok && e.At.Sub(t) < time.Minute {
			keep = false
		} else {
			l.repeats[id] = e.At
		}
	}
	l.mu.Unlock()
	if !keep {
		return
	}
	select {
	case l.queue <- e:
	default:
		l.dropped.Add(1)
	}
}

func (l *Logbook) run() {
	defer close(l.stopped)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var batch []store.LogEntry
	flush := func() {
		l.mu.Lock()
		stats := l.stats
		l.stats = map[store.StatKey]store.StatVal{}
		cut := time.Now().Add(-time.Minute)
		for k, at := range l.repeats {
			if at.Before(cut) {
				delete(l.repeats, k)
			}
		}
		l.mu.Unlock()
		if n := l.dropped.Swap(0); n > 0 {
			l.log.Warn("traffic is arriving faster than it can be logged", "entries_dropped", n)
		}
		if len(batch) == 0 && len(stats) == 0 {
			return
		}
		if err := l.st.WriteLog(batch, stats); err != nil {
			l.log.Error("write traffic log", "err", err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case e := <-l.queue:
			if batch = append(batch, e); len(batch) >= 2000 {
				flush()
			}
		case <-t.C:
			flush()
		case <-l.done:
			for {
				select {
				case e := <-l.queue:
					batch = append(batch, e)
					continue
				default:
				}
				flush()
				return
			}
		}
	}
}

// Close writes what is left and stops.
func (l *Logbook) Close() {
	close(l.done)
	<-l.stopped
}
