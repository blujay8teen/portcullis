// Package blocklist downloads public lists of hostile addresses and answers
// whether an address is on any of them.
package blocklist

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"

	"github.com/blujay8teen/portcullis/internal/model"
)

// Defaults are the lists offered on a new installation.
func Defaults() []model.Blocklist {
	return []model.Blocklist{
		{Enabled: true, Builtin: true, Name: "Spamhaus DROP", URL: "https://www.spamhaus.org/drop/drop_v4.json",
			Description: "Networks controlled by criminals. Very few false positives."},
		{Enabled: true, Builtin: true, Name: "Spamhaus DROP (IPv6)", URL: "https://www.spamhaus.org/drop/drop_v6.json",
			Description: "The IPv6 version of the same list."},
		{Enabled: true, Builtin: true, Name: "FireHOL Level 1", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
			Description: "A combination of cautious lists, meant to be safe for any server."},
		{Enabled: true, Builtin: true, Name: "blocklist.de", URL: "https://lists.blocklist.de/lists/all.txt",
			Description: "Addresses reported for attacks in the last 48 hours."},
		{Enabled: true, Builtin: true, Name: "CINS Army", URL: "https://cinsscore.com/list/ci-badguys.txt",
			Description: "Addresses with a poor reputation across the Sentinel network."},
		{Enabled: true, Builtin: true, Name: "Emerging Threats", URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
			Description: "Machines known to have been compromised."},
		{Enabled: false, Builtin: true, Name: "Tor exit nodes", URL: "https://check.torproject.org/torbulkexitlist",
			Description: "Blocks visitors using the Tor network. Turn on only if none of your users need it."},
	}
}

const (
	maxBytes   = 32 << 20
	maxEntries = 1_000_000
	// Refresh is how often each list is downloaded again.
	Refresh = 12 * time.Hour
)

// Status describes one downloaded list.
type Status struct {
	Entries   int       `json:"entries"`
	UpdatedAt time.Time `json:"updated_at"`
	LastError string    `json:"last_error"`
}

type list struct {
	id   int64
	name string
	set  *netipx.IPSet
}

// Manager holds the downloaded lists.
type Manager struct {
	dir    string
	client *http.Client
	active atomic.Pointer[[]list]

	mu     sync.Mutex // guards the fields below
	sets   map[int64]*netipx.IPSet
	urls   map[int64]string
	status map[int64]Status
	conf   []model.Blocklist
	syncMu sync.Mutex // one refresh at a time
}

// New creates a manager that caches lists in dir.
func New(dir string, client *http.Client) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, client: client, sets: map[int64]*netipx.IPSet{}, urls: map[int64]string{}, status: map[int64]Status{}}
	m.active.Store(&[]list{})
	return m, nil
}

// Match returns the name of the first list containing an address.
func (m *Manager) Match(a netip.Addr) (string, bool) {
	a = a.Unmap()
	for _, l := range *m.active.Load() {
		if l.set.Contains(a) {
			return l.name, true
		}
	}
	return "", false
}

func (m *Manager) file(id int64) string { return filepath.Join(m.dir, fmt.Sprintf("%d.txt", id)) }

// Configure applies the current subscriptions, using cached copies at once.
// Call Refresh afterwards to download anything missing or out of date.
func (m *Manager) Configure(lists []model.Blocklist) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.conf = lists
	keep := map[int64]bool{}
	for _, l := range lists {
		keep[l.ID] = true
		if old, ok := m.urls[l.ID]; ok && old != l.URL {
			delete(m.sets, l.ID)
			delete(m.status, l.ID)
			os.Remove(m.file(l.ID))
		}
		m.urls[l.ID] = l.URL
		if l.Enabled && m.sets[l.ID] == nil {
			m.loadCached(l.ID)
		}
	}
	for id := range m.urls {
		if !keep[id] {
			delete(m.sets, id)
			delete(m.urls, id)
			delete(m.status, id)
			os.Remove(m.file(id))
		}
	}
	m.publish()
}

// loadCached reads a saved copy. The first line records which URL it came
// from, so that a list edited while the program was stopped isn't mixed up.
func (m *Manager) loadCached(id int64) {
	f, err := os.Open(m.file(id))
	if err != nil {
		return
	}
	defer f.Close()
	r := bufio.NewReader(f)
	first, _ := r.ReadString('\n')
	if strings.TrimSpace(first) != "# "+m.urls[id] {
		return
	}
	set, n, err := Parse(r)
	if err != nil {
		return
	}
	st := Status{Entries: n}
	if fi, err := f.Stat(); err == nil {
		st.UpdatedAt = fi.ModTime().UTC()
	}
	m.sets[id], m.status[id] = set, st
}

func (m *Manager) publish() {
	out := []list{}
	for _, l := range m.conf {
		if s := m.sets[l.ID]; l.Enabled && s != nil {
			out = append(out, list{l.ID, l.Name, s})
		}
	}
	m.active.Store(&out)
}

// Statuses returns the state of every list.
func (m *Manager) Statuses() map[int64]Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int64]Status, len(m.status))
	for k, v := range m.status {
		out[k] = v
	}
	return out
}

// Refresh downloads enabled lists that are due, or all of them when forced.
func (m *Manager) Refresh(ctx context.Context, force bool) error {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	m.mu.Lock()
	var due []model.Blocklist
	for _, l := range m.conf {
		if l.Enabled && (force || m.sets[l.ID] == nil || time.Since(m.status[l.ID].UpdatedAt) > Refresh) {
			due = append(due, l)
		}
	}
	m.mu.Unlock()

	var errs []error
	for _, l := range due {
		body, err := m.download(ctx, l.URL)
		var set *netipx.IPSet
		var n int
		if err == nil {
			set, n, err = Parse(strings.NewReader(string(body)))
		}
		if err == nil && n == 0 {
			err = errors.New("the list has no usable addresses")
		}
		m.mu.Lock()
		if m.urls[l.ID] != l.URL { // changed while downloading
			m.mu.Unlock()
			continue
		}
		if err != nil {
			st := m.status[l.ID]
			st.LastError = err.Error()
			m.status[l.ID] = st
			errs = append(errs, fmt.Errorf("%s: %w", l.Name, err))
		} else {
			m.sets[l.ID] = set
			m.status[l.ID] = Status{Entries: n, UpdatedAt: time.Now().UTC()}
			tmp := m.file(l.ID) + ".tmp"
			if os.WriteFile(tmp, append([]byte("# "+l.URL+"\n"), body...), 0o600) == nil {
				os.Rename(tmp, m.file(l.ID))
			}
			m.publish()
		}
		m.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (m *Manager) download(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err == nil && len(b) > maxBytes {
		err = errors.New("the list is too large")
	}
	return b, err
}

// Parse reads one address or range per line, as plain text or as Spamhaus
// JSON. Local addresses are removed whatever the list says, and ranges broad
// enough to look like a mistake are ignored.
func Parse(r io.Reader) (*netipx.IPSet, int, error) {
	var b netipx.IPSetBuilder
	n := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '{' {
			var rec struct {
				CIDR string `json:"cidr"`
			}
			if json.Unmarshal([]byte(line), &rec) != nil || rec.CIDR == "" {
				continue
			}
			line = rec.CIDR
		}
		if i := strings.IndexAny(line, " \t;#,"); i >= 0 {
			line = line[:i]
		}
		p, err := model.ParsePrefix(line)
		if err != nil {
			continue
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			continue
		}
		b.AddPrefix(p)
		if n++; n > maxEntries {
			return nil, 0, errors.New("the list has too many entries")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	for _, local := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128"} {
		b.RemovePrefix(netip.MustParsePrefix(local))
	}
	set, err := b.IPSet()
	return set, n, err
}
