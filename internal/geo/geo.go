// Package geo looks up the country and network an address belongs to, and
// keeps the data files behind those lookups up to date.
package geo

import (
	"archive/tar"
	"compress/gzip"
	"context"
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

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/blujay8teen/portcullis/internal/model"
)

// Info is what is known about an address. Country is empty when unknown.
type Info struct {
	Country string `json:"country"`
	ASN     uint32 `json:"asn"`
	Network string `json:"network"`
}

// Status describes the installed data.
type Status struct {
	Source         string    `json:"source"`
	CountryReady   bool      `json:"country_ready"`
	NetworkReady   bool      `json:"network_ready"`
	CountryBuilt   time.Time `json:"country_built"`
	CheckedAt      time.Time `json:"checked_at"`
	LastError      string    `json:"last_error"`
	UpdateInFlight bool      `json:"updating"`
}

const maxSize = 200 << 20 // far above any real file; stops a runaway download

// Manager owns the data files.
type Manager struct {
	dir     string
	client  *http.Client
	country atomic.Pointer[maxminddb.Reader]
	asn     atomic.Pointer[maxminddb.Reader]

	updating sync.Mutex
	mu       sync.Mutex
	status   Status
}

// New loads any data already on disk.
func New(dir string, client *http.Client) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, client: client}
	for name, ptr := range map[string]*atomic.Pointer[maxminddb.Reader]{"country": &m.country, "asn": &m.asn} {
		if r, err := openDB(m.path(name)); err == nil {
			ptr.Store(r)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "source")); err == nil {
		m.status.Source = strings.TrimSpace(string(b))
	}
	return m, nil
}

func (m *Manager) path(name string) string { return filepath.Join(m.dir, name+".mmdb") }

func openDB(path string) (*maxminddb.Reader, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return maxminddb.OpenBytes(b)
}

// Lookup returns what is known about an address.
func (m *Manager) Lookup(a netip.Addr) Info {
	a = a.Unmap()
	var out Info
	if db := m.country.Load(); db != nil {
		var rec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if err := db.Lookup(a).Decode(&rec); err == nil {
			// DB-IP uses ZZ for addresses that belong to no country.
			if rec.Country.ISOCode != "ZZ" {
				out.Country = rec.Country.ISOCode
			}
		}
	}
	if db := m.asn.Load(); db != nil {
		var rec struct {
			ASN uint32 `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if err := db.Lookup(a).Decode(&rec); err == nil {
			out.ASN, out.Network = rec.ASN, rec.Org
		}
	}
	return out
}

// Ready reports whether country lookups work.
func (m *Manager) Ready() bool { return m.country.Load() != nil }

// Status returns the state of the data.
func (m *Manager) Status() Status {
	m.mu.Lock()
	s := m.status
	m.mu.Unlock()
	if db := m.country.Load(); db != nil {
		s.CountryReady, s.CountryBuilt = true, db.Metadata.BuildTime().UTC()
	}
	s.NetworkReady = m.asn.Load() != nil
	return s
}

// NeedsUpdate reports whether the data is missing, from another source, or due
// for its weekly check.
func (m *Manager) NeedsUpdate(source string, now time.Time) bool {
	s := m.Status()
	if !s.CountryReady || !s.NetworkReady || s.Source != source {
		return true
	}
	fi, err := os.Stat(m.path("country"))
	return err != nil || now.Sub(fi.ModTime()) > 7*24*time.Hour
}

// Update downloads fresh data. The old data stays in use until the new files
// have been checked.
func (m *Manager) Update(ctx context.Context, s model.Settings) error {
	m.updating.Lock()
	defer m.updating.Unlock()
	m.setStatus(func(st *Status) { st.UpdateInFlight = true })
	err := m.update(ctx, s)
	m.setStatus(func(st *Status) {
		st.UpdateInFlight, st.CheckedAt, st.LastError = false, time.Now().UTC(), ""
		if err != nil {
			st.LastError = err.Error()
		} else {
			st.Source = s.GeoSource
			os.WriteFile(filepath.Join(m.dir, "source"), []byte(s.GeoSource), 0o600)
		}
	})
	return err
}

func (m *Manager) setStatus(f func(*Status)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(&m.status)
}

func (m *Manager) update(ctx context.Context, s model.Settings) error {
	for _, part := range []struct {
		name, dbip, maxmind string
		ptr                 *atomic.Pointer[maxminddb.Reader]
	}{
		{"country", "country", "GeoLite2-Country", &m.country},
		{"asn", "asn", "GeoLite2-ASN", &m.asn},
	} {
		tmp := m.path(part.name) + ".tmp"
		var err error
		if s.GeoSource == "maxmind" {
			err = m.fetch(ctx, "https://download.maxmind.com/geoip/databases/"+part.maxmind+"/download?suffix=tar.gz", tmp, true, s.MaxMindAccount, s.MaxMindLicense)
		} else {
			err = m.fetchDBIP(ctx, part.dbip, tmp)
		}
		if err != nil {
			os.Remove(tmp)
			return fmt.Errorf("download %s data: %w", part.name, err)
		}
		db, err := openDB(tmp)
		if err == nil {
			err = check(db, part.name)
		}
		if err != nil {
			os.Remove(tmp)
			return fmt.Errorf("the downloaded %s data is not usable: %w", part.name, err)
		}
		if err := os.Rename(tmp, m.path(part.name)); err != nil {
			return err
		}
		part.ptr.Store(db)
	}
	return nil
}

// check makes sure a file answers a lookup whose result never changes.
func check(db *maxminddb.Reader, name string) error {
	r := db.Lookup(netip.MustParseAddr("8.8.8.8"))
	if r.Err() != nil {
		return r.Err()
	}
	if !r.Found() || db.Metadata.NodeCount < 1000 {
		return fmt.Errorf("the %s file is incomplete", name)
	}
	return nil
}

// fetchDBIP tries this month's file, then last month's, because the new one
// appears a little after the month starts.
func (m *Manager) fetchDBIP(ctx context.Context, kind, dst string) error {
	now := time.Now().UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var err error
	for _, t := range []time.Time{first, first.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz", kind, t.Format("2006-01"))
		if err = m.fetch(ctx, url, dst, false, "", ""); err == nil {
			return nil
		}
	}
	return err
}

func (m *Manager) fetch(ctx context.Context, url, dst string, isTar bool, user, pass string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		return errors.New("the account ID or licence key was refused")
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered %s", res.Status)
	}
	gz, err := gzip.NewReader(res.Body)
	if err != nil {
		return err
	}
	var src io.Reader = gz
	if isTar {
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err != nil {
				return errors.New("no database inside the archive")
			}
			if strings.HasSuffix(h.Name, ".mmdb") {
				src = tr
				break
			}
		}
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(src, maxSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxSize {
		err = errors.New("the file is too large")
	}
	return err
}
