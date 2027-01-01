package store

import (
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// ---- sessions ----

// Session is a signed-in browser. Only a hash of its token is stored.
type Session struct {
	TokenHash string    `json:"-"`
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
	ExpiresAt time.Time `json:"expires_at"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
	Current   bool      `json:"current"`
}

const sessionCols = "token_hash, created_at, last_seen, expires_at, ip, user_agent"

func scanSession(sc interface{ Scan(...any) error }) (Session, error) {
	var v Session
	var c, l, e int64
	err := sc.Scan(&v.TokenHash, &c, &l, &e, &v.IP, &v.UserAgent)
	v.CreatedAt, v.LastSeen, v.ExpiresAt = time.Unix(c, 0).UTC(), time.Unix(l, 0).UTC(), time.Unix(e, 0).UTC()
	if len(v.TokenHash) >= 12 {
		v.ID = v.TokenHash[:12]
	}
	return v, err
}

// AddSession stores a session.
func (s *Store) AddSession(v Session) error {
	_, err := s.db.Exec("INSERT INTO sessions("+sessionCols+") VALUES(?, ?, ?, ?, ?, ?)",
		v.TokenHash, v.CreatedAt.Unix(), v.LastSeen.Unix(), v.ExpiresAt.Unix(), v.IP, v.UserAgent)
	return err
}

// FindSession looks a session up by token hash.
func (s *Store) FindSession(hash string) (Session, error) {
	v, err := scanSession(s.db.QueryRow("SELECT "+sessionCols+" FROM sessions WHERE token_hash = ?", hash))
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	return v, err
}

// TouchSession records activity.
func (s *Store) TouchSession(hash string, at time.Time) error {
	_, err := s.db.Exec("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", at.Unix(), hash)
	return err
}

// Sessions lists every session, most recently used first.
func (s *Store) Sessions() ([]Session, error) {
	rows, err := s.db.Query("SELECT " + sessionCols + " FROM sessions ORDER BY last_seen DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		v, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeleteSession removes a session by token hash or short ID.
func (s *Store) DeleteSession(hashOrID string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE token_hash = ? OR substr(token_hash, 1, 12) = ?", hashOrID, hashOrID)
	return err
}

// DeleteSessionsExcept signs out every other browser. An empty hash signs out all.
func (s *Store) DeleteSessionsExcept(hash string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE token_hash <> ?", hash)
	return err
}

// PruneSessions removes sessions that have expired or been idle too long.
func (s *Store) PruneSessions(now time.Time, idle time.Duration) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?", now.Unix(), now.Add(-idle).Unix())
	return err
}

// ---- bans ----

// Ban is a refused address. A zero ExpiresAt means it never ends.
type Ban struct {
	ID        int64        `json:"id"`
	Prefix    netip.Prefix `json:"prefix"`
	Source    string       `json:"source"` // auto or manual
	Reason    string       `json:"reason"`
	Country   string       `json:"country"`
	CreatedAt time.Time    `json:"created_at"`
	ExpiresAt *time.Time   `json:"expires_at"`
	Brief     bool         `json:"-"` // leave it out of the history when storing it
}

// PutBan stores a ban, replacing any for the same address. Automatic bans are
// also added to the history that decides how long the next one lasts.
func (s *Store) PutBan(b Ban) (Ban, error) {
	var exp int64
	if b.ExpiresAt != nil {
		exp = b.ExpiresAt.Unix()
	}
	err := s.db.QueryRow(`INSERT INTO bans(prefix, source, reason, country, created_at, expires_at) VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(prefix) DO UPDATE SET source = excluded.source, reason = excluded.reason, country = excluded.country,
		created_at = excluded.created_at, expires_at = excluded.expires_at RETURNING id`,
		b.Prefix.String(), b.Source, b.Reason, b.Country, b.CreatedAt.Unix(), exp).Scan(&b.ID)
	if err != nil {
		return b, err
	}
	if b.Source == "auto" && !b.Brief {
		_, err = s.db.Exec("INSERT INTO ban_history(prefix, at) VALUES(?, ?)", b.Prefix.String(), b.CreatedAt.Unix())
	}
	return b, err
}

// PriorBans counts automatic bans for an address since a time.
func (s *Store) PriorBans(p netip.Prefix, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT count(*) FROM ban_history WHERE prefix = ? AND at >= ?", p.String(), since.Unix()).Scan(&n)
	return n, err
}

// Bans lists bans that are still in force, newest first.
func (s *Store) Bans(now time.Time) ([]Ban, error) {
	rows, err := s.db.Query("SELECT id, prefix, source, reason, country, created_at, expires_at FROM bans WHERE expires_at = 0 OR expires_at > ? ORDER BY created_at DESC, id DESC", now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ban{}
	for rows.Next() {
		var b Ban
		var p string
		var c, e int64
		if err := rows.Scan(&b.ID, &p, &b.Source, &b.Reason, &b.Country, &c, &e); err != nil {
			return nil, err
		}
		if b.Prefix, err = netip.ParsePrefix(p); err != nil {
			return nil, err
		}
		b.CreatedAt = time.Unix(c, 0).UTC()
		if e != 0 {
			t := time.Unix(e, 0).UTC()
			b.ExpiresAt = &t
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteBan lifts a ban and forgets the address's history, so that a mistaken
// ban doesn't make the next one longer.
func (s *Store) DeleteBan(id int64) (netip.Prefix, error) {
	var p string
	err := s.db.QueryRow("DELETE FROM bans WHERE id = ? RETURNING prefix", id).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) {
		return netip.Prefix{}, ErrNotFound
	}
	if err != nil {
		return netip.Prefix{}, err
	}
	if _, err := s.db.Exec("DELETE FROM ban_history WHERE prefix = ?", p); err != nil {
		return netip.Prefix{}, err
	}
	return netip.ParsePrefix(p)
}

// ---- audit ----

// AuditEntry records a change made by an administrator.
type AuditEntry struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail"`
}

// AddAudit stores an audit entry.
func (s *Store) AddAudit(e AuditEntry) error {
	_, err := s.db.Exec("INSERT INTO audit(at, actor, ip, action, target, detail) VALUES(?, ?, ?, ?, ?, ?)",
		e.At.Unix(), e.Actor, e.IP, e.Action, e.Target, e.Detail)
	return err
}

// Audit lists entries, newest first, starting below the given ID.
func (s *Store) Audit(before int64, limit int) ([]AuditEntry, error) {
	if before <= 0 {
		before = 1 << 62
	}
	rows, err := s.db.Query("SELECT id, at, actor, ip, action, target, detail FROM audit WHERE id < ? ORDER BY id DESC LIMIT ?", before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- traffic log ----

// LogEntry is one request or connection. Query strings are never recorded,
// because apps such as Jellyfin put access keys in them.
type LogEntry struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`   // http, tls, tcp or udp
	Target     string    `json:"target"` // "host:3", "stream:4" or ""
	Host       string    `json:"host"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	DurationMS int64     `json:"duration_ms"`
	Bytes      int64     `json:"bytes"`
	IP         string    `json:"ip"`
	Country    string    `json:"country"`
	ASN        uint32    `json:"asn"`
	Network    string    `json:"network"`
	UserAgent  string    `json:"user_agent"`
	Action     string    `json:"action"` // allowed, blocked or flagged
	Reason     string    `json:"reason"`
	Detail     string    `json:"detail"`
}

// StatKey identifies one hourly counter.
type StatKey struct {
	Hour                            int64
	Target, Country, Action, Reason string
}

// StatVal is what an hourly counter holds.
type StatVal struct{ Count, Bytes int64 }

// WriteLog stores a batch of entries and counters together.
func (s *Store) WriteLog(entries []LogEntry, stats map[StatKey]StatVal) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(entries) > 0 {
		st, err := tx.Prepare(`INSERT INTO log(at, kind, target, host, method, path, status, duration_ms, bytes, ip, country, asn, network, user_agent, action, reason, detail)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, e := range entries {
			if _, err := st.Exec(e.At.UnixMilli(), e.Kind, e.Target, e.Host, e.Method, e.Path, e.Status, e.DurationMS, e.Bytes, e.IP,
				e.Country, e.ASN, e.Network, e.UserAgent, e.Action, e.Reason, e.Detail); err != nil {
				return err
			}
		}
	}
	for k, v := range stats {
		if _, err := tx.Exec(`INSERT INTO stats(hour, target, country, action, reason, count, bytes) VALUES(?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO UPDATE SET count = count + excluded.count, bytes = bytes + excluded.bytes`,
			k.Hour, k.Target, k.Country, k.Action, k.Reason, v.Count, v.Bytes); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LogFilter narrows a log search. Empty fields match everything.
type LogFilter struct {
	Before  int64
	Limit   int
	Action  string // allowed, blocked, flagged or security (blocked and flagged)
	Reason  string
	Target  string
	Country string
	IP      string
	Search  string
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Log searches the traffic log, newest first.
func (s *Store) Log(f LogFilter) ([]LogEntry, error) {
	where, args := []string{"1 = 1"}, []any{}
	add := func(q string, a ...any) { where, args = append(where, q), append(args, a...) }
	if f.Before > 0 {
		add("id < ?", f.Before)
	}
	switch f.Action {
	case "":
	case "security":
		add("action IN ('blocked', 'flagged')")
	default:
		add("action = ?", f.Action)
	}
	if f.Reason != "" {
		add("reason = ?", f.Reason)
	}
	if f.Target != "" {
		add("target = ?", f.Target)
	}
	if f.Country != "" {
		add("country = ?", f.Country)
	}
	if f.IP != "" {
		add("ip = ?", f.IP)
	}
	if f.Search != "" {
		like := "%" + escapeLike(f.Search) + "%"
		add(`(host LIKE ? ESCAPE '\' OR path LIKE ? ESCAPE '\' OR ip LIKE ? ESCAPE '\' OR user_agent LIKE ? ESCAPE '\' OR network LIKE ? ESCAPE '\')`, like, like, like, like, like)
	}
	args = append(args, f.Limit)
	rows, err := s.db.Query(`SELECT id, at, kind, target, host, method, path, status, duration_ms, bytes, ip, country, asn, network, user_agent, action, reason, detail
		FROM log WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		var e LogEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Target, &e.Host, &e.Method, &e.Path, &e.Status, &e.DurationMS, &e.Bytes, &e.IP,
			&e.Country, &e.ASN, &e.Network, &e.UserAgent, &e.Action, &e.Reason, &e.Detail); err != nil {
			return nil, err
		}
		e.At = time.UnixMilli(at).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// StatRow is one group of an hourly summary.
type StatRow struct {
	Hour    int64  `json:"hour,omitempty"`
	Target  string `json:"target,omitempty"`
	Country string `json:"country,omitempty"`
	Action  string `json:"action"`
	Reason  string `json:"reason,omitempty"`
	Count   int64  `json:"count"`
	Bytes   int64  `json:"bytes"`
}

// Stats totals the hourly counters since a time, grouped by one dimension:
// "hour", "target", "country" or "reason".
func (s *Store) Stats(since time.Time, group string) ([]StatRow, error) {
	col := map[string]string{
		"hour":    "hour, '', '', action, ''",
		"target":  "0, target, '', action, ''",
		"country": "0, '', country, action, ''",
		"reason":  "0, '', '', action, reason",
	}[group]
	if col == "" {
		return nil, errors.New("unknown grouping")
	}
	rows, err := s.db.Query("SELECT "+col+", sum(count), sum(bytes) FROM stats WHERE hour >= ? GROUP BY 1, 2, 3, 4, 5 ORDER BY 1, 6 DESC", since.Truncate(time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StatRow{}
	for rows.Next() {
		var r StatRow
		if err := rows.Scan(&r.Hour, &r.Target, &r.Country, &r.Action, &r.Reason, &r.Count, &r.Bytes); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Prune deletes old records so that the database can't grow without limit.
func (s *Store) Prune(now time.Time, logDays, maxRows int) error {
	cut := now.AddDate(0, 0, -logDays)
	for _, q := range []struct {
		sql string
		arg any
	}{
		{"DELETE FROM log WHERE at < ?", cut.UnixMilli()},
		{"DELETE FROM log WHERE id <= (SELECT max(id) FROM log) - ?", maxRows},
		{"DELETE FROM stats WHERE hour < ?", now.AddDate(0, 0, -90).Unix()},
		{"DELETE FROM bans WHERE expires_at <> 0 AND expires_at < ?", now.Unix()},
		{"DELETE FROM ban_history WHERE at < ?", now.AddDate(0, 0, -30).Unix()},
		{"DELETE FROM audit WHERE at < ?", now.AddDate(-1, 0, 0).Unix()},
	} {
		if _, err := s.db.Exec(q.sql, q.arg); err != nil {
			return err
		}
	}
	return nil
}
