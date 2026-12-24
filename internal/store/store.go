// Package store keeps configuration, sessions, bans and logs in one SQLite
// file. The program is the only user of that file, so a single connection with
// an exclusive lock is used. That also avoids the shared-memory file SQLite
// would otherwise need, which is unreliable on Unraid's /mnt/user share.
package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite" // database driver

	"github.com/blujay8teen/portcullis/internal/model"
)

// ErrNotFound is returned when a document doesn't exist.
var ErrNotFound = errors.New("not found")

// Store is the database.
type Store struct {
	db   *sql.DB
	aead cipher.AEAD
	dir  string
}

var migrations = []string{
	`CREATE TABLE docs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		kind TEXT NOT NULL,
		data TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE INDEX docs_kind ON docs(kind);
	CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
	CREATE TABLE sessions (
		token_hash TEXT PRIMARY KEY,
		created_at INTEGER NOT NULL,
		last_seen INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		ip TEXT NOT NULL,
		user_agent TEXT NOT NULL
	);
	CREATE TABLE bans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		prefix TEXT NOT NULL UNIQUE,
		source TEXT NOT NULL,
		reason TEXT NOT NULL,
		country TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE ban_history (prefix TEXT NOT NULL, at INTEGER NOT NULL);
	CREATE INDEX ban_history_prefix ON ban_history(prefix, at);
	CREATE TABLE audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		at INTEGER NOT NULL,
		actor TEXT NOT NULL,
		ip TEXT NOT NULL,
		action TEXT NOT NULL,
		target TEXT NOT NULL,
		detail TEXT NOT NULL
	);
	CREATE TABLE log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		at INTEGER NOT NULL,
		kind TEXT NOT NULL,
		target TEXT NOT NULL,
		host TEXT NOT NULL,
		method TEXT NOT NULL,
		path TEXT NOT NULL,
		status INTEGER NOT NULL,
		duration_ms INTEGER NOT NULL,
		bytes INTEGER NOT NULL,
		ip TEXT NOT NULL,
		country TEXT NOT NULL,
		asn INTEGER NOT NULL,
		network TEXT NOT NULL,
		user_agent TEXT NOT NULL,
		action TEXT NOT NULL,
		reason TEXT NOT NULL,
		detail TEXT NOT NULL
	);
	CREATE INDEX log_at ON log(at);
	CREATE INDEX log_ip ON log(ip, id);
	CREATE INDEX log_action ON log(action, id);
	CREATE TABLE stats (
		hour INTEGER NOT NULL,
		target TEXT NOT NULL,
		country TEXT NOT NULL,
		action TEXT NOT NULL,
		reason TEXT NOT NULL,
		count INTEGER NOT NULL,
		bytes INTEGER NOT NULL,
		PRIMARY KEY (hour, target, country, action, reason)
	) WITHOUT ROWID;`,
}

// Open opens or creates the database in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	aead, err := loadKey(filepath.Join(dir, "secret.key"))
	if err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dir, "portcullis.db") +
		"?_pragma=busy_timeout(5000)&_pragma=locking_mode(EXCLUSIVE)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, aead: aead, dir: dir}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("the database was written by a newer version of Portcullis; update the container")
	}
	for ; v < len(migrations); v++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			tx.Rollback()
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func loadKey(path string) (cipher.AEAD, error) {
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		rand.Read(key)
		err = os.WriteFile(path, key, 0o600)
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s is damaged: expected 32 bytes, found %d", path, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

const sealedPrefix = "enc:v1:"

// Seal encrypts a secret for storage.
func (s *Store) Seal(plain string) string {
	if plain == "" {
		return ""
	}
	nonce := make([]byte, s.aead.NonceSize())
	rand.Read(nonce)
	return sealedPrefix + base64.StdEncoding.EncodeToString(s.aead.Seal(nonce, nonce, []byte(plain), nil))
}

// Unseal reverses Seal.
func (s *Store) Unseal(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	enc, ok := strings.CutPrefix(v, sealedPrefix)
	if !ok {
		return "", errors.New("value is not encrypted")
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(raw) < s.aead.NonceSize() {
		return "", errors.New("encrypted value is damaged")
	}
	n := s.aead.NonceSize()
	plain, err := s.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", errors.New("can't decrypt a stored secret; secret.key doesn't match this database")
	}
	return string(plain), nil
}

func (s *Store) sealMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = s.Seal(v)
	}
	return out
}

func (s *Store) unsealMap(m map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(m))
	for k, v := range m {
		p, err := s.Unseal(v)
		if err != nil {
			return nil, err
		}
		out[k] = p
	}
	return out, nil
}

// ---- key/value ----

// Get reads a value; a missing key returns "".
func (s *Store) Get(key string) (string, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM kv WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// Set writes a value.
func (s *Store) Set(key, value string) error {
	_, err := s.db.Exec("INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

// Settings returns the global settings, with defaults for anything not saved.
func (s *Store) Settings() (model.Settings, error) {
	out := model.DefaultSettings()
	raw, err := s.Get("settings")
	if err != nil || raw == "" {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return out, err
	}
	out.MaxMindLicense, err = s.Unseal(out.MaxMindLicense)
	return out, err
}

// SaveSettings stores the global settings.
func (s *Store) SaveSettings(v model.Settings) error {
	v.MaxMindLicense = s.Seal(v.MaxMindLicense)
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Set("settings", string(b))
}

// ---- documents ----

// Doc is any configuration document.
type Doc interface {
	model.Host | model.Stream | model.AccessList | model.Blocklist | model.DNSAccount | model.Certificate | model.Channel
}

func kindOf[T Doc]() string {
	var z T
	return strings.ToLower(strings.TrimPrefix(fmt.Sprintf("%T", z), "model."))
}

func (s *Store) sealDoc(v any) {
	switch d := v.(type) {
	case *model.DNSAccount:
		d.Credentials = s.sealMap(d.Credentials)
	case *model.Channel:
		d.Config = s.sealMap(d.Config)
	case *model.Certificate:
		d.KeyPEM = s.Seal(d.KeyPEM)
	}
}

func (s *Store) unsealDoc(v any) (err error) {
	switch d := v.(type) {
	case *model.DNSAccount:
		d.Credentials, err = s.unsealMap(d.Credentials)
	case *model.Channel:
		d.Config, err = s.unsealMap(d.Config)
	case *model.Certificate:
		d.KeyPEM, err = s.Unseal(d.KeyPEM)
	}
	return err
}

// meta sets or reads the ID and timestamps every document carries.
func meta(v any, id *int64, created, updated *time.Time) {
	set := func(i *int64, c, u *time.Time) { *i, *c, *u = *id, *created, *updated }
	switch d := v.(type) {
	case *model.Host:
		set(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	case *model.Stream:
		set(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	case *model.AccessList:
		set(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	case *model.Blocklist:
		set(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	case *model.DNSAccount:
		set(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	case *model.Certificate:
		set(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	case *model.Channel:
		set(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	}
}

func scanDoc[T Doc](s *Store, id int64, data string, created, updated int64) (T, error) {
	var v T
	if err := json.Unmarshal([]byte(data), &v); err != nil {
		return v, err
	}
	c, u := time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	meta(&v, &id, &c, &u)
	return v, s.unsealDoc(&v)
}

// List returns every document of a type, oldest first.
func List[T Doc](s *Store) ([]T, error) {
	rows, err := s.db.Query("SELECT id, data, created_at, updated_at FROM docs WHERE kind = ? ORDER BY id", kindOf[T]())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var id, c, u int64
		var data string
		if err := rows.Scan(&id, &data, &c, &u); err != nil {
			return nil, err
		}
		v, err := scanDoc[T](s, id, data, c, u)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", kindOf[T](), id, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Load returns one document.
func Load[T Doc](s *Store, id int64) (T, error) {
	var data string
	var c, u int64
	var zero T
	err := s.db.QueryRow("SELECT data, created_at, updated_at FROM docs WHERE id = ? AND kind = ?", id, kindOf[T]()).Scan(&data, &c, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrNotFound
	}
	if err != nil {
		return zero, err
	}
	return scanDoc[T](s, id, data, c, u)
}

// Save creates a document when id is 0 and replaces it otherwise. It returns
// the stored document.
func Save[T Doc](s *Store, id int64, v T) (T, error) {
	now := time.Now().Unix()
	s.sealDoc(&v)
	b, err := json.Marshal(v)
	if err != nil {
		return v, err
	}
	if id == 0 {
		res, err := s.db.Exec("INSERT INTO docs(kind, data, created_at, updated_at) VALUES(?, ?, ?, ?)", kindOf[T](), string(b), now, now)
		if err != nil {
			return v, err
		}
		id, _ = res.LastInsertId()
	} else {
		res, err := s.db.Exec("UPDATE docs SET data = ?, updated_at = ? WHERE id = ? AND kind = ?", string(b), now, id, kindOf[T]())
		if err != nil {
			return v, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return v, ErrNotFound
		}
	}
	return Load[T](s, id)
}

// Delete removes a document.
func Delete[T Doc](s *Store, id int64) error {
	res, err := s.db.Exec("DELETE FROM docs WHERE id = ? AND kind = ?", id, kindOf[T]())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- backups ----

// Backup writes a consistent copy of the database into dir/backups and keeps
// the newest few. The copy holds encrypted secrets but not the key.
func (s *Store) Backup(keep int) (string, error) {
	dir := filepath.Join(s.dir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "portcullis-"+time.Now().UTC().Format("20060102-150405")+".db")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return "", err
	}
	os.Chmod(path, 0o600)
	files, _ := filepath.Glob(filepath.Join(dir, "portcullis-*.db"))
	sort.Strings(files)
	for len(files) > keep {
		os.Remove(files[0])
		files = files[1:]
	}
	return path, nil
}
