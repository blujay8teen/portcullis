// Command portcullis is a reverse proxy manager with security built in.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blujay8teen/portcullis/internal/api"
	"github.com/blujay8teen/portcullis/internal/auth"
	"github.com/blujay8teen/portcullis/internal/core"
	"github.com/blujay8teen/portcullis/internal/model"
	"github.com/blujay8teen/portcullis/internal/store"
	"github.com/blujay8teen/portcullis/web"

	_ "time/tzdata" // the container image has no time zone files
)

var version = "dev"

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "", "serve":
		err = serve()
	case "healthcheck":
		err = healthcheck()
	case "reset-admin":
		err = resetAdmin()
	case "version":
		fmt.Println(version)
	default:
		err = fmt.Errorf("unknown command %q; use serve, healthcheck, reset-admin or version", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "portcullis:", err)
		os.Exit(1)
	}
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) (int, error) {
	v := env(key, "")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be a number, not %q", key, v)
	}
	return n, nil
}

func envPort(key string, def int) (int, error) {
	n, err := envInt(key, def)
	if err == nil && (n < 1 || n > 65535) {
		err = fmt.Errorf("%s must be a port from 1 to 65535, not %d", key, n)
	}
	return n, err
}

func adminTLS() bool { return !strings.EqualFold(env("ADMIN_TLS", "on"), "off") }

func dataDir() string { return env("DATA_DIR", "/data") }

// dropPrivileges hands the data folder to the chosen user and then becomes
// that user for good. Unraid starts containers as root and creates their
// folders as root, so this can't be left to the image's USER setting.
func dropPrivileges(dir string) error {
	if os.Getuid() != 0 {
		return nil
	}
	uid, err := envInt("PUID", 99)
	if err != nil {
		return err
	}
	gid, err := envInt("PGID", 100)
	if err != nil {
		return err
	}
	if uid == 0 {
		slog.Warn("running as root because PUID is 0; use 99 on Unraid")
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if fi, err := d.Info(); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && int(st.Gid) == gid {
				return nil
			}
		}
		return os.Lchown(p, uid, gid)
	})
	if err != nil {
		return fmt.Errorf("give %s to user %d: %w", dir, uid, err)
	}
	if err := errors.Join(syscall.Setgroups([]int{gid}), syscall.Setgid(gid), syscall.Setuid(uid)); err != nil {
		return fmt.Errorf("switch to user %d: %w", uid, err)
	}
	return nil
}

func serve() error {
	level := slog.LevelInfo
	if strings.EqualFold(env("LOG_LEVEL", ""), "debug") {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	dir := dataDir()
	if err := dropPrivileges(dir); err != nil {
		return err
	}
	httpPort, err1 := envPort("HTTP_PORT", 8080)
	httpsPort, err2 := envPort("HTTPS_PORT", 8443)
	adminPort, err3 := envPort("ADMIN_PORT", 8181)
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	var allow []netip.Prefix
	for _, x := range strings.FieldsFunc(env("ADMIN_ALLOW", ""), func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := model.ParsePrefix(x)
		if err != nil {
			return fmt.Errorf("ADMIN_ALLOW: %w", err)
		}
		allow = append(allow, p)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	app, err := core.New(ctx, core.Options{
		DataDir: dir, HTTPPort: httpPort, HTTPSPort: httpsPort, AdminPort: adminPort,
		ACMECA: env("ACME_CA", ""), ACMERoot: env("ACME_CA_ROOT", ""), Log: log, Version: version,
	})
	if err != nil {
		return err
	}
	defer app.Close()

	token, err := setupToken(app.Store, dir)
	if err != nil {
		return err
	}
	plain, err := net.Listen("tcp", fmt.Sprintf(":%d", httpPort))
	if err != nil {
		return err
	}
	secure, err := net.Listen("tcp", fmt.Sprintf(":%d", httpsPort))
	if err != nil {
		return err
	}
	admin, err := net.Listen("tcp", fmt.Sprintf(":%d", adminPort))
	if err != nil {
		return err
	}

	srv := &http.Server{
		Handler:           api.New(app, api.Options{Allow: allow, SetupToken: token, TLS: adminTLS(), Web: web.Files()}, log),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	redirect := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.Write([]byte("ok"))
			return
		}
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	})}
	errc := make(chan error, 3)
	if adminTLS() {
		cert, err := adminCertificate(dir)
		if err != nil {
			return err
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		s, p := api.SplitTLS(admin)
		go func() { errc <- srv.ServeTLS(s, "", "") }()
		go func() { errc <- redirect.Serve(p) }()
	} else {
		go func() { errc <- srv.Serve(admin) }()
	}
	go app.Run(ctx)
	log.Info("portcullis started", "version", version, "http", httpPort, "https", httpsPort, "admin", adminPort, "user", os.Getuid())
	if token != "" {
		fmt.Printf("\n  ================================================\n   Setup code: %s\n   Open the admin page and enter it to get started.\n  ================================================\n\n", token)
	}

	done := make(chan error, 1)
	go func() { done <- app.Engine.Serve(ctx, plain, secure) }()
	select {
	case err = <-errc:
		stop()
		<-done
	case err = <-done:
		stop()
	}
	sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	redirect.Close()
	log.Info("portcullis stopped")
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// setupToken returns the code needed to create the account, or "" when there
// already is one. Without it, anyone on the network could get there first.
func setupToken(st *store.Store, dir string) (string, error) {
	marker := filepath.Join(dir, "reset-admin")
	if _, err := os.Stat(marker); err == nil {
		if err := errors.Join(st.Set("account", ""), st.DeleteSessionsExcept(""), os.Remove(marker)); err != nil {
			return "", err
		}
		slog.Warn("the administrator account was reset")
	}
	acct, err := st.Get("account")
	if err != nil || acct != "" {
		return "", err
	}
	t := auth.NewTOTPSecret()
	return strings.ToLower(t[:4] + "-" + t[4:8] + "-" + t[8:12] + "-" + t[12:16]), nil
}

func resetAdmin() error {
	p := filepath.Join(dataDir(), "reset-admin")
	if err := os.WriteFile(p, []byte("reset\n"), 0o600); err != nil {
		return err
	}
	fmt.Println("Restart the container, then use the new setup code in its log to create an account.\nYour hosts and settings are kept.")
	return nil
}

func healthcheck() error {
	port, err := envPort("ADMIN_PORT", 8181)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 4 * time.Second}
	res, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", port))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %s", res.Status)
	}
	return nil
}

// adminCertificate loads or creates the self-signed certificate for the
// administration page.
func adminCertificate(dir string) (tls.Certificate, error) {
	certFile, keyFile := filepath.Join(dir, "admin-cert.pem"), filepath.Join(dir, "admin-key.pem")
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
			return c, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Portcullis admin"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 820),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "portcullis", "tower.local"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	if err := errors.Join(os.WriteFile(certFile, certPEM, 0o600), os.WriteFile(keyFile, keyPEM, 0o600)); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}
