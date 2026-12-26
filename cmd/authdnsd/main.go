// Command authdnsd is an authoritative DNS server that keeps its zones in a
// SQLite database and is managed over HTTP.
//
//	export AUTHDNS_ADMIN_TOKEN="$(openssl rand -hex 32)"
//	authdnsd -config authdns.json
//
// AUTHDNS_ADMIN_TOKEN is the bearer token of the management API and needs at
// least 32 bytes.
//
// # Configuration
//
// The configuration is one JSON object. Unknown fields are an error. Relative
// paths start at the working directory.
//
//   - dns: the address for UDP and TCP. Required.
//   - admin: the address of the management API, an IP address and a port. Only
//     a loopback address is accepted. Required.
//   - database: the SQLite file, on a local disk.
//   - view: the name of this set of zones in the database.
//   - origin and zoneFile: a zone to import, both or neither. They are used only
//     while the database has no zones yet; later starts read the database.
//   - dot, doh, doq: addresses for DNS over TLS, HTTPS (at /dns-query) and QUIC.
//   - certificate and privateKeyFile: PEM files for these listeners, which need
//     TLS 1.3.
//   - limits: query limits, as in management.TrafficLimits. Limits stored over
//     the API replace them, also after a restart, until they are deleted.
//
// # Management
//
// The API is that of the management package, with the header "Authorization:
// Bearer" and the token. To change a zone, GET /v1/zones/{origin}, edit the
// records, advance the SOA serial and PUT the document with the ETag of the
// answer in If-Match. PUT /v1/zones/{origin} also adds a zone, and
// {"refused": true} refuses a name and everything below it.
//
// The command does not sign zones and has no dynamic updates, transfers,
// notifications or answers per client. Embed the authdns package for these.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/encrypted"
	"github.com/djylb/authdns/management"
	"github.com/djylb/authdns/sqlite"
)

type config struct {
	DNS      string `json:"dns"`
	Admin    string `json:"admin"`
	Database string `json:"database"`
	View     string `json:"view"`
	Origin   string `json:"origin"`
	ZoneFile string `json:"zoneFile"`
	TLS      string `json:"dot"`
	HTTPS    string `json:"doh"`
	QUIC     string `json:"doq"`
	Cert     string `json:"certificate"`
	Key      string `json:"privateKeyFile"`
	// Limits apply until others are stored at /v1/limits.
	Limits management.TrafficLimits `json:"limits"`
}

func main() {
	path := flag.String("config", "authdns.json", "JSON configuration file")
	flag.Parse()
	if err := run(*path); err != nil {
		log.Fatal(err)
	}
}

func run(path string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	raw, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return err
	}
	var cfg config
	decoder := json.NewDecoder(raw)
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&cfg)
	if err == nil && decoder.Decode(new(any)) != io.EOF {
		err = authdns.ErrZone
	}
	if err = errors.Join(err, raw.Close()); err != nil {
		return err
	}
	return serve(ctx, cfg, os.Getenv("AUTHDNS_ADMIN_TOKEN"))
}

func authorize(token string) func(*http.Request) string {
	expected := sha256.Sum256([]byte("Bearer " + token))
	return func(r *http.Request) string {
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(expected[:], got[:]) != 1 {
			return ""
		}
		return "admin"
	}
}

func seed(ctx context.Context, s *authdns.Server, c config) error {
	if s.Revision() != 0 || c.Origin == "" {
		return nil
	}
	root, err := os.OpenRoot(filepath.Dir(c.ZoneFile))
	if err != nil {
		return err
	}
	records, err := authdns.ParseMaster(root.FS(), filepath.Base(c.ZoneFile), c.Origin, authdns.ImportLimits{})
	if err = errors.Join(err, root.Close()); err != nil {
		return err
	}
	return s.Commit(ctx, 0, "bootstrap", authdns.ZoneConfig{Origin: c.Origin, Records: records})
}

func serve(parent context.Context, c config, token string) (err error) {
	endpoint, err := netip.ParseAddrPort(c.Admin)
	if err != nil || !endpoint.Addr().IsLoopback() || len(token) < 32 || c.DNS == "" || (c.Origin == "") != (c.ZoneFile == "") {
		return errors.New("require numeric loopback admin endpoint, AUTHDNS_ADMIN_TOKEN (at least 32 bytes), DNS endpoint and paired origin/zoneFile")
	}
	var security *tls.Config
	if c.TLS != "" || c.HTTPS != "" || c.QUIC != "" {
		cert, e := tls.LoadX509KeyPair(c.Cert, c.Key)
		if e != nil {
			return e
		}
		security = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	}
	store, err := sqlite.Open(parent, c.Database, c.View)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	server, err := authdns.Open(parent, authdns.Config{Limits: authdns.Limits(c.Limits.Queries), RRL: authdns.RRL(c.Limits.Responses)}, authdns.DatabaseOptions{Store: store})
	if err != nil {
		return err
	}
	if err = seed(parent, server, c); err != nil {
		return err
	}
	handler, err := management.New(parent, management.Options{Server: server, Registry: store, Authorize: authorize(token)})
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	var listeners sync.WaitGroup
	start := func(f func() error) { listeners.Go(func() { stop(f()) }) }
	var lc net.ListenConfig
	admin, err := lc.Listen(ctx, "tcp", c.Admin)
	if err != nil {
		return err
	}
	start(func() error { return serveAdmin(ctx, admin, handler) })
	start(func() error { return server.ListenAndServe(ctx, c.DNS, authdns.NetworkOptions{}) })
	if c.TLS != "" {
		start(func() error {
			l, e := lc.Listen(ctx, "tcp", c.TLS)
			if e != nil {
				return e
			}
			return server.ServeTLS(ctx, l, security, authdns.NetworkOptions{})
		})
	}
	if c.HTTPS != "" {
		start(func() error {
			l, e := lc.Listen(ctx, "tcp", c.HTTPS)
			if e != nil {
				return e
			}
			return encrypted.ServeHTTPS(ctx, l, security, encrypted.HTTPS(server), encrypted.HTTPSOptions{})
		})
	}
	if c.QUIC != "" {
		start(func() error {
			p, e := lc.ListenPacket(ctx, "udp", c.QUIC)
			if e != nil {
				return e
			}
			return encrypted.ServeQUIC(ctx, server, p, security, encrypted.QUICOptions{})
		})
	}
	listeners.Wait()
	if parent.Err() != nil {
		return nil
	}
	return context.Cause(ctx)
}

func serveAdmin(ctx context.Context, l net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			return errors.Join(err, srv.Close())
		}
		return <-done
	}
}
