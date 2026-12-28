package encrypted

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/djylb/authdns"
)

// HTTPSOptions limits active requests and socket lifetimes. The defaults
// allow 256 concurrent requests, 5 seconds per read/write and 30 seconds idle.
// Negative values are an error.
type HTTPSOptions struct {
	Requests    int
	Timeout     time.Duration
	IdleTimeout time.Duration
}

type httpsListener struct {
	net.Listener
	closeOnce func() error
}

func (l httpsListener) Close() error { return l.closeOnce() }

// ServeHTTPS mounts a DNS handler at /dns-query on a dedicated TLS listener.
// Pass HTTPS(server) or a handler that selects an authenticated view.
// The listener is owned by ServeHTTPS. Cancellation closes active connections.
func ServeHTTPS(ctx context.Context, listener net.Listener, config *tls.Config, handler http.Handler, options HTTPSOptions) error {
	if listener == nil {
		return authdns.ErrConfig
	}
	if config == nil || handler == nil || options.Requests < 0 || min(options.Timeout, options.IdleTimeout) < 0 {
		return errors.Join(authdns.ErrConfig, listener.Close())
	}
	if options.Requests == 0 {
		options.Requests = 256
	}
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	if options.IdleTimeout == 0 {
		options.IdleTimeout = 30 * time.Second
	}
	cfg := config.Clone()
	cfg.MinVersion = max(cfg.MinVersion, tls.VersionTLS12)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	slots := make(chan struct{}, options.Requests)
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		requestCtx, cancel := context.WithTimeout(r.Context(), options.Timeout)
		defer cancel()
		handler.ServeHTTP(w, r.WithContext(requestCtx))
	})
	srv := &http.Server{TLSConfig: cfg, Handler: mux, ReadHeaderTimeout: options.Timeout, ReadTimeout: options.Timeout, WriteTimeout: options.Timeout, IdleTimeout: options.IdleTimeout, BaseContext: func(net.Listener) context.Context { return ctx }}
	// A failed Accept ends ServeTLS while earlier connections are still active.
	shutdown := sync.OnceFunc(func() { _ = srv.Close() })
	stop := context.AfterFunc(ctx, shutdown)
	// ServeTLS takes ownership only after TLS setup succeeds.
	owned := httpsListener{listener, sync.OnceValue(listener.Close)}
	err := srv.ServeTLS(owned, "", "")
	stop()
	shutdown()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if closeErr := owned.Close(); closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return err
}
