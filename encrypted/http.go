// Package encrypted provides DNS over HTTPS and QUIC listeners. For DNS
// over TLS use authdns.Server.ServeTLS.
package encrypted

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/djylb/authdns"
	"github.com/miekg/dns"
)

const mediaType = "application/dns-message"

// HTTPS returns a DNS wire-format GET/POST handler for an HTTPS mux. The
// hosting server controls TLS, connection limits, timeouts and routing.
// Only the socket peer is used for source-based decisions.
func HTTPS(server *authdns.Server) http.Handler {
	return HTTPSWithOptions(server, authdns.NetworkOptions{})
}

// HTTPSWithOptions uses the same TSIG keys as the specified listener.
// It serves ordinary queries only.
func HTTPSWithOptions(server *authdns.Server, options authdns.NetworkOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var packet []byte
		switch r.Method {
		case http.MethodGet:
			params, parseErr := url.ParseQuery(r.URL.RawQuery)
			if parseErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			values := params["dns"]
			if len(values) != 1 || strings.ContainsAny(values[0], "\r\n") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(values[0]) > base64.RawURLEncoding.EncodedLen(dns.MaxMsgSize) {
				w.WriteHeader(http.StatusRequestURITooLong)
				return
			}
			packet, err = base64.RawURLEncoding.Strict().DecodeString(values[0])
		case http.MethodPost:
			content, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if parseErr != nil || content != mediaType || r.Header.Get("Content-Encoding") != "" {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			packet, err = io.ReadAll(io.LimitReader(r.Body, dns.MaxMsgSize+1))
			if len(packet) > dns.MaxMsgSize {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err := server.AppendReplyWithOptions(r.Context(), nil, packet, authdns.Client{Address: addr.Addr().Unmap(), Transport: authdns.DoH}, options)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
		if _, err = io.Copy(w, bytes.NewReader(reply)); err != nil {
			return
		}
	})
}
