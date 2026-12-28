package encrypted

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func TestEncryptedTransports(t *testing.T) {
	records, err := authdns.ParseZone(strings.NewReader("@ 300 IN SOA ns.example. hostmaster.example. 1 60 30 300 60\n@ 300 IN NS ns.example.\nns 300 IN A 192.0.2.1\n"), "example.", authdns.ImportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	zone, err := authdns.Compile(authdns.ZoneConfig{Origin: "example.", Records: records})
	if err != nil {
		t.Fatal(err)
	}
	metrics := new(authdns.ResponseCounters)
	cookies := new(authdns.CookieJar)
	cookies.Rotate([16]byte{1})
	server := authdns.New(authdns.Config{Metrics: metrics, Cookies: cookies})
	handler, err := transfer.New(transfer.Config{
		Policy:   transfer.Policy{Peers: []transfer.Peer{{Prefix: netip.MustParsePrefix("127.0.0.1/32"), SourceOnly: true, Zones: []string{"example."}}}},
		OnNotify: func(context.Context, transfer.Notice) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	notice := new(dns.Msg).SetNotify("example.").SetEdns0(1232, false)
	notice.Id = 0
	notice.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}}
	notice.Ns = records
	notice.Extra = append(notice.Extra, records...)
	checkNotice := func(m *dns.Msg) {
		opt := m.IsEdns0()
		if m.Opcode != dns.OpcodeNotify || m.Rcode != 0 || !m.Authoritative || opt == nil || len(opt.Option) == 0 {
			t.Fatal(m)
		}
		if c, ok := opt.Option[0].(*dns.EDNS0_COOKIE); !ok || len(c.Cookie) != 48 {
			t.Fatal(m)
		}
	}
	if err = server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewTLSServer(HTTPS(server))
	defer httpServer.Close()
	pool := x509.NewCertPool()
	pool.AddCert(httpServer.Certificate())
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "127.0.0.1"}
	srv := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: httpServer.TLS.Certificates}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	query := new(dns.Msg).SetQuestion("ns.example.", dns.TypeA).SetEdns0(1232, false)
	query.Id = 0
	query.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: []byte{0}}}
	wire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	check := func(packet []byte) {
		m := new(dns.Msg)
		if e := m.Unpack(packet); e != nil || len(packet)%468 != 0 || m.Id != 0 || len(m.Answer) != 1 || m.Rcode != 0 {
			t.Fatalf("length=%d %v %v", len(packet), m, e)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		url := httpServer.URL + "/dns-query"
		var body io.Reader
		if method == http.MethodGet {
			url += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
		} else {
			body = bytes.NewReader(wire)
		}
		request, e := http.NewRequestWithContext(ctx, method, url, body)
		if e != nil {
			t.Fatal(e)
		}
		request.Header.Set("Content-Type", mediaType)
		res, e := httpServer.Client().Do(request)
		if e != nil {
			t.Fatal(e)
		}
		packet, e := io.ReadAll(res.Body)
		if closeErr := res.Body.Close(); closeErr != nil || e != nil || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != mediaType {
			t.Fatal(closeErr, e, res.StatusCode)
		}
		check(packet)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- server.ServeTLS(ctx, tcp, srv, authdns.NetworkOptions{Transfers: handler}) }()
	go func() { done <- ServeQUIC(ctx, server, udp, srv, QUICOptions{Transfers: handler}) }()
	defer func() {
		cancel()
		for range 2 {
			if e := <-done; !errors.Is(e, context.Canceled) {
				t.Error(e)
			}
		}
	}()
	dot := cfg.Clone()
	dot.NextProtos = []string{"dot"}
	client := dns.Client{Net: "tcp-tls", TLSConfig: dot}
	tlsConn, err := client.DialContext(ctx, tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := tlsConn.Close(); e != nil {
			t.Error(e)
		}
	}()
	response, _, err := client.ExchangeWithConnContext(ctx, query, tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	if response == nil {
		t.Fatal("missing TLS response")
	}
	if opt := response.IsEdns0(); len(response.Answer) != 1 || opt == nil || len(opt.Option) != 1 {
		t.Fatal(response, err)
	}
	// The next message on this connection runs after the query metrics
	// have been recorded, which can be later than the client's read.
	answer, _, err := client.ExchangeWithConnContext(ctx, notice, tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	checkNotice(answer)
	cfg.NextProtos = []string{"doq"}
	conn, err := quic.DialAddr(ctx, udp.LocalAddr().String(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	notifyWire, err := notice.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for i, packet := range [][]byte{wire, wire, notifyWire} {
		stream, e := conn.OpenStreamSync(ctx)
		if e != nil {
			t.Fatal(e)
		}
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(packet)))
		frame = append(frame, packet...)
		if _, e = stream.Write(frame); e != nil {
			t.Fatal(e)
		}
		if e = stream.Close(); e != nil {
			t.Fatal(e)
		}
		reply, e := io.ReadAll(stream)
		if e != nil || len(reply) < 2 || int(binary.BigEndian.Uint16(reply)) != len(reply)-2 {
			t.Fatal(e, len(reply))
		}
		if i == 2 {
			var m dns.Msg
			if e = m.Unpack(reply[2:]); e != nil || len(reply[2:])%468 != 0 {
				t.Fatal(e)
			}
			checkNotice(&m)
		} else {
			check(reply[2:])
		}
	}
	for tr, n := range map[authdns.Transport]uint64{authdns.DoT: 1, authdns.DoQ: 2, authdns.DoH: 2} {
		if totals := metrics.Totals(tr); totals.Success != n || totals.Bytes != n*468 {
			t.Fatal(tr, totals)
		}
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	hc, stop := context.WithCancel(ctx)
	complete := make(chan error, 1)
	go func() { complete <- ServeHTTPS(hc, ln, srv, HTTPS(server), HTTPSOptions{}) }()
	defer func() {
		stop()
		if serveErr := <-complete; !errors.Is(serveErr, context.Canceled) {
			t.Error(serveErr)
		}
	}()
	transport := &http.Transport{TLSClientConfig: cfg.Clone(), ForceAttemptHTTP2: true}
	transport.TLSClientConfig.NextProtos = nil
	defer transport.CloseIdleConnections()
	request, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ln.Addr().String()+"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(wire), nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := (&http.Client{Transport: transport}).Do(request)
	if e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(res.Body)
	if res.Body.Close() != nil || e != nil || res.ProtoMajor != 2 {
		t.Fatal(e, res.Proto)
	}
	check(data)
}

func TestHTTPSQueryTSIG(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	server := authdns.New(authdns.Config{Clock: clock})
	key := tsig.Key{Name: "key.", Secret: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	transfers, err := transfer.New(transfer.Config{Policy: transfer.Policy{Keys: []tsig.Key{key}}})
	if err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg).SetQuestion(".", dns.TypeNS).SetEdns0(1232, false)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{}}
	q.SetTsig(key.Name, dns.HmacSHA256, 300, clock.Now().Unix())
	wire, mac, err := dns.TsigGenerate(q, key.Secret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/dns-query", bytes.NewReader(wire))
	request.Header.Set("Content-Type", mediaType)
	w := httptest.NewRecorder()
	HTTPSWithOptions(server, authdns.NetworkOptions{Transfers: transfers}).ServeHTTP(w, request)
	reply := w.Body.Bytes()
	var m dns.Msg
	if w.Code != http.StatusOK || m.Unpack(reply) != nil || m.Rcode != dns.RcodeRefused || len(reply)%transaction.PaddingBlock != 0 {
		t.Fatal(w.Code, &m)
	}
	if err = transaction.IgnoreSystemClock(dns.TsigVerify(reply, key.Secret, mac, false)); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPValidation(t *testing.T) {
	handler := HTTPS(authdns.New(authdns.Config{}))
	for _, test := range []struct {
		method, query, content string
		size, status           int
	}{
		{http.MethodGet, "?dns=AA&dns=AA", "", 0, http.StatusBadRequest},
		{http.MethodGet, "?dns=AA==", "", 0, http.StatusBadRequest},
		{http.MethodPost, "", "text/plain", 1, http.StatusUnsupportedMediaType},
		{http.MethodPost, "", mediaType, dns.MaxMsgSize + 1, http.StatusRequestEntityTooLarge},
		{http.MethodDelete, "", "", 0, http.StatusMethodNotAllowed},
	} {
		request := httptest.NewRequestWithContext(t.Context(), test.method, "https://example.test/dns-query"+test.query, bytes.NewReader(make([]byte, test.size)))
		request.Header.Set("Content-Type", test.content)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, request)
		if w.Code != test.status {
			t.Fatal(w.Code, test)
		}
	}
}

type startupListener struct {
	conn   net.Conn
	closed int
}

func (l *startupListener) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, net.ErrClosed
	}
	conn := l.conn
	l.conn = nil
	return conn, nil
}

func (*startupListener) Addr() net.Addr { return new(net.TCPAddr) }

func (l *startupListener) Close() error { l.closed++; return nil }

func TestHTTPSClosesOnTLSSetupFailure(t *testing.T) {
	l := new(startupListener)
	err := ServeHTTPS(t.Context(), l, &tls.Config{}, http.NotFoundHandler(), HTTPSOptions{})
	if err == nil || l.closed != 1 {
		t.Fatalf("missing certificate: error %v, closes %d", err, l.closed)
	}
}

func TestHTTPSClosesAcceptedConnectionsOnFailure(t *testing.T) {
	conn, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	l := &startupListener{conn: conn}
	cfg := &tls.Config{Certificates: []tls.Certificate{{}}}
	err := ServeHTTPS(t.Context(), l, cfg, http.NotFoundHandler(), HTTPSOptions{})
	if !errors.Is(err, net.ErrClosed) || l.closed != 1 {
		t.Fatalf("accept failure: error %v, closes %d", err, l.closed)
	}
	if err = peer.SetDeadline(time.Time{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("accepted connection still open: %v", err)
	}
}
