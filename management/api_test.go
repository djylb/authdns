package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/djylb/authdns"
)

type memory struct {
	data     map[string][]byte
	versions map[string]uint64
	log      []authdns.Entry
}

func (m *memory) Read(_ context.Context, v uint64) ([]authdns.Entry, error) { return m.log[v:], nil }
func (m *memory) Append(_ context.Context, e authdns.Entry) error {
	if e.Revision != uint64(len(m.log))+1 {
		return authdns.ErrRevision
	}
	m.log = append(m.log, e)
	return nil
}
func (m *memory) Load(_ context.Context, id string) ([]byte, uint64, error) {
	return m.data[id], m.versions[id], nil
}
func (m *memory) Save(_ context.Context, id string, v uint64, raw []byte) error {
	if m.versions[id] != v {
		return authdns.ErrRevision
	}
	m.data[id] = raw
	m.versions[id]++
	return nil
}

func TestControlPlane(t *testing.T) {
	m := &memory{data: map[string][]byte{}, versions: map[string]uint64{}}
	s, err := authdns.Open(t.Context(), authdns.Config{}, authdns.DatabaseOptions{Store: m})
	if err != nil {
		t.Fatal(err)
	}
	api, err := New(t.Context(), Options{Server: s, Registry: m, Authorize: func(r *http.Request) string { return r.Header.Get("Authorization") }})
	if err != nil {
		t.Fatal(err)
	}
	var body string
	call := func(method, path, etag, data string, status int) string {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, "/v1/"+path, strings.NewReader(data))
		if etag != "-" {
			req.Header.Set("Authorization", "writer")
		}
		if etag != "" {
			req.Header.Set("If-Match", etag)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		body = w.Body.String()
		return w.Header().Get("ETag")
	}
	const path = "zones/example."
	const doc = `{"records":["@ 60 IN SOA ns.example. hostmaster.example. 1 30 5 3600 60","@ 60 IN NS ns.example.","ns 60 IN A 192.0.2.1"]}`
	call(http.MethodGet, path, "-", "", 403)
	zero := call(http.MethodGet, path, "", "", 404)
	call(http.MethodPut, path, "", doc, 428)
	first := call(http.MethodPut, path, zero, doc, 204)
	call(http.MethodPut, path, zero, doc, 412)
	call(http.MethodGet, path, "", "", 200)
	// Only a known kind of resource with one name has a revision.
	for escaped, resource := range map[string]bool{"zones/0%2F26.2.0.192.in-addr.arpa.": true, "zones/0/26.2.0.192.in-addr.arpa.": false, "zones%2Fexample.": false} {
		if revision := call(http.MethodGet, escaped, "", "", 404); (revision != "") != resource {
			t.Error(escaped, revision)
		}
	}
	const rr = "records/example.?name=www.example.&type=A"
	call(http.MethodPut, rr, first, `{"records":["other 60 IN A 192.0.2.3"]}`, 400)
	second := call(http.MethodPut, rr, first, `{"records":["www 60 IN A 192.0.2.3"]}`, 204)
	call(http.MethodGet, rr, "", "", 200)
	third := call(http.MethodDelete, rr, second, "", 204)
	fourth := call(http.MethodDelete, path, third, "", 204)
	const cat = "catalogs/example."
	fifth := call(http.MethodPut, cat, fourth, strings.TrimSuffix(doc, "}")+`,"members":[{"ID":"a","Origin":"site.test."}]}`, 204)
	call(http.MethodGet, cat, "", "", 200)
	var image Zone
	if err = json.Unmarshal([]byte(body), &image); err != nil || image.MaxAliasHops == 0 {
		t.Fatal(err, image)
	}
	image.MaxAliasHops++
	image.Records[0] = strings.Replace(image.Records[0], " 1 30 ", " 2 30 ", 1)
	encoded, err := json.Marshal(image)
	if err != nil {
		t.Fatal(err)
	}
	next := call(http.MethodPut, cat, fifth, string(encoded), 204)
	call(http.MethodGet, cat, "", "", 200)
	var saved Zone
	if err = json.Unmarshal([]byte(body), &saved); err != nil || saved.MaxAliasHops != image.MaxAliasHops {
		t.Fatal(err, saved.MaxAliasHops)
	}
	call(http.MethodDelete, cat, next, "", 204)
	refused := call(http.MethodPut, path, call(http.MethodGet, path, "", "", 404), `{"refused":true}`, 204)
	call(http.MethodGet, path, "", "", 200)
	image = Zone{}
	if err = json.Unmarshal([]byte(body), &image); err != nil || !image.Refused || len(image.Records) != 0 {
		t.Fatal(err, image)
	}
	call(http.MethodPut, rr, refused, `{"records":["www 60 IN A 192.0.2.3"]}`, 400)
	call(http.MethodPut, path, refused, strings.TrimSuffix(doc, "}")+`,"refused":true}`, 400)
	if call(http.MethodGet, "zones", "", "", 200) != refused || strings.TrimSpace(body) != `[{"origin":"example.","refused":true}]` {
		t.Fatal(body)
	}
	call(http.MethodPut, path, refused, doc, 204)
	for k, alg := range map[string]string{"keys/k": "ED448", "tsig/k": "hmac-sha512"} {
		data := `{"ref":"vault/k","algorithm":"` + alg + `"}`
		call(http.MethodPut, k, zero, `{"secret":"invalid"}`, 400)
		v := call(http.MethodPut, k, zero, data, 204)
		call(http.MethodGet, k, "", "", 200)
		call(http.MethodDelete, k, v, "", 204)
		call(http.MethodPut, k, zero, data, 412)
	}
}
