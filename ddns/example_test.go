package ddns_test

import (
	"context"
	"fmt"
	"net/http/httptest"

	"github.com/djylb/authdns/ddns"
)

func ExampleNewHandler() {
	handler, err := ddns.NewHandler(ddns.Options{}, func(_ context.Context, request ddns.Request) []ddns.Result {
		// Check the credential for every name and family, then commit all names
		// in one transaction. This stand-in owns a single name.
		results := make([]ddns.Result, len(request.Hostnames))
		for i, name := range request.Hostnames {
			switch {
			case request.Credential.Secret != "record-token":
				results[i].Code = ddns.BadAuth
			case name != "nas.example.test.":
				results[i].Code = ddns.NoHost
			default:
				results[i].Code = ddns.Good
			}
		}
		return results
	})
	if err != nil {
		panic(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), "GET",
		"/nic/update?hostname=nas.example.test,tv.example.test&myip=192.0.2.1&myipv6=2001:db8::1", nil)
	r.SetBasicAuth("any", "record-token")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	fmt.Print(w.Body)
	// Output:
	// good 192.0.2.1,2001:db8::1
	// nohost
}
