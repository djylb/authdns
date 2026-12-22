package authdns

import (
	"slices"
	"testing"
	"testing/fstest"

	"github.com/miekg/dns"
)

func TestMasterFilesAndDigest(t *testing.T) {
	files := fstest.MapFS{
		"dir/root": {Data: []byte("@ 86400 IN SOA ns1 admin 2018031900 1800 900 604800 86400\n$GENERATE 1-2 @ 86400 IN NS ns$\n$INCLUDE glue\n")},
		"dir/glue": {Data: []byte("ns1 3600 IN A 203.0.113.63\nns2 3600 IN AAAA 2001:db8::63\n")},
	}
	const origin = "example."
	records, err := ParseMaster(files, "dir/root", origin, ImportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, limits := range []ImportLimits{{Bytes: int64(len(files["dir/root"].Data))}, {Records: 3}} {
		if _, err = ParseMaster(files, "dir/root", origin, limits); err == nil {
			t.Fatal("limit ignored")
		}
	}
	md, err := ZoneDigest(origin, records, dns.ZoneMDHashAlgSHA384)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 8976 Appendix A.1
	if md.Digest != "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c" {
		t.Fatalf("%v: %v", md, records)
	}
	records = append(records, records[1], md)
	slices.Reverse(records)
	if err = VerifyZoneDigest(origin, records); err != nil {
		t.Fatal(err)
	}
	if VerifyZoneDigest(origin, append(slices.Clone(records), md)) == nil {
		t.Fatal("duplicate digest")
	}
	md.Serial++
	if VerifyZoneDigest(origin, records) == nil {
		t.Fatal("serial")
	}
	next, err := ZoneDigest(origin, records, dns.ZoneMDHashAlgSHA512)
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, next)
	if err = VerifyZoneDigest(origin, records); err != nil {
		t.Fatal(err)
	}
	records[2].Header().Ttl++
	if VerifyZoneDigest(origin, records) == nil {
		t.Fatal("modified image")
	}
}
