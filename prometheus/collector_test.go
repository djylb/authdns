package prometheus

import (
	"testing"

	"github.com/djylb/authdns"
	prom "github.com/prometheus/client_golang/prometheus"
)

func TestCollect(t *testing.T) {
	registry := prom.NewPedanticRegistry()
	c := New()
	registry.MustRegister(c)
	c.ObserveResponse(authdns.ResponseMetric{Size: 23, Transport: authdns.DoQ})
	families, err := registry.Gather()
	if err != nil || len(families) != 4 {
		t.Fatal(err, families)
	}
	for _, family := range families {
		if family.GetName() == "authdns_response_bytes_total" {
			var total float64
			for _, metric := range family.GetMetric() {
				total += metric.GetCounter().GetValue()
			}
			if total != 23 {
				t.Fatal(total)
			}
		}
	}
}
