// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package controller

import (
	"context"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"sigs.k8s.io/controller-runtime/pkg/client"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
)

func gather(t *testing.T, reg *prometheus.Registry) map[string]float64 {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range fams {
		for _, m := range f.Metric {
			k := f.GetName()
			for _, l := range m.Label {
				k += "|" + l.GetName() + "=" + l.GetValue()
			}
			out[k] = value(m)
		}
	}
	return out
}

func value(m *dto.Metric) float64 {
	if m.Gauge != nil {
		return m.Gauge.GetValue()
	}
	return m.Counter.GetValue()
}

func wantSeries(t *testing.T, got map[string]float64, key string, want float64) {
	t.Helper()
	if v, ok := got[key]; !ok || v != want {
		t.Fatalf("%s = %v (present %v), want %v", key, v, ok, want)
	}
}

func TestMetricsAllocationAndGC(t *testing.T) {
	web := mkEgress("web", "172.18.0.200", "fc00::200")
	web.Status.GatewayNode = "n1"
	bad := mkEgress("bad", "not-an-ip")
	r, c, _ := setup(t, nodeObj("n1"), nodeObj("n2"), web, bad,
		mkBlock("web-v4-1024", "web", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n1", 0),
		mkBlock("web-v4-1536", "web", egressv1.FamilyIPv4, "172.18.0.200", 1536, "n1", 0),
		mkBlock("web-v4-2048", "web", egressv1.FamilyIPv4, "172.18.0.200", 2048, "n2", 0),
		mkBlock("web-v6-2048", "web", egressv1.FamilyIPv6, "fc00::200", 2048, "n2", 0),
		mkBlock("gone-v4-1024", "gone", egressv1.FamilyIPv4, "172.18.0.201", 1024, "n1", 0), // GC: egress deleted
		mkBlock("web-v4-4096", "web", egressv1.FamilyIPv4, "172.18.0.200", 4096, "n9", 0),   // GC: node deleted
		mkBlock("web-v4-1100", "web", egressv1.FamilyIPv4, "172.18.0.200", 1100, "n1", 0),   // GC: invalid block
	)
	reg := prometheus.NewPedanticRegistry()
	if err := r.metrics().Register(reg); err != nil {
		t.Fatal(err)
	}
	if got := gather(t, reg); len(got) != 5 { // the five gc reasons at 0, nothing reconciled yet
		t.Fatalf("before the first reconcile: %v", got)
	}
	run(t, r)
	got := gather(t, reg)
	wantSeries(t, got, "berth_egress_blocks_allocated|egress=web|family=IPv4", 3)
	wantSeries(t, got, "berth_egress_blocks_allocated|egress=web|family=IPv6", 1)
	wantSeries(t, got, "berth_egress_blocks_total|egress=web|family=IPv4", 126)
	wantSeries(t, got, "berth_egress_allocation_ratio|egress=web|family=IPv4", 3.0/126)
	wantSeries(t, got, "berth_egress_nodes_with_blocks|egress=web|family=IPv4", 2)
	wantSeries(t, got, "berth_egress_nodes_with_blocks|egress=web|family=IPv6", 1)
	wantSeries(t, got, "berth_egress_valid|egress=web", 1)
	wantSeries(t, got, "berth_egress_valid|egress=bad", 0)
	wantSeries(t, got, "berth_egress_gateway_elected|egress=web", 1)
	wantSeries(t, got, "berth_egress_gateway_elected|egress=bad", 0)
	wantSeries(t, got, "berth_egress_destination_overlap|egress=web", 0)
	if _, ok := got["berth_egress_blocks_total|egress=bad|family=IPv4"]; ok {
		t.Fatal("an invalid egress has no capacity series")
	}
	wantSeries(t, got, "berth_controller_portblock_gc_total|reason=egress_deleted", 1)
	wantSeries(t, got, "berth_controller_portblock_gc_total|reason=node_deleted", 1)
	wantSeries(t, got, "berth_controller_portblock_gc_total|reason=invalid_block", 1)
	wantSeries(t, got, "berth_controller_portblock_gc_total|reason=overlap", 0)

	// EgressNAT deleted: its series go away at the next reconcile
	var e egressv1.EgressNAT
	if err := c.Get(context.Background(), client.ObjectKey{Name: "web"}, &e); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(context.Background(), &e); err != nil {
		t.Fatal(err)
	}
	run(t, r)
	for k := range gather(t, reg) {
		if strings.Contains(k, "egress=web") {
			t.Fatalf("series of the deleted egress left: %s", k)
		}
	}
	wantSeries(t, gather(t, reg), "berth_egress_valid|egress=bad", 0)
}

func TestMetricsOverlapAndOverlapGC(t *testing.T) {
	a, b := mkEgress("a", "172.18.0.200"), mkEgress("b", "172.18.0.201")
	a.Spec.Destinations, b.Spec.Destinations = []string{"203.0.113.0/24"}, []string{"203.0.113.0/24"}
	r, _, _ := setup(t, nodeObj("n1"), nodeObj("n2"), a, b,
		mkBlock("a-v4-1024", "a", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n1", 3600e9),
		mkBlock("dup", "a", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n2", 60e9))
	reg := prometheus.NewPedanticRegistry()
	if err := r.metrics().Register(reg); err != nil {
		t.Fatal(err)
	}
	run(t, r)
	got := gather(t, reg)
	wantSeries(t, got, "berth_egress_destination_overlap|egress=a", 1)
	wantSeries(t, got, "berth_egress_destination_overlap|egress=b", 1)
	wantSeries(t, got, "berth_controller_portblock_gc_total|reason=overlap", 1)
	wantSeries(t, got, "berth_egress_blocks_allocated|egress=a|family=IPv4", 1)
	wantSeries(t, got, "berth_egress_gateway_elected|egress=a", 0)
}
