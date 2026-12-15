// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
)

func mkEgress(name string, ips ...string) *egressv1.EgressNAT {
	return &egressv1.EgressNAT{
		ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 1},
		Spec: egressv1.EgressNATSpec{EgressIPs: ips, PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
			PortRange: egressv1.PortRange{Min: 1024, Max: 65535}, BlockSize: 512},
	}
}

func mkBlock(name, egress string, fam egressv1.Family, ip string, start int32, node string, age time.Duration) *egressv1.PortBlock {
	return &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: name, CreationTimestamp: metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(-age))},
		Spec: egressv1.PortBlockSpec{EgressNAT: egress, Family: fam, EgressIP: ip, Start: start, End: start + 511,
			NodeName: node, NodeSID: "fd5e:6e61:74::1", NodeAddress: "fc00::1"},
	}
}

func setup(t *testing.T, objs ...client.Object) (*Reconciler, client.Client, *record.FakeRecorder) {
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&egressv1.EgressNAT{}).WithObjects(objs...).Build()
	rec := record.NewFakeRecorder(50)
	return &Reconciler{Client: c, Recorder: rec}, c, rec
}

func nodeObj(n string) *corev1.Node { return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n}} }

func names(t *testing.T, c client.Client) map[string]bool {
	var l egressv1.PortBlockList
	if err := c.List(context.Background(), &l); err != nil {
		t.Fatal(err)
	}
	m := map[string]bool{}
	for _, b := range l.Items {
		m[b.Name] = true
	}
	return m
}

func run(t *testing.T, r *Reconciler) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
}

func TestGC(t *testing.T) {
	r, c, _ := setup(t,
		nodeObj("n1"),
		mkEgress("web", "172.18.0.200", "fc00::200"),
		mkBlock("web-v4-1024", "web", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n1", 0),        // ok
		mkBlock("web-v6-2048", "web", egressv1.FamilyIPv6, "fc00::200", 2048, "n1", 0),           // ok
		mkBlock("gone-v4-1024", "gone", egressv1.FamilyIPv4, "172.18.0.201", 1024, "n1", 0),      // no egress
		mkBlock("web-v4-4096", "web", egressv1.FamilyIPv4, "172.18.0.200", 4096, "n9", 0),        // no node
		mkBlock("web-v4-1536", "web", egressv1.FamilyIPv4, "172.18.0.99", 1536, "n1", 0),         // wrong ip
		mkBlock("web-v4-1100", "web", egressv1.FamilyIPv4, "172.18.0.200", 1100, "n1", 0),        // unaligned
		mkBlock("web-v6-70000", "web", egressv1.FamilyIPv6, "fc00::200", 65536-512*0-1, "n1", 0), // outside/unaligned
	)
	run(t, r)
	got := names(t, c)
	if len(got) != 2 || !got["web-v4-1024"] || !got["web-v6-2048"] {
		t.Fatalf("remaining: %v", got)
	}
	var e egressv1.EgressNAT
	_ = c.Get(context.Background(), client.ObjectKey{Name: "web"}, &e)
	if e.Status.Blocks.IPv4 == nil || e.Status.Blocks.IPv4.Allocated != 1 || e.Status.Blocks.IPv4.Total != 126 ||
		e.Status.Blocks.IPv6 == nil || e.Status.Blocks.IPv6.Allocated != 1 {
		t.Fatalf("blocks status: %+v", e.Status.Blocks)
	}
}

func TestSpecChangeInvalidatesBlocks(t *testing.T) {
	e := mkEgress("web", "172.18.0.200")
	e.Spec.BlockSize = 1024
	r, c, _ := setup(t, nodeObj("n1"), e,
		mkBlock("web-v4-1024", "web", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n1", 0)) // size 512 block, now stale
	run(t, r)
	if len(names(t, c)) != 0 {
		t.Fatal("stale-size block not deleted")
	}
	// v6 block for an egress without v6 IP
	r, c, _ = setup(t, nodeObj("n1"), mkEgress("web", "172.18.0.200"),
		mkBlock("web-v6-1024", "web", egressv1.FamilyIPv6, "fc00::200", 1024, "n1", 0))
	run(t, r)
	if len(names(t, c)) != 0 {
		t.Fatal("block of removed family not deleted")
	}
}

func TestOverlapDeletesYounger(t *testing.T) {
	// A non-canonically named duplicate of the same range.
	r, c, rec := setup(t, nodeObj("n1"), nodeObj("n2"), mkEgress("web", "172.18.0.200"),
		mkBlock("web-v4-1024", "web", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n1", time.Hour),
		mkBlock("dup", "web", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n2", time.Minute),
		mkBlock("web-v4-2048", "web", egressv1.FamilyIPv4, "172.18.0.200", 2048, "n2", time.Minute))
	run(t, r)
	got := names(t, c)
	if len(got) != 2 || got["dup"] || !got["web-v4-1024"] || !got["web-v4-2048"] {
		t.Fatalf("remaining: %v", got)
	}
	select {
	case ev := <-rec.Events:
		if ev == "" {
			t.Fatal("empty")
		}
	default:
		t.Fatal("no OverlappingPortBlocks event")
	}
}

func TestOverlapTieBreaksByName(t *testing.T) {
	r, c, _ := setup(t, nodeObj("n1"), mkEgress("web", "172.18.0.200"),
		mkBlock("a", "web", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n1", time.Hour),
		mkBlock("b", "web", egressv1.FamilyIPv4, "172.18.0.200", 1024, "n1", time.Hour))
	run(t, r)
	if got := names(t, c); len(got) != 1 || !got["a"] {
		t.Fatalf("remaining: %v", got)
	}
}

func TestValidationConditions(t *testing.T) {
	bad := []*egressv1.EgressNAT{
		mkEgress("two-v4", "1.1.1.1", "2.2.2.2"),
		mkEgress("not-ip", "nope"),
		mkEgress("none"),
	}
	badSize := mkEgress("badsize", "1.1.1.1")
	badSize.Spec.BlockSize = 500
	badCIDR := mkEgress("badcidr", "1.1.1.1")
	badCIDR.Spec.ExcludedCIDRs = []string{"10.0.0.0/33"}
	badDst := mkEgress("baddst", "1.1.1.1")
	badDst.Spec.Destinations = []string{"1.2.3.4/40"}
	badByp := mkEgress("badbyp", "1.1.1.1")
	badByp.Spec.BypassCIDRs = []string{"::ffff:10.0.0.0/104"}
	objs := []client.Object{mkEgress("ok", "1.1.1.1", "fc00::1"), badSize, badCIDR, badDst, badByp}
	for _, b := range bad {
		objs = append(objs, b)
	}
	r, c, _ := setup(t, objs...)
	run(t, r)
	for _, tc := range []struct {
		name string
		ok   bool
	}{{"ok", true}, {"two-v4", false}, {"not-ip", false}, {"none", false}, {"badsize", false}, {"badcidr", false}, {"baddst", false}, {"badbyp", false}} {
		var e egressv1.EgressNAT
		if err := c.Get(context.Background(), client.ObjectKey{Name: tc.name}, &e); err != nil {
			t.Fatal(err)
		}
		cond := meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionValid)
		if cond == nil || (cond.Status == metav1.ConditionTrue) != tc.ok {
			t.Errorf("%s: condition %+v", tc.name, cond)
		}
	}
}

func TestGatewayCondition(t *testing.T) {
	e := mkEgress("web", "1.1.1.1")
	e.Status.GatewayNode = "n1"
	r, c, _ := setup(t, nodeObj("n1"), e)
	run(t, r)
	var got egressv1.EgressNAT
	_ = c.Get(context.Background(), client.ObjectKey{Name: "web"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, egressv1.ConditionGatewayElected); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("%+v", cond)
	}
	if got.Status.GatewayNode != "n1" {
		t.Fatal("controller must not clobber gatewayNode")
	}
	// Gateway node disappears.
	if err := c.Delete(context.Background(), nodeObj("n1")); err != nil {
		t.Fatal(err)
	}
	run(t, r)
	_ = c.Get(context.Background(), client.ObjectKey{Name: "web"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, egressv1.ConditionGatewayElected); cond.Status != metav1.ConditionFalse {
		t.Fatalf("%+v", cond)
	}
}

func getEgress(t *testing.T, c client.Client, name string) egressv1.EgressNAT {
	t.Helper()
	var e egressv1.EgressNAT
	if err := c.Get(context.Background(), client.ObjectKey{Name: name}, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// An empty destinations list is rejected by Validate (and by the CRD, MinItems=1);
// as the field is omitted when empty, a Go client cannot send it.
func TestEmptyDestinationsInvalid(t *testing.T) {
	e := mkEgress("x", "1.1.1.1")
	e.Spec.Destinations = []string{}
	if e.Spec.Validate() == nil {
		t.Fatal("want error")
	}
}

func TestDestinationOverlapCondition(t *testing.T) {
	a := mkEgress("a", "1.1.1.1", "fc00::1")
	b := mkEgress("b", "2.2.2.2")
	c3 := mkEgress("c", "3.3.3.3", "fc00::3")
	a.Spec.Destinations = []string{"0.0.0.0/0", "198.51.100.0/24", "::/0"}
	b.Spec.Destinations = []string{"0.0.0.0/0", "::/0", "203.0.113.0/24"} // ::/0 unused (no v6 EIP)
	c3.Spec.Destinations = []string{"198.51.100.0/24", "::/0"}
	r, c, _ := setup(t, a, b, c3)
	run(t, r)
	get := func(n string) string {
		e := getEgress(t, c, n)
		cond := meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionDestinationOverlap)
		if cond == nil {
			return ""
		}
		if cond.Status != metav1.ConditionTrue || cond.Reason != "IdenticalDestination" {
			t.Fatalf("%s: %+v", n, cond)
		}
		return cond.Message
	}
	ma, mb, mc := get("a"), get("b"), get("c")
	for _, want := range []string{"0.0.0.0/0 also used by b", "198.51.100.0/24 also used by c", "::/0 also used by c"} {
		if !strings.Contains(ma, want) {
			t.Errorf("a: %q lacks %q", ma, want)
		}
	}
	if strings.Contains(ma, "::/0 also used by b") || strings.Contains(mb, "::/0") {
		t.Errorf("v6 prefix of an egress without a v6 EIP must not count: a=%q b=%q", ma, mb)
	}
	if !strings.Contains(mb, "0.0.0.0/0 also used by a") || strings.Contains(mb, "198.51") {
		t.Errorf("b: %q", mb)
	}
	if !strings.Contains(mc, "198.51.100.0/24 also used by a") {
		t.Errorf("c: %q", mc)
	}
	// Removing the overlap removes the condition.
	e := getEgress(t, c, "b")
	e.Spec.Destinations = []string{"203.0.113.0/24"}
	if err := c.Update(context.Background(), &e); err != nil {
		t.Fatal(err)
	}
	run(t, r)
	if get("b") != "" {
		t.Error("b: condition must be gone")
	}
	if strings.Contains(get("a"), "also used by b") {
		t.Error("a still lists b")
	}
}

func TestValidWarnings(t *testing.T) {
	e := mkEgress("v4only", "1.1.1.1")
	e.Spec.Destinations = []string{"::/0", "2001:db8::/32"}
	r, c, rec := setup(t, e, mkEgress("fine", "1.1.1.1", "fc00::1"))
	run(t, r)
	got := getEgress(t, c, "v4only")
	cond := meta.FindStatusCondition(got.Status.Conditions, egressv1.ConditionValid)
	if cond.Status != metav1.ConditionTrue || !strings.Contains(cond.Message, "2 IPv6 destination(s) ignored") || !strings.Contains(cond.Message, "never NATs") {
		t.Fatalf("%+v", cond)
	}
	if len(rec.Events) == 0 {
		t.Fatal("want a warning event")
	}
	if f := getEgress(t, c, "fine"); meta.FindStatusCondition(f.Status.Conditions, egressv1.ConditionValid).Message != "spec is valid" {
		t.Fatal("no warning expected")
	}
}
