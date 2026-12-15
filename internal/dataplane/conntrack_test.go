// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"net/netip"
	"slices"
	"testing"
)

// conntrack entries of pod 10.244.1.5 (and one of another pod)
func ctPod() []ctFlow {
	return []ctFlow{
		// masqueraded by the CNI (reply to the node IP)
		ctf(6, "10.244.1.5", "172.18.255.241", "172.18.255.241", "172.18.0.2", 40000),
		// un-NATed (reply to the pod IP)
		ctf(17, "10.244.1.5", "172.18.255.241", "172.18.255.241", "10.244.1.5", 41004),
		// NATed to our egress IP
		ctf(17, "10.244.1.5", "172.18.255.241", "172.18.255.241", "172.18.255.232", 1500),
		// masqueraded ICMP
		ctf(1, "10.244.1.5", "172.18.255.241", "172.18.255.241", "172.18.0.2", 7),
		// in-cluster
		ctf(6, "10.244.1.5", "10.96.0.10", "10.244.2.3", "10.244.1.5", 40100),
		// another pod
		ctf(17, "10.244.1.6", "172.18.255.241", "172.18.255.241", "172.18.0.2", 40001),
		// IPv6 flow of the pod's IPv6 address, NATed
		ctf(17, "fd00:10:244:1::5", "fc00::250:10", "fc00::250:10", "fc00::c8:1", 1500),
	}
}

func refs(fl []ctFlow) []string {
	var s []string
	for _, f := range fl {
		s = append(s, string(f.ref.orig))
	}
	slices.Sort(s)
	return s
}

func TestFlushLeakedDeletesOnlyUnNATedFlowsToOurDestinations(t *testing.T) {
	l, _, _ := newTestLinux()
	ct := &fakeCT{flows: ctPod()}
	l.CT = ct
	eip := netip.MustParseAddr("172.18.255.232")
	shouldNAT := func(d netip.Addr) bool { return !netip.MustParsePrefix("10.0.0.0/8").Contains(d) }
	n, err := l.FlushLeaked(context.Background(), netip.MustParseAddr("10.244.1.5"), shouldNAT, func(a netip.Addr) bool { return a == eip })
	if err != nil {
		t.Fatal(err)
	}
	want := refs([]ctFlow{ctPod()[0], ctPod()[1], ctPod()[3]})
	if got := refs(ct.deleted); n != 3 || !slices.Equal(got, want) {
		t.Fatalf("n=%d deleted:\n%q\nwant\n%q", n, got, want)
	}
}

func TestFlushEgress(t *testing.T) {
	l, _, _ := newTestLinux()
	ct := &fakeCT{flows: ctPod()}
	l.CT = ct
	pod6 := netip.MustParseAddr("fd00:10:244:1::5")
	n, err := l.FlushEgress(context.Background(), pod6, []netip.Addr{netip.MustParseAddr("172.18.255.232"), netip.MustParseAddr("fc00::c8:1")})
	if err != nil {
		t.Fatal(err)
	}
	if got := refs(ct.deleted); n != 1 || !slices.Equal(got, refs([]ctFlow{ctPod()[6]})) {
		t.Fatalf("only the same family and the pod's NATed flows: n=%d %q", n, got)
	}
	ct.deleted = nil
	if n, err := l.FlushEgress(context.Background(), netip.MustParseAddr("10.244.1.5"), []netip.Addr{netip.MustParseAddr("172.18.255.232")}); err != nil || n != 1 ||
		!slices.Equal(refs(ct.deleted), refs([]ctFlow{ctPod()[2]})) {
		t.Fatalf("n=%d %v %q", n, err, refs(ct.deleted))
	}
}

func TestDetachCopiesReferences(t *testing.T) {
	buf := []byte("tuple")
	fl := ctFlow{ref: ctRef{orig: buf[:5]}}
	c := fl.detach()
	buf[0] = 'X'
	if string(c.ref.orig) != "tuple" {
		t.Fatal("detach must copy the raw attributes")
	}
}

func TestFlushStale(t *testing.T) {
	l, _, _ := newTestLinux()
	ct := &fakeCT{flows: append(ctPod(),
		// NATed to the egress IP, destination still covered
		ctf(6, "10.244.1.5", "172.18.255.242", "172.18.255.242", "172.18.255.232", 1501),
		// originated by the holder of the egress IP itself
		ctf(6, "172.18.255.232", "172.18.255.241", "172.18.255.241", "172.18.255.232", 50000))}
	l.CT = ct
	gone := netip.MustParseAddr("172.18.255.241")
	n, err := l.FlushStale(context.Background(), netip.MustParseAddr("172.18.255.232"), func(_, dst netip.Addr) bool { return dst == gone })
	if err != nil {
		t.Fatal(err)
	}
	if got := refs(ct.deleted); n != 1 || !slices.Equal(got, refs([]ctFlow{ctPod()[2]})) {
		t.Fatalf("only the NATed flow to the removed destination: n=%d %q", n, got)
	}
}
