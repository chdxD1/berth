// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/chdxD1/berth/internal/dataplane"
)

func v4pkt(src, dst string) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	return p
}

func v6pkt(src, dst string) []byte {
	p := make([]byte, 48)
	p[0] = 0x60
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	return p
}

// holdState: pod 10.244.1.2 / fd00::2 selected by "h" (Hold) and "d" (Drop,
// only 198.51.100.0/24), no blocks.
func holdState(active bool, hPolicy dataplane.UnavailablePolicy) dataplane.State {
	var blocks []dataplane.PortRange
	if active {
		blocks = []dataplane.PortRange{{Start: 1024, End: 1087}}
	}
	all4, all6 := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, []netip.Prefix{netip.MustParsePrefix("::/0")}
	return dataplane.Normalize(dataplane.State{NodeName: "n1", Egresses: []dataplane.EgressState{
		{Name: "h", Families: []dataplane.FamilyState{
			{Family: 4, EgressIP: ip("172.18.200.1"), LocalPodIPs: []netip.Addr{ip("10.244.1.2")}, ActiveBlocks: blocks, OnUnavailable: hPolicy,
				Destinations: all4, ExcludedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.244.0.0/16")}},
			{Family: 6, EgressIP: ip("fc00::c8:1"), LocalPodIPs: []netip.Addr{ip("fd00::2")}, ActiveBlocks: blocks, OnUnavailable: hPolicy, Destinations: all6},
		}},
		{Name: "d", Families: []dataplane.FamilyState{
			{Family: 4, EgressIP: ip("172.18.201.1"), LocalPodIPs: []netip.Addr{ip("10.244.1.2")}, OnUnavailable: dataplane.UnavailableDrop,
				Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
		}},
	}})
}

type verdicts struct {
	mu sync.Mutex
	m  map[uint32]bool
}

func (v *verdicts) fn(id uint32, accept bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.m[id] = accept
	return nil
}

func (v *verdicts) get(id uint32) (bool, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	a, ok := v.m[id]
	return a, ok
}

func newHolder() (*Holder, *verdicts, *time.Time, *int) {
	v := &verdicts{m: map[uint32]bool{}}
	clk := time.Unix(1000, 0)
	triggers := 0
	h := &Holder{Timeout: 2 * time.Second, Max: 3, Log: logr.Discard(), Verdict: v.fn, Now: func() time.Time { return clk }}
	h.Trigger = func() { triggers++ }
	return h, v, &clk, &triggers
}

func TestHoldReleasesWhenTheBlockIsApplied(t *testing.T) {
	h, v, clk, triggers := newHolder()
	h.SetState(holdState(false, dataplane.UnavailableHold))
	h.OnPacket(1, v4pkt("10.244.1.2", "8.8.8.8"))
	h.OnPacket(2, v6pkt("fd00::2", "2001:db8::1"))
	if h.Held() != 2 || *triggers != 1 {
		t.Fatalf("held %d triggers %d", h.Held(), *triggers)
	}
	if _, ok := v.get(1); ok {
		t.Fatal("no verdict while no block")
	}
	// a sync without a block for the egress (e.g. still claiming): keep holding
	*clk = clk.Add(500 * time.Millisecond)
	h.SetState(holdState(false, dataplane.UnavailableHold))
	if h.Held() != 2 {
		t.Fatal("must keep holding")
	}
	// the claimed block is applied: both released (accepted -> nat postrouting)
	h.SetState(holdState(true, dataplane.UnavailableHold))
	a1, ok1 := v.get(1)
	a2, ok2 := v.get(2)
	if !ok1 || !ok2 || !a1 || !a2 || h.Held() != 0 {
		t.Fatalf("release: %v %v %v %v held %d", a1, ok1, a2, ok2, h.Held())
	}
	// a packet queued just before the Apply finished: accepted at once
	h.OnPacket(3, v4pkt("10.244.1.2", "8.8.8.8"))
	if a, ok := v.get(3); !ok || !a {
		t.Fatal("active egress: accept immediately")
	}
}

func TestHoldTimeoutOverflowAndPolicyChange(t *testing.T) {
	h, v, clk, _ := newHolder()
	h.SetState(holdState(false, dataplane.UnavailableHold))
	for id := uint32(1); id <= 4; id++ {
		h.OnPacket(id, v4pkt("10.244.1.2", "8.8.8.8"))
	}
	if a, ok := v.get(4); !ok || a || h.Held() != 3 {
		t.Fatalf("4th packet must overflow (drop): %v %v held %d", a, ok, h.Held())
	}
	*clk = clk.Add(1999 * time.Millisecond)
	if h.Sweep() != 0 {
		t.Fatal("not yet")
	}
	*clk = clk.Add(time.Millisecond)
	if h.Sweep() != 3 || h.Held() != 0 {
		t.Fatal("timeout")
	}
	for id := uint32(1); id <= 3; id++ {
		if a, ok := v.get(id); !ok || a {
			t.Fatalf("packet %d must be dropped after the timeout", id)
		}
	}
	// policy switched to Drop while held: dropped; to Allow: passed through
	h.OnPacket(10, v4pkt("10.244.1.2", "8.8.8.8"))
	h.SetState(holdState(false, dataplane.UnavailableDrop))
	if a, ok := v.get(10); !ok || a {
		t.Fatal("policy Drop")
	}
	h.SetState(holdState(false, dataplane.UnavailableHold))
	h.OnPacket(11, v4pkt("10.244.1.2", "8.8.8.8"))
	h.SetState(holdState(false, dataplane.UnavailableAllow))
	if a, ok := v.get(11); !ok || !a {
		t.Fatal("policy Allow: accept (falls through as the ruleset says)")
	}
}

func TestHoldOtherVerdicts(t *testing.T) {
	h, v, _, _ := newHolder()
	h.SetState(holdState(false, dataplane.UnavailableHold))
	h.OnPacket(1, v4pkt("10.244.1.2", "198.51.100.9")) // egress d (Drop) wins: not a hold
	h.OnPacket(2, v4pkt("10.244.1.2", "10.244.7.7"))   // excluded: not ours
	h.OnPacket(3, v4pkt("10.244.9.9", "8.8.8.8"))      // unknown pod
	h.OnPacket(4, []byte{0x45, 0})                     // truncated
	for id, want := range map[uint32]bool{1: false, 2: true, 3: true, 4: false} {
		if a, ok := v.get(id); !ok || a != want {
			t.Errorf("packet %d: got %v (%v) want %v", id, a, ok, want)
		}
	}
	if h.Held() != 0 {
		t.Fatal("nothing held")
	}
}

func TestParseAddrs(t *testing.T) {
	s, d, ok := parseAddrs(v6pkt("fd00::2", "2001:db8::1"))
	if !ok || s != ip("fd00::2") || d != ip("2001:db8::1") {
		t.Fatal(s, d, ok)
	}
	if _, _, ok := parseAddrs(nil); ok {
		t.Fatal("empty")
	}
	if _, _, ok := parseAddrs([]byte{0x60, 0, 0}); ok {
		t.Fatal("short v6")
	}
}
