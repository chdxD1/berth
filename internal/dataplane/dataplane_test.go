// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

func sample(order bool) State {
	p1, p2 := a("10.0.0.2"), a("10.0.0.1")
	r1, r2 := PortRange{1024, 1535}, PortRange{2048, 2559}
	pods := []netip.Addr{p1, p2}
	blocks := []PortRange{r1, r2}
	if order {
		pods = []netip.Addr{p2, p1}
		blocks = []PortRange{r2, r1}
	}
	return State{NodeName: "n", LocalSID: a("fd5e:6e61:74::1"), Egresses: []EgressState{{Name: "x", Families: []FamilyState{
		{Family: 6, EgressIP: a("fc00::1")},
		{Family: 4, EgressIP: a("1.2.3.4"), LocalPodIPs: pods, ActiveBlocks: blocks},
	}}}}
}

func TestNormalizeEqual(t *testing.T) {
	if !Equal(sample(true), sample(false)) {
		t.Fatal("order must not matter")
	}
	n := Normalize(sample(false))
	if n.Egresses[0].Families[0].Family != 4 || n.Egresses[0].Families[1].LocalPodIPs != nil {
		t.Fatalf("not normalized: %+v", n)
	}
	if n.Egresses[0].Families[0].LocalPodIPs[0] != a("10.0.0.1") {
		t.Fatal("pods unsorted")
	}
	s := sample(true)
	s.Egresses[0].Families[0].IsGateway = true
	if Equal(s, sample(true)) {
		t.Fatal("difference not detected")
	}
}

func TestFake(t *testing.T) {
	f := NewFake()
	ctx := context.Background()
	if _, ok := f.Last(); ok {
		t.Fatal("should be empty")
	}
	if err := f.Apply(ctx, sample(true)); err != nil {
		t.Fatal(err)
	}
	if st, ok := f.Last(); !ok || !Equal(st, sample(false)) || f.ApplyCount() != 1 {
		t.Fatal("not recorded")
	}
	r := PortRange{1, 2}
	f.SetUsage(a("1.2.3.4"), r, 7)
	if n, _ := f.Usage(ctx, a("1.2.3.4"), r); n != 7 {
		t.Fatal(n)
	}
	f.ApplyErr = errors.New("boom")
	if f.Apply(ctx, State{}) == nil {
		t.Fatal("want error")
	}
}

func TestNew(t *testing.T) {
	for _, k := range []string{"fake", "noop", "linux"} {
		if _, err := New(k); err != nil {
			t.Fatal(k, err)
		}
	}
	if _, err := New("x"); err == nil {
		t.Fatal("want error")
	}
	dp, _ := New("linux")
	if _, ok := dp.(*Linux); !ok {
		t.Fatalf("linux: got %T", dp)
	}
}
