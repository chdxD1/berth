// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"testing"
)

func TestRangeToPrefixes(t *testing.T) {
	cases := []struct{ lo, hi string }{
		{"0.0.0.0", "255.255.255.255"},
		{"10.0.0.0", "10.0.0.0"},
		{"10.0.0.1", "10.0.0.6"},
		{"0.0.0.0", "9.255.255.255"},
		{"11.0.0.0", "169.253.255.255"},
		{"255.255.255.255", "255.255.255.255"},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"},
		{"fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"2001:db8::ffff:ffff:ffff:ffff", "2001:db8:0:1::"},
	}
	want := map[string][]string{
		"0.0.0.0-255.255.255.255":                        {"0.0.0.0/0"},
		"10.0.0.0-10.0.0.0":                              {"10.0.0.0/32"},
		"10.0.0.1-10.0.0.6":                              {"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"},
		"fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": {"fc00::/7"},
		"::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff":     {"::/0"},
	}
	for _, c := range cases {
		lo, hi := netip.MustParseAddr(c.lo), netip.MustParseAddr(c.hi)
		got := RangeToPrefixes(lo, hi)
		checkCover(t, lo, hi, got)
		if w, ok := want[c.lo+"-"+c.hi]; ok {
			var gs []string
			for _, p := range got {
				gs = append(gs, p.String())
			}
			if !slices.Equal(gs, w) {
				t.Errorf("%s-%s: %v, want %v", c.lo, c.hi, gs, w)
			}
		}
	}
	r := rand.New(rand.NewSource(7))
	for _, fam := range []int{4, 6} {
		for i := 0; i < 2000; i++ {
			a, b := randAddr(r, fam, nil), randAddr(r, fam, nil)
			if r.Intn(3) == 0 { // short ranges
				u := toU128(a)
				for j := r.Intn(70); j > 0 && u.cmp(maxU128(fam)) != 0; j-- {
					u = u.add1()
				}
				b = fromU128(fam, u)
			}
			if b.Less(a) {
				a, b = b, a
			}
			checkCover(t, a, b, RangeToPrefixes(a, b))
		}
	}
}

// checkCover: the prefixes are masked, sorted, contiguous, cover exactly
// [lo, hi], and no two neighbours could be merged into one prefix.
func checkCover(t *testing.T, lo, hi netip.Addr, ps []netip.Prefix) {
	t.Helper()
	if len(ps) == 0 {
		t.Fatalf("%s-%s: no prefixes", lo, hi)
	}
	next := toU128(lo)
	for i, p := range ps {
		if p != p.Masked() || p.Addr().Is4() != lo.Is4() {
			t.Fatalf("%s-%s: bad prefix %s", lo, hi, p)
		}
		plo, phi := prefixBounds(p)
		if plo.cmp(next) != 0 {
			t.Fatalf("%s-%s: gap/overlap at %s (%v)", lo, hi, p, ps)
		}
		if i > 0 && ps[i-1].Bits() == p.Bits() && p.Bits() > 0 {
			if m := netip.PrefixFrom(ps[i-1].Addr(), p.Bits()-1).Masked(); m.Addr() == ps[i-1].Addr() {
				t.Fatalf("%s-%s: %s and %s could be merged", lo, hi, ps[i-1], p)
			}
		}
		if i == len(ps)-1 {
			if phi.cmp(toU128(hi)) != 0 {
				t.Fatalf("%s-%s: ends at %s", lo, hi, fromU128(famOf(lo), phi))
			}
		} else {
			next = phi.add1()
		}
	}
}

// divertSampleStates are hand-written states covering the resolution rules
// that matter for the divert decision.
func divertSampleStates() []State {
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	blk := []PortRange{{1024, 1535}}
	excl4 := pfxs("10.244.0.0/16", "10.96.0.0/16", "172.18.0.2/32")
	excl6 := pfxs("fd00:10:244::/56", "fd00:10:96::/112")
	fs4 := func(eip string, pods []string, active bool, dst, byp []netip.Prefix, pol UnavailablePolicy) FamilyState {
		f := FamilyState{Family: 4, EgressIP: a(eip), ExcludedCIDRs: excl4, Destinations: dst, BypassCIDRs: byp, OnUnavailable: pol}
		for _, p := range pods {
			f.LocalPodIPs = append(f.LocalPodIPs, a(p))
		}
		if active {
			f.ActiveBlocks = blk
		}
		return f
	}
	fs6 := func(eip string, pods []string, active bool, dst, byp []netip.Prefix, pol UnavailablePolicy) FamilyState {
		f := FamilyState{Family: 6, EgressIP: a(eip), ExcludedCIDRs: excl6, Destinations: dst, BypassCIDRs: byp, OnUnavailable: pol}
		for _, p := range pods {
			f.LocalPodIPs = append(f.LocalPodIPs, a(p))
		}
		if active {
			f.ActiveBlocks = blk
		}
		return f
	}
	defByp4 := pfxs("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
	defByp6 := pfxs("fc00::/7", "fe80::/10")
	return []State{
		{}, // nothing selected
		// one egress, everything, Drop
		{Egresses: []EgressState{{Name: "e", Families: []FamilyState{
			fs4("192.0.2.1", []string{"10.244.1.5", "10.244.1.6"}, true, pfxs("0.0.0.0/0"), nil, UnavailableDrop),
			fs6("2001:db8::1", []string{"fd00:10:244:1::5"}, true, pfxs("::/0"), nil, UnavailableDrop)}}}},
		// Coil defaults: bypass with a more specific destination inside it, Allow
		{Egresses: []EgressState{{Name: "coil", Families: []FamilyState{
			fs4("192.0.2.1", []string{"10.244.1.5"}, true, pfxs("0.0.0.0/0", "10.1.0.0/24"), defByp4, UnavailableAllow),
			fs6("2001:db8::1", []string{"fd00:10:244:1::5"}, true, pfxs("::/0", "fc00:1::/64"), defByp6, UnavailableAllow)}}}},
		// inactive egresses: Drop (guarded, fail-closed), Hold, Allow (no verdict)
		{Egresses: []EgressState{
			{Name: "drop", Families: []FamilyState{fs4("192.0.2.1", []string{"10.244.1.5"}, false, pfxs("0.0.0.0/0"), nil, UnavailableDrop)}},
			{Name: "hold", Families: []FamilyState{fs4("192.0.2.2", []string{"10.244.1.6"}, false, pfxs("0.0.0.0/0"), nil, UnavailableHold)}},
			{Name: "allow", Families: []FamilyState{fs4("192.0.2.3", []string{"10.244.1.7"}, false, pfxs("0.0.0.0/0"), nil, UnavailableAllow)}},
		}},
		// two egresses selecting the same pod: longest destination wins; an
		// inactive Allow winner of a more specific prefix shadows the other
		{Egresses: []EgressState{
			{Name: "a", Families: []FamilyState{fs4("192.0.2.1", []string{"10.244.1.5", "10.244.1.6"}, true, pfxs("0.0.0.0/0"), nil, UnavailableDrop)}},
			{Name: "b", Families: []FamilyState{fs4("192.0.2.2", []string{"10.244.1.5"}, false, pfxs("198.51.100.0/24"), nil, UnavailableAllow)}},
			{Name: "c", Families: []FamilyState{fs4("192.0.2.3", []string{"10.244.1.6"}, true, pfxs("198.51.100.128/25", "203.0.113.7/32"), nil, UnavailableAllow)}},
		}},
	}
}

// divertProbeAddrs: interesting destinations for the states above.
func divertProbeAddrs() []netip.Addr {
	var out []netip.Addr
	for _, s := range []string{"0.0.0.0", "1.1.1.1", "9.255.255.255", "10.0.0.1", "10.1.0.0", "10.1.0.255", "10.1.1.0",
		"10.96.0.10", "10.244.2.3", "172.18.0.2", "172.18.0.3", "192.168.1.1", "198.51.100.1", "198.51.100.127",
		"198.51.100.128", "198.51.100.255", "203.0.113.7", "203.0.113.8", "255.255.255.255",
		"::", "2001:db8::99", "fc00:1::1", "fc00:2::1", "fd00:10:244:2::3", "fd00:10:96::a", "fe80::1", "ffff::1"} {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestRenderDivertMatchesResolve(t *testing.T) {
	srcs := []string{"10.244.1.5", "10.244.1.6", "10.244.1.7", "10.244.1.8", "fd00:10:244:1::5", "fd00:10:244:1::6"}
	for i, s := range divertSampleStates() {
		s = Normalize(s)
		m := RenderDivert(s)
		for _, src := range srcs {
			for _, dst := range divertProbeAddrs() {
				sa := netip.MustParseAddr(src)
				gd, gf := m.DivertVerdict(sa, dst)
				wd, wf := ResolveDivert(s, sa, dst)
				if gd != wd || gf != wf {
					t.Errorf("state %d: %s -> %s: divert=%v failClosed=%v, Resolve says %v/%v", i, src, dst, gd, gf, wd, wf)
				}
			}
		}
	}
}

func TestRenderDivertProperty(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	pods := map[int][]netip.Addr{
		4: {netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.3")},
		6: {netip.MustParseAddr("fd99::1"), netip.MustParseAddr("fd99::2"), netip.MustParseAddr("fd99::3")},
	}
	for iter := 0; iter < 400; iter++ {
		var s State
		var pool []netip.Prefix
		for e, n := 0, 1+r.Intn(4); e < n; e++ {
			es := EgressState{Name: fmt.Sprintf("e%d", e)}
			for _, fam := range []int{4, 6} {
				f := FamilyState{Family: fam, OnUnavailable: []UnavailablePolicy{UnavailableAllow, UnavailableDrop, UnavailableHold}[r.Intn(3)]}
				if fam == 4 {
					f.EgressIP = netip.MustParseAddr("192.0.2.1")
				} else {
					f.EgressIP = netip.MustParseAddr("2001:db8::1")
				}
				for _, p := range pods[fam] {
					if r.Intn(2) == 0 {
						f.LocalPodIPs = append(f.LocalPodIPs, p)
					}
				}
				if r.Intn(5) != 0 {
					f.ActiveBlocks = []PortRange{{1024, 2047}}
				}
				add := func(dst *[]netip.Prefix, n int) {
					for j := 0; j < n; j++ {
						p := randPrefix(r, fam)
						*dst = append(*dst, p)
						pool = append(pool, p)
					}
				}
				add(&f.Destinations, r.Intn(4))
				add(&f.BypassCIDRs, r.Intn(3))
				add(&f.ExcludedCIDRs, r.Intn(2))
				es.Families = append(es.Families, f)
			}
			s.Egresses = append(s.Egresses, es)
		}
		s = Normalize(s)
		m := RenderDivert(s)
		for _, g := range m.Groups {
			for i := 1; i < len(g.Prefixes); i++ {
				_, hi := prefixBounds(g.Prefixes[i-1].Prefix)
				lo, _ := prefixBounds(g.Prefixes[i].Prefix)
				if hi.cmp(lo) >= 0 {
					t.Fatalf("group %s: prefixes overlap or unsorted: %v %v", g.Key, g.Prefixes[i-1], g.Prefixes[i])
				}
			}
		}
		for _, fam := range []int{4, 6} {
			for k := 0; k < 80; k++ {
				dst := randAddr(r, fam, pool)
				for _, src := range pods[fam] {
					gd, gf := m.DivertVerdict(src, dst)
					wd, wf := ResolveDivert(s, src, dst)
					if gd != wd || gf != wf {
						t.Fatalf("iter %d: %s -> %s: divert=%v/%v, Resolve %v/%v\nstate=%+v", iter, src, dst, gd, gf, wd, wf, s)
					}
				}
			}
		}
	}
}

func TestRenderDivertHelper(t *testing.T) {
	opt := DefaultOptions()
	d, err := Render(State{NodeName: "n"}, opt, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range d.Links {
		if l.Name == DivertDev {
			t.Fatalf("helper device rendered with the divert off")
		}
	}
	opt.Divert = true
	d, err = Render(State{NodeName: "n"}, opt, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(d.Links, Link{Name: DivertDev, Kind: "dummy"}) {
		t.Errorf("no helper device: %+v", d.Links)
	}
	for _, want := range []Sysctl{{"net/ipv4/conf/" + DivertDev + "/rp_filter", "0"}, {"net/ipv4/conf/" + DivertDev + "/forwarding", "1"}} {
		if !slices.Contains(d.Sysctls, want) {
			t.Errorf("missing sysctl %v: %v", want, d.Sysctls)
		}
	}
	// the helper is a berth-* device: removed by the plan once the divert is off
	p := MakePlan(Desired{}, []LinkFact{{Name: DivertDev, Kind: "dummy", Up: true}}, Current{})
	if len(p.Deletes) != 1 || p.Deletes[0].Link.Name != DivertDev {
		t.Errorf("helper not deleted: %+v", p.Deletes)
	}
}
