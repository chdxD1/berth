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

func pfxs(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func rangesStr(rs []DestRange) []string {
	var out []string
	for _, r := range rs {
		v := r.Egress
		if r.Action != ActNAT {
			v += "/" + r.Action.String()
		}
		out = append(out, fmt.Sprintf("%s-%s=%s", r.Lo, r.Hi, v))
	}
	return out
}

func TestFlattenTable(t *testing.T) {
	defBypass := pfxs("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
	cases := []struct {
		name string
		excl []netip.Prefix
		egs  []DestEgress
		want []string
	}{
		{"empty", nil, nil, nil},
		{"all", nil, []DestEgress{{Name: "a", Destinations: pfxs("0.0.0.0/0"), Active: true}},
			[]string{"0.0.0.0-255.255.255.255=a"}},
		{"coil default: private ranges bypassed", nil,
			[]DestEgress{{Name: "a", Destinations: pfxs("0.0.0.0/0"), Bypass: defBypass, Active: true}},
			[]string{"0.0.0.0-9.255.255.255=a", "11.0.0.0-169.253.255.255=a", "169.255.0.0-172.15.255.255=a",
				"172.32.0.0-192.167.255.255=a", "192.169.0.0-255.255.255.255=a"}},
		{"coil: explicit /24 inside bypass is NATed", nil,
			[]DestEgress{{Name: "a", Destinations: pfxs("0.0.0.0/0", "10.1.0.0/24"), Bypass: pfxs("10.0.0.0/8"), Active: true}},
			[]string{"0.0.0.0-9.255.255.255=a", "10.1.0.0-10.1.0.255=a", "11.0.0.0-255.255.255.255=a"}},
		{"same prefix in both: destination wins", nil,
			[]DestEgress{{Name: "a", Destinations: pfxs("10.0.0.0/8"), Bypass: pfxs("10.0.0.0/8"), Active: true}},
			[]string{"10.0.0.0-10.255.255.255=a"}},
		{"hard exclusion wins over a covering destination", pfxs("10.244.0.0/16", "172.18.0.2/32"),
			[]DestEgress{{Name: "a", Destinations: pfxs("10.0.0.0/8", "172.18.0.0/16"), Active: true}},
			[]string{"10.0.0.0-10.243.255.255=a", "10.245.0.0-10.255.255.255=a", "172.18.0.0-172.18.0.1=a", "172.18.0.3-172.18.255.255=a"}},
		{"two egresses, disjoint", nil,
			[]DestEgress{
				{Name: "a", Destinations: pfxs("1.1.1.1/32"), Active: true},
				{Name: "b", Destinations: pfxs("1.1.1.2/32"), Active: true}},
			[]string{"1.1.1.1-1.1.1.1=a", "1.1.1.2-1.1.1.2=b"}},
		{"longest destination wins", nil,
			[]DestEgress{
				{Name: "a", Destinations: pfxs("172.18.0.0/16"), Active: true},
				{Name: "b", Destinations: pfxs("172.18.0.5/32"), Active: true}},
			[]string{"172.18.0.0-172.18.0.4=a", "172.18.0.5-172.18.0.5=b", "172.18.0.6-172.18.255.255=a"}},
		{"identical prefix: smallest name wins", nil,
			[]DestEgress{
				{Name: "b", Destinations: pfxs("0.0.0.0/0"), Active: true},
				{Name: "a", Destinations: pfxs("0.0.0.0/0"), Active: true}},
			[]string{"0.0.0.0-255.255.255.255=a"}},
		{"a more specific bypass of the other egress does not matter", nil,
			[]DestEgress{
				{Name: "a", Destinations: pfxs("0.0.0.0/0"), Bypass: pfxs("10.0.0.0/8"), Active: true},
				{Name: "b", Destinations: pfxs("10.1.0.0/16"), Active: true}},
			[]string{"0.0.0.0-9.255.255.255=a", "10.1.0.0-10.1.255.255=b", "11.0.0.0-255.255.255.255=a"}},
		{"bypass of the longer-prefix egress cancels it, other egress takes over", nil,
			[]DestEgress{
				{Name: "a", Destinations: pfxs("10.0.0.0/8"), Active: true},
				{Name: "b", Destinations: pfxs("10.0.0.0/7"), Bypass: pfxs("10.1.0.0/16"), Active: true}},
			[]string{"10.0.0.0-10.255.255.255=a", "11.0.0.0-11.255.255.255=b"}},
		{"inactive winner: no NAT (not the less specific egress)", nil,
			[]DestEgress{
				{Name: "a", Destinations: pfxs("0.0.0.0/0"), Active: true},
				{Name: "b", Destinations: pfxs("1.0.0.0/8"), Active: false}},
			[]string{"0.0.0.0-0.255.255.255=a", "2.0.0.0-255.255.255.255=a"}},
		{"only inactive", nil, []DestEgress{{Name: "b", Destinations: pfxs("0.0.0.0/0")}}, nil},
		{"inactive winner with Drop: its ranges drop, never the less specific egress", nil,
			[]DestEgress{
				{Name: "a", Destinations: pfxs("0.0.0.0/0"), Active: true, Policy: UnavailableDrop},
				{Name: "b", Destinations: pfxs("1.0.0.0/8"), Active: false, Policy: UnavailableDrop}},
			[]string{"0.0.0.0-0.255.255.255=a", "1.0.0.0-1.255.255.255=b/drop", "2.0.0.0-255.255.255.255=a"}},
		{"inactive with Hold, exclusions and bypass still win", pfxs("10.244.0.0/16"),
			[]DestEgress{{Name: "h", Destinations: pfxs("0.0.0.0/0"), Bypass: pfxs("10.0.0.0/8"), Policy: UnavailableHold}},
			[]string{"0.0.0.0-9.255.255.255=h/hold", "11.0.0.0-255.255.255.255=h/hold"}},
		{"same egress, nat and hold neighbours do not merge", nil,
			[]DestEgress{
				{Name: "a", Destinations: pfxs("10.0.0.0/9"), Active: true},
				{Name: "z", Destinations: pfxs("10.128.0.0/9"), Policy: UnavailableHold}},
			[]string{"10.0.0.0-10.127.255.255=a", "10.128.0.0-10.255.255.255=z/hold"}},
		{"adjacent equal verdicts merge", nil,
			[]DestEgress{{Name: "a", Destinations: pfxs("10.0.0.0/9", "10.128.0.0/9"), Active: true}},
			[]string{"10.0.0.0-10.255.255.255=a"}},
		{"last address", nil,
			[]DestEgress{{Name: "a", Destinations: pfxs("255.255.255.255/32", "0.0.0.0/32"), Active: true}},
			[]string{"0.0.0.0-0.0.0.0=a", "255.255.255.255-255.255.255.255=a"}},
		{"v6 default", nil,
			[]DestEgress{{Name: "a", Destinations: pfxs("::/0"), Bypass: pfxs("fc00::/7", "fe80::/10"), Active: true}},
			[]string{"::-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff=a", "fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff=a", "fec0::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff=a"}},
		{"v6 explicit inside bypass, host and exclusion", pfxs("fc00:f853:ccd:e793::2/128"),
			[]DestEgress{{Name: "a", Destinations: pfxs("fc00:f853:ccd:e793::/64"), Bypass: pfxs("fc00::/7"), Active: true}},
			[]string{"fc00:f853:ccd:e793::-fc00:f853:ccd:e793::1=a", "fc00:f853:ccd:e793::3-fc00:f853:ccd:e793:ffff:ffff:ffff:ffff=a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fam := 4
			for _, e := range c.egs {
				for _, p := range append(slices.Clone(e.Destinations), e.Bypass...) {
					if p.Addr().Is6() {
						fam = 6
					}
				}
			}
			got := rangesStr(FlattenDestinations(fam, c.excl, c.egs))
			if !slices.Equal(got, c.want) {
				t.Errorf("got\n  %v\nwant\n  %v", got, c.want)
			}
		})
	}
}

// oracle is a deliberately naive, independent per-address implementation of
// the documented semantics.
func oracle(a netip.Addr, excl []netip.Prefix, egs []DestEgress) string {
	for _, p := range excl {
		if p.Contains(a) {
			return ""
		}
	}
	type cand struct {
		name string
		bits int
		act  bool
		pol  UnavailablePolicy
	}
	var cands []cand
	for _, e := range egs {
		type m struct {
			bits int
			dst  bool
		}
		var ms []m
		for _, p := range e.Destinations {
			if p.Contains(a) {
				ms = append(ms, m{p.Bits(), true})
			}
		}
		for _, p := range e.Bypass {
			if p.Contains(a) {
				ms = append(ms, m{p.Bits(), false})
			}
		}
		if len(ms) == 0 {
			continue
		}
		slices.SortFunc(ms, func(x, y m) int {
			if x.bits != y.bits {
				return y.bits - x.bits // longest first
			}
			if x.dst != y.dst {
				if x.dst {
					return -1 // destination before bypass
				}
				return 1
			}
			return 0
		})
		if ms[0].dst {
			cands = append(cands, cand{e.Name, ms[0].bits, e.Active, e.Policy})
		}
	}
	if len(cands) == 0 {
		return ""
	}
	slices.SortFunc(cands, func(x, y cand) int {
		if x.bits != y.bits {
			return y.bits - x.bits
		}
		if x.name < y.name {
			return -1
		}
		if x.name > y.name {
			return 1
		}
		return 0
	})
	switch {
	case cands[0].act:
		return cands[0].name + "/nat"
	case cands[0].pol == UnavailableDrop:
		return cands[0].name + "/drop"
	case cands[0].pol == UnavailableHold:
		return cands[0].name + "/hold"
	}
	return ""
}

func randPrefix(r *rand.Rand, fam int) netip.Prefix {
	if fam == 4 {
		// a small pool of "interesting" bases so that prefixes overlap a lot
		bases := []string{"0.0.0.0", "10.0.0.0", "10.1.0.0", "10.1.2.0", "172.16.0.0", "172.18.0.0", "255.255.255.0", "255.255.255.255", "192.168.1.0"}
		a := netip.MustParseAddr(bases[r.Intn(len(bases))])
		b := a.As4()
		b[3] ^= byte(r.Intn(4)) // vary host bits a bit
		a = netip.AddrFrom4(b)
		return netip.PrefixFrom(a, r.Intn(33)).Masked()
	}
	bases := []string{"::", "fc00::", "fc00:f853:ccd:e793::", "fc00:f853:ccd:e793::250:10", "fe80::", "2001:db8::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00", "2001:db8:0:1::"}
	a := netip.MustParseAddr(bases[r.Intn(len(bases))])
	b := a.As16()
	b[15] ^= byte(r.Intn(4))
	if r.Intn(4) == 0 {
		b[7] ^= byte(r.Intn(3))
	}
	a = netip.AddrFrom16(b)
	bitsN := []int{0, 7, 10, 32, 48, 56, 63, 64, 65, 96, 112, 120, 127, 128}
	return netip.PrefixFrom(a, bitsN[r.Intn(len(bitsN))]).Masked()
}

func randAddr(r *rand.Rand, fam int, pool []netip.Prefix) netip.Addr {
	if len(pool) > 0 && r.Intn(4) != 0 {
		// inside or next to a random prefix
		p := pool[r.Intn(len(pool))]
		lo, hi := prefixBounds(p)
		switch r.Intn(4) {
		case 0:
			return fromU128(fam, lo)
		case 1:
			return fromU128(fam, hi)
		case 2:
			if lo.cmp(u128{}) != 0 {
				return fromU128(fam, lo.sub1())
			}
		case 3:
			if hi.cmp(maxU128(fam)) != 0 {
				return fromU128(fam, hi.add1())
			}
		}
		return fromU128(fam, lo)
	}
	if fam == 4 {
		return netip.AddrFrom4([4]byte{byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))})
	}
	var b [16]byte
	for i := range b {
		b[i] = byte(r.Intn(256))
	}
	return netip.AddrFrom16(b)
}

func TestFlattenProperty(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, fam := range []int{4, 6} {
		for iter := 0; iter < 3000; iter++ {
			var excl []netip.Prefix
			var pool []netip.Prefix
			for i, n := 0, r.Intn(3); i < n; i++ {
				p := randPrefix(r, fam)
				excl = append(excl, p)
				pool = append(pool, p)
			}
			var egs []DestEgress
			for i, n := 0, 1+r.Intn(4); i < n; i++ {
				e := DestEgress{Name: fmt.Sprintf("e%d", r.Perm(10)[0]), Active: r.Intn(6) != 0,
					Policy: []UnavailablePolicy{UnavailableAllow, UnavailableDrop, UnavailableHold}[r.Intn(3)]}
				for j, m := 0, r.Intn(4); j < m; j++ {
					p := randPrefix(r, fam)
					e.Destinations = append(e.Destinations, p)
					pool = append(pool, p)
				}
				for j, m := 0, r.Intn(4); j < m; j++ {
					p := randPrefix(r, fam)
					e.Bypass = append(e.Bypass, p)
					pool = append(pool, p)
				}
				egs = append(egs, e)
				_ = i
			}
			// names must be unique per call
			seen := map[string]bool{}
			for i := range egs {
				for seen[egs[i].Name] {
					egs[i].Name += "x"
				}
				seen[egs[i].Name] = true
			}
			rs := FlattenDestinations(fam, excl, egs)

			// structure: sorted, disjoint, in-family, no mergeable neighbours
			for i, x := range rs {
				if x.Lo.Is4() != (fam == 4) || x.Hi.Is4() != (fam == 4) {
					t.Fatalf("wrong family in %v", x)
				}
				if toU128(x.Lo).cmp(toU128(x.Hi)) > 0 {
					t.Fatalf("inverted range %v", x)
				}
				if i > 0 {
					prev := rs[i-1]
					if toU128(prev.Hi).cmp(toU128(x.Lo)) >= 0 {
						t.Fatalf("overlap/unsorted %v %v", prev, x)
					}
					if prev.Egress == x.Egress && prev.Action == x.Action && toU128(prev.Hi).add1().cmp(toU128(x.Lo)) == 0 {
						t.Fatalf("unmerged neighbours %v %v", prev, x)
					}
				}
			}
			lookup := func(a netip.Addr) string {
				u := toU128(a)
				for _, x := range rs {
					if toU128(x.Lo).cmp(u) <= 0 && u.cmp(toU128(x.Hi)) <= 0 {
						return x.Egress + "/" + x.Action.String()
					}
				}
				return ""
			}
			var samples []netip.Addr
			for _, x := range rs { // range edges and their neighbours
				samples = append(samples, x.Lo, x.Hi)
				if u := toU128(x.Lo); u.cmp(u128{}) != 0 {
					samples = append(samples, fromU128(fam, u.sub1()))
				}
				if u := toU128(x.Hi); u.cmp(maxU128(fam)) != 0 {
					samples = append(samples, fromU128(fam, u.add1()))
				}
			}
			for i := 0; i < 60; i++ {
				samples = append(samples, randAddr(r, fam, pool))
			}
			samples = append(samples, fromU128(fam, u128{}), fromU128(fam, maxU128(fam)))
			for _, a := range samples {
				if got, want := lookup(a), oracle(a, excl, egs); got != want {
					t.Fatalf("fam %d iter %d: %s -> %q, oracle %q\nexcl=%v\negs=%+v\nranges=%v", fam, iter, a, got, want, excl, egs, rangesStr(rs))
				}
			}
		}
	}
}

func TestU128RoundTrip(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "255.255.255.255", "10.1.2.3", "::", "::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fc00:f853:ccd:e793::250:10", "8000::"} {
		a := netip.MustParseAddr(s)
		fam := 6
		if a.Is4() {
			fam = 4
		}
		if got := fromU128(fam, toU128(a)); got != a {
			t.Errorf("%s -> %s", a, got)
		}
		if u := toU128(a); u.cmp(maxU128(fam)) != 0 && fromU128(fam, u.add1().sub1()) != a {
			t.Errorf("add/sub %s", a)
		}
	}
	lo, hi := prefixBounds(netip.MustParsePrefix("2001:db8::/32"))
	if fromU128(6, lo).String() != "2001:db8::" || fromU128(6, hi).String() != "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Errorf("bounds %s %s", fromU128(6, lo), fromU128(6, hi))
	}
	lo, hi = prefixBounds(netip.MustParsePrefix("::/0"))
	if lo != (u128{}) || hi != maxU128(6) {
		t.Errorf("::/0 bounds %v %v", lo, hi)
	}
	lo, hi = prefixBounds(netip.MustParsePrefix("fc00:f853:ccd:e793::/64"))
	if fromU128(6, hi).String() != "fc00:f853:ccd:e793:ffff:ffff:ffff:ffff" {
		t.Errorf("/64 hi %s", fromU128(6, hi))
	}
	_ = lo
}
