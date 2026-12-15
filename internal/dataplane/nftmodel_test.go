// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// goldenStates are the golden scenarios (testdata/*.nft) plus "edges".
func goldenStates() map[string]State {
	return map[string]State{
		"source":         stateSource(),
		"multiblock":     stateMultiBlock(),
		"gateway":        stateGateway(),
		"gateway_source": stateGatewaySource(),
		"destinations":   stateDestinations(),
		"unavailable":    stateUnavailable(),
		"edges":          stateEdges(),
		"service":        stateService(),
		"service_local":  stateServiceLocalOnly(),
	}
}

// stateEdges is a gateway + source node at the edges of the encodings: port
// blocks starting at 0 and ending at 65535, a single-port block, adjacent
// blocks of different nodes, and more remote blocks and pods than fit in one
// netlink message of elements (named and anonymous sets are sent in chunks).
func stateEdges() State {
	s := stateGatewaySource()
	f4, f6 := &s.Egresses[0].Families[0], &s.Egresses[0].Families[1]
	f4.ActiveBlocks = []PortRange{{65535, 65535}}
	f4.RemoteBlocks = []RemoteBlock{
		{Range: PortRange{0, 63}, NodeName: "w1", NodeSID: sidW1, NodeAddr: nodeW1},
		{Range: PortRange{65472, 65534}, NodeName: "w2", NodeSID: sidW2, NodeAddr: nodeW2},
	}
	for i := 0; i < 600; i++ { // 1024.. in 32-port blocks, alternating nodes
		rb := RemoteBlock{Range: PortRange{uint16(1024 + 32*i), uint16(1024 + 32*i + 31)}, NodeName: "w1", NodeSID: sidW1, NodeAddr: nodeW1}
		if i%2 == 1 {
			rb.NodeName, rb.NodeSID, rb.NodeAddr = "w2", sidW2, nodeW2
		}
		f4.RemoteBlocks = append(f4.RemoteBlocks, rb)
	}
	f6.RemoteBlocks = []RemoteBlock{
		{Range: PortRange{0, 0}, NodeName: "w1", NodeSID: sidW1, NodeAddr: nodeW1},
		{Range: PortRange{1, 65535}, NodeName: "w2", NodeSID: sidW2, NodeAddr: nodeW2},
	}
	for i := 0; i < 700; i++ {
		f4.LocalPodIPs = append(f4.LocalPodIPs, netip.AddrFrom4([4]byte{10, 244, byte(i >> 8), byte(i)}))
	}
	return s
}

func TestRenderBaseChainsAlwaysPresent(t *testing.T) {
	want := map[string]nftBase{
		"sid_watch":   {Type: "filter", Hook: nfInetPrerouting, Prio: -300, Policy: nfAccept},
		"steer":       {Type: "filter", Hook: nfInetPrerouting, Prio: -300, Policy: nfAccept},
		"guard":       {Type: "filter", Hook: nfInetForward, Prio: 10, Policy: nfAccept},
		"postrouting": {Type: "nat", Hook: nfInetPostrouting, Prio: 90, Policy: nfAccept},
	}
	for name, s := range goldenStates() {
		tbl := render(t, s).Table
		got := map[string]nftBase{}
		for _, c := range tbl.Chains {
			if c.Base != nil {
				got[c.Name] = *c.Base
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: base chains %v, want %v", name, got, want)
		}
	}
}

func k16(v uint16) []byte { return be16(v) }

func TestIntervalEncodingRoundTrip(t *testing.T) {
	j := func(c string) *nftVerdict { return &nftVerdict{Code: nftJump, Chain: c} }
	for _, tc := range []struct {
		name  string
		anon  bool
		elems []nftElem
		raw   string // expected kernel elements: key[/end][:chain]
	}{
		{"from zero to max, one range", false,
			[]nftElem{{Key: k16(0), KeyEnd: k16(0xffff), Verdict: j("a")}},
			"0000:jump a"},
		{"leading end element, end-exclusive", false,
			[]nftElem{{Key: k16(1024), KeyEnd: k16(1087), Verdict: j("a")}},
			"0000/end 0400:jump a 0440/end"},
		{"adjacent ranges keep their end element (named)", false,
			[]nftElem{{Key: k16(1024), KeyEnd: k16(1087), Verdict: j("a")}, {Key: k16(1088), KeyEnd: k16(1151), Verdict: j("b")}},
			"0000/end 0400:jump a 0440/end 0440:jump b 0480/end"},
		{"adjacent ranges drop it (anonymous)", true,
			[]nftElem{{Key: k16(1024), KeyEnd: k16(1087), Verdict: j("a")}, {Key: k16(1088), KeyEnd: k16(1151), Verdict: j("b")}},
			"0400:jump a 0440:jump b 0480/end"},
		{"single ports and the maximum", false,
			[]nftElem{{Key: k16(0), KeyEnd: k16(0), Verdict: j("a")}, {Key: k16(80), Verdict: j("b")}, {Key: k16(0xffff), KeyEnd: k16(0xffff), Verdict: j("c")}},
			"0000:jump a 0001/end 0050:jump b 0051/end ffff:jump c"},
	} {
		s := &nftSet{Flags: nftSetInterval | nftSetMap, KeyLen: 2, Verdict: true, Elems: tc.elems}
		if tc.anon {
			s.Flags |= nftSetAnonymous | nftSetConstant
		}
		var parts []string
		for _, r := range s.nftRawElems() {
			p := fmt.Sprintf("%x", r.Key)
			if r.End {
				p += "/end"
			}
			if r.Verdict != nil {
				p += ":" + r.Verdict.String()
			}
			parts = append(parts, p)
		}
		if got := strings.Join(parts, " "); got != tc.raw {
			t.Errorf("%s: raw %s, want %s", tc.name, got, tc.raw)
		}
		// decoding (from any order, as a dump returns them) gives the ranges back
		raw := s.nftRawElems()
		slices.Reverse(raw)
		back := &nftSet{Flags: s.Flags, KeyLen: 2, Verdict: true, Elems: elemsFromRaw(raw)}
		if back.canon() != s.canon() {
			t.Errorf("%s: round trip\n%s\nwant\n%s", tc.name, back.canon(), s.canon())
		}
	}
	// IPv4 / IPv6 address ranges to the top of the space
	for _, keys := range [][2]string{{"0.0.0.0", "255.255.255.255"}, {"10.0.0.1", "255.255.255.255"}, {"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}, {"fe80::1", "fe80::1"}} {
		lo, hi := addrBytes(a(keys[0])), addrBytes(a(keys[1]))
		s := &nftSet{Flags: nftSetInterval | nftSetMap, KeyLen: uint32(len(lo)), Verdict: true, Elems: []nftElem{{Key: lo, KeyEnd: hi, Verdict: j("x")}}}
		back := elemsFromRaw(s.nftRawElems())
		if len(back) != 1 || !bytes.Equal(back[0].Key, lo) || !bytes.Equal(back[0].KeyEnd, hi) {
			t.Errorf("%v: decoded %+v", keys, back)
		}
	}
}

// The canonical form ignores what does not change packet handling: the nft
// datatype of a set, the order of anonymous set elements, interval encodings
// and the max registers the kernel fills in for NAT.
func TestCanonicalFormRobustness(t *testing.T) {
	s1 := anonSet(nftTypeInetProto, 1, byteKeys(6, 17, 132, 1)...)
	s2 := anonSet(nftTypeInteger, 1, byteKeys(1, 132, 17, 6)...)
	s1.normalizeElems()
	s2.normalizeElems()
	if s1.canon() != s2.canon() {
		t.Fatalf("%s != %s", s1.canon(), s2.canon())
	}
	nat := xSnat(4, a("172.18.200.1"), PortRange{80, 80})
	nat2 := nat[len(nat)-1]
	nat2.NatRegs[3] = nat2.NatRegs[2] // as dumped by the kernel
	if nat[len(nat)-1].String() != nat2.String() {
		t.Fatalf("%s != %s", nat[len(nat)-1], nat2)
	}
	other := xSnat(4, a("172.18.200.1"), PortRange{80, 81})
	if other[len(other)-1].String() == nat2.String() {
		t.Fatal("a port range must differ from a single port")
	}
	// a different element, verdict, flag or key length is a difference
	base := &nftSet{Flags: nftSetInterval | nftSetMap, KeyLen: 2, Verdict: true, Elems: []nftElem{{Key: k16(1), KeyEnd: k16(2), Verdict: &nftVerdict{Code: nftJump, Chain: "a"}}}}
	for _, mut := range []func(*nftSet){
		func(s *nftSet) { s.Elems[0].KeyEnd = k16(3) },
		func(s *nftSet) { s.Elems[0].Verdict = &nftVerdict{Code: nftJump, Chain: "b"} },
		func(s *nftSet) { s.Flags &^= nftSetInterval },
		func(s *nftSet) { s.KeyLen = 4 },
	} {
		c := *base
		c.Elems = []nftElem{base.Elems[0]}
		mut(&c)
		if c.canon() == base.canon() {
			t.Errorf("mutation not detected: %s", c.canon())
		}
	}
}

func TestPlanNFTNothingWhenEqual(t *testing.T) {
	for name, s := range goldenStates() {
		d := render(t, s)
		sim := &nftSim{}
		if err := sim.Apply(context.Background(), planNFT(d.Table, nil)); err != nil {
			t.Fatalf("%s: fresh load: %v", name, err)
		}
		if ops := planNFT(d.Table, sim.live); len(ops) != 0 {
			t.Fatalf("%s: not converged:\n%s", name, opStrings(ops))
		}
		if planNFT(nil, nil) != nil {
			t.Fatal("no table wanted, none there: nothing to do")
		}
		if got := opStrings(planNFT(nil, sim.live)); got != "delete table inet berth" {
			t.Fatalf("%s: %s", name, got)
		}
	}
}

// Every transition between the golden states (and from/to an empty node)
// is one in-place transaction that converges: the table and the base chains
// are never deleted or re-created, wanted counters are never deleted, and a
// second plan is empty.
func TestPlanNFTTransitionsInPlace(t *testing.T) {
	states := goldenStates()
	names := make([]string, 0, len(states))
	for n := range states {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, from := range names {
		for _, to := range names {
			sim := &nftSim{}
			ctx := context.Background()
			if err := sim.Apply(ctx, planNFT(render(t, states[from]).Table, nil)); err != nil {
				t.Fatal(err)
			}
			hooks := sim.hookChanges
			want := render(t, states[to]).Table
			ops := planNFT(want, sim.live)
			for _, op := range ops {
				if op.Kind == opDelTable || op.Kind == opAddTable {
					t.Errorf("%s -> %s: %s", from, to, op)
				}
				if op.Kind == opDelCounter && slices.Contains(want.Counters, op.Name) {
					t.Errorf("%s -> %s: wanted counter deleted: %s", from, to, op)
				}
			}
			if err := sim.Apply(ctx, ops); err != nil {
				t.Fatalf("%s -> %s: %v\n%s", from, to, err, opStrings(ops))
			}
			if sim.hookChanges != hooks {
				t.Errorf("%s -> %s: base chain deleted or re-created:\n%s", from, to, opStrings(ops))
			}
			if rest := planNFT(want, sim.live); len(rest) != 0 {
				t.Errorf("%s -> %s: not converged:\n%s", from, to, opStrings(rest))
			}
			if from == to && len(ops) != 0 {
				t.Errorf("%s: no-op expected:\n%s", from, opStrings(ops))
			}
		}
	}
}

// A change of only the elements of a set refills that set and touches
// nothing else (the rules referencing it stay).
func TestPlanNFTMinimalElementChange(t *testing.T) {
	s := stateMultiBlock()
	sim := &nftSim{}
	ctx := context.Background()
	if err := sim.Apply(ctx, planNFT(render(t, s).Table, nil)); err != nil {
		t.Fatal(err)
	}
	s.Egresses[0].Families[0].LocalPodIPs = append(s.Egresses[0].Families[0].LocalPodIPs, a("10.244.1.77"))
	got := opStrings(planNFT(render(t, s).Table, sim.live))
	if got != "flush set inet berth g0_v4_pods\nadd element inet berth g0_v4_pods (3 elements)" {
		t.Fatalf("got\n%s", got)
	}
	// a new block: only the SNAT chains of that family change
	s.Egresses[0].Families[1].ActiveBlocks = append(s.Egresses[0].Families[1].ActiveBlocks, PortRange{4096, 4159})
	if err := sim.Apply(ctx, planNFT(render(t, stateMultiBlock()).Table, sim.live)); err != nil {
		t.Fatal(err)
	}
	got = opStrings(planNFT(render(t, s).Table, sim.live))
	for _, line := range strings.Split(got, "\n") {
		if !strings.Contains(line, "e0_v6") && !strings.Contains(line, "g0_v4_pods") {
			t.Errorf("unexpected operation %q in\n%s", line, got)
		}
	}
	if !strings.Contains(got, "add chain inet berth e0_v6_b2") || !strings.Contains(got, "flush chain inet berth e0_v6\n") {
		t.Errorf("got\n%s", got)
	}
}

// A table edited by hand (foreign rule in a base chain, unknown expression,
// a base chain with another priority, a stray set and chain) is repaired in
// place; only the base chain whose hook changed is re-created.
func TestPlanNFTRepairsHandEdits(t *testing.T) {
	d := render(t, stateUnavailable())
	sim := &nftSim{}
	ctx := context.Background()
	if err := sim.Apply(ctx, planNFT(d.Table, nil)); err != nil {
		t.Fatal(err)
	}
	g, _ := sim.live.chain("guard")
	g.Rules = append(g.Rules, nftRule{Exprs: []nftExpr{{Op: "unknown *expr.Log"}}})
	st, _ := sim.live.chain("steer")
	st.Base.Prio = -200
	sim.live.Sets = append(sim.live.Sets, &nftSet{Name: "mine", KeyLen: 4})
	sim.live.Chains = append(sim.live.Chains, &nftChain{Name: "mine", Rules: []nftRule{{Exprs: []nftExpr{xLookupNamed("mine", false)}}}})
	ops := planNFT(d.Table, sim.live)
	hooks := sim.hookChanges
	if err := sim.Apply(ctx, ops); err != nil {
		t.Fatalf("%v\n%s", err, opStrings(ops))
	}
	if rest := planNFT(d.Table, sim.live); len(rest) != 0 {
		t.Fatalf("not converged:\n%s", opStrings(rest))
	}
	got := opStrings(ops)
	if sim.hookChanges-hooks != 2 || !strings.Contains(got, "delete chain inet berth steer") || strings.Contains(got, "delete chain inet berth guard") {
		t.Fatalf("only steer (other priority) may be re-created:\n%s", got)
	}
}
