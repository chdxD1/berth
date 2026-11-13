package dataplane

import (
	"net/netip"
	"strings"
	"testing"
)

// stateUnavailable: one pod selected by alpha (Drop; active v4 block, no v6
// block) and beta (Hold, no blocks, more specific destinations); a second pod
// selected by gamma (Allow, no blocks).
func stateUnavailable() State {
	s := State{NodeName: "w1", LocalSID: sidW1, Egresses: []EgressState{
		{Name: "alpha", Families: []FamilyState{
			{Family: 4, EgressIP: eip4, LocalPodIPs: []netip.Addr{a("10.244.1.2")}, OnUnavailable: UnavailableDrop,
				ActiveBlocks: []PortRange{{1024, 1087}}, ExcludedCIDRs: excl4, Destinations: all4, BypassCIDRs: byp4},
			{Family: 6, EgressIP: eip6, LocalPodIPs: []netip.Addr{a("fd00:10:244:1::2")}, OnUnavailable: UnavailableDrop,
				ExcludedCIDRs: excl6, Destinations: all6, BypassCIDRs: byp6},
		}},
		{Name: "beta", Families: []FamilyState{
			{Family: 4, EgressIP: a("172.18.201.1"), LocalPodIPs: []netip.Addr{a("10.244.1.2")}, OnUnavailable: UnavailableHold,
				ExcludedCIDRs: excl4, Destinations: pfxs("198.51.100.0/24")},
			{Family: 6, EgressIP: a("fc00:f853:ccd:e793::c9:1"), LocalPodIPs: []netip.Addr{a("fd00:10:244:1::2")}, OnUnavailable: UnavailableHold,
				ExcludedCIDRs: excl6, Destinations: pfxs("2001:db8:1::/48")},
		}},
		{Name: "gamma", Families: []FamilyState{
			{Family: 4, EgressIP: a("172.18.202.1"), LocalPodIPs: []netip.Addr{a("10.244.1.9")}, OnUnavailable: UnavailableAllow,
				ExcludedCIDRs: excl4, Destinations: all4},
		}},
	}}
	return s
}

func TestRenderUnavailableGolden(t *testing.T) {
	d := render(t, stateUnavailable())
	golden(t, "unavailable.nft", d.NFT)
	nft := d.NFT
	for _, want := range []string{
		// alpha v4 active: SNAT + guard drops only what can never be SNATed
		"snat ip to 172.18.200.1:1024-1087",
		"ct state { invalid, untracked } counter name \"drop_v4_alpha\" drop",
		"meta l4proto != { tcp, udp, sctp, icmp } counter name \"drop_v4_alpha\" drop",
		// alpha v6 without block: new flows dropped, protocol set per family
		"ct state { new, invalid, untracked } counter name \"drop_v6_alpha\" drop",
		"meta l4proto != { tcp, udp, sctp, icmpv6 } counter name \"drop_v6_alpha\" drop",
		// beta (Hold): queued to the agent without bypass (no listener = drop)
		"ct state new counter name \"hold_v4_beta\" queue num 4600",
		"ct state new counter name \"hold_v6_beta\" queue num 4600",
		// beta's destination wins over alpha's 0.0.0.0/0 in the guard map
		"198.51.100.0-198.51.100.255 : jump u1_v4",
		"ip saddr @g0_v4_pods ip daddr vmap @g0_v4_guard",
		"ip6 saddr @g0_v6_pods ip6 daddr vmap @g0_v6_guard",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(nft, "queue num 4600 bypass") || strings.Contains(nft, "queue num 4600 fanout") {
		t.Error("hold queue must not use bypass")
	}
	// gamma (Allow, no block): no guard, no NAT; its pod is in no guard set
	if strings.Contains(nft, "u2_v4") || strings.Contains(nft, "e2_v4") {
		t.Errorf("Allow egress without block must not get verdicts:\n%s", nft)
	}
	// the NAT map never contains beta's or alpha v6's ranges
	if strings.Contains(nft, "198.51.100.0-198.51.100.255 : jump e") || strings.Contains(nft, "map g0_v6_dst") {
		t.Errorf("inactive egress in NAT map:\n%s", nft)
	}
	// counters for every egress/family, named after the egress
	if len(d.Counters) != 10 {
		t.Fatalf("counters: %+v", d.Counters)
	}
}

func TestRenderBaseChainsAlwaysPresent(t *testing.T) {
	for _, s := range []State{stateSource(), stateGateway(), stateUnavailable(), stateMultiBlock()} {
		o := parseNFTObjects(render(t, s).NFT)
		for _, c := range []string{"sid_watch", "guard", "postrouting", "steer"} {
			if !o.Base[c] {
				t.Errorf("%s: base chain %s missing (%v)", s.NodeName, c, o.Base)
			}
		}
		if len(o.Base) != 4 {
			t.Errorf("unexpected base chains %v", o.Base)
		}
	}
}

func TestCounterName(t *testing.T) {
	if got := counterName(CounterDrop, 4, "e2e-leak.prod"); got != "drop_v4_e2e-leak.prod" {
		t.Fatal(got)
	}
	long := strings.Repeat("a", 253)
	n1, n2 := counterName(CounterHold, 6, long), counterName(CounterHold, 6, long[:252]+"b")
	if len(n1) > 200 || n1 == n2 {
		t.Fatalf("long names must be shortened and stay distinct: %d %q %q", len(n1), n1, n2)
	}
}

func TestParseNFTObjectsAndUpdateScript(t *testing.T) {
	old := render(t, stateDestinations()).NFT
	o := parseNFTObjects(old)
	if strings.Join(o.Sets, ",") != "g0_v4_pods,g1_v4_pods,g0_v6_pods" || strings.Join(o.Maps, ",") != "g0_v4_dst,g1_v4_dst,g0_v6_dst" {
		t.Fatalf("sets %v maps %v", o.Sets, o.Maps)
	}
	if !o.Base["postrouting"] || o.Base["e0_v4"] || !contains(o.Chains, "e0_v4_b1") || !contains(o.Counters, "sid_rx") {
		t.Fatalf("chains %v base %v counters %v", o.Chains, o.Base, o.Counters)
	}
	// kernel listings quote nothing and use the same layout
	listing := "table inet srv6nat {\n\tcounter drop_v4_x {\n\t\tpackets 3 bytes 4\n\t}\n\n\tset g0_v4_pods {\n\t\ttype ipv4_addr\n\t\telements = { 10.0.0.1 }\n\t}\n\n\tchain guard {\n\t\ttype filter hook forward priority filter + 10; policy accept;\n\t\tip saddr @g0_v4_pods counter packets 0 bytes 0\n\t}\n\n\tchain old_base {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n\n\tchain e9_v4 {\n\t}\n}\n"
	lo := parseNFTObjects(listing)
	if !lo.Base["guard"] || !lo.Base["old_base"] || lo.Base["e9_v4"] || !contains(lo.Counters, "drop_v4_x") {
		t.Fatalf("%+v", lo)
	}

	def := render(t, stateUnavailable()).NFT
	if got := nftUpdateScript(def, lo, false); got != def {
		t.Fatal("fresh table: the definition itself")
	}
	up := nftUpdateScript(def, lo, true)
	head := up[:strings.Index(up, "# managed by")]
	want := "add table inet srv6nat\nflush table inet srv6nat\nflush set inet srv6nat g0_v4_pods\ndelete chain inet srv6nat e9_v4\ndelete chain inet srv6nat old_base\ndelete counter inet srv6nat drop_v4_x\n"
	if head != want {
		t.Fatalf("update head:\n%s\nwant:\n%s", head, want)
	}
	if !strings.HasSuffix(up, def) {
		t.Fatal("definition must follow")
	}
	// the transition source -> unavailable deletes the stale maps and chains
	up = nftUpdateScript(def, parseNFTObjects(old), true)
	for _, want := range []string{"delete map inet srv6nat g1_v4_dst", "delete chain inet srv6nat e0_v4_b0", "flush map inet srv6nat g0_v4_dst", "flush set inet srv6nat g0_v6_pods"} {
		if !strings.Contains(up, want) {
			t.Errorf("missing %q in\n%s", want, up)
		}
	}
	if strings.Contains(up, "delete chain inet srv6nat postrouting") || strings.Contains(up, "delete table") {
		t.Errorf("base chains / the table must never be deleted in place:\n%s", up)
	}
	if !strings.HasPrefix(replaceScript(def), "table inet srv6nat\ndelete table inet srv6nat\n") {
		t.Fatal("replace script")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestParseCounters(t *testing.T) {
	m, err := ParseCounters(`{"nftables": [{"metainfo": {"version": "1.0.6"}}, {"counter": {"family": "inet", "name": "drop_v4_e2e-leak", "table": "srv6nat", "handle": 3, "packets": 17, "bytes": 1020}}, {"counter": {"name": "sid_rx", "packets": 5}}]}`)
	if err != nil || m["drop_v4_e2e-leak"] != 17 || m["sid_rx"] != 5 || len(m) != 2 {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := ParseCounters("garbage"); err == nil {
		t.Fatal("want error")
	}
}

func TestResolve(t *testing.T) {
	s := Normalize(stateUnavailable())
	for _, c := range []struct {
		src, dst, egress string
		act              DestAction
		active           bool
	}{
		{"10.244.1.2", "8.8.8.8", "alpha", ActNAT, true},
		{"10.244.1.2", "198.51.100.7", "beta", ActHold, false},
		{"10.244.1.2", "10.1.2.3", "", ActNAT, false},   // bypassed
		{"10.244.1.2", "10.244.3.4", "", ActNAT, false}, // excluded pod CIDR
		{"fd00:10:244:1::2", "2001:db8:1::5", "beta", ActHold, false},
		{"fd00:10:244:1::2", "2001:db8:2::5", "alpha", ActDrop, false},
		{"10.244.1.9", "8.8.8.8", "gamma", ActNAT, false}, // Allow without block: no verdict
		{"10.244.7.7", "8.8.8.8", "", ActNAT, false},      // unknown pod
		{"10.244.1.2", "2001:db8::1", "", ActNAT, false},  // family mismatch
	} {
		r := Resolve(s, a(c.src), a(c.dst))
		if r.Egress != c.egress || (r.Egress != "" && (r.Action != c.act || r.Active != c.active)) {
			t.Errorf("%s -> %s: got %+v", c.src, c.dst, r)
		}
	}
	if r := Resolve(s, a("10.244.1.2"), a("198.51.100.7")); r.EgressIP != a("172.18.201.1") || r.Policy != UnavailableHold {
		t.Errorf("egress ip/policy: %+v", r)
	}
}

func TestCanonicalListing(t *testing.T) {
	a := "table inet srv6nat {\n\tset s {\n\t\ttype ipv4_addr\n\t}\n\n\tchain b {\n\t\tjump c\n\t}\n\n\tchain c {\n\t}\n}\n"
	b := "table inet srv6nat {\n\tchain c {\n\t}\n\n\tset s {\n\t\ttype ipv4_addr\n\t}\n\n\tchain b {\n\t\tjump c\n\t}\n}\n"
	if canonicalListing(a) != canonicalListing(b) {
		t.Fatalf("order must not matter:\n%s\n%s", canonicalListing(a), canonicalListing(b))
	}
	if canonicalListing(a) == canonicalListing(strings.Replace(b, "jump c", "jump s", 1)) {
		t.Fatal("content must matter")
	}
}
