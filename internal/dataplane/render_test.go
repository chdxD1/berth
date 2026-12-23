// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"flag"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

var (
	eip4   = a("172.18.200.1")
	eip6   = a("fc00:f853:ccd:e793::c8:1")
	nodeW1 = a("fc00:f853:ccd:e793::2")
	nodeW2 = a("fc00:f853:ccd:e793::3")
)

func testFacts() Facts {
	return Facts{
		Links: []LinkFact{
			{Name: "lo", MTU: 65536, Up: true, Addrs: []netip.Prefix{pfx("127.0.0.1/8"), pfx("::1/128")}},
			{Name: "eth0", MTU: 1500, Up: true, MAC: "02:42:ac:12:00:04",
				Addrs: []netip.Prefix{pfx("172.18.0.4/16"), pfx("fc00:f853:ccd:e793::4/64"), pfx("fe80::42:acff:fe12:4/64")}},
			{Name: "veth1", MTU: 1500, Up: true, Addrs: []netip.Prefix{pfx("10.244.0.1/32")}},
		},
		DefaultDev4: "eth0", DefaultDev6: "eth0",
	}
}

var (
	all4, all6 = []netip.Prefix{pfx("0.0.0.0/0")}, []netip.Prefix{pfx("::/0")}
	// the CRD default bypass list split by family
	byp4 = []netip.Prefix{pfx("10.0.0.0/8"), pfx("172.16.0.0/12"), pfx("192.168.0.0/16"), pfx("169.254.0.0/16")}
	byp6 = []netip.Prefix{pfx("fc00::/7"), pfx("fe80::/10")}
)

var excl4 = []netip.Prefix{pfx("10.244.0.0/16"), pfx("10.96.0.0/16"), pfx("172.18.0.2/32"), pfx("172.18.0.3/32"), pfx("10.244.3.0/24")}
var excl6 = []netip.Prefix{pfx("fd00:10:244::/56"), pfx("fd00:10:96::/112"), pfx("fc00:f853:ccd:e793::2/128")}

// Source node, one active block per family.
func stateSource() State {
	return State{NodeName: "w1", Egresses: []EgressState{{Name: "web", Families: []FamilyState{
		{Family: 4, EgressIP: eip4, LocalPodIPs: []netip.Addr{a("10.244.1.2"), a("10.244.1.3")},
			ActiveBlocks: []PortRange{{1024, 1087}}, ExcludedCIDRs: excl4, Destinations: all4},
		{Family: 6, EgressIP: eip6, LocalPodIPs: []netip.Addr{a("fd00:10:244:1::2")},
			ActiveBlocks: []PortRange{{2048, 2111}}, ExcludedCIDRs: excl6, Destinations: all6},
	}}}}
}

// Source node with two active blocks and a draining one.
func stateMultiBlock() State {
	s := stateSource()
	f := &s.Egresses[0].Families[0]
	f.ActiveBlocks = []PortRange{{1024, 1087}, {4096, 4159}}
	f.DrainingBlocks = []PortRange{{8192, 8255}}
	g := &s.Egresses[0].Families[1]
	g.ActiveBlocks = []PortRange{{2048, 2111}, {3072, 3135}}
	return s
}

// Source node, two egresses selecting the same pod (and one pod only the
// first selects): alpha NATs everything except the default bypass ranges with
// two blocks, beta only 172.18.250.12 / its IPv6 equivalent plus a more
// specific hole inside the bypass ranges.
func stateDestinations() State {
	beta4, beta6 := a("172.18.201.1"), a("fc00:f853:ccd:e793::c9:1")
	return State{NodeName: "w1", Egresses: []EgressState{
		{Name: "alpha", Families: []FamilyState{
			{Family: 4, EgressIP: eip4, LocalPodIPs: []netip.Addr{a("10.244.1.2"), a("10.244.1.3")},
				ActiveBlocks: []PortRange{{1024, 1087}, {4096, 4159}}, ExcludedCIDRs: excl4, Destinations: all4, BypassCIDRs: byp4},
			{Family: 6, EgressIP: eip6, LocalPodIPs: []netip.Addr{a("fd00:10:244:1::2")},
				ActiveBlocks: []PortRange{{2048, 2111}}, ExcludedCIDRs: excl6, Destinations: all6, BypassCIDRs: byp6},
		}},
		{Name: "beta", Families: []FamilyState{
			{Family: 4, EgressIP: beta4, LocalPodIPs: []netip.Addr{a("10.244.1.2")},
				ActiveBlocks: []PortRange{{5120, 5183}}, ExcludedCIDRs: excl4,
				Destinations: pfxs("172.18.250.12/32", "172.18.0.0/16")},
			{Family: 6, EgressIP: beta6, LocalPodIPs: []netip.Addr{a("fd00:10:244:1::2")},
				ActiveBlocks: []PortRange{{6144, 6207}}, ExcludedCIDRs: excl6,
				Destinations: pfxs("fc00:f853:ccd:e793::250:12/128", "fc00:f853:ccd:e793::/64")},
		}},
	}}
}

// Gateway only (control-plane, no local pods), two remote nodes.
func stateGateway() State {
	return State{NodeName: "cp", Egresses: []EgressState{{Name: "web", Families: []FamilyState{
		{Family: 4, EgressIP: eip4, IsGateway: true, RemoteBlocks: []RemoteBlock{
			{Range: PortRange{1024, 1087}, NodeName: "w1", NodeAddr: nodeW1},
			{Range: PortRange{4096, 4159}, NodeName: "w1", NodeAddr: nodeW1},
			{Range: PortRange{1088, 1151}, NodeName: "w2", NodeAddr: nodeW2},
		}},
		{Family: 6, EgressIP: eip6, IsGateway: true, RemoteBlocks: []RemoteBlock{
			{Range: PortRange{2048, 2111}, NodeName: "w2", NodeAddr: nodeW2},
		}},
	}}}}
}

// The same gateway in a cluster whose nodes publish IPv4 addresses: the
// tunnel runs over the IPv4 underlay (both egress IP families inside it).
func stateGatewayV4() State {
	s := stateGateway()
	for i := range s.Egresses[0].Families {
		for j := range s.Egresses[0].Families[i].RemoteBlocks {
			rb := &s.Egresses[0].Families[i].RemoteBlocks[j]
			rb.NodeAddr = map[string]netip.Addr{"w1": a("172.18.0.2"), "w2": a("172.18.0.3")}[rb.NodeName]
		}
	}
	return s
}

// Gateway that is also a source node: its own blocks stay out of the steering maps.
func stateGatewaySource() State {
	s := stateGateway()
	f := &s.Egresses[0].Families[0]
	f.LocalPodIPs = []netip.Addr{a("10.244.0.5")}
	f.ActiveBlocks = []PortRange{{9216, 9279}}
	f.ExcludedCIDRs = excl4
	f.Destinations = all4
	return s
}

// Announce mode Service: a steering node that is also a source node, both
// families steered (v6 without own blocks).
func stateService() State {
	s := stateGatewaySource()
	for i := range s.Egresses[0].Families {
		s.Egresses[0].Families[i].ServiceMode = true
	}
	return s
}

// Announce mode Service: a steering node with nothing to steer to another
// node (IPv4: only an own block; IPv6: no block at all, everything dropped),
// next to a builtin egress this node is not the gateway of.
func stateServiceLocalOnly() State {
	s := stateService()
	s.Egresses[0].Families[0].RemoteBlocks = nil
	s.Egresses[0].Families[1].RemoteBlocks = nil
	s.Egresses = append(s.Egresses, EgressState{Name: "zz-builtin", Families: []FamilyState{
		{Family: 4, EgressIP: a("172.18.201.1"), LocalPodIPs: []netip.Addr{a("10.244.0.6")},
			ActiveBlocks: []PortRange{{1024, 1087}}, ExcludedCIDRs: excl4, Destinations: all4},
	}})
	return s
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if string(want) != got {
		t.Errorf("%s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func render(t *testing.T, s State) Desired {
	t.Helper()
	d, err := Render(Normalize(s), DefaultOptions(), testFacts())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// describe renders the non-nft part of Desired in a stable text form.
func describe(d Desired) string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s + "\n") }
	for _, l := range d.Links {
		w("link " + l.Name + " " + l.Kind + " port=" + itoa(l.Port) + " mac=" + l.MAC + " mtu=" + itoa(l.MTU) + " addr=" + l.Addr)
	}
	for _, s := range d.Sysctls {
		w("sysctl " + s.Path + "=" + s.Value)
	}
	for _, n := range d.Neighs {
		w("neigh " + n.Addr.String() + " lladdr " + n.MAC + " dev " + n.Dev)
	}
	for _, r := range d.Routes {
		dst := r.Dst.String()
		if r.Throw {
			dst = "throw " + dst
		}
		w(strings.TrimSpace("route -"+itoa(r.Family)+" "+dst+" "+strings.Join(r.Spec(), " ")) + " table " + itoa(r.Table))
	}
	for _, r := range d.Rules {
		w("rule -" + itoa(r.Family) + " " + strings.Join(ruleSel(r), " "))
	}
	for _, p := range d.Proxies {
		w("proxy " + p.Addr.String() + " dev " + p.Dev)
	}
	for _, x := range d.Warnings {
		w("warning " + x)
	}
	return b.String()
}

// --snat-mark: a postrouting chain after the nat hook marks what leaves with
// an egress IP as source (Calico eBPF, docs/calico-ebpf.md).
func TestRenderSNATMark(t *testing.T) {
	opt := DefaultOptions()
	opt.SNATMark = 0x03000000
	d, err := Render(Normalize(stateSource()), opt, testFacts())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "snat_mark.nft", d.NFT)
	if strings.Contains(render(t, stateSource()).NFT, "snat_mark") {
		t.Fatal("no mark chain without the option")
	}
	opt.SNATMark = 0x10
	if opt.validate() == nil {
		t.Fatal("a SNAT mark inside the steering mask must be rejected")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestRenderGolden(t *testing.T) {
	for name, s := range map[string]State{
		"source":         stateSource(),
		"multiblock":     stateMultiBlock(),
		"gateway":        stateGateway(),
		"gateway_v4":     stateGatewayV4(),
		"gateway_source": stateGatewaySource(),
		"destinations":   stateDestinations(),
		"service":        stateService(),
		"service_local":  stateServiceLocalOnly(),
	} {
		t.Run(name, func(t *testing.T) {
			d := render(t, s)
			golden(t, name+".nft", d.NFT)
			golden(t, name+".ip", describe(d))
		})
	}
}

func TestRenderEmpty(t *testing.T) {
	d := render(t, State{NodeName: "n"})
	if d.NFT != "" || len(d.Links)+len(d.Routes)+len(d.Rules)+len(d.Proxies)+len(d.Sysctls) != 0 {
		t.Fatalf("empty state must render nothing: %+v", d)
	}
	// Pods selected but no block yet (policy Allow): no NAT, no guard, no
	// source role; the table only holds the (empty) base chains.
	s := stateSource()
	for i := range s.Egresses[0].Families {
		s.Egresses[0].Families[i].ActiveBlocks = nil
	}
	if d := render(t, s); strings.Contains(d.NFT, "snat") || strings.Contains(d.NFT, "vmap") || d.Source || len(d.Links) != 0 {
		t.Fatalf("no blocks, Allow -> no verdicts: %+v", d)
	}
}

func TestDrainingOnlyKeepsDecapButNoSNAT(t *testing.T) {
	s := stateSource()
	f := &s.Egresses[0].Families[0]
	f.DrainingBlocks, f.ActiveBlocks = f.ActiveBlocks, nil
	s.Egresses[0].Families = s.Egresses[0].Families[:1]
	d := render(t, s)
	if !d.Source || strings.Contains(d.NFT, "snat") || !strings.Contains(d.NFT, "tunnel_rx") || !slices.ContainsFunc(d.Links, func(l Link) bool { return l.Name == TunnelDev }) {
		t.Fatalf("draining-only must keep the decap and drop SNAT:\n%s", d.NFT)
	}
}

func TestGatewaySourceOwnBlocksNotSteered(t *testing.T) {
	d := render(t, stateGatewaySource())
	if strings.Contains(d.NFT, "9216") && strings.Count(d.NFT, "9216-9279") != 1 {
		t.Fatalf("own block must only appear in the snat rule:\n%s", d.NFT)
	}
	steer := d.NFT[strings.Index(d.NFT, "map s0_v4_l4"):]
	if strings.Contains(steer, "9216") {
		t.Fatalf("own block in steering maps:\n%s", steer)
	}
	if !strings.Contains(d.NFT, "snat ip to 172.18.200.1:9216-9279") {
		t.Fatalf("own block not used for SNAT:\n%s", d.NFT)
	}
	// Remote blocks equal to own node's name are ignored defensively.
	s := stateGatewaySource()
	s.Egresses[0].Families[0].RemoteBlocks = append(s.Egresses[0].Families[0].RemoteBlocks,
		RemoteBlock{Range: PortRange{9216, 9279}, NodeName: "cp", NodeAddr: nodeW1})
	if d2 := render(t, s); d2.NFT != d.NFT {
		t.Fatal("self remote block must be ignored")
	}
}

func TestMarkAllocation(t *testing.T) {
	opt := DefaultOptions()
	mk := func(names ...string) State {
		var rbs []RemoteBlock
		for i, n := range names {
			rbs = append(rbs, RemoteBlock{Range: PortRange{uint16(1024 + 64*i), uint16(1087 + 64*i)}, NodeName: n, NodeAddr: nodeW1})
		}
		return State{NodeName: "gw", Egresses: []EgressState{{Name: "e", Families: []FamilyState{{Family: 4, EgressIP: eip4, IsGateway: true, RemoteBlocks: rbs}}}}}
	}
	names := []string{}
	for i := 0; i < 255; i++ {
		names = append(names, "node-"+strconv.Itoa(i))
	}
	rs, err := allocateRemotes(mk(names...), opt)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint32]bool{}
	for _, r := range rs {
		if r.Mark == 0 || r.Mark&^opt.MarkMask != 0 || seen[r.Mark] || r.Table != GatewayTableBase+r.Slot {
			t.Fatalf("bad allocation %+v", r)
		}
		seen[r.Mark] = true
	}
	if _, err := allocateRemotes(mk(append(names, "one-too-many")...), opt); err == nil {
		t.Fatal("want capacity error")
	}
	// Deterministic, and a node keeps its slot when an unrelated node is added.
	a1, _ := allocateRemotes(mk("alpha", "beta"), opt)
	a2, _ := allocateRemotes(mk("beta", "alpha", "gamma"), opt)
	slot := map[string]int{}
	for _, r := range a2 {
		slot[r.Name] = r.Slot
	}
	for _, r := range a1 {
		if slot[r.Name] != r.Slot {
			t.Fatalf("%s moved from %d to %d", r.Name, r.Slot, slot[r.Name])
		}
	}
	// Shifted masks.
	opt2 := Options{MarkMask: 0x00ff0000}
	r2, err := allocateRemotes(mk("x"), opt2)
	if err != nil || r2[0].Mark&^0x00ff0000 != 0 || r2[0].Mark == 0 {
		t.Fatalf("shifted: %+v %v", r2, err)
	}
	// 0xffff0000: more slots than on-link next hops below TunnelAddr
	for _, bad := range []uint32{0, 0x0101, 0xc000, 0x4000, 0xffff0000} {
		if (Options{MarkMask: bad, TunnelPort: DefaultTunnelPort}).validate() == nil {
			t.Fatalf("mask %#x must be rejected", bad)
		}
	}
	if (Options{MarkMask: 0x7fff0000, TunnelPort: DefaultTunnelPort}).validate() != nil || (Options{MarkMask: DefaultMarkMask}).validate() == nil {
		t.Fatal("a 15-bit mask is valid; a tunnel port is required")
	}
}

// The inner frame of the tunnel is addressed to the owning node's device:
// every node derives the same address for a given node name, the addresses
// differ between nodes (a VXLAN device drops frames from its own address),
// and the next hops that map to them never collide with the device's own
// address.
func TestTunnelAddressing(t *testing.T) {
	seen := map[string]string{}
	for i := 1; i < 4000; i++ {
		for _, name := range []string{"node-" + strconv.Itoa(i), "ip-10-0-" + strconv.Itoa(i>>8) + "-" + strconv.Itoa(i&0xff) + ".eu-central-1.compute.internal"} {
			m := TunnelMAC(name)
			hw, err := net.ParseMAC(m)
			if err != nil || hw[0]&0x03 != 0x02 {
				t.Fatalf("%s: %q is not a locally administered unicast address (%v)", name, m, err)
			}
			if o, dup := seen[m]; dup {
				t.Fatalf("%s and %s share %s", name, o, m)
			}
			seen[m] = name
		}
	}
	own := pfx(TunnelAddr).Addr()
	for _, slot := range []int{1, 255, 256, maxMarkSlots} {
		nh4, nh6 := tunnelNextHop(4, slot), tunnelNextHop(6, slot)
		if !nh4.IsLinkLocalUnicast() || !nh6.IsLinkLocalUnicast() || nh4.Compare(own) >= 0 {
			t.Fatalf("slot %d: next hops %s %s", slot, nh4, nh6)
		}
	}
	if tunnelNextHop(4, 0x1234) != a("169.254.18.52") || tunnelNextHop(6, 0x1234) != a("fe80::1234") {
		t.Fatalf("next hops of slot 0x1234: %s %s", tunnelNextHop(4, 0x1234), tunnelNextHop(6, 0x1234))
	}
}

func TestMergePrefixes(t *testing.T) {
	got := mergePrefixes([]netip.Prefix{pfx("10.244.3.0/24"), pfx("10.244.0.0/16"), pfx("10.244.0.0/16"), pfx("172.18.0.2/32"), pfx("10.1.2.3/8")})
	want := "[10.0.0.0/8 172.18.0.2/32]"
	if s := fmtPrefixes(got); s != want {
		t.Fatalf("got %s want %s", s, want)
	}
}

func fmtPrefixes(ps []netip.Prefix) string {
	var parts []string
	for _, p := range ps {
		parts = append(parts, p.String())
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func TestUplinkAndTunnelMTU(t *testing.T) {
	f := testFacts()
	f.Links[1].MTU = 9000
	d, err := Render(Normalize(stateGateway()), DefaultOptions(), f)
	if err != nil {
		t.Fatal(err)
	}
	var mtu int
	for _, l := range d.Links {
		if l.Name == TunnelDev {
			mtu = l.MTU
		}
	}
	if mtu != 9000-TunnelOverhead6 {
		t.Fatalf("tunnel mtu %d", mtu)
	}
	if d, err = Render(Normalize(stateGatewayV4()), DefaultOptions(), f); err != nil || d.Links[0].Name != TunnelDev || d.Links[0].MTU != 9000-TunnelOverhead4 {
		t.Fatalf("tunnel mtu over IPv4: %+v, %v", d.Links, err)
	}
	// An EIP outside every connected prefix gets a route but no proxy entry.
	s := stateGateway()
	s.Egresses[0].Families[0].EgressIP = a("198.51.100.7")
	d = render(t, s)
	for _, p := range d.Proxies {
		if p.Addr.Is4() {
			t.Fatalf("unexpected proxy %v", p)
		}
	}
	if len(d.Warnings) != 1 {
		t.Fatalf("warnings: %v", d.Warnings)
	}
}

// TestNFTSyntax loads every golden ruleset with `nft -c` (check only). It
// needs root (CAP_NET_ADMIN) and is skipped otherwise:
//
//	sudo env PATH=$PATH CGO_ENABLED=0 go test ./internal/dataplane -run NFTSyntax
func TestNFTSyntax(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	for _, s := range []State{stateSource(), stateMultiBlock(), stateGateway(), stateGatewaySource(), stateDestinations(), stateUnavailable(), stateService(), stateServiceLocalOnly()} {
		d := render(t, s)
		cmd := exec.Command("nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(d.NFT)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -c: %v\n%s\n%s", err, out, d.NFT)
		}
	}
}

// An egress without an active block still shadows less specific egresses for
// its destinations (they fall through to "no NAT"), but never becomes a verdict.
func TestInactiveEgressIsNoVerdict(t *testing.T) {
	s := stateDestinations()
	for i := range s.Egresses[1].Families {
		s.Egresses[1].Families[i].ActiveBlocks = nil
	}
	d := render(t, s)
	if strings.Contains(d.NFT, "e1_v") {
		t.Fatalf("inactive egress must not appear:\n%s", d.NFT)
	}
	// 172.18.0.0/16 (beta) shadows alpha's 0.0.0.0/0 only where alpha has no bypass; alpha's
	// bypass already covers 172.18/16, so check the 172.18.250.12 hole against 0.0.0.0/0:
	s.Egresses[0].Families[0].BypassCIDRs = nil
	d = render(t, s)
	if strings.Contains(d.NFT, "172.18.0.0-172.18.0.1") || !strings.Contains(d.NFT, "172.17.255.255 : jump e0_v4") {
		t.Fatalf("beta's destinations must be a hole, not fall back to alpha:\n%s", d.NFT)
	}
	// Both inactive (policy Allow): no verdict map, the postrouting chain is empty.
	for i := range s.Egresses[0].Families {
		s.Egresses[0].Families[i].ActiveBlocks = nil
	}
	if d := render(t, s); strings.Contains(d.NFT, "daddr vmap") || strings.Contains(d.NFT, "snat") {
		t.Fatalf("no active egress -> no verdicts:\n%s", d.NFT)
	}
}

func TestNormalizeSortsDestinations(t *testing.T) {
	a1 := stateDestinations()
	a2 := stateDestinations()
	f := &a2.Egresses[1].Families[0]
	f.Destinations = []netip.Prefix{f.Destinations[1], f.Destinations[0]}
	if !Equal(a1, a2) {
		t.Fatal("destination order must not matter")
	}
	a2.Egresses[0].Families[0].BypassCIDRs = byp4[:2]
	if Equal(a1, a2) {
		t.Fatal("bypass change must be a state change")
	}
}

// Announce mode Service: no attraction (no dummy device, proxy entry or
// route to it), the fwmark rules at priority 0 ahead of the local rule, the
// own block handed to conntrack, everything else to the egress IP dropped.
func TestServiceModeSteersWithoutAttracting(t *testing.T) {
	d := render(t, stateService())
	if len(d.Proxies) != 0 || !d.SteerBeforeLocal {
		t.Fatalf("proxies %v, steerBeforeLocal %v", d.Proxies, d.SteerBeforeLocal)
	}
	for _, l := range d.Links {
		if l.Name == EIPDev {
			t.Fatal("no dummy device in Service mode")
		}
	}
	for _, r := range d.Routes {
		if r.Dev == EIPDev {
			t.Fatalf("route to the dummy device: %+v", r)
		}
	}
	for _, r := range d.Rules {
		if r.MarkMask != 0 && r.Pref != ServiceRulePref {
			t.Fatalf("fwmark rule not at priority %d: %+v", ServiceRulePref, r)
		}
	}
	for _, want := range []string{"9216-9279 : jump x0_v4_own", "1024-1087 : jump to_n149", `counter name "unsteered_v4_web" drop`,
		`ip daddr 172.18.200.1 iifname != "berth-tnl" jump x0_v4`, `ip6 daddr fc00:f853:ccd:e793::c8:1 iifname != "berth-tnl" jump x1_v6`, "fib daddr type local accept",
		`ip daddr 172.18.200.1 ct state { new, invalid } counter name "unsteered_v4_web" drop`} {
		if !strings.Contains(d.NFT, want) {
			t.Errorf("missing %q in\n%s", want, d.NFT)
		}
	}
	// counters for the agent's metrics
	kinds := map[string]bool{}
	for _, c := range d.Counters {
		kinds[c.Kind] = true
	}
	if !kinds[CounterRx] || !kinds[CounterLocal] || !kinds[CounterUnsteered] {
		t.Fatalf("counters %+v", d.Counters)
	}
	// nothing to steer to another node: no tunnel and no rules, still the drop
	d = render(t, stateServiceLocalOnly())
	if d.SteerBeforeLocal || len(d.Remotes) != 0 || strings.Contains(d.NFT, "to_n") || !strings.Contains(d.NFT, `counter name "unsteered_v6_web" drop`) {
		t.Fatalf("local only:\n%s", d.NFT)
	}
	// a source node of a Service-mode egress that does not steer still drops
	// unsolicited packets to the egress IP that reach its forward hook
	src := stateSource()
	for i := range src.Egresses[0].Families {
		src.Egresses[0].Families[i].ServiceMode = true
	}
	d = render(t, src)
	if !strings.Contains(d.NFT, `ip daddr 172.18.200.1 ct state { new, invalid } counter name "unsteered_v4_web" drop`) || strings.Contains(d.NFT, "jump x0_v4") || strings.Contains(d.NFT, "rx_v4_web") {
		t.Fatalf("Service-mode source node:\n%s", d.NFT)
	}
	// builtin egresses next to it keep the builtin rules
	b := render(t, stateGateway())
	for _, r := range b.Rules {
		if r.MarkMask != 0 && r.Pref != GatewayRulePref {
			t.Fatalf("builtin rule moved: %+v", r)
		}
	}
}
