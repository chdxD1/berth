// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeSystem is the fake host: System (sysctls), Netlink (links, owned
// objects) and NFT (an in-memory table, nftSim). It answers list calls from
// its state and records every change (sysctl writes, netlink operations
// rendered as their iproute2 equivalent, nft operations) in one ordered log.
type fakeSystem struct {
	nft    *nftSim
	fail   map[string]error // command prefix -> error
	cmds   []string
	sysctl map[string]string
	links  []LinkFact
	defDev map[int]string
	owned  map[int]Current
}

func newFakeSystem() *fakeSystem {
	f := &fakeSystem{fail: map[string]error{}, sysctl: map[string]string{}, defDev: map[int]string{}, owned: map[int]Current{}}
	f.nft = &nftSim{log: &f.cmds}
	return f
}

func (f *fakeSystem) failed(c string) error {
	for p, err := range f.fail {
		if strings.HasPrefix(c, p) {
			return err
		}
	}
	return nil
}

func (f *fakeSystem) ReadSysctl(p string) (string, error) {
	v, ok := f.sysctl[p]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}

func (f *fakeSystem) WriteSysctl(p, v string) error {
	f.sysctl[p] = v
	f.cmds = append(f.cmds, "sysctl "+p+"="+v)
	return nil
}

func (f *fakeSystem) Links(context.Context) ([]LinkFact, error) { return slices.Clone(f.links), nil }

func (f *fakeSystem) DefaultDev(_ context.Context, fam int) (string, error) {
	return f.defDev[fam], nil
}

func (f *fakeSystem) Owned(_ context.Context, fam int) (Current, error) { return f.owned[fam], nil }

func (f *fakeSystem) Do(_ context.Context, op Op) error {
	c := op.String()
	f.cmds = append(f.cmds, c)
	return f.failed(c)
}

func (f *fakeSystem) LocalRuleLast(context.Context, int, int) (bool, error) { return false, nil }

func (f *fakeSystem) IsNotFound(err error) bool {
	return strings.Contains(err.Error(), "no such process")
}

type fakeAnnouncer struct{ got []string }

func (f *fakeAnnouncer) Announce(_ context.Context, dev string, ip netip.Addr) {
	f.got = append(f.got, dev+" "+ip.String())
}

// fakeCT is an in-memory conntrack table.
type fakeCT struct {
	flows   []ctFlow
	deleted []ctFlow
	dumps   int
	err     error
}

func (f *fakeCT) Dump(_ context.Context, flt ctFilter, fn func(*ctFlow)) (ctDumpStats, error) {
	f.dumps++
	if f.err != nil {
		return ctDumpStats{}, f.err
	}
	var st ctDumpStats
	for i := range f.flows {
		st.Received++
		if flt.match(&f.flows[i]) {
			st.Matched++
			fn(&f.flows[i])
		}
	}
	return st, nil
}

func (f *fakeCT) Delete(_ context.Context, fl []ctFlow) (int, error) {
	f.deleted = append(f.deleted, fl...)
	return len(fl), nil
}

func baseLinks() []LinkFact {
	return []LinkFact{
		{Name: "lo", MTU: 65536, Up: true, MAC: "00:00:00:00:00:00", Addrs: []netip.Prefix{pfx("127.0.0.1/8")}},
		{Name: "eth0", MTU: 1500, Up: true, MAC: "02:42:ac:12:00:04", Kind: "veth",
			Addrs: []netip.Prefix{pfx("172.18.0.4/16"), pfx("fc00:f853:ccd:e793::4/64"), pfx("fe80::42:acff:fe12:4/64")}},
	}
}

func newTestLinux() (*Linux, *fakeSystem, *fakeAnnouncer) {
	fs := newFakeSystem()
	fs.links = baseLinks()
	fs.defDev[4], fs.defDev[6] = "eth0", "eth0"
	an := &fakeAnnouncer{}
	l, _ := NewLinuxWithOptions(DefaultOptions())
	l.Sys, l.NFT, l.NL, l.CT, l.Announce = fs, fs.nft, fs, &fakeCT{}, an
	return l, fs, an
}

// ctf makes a conntrack entry (reply port = translated port / echo id).
func ctf(proto uint8, origSrc, origDst, replySrc, replyDst string, port uint16) ctFlow {
	fl := ctFlow{Family: 4, Proto: proto, OrigSrc: a(origSrc), OrigDst: a(origDst), ReplySrc: a(replySrc), ReplyDst: a(replyDst),
		ReplyPort: port, HasPort: proto != 41}
	if fl.OrigSrc.Is6() {
		fl.Family = 6
	}
	fl.ref.orig = []byte(fmt.Sprintf("%d %s>%s %s>%s %d", proto, origSrc, origDst, replySrc, replyDst, port))
	return fl
}

func TestUsageCountsReplyPortsOfTranslatedProtocols(t *testing.T) {
	l, _, _ := newTestLinux()
	l.CT = &fakeCT{flows: []ctFlow{
		ctf(6, "10.244.1.2", "172.18.250.10", "172.18.250.10", "172.18.200.1", 1087),
		ctf(17, "10.244.1.2", "172.18.250.10", "172.18.250.10", "172.18.200.1", 1024),
		ctf(132, "10.244.1.2", "172.18.250.10", "172.18.250.10", "172.18.200.1", 4100),
		ctf(1, "10.244.1.2", "172.18.250.10", "172.18.250.10", "172.18.200.1", 1050),
		ctf(41, "10.244.1.2", "172.18.250.10", "172.18.250.10", "172.18.200.1", 0),    // not translated
		ctf(33, "10.244.1.2", "172.18.250.10", "172.18.250.10", "172.18.200.1", 1030), // dccp: not translated
		ctf(6, "10.244.1.9", "10.96.0.1", "172.18.0.3", "10.244.1.9", 1030),           // other reply destination
		ctf(58, "fd00:10:244:1::2", "fc00::250:10", "fc00::250:10", "fc00:f853:ccd:e793::c8:1", 2050),
	}}
	for _, tc := range []struct {
		ip   netip.Addr
		r    PortRange
		want int
	}{{eip4, PortRange{1024, 1087}, 3}, {eip4, PortRange{4096, 4159}, 1}, {eip4, PortRange{1025, 1086}, 1}, {eip6, PortRange{2048, 2111}, 1}, {eip6, PortRange{1024, 1087}, 0}} {
		n, err := l.Usage(context.Background(), tc.ip, tc.r)
		if err != nil || n != tc.want {
			t.Errorf("usage %s %v = %d, %v; want %d", tc.ip, tc.r, n, err, tc.want)
		}
	}
}

func TestCountPorts(t *testing.T) {
	ports := []uint16{1, 5, 5, 9, 10, 65535}
	for _, tc := range []struct {
		r    PortRange
		want int
	}{{PortRange{0, 0}, 0}, {PortRange{5, 5}, 2}, {PortRange{2, 9}, 3}, {PortRange{10, 65535}, 2}, {PortRange{0, 65535}, 6}, {PortRange{11, 100}, 0}} {
		if n := countPorts(ports, tc.r); n != tc.want {
			t.Errorf("%v: %d want %d", tc.r, n, tc.want)
		}
	}
}

func TestUsageCachesOneDumpPerSync(t *testing.T) {
	l, _, _ := newTestLinux()
	clk := time.Unix(1000, 0)
	l.Now = func() time.Time { return clk }
	ct := &fakeCT{flows: []ctFlow{ctf(17, "10.244.1.2", "1.1.1.1", "1.1.1.1", "172.18.200.1", 1030)}}
	l.CT = ct
	count := func(r PortRange) int {
		n, err := l.Usage(context.Background(), eip4, r)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(PortRange{1024, 1087}) != 1 || count(PortRange{4096, 4159}) != 0 || ct.dumps != 1 {
		t.Fatalf("dumps=%d", ct.dumps)
	}
	clk = clk.Add(10 * time.Second)
	count(PortRange{1024, 1087})
	if ct.dumps != 2 {
		t.Fatalf("cache must expire, dumps=%d", ct.dumps)
	}
	ct.err = errors.New("boom")
	clk = clk.Add(10 * time.Second)
	if _, err := l.Usage(context.Background(), eip4, PortRange{1024, 1087}); err == nil {
		t.Fatal("want error")
	}
}

func TestApplyFreshGatewaySource(t *testing.T) {
	l, fs, an := newTestLinux()
	if err := l.Apply(context.Background(), stateGatewaySource()); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{
		"ip link add berth-tnl address " + TunnelMAC("cp") + " type vxlan external dstport 4797 nolearning addrgenmode none",
		"ip link set berth-tnl mtu 1430 up",
		"ip addr replace 169.254.255.83/32 dev berth-tnl scope host",
		"ip link add berth-eip type dummy",
		"sysctl net/ipv4/conf/berth-tnl/rp_filter=2",
		"sysctl net/ipv6/conf/eth0/proxy_ndp=1",
		"ip -4 route replace 172.18.200.1/32 dev berth-eip table 254 proto 83",
		"ip -4 neigh replace 169.254.0.149 lladdr " + TunnelMAC("w1") + " dev berth-tnl nud permanent protocol 83",
		"ip -6 neigh replace fe80::d4 lladdr " + TunnelMAC("w2") + " dev berth-tnl nud permanent protocol 83",
		"ip -6 route replace throw fc00:f853:ccd:e793::2/128 table 21397 proto 83",
		"ip -4 route replace 0.0.0.0/0 encap ip6 id 83 dst fc00:f853:ccd:e793::2 hoplimit 64 csum via 169.254.0.149 dev berth-tnl onlink table 21397 proto 83",
		"ip -6 route replace ::/0 encap ip6 id 83 dst fc00:f853:ccd:e793::3 hoplimit 64 csum via fe80::d4 dev berth-tnl table 21460 proto 83",
		"ip -6 rule add pref 100 fwmark 0xd4/0xff lookup 21460 protocol 83",
		"ip -4 neigh add proxy 172.18.200.1 dev eth0 protocol 83",
		"ip -6 neigh add proxy fc00:f853:ccd:e793::c8:1 dev eth0 protocol 83",
		"nft add table inet berth",
		"nft add chain inet berth steer { type filter hook 0 priority -300 policy 1 }",
		"nft add rule inet berth e0_v4 meta l4proto { tcp, udp, sctp, icmp } snat ip to 172.18.200.1:9216-9279",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	// Links come before sysctls (per-device keys), which come before routes; nft after the ip objects.
	idx := func(s string) int { return strings.Index(got, s) }
	if !(idx("ip link add berth-tnl") < idx("sysctl net/ipv4/conf/berth-tnl/rp_filter=2") &&
		idx("sysctl net/ipv4/conf/berth-tnl/rp_filter=2") < idx("neigh replace") && idx("neigh replace 169.254.0.149") < idx("via 169.254.0.149") &&
		idx("neigh add proxy") < idx("nft add table")) {
		t.Fatalf("order:\n%s", got)
	}
	// one transaction, and the table now is exactly the rendered one
	if fs.nft.applied != 1 || len(planNFT(render(t, stateGatewaySource()).Table, fs.nft.live)) != 0 {
		t.Fatalf("nft: %d transactions, remaining diff:\n%s", fs.nft.applied, opStrings(planNFT(render(t, stateGatewaySource()).Table, fs.nft.live)))
	}
	if strings.Join(an.got, ",") != "eth0 172.18.200.1,eth0 fc00:f853:ccd:e793::c8:1" {
		t.Fatalf("announcements %v", an.got)
	}
}

// existingFor makes the fake report the objects of d as already present.
func existingFor(fs *fakeSystem, d Desired) {
	fs.links = baseLinks()
	for _, l := range d.Links {
		mtu := l.MTU
		if mtu == 0 {
			mtu = 1500
		}
		lf := LinkFact{Name: l.Name, Kind: l.Kind, Port: l.Port, MAC: l.MAC, MTU: mtu, Up: true}
		if l.Addr != "" {
			lf.Addrs = []netip.Prefix{pfx(l.Addr)}
		}
		fs.links = append(fs.links, lf)
	}
	fs.owned = map[int]Current{}
	for _, fam := range []int{4, 6} {
		var c Current
		for _, r := range d.Routes {
			if r.Family == fam {
				c.Routes = append(c.Routes, r)
			}
		}
		for _, r := range d.Rules {
			if r.Family == fam {
				c.Rules = append(c.Rules, r)
			}
		}
		for _, p := range d.Proxies {
			if famOf(p.Addr) == fam {
				c.Proxies = append(c.Proxies, p)
			}
		}
		for _, n := range d.Neighs {
			if famOf(n.Addr) == fam {
				c.Neighs = append(c.Neighs, n)
			}
		}
		fs.owned[fam] = c
	}
	fs.nft.live = nil
	if d.Table != nil {
		if err := (&nftSim{}).applyTo(&fs.nft.live, planNFT(d.Table, nil)); err != nil {
			panic(err)
		}
	}
}

// applyTo applies ops to *t without logging (test setup).
func (s *nftSim) applyTo(t **nftTable, ops []nftOp) error {
	sim := &nftSim{live: *t}
	if err := sim.Apply(context.Background(), ops); err != nil {
		return err
	}
	*t = sim.live
	return nil
}

func TestApplyIsIdempotentAndKeepsTable(t *testing.T) {
	l, fs, an := newTestLinux()
	s := stateGatewaySource()
	d := render(t, s)
	existingFor(fs, d)
	for _, p := range d.Sysctls {
		fs.sysctl[p.Path] = p.Value
	}
	if err := l.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, c := range fs.cmds {
		if !strings.Contains(c, " route replace ") {
			t.Errorf("unexpected command on converged host: %s", c)
		}
	}
	if fs.nft.applied != 0 {
		t.Fatal("no nft transaction expected when the live table equals the desired one")
	}
	if len(an.got) != 0 {
		t.Fatalf("no announcement expected: %v", an.got)
	}
	// Drift of the kernel table (a stray element, a missing rule) is repaired
	// in place by the next Apply: the stray set is refilled, the chain
	// rewritten, nothing else.
	fs.cmds = nil
	pods, _ := fs.nft.live.set("g0_v4_pods")
	pods.Elems = append(pods.Elems, nftElem{Key: addrBytes(a("10.244.9.9"))})
	st, _ := fs.nft.live.chain("steer")
	st.Rules = st.Rules[1:]
	if err := l.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var nftCmds []string
	for _, c := range fs.cmds {
		if strings.HasPrefix(c, "nft ") {
			nftCmds = append(nftCmds, c)
		}
	}
	got := strings.Join(nftCmds, "\n")
	for _, want := range []string{"nft flush set inet berth g0_v4_pods", "nft add element inet berth g0_v4_pods (1 elements)", "nft flush chain inet berth steer"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "chain inet berth postrouting") || strings.Contains(got, "delete") || strings.Contains(got, "add table") || strings.Contains(got, "add counter") {
		t.Errorf("drift repair must only touch the drifted objects:\n%s", got)
	}
	if len(planNFT(d.Table, fs.nft.live)) != 0 || fs.nft.hookChanges != 0 {
		t.Fatalf("not converged (hook changes %d)", fs.nft.hookChanges)
	}
}

// A restarted agent (new Linux, nothing remembered) adopts an identical
// existing table without any transaction (counters survive), and updates a
// different one in place; only a failing in-place update falls back to
// replacing the table.
func TestApplyAdoptsIdenticalTableAfterRestart(t *testing.T) {
	st := stateGatewaySource()
	for _, tc := range []struct {
		name    string
		mutate  func(*nftTable)
		fail    bool
		applied int
		replace bool
	}{
		{"identical", func(*nftTable) {}, false, 0, false},
		{"different", func(t *nftTable) { t.Counters = append(t.Counters, "drop_v4_gone") }, false, 1, false},
		{"in-place fails", func(t *nftTable) { t.Counters = append(t.Counters, "drop_v4_gone") }, true, 1, true},
	} {
		l, fs, _ := newTestLinux()
		d := render(t, st)
		existingFor(fs, d)
		tc.mutate(fs.nft.live)
		if tc.fail {
			fs.nft.fail = errors.New("netlink: EBUSY")
		}
		if err := l.Apply(context.Background(), st); err != nil {
			t.Fatal(tc.name, err)
		}
		got := strings.Join(fs.cmds, "\n")
		if fs.nft.applied != tc.applied || strings.Contains(got, "nft delete table") != tc.replace {
			t.Fatalf("%s: %d transactions, cmds:\n%s", tc.name, fs.nft.applied, got)
		}
		if len(planNFT(d.Table, fs.nft.live)) != 0 {
			t.Fatalf("%s: not converged", tc.name)
		}
		if !tc.replace && fs.nft.hookChanges != 0 {
			t.Fatalf("%s: base chains re-registered", tc.name)
		}
	}
}

func TestApplyRemovesStaleGatewayState(t *testing.T) {
	l, fs, _ := newTestLinux()
	existingFor(fs, render(t, stateGatewaySource()))
	// The node lost the gateway role; it keeps its own block.
	s := stateGatewaySource()
	for i := range s.Egresses[0].Families {
		s.Egresses[0].Families[i].IsGateway = false
		s.Egresses[0].Families[i].RemoteBlocks = nil
	}
	if err := l.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{
		"ip -4 neigh del proxy 172.18.200.1 dev eth0",
		"ip -6 neigh del proxy fc00:f853:ccd:e793::c8:1 dev eth0",
		"ip -4 rule del pref 100 fwmark 0x95/0xff lookup 21397 protocol 83",
		"ip -6 rule del pref 100 fwmark 0xd4/0xff lookup 21460 protocol 83",
		"ip -4 route del 0.0.0.0/0 table 21397 proto 83",
		"ip -6 route del fc00:f853:ccd:e793::2/128 table 21397 proto 83",
		"ip -4 route del 172.18.200.1/32 table 254 proto 83",
		"ip -4 neigh del 169.254.0.149 dev berth-tnl",
		"ip -6 neigh del fe80::d4 dev berth-tnl",
		"ip link del berth-eip",
		"nft flush chain inet berth steer",
		"nft delete set inet berth s0_v4_l4",
		"nft delete chain inet berth to_n149",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if fs.nft.hookChanges != 0 || strings.Contains(got, "nft delete chain inet berth steer") || strings.Contains(got, "nft delete table") {
		t.Errorf("base chains / the table must stay:\n%s", got)
	}
	// the tunnel device stays: the node still decapsulates for its own block
	for _, keep := range []string{"del berth-tnl", "link add"} {
		if strings.Contains(got, keep) {
			t.Errorf("must keep source role, found %q", keep)
		}
	}
	// Proxies are withdrawn before the routes / devices go away.
	if strings.Index(got, "neigh del proxy") > strings.Index(got, "ip link del berth-eip") {
		t.Fatal("order")
	}
}

func TestApplyEmptyDeletesTable(t *testing.T) {
	l, fs, _ := newTestLinux()
	existingFor(fs, render(t, stateSource()))
	if err := l.Apply(context.Background(), State{NodeName: "w1"}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{"nft delete table inet berth", "ip link del berth-tnl"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestApplyRecreatesWrongLink(t *testing.T) {
	d := render(t, stateSource())
	_, fs, _ := newTestLinux()
	existingFor(fs, d)
	links := slices.Clone(fs.links)
	want := "ip link del berth-tnl|ip link add berth-tnl address " + TunnelMAC("w1") + " type vxlan external dstport 4797 nolearning addrgenmode none|ip link set berth-tnl up|ip addr replace 169.254.255.83/32 dev berth-tnl scope host"
	// another port (--tunnel-port changed), another address (the node's
	// endpoint changed), another kind (an agent before VXLAN)
	for name, edit := range map[string]func(*LinkFact){
		"port": func(l *LinkFact) { l.Port = 4789 },
		"mac":  func(l *LinkFact) { l.MAC = "02:00:00:00:00:01" },
		"kind": func(l *LinkFact) { l.Kind = "ip6tnl" },
	} {
		links := slices.Clone(links)
		for i := range links {
			if links[i].Name == TunnelDev {
				edit(&links[i])
			}
		}
		p := MakePlan(d, links, Current{})
		got := []string{}
		for _, c := range p.Links {
			got = append(got, c.String())
		}
		if strings.Join(got, "|") != want {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if p := MakePlan(d, links, Current{}); len(p.Links) != 0 {
		t.Fatalf("unchanged device: %v", p.Links)
	}
	// a recreated device has lost its neighbour entries: all are written
	// again, although the dump taken before still lists them
	g := render(t, stateGateway())
	existingFor(fs, g)
	cur := Current{Neighs: g.Neighs}
	if p := MakePlan(g, fs.links, cur); slices.ContainsFunc(p.Adds, func(o Op) bool { return o.Kind == OpNeighReplace }) {
		t.Fatalf("converged: %v", p.Adds)
	}
	for i := range fs.links {
		if fs.links[i].Name == TunnelDev {
			fs.links[i].Port = 4789
		}
	}
	n := 0
	for _, o := range MakePlan(g, fs.links, cur).Adds {
		if o.Kind == OpNeighReplace {
			n++
		}
	}
	if n != len(g.Neighs) || n != 4 {
		t.Fatalf("recreated device: %d of %d neighbour entries written", n, len(g.Neighs))
	}
	// and one whose address changed (the remote node's endpoint did) is replaced
	cur.Neighs = slices.Clone(g.Neighs)
	cur.Neighs[0].MAC = "02:00:00:00:00:09"
	existingFor(fs, g)
	if p := MakePlan(g, fs.links, cur); len(p.Adds) == 0 || p.Adds[0].Kind != OpNeighReplace || p.Adds[0].Neigh != g.Neighs[0] {
		t.Fatalf("changed neighbour entry: %v", p.Adds)
	}
}

func TestCleanup(t *testing.T) {
	l, fs, _ := newTestLinux()
	existingFor(fs, render(t, stateGatewaySource()))
	fs.fail["ip -6 route del fc00:f853:ccd:e793::2/128"] = errors.New("no such process")
	if err := l.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{"nft delete table inet berth", "ip link del berth-eip", "ip link del berth-tnl",
		"ip -4 neigh del proxy 172.18.200.1 dev eth0", "ip -4 neigh del 169.254.0.212 dev berth-tnl", "ip -6 rule del pref 100 fwmark 0x95/0xff lookup 21397 protocol 83", "ip -6 route del ::/0 table 21460 proto 83"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "link del eth0") || strings.Contains(got, "link del lo") {
		t.Fatal("must not touch foreign devices")
	}
}

// TestNetnsIntegration runs Apply / Cleanup against the real kernel. It must
// run as root inside a throwaway network namespace:
//
//	sudo ip netns add bertht && sudo BERTH_NETNS_TEST=1 ip netns exec bertht ./dataplane.test -test.run NetnsIntegration -test.v
//
// Besides convergence and cleanup it checks that every object created over
// netlink reads back (netlink decode) exactly as rendered, that iproute2
// shows the same objects, and that the table is only ever updated in place
// (same table and base chain handles in `nft -a list`, test-only use of nft).
func TestNetnsIntegration(t *testing.T) {
	if os.Getenv("BERTH_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set BERTH_NETNS_TEST=1 and run as root in a scratch netns")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft (test oracle) not installed")
	}
	sh := func(c string) string {
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
		return string(out)
	}
	sh("ip link add eth0 type dummy 2>/dev/null; ip link set lo up; ip link set eth0 up; ip addr replace 172.18.0.4/16 dev eth0; ip -6 addr replace fc00:f853:ccd:e793::4/64 dev eth0 nodad;" +
		"ip route replace default via 172.18.0.1; ip -6 route replace default via fc00:f853:ccd:e793::1")
	ctx := context.Background()
	l, err := NewLinuxWithOptions(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	l.Announce = &fakeAnnouncer{}
	if f, err := l.Facts(ctx); err != nil || f.DefaultDev4 != "eth0" || f.DefaultDev6 != "eth0" {
		t.Fatalf("facts %+v %v", f, err)
	}
	// handles of the table and its base chains: an in-place update keeps them
	handles := func() string {
		var hs []string
		for _, line := range strings.Split(sh("nft -a list table inet berth"), "\n") {
			if strings.HasPrefix(line, "table ") || (strings.Contains(line, "chain ") && slices.ContainsFunc([]string{"tunnel_watch", "guard", "postrouting", "steer", "pmtu"}, func(c string) bool { return strings.Contains(line, "chain "+c+" ") })) {
				hs = append(hs, strings.TrimSpace(line))
			}
		}
		return strings.Join(hs, "|")
	}
	handle := ""
	for i, s := range []State{stateGatewaySource(), stateMultiBlock(), stateUnavailable(), stateDestinations(), stateGateway(), stateUnavailable(), stateGatewaySource()} {
		if err := l.Apply(ctx, s); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
		// in place: the table and its base chains (hooks) are never re-created
		h := handles()
		if handle == "" {
			handle = h
		} else if h != handle {
			t.Fatalf("apply %d re-created the table or a base chain: %q -> %q", i, handle, h)
		}
		if strings.Count(h, "|") != 5 {
			t.Fatalf("apply %d: want the table and 5 base chains, got %q", i, h)
		}
		// the in-place result equals a fresh load of the same model
		var fresh string
		if err := runInScratchNetns(func() error {
			if err := newNFTNetlink().Apply(ctx, planNFT(render(t, s).Table, nil)); err != nil {
				return err
			}
			out, err := exec.Command("nft", "-s", "list", "table", "inet", "berth").Output()
			fresh = string(out)
			return err
		}); err != nil {
			t.Fatalf("fresh load %d: %v", i, err)
		}
		if got := sh("nft -s list table inet berth"); canonicalListing(got) != canonicalListing(fresh) {
			t.Fatalf("apply %d: in-place result differs from a fresh load:\n%s\n---\n%s", i, got, fresh)
		}
		// netlink round trip: what the kernel reports is exactly what was rendered
		facts, err := l.Facts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		d, err := Render(Normalize(s), l.Opt, facts)
		if err != nil {
			t.Fatal(err)
		}
		live, err := l.NFT.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if ops := planNFT(d.Table, live); len(ops) != 0 {
			t.Fatalf("apply %d: table read back differs:\n%s", i, opStrings(ops))
		}
		cur, err := l.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range cur.Routes {
			if cur.Routes[i].Throw {
				cur.Routes[i].Dev = "" // the kernel dumps an IPv6 throw route with the loopback device
			}
		}
		if got, want := sortedStrings(cur.Routes, routeString), sortedStrings(d.Routes, routeString); got != want {
			t.Fatalf("apply %d: routes read back differ:\n%s\n--- want\n%s", i, got, want)
		}
		if got, want := sortedStrings(cur.Rules, Rule.Key), sortedStrings(d.Rules, Rule.Key); got != want {
			t.Fatalf("apply %d: rules read back differ:\n%s\n--- want\n%s", i, got, want)
		}
		if got, want := sortedStrings(cur.Proxies, Proxy.Key), sortedStrings(d.Proxies, Proxy.Key); got != want {
			t.Fatalf("apply %d: proxies read back differ:\n%s\n--- want\n%s", i, got, want)
		}
		neighString := func(n Neigh) string { return n.Key() + " " + n.MAC }
		if got, want := sortedStrings(cur.Neighs, neighString), sortedStrings(d.Neighs, neighString); got != want {
			t.Fatalf("apply %d: neighbour entries read back differ:\n%s\n--- want\n%s", i, got, want)
		}
		for _, want := range d.Links {
			lf, ok := facts.link(want.Name)
			if !ok || lf.Kind != want.Kind || lf.Port != want.Port || (want.MAC != "" && lf.MAC != want.MAC) || !lf.Up || (want.MTU > 0 && lf.MTU != want.MTU) ||
				(want.Addr != "" && !slices.Contains(lf.Addrs, pfx(want.Addr))) {
				t.Fatalf("apply %d: link %+v read back as %+v", i, want, lf)
			}
		}
		// A second Apply must find nothing to change but route replaces.
		rec := &recorder{System: l.Sys, Netlink: l.NL, NFT: l.NFT}
		l.Sys, l.NL, l.NFT = rec, rec, rec
		if err := l.Apply(ctx, s); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		l.Sys, l.NL, l.NFT = rec.System, rec.Netlink, rec.NFT
		for _, c := range rec.changes {
			if !strings.Contains(c, "route replace") {
				t.Errorf("not converged, re-apply ran: %s", c)
			}
		}
		// drift (a stray element) must be repaired by the next in-place update
		_ = l.NFT.Apply(ctx, []nftOp{{Kind: opAddElems, Name: "g0_v4_pods", Set: &nftSet{KeyType: nftTypeIPv4Addr, KeyLen: 4, Elems: []nftElem{{Key: addrBytes(a("10.244.9.9"))}}}}})
	}
	out := sh("ip route show table all proto 83; ip -6 route show table all proto 83; ip rule show; ip -6 rule show; ip neigh show proxy; ip -6 neigh show proxy; ip neigh show dev berth-tnl; ip -6 neigh show dev berth-tnl; ip -d link show berth-tnl; ip addr show berth-tnl; nft list table inet berth")
	for _, want := range []string{"fwmark 0xd4/0xff lookup 21460 proto 83", "172.18.200.1 dev eth0 proxy", "fc00:f853:ccd:e793::c8:1 dev eth0 proxy",
		"link/ether " + TunnelMAC("cp"), "vxlan id 0 srcport 0 0 dstport 4797", " external ", "nolearning", "addrgenmode none", "mtu 1430",
		"default  encap ip6 id 83 src :: dst fc00:f853:ccd:e793::3 hoplimit 64 tc 0 csum via 169.254.0.212 dev berth-tnl table 21460 onlink",
		"default  encap ip6 id 83 src :: dst fc00:f853:ccd:e793::3 hoplimit 64 tc 0 csum via fe80::d4 dev berth-tnl table 21460",
		"throw fc00:f853:ccd:e793::3 dev lo table 21460", "172.18.200.1 dev berth-eip scope link",
		"169.254.0.212 lladdr " + TunnelMAC("w2") + " PERMANENT proto 83", "fe80::d4 lladdr " + TunnelMAC("w2") + " PERMANENT proto 83",
		"inet 169.254.255.83/32 scope host berth-tnl", "to_n149"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "inet6 fe80") {
		t.Errorf("the tunnel device must not get a link-local address:\n%s", out)
	}
	// An agent restart (new process, nothing remembered) adopts the identical
	// table: no transaction at all. (The loop left a stray element behind;
	// converge first.)
	if err := l.Apply(ctx, stateGatewaySource()); err != nil {
		t.Fatal(err)
	}
	l2, _ := NewLinuxWithOptions(DefaultOptions())
	l2.Announce = &fakeAnnouncer{}
	rec := &recorder{System: l2.Sys, Netlink: l2.NL, NFT: l2.NFT}
	l2.Sys, l2.NL, l2.NFT = rec, rec, rec
	if err := l2.Apply(ctx, stateGatewaySource()); err != nil {
		t.Fatal(err)
	}
	for _, c := range rec.changes {
		if !strings.Contains(c, "route replace") {
			t.Errorf("restart did not adopt the converged state, ran: %s", c)
		}
	}
	if handles() != handle {
		t.Fatal("restart did not adopt the table")
	}
	if err := l.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	left := sh("ip route show table all proto 83; ip -6 route show table all proto 83; ip rule show | grep 'proto 83' || true; ip -6 rule show | grep 'proto 83' || true; ip neigh show proxy; ip -6 neigh show proxy; ip link show | grep berth || true; nft list tables")
	if strings.TrimSpace(left) != "" {
		t.Fatalf("leftovers after cleanup:\n%s", left)
	}
	// a second Cleanup finds nothing and does not fail
	if err := l.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
}

func routeString(r Route) string {
	return fmt.Sprintf("%s %s throw=%v", r.Key(), strings.Join(r.Spec(), " "), r.Throw)
}

func sortedStrings[T any](xs []T, f func(T) string) string {
	var s []string
	for _, x := range xs {
		s = append(s, f(x))
	}
	slices.Sort(s)
	return strings.Join(s, "\n")
}

// recorder records the changes of the real system.
type recorder struct {
	System
	Netlink
	NFT
	changes []string
}

func (r *recorder) Apply(ctx context.Context, ops []nftOp) error {
	for _, op := range ops {
		r.changes = append(r.changes, "nft "+op.String())
	}
	return r.NFT.Apply(ctx, ops)
}

func (r *recorder) WriteSysctl(p, v string) error {
	r.changes = append(r.changes, "sysctl "+p+"="+v)
	return r.System.WriteSysctl(p, v)
}

func (r *recorder) Do(ctx context.Context, op Op) error {
	r.changes = append(r.changes, op.String())
	return r.Netlink.Do(ctx, op)
}

// TestNetnsServiceMode (root, scratch netns like TestNetnsIntegration) checks
// announce mode Service on a real kernel: the fwmark rules sit at priority 0
// in front of the "lookup local" rule, so return traffic is steered into the
// tunnel even when the egress IP is a local address of the node (kube-vip
// binds the VIP, kube-proxy IPVS binds LoadBalancer IPs to kube-ipvs0), the
// local rule is moved back behind them when something puts it in front, and
// real packets from a "world" namespace are steered (remote block), handed to
// conntrack (own block) or dropped (no block), with and without the egress IP
// being local, and a packet too large for the tunnel is answered with
// "fragmentation needed" from the egress IP.
//
//	go test -c -o /tmp/dataplane.test ./internal/dataplane
//	sudo ip netns add berths && sudo BERTH_NETNS_TEST=1 ip netns exec berths /tmp/dataplane.test -test.run NetnsServiceMode -test.v
func TestNetnsServiceMode(t *testing.T) {
	if os.Getenv("BERTH_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set BERTH_NETNS_TEST=1 and run as root in a scratch netns")
	}
	for _, tool := range []string{"nft", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " (test tool) not installed")
		}
	}
	sh := func(c string) string {
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
		return string(out)
	}
	world := fmt.Sprintf("berthw%d", os.Getpid())
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", world).Run() })
	sh("ip link add eth0 type dummy 2>/dev/null; ip link set lo up; ip link set eth0 up; ip addr replace 172.18.0.4/16 dev eth0; ip -6 addr replace fc00:f853:ccd:e793::4/64 dev eth0 nodad;" +
		"ip route replace default via 172.18.0.1; ip -6 route replace default via fc00:f853:ccd:e793::1;" +
		"sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0;" +
		"ip netns add " + world + "; ip link add vn type veth peer name vw netns " + world + "; ip link set vn up; ip addr add 192.0.2.1/24 dev vn; ip -6 addr add 2001:db8:1::1/64 dev vn nodad;" +
		"ip -n " + world + " link set lo up; ip -n " + world + " link set vw up; ip -n " + world + " addr add 192.0.2.2/24 dev vw; ip -n " + world + " -6 addr add 2001:db8:1::2/64 dev vw nodad;" +
		"ip -n " + world + " route add 172.18.200.1/32 via 192.0.2.1; ip -n " + world + " -6 route add fc00:f853:ccd:e793::c8:1/128 via 2001:db8:1::1")
	ctx := context.Background()
	l, err := NewLinuxWithOptions(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	l.Announce = &fakeAnnouncer{}
	order := func(fam string) string { // the priority-0 rules in kernel order
		var out []string
		for _, line := range strings.Split(sh("ip "+fam+" rule show"), "\n") {
			if strings.HasPrefix(line, "0:") {
				out = append(out, strings.TrimSpace(strings.TrimPrefix(line, "0:")))
			}
		}
		return strings.Join(out, " | ")
	}
	wantOrder := func(fam string) {
		t.Helper()
		o := order(fam)
		if strings.Count(o, "lookup local") != 1 || !strings.HasSuffix(o, "from all lookup local") || strings.Count(o, "fwmark") != 2 {
			t.Fatalf("ip %s rule: want the 2 fwmark rules then exactly one local rule at priority 0, got %q", fam, o)
		}
	}
	if err := l.Apply(ctx, stateService()); err != nil {
		t.Fatal(err)
	}
	wantOrder("-4")
	wantOrder("-6")
	if out := sh("ip link show berth-eip 2>&1 || true; ip neigh show proxy; ip -6 neigh show proxy"); !strings.Contains(out, "does not exist") || strings.Contains(out, "proxy") {
		t.Fatalf("Service mode must not attract:\n%s", out)
	}
	// converged: a second apply changes nothing but route replaces
	rec := &recorder{System: l.Sys, Netlink: l.NL, NFT: l.NFT}
	l.Sys, l.NL, l.NFT = rec, rec, rec
	if err := l.Apply(ctx, stateService()); err != nil {
		t.Fatal(err)
	}
	l.Sys, l.NL, l.NFT = rec.System, rec.Netlink, rec.NFT
	for _, c := range rec.changes {
		if !strings.Contains(c, "route replace") {
			t.Errorf("not converged, re-apply ran: %s", c)
		}
	}
	counters := func() map[string]uint64 {
		m, err := l.Counters(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	tnlTX := func() int {
		var n int
		fmt.Sscan(strings.TrimSpace(sh("cat /sys/class/net/berth-tnl/statistics/tx_packets")), &n)
		return n
	}
	send := func(dst string, port int) {
		t.Helper()
		fam := "AF_INET"
		if strings.Contains(dst, ":") {
			fam = "AF_INET6"
		}
		sh(fmt.Sprintf("ip netns exec %s python3 -c 'import socket; s=socket.socket(socket.%s, socket.SOCK_DGRAM); s.bind((\"\", 9001)); s.sendto(b\"x\", (\"%s\", %d))'", world, fam, dst, port))
		time.Sleep(100 * time.Millisecond)
	}
	routeGet := func(fam, dst, src string, mark uint32) string {
		return sh(fmt.Sprintf("ip %s route get %s from %s iif vn mark %#x", fam, dst, src, mark))
	}
	for _, local := range []bool{false, true} {
		if local { // kube-vip / IPVS: the egress IP becomes a local address
			sh("ip addr add 172.18.200.1/32 dev eth0; ip -6 addr add fc00:f853:ccd:e793::c8:1/128 dev eth0 nodad")
			if !strings.Contains(routeGet("-4", "172.18.200.1", "192.0.2.2", 0), "local") {
				t.Fatal("test setup: the egress IP should be local now")
			}
		}
		for _, c := range []struct{ fam, dst, src string }{{"-4", "172.18.200.1", "192.0.2.2"}, {"-6", "fc00:f853:ccd:e793::c8:1", "2001:db8:1::2"}} {
			if r := routeGet(c.fam, c.dst, c.src, 0xd4); !strings.Contains(r, "dev berth-tnl") || strings.Contains(r, "local") {
				t.Fatalf("local=%v: a steered packet (mark 0xd4) must be routed into the tunnel:\n%s", local, r)
			}
		}
		// real packets: remote block (w2's 1088-1151 / 2048-2111), own block, no block
		c0, tx0 := counters(), tnlTX()
		send("172.18.200.1", 1100)
		send("fc00:f853:ccd:e793::c8:1", 2050)
		send("172.18.200.1", 9220) // own block, unsolicited: conntrack NEW
		send("172.18.200.1", 5000) // no block
		send("fc00:f853:ccd:e793::c8:1", 5000)
		c1, tx1 := counters(), tnlTX()
		d := func(n string) uint64 { return c1[n] - c0[n] }
		if tx1-tx0 != 2 || d("rx_v4_web") != 3 || d("rx_v6_web") != 2 || d("local_v4_web") != 1 || d("unsteered_v6_web") != 1 {
			t.Fatalf("local=%v: tunnel tx +%d (want 2), rx v4 +%d (3) v6 +%d (2), local v4 +%d (1), unsteered v4 +%d v6 +%d (1)",
				local, tx1-tx0, d("rx_v4_web"), d("rx_v6_web"), d("local_v4_web"), d("unsteered_v4_web"), d("unsteered_v6_web"))
		}
		// v4: port 5000 at raw, plus (EIP not local) the unsolicited
		// connection to the own block in the forward hook
		want := uint64(1)
		if !local {
			want = 2
		}
		if d("unsteered_v4_web") != want {
			t.Fatalf("local=%v: unsteered v4 +%d, want %d", local, d("unsteered_v4_web"), want)
		}
		// a return packet that does not fit into the tunnel: the peer gets
		// "fragmentation needed" from the egress IP, not from a node address
		// (10, 2: IP_MTU_DISCOVER, IP_PMTUDISC_DO, i.e. DF set)
		sh("ip -n " + world + " route flush cache 2>/dev/null || true")
		frag := strings.TrimSpace(sh(fmt.Sprintf("ip netns exec %s python3 -c 'import socket; r=socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); r.settimeout(2);"+
			" s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IP, 10, 2); s.bind((\"\", 9001));"+
			" s.sendto(bytes(1472), (\"172.18.200.1\", 1100)); p, a = r.recvfrom(2048); print(a[0], p[20], p[21])'", world)))
		if frag != "172.18.200.1 3 4" {
			t.Fatalf("local=%v: want fragmentation needed (type 3 code 4) from 172.18.200.1, got %q", local, frag)
		}
	}
	// something puts the local rule in front of ours again (here: our rules
	// re-created): the next apply moves it back
	sh("ip rule del pref 0 fwmark 0xd4/0xff lookup 21460; ip rule add pref 0 fwmark 0xd4/0xff lookup 21460 proto 83")
	if r := routeGet("-4", "172.18.200.1", "192.0.2.2", 0xd4); !strings.Contains(r, "local") {
		t.Fatalf("negative control: with the local rule in front the steered packet is delivered locally, got:\n%s", r)
	}
	if err := l.Apply(ctx, stateService()); err != nil {
		t.Fatal(err)
	}
	wantOrder("-4")
	wantOrder("-6")
	if r := routeGet("-4", "172.18.200.1", "192.0.2.2", 0xd4); !strings.Contains(r, "dev berth-tnl") {
		t.Fatalf("after the fix-up:\n%s", r)
	}
	// switching to builtin moves the rules to priority 100 and leaves the
	// local rule alone; cleanup leaves exactly one local rule
	if err := l.Apply(ctx, stateGatewaySource()); err != nil {
		t.Fatal(err)
	}
	if o := order("-4"); o != "from all lookup local" {
		t.Fatalf("builtin: priority 0 is %q", o)
	}
	if err := l.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	for _, fam := range []string{"-4", "-6"} {
		if o := order(fam); o != "from all lookup local" {
			t.Fatalf("after cleanup ip %s rule priority 0: %q", fam, o)
		}
	}
}
