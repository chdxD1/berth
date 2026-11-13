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

// fakeSystem is the fake host: System (nft outputs, sysctls) and Netlink
// (links, owned objects). It answers list calls from its state and records
// every change (nft commands, sysctl writes and netlink operations, the
// latter rendered as their iproute2 equivalent) in one ordered log.
type fakeSystem struct {
	outputs map[string]string // "nft -s list table inet berth" -> listing
	scratch map[string]string // RunScratch commands joined with " && " -> output
	fail    map[string]error  // command prefix -> error
	cmds    []string
	stdin   []string
	sysctl  map[string]string
	links   []LinkFact
	defDev  map[int]string
	owned   map[int]Current
}

func newFakeSystem() *fakeSystem {
	return &fakeSystem{outputs: map[string]string{}, scratch: map[string]string{}, fail: map[string]error{}, sysctl: map[string]string{},
		defDev: map[int]string{}, owned: map[int]Current{}}
}

func (f *fakeSystem) failed(c string) error {
	for p, err := range f.fail {
		if strings.HasPrefix(c, p) {
			return err
		}
	}
	return nil
}

func (f *fakeSystem) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	c := strings.Join(append([]string{name}, args...), " ")
	if err := f.failed(c); err != nil {
		f.cmds = append(f.cmds, c)
		return "", err
	}
	if out, ok := f.outputs[c]; ok {
		return out, nil
	}
	if strings.HasPrefix(c, "nft -s list") || strings.HasPrefix(c, "nft -j list") {
		return "", errors.New("Error: No such file or directory")
	}
	f.cmds = append(f.cmds, c)
	if stdin != "" {
		f.stdin = append(f.stdin, stdin)
	}
	return "", nil
}

func (f *fakeSystem) RunScratch(_ context.Context, cmds ...ScratchCmd) (string, error) {
	var parts []string
	for _, c := range cmds {
		parts = append(parts, c.String())
	}
	k := strings.Join(parts, " && ")
	if err := f.failed(k); err != nil {
		return "", err
	}
	return f.scratch[k], nil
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
	l.Sys, l.NL, l.CT, l.Announce = fs, fs, &fakeCT{}, an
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
		"ip link add berth-vrf type vrf table 4600",
		"ip link set berth-vrf up",
		"ip addr replace 127.0.0.1/8 dev berth-vrf",
		"ip link add berth-eip type dummy",
		"ip link add berth-tnl type ip6tnl mode any external",
		"ip link set berth-tnl mtu 1460 up",
		"sysctl net/vrf/strict_mode=1",
		"sysctl net/ipv6/conf/eth0/proxy_ndp=1",
		"ip -6 route replace fd5e:6e61:74::242:ac12:4/128 encap seg6local action End.DT46 vrftable 4600 dev berth-vrf table 254 proto 83",
		"ip -4 route replace 172.18.200.1/32 dev berth-eip table 254 proto 83",
		"ip -4 route replace 0.0.0.0/0 encap ip6 dst fd5e:6e61:74::242:ac12:2 hoplimit 64 dev berth-tnl table 21397 proto 83",
		"ip -6 route replace fd5e:6e61:74::242:ac12:3/128 via fc00:f853:ccd:e793::3 table 254 proto 83",
		"ip -4 rule add pref 900 iif berth-vrf lookup 254 protocol 83",
		"ip -6 rule add pref 100 fwmark 0xd4/0xff lookup 21460 protocol 83",
		"ip -4 neigh add proxy 172.18.200.1 dev eth0 protocol 83",
		"ip -6 neigh add proxy fc00:f853:ccd:e793::c8:1 dev eth0 protocol 83",
		"nft -f -",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	// Links come before sysctls (per-device keys), which come before routes; nft after the ip objects.
	idx := func(s string) int { return strings.Index(got, s) }
	if !(idx("ip link add berth-vrf") < idx("sysctl net/ipv4/conf/berth-vrf/rp_filter=2") &&
		idx("sysctl net/vrf/strict_mode=1") < idx("End.DT46") && idx("neigh add proxy") < idx("nft -f -")) {
		t.Fatalf("order:\n%s", got)
	}
	if len(fs.stdin) != 1 || fs.stdin[0] != render(t, stateGatewaySource()).NFT {
		t.Fatal("nft script")
	}
	if strings.Join(an.got, ",") != "eth0 172.18.200.1,eth0 fc00:f853:ccd:e793::c8:1" {
		t.Fatalf("announcements %v", an.got)
	}
}

// existingFor makes the fake report the objects of d as already present.
func existingFor(fs *fakeSystem, d Desired, nftListing string) {
	fs.links = baseLinks()
	for _, l := range d.Links {
		mtu := l.MTU
		if mtu == 0 {
			mtu = 1500
		}
		lf := LinkFact{Name: l.Name, Kind: l.Kind, Table: l.Table, MTU: mtu, Up: true}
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
		fs.owned[fam] = c
	}
	fs.outputs["nft -s list table inet berth"] = nftListing
}

func TestApplyIsIdempotentAndKeepsTable(t *testing.T) {
	l, fs, an := newTestLinux()
	s := stateGatewaySource()
	d := render(t, s)
	existingFor(fs, d, "LISTING")
	for _, p := range d.Sysctls {
		fs.sysctl[p.Path] = p.Value
	}
	// Pretend the previous Apply loaded this exact script.
	l.lastNFT, l.lastList = d.NFT, "LISTING"
	if err := l.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, c := range fs.cmds {
		if !strings.HasPrefix(c, "ip -4 route replace") && !strings.HasPrefix(c, "ip -6 route replace") {
			t.Errorf("unexpected command on converged host: %s", c)
		}
	}
	if len(an.got) != 0 {
		t.Fatalf("no announcement expected: %v", an.got)
	}
	// Drift of the kernel table triggers a reload.
	fs.cmds = nil
	fs.outputs["nft -s list table inet berth"] = "SOMETHING ELSE"
	if err := l.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(fs.cmds, "\n"), "nft -f -") {
		t.Fatal("drift not repaired")
	}
}

// A restarted agent (no lastNFT) adopts an identical existing table instead of
// reloading it (counters survive), and replaces a different one.
func TestApplyAdoptsIdenticalTableAfterRestart(t *testing.T) {
	st := stateGatewaySource()
	adopt := "nft -f - && nft -s list table inet berth"
	for _, tc := range []struct {
		name, canon string
		reload      bool
	}{{"identical", "LISTING", false}, {"different", "OTHER", true}, {"probe failed", "", true}} {
		l, fs, _ := newTestLinux()
		d := render(t, st)
		existingFor(fs, d, "LISTING")
		if tc.canon != "" {
			fs.scratch[adopt] = tc.canon
		} else {
			fs.fail[adopt] = errors.New("unshare: operation not permitted")
		}
		if err := l.Apply(context.Background(), st); err != nil {
			t.Fatal(tc.name, err)
		}
		reloaded := strings.Contains(strings.Join(fs.cmds, "\n"), "nft -f -")
		if reloaded != tc.reload {
			t.Fatalf("%s: reloaded=%v, cmds:\n%s", tc.name, reloaded, strings.Join(fs.cmds, "\n"))
		}
		if !tc.reload && l.lastNFT != d.NFT {
			t.Fatalf("%s: adopted table not remembered", tc.name)
		}
	}
}

func TestApplyRemovesStaleGatewayState(t *testing.T) {
	l, fs, _ := newTestLinux()
	existingFor(fs, render(t, stateGatewaySource()), "LISTING")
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
		"ip -6 route del fd5e:6e61:74::242:ac12:2/128 table 254 proto 83",
		"ip -4 route del 172.18.200.1/32 table 254 proto 83",
		"ip link del berth-eip",
		"ip link del berth-tnl",
		"nft -f -",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	for _, keep := range []string{"del berth-vrf", "End.DT46 vrftable 4600 dev berth-vrf table 254 proto 83\nip -4 route del", "rule del pref 900"} {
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
	existingFor(fs, render(t, stateSource()), "LISTING")
	if err := l.Apply(context.Background(), State{NodeName: "w1", LocalSID: sidW1}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{"nft delete table inet berth", "ip link del berth-vrf", "ip -4 rule del pref 900 iif berth-vrf lookup 254 protocol 83",
		"ip -6 route del fd5e:6e61:74::242:ac12:2/128 table 254 proto 83"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestApplyRecreatesWrongLink(t *testing.T) {
	d := render(t, stateSource())
	_, fs, _ := newTestLinux()
	existingFor(fs, d, "")
	links := slices.Clone(fs.links)
	for i := range links {
		if links[i].Name == VRFDev {
			links[i].Table = 4700
		}
	}
	p := MakePlan(d, links, Current{})
	got := []string{}
	for _, c := range p.Links {
		got = append(got, c.String())
	}
	if strings.Join(got, "|") != "ip link del berth-vrf|ip link add berth-vrf type vrf table 4600|ip link set berth-vrf up|ip addr replace 127.0.0.1/8 dev berth-vrf" {
		t.Fatalf("got %v", got)
	}
}

func TestCleanup(t *testing.T) {
	l, fs, _ := newTestLinux()
	existingFor(fs, render(t, stateGatewaySource()), "LISTING")
	fs.fail["ip -6 route del fd5e:6e61:74::242:ac12:4/128"] = errors.New("no such process")
	if err := l.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{"nft delete table inet berth", "ip link del berth-vrf", "ip link del berth-eip", "ip link del berth-tnl",
		"ip -4 neigh del proxy 172.18.200.1 dev eth0", "ip -6 rule del pref 100 fwmark 0x95/0xff lookup 21397 protocol 83", "ip -6 route del ::/0 table 21460 proto 83"} {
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
//	sudo ip netns add srv6t && sudo BERTH_NETNS_TEST=1 ip netns exec srv6t ./dataplane.test -test.run NetnsIntegration -test.v
//
// Besides convergence and cleanup it checks that every object created over
// netlink reads back (netlink decode) exactly as rendered, and that iproute2
// shows the same objects.
func TestNetnsIntegration(t *testing.T) {
	if os.Getenv("BERTH_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set BERTH_NETNS_TEST=1 and run as root in a scratch netns")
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
	// RunScratch (the adoption probe) runs in a fresh netns, never in ours,
	// and leaves the calling goroutine's netns alone
	self := func() string { s, _ := os.Readlink("/proc/thread-self/ns/net"); return s }
	mine := self()
	for i := 0; i < 2; i++ {
		ns, err := ExecSystem{}.RunScratch(ctx, ScratchCmd{Args: []string{"readlink", "/proc/self/ns/net"}},
			ScratchCmd{Args: []string{"readlink", "/proc/self/ns/net"}})
		if err != nil || strings.TrimSpace(ns) == "" || strings.TrimSpace(ns) == mine || self() != mine {
			t.Fatalf("scratch netns %q (ours %q, now %q): %v", ns, mine, self(), err)
		}
	}
	l, err := NewLinuxWithOptions(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	l.Announce = &fakeAnnouncer{}
	if f, err := l.Facts(ctx); err != nil || f.DefaultDev4 != "eth0" || f.DefaultDev6 != "eth0" {
		t.Fatalf("facts %+v %v", f, err)
	}
	handle := ""
	for i, s := range []State{stateGatewaySource(), stateMultiBlock(), stateUnavailable(), stateDestinations(), stateGateway(), stateUnavailable(), stateGatewaySource()} {
		if err := l.Apply(ctx, s); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
		// in place: the table (and its base chains' hooks) is never re-created
		h := strings.SplitN(sh("nft -a list table inet berth | head -1"), "\n", 2)[0]
		if handle == "" {
			handle = h
		} else if h != handle {
			t.Fatalf("apply %d re-created the table: %q -> %q", i, handle, h)
		}
		if want := render(t, s).NFT; !strings.Contains(sh("nft -s list table inet berth"), "chain guard {") || want == "" {
			t.Fatalf("apply %d: no guard chain", i)
		}
		cmp := exec.Command("unshare", "--net", "--", "sh", "-c", "nft -f - && nft -s list table inet berth")
		cmp.Stdin = strings.NewReader(render(t, s).NFT)
		fresh, err := cmp.Output()
		if err != nil {
			t.Fatalf("fresh load %d: %v", i, err)
		}
		if got := sh("nft -s list table inet berth"); canonicalListing(got) != canonicalListing(string(fresh)) {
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
		cur, err := l.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range cur.Routes {
			if cur.Routes[i].Via.IsValid() {
				cur.Routes[i].Dev = "" // the kernel resolved the gateway's device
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
		for _, want := range d.Links {
			lf, ok := facts.link(want.Name)
			if !ok || lf.Kind != want.Kind || lf.Table != want.Table || !lf.Up || (want.MTU > 0 && lf.MTU != want.MTU) {
				t.Fatalf("apply %d: link %+v read back as %+v", i, want, lf)
			}
		}
		// A second Apply must find nothing to change but route replaces.
		rec := &recorder{System: l.Sys, Netlink: l.NL}
		l.Sys, l.NL = rec, rec
		if err := l.Apply(ctx, s); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		l.Sys, l.NL = rec.System, rec.Netlink
		for _, c := range rec.changes {
			if !strings.Contains(c, "route replace") {
				t.Errorf("not converged, re-apply ran: %s", c)
			}
		}
		// drift (a stray element) must be repaired by the next in-place update
		sh("nft add element inet berth g0_v4_pods '{ 10.244.9.9 }' 2>/dev/null; true")
	}
	out := sh("ip -6 route show proto 83; ip route show table all proto 83; ip -6 route show table all proto 83; ip rule show; ip -6 rule show; ip neigh show proxy; ip -6 neigh show proxy; ip -d link show berth-tnl; ip -d link show berth-vrf; ip addr show berth-vrf; nft list table inet berth")
	for _, want := range []string{"End.DT46 vrftable 4600 dev berth-vrf", "fwmark 0xd4/0xff lookup 21460 proto 83", "iif berth-vrf lookup main proto 83",
		"172.18.200.1 dev eth0 proxy", "fc00:f853:ccd:e793::c8:1 dev eth0 proxy", "ip6tnl external any", "mtu 1460",
		"encap ip6 id 0 src :: dst fd5e:6e61:74::242:ac12:3 hoplimit 64 tc 0 dev berth-tnl table 21460 scope link", "172.18.200.1 dev berth-eip scope link",
		"fd5e:6e61:74::242:ac12:3 via fc00:f853:ccd:e793::3 dev eth0", "vrf table 4600", "inet 127.0.0.1/8 scope host berth-vrf", "to_n149"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "brd 127.255.255.255") {
		t.Errorf("the VRF address must not get a broadcast address (iproute2 parity):\n%s", out)
	}
	// An agent restart (new process, no lastNFT) adopts the identical table:
	// the scratch netns probe must work and nothing is reloaded. (The loop
	// left a stray element behind; converge first.)
	if err := l.Apply(ctx, stateGatewaySource()); err != nil {
		t.Fatal(err)
	}
	l2, _ := NewLinuxWithOptions(DefaultOptions())
	l2.Announce = &fakeAnnouncer{}
	rec := &recorder{System: l2.Sys, Netlink: l2.NL}
	l2.Sys, l2.NL = rec, rec
	if err := l2.Apply(ctx, stateGatewaySource()); err != nil {
		t.Fatal(err)
	}
	for _, c := range rec.changes {
		if !strings.Contains(c, "route replace") {
			t.Errorf("restart did not adopt the converged state, ran: %s", c)
		}
	}
	if l2.lastNFT == "" || strings.SplitN(sh("nft -a list table inet berth | head -1"), "\n", 2)[0] != handle {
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
	return fmt.Sprintf("%s %s", r.Key(), strings.Join(r.Spec(), " "))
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
	changes []string
}

func (r *recorder) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	c := strings.Join(append([]string{name}, args...), " ")
	if !strings.Contains(c, "-s list") && !strings.Contains(c, "-j list") {
		r.changes = append(r.changes, c)
	}
	return r.System.Run(ctx, stdin, name, args...)
}

func (r *recorder) WriteSysctl(p, v string) error {
	r.changes = append(r.changes, "sysctl "+p+"="+v)
	return r.System.WriteSysctl(p, v)
}

func (r *recorder) Do(ctx context.Context, op Op) error {
	r.changes = append(r.changes, op.String())
	return r.Netlink.Do(ctx, op)
}
