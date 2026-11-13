package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// fakeSystem answers list commands from canned outputs and records every
// other command.
type fakeSystem struct {
	outputs map[string]string // "ip -4 -j rule show" -> json
	fail    map[string]error  // command prefix -> error
	cmds    []string
	stdin   []string
	sysctl  map[string]string
}

func newFakeSystem() *fakeSystem {
	return &fakeSystem{outputs: map[string]string{}, fail: map[string]error{}, sysctl: map[string]string{}}
}

func (f *fakeSystem) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	c := strings.Join(append([]string{name}, args...), " ")
	for p, err := range f.fail {
		if strings.HasPrefix(c, p) {
			f.cmds = append(f.cmds, c)
			return "", err
		}
	}
	if out, ok := f.outputs[c]; ok {
		return out, nil
	}
	if strings.HasPrefix(c, "nft -s list") || strings.HasPrefix(c, "nft -j list") {
		return "", errors.New("Error: No such file or directory")
	}
	if strings.Contains(c, " show") || strings.HasPrefix(c, "conntrack -L") {
		return "", nil
	}
	f.cmds = append(f.cmds, c)
	if stdin != "" {
		f.stdin = append(f.stdin, stdin)
	}
	return "", nil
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

type fakeAnnouncer struct{ got []string }

func (f *fakeAnnouncer) Announce(_ context.Context, dev string, ip netip.Addr) {
	f.got = append(f.got, dev+" "+ip.String())
}

const addrJSON = `[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
{"ifindex":2,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"address":"02:42:ac:12:00:04","linkinfo":{"info_kind":"veth"},"addr_info":[{"family":"inet","local":"172.18.0.4","prefixlen":16},{"family":"inet6","local":"fc00:f853:ccd:e793::4","prefixlen":64},{"family":"inet6","local":"fe80::42:acff:fe12:4","prefixlen":64}]}]`

func newTestLinux() (*Linux, *fakeSystem, *fakeAnnouncer) {
	fs := newFakeSystem()
	fs.outputs["ip -j -d addr show"] = addrJSON
	fs.outputs["ip -4 -j route show default"] = `[{"dst":"default","gateway":"172.18.0.1","dev":"eth0"}]`
	fs.outputs["ip -6 -j route show default"] = `[{"dst":"default","gateway":"fc00:f853:ccd:e793::1","dev":"eth0"}]`
	an := &fakeAnnouncer{}
	l, _ := NewLinuxWithOptions(DefaultOptions())
	l.Sys, l.Announce = fs, an
	return l, fs, an
}

func TestParsers(t *testing.T) {
	links, err := ParseLinks(addrJSON)
	if err != nil || len(links) != 2 || links[1].Name != "eth0" || !links[1].Up || links[1].MTU != 1500 || len(links[1].Addrs) != 3 || links[1].Kind != "veth" {
		t.Fatalf("links %+v %v", links, err)
	}
	vrf, _ := ParseLinks(`[{"ifname":"srv6nat-vrf","flags":["NOARP","MASTER"],"mtu":65575,"linkinfo":{"info_kind":"vrf","info_data":{"table":4600}},"addr_info":[]}]`)
	if vrf[0].Kind != "vrf" || vrf[0].Table != 4600 || vrf[0].Up {
		t.Fatalf("vrf %+v", vrf)
	}
	// Exact iproute2 6.1 output (its -j form repeats "dst" for the encap destination).
	rs, err := ParseRoutes(4, "default  encap ip6 id 0 src :: dst fd5e:6e61:74::3 hoplimit 64 tc 0 dev srv6nat-tnl table 21463 scope link \n172.18.255.235 dev srv6nat-eip scope link \n")
	if err != nil || len(rs) != 2 || rs[0].Key() != "4/21463/0.0.0.0/0" || rs[1].Key() != "4/254/172.18.255.235/32" {
		t.Fatalf("routes %+v %v", rs, err)
	}
	rs6, err := ParseRoutes(6, "fd5e:6e61:74::4  encap seg6local action End.DT46 vrftable 4600 dev srv6nat-vrf metric 1024 pref medium\n"+
		"fd5e:6e61:74::3 via fc00:f853:ccd:e793::3 dev eth0 metric 1024 pref medium\n"+
		"default  encap ip6 id 0 src :: dst fd5e:6e61:74::3 hoplimit 64 tc 0 dev srv6nat-tnl table 21463 metric 1024 pref medium\n"+
		"unicast 10::/64 dev x table main\n")
	if err != nil || len(rs6) != 4 || rs6[0].Key() != "6/254/fd5e:6e61:74::4/128" || rs6[2].Key() != "6/21463/::/0" || rs6[3].Key() != "6/254/10::/64" {
		t.Fatalf("routes6 %+v %v", rs6, err)
	}
	rules, err := ParseRules(4, `[{"priority":0,"src":"all","table":"local"},{"priority":100,"src":"all","fwmark":"0x95","fwmask":"0xff","table":"21397","protocol":"83"},
		{"priority":900,"src":"all","iif":"srv6nat-vrf","table":"main","protocol":"83"},{"priority":1000,"src":"all","table":"main","l3mdev":null,"protocol":"kernel"}]`)
	if err != nil || len(rules) != 2 {
		t.Fatalf("rules %+v %v", rules, err)
	}
	want := Rule{Family: 4, Pref: 100, Mark: 0x95, MarkMask: 0xff, Table: 21397}
	if rules[0] != want || rules[1].Key() != (Rule{Family: 4, Pref: 900, IIF: VRFDev, Table: 254}).Key() {
		t.Fatalf("rules %+v", rules)
	}
	ps, _ := ParseProxies(`[{"dst":"172.18.200.1","dev":"eth0","proxy":null,"protocol":"83"},{"dst":"10.0.0.9","dev":"eth0","proxy":null}]`)
	if len(ps) != 1 || ps[0].Key() != "172.18.200.1%eth0" {
		t.Fatalf("proxies %+v", ps)
	}
	if ParseDefaultDev(`[{"dst":"default","dev":"eth0"}]`) != "eth0" || ParseDefaultDev("") != "" {
		t.Fatal("default dev")
	}
}

func TestParseConntrackAndUsage(t *testing.T) {
	out := `tcp      6 117 TIME_WAIT src=10.244.1.2 dst=172.18.250.10 sport=40000 dport=9000 src=172.18.250.10 dst=172.18.200.1 sport=9000 dport=1087 [ASSURED] mark=0 use=1
udp      17 29 src=10.244.1.2 dst=172.18.250.10 sport=5000 dport=9001 [UNREPLIED] src=172.18.250.10 dst=172.18.200.1 sport=9001 dport=1024 mark=0 use=1
sctp     132 3 ESTABLISHED src=10.244.1.2 dst=172.18.250.10 sport=6000 dport=9002 src=172.18.250.10 dst=172.18.200.1 sport=9002 dport=4100 [ASSURED] mark=0 use=1
icmp     1 29 src=10.244.1.2 dst=172.18.250.10 type=8 code=0 id=18681 src=172.18.250.10 dst=172.18.200.1 type=0 code=0 id=1050 mark=0 use=1
unknown  41 590 src=fc00::4 dst=fd5e::2 src=fd5e::2 dst=fc00::4 mark=0 use=1
tcp      6 86399 ESTABLISHED src=10.244.1.9 dst=10.96.0.1 sport=1 dport=443 src=172.18.0.3 dst=10.244.1.9 sport=6443 dport=1 [ASSURED] mark=0 use=1
`
	es := ParseConntrack(out)
	if len(es) != 5 {
		t.Fatalf("entries %+v", es)
	}
	if n := countUsage(es, eip4, PortRange{1024, 1087}); n != 3 {
		t.Fatalf("usage %d", n)
	}
	if n := countUsage(es, eip4, PortRange{4096, 4159}); n != 1 {
		t.Fatalf("usage %d", n)
	}
	v6 := `icmpv6   58 29 src=fd00:10:244:1::2 dst=fc00::250:10 type=128 code=0 id=7 src=fc00::250:10 dst=fc00:f853:ccd:e793::c8:1 type=129 code=0 id=2050 mark=0 use=1`
	if n := countUsage(ParseConntrack(v6), eip6, PortRange{2048, 2111}); n != 1 {
		t.Fatalf("v6 usage %d", n)
	}
}

func TestUsageCachesOneDumpPerSync(t *testing.T) {
	l, fs, _ := newTestLinux()
	clk := time.Unix(1000, 0)
	l.Now = func() time.Time { return clk }
	calls := 0
	fs.outputs["conntrack -L -f ipv4 --reply-dst 172.18.200.1"] = "udp 17 29 src=10.244.1.2 dst=1.1.1.1 sport=5 dport=53 src=1.1.1.1 dst=172.18.200.1 sport=53 dport=1030 mark=0 use=1\n"
	count := func(r PortRange) int {
		n, err := l.Usage(context.Background(), eip4, r)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	wrap := &countingSystem{System: fs, n: &calls}
	l.Sys = wrap
	if count(PortRange{1024, 1087}) != 1 || count(PortRange{4096, 4159}) != 0 || calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
	clk = clk.Add(10 * time.Second)
	count(PortRange{1024, 1087})
	if calls != 2 {
		t.Fatalf("cache must expire, calls=%d", calls)
	}
	fs.fail["conntrack"] = errors.New("boom")
	clk = clk.Add(10 * time.Second)
	if _, err := l.Usage(context.Background(), eip4, PortRange{1024, 1087}); err == nil {
		t.Fatal("want error")
	}
}

type countingSystem struct {
	System
	n *int
}

func (c *countingSystem) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	if name == "conntrack" {
		*c.n++
	}
	return c.System.Run(ctx, stdin, name, args...)
}

func TestApplyFreshGatewaySource(t *testing.T) {
	l, fs, an := newTestLinux()
	if err := l.Apply(context.Background(), stateGatewaySource()); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{
		"ip link add srv6nat-vrf type vrf table 4600",
		"ip link set srv6nat-vrf up",
		"ip addr replace 127.0.0.1/8 dev srv6nat-vrf",
		"ip link add srv6nat-eip type dummy",
		"ip link add srv6nat-tnl type ip6tnl mode any external",
		"ip link set srv6nat-tnl mtu 1460 up",
		"sysctl net/vrf/strict_mode=1",
		"sysctl net/ipv6/conf/eth0/proxy_ndp=1",
		"ip -6 route replace fd5e:6e61:74::242:ac12:4/128 encap seg6local action End.DT46 vrftable 4600 dev srv6nat-vrf table 254 proto 83",
		"ip -4 route replace 172.18.200.1/32 dev srv6nat-eip table 254 proto 83",
		"ip -4 route replace 0.0.0.0/0 encap ip6 dst fd5e:6e61:74::242:ac12:2 hoplimit 64 dev srv6nat-tnl table 21397 proto 83",
		"ip -6 route replace fd5e:6e61:74::242:ac12:3/128 via fc00:f853:ccd:e793::3 table 254 proto 83",
		"ip -4 rule add pref 900 iif srv6nat-vrf lookup 254 protocol 83",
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
	if !(idx("ip link add srv6nat-vrf") < idx("sysctl net/ipv4/conf/srv6nat-vrf/rp_filter=2") &&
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
	var links []string
	links = append(links, strings.TrimSuffix(strings.TrimPrefix(addrJSON, "["), "]"))
	for _, l := range d.Links {
		mtu := l.MTU
		if mtu == 0 {
			mtu = 1500
		}
		j := `{"ifname":"` + l.Name + `","flags":["UP"],"mtu":` + itoa(mtu) + `,"linkinfo":{"info_kind":"` + l.Kind + `","info_data":{"table":` + itoa(l.Table) + `}},"addr_info":[`
		if l.Addr != "" {
			j += `{"family":"inet","local":"127.0.0.1","prefixlen":8}`
		}
		links = append(links, j+`]}`)
	}
	fs.outputs["ip -j -d addr show"] = "[" + strings.Join(links, ",") + "]"
	var r4, r6, ru4, ru6, p4, p6 []string
	for _, r := range d.Routes {
		j := r.Dst.String() + " " + strings.Join(r.Spec, " ")
		if r.Table != 254 {
			j += " table " + itoa(r.Table)
		}
		if r.Family == 4 {
			r4 = append(r4, j)
		} else {
			r6 = append(r6, j)
		}
	}
	for _, r := range d.Rules {
		j := `{"priority":` + itoa(r.Pref) + `,"table":"` + itoa(r.Table) + `","protocol":"83"`
		if r.IIF != "" {
			j += `,"iif":"` + r.IIF + `"`
		}
		if r.MarkMask != 0 {
			j += `,"fwmark":"0x` + strings.TrimLeft(hex(r.Mark), "0") + `","fwmask":"0x` + hex(r.MarkMask) + `"`
		}
		j += "}"
		if r.Family == 4 {
			ru4 = append(ru4, j)
		} else {
			ru6 = append(ru6, j)
		}
	}
	for _, p := range d.Proxies {
		j := `{"dst":"` + p.Addr.String() + `","dev":"` + p.Dev + `","protocol":"83"}`
		if p.Addr.Is4() {
			p4 = append(p4, j)
		} else {
			p6 = append(p6, j)
		}
	}
	arr := func(x []string) string { return "[" + strings.Join(x, ",") + "]" }
	fs.outputs["ip -4 route show table all proto 83"] = strings.Join(r4, "\n")
	fs.outputs["ip -6 route show table all proto 83"] = strings.Join(r6, "\n")
	fs.outputs["ip -4 -j rule show"] = arr(ru4)
	fs.outputs["ip -6 -j rule show"] = arr(ru6)
	fs.outputs["ip -4 -j neigh show proxy"] = arr(p4)
	fs.outputs["ip -6 -j neigh show proxy"] = arr(p6)
	fs.outputs["nft -s list table inet srv6nat"] = nftListing
}

func hex(v uint32) string {
	const digits = "0123456789abcdef"
	s := ""
	for v > 0 {
		s = string(digits[v%16]) + s
		v /= 16
	}
	if s == "" {
		return "0"
	}
	return s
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
	fs.outputs["nft -s list table inet srv6nat"] = "SOMETHING ELSE"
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
	adopt := "unshare --net -- sh -c nft -f - && nft -s list table inet srv6nat"
	for _, tc := range []struct {
		name, canon string
		reload      bool
	}{{"identical", "LISTING", false}, {"different", "OTHER", true}, {"probe failed", "", true}} {
		l, fs, _ := newTestLinux()
		d := render(t, st)
		existingFor(fs, d, "LISTING")
		if tc.canon != "" {
			fs.outputs[adopt] = tc.canon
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
		"ip link del srv6nat-eip",
		"ip link del srv6nat-tnl",
		"nft -f -",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	for _, keep := range []string{"del srv6nat-vrf", "End.DT46 vrftable 4600 dev srv6nat-vrf table 254 proto 83\nip -4 route del", "rule del pref 900"} {
		if strings.Contains(got, keep) {
			t.Errorf("must keep source role, found %q", keep)
		}
	}
	// Proxies are withdrawn before the routes / devices go away.
	if strings.Index(got, "neigh del proxy") > strings.Index(got, "ip link del srv6nat-eip") {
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
	for _, want := range []string{"nft delete table inet srv6nat", "ip link del srv6nat-vrf", "ip -4 rule del pref 900 iif srv6nat-vrf lookup 254 protocol 83",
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
	links, _ := ParseLinks(strings.Replace(fs.outputs["ip -j -d addr show"], `"table":4600`, `"table":4700`, 1))
	p := MakePlan(d, links, Current{})
	got := []string{}
	for _, c := range p.Links {
		got = append(got, c.String())
	}
	if strings.Join(got, "|") != "ip link del srv6nat-vrf|ip link add srv6nat-vrf type vrf table 4600|ip link set srv6nat-vrf up|ip addr replace 127.0.0.1/8 dev srv6nat-vrf" {
		t.Fatalf("got %v", got)
	}
}

func TestCleanup(t *testing.T) {
	l, fs, _ := newTestLinux()
	existingFor(fs, render(t, stateGatewaySource()), "LISTING")
	fs.fail["ip -6 route del fd5e:6e61:74::242:ac12:4/128"] = errors.New("RTNETLINK answers: No such process")
	if err := l.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	for _, want := range []string{"nft delete table inet srv6nat", "ip link del srv6nat-vrf", "ip link del srv6nat-eip", "ip link del srv6nat-tnl",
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
//	sudo ip netns add srv6t && sudo SRV6NAT_NETNS_TEST=1 ip netns exec srv6t ./dataplane.test -test.run NetnsIntegration -test.v
func TestNetnsIntegration(t *testing.T) {
	if os.Getenv("SRV6NAT_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set SRV6NAT_NETNS_TEST=1 and run as root in a scratch netns")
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
	l, err := NewLinuxWithOptions(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	l.Announce = &fakeAnnouncer{}
	ctx := context.Background()
	handle := ""
	for i, s := range []State{stateGatewaySource(), stateMultiBlock(), stateUnavailable(), stateDestinations(), stateGateway(), stateUnavailable(), stateGatewaySource()} {
		if err := l.Apply(ctx, s); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
		// in place: the table (and its base chains' hooks) is never re-created
		h := strings.SplitN(sh("nft -a list table inet srv6nat | head -1"), "\n", 2)[0]
		if handle == "" {
			handle = h
		} else if h != handle {
			t.Fatalf("apply %d re-created the table: %q -> %q", i, handle, h)
		}
		if want := render(t, s).NFT; !strings.Contains(sh("nft -s list table inet srv6nat"), "chain guard {") || want == "" {
			t.Fatalf("apply %d: no guard chain", i)
		}
		cmp := exec.Command("unshare", "--net", "--", "sh", "-c", "nft -f - && nft -s list table inet srv6nat")
		cmp.Stdin = strings.NewReader(render(t, s).NFT)
		fresh, err := cmp.Output()
		if err != nil {
			t.Fatalf("fresh load %d: %v", i, err)
		}
		if got := sh("nft -s list table inet srv6nat"); canonicalListing(got) != canonicalListing(string(fresh)) {
			t.Fatalf("apply %d: in-place result differs from a fresh load:\n%s\n---\n%s", i, got, fresh)
		}
		// A second Apply must find nothing to change but route replaces.
		cs := &recordingSystem{System: l.Sys}
		l.Sys = cs
		if err := l.Apply(ctx, s); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		l.Sys = cs.System
		for _, c := range cs.changes {
			if !strings.Contains(c, "route replace") {
				t.Errorf("not converged, re-apply ran: %s", c)
			}
		}
		// drift (a stray element) must be repaired by the next in-place update
		sh("nft add element inet srv6nat g0_v4_pods '{ 10.244.9.9 }' 2>/dev/null; true")
	}
	out := sh("ip -6 route show proto 83; ip rule show; ip neigh show proxy; ip -6 neigh show proxy; ip -d link show srv6nat-tnl; nft list table inet srv6nat")
	for _, want := range []string{"End.DT46 vrftable 4600", "fwmark 0xd4/0xff lookup 21460", "172.18.200.1 dev eth0", "fc00:f853:ccd:e793::c8:1 dev eth0", "ip6tnl external any", "mtu 1460", "to_n149"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if err := l.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	left := sh("ip route show table all proto 83; ip -6 route show table all proto 83; ip rule show | grep 'proto 83' || true; ip neigh show proxy; ip -6 neigh show proxy; ip link show | grep srv6nat || true; nft list tables")
	if strings.TrimSpace(left) != "" {
		t.Fatalf("leftovers after cleanup:\n%s", left)
	}
}

type recordingSystem struct {
	System
	changes []string
}

func (r *recordingSystem) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	c := strings.Join(append([]string{name}, args...), " ")
	if !strings.Contains(c, " show") && !strings.Contains(c, "-s list") {
		r.changes = append(r.changes, c)
	}
	return r.System.Run(ctx, stdin, name, args...)
}

func (r *recordingSystem) WriteSysctl(p, v string) error {
	r.changes = append(r.changes, "sysctl "+p+"="+v)
	return r.System.WriteSysctl(p, v)
}
