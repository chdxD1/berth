// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/chdxD1/berth/internal/dataplane"
)

// TestHoldNetnsIntegration runs onUnavailable: Hold against the real kernel:
// the Linux dataplane renders the guard, packets of all protocols are held in
// nfqueue, the block is applied in place and the held packets must leave
// SNATed to the egress IP. It needs root, python3 and tcpdump and must run in
// a scratch network namespace (it creates two more):
//
//	go test -c -o /tmp/agent.test ./internal/agent
//	sudo ip netns add srv6h && sudo BERTH_NETNS_TEST=1 ip netns exec srv6h /tmp/agent.test -test.run HoldNetns -test.v
func TestHoldNetnsIntegration(t *testing.T) {
	if os.Getenv("BERTH_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set BERTH_NETNS_TEST=1 and run as root in a scratch netns")
	}
	sh := func(c string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
		return string(out)
	}
	self := strings.TrimSpace(sh("ip netns identify $$ || true"))
	if self == "" {
		t.Fatal("run inside a named netns (ip netns exec)")
	}
	pod, world := self+"-pod", self+"-world"
	t.Cleanup(func() { _ = exec.Command("sh", "-c", "ip netns del "+pod+"; ip netns del "+world).Run() })
	sh(fmt.Sprintf(`set -e
ip netns del %[1]s 2>/dev/null || true; ip netns del %[2]s 2>/dev/null || true
ip netns add %[1]s; ip netns add %[2]s
ip link set lo up
ip link add n0 type veth peer name p0 netns %[1]s
ip link add eth0 type veth peer name w0 netns %[2]s
ip addr add 10.99.0.1/24 dev n0; ip addr add fd99::1/64 dev n0 nodad; ip link set n0 up
ip addr add 172.18.0.4/16 dev eth0; ip addr add fc00:f853:ccd:e793::4/64 dev eth0 nodad; ip link set eth0 up
ip netns exec %[1]s sh -c 'ip link set lo up; ip addr add 10.99.0.2/24 dev p0; ip addr add fd99::2/64 dev p0 nodad; ip link set p0 up; ip route add default via 10.99.0.1; ip -6 route add default via fd99::1'
ip netns exec %[2]s sh -c 'ip link set lo up; ip addr add 172.18.250.10/16 dev w0; ip addr add fc00:f853:ccd:e793::250:10/64 dev w0 nodad; ip link set w0 up'
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip route add default via 172.18.0.1 dev eth0 onlink; ip -6 route add default via fc00:f853:ccd:e793::1 dev eth0 onlink
ip neigh replace 172.18.250.10 lladdr 02:00:00:00:00:01 dev eth0; ip -6 neigh replace fc00:f853:ccd:e793::250:10 lladdr 02:00:00:00:00:01 dev eth0
ip netns exec %[2]s ip link set w0 address 02:00:00:00:00:01`, pod, world))

	eip4, eip6 := netip.MustParseAddr("172.18.200.1"), netip.MustParseAddr("fc00:f853:ccd:e793::c8:1")
	mk := func(active bool) dataplane.State {
		var b4, b6 []dataplane.PortRange
		if active {
			b4, b6 = []dataplane.PortRange{{Start: 20000, End: 20063}}, []dataplane.PortRange{{Start: 30000, End: 30063}}
		}
		return dataplane.Normalize(dataplane.State{NodeName: "n1", LocalSID: netip.MustParseAddr("fd5e:6e61:74::4"), Egresses: []dataplane.EgressState{{Name: "h", Families: []dataplane.FamilyState{
			{Family: 4, EgressIP: eip4, LocalPodIPs: []netip.Addr{netip.MustParseAddr("10.99.0.2")}, ActiveBlocks: b4, OnUnavailable: dataplane.UnavailableHold,
				Destinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, ExcludedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}},
			{Family: 6, EgressIP: eip6, LocalPodIPs: []netip.Addr{netip.MustParseAddr("fd99::2")}, ActiveBlocks: b6, OnUnavailable: dataplane.UnavailableHold,
				Destinations: []netip.Prefix{netip.MustParsePrefix("::/0")}, ExcludedCIDRs: []netip.Prefix{netip.MustParsePrefix("fd99::/64")}},
		}}}})
	}
	dp, err := dataplane.NewLinuxWithOptions(dataplane.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	dp.Announce = nil
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() { _ = dp.Cleanup(context.Background()) }()
	h := &Holder{Queue: dataplane.DefaultHoldQueue, Timeout: 3 * time.Second, Max: 64, Log: logr.Discard()}
	go func() { _ = h.Start(ctx) }()
	time.Sleep(300 * time.Millisecond)

	send := `import socket, sys
proto, fam, dst = sys.argv[1], sys.argv[2], sys.argv[3]
af = socket.AF_INET if fam == "4" else socket.AF_INET6
if proto == "udp":
    s = socket.socket(af, socket.SOCK_DGRAM); s.sendto(b"x", (dst, 9001))
else:
    s = socket.socket(af, socket.SOCK_STREAM, socket.IPPROTO_SCTP if proto == "sctp" else 0); s.settimeout(1)
    try: s.connect((dst, 9000))
    except Exception: pass
`
	_ = os.WriteFile("/tmp/srv6h-send.py", []byte(send), 0o644)
	burst := func() {
		for _, f := range []struct{ fam, dst string }{{"4", "172.18.250.10"}, {"6", "fc00:f853:ccd:e793::250:10"}} {
			for _, p := range []string{"udp", "tcp", "sctp"} {
				_ = exec.Command("ip", "netns", "exec", pod, "python3", "/tmp/srv6h-send.py", p, f.fam, f.dst).Start()
			}
			ping := "ping"
			if f.fam == "6" {
				ping = "ping -6"
			}
			_ = exec.Command("sh", "-c", "ip netns exec "+pod+" "+ping+" -c1 -W1 "+f.dst+" >/dev/null 2>&1").Start()
		}
	}
	capture := func() (*exec.Cmd, string) {
		f := fmt.Sprintf("/tmp/srv6h-%d.txt", time.Now().UnixNano())
		c := exec.Command("sh", "-c", "exec ip netns exec "+world+" tcpdump -nn -l -i w0 'ip or (ip6 and not icmp6[0] >= 133)' > "+f+" 2>/dev/null")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		return c, f
	}
	waitHeld := func(n int) {
		deadline := time.Now().Add(3 * time.Second)
		for h.Held() < n && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	}

	// 1. no block: everything held, nothing reaches world; then the block is
	// applied in place and the held packets leave SNATed
	if err := dp.Apply(ctx, mk(false)); err != nil {
		t.Fatal(err)
	}
	h.SetState(mk(false))
	tp, file := capture()
	burst()
	waitHeld(8)
	held := h.Held()
	time.Sleep(200 * time.Millisecond)
	early := noise(mustRead(file))
	if err := dp.Apply(ctx, mk(true)); err != nil {
		t.Fatal(err)
	}
	h.SetState(mk(true))
	time.Sleep(time.Second)
	_ = tp.Process.Kill()
	seen := noise(mustRead(file))
	t.Logf("held %d; world saw:\n%s", held, seen)
	if held < 8 {
		t.Errorf("want >= 8 held packets (udp, tcp, sctp, icmp x v4, v6), got %d", held)
	}
	if strings.TrimSpace(early) != "" {
		t.Errorf("packets reached world while held:\n%s", early)
	}
	want := map[string]bool{"UDP4": false, "TCP4": false, "SCTP4": false, "ICMP4": false, "UDP6": false, "TCP6": false, "SCTP6": false, "ICMP6": false}
	for _, line := range strings.Split(seen, "\n") {
		if strings.TrimSpace(line) == "" || strings.Contains(line, "> 10.99.") || strings.Contains(line, "> fd99") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		src := f[2]
		if !strings.HasPrefix(src, "172.18.200.1") && !strings.HasPrefix(src, "fc00:f853:ccd:e793::c8:1") {
			if strings.HasPrefix(src, "172.18.250.10") || strings.HasPrefix(src, "fc00:f853:ccd:e793::250:10") {
				continue // world's own answers
			}
			t.Errorf("leak: %s", line)
			continue
		}
		v := "4"
		if strings.Contains(src, ":") && !strings.HasPrefix(src, "172.") {
			v = "6"
		}
		switch {
		case strings.Contains(line, "UDP"):
			want["UDP"+v] = true
		case strings.Contains(line, "sctp"):
			want["SCTP"+v] = true
		case strings.Contains(line, "echo request"):
			want["ICMP"+v] = true
		case strings.Contains(line, "Flags [S]"):
			want["TCP"+v] = true
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("%s: no SNATed packet reached world", k)
		}
	}

	// 2. exhaustion: no block can be applied -> held, then dropped after the timeout
	if err := dp.Apply(ctx, mk(false)); err != nil {
		t.Fatal(err)
	}
	h.SetState(mk(false))
	tp, file = capture()
	burst()
	waitHeld(4)
	time.Sleep(h.Timeout + time.Second)
	_ = tp.Process.Kill()
	seen = noise(mustRead(file))
	if h.Held() != 0 {
		t.Errorf("still held after the timeout: %d", h.Held())
	}
	for _, line := range strings.Split(seen, "\n") {
		if strings.Contains(line, "10.99.0.2") || strings.Contains(line, "fd99::2") || strings.Contains(line, "172.18.0.4") || strings.Contains(line, "172.18.200.1") {
			t.Errorf("exhausted Hold must not let anything out: %s", line)
		}
	}
	counters := sh("nft list counters table inet berth")
	t.Logf("counters:\n%s", counters)
	if !strings.Contains(counters, "hold_v4_h") {
		t.Error("hold counter missing")
	}
}

func mustRead(f string) string {
	b, _ := os.ReadFile(f)
	return string(b)
}

// noise drops IPv6 multicast (MLD reports of the new interfaces).
func noise(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "> ff02::") {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}
