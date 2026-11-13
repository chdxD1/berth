package dataplane

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

const ctPod = `tcp      6 116 TIME_WAIT src=10.244.1.5 dst=172.18.255.241 sport=40000 dport=9000 src=172.18.255.241 dst=172.18.0.2 sport=9000 dport=40000 [ASSURED] mark=0 use=1
udp      17 29 src=10.244.1.5 dst=172.18.255.241 sport=41004 dport=9005 [UNREPLIED] src=172.18.255.241 dst=10.244.1.5 sport=9005 dport=41004 mark=0 use=1
udp      17 29 src=10.244.1.5 dst=172.18.255.241 sport=41005 dport=9103 src=172.18.255.241 dst=172.18.255.232 sport=9103 dport=1500 mark=0 use=1
icmp     1 29 src=10.244.1.5 dst=172.18.255.241 type=8 code=0 id=7 src=172.18.255.241 dst=172.18.0.2 type=0 code=0 id=7 mark=0 use=1
tcp      6 86399 ESTABLISHED src=10.244.1.5 dst=10.96.0.10 sport=40100 dport=53 src=10.244.2.3 dst=10.244.1.5 sport=53 dport=40100 [ASSURED] mark=0 use=1
`

func TestParseCTTuples(t *testing.T) {
	ts := parseCTTuples(ctPod)
	if len(ts) != 5 || ts[0].OrigDst != netip.MustParseAddr("172.18.255.241") || ts[0].ReplyDst != netip.MustParseAddr("172.18.0.2") ||
		ts[1].ReplyDst != netip.MustParseAddr("10.244.1.5") || ts[4].ReplySrc != netip.MustParseAddr("10.244.2.3") {
		t.Fatalf("%+v", ts)
	}
}

func TestFlushLeakedDeletesOnlyUnNATedFlowsToOurDestinations(t *testing.T) {
	l, fs, _ := newTestLinux()
	fs.outputs["conntrack -L -f ipv4 --orig-src 10.244.1.5"] = ctPod
	eip := netip.MustParseAddr("172.18.255.232")
	shouldNAT := func(d netip.Addr) bool { return !netip.MustParsePrefix("10.0.0.0/8").Contains(d) }
	n, err := l.FlushLeaked(context.Background(), netip.MustParseAddr("10.244.1.5"), shouldNAT, func(a netip.Addr) bool { return a == eip })
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fs.cmds, "\n")
	// masqueraded (reply to the node IP) and un-NATed (reply to the pod IP) flows
	// to world are deleted once per (destination, reply destination)
	for _, want := range []string{
		"conntrack -D -f ipv4 --orig-src 10.244.1.5 --orig-dst 172.18.255.241 --reply-dst 172.18.0.2",
		"conntrack -D -f ipv4 --orig-src 10.244.1.5 --orig-dst 172.18.255.241 --reply-dst 10.244.1.5",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if n != 2 || len(fs.cmds) != 2 {
		t.Fatalf("n=%d cmds:\n%s", n, got)
	}
	// NATed flows (reply to our EIP) and in-cluster flows are kept
	if strings.Contains(got, "172.18.255.232") || strings.Contains(got, "10.96.0.10") {
		t.Fatalf("must not touch NATed or in-cluster flows:\n%s", got)
	}
}

func TestFlushEgress(t *testing.T) {
	l, fs, _ := newTestLinux()
	fs.fail["conntrack -D -f ipv6"] = errorString("conntrack v1.4.7 (conntrack-tools): 0 flow entries have been deleted.")
	pod6 := netip.MustParseAddr("fd00:10:244:1::5")
	if _, err := l.FlushEgress(context.Background(), pod6, []netip.Addr{netip.MustParseAddr("172.18.255.232"), netip.MustParseAddr("fc00::c8:1")}); err != nil {
		t.Fatalf("nothing deleted is not an error: %v", err)
	}
	if strings.Join(fs.cmds, "\n") != "conntrack -D -f ipv6 --orig-src fd00:10:244:1::5 --reply-dst fc00::c8:1" {
		t.Fatalf("only the same family: %v", fs.cmds)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }
