// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build linux

package dataplane

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func TestParseCTEntry(t *testing.T) {
	var w nlBuf
	for _, e := range []ctEntrySpec{
		{proto: 6, src: a("10.244.1.2"), dst: a("192.0.2.1"), replyDst: a("172.18.200.1"), sport: 40000, dport: 443, replyPort: 1030, zone: 7},
		{proto: 1, src: a("10.244.1.2"), dst: a("192.0.2.1"), replyDst: a("172.18.200.1"), dport: 18681, replyPort: 1050},
		{proto: 58, src: a("fd00::2"), dst: a("2001:db8::1"), replyDst: a("fc00::c8:1"), dport: 7, replyPort: 2050},
	} {
		msg := encodeCTNew(&w, 1, e, 0)
		var fl ctFlow
		if !parseCTEntry(msg[unix.NLMSG_HDRLEN:], &fl) {
			t.Fatalf("%+v: not parsed", e)
		}
		if fl.Proto != e.proto || fl.OrigSrc != e.src || fl.OrigDst != e.dst || fl.ReplySrc != e.dst || fl.ReplyDst != e.replyDst ||
			!fl.HasPort || fl.ReplyPort != e.replyPort || (fl.Family == 6) != e.src.Is6() || (e.zone != 0) != (fl.ref.zone != nil) || fl.ref.orig == nil {
			t.Fatalf("%+v parsed as %+v", e, fl)
		}
	}
}

func TestBuildDumpRequest(t *testing.T) {
	var w nlBuf
	b := buildDumpRequest(&w, 9, ctFilter{Family: 6, OrigSrc: a("fd00::5"), ReplyDst: a("fc00::c8:1")})
	if int(ne.Uint32(b)) != len(b) || ne.Uint16(b[4:]) != nfnlSubsysCTNetlink<<8|ctMsgGet || b[16] != unix.AF_INET6 {
		t.Fatalf("header % x", b[:20])
	}
	var seen []uint16
	var oflags, rflags uint32
	for typ, val, _, rest, ok := nlaNext(b[20:]); ok; typ, val, _, rest, ok = nlaNext(rest) {
		seen = append(seen, typ)
		switch typ {
		case ctaTupleOrig:
			src, _, _, _, _ := parseCTTuple(val)
			if src != a("fd00::5") {
				t.Fatalf("orig src %v", src)
			}
		case ctaTupleReply:
			_, dst, _, _, _ := parseCTTuple(val)
			if dst != a("fc00::c8:1") {
				t.Fatalf("reply dst %v", dst)
			}
		case ctaFilter:
			for t2, v, _, r, ok := nlaNext(val); ok; t2, v, _, r, ok = nlaNext(r) {
				switch t2 {
				case ctaFilterOrigFlags:
					oflags = ne.Uint32(v)
				case ctaFilterReplyFlags:
					rflags = ne.Uint32(v)
				}
			}
		}
	}
	if fmt.Sprint(seen) != "[1 2 25]" || oflags != ctaFilterFlagIPSrc || rflags != ctaFilterFlagIPDst {
		t.Fatalf("attrs %v flags %#x %#x", seen, oflags, rflags)
	}
	// family only: no filter attributes
	if b := buildDumpRequest(&w, 9, ctFilter{Family: 4}); len(b) != 20 || b[16] != unix.AF_INET {
		t.Fatalf("% x", b)
	}
}

func TestDecodeRoute(t *testing.T) {
	msg := func(fam uint8, dstLen uint8, table uint8, proto uint8, attrs ...*nl.RtAttr) []byte {
		m := nl.RtMsg{RtMsg: unix.RtMsg{Family: fam, Dst_len: dstLen, Table: table, Protocol: proto, Type: unix.RTN_UNICAST}}
		b := m.Serialize()
		for _, a := range attrs {
			b = append(b, a.Serialize()...)
		}
		return b
	}
	u32 := func(v uint32) []byte { return ne.AppendUint32(nil, v) }
	// a throw route (IPv6: the kernel dumps it with the loopback device)
	m := nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET6, Dst_len: 128, Table: unix.RT_TABLE_UNSPEC, Protocol: RouteProto, Type: unix.RTN_THROW}}
	r, ok := decodeRoute(6, append(append(append(m.Serialize(), nl.NewRtAttr(unix.RTA_DST, a("fc00::3").AsSlice()).Serialize()...),
		nl.NewRtAttr(unix.RTA_TABLE, u32(21460)).Serialize()...), nl.NewRtAttr(unix.RTA_OIF, u32(1)).Serialize()...))
	if !ok || r.Key() != "6/21460/fc00::3/128" || !r.Throw || r.Protocol != RouteProto {
		t.Fatalf("throw %+v", r)
	}
	// ip encap as the kernel dumps it (id, dst, src, ttl, tos, flags), default
	// route (no RTA_DST) in a table >= 256, on-link gateway
	id := []byte{0, 0, 0, 0, 0, 0, 0, TunnelVNI}
	ip4 := nl.NewRtAttr(unix.RTA_ENCAP, nil)
	ip4.AddRtAttr(lwtunnelIPID, id)
	ip4.AddRtAttr(lwtunnelIPDst, a("172.18.0.3").AsSlice())
	ip4.AddRtAttr(3, make([]byte, 4))
	ip4.AddRtAttr(lwtunnelIPTTL, []byte{64})
	ip4.AddRtAttr(5, []byte{0})
	ip4.AddRtAttr(6, []byte{0, 0})
	r, ok = decodeRoute(4, msg(unix.AF_INET, 0, unix.RT_TABLE_UNSPEC, RouteProto, nl.NewRtAttr(unix.RTA_TABLE, u32(21460)),
		nl.NewRtAttr(unix.RTA_ENCAP_TYPE, ne.AppendUint16(nil, nl.LWTUNNEL_ENCAP_IP)), ip4,
		nl.NewRtAttr(unix.RTA_GATEWAY, a("169.254.0.212").AsSlice()), nl.NewRtAttr(unix.RTA_OIF, u32(5))))
	if !ok || r.Key() != "4/21460/0.0.0.0/0" || r.EncapDst != a("172.18.0.3") || r.EncapTTL != 64 || r.EncapID != TunnelVNI ||
		r.Via != a("169.254.0.212") || r.OIF != 5 || r.Throw {
		t.Fatalf("ip encap %+v", r)
	}
	// ip6 encap (id, dst, src, hoplimit, tc, flags)
	ip6 := nl.NewRtAttr(unix.RTA_ENCAP, nil)
	ip6.AddRtAttr(nl.LWTUNNEL_IP6_ID, id)
	ip6.AddRtAttr(nl.LWTUNNEL_IP6_DST, a("fc00::3").AsSlice())
	ip6.AddRtAttr(nl.LWTUNNEL_IP6_SRC, make([]byte, 16))
	ip6.AddRtAttr(nl.LWTUNNEL_IP6_HOPLIMIT, []byte{64})
	ip6.AddRtAttr(nl.LWTUNNEL_IP6_TC, []byte{0})
	ip6.AddRtAttr(nl.LWTUNNEL_IP6_FLAGS, []byte{0, 1})
	r, ok = decodeRoute(6, msg(unix.AF_INET6, 0, unix.RT_TABLE_UNSPEC, RouteProto, nl.NewRtAttr(unix.RTA_TABLE, u32(21460)),
		nl.NewRtAttr(unix.RTA_ENCAP_TYPE, ne.AppendUint16(nil, nl.LWTUNNEL_ENCAP_IP6)), ip6))
	if !ok || r.Key() != "6/21460/::/0" || r.EncapDst != a("fc00::3") || r.EncapTTL != 64 || r.EncapID != TunnelVNI {
		t.Fatalf("ip6 encap %+v", r)
	}
	if _, ok := decodeRoute(4, msg(unix.AF_INET6, 0, 254, 0)); ok {
		t.Fatal("wrong family must be skipped")
	}
	for _, dst := range []string{"172.18.0.3", "fc00::3"} {
		want := tunnelEncap{Dst: a(dst), ID: TunnelVNI, TTL: 64}
		enc, _ := want.Encode()
		back := tunnelEncap{Dst: a(dst)} // the encap type selects the attribute set
		if err := back.Decode(enc); err != nil || back != want {
			t.Fatalf("tunnel encap round trip %+v %v", back, err)
		}
	}
}

// ctInsert inserts entries over ctnetlink.
func ctInsert(t testing.TB, es []ctEntrySpec) {
	t.Helper()
	fd, err := ctSocket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20)
	if err := ctCreate(fd, es); err != nil {
		t.Fatal(err)
	}
}

func ctFlush(t testing.TB) {
	fd, err := ctSocket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var w nlBuf
	w.start(nfnlSubsysCTNetlink<<8|ctMsgDelete, unix.NLM_F_REQUEST|unix.NLM_F_ACK, 1, unix.AF_UNSPEC)
	if err := transact(fd, w.finish(), 1, make([]byte, nlRecvBuf), false, func([]byte) {}); err != nil {
		t.Fatal(err)
	}
}

func needNetns(t testing.TB) {
	if os.Getenv("BERTH_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set BERTH_NETNS_TEST=1 and run as root in a scratch netns")
	}
}

func ourEntries(eip netip.Addr, pod netip.Addr, world netip.Addr, n int, firstPort uint16) []ctEntrySpec {
	var es []ctEntrySpec
	protos := []uint8{6, 17, 132, 1}
	if eip.Is6() {
		protos[3] = 58
	}
	for i := 0; i < n; i++ {
		p := protos[i%4]
		dport := uint16(9000)
		if p == 1 || p == 58 {
			dport = uint16(30000 + i) // the echo id of the pod
		}
		es = append(es, ctEntrySpec{proto: p, src: pod, dst: world, replyDst: eip, sport: uint16(30000 + i), dport: dport, replyPort: firstPort + uint16(i)})
	}
	return es
}

// TestConntrackNetns checks usage counts and deletions against the real
// conntrack table (entries inserted over ctnetlink).
func TestConntrackNetns(t *testing.T) {
	needNetns(t)
	ctFlush(t)
	defer ctFlush(t)
	pod4, pod6, pod4b := a("10.244.1.2"), a("fd00:10:244:1::2"), a("10.244.1.3")
	w4, w6 := a("172.18.250.10"), a("fc00::250:10")
	var es []ctEntrySpec
	es = append(es, ourEntries(eip4, pod4, w4, 40, 1024)...)                             // 1024..1063: block 1024-1087
	es = append(es, ourEntries(eip4, pod4b, w4, 10, 4100)...)                            // 4100..4109: block 4096-4159
	es = append(es, ourEntries(eip6, pod6, w6, 12, 2048)...)                             // 2048..2059
	es = append(es, ourEntries(a("172.18.200.9"), pod4, a("172.18.250.11"), 8, 1024)...) // another egress IP
	// the same reply port on our egress IP in another zone counts too (the old
	// `conntrack -L` listed all zones)
	es = append(es, ctEntrySpec{proto: 17, src: pod4b, dst: w4, replyDst: eip4, sport: 1, dport: 53, replyPort: 1070, zone: 5})
	// unrelated: un-NATed, masqueraded, in-cluster
	for i := 0; i < 50; i++ {
		es = append(es, ctEntrySpec{proto: 6, src: pod4, dst: a("10.96.0.1"), replyDst: pod4, sport: uint16(40000 + i), dport: 443, replyPort: uint16(40000 + i)})
		es = append(es, ctEntrySpec{proto: 17, src: pod4, dst: w4, replyDst: a("172.18.0.4"), sport: uint16(41000 + i), dport: 9103, replyPort: uint16(1024 + i)})
	}
	ctInsert(t, es)

	l, err := NewLinuxWithOptions(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, tc := range []struct {
		ip   netip.Addr
		r    PortRange
		want int
	}{{eip4, PortRange{1024, 1087}, 41}, {eip4, PortRange{4096, 4159}, 10}, {eip4, PortRange{1088, 1151}, 0}, {eip6, PortRange{2048, 2111}, 12},
		{a("172.18.200.9"), PortRange{1024, 1087}, 8}} {
		n, err := l.Usage(ctx, tc.ip, tc.r)
		if err != nil || n != tc.want {
			t.Errorf("usage %s %v = %d, %v; want %d", tc.ip, tc.r, n, err, tc.want)
		}
	}
	// the kernel filter, where used, returns only matching entries; with or
	// without it the result is the same
	nf := l.CT.(*ctNetlink)
	for _, f := range []ctFilter{{Family: 4, ReplyDst: eip4}, {Family: 6, ReplyDst: eip6}} {
		want := map[int]int{4: 51, 6: 12}[f.Family]
		st, err := l.CT.Dump(ctx, f, func(*ctFlow) {})
		if err != nil || st.Matched != want || (st.Kernel && st.Received != st.Matched) {
			t.Errorf("dump %+v: %+v %v", f, st, err)
		}
		nf.noKernelFilter = true
		st2, err := l.CT.Dump(ctx, f, func(*ctFlow) {})
		nf.noKernelFilter = false
		if err != nil || st2.Matched != want || st2.Kernel {
			t.Errorf("userspace filter %+v: %+v %v", f, st2, err)
		}
		t.Logf("dump reply-dst %s: %+v (userspace filter: %+v)", f.ReplyDst, st, st2)
	}
	t.Logf("kernel filter verified: IPv4 %v, IPv6 %v (probe error: %v)", nf.kernelFilter[0], nf.kernelFilter[1], nf.probeErr)

	// FlushEgress: pod4b's flows NATed to eip4 (10 + the zone 5 one) are deleted, nothing else
	n, err := l.FlushEgress(ctx, pod4b, []netip.Addr{eip4, eip6})
	if err != nil || n != 11 {
		t.Fatalf("FlushEgress n=%d %v", n, err)
	}
	if u, _ := l.Usage(ctx, eip4, PortRange{4096, 4159}); u != 0 {
		t.Fatalf("usage after FlushEgress %d", u)
	}
	if u, _ := l.Usage(ctx, eip4, PortRange{1024, 1087}); u != 40 {
		t.Fatalf("usage of other pods changed: %d", u)
	}
	// FlushLeaked: pod4's flows to world not NATed to one of ours (the 50
	// masqueraded ones and the 8 on the other egress IP, which is not ours
	// here) are deleted; in-cluster and NATed flows stay
	ours := func(x netip.Addr) bool { return x == eip4 || x == eip6 }
	shouldNAT := func(d netip.Addr) bool { return !netip.MustParsePrefix("10.0.0.0/8").Contains(d) }
	n, err = l.FlushLeaked(ctx, pod4, shouldNAT, ours)
	if err != nil || n != 58 {
		t.Fatalf("FlushLeaked n=%d %v", n, err)
	}
	left := 0
	if _, err := l.CT.Dump(ctx, ctFilter{Family: 4, OrigSrc: pod4}, func(fl *ctFlow) {
		left++
		if fl.ReplyDst != eip4 && fl.ReplyDst != pod4 {
			t.Errorf("left behind: %+v", *fl)
		}
	}); err != nil || left != 90 {
		t.Fatalf("left %d (want 40 NATed + 50 in-cluster) %v", left, err)
	}
	// deleting entries that are gone is not an error and not counted
	var gone []ctFlow
	_, _ = l.CT.Dump(ctx, ctFilter{Family: 6, OrigSrc: pod6}, func(fl *ctFlow) { gone = append(gone, fl.detach()) })
	if n, err := l.CT.Delete(ctx, gone); n != 12 || err != nil {
		t.Fatalf("delete n=%d %v", n, err)
	}
	if n, err := l.CT.Delete(ctx, gone); n != 0 || err != nil {
		t.Fatalf("second delete n=%d %v", n, err)
	}
}

// oldParseConntrack is the text parser the agent used with `conntrack -L`
// before ctnetlink (kept here for the comparison benchmark only).
func oldParseConntrack(out string) []ctFlow {
	var res []ctFlow
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	counted := map[string]bool{"tcp": true, "udp": true, "sctp": true, "icmp": true, "icmpv6": true}
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !counted[f[0]] {
			continue
		}
		srcSeen := 0
		var e ctFlow
		ok := false
		for _, tok := range f[1:] {
			k, v, found := strings.Cut(tok, "=")
			if !found {
				continue
			}
			if k == "src" {
				srcSeen++
				continue
			}
			if srcSeen != 2 {
				continue
			}
			switch k {
			case "dst":
				if x, err := netip.ParseAddr(v); err == nil {
					e.ReplyDst = x.Unmap()
				}
			case "dport", "id":
				if n, err := strconv.ParseUint(v, 10, 16); err == nil {
					e.ReplyPort = uint16(n)
					ok = true
				}
			}
		}
		if ok && e.ReplyDst.IsValid() {
			res = append(res, e)
		}
	}
	return res
}

type cost struct {
	wall, user, sys time.Duration
	allocs, bytes   uint64
}

func (c cost) String() string {
	return fmt.Sprintf("wall %8.1f ms  cpu %8.1f ms (user %7.1f, sys %7.1f)  go allocs %8d (%6.1f MiB)",
		ms(c.wall), ms(c.user+c.sys), ms(c.user), ms(c.sys), c.allocs, float64(c.bytes)/(1<<20))
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func rusageSelf() (time.Duration, time.Duration) {
	var ru unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano()), time.Duration(ru.Stime.Nano())
}

// measure runs f reps times and returns the mean cost per run (CPU time of
// this process plus the children f reports).
func measure(reps int, f func() (child cost)) cost {
	runtime.GC()
	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	u0, s0 := rusageSelf()
	t0 := time.Now()
	var ch cost
	for i := 0; i < reps; i++ {
		c := f()
		ch.user += c.user
		ch.sys += c.sys
	}
	wall := time.Since(t0)
	u1, s1 := rusageSelf()
	runtime.ReadMemStats(&ms1)
	d := time.Duration(reps)
	return cost{wall: wall / d, user: (u1 - u0 + ch.user) / d, sys: (s1 - s0 + ch.sys) / d,
		allocs: (ms1.Mallocs - ms0.Mallocs) / uint64(reps), bytes: (ms1.TotalAlloc - ms0.TotalAlloc) / uint64(reps)}
}

// TestConntrackLargeTable compares the usage sample of one egress IP on a
// large conntrack table: the old `conntrack -L -f ipv4 --reply-dst EIP` exec +
// text parsing, and the ctnetlink dump with and without the kernel-side
// filter. Run as root in a scratch netns, with nf_conntrack_max raised:
//
//	sudo sysctl -w net.netfilter.nf_conntrack_max=262144
//	sudo BERTH_NETNS_TEST=1 BERTH_CT_BENCH=200000 [BERTH_CONNTRACK_BIN=/path/conntrack] \
//	  ip netns exec bertht ./dataplane.test -test.run ConntrackLargeTable -test.v
func TestConntrackLargeTable(t *testing.T) {
	needNetns(t)
	total, _ := strconv.Atoi(os.Getenv("BERTH_CT_BENCH"))
	if total <= 0 {
		t.Skip("set BERTH_CT_BENCH=<unrelated entries>")
	}
	ctFlush(t)
	defer ctFlush(t)
	var es []ctEntrySpec
	for i := 0; i < total; i++ {
		src := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		switch i % 3 {
		case 0: // in-cluster / un-NATed
			es = append(es, ctEntrySpec{proto: 6, src: src, dst: a("10.96.0.1"), replyDst: src, sport: uint16(1024 + i%60000), dport: 443, replyPort: uint16(1024 + i%60000)})
		case 1: // masqueraded to the node IP
			srv := netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + i/60000)})
			es = append(es, ctEntrySpec{proto: 17, src: src, dst: srv, replyDst: a("172.18.0.4"), sport: 5353, dport: 53, replyPort: uint16(1024 + i%60000)})
		default: // to another egress IP
			srv := netip.AddrFrom4([4]byte{198, 51, 100, byte(1 + i/60000)})
			es = append(es, ctEntrySpec{proto: 6, src: src, dst: srv, replyDst: a("172.18.200.77"), sport: 40000, dport: 443, replyPort: uint16(1024 + i%60000)})
		}
	}
	const oursN = 3000
	es = append(es, ourEntries(eip4, a("10.250.0.2"), a("172.18.250.10"), oursN, 1024)...) // 1024..4023
	t0 := time.Now()
	ctInsert(t, es)
	t.Logf("inserted %d entries in %v", len(es), time.Since(t0).Round(time.Millisecond))
	cnt, _ := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	t.Logf("nf_conntrack_count %s", strings.TrimSpace(string(cnt)))

	blocks := []PortRange{{1024, 2047}, {2048, 3071}, {3072, 4095}, {4096, 5119}}
	want := []int{1024, 1024, 952, 0}
	ctx := context.Background()
	check := func(name string, ports []uint16) {
		for i, b := range blocks {
			if n := countPorts(ports, b); n != want[i] {
				t.Errorf("%s: block %v = %d, want %d", name, b, n, want[i])
			}
		}
	}
	const reps = 10
	c := newCTNetlink().(*ctNetlink)
	var ports []uint16
	// warm up (the first dump also runs the one-off kernel filter probe)
	t0 = time.Now()
	if _, err := usagePorts(ctx, c, eip4, nil); err != nil {
		t.Fatal(err)
	}
	t.Logf("first sample incl. the kernel filter probe: %v (verified: IPv4 %v, IPv6 %v)", time.Since(t0).Round(100*time.Microsecond), c.kernelFilter[0], c.kernelFilter[1])
	newCost := measure(reps, func() cost {
		var err error
		if ports, err = usagePorts(ctx, c, eip4, nil); err != nil {
			t.Fatal(err)
		}
		return cost{}
	})
	check("ctnetlink, kernel filter", ports)
	c.noKernelFilter = true
	fbCost := measure(reps, func() cost {
		var err error
		if ports, err = usagePorts(ctx, c, eip4, nil); err != nil {
			t.Fatal(err)
		}
		return cost{}
	})
	c.noKernelFilter = false
	check("ctnetlink, userspace filter (fallback)", ports)
	t.Logf("table: %d unrelated + %d ours (eip %s); mean of %d samples of one egress IP", total, oursN, eip4, reps)
	t.Logf("new  ctnetlink, kernel filter (CTA_FILTER)   : %v", newCost)
	t.Logf("new  ctnetlink, userspace filter (fallback)  : %v", fbCost)
	bin := os.Getenv("BERTH_CONNTRACK_BIN")
	if bin == "" {
		t.Log("BERTH_CONNTRACK_BIN not set: old exec approach not measured")
		return
	}
	var outLen int
	oldCost := measure(reps, func() cost {
		cmd := exec.Command(bin, "-L", "-f", "ipv4", "--reply-dst", eip4.String())
		var errb strings.Builder
		cmd.Stderr = &errb
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %v %s", cmd, err, errb.String())
		}
		outLen = len(out)
		ports = ports[:0]
		for _, e := range oldParseConntrack(string(out)) {
			if e.ReplyDst == eip4 {
				ports = append(ports, e.ReplyPort)
			}
		}
		slices.Sort(ports)
		ru := cmd.ProcessState.SysUsage().(*syscall.Rusage)
		return cost{user: time.Duration(ru.Utime.Nano()), sys: time.Duration(ru.Stime.Nano())}
	})
	check("old conntrack -L", ports)
	t.Logf("old  exec conntrack -L --reply-dst + parse   : %v  (%d bytes of text)", oldCost, outLen)
}
