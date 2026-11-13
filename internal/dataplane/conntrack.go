package dataplane

import (
	"bufio"
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// ctEntry is the reply tuple of one conntrack entry: (dst, port-or-echo-id).
type ctEntry struct {
	Proto string
	Dst   netip.Addr
	Port  uint16
}

// countedProtos are the protocols the source NAT rules translate.
var countedProtos = map[string]bool{"tcp": true, "udp": true, "sctp": true, "icmp": true, "icmpv6": true}

// ParseConntrack parses `conntrack -L` text output and returns the reply
// tuple of every tcp/udp/sctp/icmp(v6) entry. The reply tuple is the second
// set of src=/dst= keys; its dport (or id for ICMP) is the translated source
// port / echo id of a SNATed flow.
func ParseConntrack(out string) []ctEntry {
	var res []ctEntry
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !countedProtos[f[0]] {
			continue
		}
		srcSeen := 0
		var e ctEntry
		e.Proto = f[0]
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
				if a, err := netip.ParseAddr(v); err == nil {
					e.Dst = a.Unmap()
				}
			case "dport", "id":
				if n, err := strconv.ParseUint(v, 10, 16); err == nil {
					e.Port = uint16(n)
					ok = true
				}
			}
		}
		if ok && e.Dst.IsValid() {
			res = append(res, e)
		}
	}
	return res
}

// countUsage counts entries whose reply destination is ip with a port / id in r.
func countUsage(entries []ctEntry, ip netip.Addr, r PortRange) int {
	n := 0
	for _, e := range entries {
		if e.Dst == ip && e.Port >= r.Start && e.Port <= r.End {
			n++
		}
	}
	return n
}

// ctTuple is the original and reply direction of one conntrack entry.
type ctTuple struct {
	Proto              string
	OrigSrc, OrigDst   netip.Addr
	ReplySrc, ReplyDst netip.Addr
}

// parseCTTuples parses `conntrack -L` text output (any protocol).
func parseCTTuples(out string) []ctTuple {
	var res []ctTuple
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		t := ctTuple{Proto: f[0]}
		src, dst := 0, 0
		for _, tok := range f[1:] {
			k, v, ok := strings.Cut(tok, "=")
			if !ok || (k != "src" && k != "dst") {
				continue
			}
			a, err := netip.ParseAddr(v)
			if err != nil {
				continue
			}
			a = a.Unmap()
			if k == "src" {
				src++
				if src == 1 {
					t.OrigSrc = a
				} else if src == 2 {
					t.ReplySrc = a
				}
			} else {
				dst++
				if dst == 1 {
					t.OrigDst = a
				} else if dst == 2 {
					t.ReplyDst = a
				}
			}
		}
		if t.OrigSrc.IsValid() && t.OrigDst.IsValid() && t.ReplyDst.IsValid() {
			res = append(res, t)
		}
	}
	return res
}

// ConntrackCleaner is implemented by dataplanes that can remove conntrack
// state of pod addresses.
type ConntrackCleaner interface {
	// FlushLeaked deletes the flows of pod whose original destination should
	// be NATed by an egress (shouldNAT) but whose reply destination is none
	// of our egress IPs (ours): they left the node un-NATed (pod IP) or
	// masqueraded by the CNI before the pod's rules existed. The next packet
	// of such a flow is NEW again and gets the egress' SNAT (or its
	// onUnavailable verdict).
	FlushLeaked(ctx context.Context, pod netip.Addr, shouldNAT func(dst netip.Addr) bool, ours func(netip.Addr) bool) (int, error)
	// FlushEgress deletes the flows of pod NATed to one of eips (pod deleted:
	// a later pod with the same address must not inherit them).
	FlushEgress(ctx context.Context, pod netip.Addr, eips []netip.Addr) (int, error)
}

// CounterReader is implemented by dataplanes with named packet counters.
type CounterReader interface {
	Counters(ctx context.Context) (map[string]uint64, error)
}

func ctFamily(a netip.Addr) string {
	if a.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

// conntrack -D returns an error when nothing matched; that is fine here.
func ctNothingDeleted(err error) bool {
	return err != nil && strings.Contains(err.Error(), "0 flow entries")
}

// FlushLeaked implements ConntrackCleaner.
func (l *Linux) FlushLeaked(ctx context.Context, pod netip.Addr, shouldNAT func(netip.Addr) bool, ours func(netip.Addr) bool) (int, error) {
	out, err := l.Sys.Run(ctx, "", "conntrack", "-L", "-f", ctFamily(pod), "--orig-src", pod.String())
	if err != nil {
		return 0, err
	}
	type pair struct{ dst, reply netip.Addr }
	seen := map[pair]bool{}
	var pairs []pair
	for _, t := range parseCTTuples(out) {
		if t.OrigSrc != pod || ours(t.ReplyDst) || !shouldNAT(t.OrigDst) {
			continue
		}
		p := pair{t.OrigDst, t.ReplyDst}
		if !seen[p] {
			seen[p] = true
			pairs = append(pairs, p)
		}
	}
	n := 0
	var errs []error
	for _, p := range pairs {
		_, err := l.Sys.Run(ctx, "", "conntrack", "-D", "-f", ctFamily(pod), "--orig-src", pod.String(), "--orig-dst", p.dst.String(), "--reply-dst", p.reply.String())
		if err != nil && !ctNothingDeleted(err) {
			errs = append(errs, err)
			continue
		}
		n++
	}
	if n > 0 {
		l.mu.Lock()
		l.ctCache = nil
		l.mu.Unlock()
	}
	return n, errors.Join(errs...)
}

// FlushEgress implements ConntrackCleaner.
func (l *Linux) FlushEgress(ctx context.Context, pod netip.Addr, eips []netip.Addr) (int, error) {
	var errs []error
	n := 0
	for _, eip := range eips {
		if eip.Is4() != pod.Is4() {
			continue
		}
		_, err := l.Sys.Run(ctx, "", "conntrack", "-D", "-f", ctFamily(pod), "--orig-src", pod.String(), "--reply-dst", eip.String())
		if err != nil && !ctNothingDeleted(err) {
			errs = append(errs, err)
			continue
		}
		n++
	}
	l.mu.Lock()
	l.ctCache = nil
	l.mu.Unlock()
	return n, errors.Join(errs...)
}
