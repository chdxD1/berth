// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"sigs.k8s.io/controller-runtime/pkg/log"
)

// ctRef identifies a kernel conntrack entry: the raw CTA_TUPLE_ORIG, CTA_ID
// and CTA_ZONE attributes of the dump message, sent back verbatim to delete
// exactly that entry (any protocol, any zone).
type ctRef struct{ orig, id, zone []byte }

// detach returns a copy of fl that does not reference the receive buffer.
func (fl *ctFlow) detach() ctFlow {
	c := *fl
	c.ref = ctRef{orig: slices.Clone(fl.ref.orig), id: slices.Clone(fl.ref.id), zone: slices.Clone(fl.ref.zone)}
	return c
}

// countedProto reports whether the source NAT rules translate proto (tcp,
// udp, sctp, icmp, icmpv6), i.e. whether its entries occupy block ports.
func countedProto(p uint8) bool {
	switch p {
	case 6, 17, 132, 1, 58:
		return true
	}
	return false
}

// usagePorts collects the reply ports / echo ids of the live entries whose
// reply destination is eip (the translated source ports of flows SNATed to
// eip), sorted.
func usagePorts(ctx context.Context, ct Conntrack, eip netip.Addr, once *[2]sync.Once) ([]uint16, error) {
	var ports []uint16
	st, err := ct.Dump(ctx, ctFilter{Family: famOf(eip), ReplyDst: eip}, func(fl *ctFlow) {
		if fl.HasPort && countedProto(fl.Proto) {
			ports = append(ports, fl.ReplyPort)
		}
	})
	if err != nil {
		return nil, err
	}
	if once != nil {
		once[famOf(eip)/6].Do(func() {
			mode := "kernel (CTA_FILTER)"
			if !st.Kernel {
				mode = "userspace (no working kernel-side filter for this family)"
			}
			log.FromContext(ctx).WithName("dataplane").Info("conntrack usage sampling", "family", fmt.Sprintf("IPv%d", famOf(eip)),
				"filter", mode, "received", st.Received, "matched", st.Matched)
		})
	}
	slices.Sort(ports)
	return ports, nil
}

// countPorts counts the entries of sorted ports inside r.
func countPorts(ports []uint16, r PortRange) int {
	lo, _ := slices.BinarySearch(ports, r.Start)
	hi := lo
	for hi < len(ports) && ports[hi] <= r.End {
		hi++
	}
	return hi - lo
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
	// FlushStale deletes the flows NATed to eip for which stale(original
	// source, original destination) is true (the destination was removed
	// from the egress, or the pod is not selected any more: such flows must
	// not go on using the egress IP).
	FlushStale(ctx context.Context, eip netip.Addr, stale func(src, dst netip.Addr) bool) (int, error)
}

// CounterReader is implemented by dataplanes with named packet counters.
type CounterReader interface {
	Counters(ctx context.Context) (map[string]uint64, error)
}

// FlushLeaked implements ConntrackCleaner. It returns the number of entries
// deleted.
func (l *Linux) FlushLeaked(ctx context.Context, pod netip.Addr, shouldNAT func(netip.Addr) bool, ours func(netip.Addr) bool) (int, error) {
	pod = pod.Unmap()
	var victims []ctFlow
	_, err := l.CT.Dump(ctx, ctFilter{Family: famOf(pod), OrigSrc: pod}, func(fl *ctFlow) {
		if !fl.ReplyDst.IsValid() || ours(fl.ReplyDst) || !shouldNAT(fl.OrigDst) {
			return
		}
		victims = append(victims, fl.detach())
	})
	if err != nil {
		return 0, err
	}
	n, err := l.CT.Delete(ctx, victims)
	if n > 0 {
		l.mu.Lock()
		l.ctCache = nil
		l.mu.Unlock()
	}
	return n, err
}

// FlushEgress implements ConntrackCleaner. It returns the number of entries
// deleted.
func (l *Linux) FlushEgress(ctx context.Context, pod netip.Addr, eips []netip.Addr) (int, error) {
	pod = pod.Unmap()
	var victims []ctFlow
	for _, eip := range eips {
		eip = eip.Unmap()
		if eip.Is4() != pod.Is4() {
			continue
		}
		if _, err := l.CT.Dump(ctx, ctFilter{Family: famOf(pod), OrigSrc: pod, ReplyDst: eip}, func(fl *ctFlow) {
			victims = append(victims, fl.detach())
		}); err != nil {
			return 0, err
		}
	}
	n, err := l.CT.Delete(ctx, victims)
	l.mu.Lock()
	l.ctCache = nil
	l.mu.Unlock()
	return n, err
}

// FlushStale implements ConntrackCleaner. It returns the number of entries
// deleted.
func (l *Linux) FlushStale(ctx context.Context, eip netip.Addr, stale func(src, dst netip.Addr) bool) (int, error) {
	eip = eip.Unmap()
	var victims []ctFlow
	_, err := l.CT.Dump(ctx, ctFilter{Family: famOf(eip), ReplyDst: eip}, func(fl *ctFlow) {
		// OrigSrc == eip: a flow the address' holder originated, not a NATed one
		if !fl.OrigSrc.IsValid() || !fl.OrigDst.IsValid() || fl.OrigSrc == eip || !stale(fl.OrigSrc, fl.OrigDst) {
			return
		}
		victims = append(victims, fl.detach())
	})
	if err != nil {
		return 0, err
	}
	n, err := l.CT.Delete(ctx, victims)
	if n > 0 {
		l.mu.Lock()
		l.ctCache = nil
		l.mu.Unlock()
	}
	return n, err
}
