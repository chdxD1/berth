// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

// Desired content of the tcx divert maps (--bpf-divert, internal/divert),
// computed from State by the same pure functions the nftables renderer uses
// (podGroups, FlattenDestinations, hard exclusions, bypass, onUnavailable).
// Nothing in this file touches the system.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Divert action bits (the BPF program's ACT_* values).
const (
	// DivertTranslate: the pod's egresses translate the destination (SNAT
	// rule) or guard it (onUnavailable Drop/Hold): the packet must go
	// through the host stack.
	DivertTranslate uint32 = 0x1
	// DivertFailClosed: a packet of the pod to this destination must never
	// leave untranslated (the winning egress has onUnavailable Drop or Hold):
	// the program drops it if it comes back from the stack without SNAT.
	DivertFailClosed uint32 = 0x2
)

// DivertPrefix is one destination prefix of a group with its action bits.
type DivertPrefix struct {
	Prefix netip.Prefix
	Action uint32
}

// DivertGroup is one pod group of the divert maps: the local pods (one
// family) selected by exactly the same set of egresses, and the destination
// prefixes their packets are diverted for. Addresses not covered by
// Prefixes are not diverted.
type DivertGroup struct {
	// Key identifies the group across syncs: family and the sorted egress
	// names ("4:a,b"). The loader maps it to a stable numeric id.
	Key      string
	Family   int
	Pods     []netip.Addr
	Prefixes []DivertPrefix // disjoint, sorted
}

// DivertModel is the desired content of the divert maps.
type DivertModel struct {
	Groups []DivertGroup
}

// divertKey is a group's Key.
func divertKey(fam int, names []string) string {
	n := slices.Clone(names)
	slices.Sort(n)
	return fmt.Sprintf("%d:%s", fam, strings.Join(n, ","))
}

// RenderDivert computes the divert maps of s (normalized). It mirrors the
// nftables table: a range is diverted exactly when the table has a verdict
// for it (SNAT map or guard map of the group), and marked fail-closed when
// the winning egress has onUnavailable Drop or Hold.
func RenderDivert(s State) DivertModel {
	var m DivertModel
	for _, fam := range []int{4, 6} {
		for _, g := range podGroups(s, fam) {
			type ival struct {
				lo, hi u128
				act    uint32
			}
			var iv []ival
			for _, r := range FlattenDestinations(fam, g.excluded, g.egs) {
				// FlattenDestinations only returns ranges with a verdict: NAT
				// (active winner) or Drop/Hold (inactive winner)
				act := DivertTranslate
				if p := g.policy[r.Egress]; p == UnavailableDrop || p == UnavailableHold {
					act |= DivertFailClosed
				}
				lo, hi := toU128(r.Lo), toU128(r.Hi)
				if n := len(iv); n > 0 && iv[n-1].act == act && iv[n-1].hi.add1().cmp(lo) == 0 {
					iv[n-1].hi = hi
					continue
				}
				iv = append(iv, ival{lo, hi, act})
			}
			if len(iv) == 0 {
				continue
			}
			dg := DivertGroup{Key: divertKey(fam, g.names), Family: fam, Pods: slices.Clone(g.pods)}
			for _, x := range iv {
				for _, p := range RangeToPrefixes(fromU128(fam, x.lo), fromU128(fam, x.hi)) {
					dg.Prefixes = append(dg.Prefixes, DivertPrefix{Prefix: p, Action: x.act})
				}
			}
			m.Groups = append(m.Groups, dg)
		}
	}
	return m
}

// RangeToPrefixes splits the inclusive address range [lo, hi] (same family,
// lo <= hi) into the minimal list of CIDR prefixes, in address order.
func RangeToPrefixes(lo, hi netip.Addr) []netip.Prefix {
	fam := famOf(lo)
	bitsLen := lo.BitLen()
	a, b := toU128(lo), toU128(hi)
	var out []netip.Prefix
	for a.cmp(b) <= 0 {
		// largest aligned block starting at a that ends at or before b
		host := 0
		for host < bitsLen {
			n := host + 1
			if !alignedU128(a, n) {
				break
			}
			if a.addOnes(n).cmp(b) > 0 {
				break
			}
			host = n
		}
		out = append(out, netip.PrefixFrom(fromU128(fam, a), bitsLen-host))
		end := a.addOnes(host)
		if end.cmp(maxU128(fam)) == 0 {
			break
		}
		a = end.add1()
	}
	return out
}

// alignedU128 reports whether the low n bits of a are zero.
func alignedU128(a u128, n int) bool {
	switch {
	case n == 0:
		return true
	case n < 64:
		return a.lo&(1<<n-1) == 0
	case n == 64:
		return a.lo == 0
	default:
		return a.lo == 0 && a.hi&(1<<(n-64)-1) == 0
	}
}

// addOnes returns a with its low n bits set (a must be aligned to n bits).
func (a u128) addOnes(n int) u128 {
	switch {
	case n == 0:
		return a
	case n < 64:
		a.lo |= 1<<n - 1
	case n == 64:
		a.lo = ^uint64(0)
	default:
		a.lo = ^uint64(0)
		if n == 128 {
			a.hi = ^uint64(0)
		} else {
			a.hi |= 1<<(n-64) - 1
		}
	}
	return a
}

// DivertVerdict is what the divert program decides for a packet from src to
// dst by the rules of m (longest prefix of src's group), for tests and logs.
func (m DivertModel) DivertVerdict(src, dst netip.Addr) (divert, failClosed bool) {
	src, dst = src.Unmap(), dst.Unmap()
	for _, g := range m.Groups {
		if g.Family != famOf(src) || !slices.Contains(g.Pods, src) || famOf(dst) != g.Family {
			continue
		}
		best := -1
		var act uint32
		for _, p := range g.Prefixes {
			if p.Prefix.Contains(dst) && p.Prefix.Bits() > best {
				best, act = p.Prefix.Bits(), p.Action
			}
		}
		return act&DivertTranslate != 0, act&DivertTranslate != 0 && act&DivertFailClosed != 0
	}
	return false, false
}

// ResolveDivert is the specification of the divert decision for a packet of
// local pod src to dst, derived from Resolve: divert when the nftables table
// has a verdict for it (the winning egress is active, or inactive with
// onUnavailable Drop/Hold), fail-closed when the winner's policy is Drop or
// Hold.
func ResolveDivert(s State, src, dst netip.Addr) (divert, failClosed bool) {
	r := Resolve(s, src, dst)
	if r.Egress == "" {
		return false, false
	}
	fc := r.Policy == UnavailableDrop || r.Policy == UnavailableHold
	return r.Active || fc, fc
}
