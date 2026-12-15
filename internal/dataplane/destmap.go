// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

// Destination resolution: which egress (if any) NATs a packet to destination
// D from a pod that is selected by a set of EgressNATs. See docs/destinations.md.
//
// FlattenDestinations is a pure function. It turns the per-egress prefix lists
// into one sorted list of disjoint address ranges with a verdict (the winning
// egress), which the renderer emits as an nft interval verdict map.

import (
	"cmp"
	"math/bits"
	"net/netip"
	"slices"
)

// DestEgress is one EgressNAT taking part in the resolution for a pod group.
type DestEgress struct {
	Name         string
	Destinations []netip.Prefix // same family as the resolution
	Bypass       []netip.Prefix
	// Active is false when the egress cannot NAT on this node right now (no
	// active port block). It still takes part in the resolution (a more
	// specific destination of an inactive egress must not leak to a less
	// specific egress); its ranges get the action of Policy instead of NAT.
	Active bool
	// Policy applies to the ranges this egress wins while it is not Active:
	// Allow (no verdict, the packet falls through to the CNI), Drop or Hold.
	Policy UnavailablePolicy
}

// DestAction is what happens to packets to a DestRange.
type DestAction uint8

const (
	// ActNAT: SNAT with the egress IP from the node's active blocks.
	ActNAT DestAction = iota
	// ActDrop: the winning egress has no active block and policy Drop.
	ActDrop
	// ActHold: the winning egress has no active block and policy Hold.
	ActHold
)

func (a DestAction) String() string {
	switch a {
	case ActDrop:
		return "drop"
	case ActHold:
		return "hold"
	}
	return "nat"
}

// DestRange is an inclusive address range whose traffic is decided by Egress
// with Action.
type DestRange struct {
	Lo, Hi netip.Addr
	Egress string
	Action DestAction
}

type u128 struct{ hi, lo uint64 }

func (a u128) cmp(b u128) int {
	if c := cmp.Compare(a.hi, b.hi); c != 0 {
		return c
	}
	return cmp.Compare(a.lo, b.lo)
}

func (a u128) add1() u128 {
	lo, carry := bits.Add64(a.lo, 1, 0)
	hi, _ := bits.Add64(a.hi, 0, carry)
	return u128{hi, lo}
}

func (a u128) sub1() u128 {
	lo, borrow := bits.Sub64(a.lo, 1, 0)
	hi, _ := bits.Sub64(a.hi, 0, borrow)
	return u128{hi, lo}
}

func toU128(a netip.Addr) u128 {
	if a.Is4() {
		b := a.As4()
		return u128{0, uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])}
	}
	b := a.As16()
	var u u128
	for i := 0; i < 8; i++ {
		u.hi = u.hi<<8 | uint64(b[i])
		u.lo = u.lo<<8 | uint64(b[8+i])
	}
	return u
}

func fromU128(fam int, u u128) netip.Addr {
	if fam == 4 {
		return netip.AddrFrom4([4]byte{byte(u.lo >> 24), byte(u.lo >> 16), byte(u.lo >> 8), byte(u.lo)})
	}
	var b [16]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(u.hi >> (8 * (7 - i)))
		b[8+i] = byte(u.lo >> (8 * (7 - i)))
	}
	return netip.AddrFrom16(b)
}

func maxU128(fam int) u128 {
	if fam == 4 {
		return u128{0, 0xffffffff}
	}
	return u128{^uint64(0), ^uint64(0)}
}

// prefixBounds returns the first and last address of p.
func prefixBounds(p netip.Prefix) (lo, hi u128) {
	p = p.Masked()
	lo = toU128(p.Addr())
	hi = lo
	host := p.Addr().BitLen() - p.Bits()
	if host >= 64 {
		hi.lo = ^uint64(0)
		if h := host - 64; h > 0 {
			hi.hi |= ^uint64(0) >> (64 - h)
		}
	} else if host > 0 {
		hi.lo |= ^uint64(0) >> (64 - host)
	}
	return lo, hi
}

// resolveDest is the specification of the resolution for one address:
//  1. hard exclusions win;
//  2. per egress, the longest prefix over destinations and bypass entries
//     decides (a destination wins an identical prefix in both lists): a
//     destination makes the egress a candidate, a bypass entry or no match
//     rules it out;
//  3. the longest matched destination prefix wins, ties go to the smallest
//     egress name.
//
// It returns "" for "no verdict by us" (excluded, no candidate, or the
// winner is inactive with policy Allow) and otherwise the winner and the
// action: ActNAT for an active winner, else its policy.
func resolveDest(a netip.Addr, excluded []netip.Prefix, egs []DestEgress) (string, DestAction) {
	w := resolveWinner(a, excluded, egs)
	if w < 0 {
		return "", ActNAT
	}
	e := egs[w]
	if e.Active {
		return e.Name, ActNAT
	}
	switch e.Policy {
	case UnavailableDrop:
		return e.Name, ActDrop
	case UnavailableHold:
		return e.Name, ActHold
	}
	return "", ActNAT
}

// resolveWinner returns the index of the winning egress for a, regardless of
// whether it is active, or -1.
func resolveWinner(a netip.Addr, excluded []netip.Prefix, egs []DestEgress) int {
	for _, p := range excluded {
		if p.Contains(a) {
			return -1
		}
	}
	best, winner := -1, -1
	for i, e := range egs {
		dstBits, bypBits := -1, -1
		for _, p := range e.Destinations {
			if p.Contains(a) && p.Bits() > dstBits {
				dstBits = p.Bits()
			}
		}
		for _, p := range e.Bypass {
			if p.Contains(a) && p.Bits() > bypBits {
				bypBits = p.Bits()
			}
		}
		if dstBits < 0 || bypBits > dstBits { // no destination, or a more specific bypass
			continue
		}
		if winner < 0 || dstBits > best || (dstBits == best && e.Name < egs[winner].Name) {
			best, winner = dstBits, i
		}
	}
	return winner
}

// FlattenDestinations resolves every address of family fam (4 or 6) and
// returns the result as sorted, disjoint ranges with equal-verdict neighbours
// merged. Addresses with no verdict (excluded, no candidate, or winner not
// Active with policy Allow) are not covered. All prefixes must be of family fam.
func FlattenDestinations(fam int, excluded []netip.Prefix, egs []DestEgress) []DestRange {
	// Every prefix boundary starts a new elementary segment; inside one the
	// result cannot change, so one lookup per segment is enough.
	cuts := []u128{{}}
	max := maxU128(fam)
	addPrefix := func(p netip.Prefix) {
		lo, hi := prefixBounds(p)
		cuts = append(cuts, lo)
		if hi.cmp(max) != 0 {
			cuts = append(cuts, hi.add1())
		}
	}
	for _, p := range excluded {
		addPrefix(p)
	}
	for _, e := range egs {
		for _, p := range e.Destinations {
			addPrefix(p)
		}
		for _, p := range e.Bypass {
			addPrefix(p)
		}
	}
	slices.SortFunc(cuts, u128.cmp)
	cuts = slices.CompactFunc(cuts, func(a, b u128) bool { return a.cmp(b) == 0 })

	var out []DestRange
	for i, lo := range cuts {
		hi := max
		if i+1 < len(cuts) {
			hi = cuts[i+1].sub1()
		}
		v, act := resolveDest(fromU128(fam, lo), excluded, egs)
		if v == "" {
			continue
		}
		if n := len(out); n > 0 && out[n-1].Egress == v && out[n-1].Action == act && toU128(out[n-1].Hi).add1().cmp(lo) == 0 {
			out[n-1].Hi = fromU128(fam, hi)
			continue
		}
		out = append(out, DestRange{Lo: fromU128(fam, lo), Hi: fromU128(fam, hi), Egress: v, Action: act})
	}
	return out
}
