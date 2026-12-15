// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"net/netip"
	"sort"
	"time"
)

// BlockInfo is the pure view of one owned block used by Decide.
type BlockInfo struct {
	Start         int
	Draining      bool
	DrainingSince time.Time // meaningful only when Draining
	Usage         int       // live mappings in this block
}

// DecideInput is the input of the per-(egress,family) block decision.
type DecideInput struct {
	HasLocalPods bool
	Blocks       []BlockInfo
	BlockSize    int
	// UsageKnown is false when the dataplane could not report usage; in that
	// case only the minimal "at least one block" growth is allowed and nothing is
	// drained or deleted.
	UsageKnown      bool
	Now             time.Time
	GrowThreshold   float64
	ShrinkThreshold float64
	DrainGrace      time.Duration
}

// Decision lists the actions to take; Start values identify blocks.
// At most one growth step (Claim or Undrain) is ever produced.
type Decision struct {
	Claim   bool  // claim one new block
	Undrain int   // start of a Draining block to turn Active again (-1 = none)
	Drain   []int // Active blocks to mark Draining
	Delete  []int // Draining blocks to release
}

// Decide implements the dynamic-claiming policy. It is pure.
func Decide(in DecideInput) Decision {
	d := Decision{Undrain: -1}
	var active, draining []BlockInfo
	for _, b := range in.Blocks {
		if b.Draining {
			draining = append(draining, b)
		} else {
			active = append(active, b)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Start < active[j].Start })
	sort.Slice(draining, func(i, j int) bool { return draining[i].Start < draining[j].Start })

	// Release drained blocks that are idle and past the grace period.
	if in.UsageKnown {
		for _, b := range draining {
			if b.Usage == 0 && !b.DrainingSince.IsZero() && in.Now.Sub(b.DrainingSince) >= in.DrainGrace {
				d.Delete = append(d.Delete, b.Start)
			}
		}
	}

	if !in.HasLocalPods {
		// Nothing can create new connections: drain everything; release follows
		// once the blocks are idle and the grace period elapsed.
		for _, b := range active {
			d.Drain = append(d.Drain, b.Start)
		}
		return d
	}

	grow := false
	switch {
	case len(active) == 0:
		grow = true
	case in.UsageKnown:
		used := 0
		for _, b := range active {
			used += b.Usage
		}
		grow = float64(used) >= in.GrowThreshold*float64(len(active)*in.BlockSize)
	}
	if grow {
		// Prefer reviving the busiest draining block over claiming a new one
		// (skip blocks that are about to be deleted).
		best := -1
		bestUsage := -1
		del := map[int]bool{}
		for _, s := range d.Delete {
			del[s] = true
		}
		for _, b := range draining {
			if !del[b.Start] && b.Usage > bestUsage {
				best, bestUsage = b.Start, b.Usage
			}
		}
		if best >= 0 {
			d.Undrain = best
		} else {
			d.Claim = true
		}
		return d
	}

	if in.UsageKnown && len(active) >= 2 {
		least := active[0]
		total := 0
		for _, b := range active {
			total += b.Usage
			if b.Usage < least.Usage {
				least = b
			}
		}
		others := total - least.Usage
		if float64(others) < in.ShrinkThreshold*float64((len(active)-1)*in.BlockSize) {
			d.Drain = append(d.Drain, least.Start)
		}
	}
	return d
}

// SIDFor derives a node's SRv6 SID: the network bits of prefix combined with
// the low 64 bits of the node's IPv6 address. The prefix must be IPv6 and at
// most /64 long.
func SIDFor(prefix netip.Prefix, nodeIP netip.Addr) (netip.Addr, bool) {
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Bits() > 64 || !nodeIP.Is6() || nodeIP.Is4In6() {
		return netip.Addr{}, false
	}
	p := prefix.Masked().Addr().As16()
	n := nodeIP.As16()
	copy(p[8:], n[8:])
	return netip.AddrFrom16(p), true
}
