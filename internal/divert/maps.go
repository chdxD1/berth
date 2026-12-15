// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package divert is the tcx divert of the berth agent (--bpf-divert): a BPF
// program at the head of the uplinks' tcx egress chain that sends packets
// of selected pods to translated destinations through the host stack (and
// so through berth's nftables SNAT and guard), for CNIs whose eBPF datapath
// bypasses netfilter (Cilium eBPF host routing, netkit). See
// docs/cilium-ebpf.md and bpf/divert.c.
//
// This file holds the pure part: the BPF map entries computed from a
// dataplane.DivertModel, and the stable pod group ids.
package divert

import (
	"crypto/sha256"
	"net/netip"
	"sort"

	"github.com/chdxD1/berth/internal/dataplane"
)

// DefaultMark is the skb mark of diverted packets (first pass). It is clear
// of berth's steering mask (0xff), kube-proxy (0x4000/0x8000) and Cilium's
// magic marks (0x0f00).
const DefaultMark uint32 = 0x5be40000

// Statistics indices of the program's per-CPU stats map (ST_* in divert.c).
const (
	stDivert4 = iota
	stDivert6
	stReturn
	stLeakDrop
	stNoHelper
	stNotTranslated
	stMax
)

// lpm4 / lpm6 are the keys of the dst4 / dst6 maps (struct lpm4 / lpm6).
type lpm4 struct {
	Prefixlen uint32 // 32 (group) + destination prefix length
	Group     uint32
	Addr      [4]byte
}

type lpm6 struct {
	Prefixlen uint32
	Group     uint32
	Addr      [16]byte
}

// cfgValue is struct cfg.
type cfgValue struct {
	HelperIfindex uint32
	Mark          uint32
	HelperMAC     [6]byte
	Pad           [2]byte
	ReturnMark    uint32
}

// groupHash is the key of the groups map: sha256 of a DivertGroup.Key.
type groupHash [32]byte

func hashKey(k string) groupHash { return sha256.Sum256([]byte(k)) }

// assignIDs gives every group key a numeric id: the id it already has in
// existing, else the smallest id >= 1 that is neither in existing nor given
// to another key in this call. An id is therefore never reused while map
// entries of its previous group may still exist (stale ids are removed from
// the groups map only after their entries are gone).
func assignIDs(keys []groupHash, existing map[groupHash]uint32) map[groupHash]uint32 {
	out := make(map[groupHash]uint32, len(keys))
	used := map[uint32]bool{}
	for _, id := range existing {
		used[id] = true
	}
	var fresh []groupHash
	for _, k := range keys {
		if id, ok := existing[k]; ok {
			out[k] = id
		} else {
			fresh = append(fresh, k)
		}
	}
	sort.Slice(fresh, func(i, j int) bool { return string(fresh[i][:]) < string(fresh[j][:]) })
	next := uint32(1)
	for _, k := range fresh {
		if _, ok := out[k]; ok {
			continue // duplicate key
		}
		for used[next] {
			next++
		}
		out[k] = next
		used[next] = true
	}
	return out
}

// entries is the full content of the pod and destination maps.
type entries struct {
	pods4 map[[4]byte]uint32
	pods6 map[[16]byte]uint32
	dst4  map[lpm4]uint32
	dst6  map[lpm6]uint32
}

func newEntries() entries {
	return entries{pods4: map[[4]byte]uint32{}, pods6: map[[16]byte]uint32{}, dst4: map[lpm4]uint32{}, dst6: map[lpm6]uint32{}}
}

// groupKeys returns the hashes of the model's group keys.
func groupKeys(m dataplane.DivertModel) []groupHash {
	out := make([]groupHash, 0, len(m.Groups))
	for _, g := range m.Groups {
		out = append(out, hashKey(g.Key))
	}
	return out
}

// desiredEntries renders the map entries of m with the group ids ids.
func desiredEntries(m dataplane.DivertModel, ids map[groupHash]uint32) entries {
	e := newEntries()
	for _, g := range m.Groups {
		id := ids[hashKey(g.Key)]
		for _, p := range g.Pods {
			p = p.Unmap()
			if g.Family == 4 {
				e.pods4[p.As4()] = id
			} else {
				e.pods6[p.As16()] = id
			}
		}
		for _, dp := range g.Prefixes {
			pr := dp.Prefix.Masked()
			if g.Family == 4 {
				e.dst4[lpm4{Prefixlen: 32 + uint32(pr.Bits()), Group: id, Addr: pr.Addr().As4()}] = dp.Action
			} else {
				e.dst6[lpm6{Prefixlen: 32 + uint32(pr.Bits()), Group: id, Addr: pr.Addr().As16()}] = dp.Action
			}
		}
	}
	return e
}

// verdict evaluates e the way the program does on its first pass (pod
// lookup, then the longest prefix of the pod's group), for tests.
func (e entries) verdict(src, dst netip.Addr) (divert, failClosed bool) {
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return false, false
	}
	var act uint32
	best := -1
	if src.Is4() {
		g, ok := e.pods4[src.As4()]
		if !ok {
			return false, false
		}
		for k, v := range e.dst4 {
			bits := int(k.Prefixlen) - 32
			if k.Group == g && netip.PrefixFrom(netip.AddrFrom4(k.Addr), bits).Contains(dst) && bits > best {
				best, act = bits, v
			}
		}
	} else {
		g, ok := e.pods6[src.As16()]
		if !ok {
			return false, false
		}
		for k, v := range e.dst6 {
			bits := int(k.Prefixlen) - 32
			if k.Group == g && netip.PrefixFrom(netip.AddrFrom16(k.Addr), bits).Contains(dst) && bits > best {
				best, act = bits, v
			}
		}
	}
	d := act&dataplane.DivertTranslate != 0
	return d, d && act&dataplane.DivertFailClosed != 0
}
