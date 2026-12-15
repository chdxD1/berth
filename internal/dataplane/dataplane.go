// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package dataplane defines the interface between the node agent's control
// logic and the packet-processing implementation (nftables / iproute2 on
// Linux). The types in this file are the stable contract for implementers.
package dataplane

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
)

// PortRange is an inclusive range of ports / ICMP echo ids.
type PortRange struct{ Start, End uint16 }

// RemoteBlock is a block owned by another node; the gateway steers return
// traffic for it to NodeSID over SRv6.
type RemoteBlock struct {
	Range    PortRange
	NodeName string
	NodeSID  netip.Addr // SRv6 SID of the owning node
	NodeAddr netip.Addr // owning node's IPv6 InternalIP
}

// UnavailablePolicy is what happens to traffic of a selected pod to a
// destination this egress wins while the egress has no active block on this
// node. The zero value is Allow (fall through to the CNI).
type UnavailablePolicy string

const (
	UnavailableAllow UnavailablePolicy = ""
	UnavailableDrop  UnavailablePolicy = "Drop"
	UnavailableHold  UnavailablePolicy = "Hold"
)

// FamilyState is the desired state for one egress IP family.
type FamilyState struct {
	Family         int          // 4 or 6
	EgressIP       netip.Addr   // the shared egress address
	LocalPodIPs    []netip.Addr // selected pods on this node (this family)
	ActiveBlocks   []PortRange  // owned, used for new connections
	DrainingBlocks []PortRange  // owned, no new connections, replies still accepted
	IsGateway      bool         // this node steers return traffic for EgressIP (and, unless ServiceMode, attracts it)
	// ServiceMode (with IsGateway): steer without attracting the address
	// (announce mode Service: a load-balancer implementation announces it).
	// Every packet to EgressIP is dispatched: remote blocks are steered, own
	// blocks go to local conntrack, everything else is dropped and counted.
	ServiceMode   bool
	RemoteBlocks  []RemoteBlock  // blocks owned by other nodes (needed when IsGateway)
	ExcludedCIDRs []netip.Prefix // hard exclusion: destinations never NATed (same family as EgressIP)
	Destinations  []netip.Prefix // destinations this egress NATs (same family as EgressIP)
	BypassCIDRs   []netip.Prefix // routed normally unless a more specific destination covers them
	OnUnavailable UnavailablePolicy
}

// EgressState is the desired state of one EgressNAT object.
type EgressState struct {
	Name     string
	Families []FamilyState
}

// State is the full desired dataplane state of one node.
type State struct {
	NodeName string
	LocalSID netip.Addr // this node's SRv6 SID
	Egresses []EgressState
}

// Dataplane programs the packet path. Implementations must be safe for
// sequential use by one agent goroutine.
type Dataplane interface {
	// Apply idempotently synchronizes the dataplane to s (full state, not a diff).
	Apply(ctx context.Context, s State) error
	// Usage returns the number of live NAT mappings (conntrack entries) that use
	// a source port / echo id inside r for the given egress IP.
	Usage(ctx context.Context, egressIP netip.Addr, r PortRange) (int, error)
	// Cleanup removes everything this agent programmed. It is never called
	// automatically on shutdown; it exists for explicit teardown.
	Cleanup(ctx context.Context) error
}

func cmpRange(a, b PortRange) int {
	if c := cmp.Compare(a.Start, b.Start); c != 0 {
		return c
	}
	return cmp.Compare(a.End, b.End)
}

func cmpPrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

// Normalize returns a deep copy of s with every slice sorted and nil/empty
// slices unified (nil), so that equal inputs produce equal States.
func Normalize(s State) State {
	out := State{NodeName: s.NodeName, LocalSID: s.LocalSID}
	for _, e := range s.Egresses {
		ne := EgressState{Name: e.Name}
		for _, f := range e.Families {
			nf := FamilyState{Family: f.Family, EgressIP: f.EgressIP, IsGateway: f.IsGateway, ServiceMode: f.ServiceMode, OnUnavailable: f.OnUnavailable}
			nf.LocalPodIPs = sortedCopy(f.LocalPodIPs, netip.Addr.Compare)
			nf.ActiveBlocks = sortedCopy(f.ActiveBlocks, cmpRange)
			nf.DrainingBlocks = sortedCopy(f.DrainingBlocks, cmpRange)
			nf.ExcludedCIDRs = sortedCopy(f.ExcludedCIDRs, cmpPrefix)
			nf.Destinations = sortedCopy(f.Destinations, cmpPrefix)
			nf.BypassCIDRs = sortedCopy(f.BypassCIDRs, cmpPrefix)
			nf.RemoteBlocks = sortedCopy(f.RemoteBlocks, func(a, b RemoteBlock) int {
				if c := cmpRange(a.Range, b.Range); c != 0 {
					return c
				}
				return cmp.Compare(a.NodeName, b.NodeName)
			})
			ne.Families = append(ne.Families, nf)
		}
		slices.SortFunc(ne.Families, func(a, b FamilyState) int { return cmp.Compare(a.Family, b.Family) })
		out.Egresses = append(out.Egresses, ne)
	}
	slices.SortFunc(out.Egresses, func(a, b EgressState) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func sortedCopy[T any](in []T, c func(a, b T) int) []T {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.SortFunc(out, c)
	return out
}

// Resolution is the verdict of the destination resolution for one packet.
type Resolution struct {
	Egress   string     // winning egress ("" = not ours: excluded, bypassed, not selected)
	EgressIP netip.Addr // its egress IP of the packet's family
	Action   DestAction // what the dataplane does with it now
	Policy   UnavailablePolicy
	Active   bool // the egress has an active block on this node
}

// Resolve applies the destination resolution (docs/destinations.md) to a
// packet from local pod src to dst against state s, exactly as the rendered
// ruleset does. It is used for held packets and conntrack hygiene.
func Resolve(s State, src, dst netip.Addr) Resolution {
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return Resolution{}
	}
	fam := famOf(src)
	var excluded []netip.Prefix
	var egs []DestEgress
	type info struct {
		eip    netip.Addr
		policy UnavailablePolicy
	}
	byName := map[string]info{}
	for _, e := range s.Egresses {
		for _, f := range e.Families {
			if f.Family != fam || !slices.Contains(f.LocalPodIPs, src) {
				continue
			}
			egs = append(egs, DestEgress{Name: e.Name, Destinations: f.Destinations, Bypass: f.BypassCIDRs,
				Active: len(f.ActiveBlocks) > 0, Policy: f.OnUnavailable})
			excluded = append(excluded, f.ExcludedCIDRs...)
			byName[e.Name] = info{f.EgressIP, f.OnUnavailable}
		}
	}
	w := resolveWinner(dst, excluded, egs)
	if w < 0 {
		return Resolution{}
	}
	name, act := resolveDest(dst, excluded, egs)
	r := Resolution{Egress: egs[w].Name, EgressIP: byName[egs[w].Name].eip, Policy: byName[egs[w].Name].policy, Active: egs[w].Active}
	if name == "" {
		r.Action = ActNAT // inactive + Allow: no verdict; Action is meaningless
		return r
	}
	r.Action = act
	return r
}

// Equal reports whether two states are semantically equal (after Normalize).
func Equal(a, b State) bool { return reflect.DeepEqual(Normalize(a), Normalize(b)) }

// New constructs a Dataplane by name: "fake" (logging, in-memory no-op), "noop"
// (alias of fake) or "linux".
func New(kind string) (Dataplane, error) {
	switch kind {
	case "fake", "noop":
		return NewNoop(), nil
	case "linux":
		return NewLinux()
	default:
		return nil, fmt.Errorf("unknown dataplane %q (want fake|linux)", kind)
	}
}
