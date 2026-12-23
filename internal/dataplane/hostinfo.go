// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"net/netip"
)

// Current is the agent-owned kernel state found on the host.
type Current struct {
	Routes  []Route // Family/Table/Dst identify a route; the next hop is informational
	Rules   []Rule
	Proxies []Proxy
	Neighs  []Neigh
}

// Netlink is the rtnetlink access of the Linux dataplane: reading the host's
// devices and the agent-owned routes, rules and neighbour entries, and
// executing plan operations. The real implementation talks rtnetlink directly
// (netlink_linux.go); tests use a fake.
type Netlink interface {
	// Links returns every network device with its addresses.
	Links(ctx context.Context) ([]LinkFact, error)
	// DefaultDev returns the device of the first default route of family fam
	// in the main table ("" if none has a device).
	DefaultDev(ctx context.Context, fam int) (string, error)
	// Owned returns the routes (all tables), rules, proxy neighbour entries
	// and permanent neighbour entries of family fam with protocol RouteProto.
	Owned(ctx context.Context, fam int) (Current, error)
	// Do executes one operation.
	Do(ctx context.Context, op Op) error
	// IsNotFound reports whether err means the object of a delete does not
	// exist (any more).
	IsNotFound(err error) bool
	// LocalRuleLast makes sure that the "lookup local" rules of priority pref
	// and family fam come after every rule of protocol RouteProto with the
	// same priority: if one precedes them, a copy of the local rule is added
	// behind them and the first one deleted (so a local rule exists at every
	// moment). It reports whether it moved the rule.
	LocalRuleLast(ctx context.Context, fam, pref int) (bool, error)
}

// ctFilter selects conntrack entries of one family by original source and/or
// reply destination (zero values match anything).
type ctFilter struct {
	Family   int // 4 or 6
	OrigSrc  netip.Addr
	ReplyDst netip.Addr
}

func (f ctFilter) match(fl *ctFlow) bool {
	return fl.Family == f.Family &&
		(!f.OrigSrc.IsValid() || fl.OrigSrc == f.OrigSrc) &&
		(!f.ReplyDst.IsValid() || fl.ReplyDst == f.ReplyDst)
}

// ctFlow is one conntrack entry (the parts the agent looks at).
type ctFlow struct {
	Family             int   // 4 or 6
	Proto              uint8 // IP protocol number
	OrigSrc, OrigDst   netip.Addr
	ReplySrc, ReplyDst netip.Addr
	// ReplyPort is the reply destination port (tcp/udp/sctp) or the ICMP /
	// ICMPv6 echo id of the reply tuple: for a SNATed flow, the translated
	// source port / echo id. HasPort is false for other protocols.
	ReplyPort uint16
	HasPort   bool
	// ref identifies the kernel entry for Delete (implementation specific).
	ref ctRef
}

// ctDumpStats describes one dump: entries received from the kernel, entries
// that matched the filter, and whether the kernel filtered the dump.
type ctDumpStats struct {
	Received, Matched int
	Kernel            bool
}

// Conntrack is the conntrack table access of the Linux dataplane. The real
// implementation talks ctnetlink directly (ctnetlink_linux.go).
type Conntrack interface {
	// Dump calls fn for every entry matching f. The kernel filters the dump
	// where that was verified to work (CTA_FILTER, Linux >= 5.8, see
	// ctnetlink_linux.go); every entry is checked against f again before fn,
	// so the result never depends on the kernel filter. fl is only valid
	// during the call; keep a copy made with fl.detach() to Delete it later.
	Dump(ctx context.Context, f ctFilter, fn func(fl *ctFlow)) (ctDumpStats, error)
	// Delete deletes the given entries and returns how many existed.
	Delete(ctx context.Context, flows []ctFlow) (int, error)
}
