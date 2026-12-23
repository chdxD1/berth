// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

// Pure diffing: Desired vs. what exists -> ordered kernel operations.

import (
	"fmt"
	"strconv"
	"strings"
)

// OpKind is the kind of one kernel change.
type OpKind uint8

// Kernel changes, executed over rtnetlink (see Netlink).
const (
	OpLinkAdd      OpKind = iota + 1 // create Link (Name, Kind, Table)
	OpLinkDel                        // delete Link.Name
	OpLinkUp                         // set Link.MTU (when > 0) and bring Link.Name up
	OpAddrReplace                    // ensure Link.Addr on Link.Name
	OpRouteReplace                   // create or replace Route
	OpRouteDel                       // delete Route (Family, Table, Dst)
	OpRuleAdd                        // add Rule
	OpRuleDel                        // delete Rule
	OpProxyAdd                       // add the proxy neighbour entry Proxy
	OpProxyDel                       // delete the proxy neighbour entry Proxy
	OpNeighReplace                   // create or replace the permanent neighbour entry Neigh
	OpNeighDel                       // delete the neighbour entry Neigh
)

// Op is one kernel change. Every object it creates carries RouteProto (routes,
// rules, neighbour entries) or a LinkPrefix name (devices).
type Op struct {
	Kind  OpKind
	Link  Link
	Route Route
	Rule  Rule
	Proxy Proxy
	Neigh Neigh
}

// String renders the iproute2 command equivalent to the operation (for logs,
// error messages and tests; nothing is executed).
func (o Op) String() string {
	proto := strconv.Itoa(RouteProto)
	var c []string
	switch o.Kind {
	case OpLinkAdd:
		c = []string{"ip", "link", "add", o.Link.Name}
		if o.Link.MAC != "" {
			c = append(c, "address", o.Link.MAC)
		}
		c = append(c, "type", o.Link.Kind)
		if o.Link.Kind == "vxlan" {
			c = append(c, "external", "dstport", strconv.Itoa(o.Link.Port), "nolearning", "addrgenmode", "none")
		}
	case OpLinkDel:
		c = []string{"ip", "link", "del", o.Link.Name}
	case OpLinkUp:
		c = []string{"ip", "link", "set", o.Link.Name}
		if o.Link.MTU > 0 {
			c = append(c, "mtu", strconv.Itoa(o.Link.MTU))
		}
		c = append(c, "up")
	case OpAddrReplace:
		c = []string{"ip", "addr", "replace", o.Link.Addr, "dev", o.Link.Name, "scope", "host"}
	case OpRouteReplace:
		c = []string{"ip", famFlag(o.Route.Family), "route", "replace"}
		if o.Route.Throw {
			c = append(c, "throw")
		}
		c = append(append(c, o.Route.Dst.String()), o.Route.Spec()...)
		c = append(c, "table", strconv.Itoa(o.Route.Table), "proto", proto)
	case OpRouteDel:
		c = []string{"ip", famFlag(o.Route.Family), "route", "del", o.Route.Dst.String(), "table", strconv.Itoa(o.Route.Table), "proto", proto}
	case OpRuleAdd, OpRuleDel:
		verb := "add"
		if o.Kind == OpRuleDel {
			verb = "del"
		}
		c = append(append([]string{"ip", famFlag(o.Rule.Family), "rule", verb}, ruleSel(o.Rule)...), "protocol", proto)
	case OpProxyAdd:
		c = []string{"ip", famFlag(famOf(o.Proxy.Addr)), "neigh", "add", "proxy", o.Proxy.Addr.String(), "dev", o.Proxy.Dev, "protocol", proto}
	case OpProxyDel:
		c = []string{"ip", famFlag(famOf(o.Proxy.Addr)), "neigh", "del", "proxy", o.Proxy.Addr.String(), "dev", o.Proxy.Dev}
	case OpNeighReplace:
		c = []string{"ip", famFlag(famOf(o.Neigh.Addr)), "neigh", "replace", o.Neigh.Addr.String(), "lladdr", o.Neigh.MAC, "dev", o.Neigh.Dev, "nud", "permanent", "protocol", proto}
	case OpNeighDel:
		c = []string{"ip", famFlag(famOf(o.Neigh.Addr)), "neigh", "del", o.Neigh.Addr.String(), "dev", o.Neigh.Dev}
	default:
		return fmt.Sprintf("op(%d)", o.Kind)
	}
	return strings.Join(c, " ")
}

// Plan is the ordered set of changes for one Apply.
type Plan struct {
	Links   []Op    // create / fix agent devices (before sysctls: per-device keys need the device)
	Adds    []Op    // neighbour entries (missing or changed), routes (replace), missing rules and proxy entries
	Deletes []Op    // stale proxies, rules, routes, neighbour entries, then devices
	Added   []Proxy // proxy entries newly created (to be announced)
}

func famFlag(f int) string { return "-" + strconv.Itoa(f) }

// MakePlan diffs the desired state against the existing links and agent-owned
// objects. Desired routes are always "replace"d (idempotent, never disruptive);
// neighbour entries are "replace"d when missing or different, and all of
// those on a device this plan creates; rules and proxy entries are added only
// when missing; agent-owned objects that are not desired are deleted.
func MakePlan(d Desired, links []LinkFact, cur Current) Plan {
	var p Plan
	have := map[string]LinkFact{}
	for _, l := range links {
		have[l.Name] = l
	}
	want, created := map[string]bool{}, map[string]bool{}
	for _, l := range d.Links {
		want[l.Name] = true
		ex, ok := have[l.Name]
		if ok && (ex.Kind != l.Kind || (l.Kind == "vxlan" && (ex.Port != l.Port || ex.MAC != l.MAC))) {
			p.Links = append(p.Links, Op{Kind: OpLinkDel, Link: Link{Name: l.Name}})
			ok = false
		}
		if !ok {
			p.Links = append(p.Links, Op{Kind: OpLinkAdd, Link: Link{Name: l.Name, Kind: l.Kind, Port: l.Port, MAC: l.MAC}})
			ex = LinkFact{}
			created[l.Name] = true
		}
		if !ex.Up || (l.MTU > 0 && ex.MTU != l.MTU) {
			p.Links = append(p.Links, Op{Kind: OpLinkUp, Link: Link{Name: l.Name, MTU: l.MTU}})
		}
		if l.Addr != "" {
			found := false
			for _, a := range ex.Addrs {
				if a.String() == l.Addr {
					found = true
				}
			}
			if !found {
				p.Links = append(p.Links, Op{Kind: OpAddrReplace, Link: Link{Name: l.Name, Addr: l.Addr}})
			}
		}
	}

	haveNeighs := map[string]string{}
	for _, n := range cur.Neighs {
		haveNeighs[n.Key()] = n.MAC
	}
	wantNeighs := map[string]bool{}
	for _, n := range d.Neighs {
		wantNeighs[n.Key()] = true
		if haveNeighs[n.Key()] != n.MAC || created[n.Dev] {
			p.Adds = append(p.Adds, Op{Kind: OpNeighReplace, Neigh: n})
		}
	}
	wantRoutes := map[string]bool{}
	for _, r := range d.Routes {
		wantRoutes[r.Key()] = true
		p.Adds = append(p.Adds, Op{Kind: OpRouteReplace, Route: r})
	}
	haveRules := map[string]bool{}
	for _, r := range cur.Rules {
		haveRules[r.Key()] = true
	}
	wantRules := map[string]bool{}
	for _, r := range d.Rules {
		wantRules[r.Key()] = true
		if !haveRules[r.Key()] {
			p.Adds = append(p.Adds, Op{Kind: OpRuleAdd, Rule: r})
		}
	}
	haveProxies := map[string]bool{}
	for _, x := range cur.Proxies {
		haveProxies[x.Key()] = true
	}
	wantProxies := map[string]bool{}
	for _, x := range d.Proxies {
		wantProxies[x.Key()] = true
		if !haveProxies[x.Key()] {
			p.Adds = append(p.Adds, Op{Kind: OpProxyAdd, Proxy: x})
			p.Added = append(p.Added, x)
		}
	}

	for _, x := range cur.Proxies {
		if !wantProxies[x.Key()] {
			p.Deletes = append(p.Deletes, Op{Kind: OpProxyDel, Proxy: x})
		}
	}
	for _, r := range cur.Rules {
		if !wantRules[r.Key()] {
			p.Deletes = append(p.Deletes, Op{Kind: OpRuleDel, Rule: r})
		}
	}
	for _, r := range cur.Routes {
		if !wantRoutes[r.Key()] {
			p.Deletes = append(p.Deletes, Op{Kind: OpRouteDel, Route: Route{Family: r.Family, Table: r.Table, Dst: r.Dst}})
		}
	}
	for _, n := range cur.Neighs {
		if !wantNeighs[n.Key()] {
			p.Deletes = append(p.Deletes, Op{Kind: OpNeighDel, Neigh: n})
		}
	}
	for _, l := range links {
		if strings.HasPrefix(l.Name, LinkPrefix) && !want[l.Name] {
			p.Deletes = append(p.Deletes, Op{Kind: OpLinkDel, Link: Link{Name: l.Name}})
		}
	}
	return p
}

func ruleSel(r Rule) []string {
	s := []string{"pref", strconv.Itoa(r.Pref)}
	if r.IIF != "" {
		s = append(s, "iif", r.IIF)
	}
	if r.MarkMask != 0 {
		s = append(s, "fwmark", fmt.Sprintf("%#x/%#x", r.Mark, r.MarkMask))
	}
	return append(s, "lookup", strconv.Itoa(r.Table))
}

// CleanupPlan deletes every agent-owned object found.
func CleanupPlan(links []LinkFact, cur Current) Plan {
	return MakePlan(Desired{}, links, cur)
}
