package dataplane

// Pure diffing: Desired vs. what exists -> ordered ip commands.

import (
	"fmt"
	"strconv"
	"strings"
)

// Cmd is one command line (argv; argv[0] is the binary).
type Cmd []string

func (c Cmd) String() string { return strings.Join(c, " ") }

// Plan is the ordered set of changes for one Apply.
type Plan struct {
	Links   []Cmd   // create / fix agent devices (before sysctls: per-device keys need the device)
	Adds    []Cmd   // routes (replace), missing rules and proxy entries
	Deletes []Cmd   // stale proxies, rules, routes, then devices
	Added   []Proxy // proxy entries newly created (to be announced)
}

func famFlag(f int) string { return "-" + strconv.Itoa(f) }

// MakePlan diffs the desired state against the existing links and agent-owned
// objects. Desired routes are always "replace"d (idempotent, never disruptive);
// rules and proxy entries are added only when missing; agent-owned objects that
// are not desired are deleted.
func MakePlan(d Desired, links []LinkFact, cur Current) Plan {
	var p Plan
	have := map[string]LinkFact{}
	for _, l := range links {
		have[l.Name] = l
	}
	want := map[string]bool{}
	for _, l := range d.Links {
		want[l.Name] = true
		ex, ok := have[l.Name]
		if ok && (ex.Kind != l.Kind || (l.Kind == "vrf" && ex.Table != l.Table)) {
			p.Links = append(p.Links, Cmd{"ip", "link", "del", l.Name})
			ok = false
		}
		if !ok {
			add := Cmd{"ip", "link", "add", l.Name, "type", l.Kind}
			switch l.Kind {
			case "vrf":
				add = append(add, "table", strconv.Itoa(l.Table))
			case "ip6tnl":
				add = append(add, "mode", "any", "external")
			}
			p.Links = append(p.Links, add)
			ex = LinkFact{}
		}
		if !ex.Up || (l.MTU > 0 && ex.MTU != l.MTU) {
			set := Cmd{"ip", "link", "set", l.Name}
			if l.MTU > 0 {
				set = append(set, "mtu", strconv.Itoa(l.MTU))
			}
			p.Links = append(p.Links, append(set, "up"))
		}
		if l.Addr != "" {
			found := false
			for _, a := range ex.Addrs {
				if a.String() == l.Addr {
					found = true
				}
			}
			if !found {
				p.Links = append(p.Links, Cmd{"ip", "addr", "replace", l.Addr, "dev", l.Name})
			}
		}
	}

	proto := strconv.Itoa(RouteProto)
	wantRoutes := map[string]bool{}
	for _, r := range d.Routes {
		wantRoutes[r.Key()] = true
		c := Cmd{"ip", famFlag(r.Family), "route", "replace", r.Dst.String()}
		c = append(c, r.Spec...)
		c = append(c, "table", strconv.Itoa(r.Table), "proto", proto)
		p.Adds = append(p.Adds, c)
	}
	haveRules := map[string]bool{}
	for _, r := range cur.Rules {
		haveRules[r.Key()] = true
	}
	wantRules := map[string]bool{}
	for _, r := range d.Rules {
		wantRules[r.Key()] = true
		if !haveRules[r.Key()] {
			p.Adds = append(p.Adds, append(append(Cmd{"ip", famFlag(r.Family), "rule", "add"}, ruleSel(r)...), "protocol", proto))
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
			p.Adds = append(p.Adds, Cmd{"ip", famFlag(famOf(x.Addr)), "neigh", "add", "proxy", x.Addr.String(), "dev", x.Dev, "protocol", proto})
			p.Added = append(p.Added, x)
		}
	}

	for _, x := range cur.Proxies {
		if !wantProxies[x.Key()] {
			p.Deletes = append(p.Deletes, Cmd{"ip", famFlag(famOf(x.Addr)), "neigh", "del", "proxy", x.Addr.String(), "dev", x.Dev})
		}
	}
	for _, r := range cur.Rules {
		if !wantRules[r.Key()] {
			p.Deletes = append(p.Deletes, append(append(Cmd{"ip", famFlag(r.Family), "rule", "del"}, ruleSel(r)...), "protocol", proto))
		}
	}
	for _, r := range cur.Routes {
		if !wantRoutes[r.Key()] {
			p.Deletes = append(p.Deletes, Cmd{"ip", famFlag(r.Family), "route", "del", r.Dst.String(), "table", strconv.Itoa(r.Table), "proto", proto})
		}
	}
	for _, l := range links {
		if strings.HasPrefix(l.Name, LinkPrefix) && !want[l.Name] {
			p.Deletes = append(p.Deletes, Cmd{"ip", "link", "del", l.Name})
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
