// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build linux

package dataplane

// rtnetlink access of the Linux dataplane. Devices, addresses, rules and
// route changes go through github.com/vishvananda/netlink. Hand-rolled on its
// nl package (library gaps, see hack/spike/NOTES.md "Addendum: netlink"):
//   - route dumps: only the fields the diff needs are decoded (plus the next
//     hop, for verification), so a foreign route with an attribute the
//     library cannot decode never breaks Apply;
//   - the ip / ip6 lwtunnel encaps (the library has no type for the first;
//     for the second its encoder writes a malformed SRC attribute when Src
//     is unset and its decoder fails on TC / FLAGS);
//   - neighbour entries, proxy and permanent (the library neither sets nor
//     reads NDA_PROTOCOL).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// LWTUNNEL_IP_* (not defined by the library; LWTUNNEL_IP6_* are).
const (
	lwtunnelIPID  = 1
	lwtunnelIPDst = 2
	lwtunnelIPTTL = 4
)

// tunnelCsum is TUNNEL_CSUM as LWTUNNEL_IP6_FLAGS carries it (big endian).
const tunnelCsum = 0x0001

// in6AddrGenModeNone is IN6_ADDR_GEN_MODE_NONE.
const in6AddrGenModeNone = 1

// ndaProtocol is NDA_PROTOCOL.
const ndaProtocol = 12

type rtnl struct{}

func newRTNL() Netlink { return rtnl{} }

// retryIntr retries a dump that the kernel flagged as interrupted (the
// object list changed while it was being dumped).
func retryIntr[T any](f func() (T, error)) (T, error) {
	var v T
	var err error
	for i := 0; i < 5; i++ {
		v, err = f()
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			return v, err
		}
	}
	return v, err
}

func linkKind(l netlink.Link) string {
	switch t := l.Type(); t {
	case "device":
		return "" // no IFLA_LINKINFO
	default:
		return t
	}
}

func addrFromIP(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

// Links implements Netlink.
func (rtnl) Links(context.Context) ([]LinkFact, error) {
	links, err := retryIntr(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("listing links: %w", err)
	}
	addrs, err := retryIntr(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return nil, fmt.Errorf("listing addresses: %w", err)
	}
	byIdx := map[int][]netip.Prefix{}
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		ip := addrFromIP(a.IP)
		if !ip.IsValid() {
			continue
		}
		ones, _ := a.Mask.Size()
		byIdx[a.LinkIndex] = append(byIdx[a.LinkIndex], netip.PrefixFrom(ip, ones))
	}
	out := make([]LinkFact, 0, len(links))
	for _, l := range links {
		at := l.Attrs()
		lf := LinkFact{Name: at.Name, MTU: at.MTU, Up: at.Flags&net.FlagUp != 0, Kind: linkKind(l), Addrs: byIdx[at.Index]}
		if len(at.HardwareAddr) > 0 {
			lf.MAC = at.HardwareAddr.String()
		}
		if v, ok := l.(*netlink.Vxlan); ok {
			lf.Port = v.Port
		}
		out = append(out, lf)
	}
	return out, nil
}

// kRoute is one decoded route of a dump.
type kRoute struct {
	Route
	Protocol uint8
	Type     uint8
	OIF      int
}

func nlFamily(fam int) int {
	if fam == 6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

// dumpRoutes dumps the routes of family fam (all tables) and decodes them.
func dumpRoutes(fam int) ([]kRoute, error) {
	return retryIntr(func() ([]kRoute, error) {
		req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
		req.AddData(&nl.RtMsg{RtMsg: unix.RtMsg{Family: uint8(nlFamily(fam))}})
		var out []kRoute
		err := req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(m []byte) bool {
			if r, ok := decodeRoute(fam, m); ok {
				out = append(out, r)
			}
			return true
		})
		return out, err
	})
}

// decodeRoute decodes one RTM_NEWROUTE body. Unknown attributes are ignored.
func decodeRoute(fam int, m []byte) (kRoute, bool) {
	if len(m) < unix.SizeofRtMsg {
		return kRoute{}, false
	}
	msg := nl.DeserializeRtMsg(m)
	if int(msg.Family) != nlFamily(fam) {
		return kRoute{}, false
	}
	attrs, err := nl.ParseRouteAttr(m[msg.Len():])
	if err != nil {
		return kRoute{}, false
	}
	r := kRoute{Protocol: msg.Protocol, Type: msg.Type}
	r.Family, r.Table, r.Throw = fam, int(msg.Table), msg.Type == unix.RTN_THROW
	var dst netip.Addr
	var encType uint16
	var encap []byte
	for _, a := range attrs {
		switch a.Attr.Type {
		case unix.RTA_DST:
			dst = addrFromIP(a.Value)
		case unix.RTA_TABLE:
			if len(a.Value) >= 4 {
				r.Table = int(ne.Uint32(a.Value))
			}
		case unix.RTA_OIF:
			if len(a.Value) >= 4 {
				r.OIF = int(ne.Uint32(a.Value))
			}
		case unix.RTA_GATEWAY:
			r.Via = addrFromIP(a.Value)
		case unix.RTA_ENCAP_TYPE:
			if len(a.Value) >= 2 {
				encType = ne.Uint16(a.Value)
			}
		case unix.RTA_ENCAP:
			encap = a.Value
		}
	}
	if !dst.IsValid() {
		dst = netip.IPv4Unspecified()
		if fam == 6 {
			dst = netip.IPv6Unspecified()
		}
	}
	p, err := dst.Prefix(int(msg.Dst_len))
	if err != nil {
		return kRoute{}, false
	}
	r.Dst = p
	decodeEncap(&r.Route, encType, encap)
	return r, true
}

// decodeEncap fills the lwtunnel fields of r that the agent uses.
func decodeEncap(r *Route, typ uint16, b []byte) {
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return
	}
	idAttr, dstAttr, ttlAttr := lwtunnelIPID, lwtunnelIPDst, lwtunnelIPTTL
	switch typ {
	case nl.LWTUNNEL_ENCAP_IP:
	case nl.LWTUNNEL_ENCAP_IP6:
		idAttr, dstAttr, ttlAttr = nl.LWTUNNEL_IP6_ID, nl.LWTUNNEL_IP6_DST, nl.LWTUNNEL_IP6_HOPLIMIT
	default:
		return
	}
	for _, a := range attrs {
		switch int(a.Attr.Type) {
		case idAttr:
			if len(a.Value) >= 8 {
				r.EncapID = uint32(binary.BigEndian.Uint64(a.Value))
			}
		case dstAttr:
			r.EncapDst = addrFromIP(a.Value)
		case ttlAttr:
			if len(a.Value) >= 1 {
				r.EncapTTL = a.Value[0]
			}
		}
	}
}

func linkNames() (map[int]string, error) {
	links, err := retryIntr(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("listing links: %w", err)
	}
	m := make(map[int]string, len(links))
	for _, l := range links {
		m[l.Attrs().Index] = l.Attrs().Name
	}
	return m, nil
}

// DefaultDev implements Netlink.
func (rtnl) DefaultDev(_ context.Context, fam int) (string, error) {
	rs, err := dumpRoutes(fam)
	if err != nil {
		return "", fmt.Errorf("listing routes: %w", err)
	}
	for _, r := range rs {
		if r.Table == unix.RT_TABLE_MAIN && r.Dst.Bits() == 0 && r.Type == unix.RTN_UNICAST && r.OIF > 0 {
			l, err := netlink.LinkByIndex(r.OIF)
			if err != nil {
				return "", err
			}
			return l.Attrs().Name, nil
		}
	}
	return "", nil
}

// Owned implements Netlink.
func (rtnl) Owned(_ context.Context, fam int) (Current, error) {
	var c Current
	names, err := linkNames()
	if err != nil {
		return c, err
	}
	rs, err := dumpRoutes(fam)
	if err != nil {
		return c, fmt.Errorf("listing routes: %w", err)
	}
	for _, r := range rs {
		if r.Protocol == RouteProto {
			r.Dev = names[r.OIF]
			c.Routes = append(c.Routes, r.Route)
		}
	}
	rules, err := retryIntr(func() ([]netlink.Rule, error) { return netlink.RuleList(nlFamily(fam)) })
	if err != nil {
		return c, fmt.Errorf("listing rules: %w", err)
	}
	for _, r := range rules {
		if r.Protocol != RouteProto {
			continue
		}
		ru := Rule{Family: fam, Pref: max(r.Priority, 0), IIF: r.IifName, Mark: r.Mark, Table: r.Table}
		switch {
		case r.Mask != nil:
			ru.MarkMask = *r.Mask
		case r.Mark != 0:
			ru.MarkMask = 0xffffffff
		}
		c.Rules = append(c.Rules, ru)
	}
	c.Proxies, err = dumpProxies(fam, names)
	if err != nil {
		return c, fmt.Errorf("listing proxy neighbour entries: %w", err)
	}
	c.Neighs, err = dumpNeighs(fam, names)
	if err != nil {
		return c, fmt.Errorf("listing neighbour entries: %w", err)
	}
	return c, nil
}

// dumpNeighs lists the neighbour entries of family fam with protocol
// RouteProto (proxy entries are not part of this dump).
func dumpNeighs(fam int, names map[int]string) ([]Neigh, error) {
	return retryIntr(func() ([]Neigh, error) {
		req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, unix.NLM_F_DUMP)
		req.AddData(&netlink.Ndmsg{Family: uint8(nlFamily(fam))})
		var out []Neigh
		err := req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH, func(m []byte) bool {
			if len(m) < unix.SizeofNdMsg {
				return true
			}
			idx := int(int32(ne.Uint32(m[4:8])))
			attrs, err := nl.ParseRouteAttr(m[unix.SizeofNdMsg:])
			if err != nil {
				return true
			}
			var dst netip.Addr
			var mac net.HardwareAddr
			var proto uint8
			for _, a := range attrs {
				switch a.Attr.Type {
				case unix.NDA_DST:
					dst = addrFromIP(a.Value)
				case unix.NDA_LLADDR:
					mac = net.HardwareAddr(a.Value)
				case ndaProtocol:
					if len(a.Value) >= 1 {
						proto = a.Value[0]
					}
				}
			}
			if proto == RouteProto && dst.IsValid() {
				out = append(out, Neigh{Addr: dst, MAC: mac.String(), Dev: names[idx]})
			}
			return true
		})
		return out, err
	})
}

// neighRequest sends "ip neigh replace ADDR lladdr MAC dev DEV nud permanent
// protocol P" or "ip neigh del ADDR dev DEV".
func neighRequest(x Neigh, add bool) error {
	l, err := netlink.LinkByName(x.Dev)
	if err != nil {
		return err
	}
	var req *nl.NetlinkRequest
	msg := &netlink.Ndmsg{Family: uint8(nlFamily(famOf(x.Addr))), Index: uint32(l.Attrs().Index)}
	if add {
		req = nl.NewNetlinkRequest(unix.RTM_NEWNEIGH, unix.NLM_F_CREATE|unix.NLM_F_REPLACE|unix.NLM_F_ACK)
		msg.State = unix.NUD_PERMANENT
	} else {
		req = nl.NewNetlinkRequest(unix.RTM_DELNEIGH, unix.NLM_F_ACK)
	}
	req.AddData(msg)
	req.AddData(nl.NewRtAttr(unix.NDA_DST, x.Addr.AsSlice()))
	if add {
		mac, err := net.ParseMAC(x.MAC)
		if err != nil {
			return err
		}
		req.AddData(nl.NewRtAttr(unix.NDA_LLADDR, mac))
		req.AddData(nl.NewRtAttr(ndaProtocol, []byte{RouteProto}))
	}
	_, err = req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// dumpProxies lists the proxy neighbour entries of family fam with protocol
// RouteProto.
func dumpProxies(fam int, names map[int]string) ([]Proxy, error) {
	return retryIntr(func() ([]Proxy, error) {
		req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, unix.NLM_F_DUMP)
		req.AddData(&netlink.Ndmsg{Family: uint8(nlFamily(fam)), Flags: unix.NTF_PROXY})
		var out []Proxy
		err := req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH, func(m []byte) bool {
			if len(m) < unix.SizeofNdMsg {
				return true
			}
			idx := int(int32(ne.Uint32(m[4:8])))
			flags := m[10]
			attrs, err := nl.ParseRouteAttr(m[unix.SizeofNdMsg:])
			if err != nil || flags&unix.NTF_PROXY == 0 {
				return true
			}
			var dst netip.Addr
			var proto uint8
			for _, a := range attrs {
				switch a.Attr.Type {
				case unix.NDA_DST:
					dst = addrFromIP(a.Value)
				case ndaProtocol:
					if len(a.Value) >= 1 {
						proto = a.Value[0]
					}
				}
			}
			if proto == RouteProto && dst.IsValid() {
				out = append(out, Proxy{Addr: dst, Dev: names[idx]})
			}
			return true
		})
		return out, err
	})
}

func proxyRequest(x Proxy, add bool) error {
	l, err := netlink.LinkByName(x.Dev)
	if err != nil {
		return err
	}
	var req *nl.NetlinkRequest
	msg := &netlink.Ndmsg{Family: uint8(nlFamily(famOf(x.Addr))), Index: uint32(l.Attrs().Index), Flags: unix.NTF_PROXY}
	if add {
		req = nl.NewNetlinkRequest(unix.RTM_NEWNEIGH, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
		msg.State = unix.NUD_PERMANENT
	} else {
		req = nl.NewNetlinkRequest(unix.RTM_DELNEIGH, unix.NLM_F_ACK)
	}
	req.AddData(msg)
	req.AddData(nl.NewRtAttr(unix.NDA_DST, x.Addr.AsSlice()))
	if add {
		req.AddData(nl.NewRtAttr(ndaProtocol, []byte{RouteProto}))
	}
	_, err = req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// tunnelEncap is "encap ip id ID dst Dst ttl TTL" (LWTUNNEL_ENCAP_IP) or, for
// an IPv6 Dst, "encap ip6 id ID dst Dst hoplimit TTL csum"
// (LWTUNNEL_ENCAP_IP6), encoded like iproute2 does: only the attributes
// given.
type tunnelEncap struct {
	Dst netip.Addr
	ID  uint32
	TTL uint8
}

func (e *tunnelEncap) Type() int {
	if e.Dst.Is4() {
		return nl.LWTUNNEL_ENCAP_IP
	}
	return nl.LWTUNNEL_ENCAP_IP6
}

func (e *tunnelEncap) Decode(b []byte) error {
	var r Route
	decodeEncap(&r, uint16(e.Type()), b)
	e.Dst, e.ID, e.TTL = r.EncapDst, r.EncapID, r.EncapTTL
	return nil
}

func (e *tunnelEncap) Encode() ([]byte, error) {
	if !e.Dst.IsValid() {
		return nil, fmt.Errorf("tunnel encap needs a destination")
	}
	id := binary.BigEndian.AppendUint64(nil, uint64(e.ID))
	if e.Dst.Is4() {
		b := nl.NewRtAttr(lwtunnelIPID, id).Serialize()
		b = append(b, nl.NewRtAttr(lwtunnelIPDst, e.Dst.AsSlice()).Serialize()...)
		return append(b, nl.NewRtAttr(lwtunnelIPTTL, []byte{e.TTL}).Serialize()...), nil
	}
	b := nl.NewRtAttr(nl.LWTUNNEL_IP6_ID, id).Serialize()
	b = append(b, nl.NewRtAttr(nl.LWTUNNEL_IP6_DST, e.Dst.AsSlice()).Serialize()...)
	b = append(b, nl.NewRtAttr(nl.LWTUNNEL_IP6_HOPLIMIT, []byte{e.TTL}).Serialize()...)
	return append(b, nl.NewRtAttr(nl.LWTUNNEL_IP6_FLAGS, binary.BigEndian.AppendUint16(nil, tunnelCsum)).Serialize()...), nil
}

func (e *tunnelEncap) String() string {
	return strings.Join(Route{EncapDst: e.Dst, EncapID: e.ID, EncapTTL: e.TTL}.Spec()[1:], " ")
}

func (e *tunnelEncap) Equal(x netlink.Encap) bool {
	o, ok := x.(*tunnelEncap)
	return ok && *o == *e
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// toNetlinkRoute converts r like `ip route replace` would: IPv4 routes
// without a gateway get scope link.
func toNetlinkRoute(r Route) (*netlink.Route, error) {
	nr := &netlink.Route{Dst: ipNet(r.Dst.Masked()), Table: r.Table, Protocol: RouteProto, Family: nlFamily(r.Family), Type: unix.RTN_UNICAST}
	if r.Throw {
		nr.Type = unix.RTN_THROW
		return nr, nil
	}
	if r.Dev != "" {
		l, err := netlink.LinkByName(r.Dev)
		if err != nil {
			return nil, err
		}
		nr.LinkIndex = l.Attrs().Index
	}
	if r.Via.IsValid() {
		nr.Gw = r.Via.AsSlice()
		if r.Via.Is4() && r.Dev != "" {
			nr.Flags |= int(netlink.FLAG_ONLINK)
		}
	}
	if r.EncapDst.IsValid() {
		nr.Encap = &tunnelEncap{Dst: r.EncapDst, ID: r.EncapID, TTL: r.EncapTTL}
	}
	if r.Family == 4 && !r.Via.IsValid() {
		nr.Scope = netlink.SCOPE_LINK
	}
	return nr, nil
}

func toNetlinkRule(r Rule) *netlink.Rule {
	nr := netlink.NewRule()
	nr.Family = nlFamily(r.Family)
	nr.Priority = r.Pref
	nr.Table = r.Table
	nr.IifName = r.IIF
	nr.Protocol = RouteProto
	if r.MarkMask != 0 {
		nr.Mark = r.Mark
		m := r.MarkMask
		nr.Mask = &m
	}
	return nr
}

// Do implements Netlink.
func (rtnl) Do(_ context.Context, op Op) error {
	if err := do(op); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	return nil
}

func do(op Op) error {
	switch op.Kind {
	case OpLinkAdd:
		la := netlink.LinkAttrs{Name: op.Link.Name}
		switch op.Link.Kind {
		case "dummy":
			return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la})
		case "vxlan":
			mac, err := net.ParseMAC(op.Link.MAC)
			if err != nil {
				return err
			}
			la.HardwareAddr = mac
			// collect_md ("external"): the route's encap supplies the remote
			// address and VNI, received packets of any VNI are accepted
			l := &netlink.Vxlan{LinkAttrs: la, FlowBased: true, Port: op.Link.Port}
			if err := netlink.LinkAdd(l); err != nil {
				return err
			}
			// no link-local address: the neighbour discovery and MLD packets
			// it brings could not be sent (no tunnel destination) and would
			// only count as transmit errors
			return netlink.LinkSetIP6AddrGenMode(l, in6AddrGenModeNone)
		default:
			return fmt.Errorf("unsupported link kind %q", op.Link.Kind)
		}
	case OpLinkDel:
		l, err := netlink.LinkByName(op.Link.Name)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	case OpLinkUp:
		l, err := netlink.LinkByName(op.Link.Name)
		if err != nil {
			return err
		}
		if op.Link.MTU > 0 && l.Attrs().MTU != op.Link.MTU {
			if err := netlink.LinkSetMTU(l, op.Link.MTU); err != nil {
				return err
			}
		}
		return netlink.LinkSetUp(l)
	case OpAddrReplace:
		l, err := netlink.LinkByName(op.Link.Name)
		if err != nil {
			return err
		}
		p, err := netip.ParsePrefix(op.Link.Addr)
		if err != nil {
			return err
		}
		a := &netlink.Addr{IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
		if p.Addr().Is4() {
			// no broadcast address (like iproute2 unless asked for), and
			// host scope for a link-local address: it only has to exist
			// (TunnelAddr) and must never be chosen as a source address
			a.Broadcast = net.IPv4zero.To4()
			if p.Addr().IsLinkLocalUnicast() {
				a.Scope = unix.RT_SCOPE_HOST
			}
		}
		return netlink.AddrReplace(l, a)
	case OpRouteReplace:
		nr, err := toNetlinkRoute(op.Route)
		if err != nil {
			return err
		}
		return netlink.RouteReplace(nr)
	case OpRouteDel:
		nr := &netlink.Route{Dst: ipNet(op.Route.Dst.Masked()), Table: op.Route.Table, Protocol: RouteProto,
			Family: nlFamily(op.Route.Family), Scope: netlink.Scope(unix.RT_SCOPE_NOWHERE)}
		return netlink.RouteDel(nr)
	case OpRuleAdd:
		return netlink.RuleAdd(toNetlinkRule(op.Rule))
	case OpRuleDel:
		return netlink.RuleDel(toNetlinkRule(op.Rule))
	case OpProxyAdd:
		return proxyRequest(op.Proxy, true)
	case OpProxyDel:
		return proxyRequest(op.Proxy, false)
	case OpNeighReplace:
		return neighRequest(op.Neigh, true)
	case OpNeighDel:
		return neighRequest(op.Neigh, false)
	}
	return fmt.Errorf("unknown operation %d", op.Kind)
}

// LocalRuleLast implements Netlink.
func (rtnl) LocalRuleLast(_ context.Context, fam, pref int) (bool, error) {
	rules, err := retryIntr(func() ([]netlink.Rule, error) { return netlink.RuleList(nlFamily(fam)) })
	if err != nil {
		return false, fmt.Errorf("listing rules: %w", err)
	}
	lastOurs, firstLocal := -1, -1
	var local netlink.Rule
	for i, r := range rules {
		// the kernel omits FRA_PRIORITY 0; the library then reports -1
		if max(r.Priority, 0) != pref {
			continue
		}
		if r.Protocol == RouteProto {
			lastOurs = i
		}
		if firstLocal < 0 && r.Table == unix.RT_TABLE_LOCAL && r.Mark == 0 && r.IifName == "" && r.OifName == "" && r.Src == nil && r.Dst == nil && !r.Invert {
			firstLocal, local = i, r
		}
	}
	if lastOurs < 0 || firstLocal < 0 || firstLocal > lastOurs {
		return false, nil
	}
	// A new rule is inserted behind every rule of the same priority. No
	// NLM_F_EXCL: the copy is identical to the rule it replaces.
	if err := localRuleRequest(unix.RTM_NEWRULE, unix.NLM_F_CREATE, fam, pref, local.Protocol); err != nil {
		return false, fmt.Errorf("adding the local rule (priority %d) behind the steering rules: %w", pref, err)
	}
	// deletes the first matching rule: the one in front
	if err := localRuleRequest(unix.RTM_DELRULE, 0, fam, pref, local.Protocol); err != nil {
		return false, fmt.Errorf("deleting the local rule (priority %d) in front of the steering rules: %w", pref, err)
	}
	return true, nil
}

// localRuleRequest sends "ip rule add|del pref PREF lookup local protocol P".
func localRuleRequest(cmd, flags, fam, pref int, proto uint8) error {
	req := nl.NewNetlinkRequest(cmd, flags|unix.NLM_F_ACK)
	msg := nl.NewRtMsg()
	msg.Family = uint8(nlFamily(fam))
	msg.Table = unix.RT_TABLE_LOCAL
	msg.Type = unix.FR_ACT_TO_TBL
	msg.Protocol = proto
	msg.Scope = unix.RT_SCOPE_UNIVERSE
	req.AddData(msg)
	u32 := func(v uint32) []byte { b := make([]byte, 4); nl.NativeEndian().PutUint32(b, v); return b }
	req.AddData(nl.NewRtAttr(unix.FRA_PRIORITY, u32(uint32(pref))))
	req.AddData(nl.NewRtAttr(unix.FRA_TABLE, u32(unix.RT_TABLE_LOCAL)))
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// IsNotFound implements Netlink.
func (rtnl) IsNotFound(err error) bool {
	var lnf netlink.LinkNotFoundError
	if errors.As(err, &lnf) {
		return true
	}
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENODEV) {
		return true
	}
	return strings.Contains(err.Error(), "Link not found")
}

// runInScratchNetns runs f on an OS thread moved into a new, empty network
// namespace. Child processes started by f (os/exec forks from the calling
// thread) inherit it. The thread is discarded afterwards: the goroutine exits
// still locked, so the runtime terminates the thread instead of reusing it.
func runInScratchNetns(f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("unshare(CLONE_NEWNET): %w", err)
			return
		}
		errc <- f()
	}()
	return <-errc
}
