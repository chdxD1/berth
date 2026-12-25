// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

// Pure rendering: State (+ a few host facts) -> desired kernel objects
// (nftables ruleset text, links, routes, rules, proxy neighbour entries,
// sysctls). Nothing in this file touches the system.
//
// The verified kernel recipe behind every object is documented in
// hack/spike/NOTES.md.

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Names, numbers and ranges owned by the Linux dataplane. Everything the agent
// creates is identifiable by one of these, which is how stale objects are
// found (and how Cleanup finds everything) without touching foreign state.
const (
	// NFTFamily / NFTTable name the single nftables table the agent owns. It is
	// replaced atomically on every change.
	NFTFamily = "inet"
	NFTTable  = "berth"

	// RouteProto is the rtnetlink protocol number stamped on every route, rule
	// and proxy neighbour entry the agent creates ("S"). Objects with any other
	// protocol are never touched.
	RouteProto = 83

	// LinkPrefix prefixes every network device the agent creates.
	LinkPrefix = "berth-"
	// EIPDev is the dummy device the gateway routes egress IPs to (needed for
	// proxy ARP; also sinks unsteered packets).
	EIPDev = "berth-eip"
	// DivertDev is the helper device of the tcx divert (--bpf-divert): a dummy
	// without addresses whose ingress the BPF program redirects selected
	// pods' packets to, so that they traverse netfilter (docs/cilium-ebpf.md).
	DivertDev = "berth-div"
	// TunnelDev is the VXLAN device (collect_md, "external") return traffic
	// travels through: the gateway encapsulates with it (the destination comes
	// from the route), the owning node decapsulates with it. One device does
	// both, because a collect_md VXLAN device owns its UDP port.
	TunnelDev = "berth-tnl"
	// TunnelVNI is the VNI on the wire. The device accepts every VNI; the
	// dedicated UDP port (Options.TunnelPort) is what separates it from the
	// CNI's VXLAN.
	TunnelVNI = 83
	// TunnelTTL is the outer TTL / hop limit.
	TunnelTTL = 64
	// TunnelOverhead4 / TunnelOverhead6 are the bytes VXLAN adds over an IPv4
	// / IPv6 underlay: outer IP header, UDP, VXLAN, inner Ethernet.
	TunnelOverhead4 = 20 + 8 + 8 + 14
	TunnelOverhead6 = 40 + 8 + 8 + 14
	// TunnelAddr is the IPv4 address of TunnelDev (scope host, never on the
	// wire): the kernel's reverse-path check rejects every packet received on
	// a device without an IPv4 address unless rp_filter is 0 for the device
	// and for "all"; with an address, loose mode on the device is enough.
	TunnelAddr = "169.254.255.83/32"
	// GatewayRulePref is the priority of the gateway's fwmark rules.
	GatewayRulePref = 100
	// ServiceRulePref is the priority of the fwmark rules on a node that
	// steers for an egress in announce mode Service. The egress IP may be a
	// local address there (kube-vip binds the VIP, kube-proxy IPVS binds every
	// LoadBalancer IP to kube-ipvs0), and the "lookup local" rule (priority 0)
	// would then deliver steered packets locally. The rules therefore sit at
	// priority 0 and the dataplane keeps the local rule of priority 0 after
	// them (see Desired.SteerBeforeLocal). Only packets carrying a steering
	// mark match them.
	ServiceRulePref = 0

	// DefaultMarkMask is the default fwmark mask reserved for gateway steering.
	// Only bits inside the mask are ever set or matched, so marks of other
	// components are preserved. The default stays clear of kube-proxy
	// (0x4000 masquerade, 0x8000 drop), Cilium (0x0F00 magic marks and upper
	// 16 identity bits) and Calico (0xffff0000 by default). A contiguous mask
	// with n bits supports 2^n-1 remote nodes per gateway (255 by default).
	DefaultMarkMask uint32 = 0x000000ff
	// GatewayTableBase: the remote node in mark slot s (1..capacity) uses
	// routing table GatewayTableBase+s, i.e. 21249..21503 with the default mask.
	GatewayTableBase = 21248
)

// DefaultHoldQueue is the default nfqueue number held packets (policy Hold)
// are queued to.
const DefaultHoldQueue uint16 = 4600

// DefaultTunnelPort is the default UDP port of the return tunnel. It differs
// from the ports CNIs use for their own VXLAN / Geneve devices (4789, 8472,
// 6081), which a second device could not share.
const DefaultTunnelPort uint16 = 4797

// Options tunes the Linux dataplane.
type Options struct {
	// MarkMask is the fwmark mask reserved for steering (contiguous, non-zero).
	MarkMask uint32
	// HoldQueue is the nfqueue number of the agent's hold listener.
	HoldQueue uint16
	// TunnelPort is the UDP port of the VXLAN return tunnel, the same on
	// every node.
	TunnelPort uint16
	// SNATMark, if non-zero, is ORed into the fwmark of every packet that
	// leaves with an egress IP as source (after the SNAT). Calico's eBPF
	// dataplane needs its "pre-approved" mark 0x03000000 there, see
	// docs/calico-ebpf.md.
	SNATMark uint32
	// Divert: the tcx divert is enabled (--bpf-divert=on); the helper
	// device DivertDev is part of the desired devices.
	Divert bool
}

// DefaultOptions returns the documented defaults.
func DefaultOptions() Options {
	return Options{MarkMask: DefaultMarkMask, HoldQueue: DefaultHoldQueue, TunnelPort: DefaultTunnelPort}
}

func (o Options) validate() error {
	m := o.MarkMask
	if m == 0 {
		return fmt.Errorf("mark mask must be non-zero")
	}
	shifted := m >> bits.TrailingZeros32(m)
	if shifted&(shifted+1) != 0 {
		return fmt.Errorf("mark mask %#x must be contiguous", m)
	}
	if m&0xc000 != 0 {
		return fmt.Errorf("mark mask %#x overlaps kube-proxy marks 0x4000/0x8000", m)
	}
	if o.SNATMark&m != 0 {
		return fmt.Errorf("SNAT mark %#x overlaps the steering mark mask %#x", o.SNATMark, m)
	}
	// every mark slot has an on-link next hop below TunnelAddr (tunnelNextHop)
	if o.markCapacity() > maxMarkSlots {
		return fmt.Errorf("mark mask %#x has more than 15 bits", m)
	}
	if o.TunnelPort == 0 {
		return fmt.Errorf("tunnel port must be non-zero")
	}
	return nil
}

// maxMarkSlots bounds the mark slots: slot s uses the next hop 169.254.0.0+s,
// which must stay below TunnelAddr.
const maxMarkSlots = 1<<15 - 1

func (o Options) markCapacity() int {
	return int(o.MarkMask >> bits.TrailingZeros32(o.MarkMask))
}

func (o Options) markFor(slot int) uint32 {
	return uint32(slot) << bits.TrailingZeros32(o.MarkMask)
}

// Facts are the few host properties rendering depends on.
type Facts struct {
	// Links are the host's network devices (ours included).
	Links []LinkFact
	// DefaultDev4 / DefaultDev6 are the devices of the default routes (may be empty).
	DefaultDev4, DefaultDev6 string
}

// LinkFact describes one network device.
type LinkFact struct {
	Name  string
	MTU   int
	MAC   string
	Up    bool
	Kind  string // linkinfo kind ("vxlan", "dummy", "" for physical/veth...)
	Port  int    // UDP destination port (kind vxlan)
	Addrs []netip.Prefix
}

func (f Facts) link(name string) (LinkFact, bool) {
	for _, l := range f.Links {
		if l.Name == name {
			return l, true
		}
	}
	return LinkFact{}, false
}

// uplinkFor returns the non-agent device with a connected prefix containing a.
func (f Facts) uplinkFor(a netip.Addr) (LinkFact, bool) {
	best, bestBits := LinkFact{}, -1
	for _, l := range f.Links {
		if strings.HasPrefix(l.Name, LinkPrefix) || l.Name == "lo" {
			continue
		}
		for _, p := range l.Addrs {
			if p.Addr().Is4() == a.Is4() && p.Bits() < p.Addr().BitLen() && p.Masked().Contains(a) && p.Bits() > bestBits {
				best, bestBits = l, p.Bits()
			}
		}
	}
	return best, bestBits >= 0
}

// RemoteNode is a remote source node the gateway steers to.
type RemoteNode struct {
	Name     string
	NodeAddr netip.Addr // tunnel endpoint (IPv4 or IPv6)
	Slot     int        // 1..capacity
	Mark     uint32     // value inside Options.MarkMask
	Table    int
}

// TunnelMAC is the MAC address of TunnelDev on the node named node. VXLAN
// carries Ethernet frames: the gateway addresses the inner frame to the
// owning node's device, and both sides derive that address from the node's
// name (locally administered, unicast), so nothing has to be learned or
// published. The addresses must differ per node: a VXLAN device drops frames
// that carry its own address as source.
func TunnelMAC(node string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(node))
	v := h.Sum64()
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", byte(v>>40)&0xfe|0x02, byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// tunnelNextHop is the on-link next hop of mark slot slot on TunnelDev. It
// exists only as a neighbour entry that maps it to the remote node's
// TunnelMAC; the address itself never appears in a packet.
func tunnelNextHop(fam, slot int) netip.Addr {
	if fam == 4 {
		return netip.AddrFrom4([4]byte{169, 254, byte(slot >> 8), byte(slot)})
	}
	b := [16]byte{0: 0xfe, 1: 0x80}
	b[14], b[15] = byte(slot>>8), byte(slot)
	return netip.AddrFrom16(b)
}

// Link is a desired agent-owned device.
type Link struct {
	Name string
	Kind string // vxlan | dummy
	Port int    // vxlan: UDP destination port
	MAC  string // vxlan: device address
	MTU  int    // 0 = leave default
	Addr string // address to ensure on the device (vxlan: TunnelAddr)
}

// Route is a desired route (always created with proto RouteProto). The next
// hop is Dev only, or Via on Dev (on-link) with a tunnel encap (EncapDst);
// a Throw route has none.
type Route struct {
	Family int
	Table  int // 254 = main
	Dst    netip.Prefix
	Dev    string     // output device
	Via    netip.Addr // gateway, on-link on Dev
	// Throw: "throw DST": the lookup continues with the next rule.
	Throw bool
	// EncapDst valid: "encap ip id EncapID dst EncapDst ttl EncapTTL" or, for
	// an IPv6 EncapDst, "encap ip6 id EncapID dst EncapDst hoplimit EncapTTL
	// csum" (an IPv6 VXLAN receiver drops UDP without a checksum)
	EncapDst netip.Addr
	EncapID  uint32
	EncapTTL uint8
}

// Spec renders the next hop in iproute2 syntax (everything after the
// destination except table/proto), for logs and tests.
func (r Route) Spec() []string {
	var s []string
	switch {
	case r.EncapDst.Is4():
		s = append(s, "encap", "ip", "id", fmt.Sprint(r.EncapID), "dst", r.EncapDst.String(), "ttl", fmt.Sprint(r.EncapTTL))
	case r.EncapDst.Is6():
		s = append(s, "encap", "ip6", "id", fmt.Sprint(r.EncapID), "dst", r.EncapDst.String(), "hoplimit", fmt.Sprint(r.EncapTTL), "csum")
	}
	if r.Via.IsValid() {
		s = append(s, "via", r.Via.String())
	}
	if r.Dev != "" {
		s = append(s, "dev", r.Dev)
	}
	if r.Via.Is4() && r.Dev != "" {
		s = append(s, "onlink")
	}
	return s
}

// Key identifies a route for diffing.
func (r Route) Key() string { return fmt.Sprintf("%d/%d/%s", r.Family, r.Table, r.Dst) }

// Rule is a desired policy routing rule (protocol RouteProto).
type Rule struct {
	Family   int
	Pref     int
	IIF      string
	Mark     uint32
	MarkMask uint32
	Table    int
}

// Key identifies a rule for diffing.
func (r Rule) Key() string {
	return fmt.Sprintf("%d/%d/%s/%#x/%#x/%d", r.Family, r.Pref, r.IIF, r.Mark, r.MarkMask, r.Table)
}

// Proxy is a desired proxy ARP / proxy NDP entry (protocol RouteProto).
type Proxy struct {
	Addr netip.Addr
	Dev  string
}

// Key identifies a proxy entry.
func (p Proxy) Key() string { return p.Addr.String() + "%" + p.Dev }

// Neigh is a desired permanent neighbour entry (protocol RouteProto).
type Neigh struct {
	Addr netip.Addr
	MAC  string
	Dev  string
}

// Key identifies a neighbour entry.
func (n Neigh) Key() string { return n.Addr.String() + "%" + n.Dev }

// Sysctl is a desired sysctl value; Path is relative to /proc/sys.
type Sysctl struct{ Path, Value string }

// Desired is the complete rendered dataplane of one node.
type Desired struct {
	Source  bool // source-node role (has blocks)
	Gateway bool // steering role for at least one egress IP (attracting it too unless ServiceMode)
	// SteerBeforeLocal: the fwmark rules (priority ServiceRulePref) must be
	// evaluated before any "lookup local" rule of the same priority.
	SteerBeforeLocal bool
	Remotes          []RemoteNode
	Links            []Link
	Sysctls          []Sysctl
	Routes           []Route
	Rules            []Rule
	Proxies          []Proxy
	Neighs           []Neigh
	// Table is the agent's nftables table (nil = the table must not exist),
	// programmed over netlink; NFT is the same table in nft syntax (logs,
	// tests).
	Table *nftTable
	NFT   string
	// Counters are the named per-egress counters declared in NFT.
	Counters []CounterRef
	// Warnings are non-fatal problems (e.g. an EIP without a connected uplink).
	Warnings []string
}

// Render computes the desired dataplane. s must be normalized.
func Render(s State, opt Options, facts Facts) (Desired, error) {
	if err := opt.validate(); err != nil {
		return Desired{}, err
	}
	var d Desired
	attract, serviceSteer := false, false
	for _, e := range s.Egresses {
		for _, f := range e.Families {
			if len(f.ActiveBlocks) > 0 || len(f.DrainingBlocks) > 0 {
				d.Source = true
			}
			if f.IsGateway {
				d.Gateway = true
				if f.ServiceMode {
					serviceSteer = true
				} else {
					attract = true
				}
			}
		}
	}
	remotes, err := allocateRemotes(s, opt)
	if err != nil {
		return Desired{}, err
	}
	d.Remotes = remotes

	sysctls := map[string]string{}
	if d.Source || len(remotes) > 0 {
		// Decapsulated return traffic enters the stack on TunnelDev with the
		// outside peer as source, which no route points back to through this
		// device: loose reverse-path mode (strict mode would drop it), and an
		// address, see TunnelAddr.
		d.Links = append(d.Links, Link{Name: TunnelDev, Kind: "vxlan", Port: int(opt.TunnelPort), MAC: TunnelMAC(s.NodeName),
			MTU: tunnelMTU(remotes, facts), Addr: TunnelAddr})
		sysctls["net/ipv4/conf/"+TunnelDev+"/rp_filter"] = "2"
	}
	if opt.Divert {
		// Diverted packets enter the stack on DivertDev with a pod's source
		// address. The device has no IPv4 address, and the kernel's
		// reverse-path check rejects every packet on such a device in strict
		// and loose mode, so rp_filter must be 0 (the effective value is the
		// maximum of conf.all and the device: the divert checks conf.all).
		// It gets no address on purpose: CNIs (Cilium) attach their own
		// programs to devices with addresses.
		d.Links = append(d.Links, Link{Name: DivertDev, Kind: "dummy"})
		sysctls["net/ipv4/conf/"+DivertDev+"/rp_filter"] = "0"
		sysctls["net/ipv4/conf/"+DivertDev+"/forwarding"] = "1"
	}
	if attract {
		d.Links = append(d.Links, Link{Name: EIPDev, Kind: "dummy"})
		sysctls["net/ipv4/conf/all/send_redirects"] = "0"
	}
	if d.Gateway {
		seen := map[netip.Addr]bool{}
		for _, e := range s.Egresses {
			for _, f := range e.Families {
				if !f.IsGateway || f.ServiceMode || seen[f.EgressIP] {
					continue
				}
				seen[f.EgressIP] = true
				fam := famOf(f.EgressIP)
				d.Routes = append(d.Routes, Route{Family: fam, Table: 254, Dst: netip.PrefixFrom(f.EgressIP, f.EgressIP.BitLen()),
					Dev: EIPDev})
				up, ok := facts.uplinkFor(f.EgressIP)
				if !ok {
					d.Warnings = append(d.Warnings, fmt.Sprintf("no device has a connected prefix containing %s; not answering ARP/NDP for it", f.EgressIP))
					continue
				}
				d.Proxies = append(d.Proxies, Proxy{Addr: f.EgressIP, Dev: up.Name})
				if fam == 4 {
					sysctls["net/ipv4/neigh/"+up.Name+"/proxy_delay"] = "0"
					sysctls["net/ipv4/conf/"+up.Name+"/send_redirects"] = "0"
				} else {
					sysctls["net/ipv6/conf/"+up.Name+"/proxy_ndp"] = "1"
					sysctls["net/ipv6/neigh/"+up.Name+"/proxy_delay"] = "0"
				}
			}
		}
		if len(remotes) > 0 {
			pref := GatewayRulePref
			if serviceSteer {
				pref = ServiceRulePref
			}
			for _, r := range remotes {
				// The tunnel looks up the route to the remote node with the
				// packet's mark, i.e. in this table again: without the throw
				// route it would find the default route below and drop the
				// packet as a routing loop.
				d.Routes = append(d.Routes, Route{Family: famOf(r.NodeAddr), Table: r.Table,
					Dst: netip.PrefixFrom(r.NodeAddr, r.NodeAddr.BitLen()), Throw: true})
				mac := TunnelMAC(r.Name)
				for _, fam := range []int{4, 6} {
					nh := tunnelNextHop(fam, r.Slot)
					d.Neighs = append(d.Neighs, Neigh{Addr: nh, MAC: mac, Dev: TunnelDev})
					d.Routes = append(d.Routes, Route{Family: fam, Table: r.Table, Dst: netip.PrefixFrom(unspecified(fam), 0),
						Via: nh, Dev: TunnelDev, EncapDst: r.NodeAddr, EncapID: TunnelVNI, EncapTTL: TunnelTTL})
				}
				for _, fam := range []int{4, 6} {
					d.Rules = append(d.Rules, Rule{Family: fam, Pref: pref, Mark: r.Mark, MarkMask: opt.MarkMask, Table: r.Table})
				}
			}
			d.SteerBeforeLocal = serviceSteer
		}
	}
	for k, v := range sysctls {
		d.Sysctls = append(d.Sysctls, Sysctl{Path: k, Value: v})
	}
	slices.SortFunc(d.Sysctls, func(a, b Sysctl) int { return cmp.Compare(a.Path, b.Path) })
	d.NFT, d.Table, d.Counters = renderNFT(s, remotes, opt)
	return d, nil
}

func famOf(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

func unspecified(fam int) netip.Addr {
	if fam == 4 {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// tunnelMTU is the MTU of TunnelDev on a node that encapsulates: the MTU of
// the device towards the remote nodes minus the VXLAN overhead of the
// underlay families in use (0: no remote node, keep the default). A packet
// that does not fit is answered with "fragmentation needed" / "packet too
// big" by the gateway's forwarding path.
func tunnelMTU(remotes []RemoteNode, facts Facts) int {
	mtu := 0
	for _, r := range remotes {
		l, ok := facts.uplinkFor(r.NodeAddr)
		if !ok {
			dev := facts.DefaultDev4
			if r.NodeAddr.Is6() {
				dev = facts.DefaultDev6
			}
			if l, ok = facts.link(dev); !ok {
				continue
			}
		}
		m := l.MTU - TunnelOverhead4
		if r.NodeAddr.Is6() {
			m = l.MTU - TunnelOverhead6
		}
		if m > 0 && (mtu == 0 || m < mtu) {
			mtu = m
		}
	}
	return mtu
}

// allocateRemotes assigns every remote node a mark slot. The slot is derived
// from a hash of the node name with linear probing over nodes in name order,
// so it is deterministic for a given set and stable for a node unless it
// collides with another one.
func allocateRemotes(s State, opt Options) ([]RemoteNode, error) {
	byName := map[string]RemoteNode{}
	for _, e := range s.Egresses {
		for _, f := range e.Families {
			if !f.IsGateway {
				continue
			}
			for _, rb := range f.RemoteBlocks {
				if rb.NodeName == s.NodeName || !rb.NodeAddr.IsValid() {
					continue
				}
				if _, ok := byName[rb.NodeName]; !ok {
					byName[rb.NodeName] = RemoteNode{Name: rb.NodeName, NodeAddr: rb.NodeAddr.Unmap()}
				}
			}
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	capacity := opt.markCapacity()
	if len(names) > capacity {
		return nil, fmt.Errorf("%d remote nodes exceed the %d mark slots of mask %#x", len(names), capacity, opt.MarkMask)
	}
	used := make([]bool, capacity)
	out := make([]RemoteNode, 0, len(names))
	for _, n := range names {
		h := fnv.New32a()
		_, _ = h.Write([]byte(n))
		i := int(h.Sum32() % uint32(capacity))
		for used[i] {
			i = (i + 1) % capacity
		}
		used[i] = true
		r := byName[n]
		r.Slot = i + 1
		r.Mark = opt.markFor(r.Slot)
		r.Table = GatewayTableBase + r.Slot
		out = append(out, r)
	}
	return out, nil
}

// mergePrefixes drops prefixes contained in others (nft interval sets reject
// overlapping elements).
func mergePrefixes(in []netip.Prefix) []netip.Prefix {
	ps := slices.Clone(in)
	for i := range ps {
		ps[i] = ps[i].Masked()
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := cmp.Compare(a.Bits(), b.Bits()); c != 0 {
			return c
		}
		return a.Addr().Compare(b.Addr())
	})
	var out []netip.Prefix
	for _, p := range ps {
		covered := false
		for _, o := range out {
			if o.Bits() <= p.Bits() && o.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, cmpPrefix)
	return out
}

func prefixElem(p netip.Prefix) string {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

func rangeElem(r PortRange) string {
	if r.Start == r.End {
		return fmt.Sprint(r.Start)
	}
	return fmt.Sprintf("%d-%d", r.Start, r.End)
}

func joinMap[T any](items []T, f func(T) string) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = f(it)
	}
	return strings.Join(parts, ", ")
}

type nftWriter struct{ b strings.Builder }

func (w *nftWriter) f(indent int, format string, args ...any) {
	w.b.WriteString(strings.Repeat("\t", indent))
	fmt.Fprintf(&w.b, format, args...)
	w.b.WriteByte('\n')
}

// CounterRef maps a named nft counter of the table to what it counts.
type CounterRef struct {
	Name   string
	Egress string
	Family int
	Kind   string // CounterDrop | CounterHold
}

// Counter kinds.
const (
	// CounterDrop counts packets the guard dropped for an egress: new flows to
	// its destinations while it has no active block (policy Drop), and
	// packets that can never be SNATed (ct state invalid/untracked, protocols
	// other than tcp/udp/sctp/icmp) for Drop and Hold egresses.
	CounterDrop = "drop"
	// CounterHold counts packets queued to the agent (policy Hold).
	CounterHold = "hold"
	// CounterRx counts packets to the egress IP received by a node that
	// steers for it in announce mode Service.
	CounterRx = "rx"
	// CounterLocal counts those of them for a block of this node (handed to
	// local conntrack instead of steered).
	CounterLocal = "local"
	// CounterUnsteered counts those of them that were dropped: no block
	// matches (port outside every block, another protocol, an unsolicited
	// connection to an own block).
	CounterUnsteered = "unsteered"
)

// CounterName is the nft name of the per-egress counter of a kind.
func CounterName(kind string, fam int, egress string) string { return counterName(kind, fam, egress) }

// counterName is the nft name of a per-egress counter. Counters are named
// after the egress (not its index), so adding or removing other egresses
// leaves them alone and the in-place update keeps their values.
func counterName(kind string, fam int, egress string) string {
	n := fmt.Sprintf("%s_v%d_%s", kind, fam, egress)
	if len(n) > 200 { // NFT_OBJ_MAXNAMELEN is 256; egress names may be 253 long
		h := fnv.New64a()
		_, _ = h.Write([]byte(egress))
		n = fmt.Sprintf("%s_v%d_%s_%x", kind, fam, egress[:150], h.Sum64())
	}
	return n
}

func l4protos(fam int) string {
	if fam == 6 {
		return "{ tcp, udp, sctp, icmpv6 }"
	}
	return "{ tcp, udp, sctp, icmp }"
}

// renderNFT renders the agent's table: the structured model the Linux
// dataplane programs over netlink (planNFT / nftnl_linux.go), and the same
// table in nft syntax ("table inet berth { ... }") for logs, tests and
// humans. The base chains exist whenever the table does, so an update never
// unregisters a netfilter hook (which would make the kernel drop every packet
// held in an nfqueue). It returns nil / "" when no table is needed, plus the
// counters the table declares.
//
// Every rule is written twice next to each other: as nft text and as the
// expressions nft generates for that text. TestNFTNetlinkMatchesGolden
// (root, scratch netns) loads the model over netlink and checks that the
// host's nft lists exactly the golden text, and that a table loaded from the
// text with `nft -f` reads back as exactly the model.
func renderNFT(s State, remotes []RemoteNode, opt Options) (string, *nftTable, []CounterRef) {
	type steer struct {
		egress string
		fam    int
		eip    netip.Addr
		blocks []RemoteBlock
	}
	tbl := &nftTable{}
	chainOf := map[string]*nftChain{}
	newChain := func(name string, base *nftBase) *nftChain {
		c := &nftChain{Name: name, Base: base}
		chainOf[name] = c
		return c
	}
	var body nftWriter
	var post []nftRule   // rules of the postrouting chain
	var guard []nftRule  // rules of the guard chain
	var chains nftWriter // per egress/family SNAT and guard chains
	var regular []*nftChain
	var steers []steer // per (egress, family) with remote blocks
	// announce mode Service: per (egress, family) dispatch of everything sent
	// to the egress IP
	type svcSteer struct {
		egress string
		fam    int
		eip    netip.Addr
		remote []RemoteBlock
		own    []PortRange
	}
	var svcs []svcSteer
	// announce mode Service: egress IPs whose unsolicited packets are dropped
	// in the forward hook (steering and source nodes)
	type sinkIP struct {
		egress string
		fam    int
		eip    netip.Addr
	}
	var sinks []sinkIP
	var counters []CounterRef
	source, gateway, pods := false, false, false
	for i, e := range s.Egresses {
		for _, f := range e.Families {
			if len(f.ActiveBlocks) > 0 || len(f.DrainingBlocks) > 0 {
				source = true
			}
			if len(f.LocalPodIPs) > 0 {
				pods = true
			}
			for _, k := range []string{CounterDrop, CounterHold} {
				counters = append(counters, CounterRef{Name: counterName(k, f.Family, e.Name), Egress: e.Name, Family: f.Family, Kind: k})
			}
			if f.ServiceMode && (f.IsGateway || len(f.ActiveBlocks) > 0 || len(f.DrainingBlocks) > 0) {
				sinks = append(sinks, sinkIP{e.Name, f.Family, f.EgressIP})
				if !f.IsGateway {
					counters = append(counters, CounterRef{Name: counterName(CounterUnsteered, f.Family, e.Name), Egress: e.Name, Family: f.Family, Kind: CounterUnsteered})
				}
			}
			if f.IsGateway && f.ServiceMode {
				gateway = true
				for _, k := range []string{CounterRx, CounterLocal, CounterUnsteered} {
					counters = append(counters, CounterRef{Name: counterName(k, f.Family, e.Name), Egress: e.Name, Family: f.Family, Kind: k})
				}
				sv := svcSteer{egress: e.Name, fam: f.Family, eip: f.EgressIP}
				for _, rb := range f.RemoteBlocks {
					if rb.NodeName != s.NodeName {
						sv.remote = append(sv.remote, rb)
					}
				}
				sv.own = append(slices.Clone(f.ActiveBlocks), f.DrainingBlocks...)
				svcs = append(svcs, sv)
			} else if f.IsGateway {
				gateway = true
				var rbs []RemoteBlock
				for _, rb := range f.RemoteBlocks {
					if rb.NodeName != s.NodeName {
						rbs = append(rbs, rb)
					}
				}
				if len(rbs) > 0 {
					steers = append(steers, steer{e.Name, f.Family, f.EgressIP, rbs})
				}
			}
			ipKw := "ip"
			if f.Family == 6 {
				ipKw = "ip6"
			}
			protos := "meta l4proto " + l4protos(f.Family)
			if len(f.LocalPodIPs) > 0 && (f.OnUnavailable == UnavailableDrop || f.OnUnavailable == UnavailableHold) {
				// Guard chain of this egress/family (forward hook, before any
				// NAT): what can never be SNATed is dropped, and while there
				// is no active block new flows are dropped or held.
				drop := counterName(CounterDrop, f.Family, e.Name)
				hold := counterName(CounterHold, f.Family, e.Name)
				gpfx := fmt.Sprintf("u%d_v%d", i, f.Family)
				c := newChain(gpfx, nil)
				regular = append(regular, c)
				rule := func(text string, ex ...[]nftExpr) {
					chains.f(2, "%s", text)
					c.Rules = append(c.Rules, nftRule{Text: text, Exprs: slices.Concat(ex...)})
				}
				dropX := []nftExpr{xObjref(drop), xVerdict(nfDrop, "")}
				chains.f(1, "# egress %s IPv%d guard (onUnavailable %s, %s)", e.Name, f.Family, f.OnUnavailable,
					map[bool]string{true: "active block", false: "no active block"}[len(f.ActiveBlocks) > 0])
				chains.f(1, "chain %s {", gpfx)
				rule(fmt.Sprintf("meta l4proto != %s counter name \"%s\" drop", l4protos(f.Family), drop), xL4protoIn(f.Family, true, true), dropX)
				switch {
				case len(f.ActiveBlocks) > 0:
					rule(fmt.Sprintf("ct state { invalid, untracked } counter name \"%s\" drop", drop), xCtStateIn(ctStateInvalid, ctStateUntracked), dropX)
				case f.OnUnavailable == UnavailableHold:
					rule(fmt.Sprintf("ct state { invalid, untracked } counter name \"%s\" drop", drop), xCtStateIn(ctStateInvalid, ctStateUntracked), dropX)
					rule(fmt.Sprintf("ct state new counter name \"%s\" queue num %d", hold, opt.HoldQueue), xCtStateIs(ctStateNew), []nftExpr{xObjref(hold), xQueue(opt.HoldQueue)})
				default:
					rule(fmt.Sprintf("ct state { new, invalid, untracked } counter name \"%s\" drop", drop), xCtStateIn(ctStateNew, ctStateInvalid, ctStateUntracked), dropX)
				}
				chains.f(1, "}")
			}
			if len(f.ActiveBlocks) == 0 || len(f.LocalPodIPs) == 0 {
				continue
			}
			// SNAT chain of this egress/family: the single range, or a numgen
			// vmap over one chain per block (the single-statement
			// "snat to numgen map { k : addr . range }" form is broken for
			// IPv6 in nft userspace (ENODATA), see NOTES.md unknown 2).
			pfx := fmt.Sprintf("e%d_v%d", i, f.Family)
			eip := f.EgressIP.String()
			if f.Family == 6 {
				eip = "[" + eip + "]"
			}
			snat := func(c *nftChain, b PortRange) {
				text := fmt.Sprintf("%s snat %s to %s:%s", protos, ipKw, eip, rangeElem(b))
				chains.f(2, "%s", text)
				c.Rules = append(c.Rules, nftRule{Text: text, Exprs: slices.Concat(xL4protoIn(f.Family, true, false), xSnat(f.Family, f.EgressIP, b))})
			}
			if len(f.ActiveBlocks) == 1 {
				c := newChain(pfx, nil)
				regular = append(regular, c)
				chains.f(1, "# egress %s IPv%d: SNAT to the egress IP from the node's port block", e.Name, f.Family)
				chains.f(1, "chain %s {", pfx)
				snat(c, f.ActiveBlocks[0])
				chains.f(1, "}")
			} else {
				var vm, targets []string
				for k, b := range f.ActiveBlocks {
					c := newChain(fmt.Sprintf("%s_b%d", pfx, k), nil)
					regular = append(regular, c)
					chains.f(1, "chain %s {", c.Name)
					snat(c, b)
					chains.f(1, "}")
					vm = append(vm, fmt.Sprintf("%d : jump %s", k, c.Name))
					targets = append(targets, c.Name)
				}
				c := newChain(pfx, nil)
				regular = append(regular, c)
				chains.f(1, "# egress %s IPv%d: SNAT to the egress IP, spread over %d port blocks", e.Name, f.Family, len(f.ActiveBlocks))
				chains.f(1, "chain %s {", pfx)
				text := fmt.Sprintf("%s numgen inc mod %d vmap { %s }", protos, len(f.ActiveBlocks), strings.Join(vm, ", "))
				chains.f(2, "%s", text)
				c.Rules = append(c.Rules, nftRule{Text: text, Exprs: slices.Concat(xL4protoIn(f.Family, true, false), xNumgenVmap(targets))})
				chains.f(1, "}")
			}
		}
	}
	if !source && !gateway && !pods {
		return "", nil, nil
	}
	for _, c := range counters {
		body.f(1, "counter %s {", c.Name)
		body.f(1, "}")
		tbl.Counters = append(tbl.Counters, c.Name)
	}
	// Destination selection: pods are grouped by the exact set of egresses
	// selecting them; each group gets one flattened destination -> egress
	// verdict map for SNAT and one for the guard (see FlattenDestinations /
	// docs/destinations.md, docs/leak-protection.md).
	for _, fam := range []int{4, 6} {
		gi := 0
		for _, g := range podGroups(s, fam) {
			ranges := FlattenDestinations(fam, g.excluded, g.egs)
			var nat, grd []DestRange
			for _, r := range ranges {
				if r.Action == ActNAT {
					nat = append(nat, r)
				}
				if p := g.policy[r.Egress]; p == UnavailableDrop || p == UnavailableHold {
					grd = append(grd, r)
				}
			}
			if len(nat) == 0 && len(grd) == 0 {
				continue
			}
			addrType, ipKw := "ipv4_addr", "ip"
			keyType, keyLen := uint32(nftTypeIPv4Addr), uint32(4)
			if fam == 6 {
				addrType, ipKw = "ipv6_addr", "ip6"
				keyType, keyLen = nftTypeIPv6Addr, 16
			}
			pfx := fmt.Sprintf("g%d_v%d", gi, fam)
			gi++
			elems := func(rs []DestRange, chain func(string) string) string {
				return joinMap(rs, func(r DestRange) string {
					k := r.Lo.String()
					if r.Lo != r.Hi {
						k += "-" + r.Hi.String()
					}
					return k + " : jump " + chain(r.Egress)
				})
			}
			vmap := func(name string, rs []DestRange, chain func(string) string) {
				m := &nftSet{Name: name, Flags: nftSetInterval | nftSetMap, KeyType: keyType, KeyLen: keyLen, Verdict: true}
				for _, r := range rs {
					m.Elems = append(m.Elems, nftElem{Key: addrBytes(r.Lo), KeyEnd: addrBytes(r.Hi), Verdict: &nftVerdict{Code: nftJump, Chain: chain(r.Egress)}})
				}
				tbl.Sets = append(tbl.Sets, m)
			}
			// ip saddr @pods ip daddr vmap @map
			match := func(m string) nftRule {
				return nftRule{Text: fmt.Sprintf("%s saddr @%s_pods %s daddr vmap @%s", ipKw, pfx, ipKw, m),
					Exprs: slices.Concat(xNfproto(fam), []nftExpr{xAddr(fam, true), xLookupNamed(pfx+"_pods", false), xAddr(fam, false), xLookupNamed(m, true)})}
			}
			body.f(1, "# IPv%d pods selected by egress %s: destination -> egress (hard exclusions, bypass and longest prefix already resolved)", fam, strings.Join(g.names, "+"))
			body.f(1, "set %s_pods {", pfx)
			body.f(2, "type %s", addrType)
			body.f(2, "elements = { %s }", joinMap(g.pods, netip.Addr.String))
			body.f(1, "}")
			podSet := &nftSet{Name: pfx + "_pods", KeyType: keyType, KeyLen: keyLen}
			for _, p := range g.pods {
				podSet.Elems = append(podSet.Elems, nftElem{Key: addrBytes(p)})
			}
			podSet.normalizeElems()
			tbl.Sets = append(tbl.Sets, podSet)
			if len(nat) > 0 {
				body.f(1, "map %s_dst {", pfx)
				body.f(2, "type %s : verdict", addrType)
				body.f(2, "flags interval")
				body.f(2, "elements = { %s }", elems(nat, func(e string) string { return g.chain[e] }))
				body.f(1, "}")
				vmap(pfx+"_dst", nat, func(e string) string { return g.chain[e] })
				post = append(post, match(pfx+"_dst"))
			}
			if len(grd) > 0 {
				body.f(1, "map %s_guard {", pfx)
				body.f(2, "type %s : verdict", addrType)
				body.f(2, "flags interval")
				body.f(2, "elements = { %s }", elems(grd, func(e string) string { return g.guard[e] }))
				body.f(1, "}")
				vmap(pfx+"_guard", grd, func(e string) string { return g.guard[e] })
				guard = append(guard, match(pfx+"_guard"))
			}
		}
	}
	body.b.WriteString(chains.b.String())
	tbl.Chains = append(tbl.Chains, regular...)

	baseChain := func(name string, b *nftBase, decl string, rules []nftRule) {
		c := newChain(name, b)
		c.Rules = rules
		tbl.Chains = append(tbl.Chains, c)
		body.f(1, "chain %s {", name)
		body.f(2, "%s", decl)
		for _, r := range rules {
			body.f(2, "%s", r.Text)
		}
		body.f(1, "}")
	}
	body.f(1, "# return traffic decapsulated on this node (steered here by a gateway), for observability")
	body.f(1, "counter tunnel_rx {")
	body.f(1, "}")
	tbl.Counters = append(tbl.Counters, "tunnel_rx")
	// Only packets to an egress IP are taken from the tunnel: what a gateway
	// steers is addressed to one, and anything else would be a way around the
	// node's other filters for whoever can reach the tunnel port.
	tunnelRules := []nftRule{{Text: fmt.Sprintf("iifname \"%s\" counter name \"tunnel_rx\"", TunnelDev),
		Exprs: append(xIifname(TunnelDev, false), xObjref("tunnel_rx"))}}
	for _, fam := range []int{4, 6} {
		var eips []netip.Addr
		for _, e := range s.Egresses {
			for _, f := range e.Families {
				if f.Family == fam && !slices.Contains(eips, f.EgressIP) {
					eips = append(eips, f.EgressIP)
				}
			}
		}
		slices.SortFunc(eips, netip.Addr.Compare)
		ipKw, typ := "ip", uint32(nftTypeIPv4Addr)
		if fam == 6 {
			ipKw, typ = "ip6", nftTypeIPv6Addr
		}
		r := nftRule{Exprs: slices.Concat(xIifname(TunnelDev, false), xNfproto(fam))}
		switch len(eips) {
		case 0:
			r.Text = fmt.Sprintf("iifname \"%s\" meta nfproto %s drop", TunnelDev, map[int]string{4: "ipv4", 6: "ipv6"}[fam])
		case 1:
			r.Text = fmt.Sprintf("iifname \"%s\" %s daddr != %s drop", TunnelDev, ipKw, eips[0])
			r.Exprs = append(r.Exprs, xAddr(fam, false), xCmp(nftCmpNeq, addrBytes(eips[0])))
		default:
			keys := make([][]byte, len(eips))
			strs := make([]string, len(eips))
			for i, a := range eips {
				keys[i], strs[i] = addrBytes(a), a.String()
			}
			r.Text = fmt.Sprintf("iifname \"%s\" %s daddr != { %s } drop", TunnelDev, ipKw, strings.Join(strs, ", "))
			r.Exprs = append(r.Exprs, xAddr(fam, false), xLookupAnon(anonSet(typ, uint32(len(keys[0])), keys...), false, true))
		}
		r.Exprs = append(r.Exprs, xVerdict(nfDrop, ""))
		tunnelRules = append(tunnelRules, r)
	}
	baseChain("tunnel_watch", &nftBase{Type: "filter", Hook: nfInetPrerouting, Prio: nftPrioRaw, Policy: nfAccept},
		"type filter hook prerouting priority raw; policy accept;", tunnelRules)
	// announce mode Service: a packet to the egress IP that is forwarded
	// although it is neither steered (untracked) nor a reply de-NATed to a
	// pod is an unsolicited connection to a block of this node (received
	// directly, or steered here by another node); without this it would be
	// routed back upstream
	for _, sv := range sinks {
		ipKw := "ip"
		if sv.fam == 6 {
			ipKw = "ip6"
		}
		cn := counterName(CounterUnsteered, sv.fam, sv.egress)
		guard = append(guard, nftRule{Text: fmt.Sprintf("%s daddr %s ct state { new, invalid } counter name \"%s\" drop", ipKw, sv.eip, cn),
			Exprs: slices.Concat(xNfproto(sv.fam), []nftExpr{xAddr(sv.fam, false), xCmp(nftCmpEq, addrBytes(sv.eip))},
				xCtStateIn(ctStateInvalid, ctStateNew), []nftExpr{xObjref(cn), xVerdict(nfDrop, "")})})
	}
	body.f(1, "# leak guard (forward, before nat): drop or hold what must not leave un-NATed")
	baseChain("guard", &nftBase{Type: "filter", Hook: nfInetForward, Prio: nftPrioFilter + 10, Policy: nfAccept},
		"type filter hook forward priority filter + 10; policy accept;", guard)
	body.f(1, "# before kube-proxy / CNI masquerade (nat postrouting, srcnat)")
	baseChain("postrouting", &nftBase{Type: "nat", Hook: nfInetPostrouting, Prio: nftPrioSrcnat - 10, Policy: nfAccept},
		"type nat hook postrouting priority srcnat - 10; policy accept;", post)
	if opt.SNATMark != 0 {
		var marks []nftRule
		for _, e := range s.Egresses {
			for _, f := range e.Families {
				if len(f.LocalPodIPs) == 0 && len(f.ActiveBlocks) == 0 && len(f.DrainingBlocks) == 0 {
					continue
				}
				ipKw := "ip"
				if f.Family == 6 {
					ipKw = "ip6"
				}
				marks = append(marks, nftRule{
					Text: fmt.Sprintf("%s saddr %s meta mark set meta mark and %#08x or %#08x", ipKw, f.EgressIP, ^opt.SNATMark, opt.SNATMark),
					Exprs: slices.Concat(xNfproto(f.Family), []nftExpr{xAddr(f.Family, true), xCmp(nftCmpEq, addrBytes(f.EgressIP))},
						xMarkSet(^opt.SNATMark, opt.SNATMark))})
			}
		}
		body.f(1, "# after the nat hook: packets leaving with an egress IP as source get the configured mark (--snat-mark)")
		baseChain("snat_mark", &nftBase{Type: "filter", Hook: nfInetPostrouting, Prio: nftPrioSrcnat + 10, Policy: nfAccept},
			"type filter hook postrouting priority srcnat + 10; policy accept;", marks)
	}

	var rules []nftRule
	remoteByName := map[string]RemoteNode{}
	if len(remotes) > 0 {
		for _, r := range remotes {
			remoteByName[r.Name] = r
			c := newChain(fmt.Sprintf("to_n%d", r.Slot), nil)
			mark := fmt.Sprintf("meta mark set meta mark and %#08x or %#08x", ^opt.MarkMask, r.Mark)
			c.Rules = []nftRule{
				{Text: mark, Exprs: xMarkSet(^opt.MarkMask, r.Mark)},
				{Text: "notrack", Exprs: []nftExpr{{Op: "notrack"}}},
				{Text: "accept", Exprs: []nftExpr{xVerdict(nfAccept, "")}},
			}
			tbl.Chains = append(tbl.Chains, c)
			body.f(1, "# return traffic for node %s: mark slot %d -> table %d -> VXLAN to %s", r.Name, r.Slot, r.Table, r.NodeAddr)
			body.f(1, "chain %s {", c.Name)
			for _, x := range c.Rules {
				body.f(2, "%s", x.Text)
			}
			body.f(1, "}")
		}
	}
	{
		for i, st := range steers {
			elems := joinMap(st.blocks, func(rb RemoteBlock) string {
				return fmt.Sprintf("%s : jump to_n%d", rangeElem(rb.Range), remoteByName[rb.NodeName].Slot)
			})
			// the blocks as a port / echo id interval verdict map
			portMap := func(name string, keyType uint32, anon bool) *nftSet {
				m := &nftSet{Name: name, Flags: nftSetInterval | nftSetMap, KeyType: keyType, KeyLen: 2, Verdict: true}
				if anon {
					m.Flags |= nftSetAnonymous | nftSetConstant
				}
				for _, rb := range st.blocks {
					m.Elems = append(m.Elems, nftElem{Key: be16(rb.Range.Start), KeyEnd: be16(rb.Range.End),
						Verdict: &nftVerdict{Code: nftJump, Chain: fmt.Sprintf("to_n%d", remoteByName[rb.NodeName].Slot)}})
				}
				return m
			}
			pfx := fmt.Sprintf("s%d_v%d", i, st.fam)
			body.f(1, "# egress %s IPv%d: remote blocks by destination port / echo id", st.egress, st.fam)
			body.f(1, "map %s_l4 {", pfx)
			body.f(2, "typeof th dport : verdict")
			body.f(2, "flags interval")
			body.f(2, "elements = { %s }", elems)
			body.f(1, "}")
			body.f(1, "map %s_echo {", pfx)
			body.f(2, "typeof icmp id : verdict")
			body.f(2, "flags interval")
			body.f(2, "elements = { %s }", elems)
			body.f(1, "}")
			// (nft declares the echo map with the integer type of "typeof icmp
			// id"; over netlink both maps are inet_service, which nft prints
			// as the same 16-bit numbers. The kernel ignores the type.)
			tbl.Sets = append(tbl.Sets, portMap(pfx+"_l4", nftTypeInetService, false), portMap(pfx+"_echo", nftTypeInetService, false))
			eip := st.eip.String()
			// ip[6] daddr EIP meta l4proto <p>: the common prefix of the rules
			dst := func(l4 ...nftExpr) []nftExpr {
				return slices.Concat(xNfproto(st.fam), []nftExpr{xAddr(st.fam, false), xCmp(nftCmpEq, addrBytes(st.eip)), xMeta(nftMetaL4proto)}, l4)
			}
			th := func(off, l uint32) nftExpr { return xPayload(nftPayloadTransport, off, l) }
			errMap := func() nftExpr { return xLookupAnon(portMap("", nftTypeInteger, true), true, false) }
			if st.fam == 4 {
				icmpErr := xLookupAnon(anonSet(nftTypeICMPType, 1, byteKeys(3, 11, 12)...), false, false)
				rules = append(rules,
					nftRule{Text: fmt.Sprintf("ip daddr %s meta l4proto { tcp, udp, sctp } th dport vmap @%s_l4", eip, pfx),
						Exprs: dst(xLookupAnon(l4protoSet(4, false), false, false), th(2, 2), xLookupNamed(pfx+"_l4", true))},
					nftRule{Text: fmt.Sprintf("ip daddr %s icmp type echo-reply icmp id vmap @%s_echo", eip, pfx),
						Exprs: dst(xCmp(nftCmpEq, []byte{1}), th(0, 1), xCmp(nftCmpEq, []byte{0}), th(4, 2), xLookupNamed(pfx+"_echo", true))},
					// ICMP errors quoting our packet (src = EIP:port): steer by the
					// quoted source port / echo id. Assumes IHL=5 in the quote.
					nftRule{Text: fmt.Sprintf("ip daddr %s icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,64,8 0x45 @th,136,8 { 6, 17, 132 } @th,224,16 vmap { %s }", eip, elems),
						Exprs: dst(xCmp(nftCmpEq, []byte{1}), th(0, 1), icmpErr, th(8, 1), xCmp(nftCmpEq, []byte{0x45}),
							th(17, 1), xLookupAnon(anonSet(nftTypeInteger, 1, byteKeys(6, 17, 132)...), false, false), th(28, 2), errMap())},
					nftRule{Text: fmt.Sprintf("ip daddr %s icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,64,8 0x45 @th,136,8 1 @th,224,8 8 @th,256,16 vmap { %s }", eip, elems),
						Exprs: dst(xCmp(nftCmpEq, []byte{1}), th(0, 1), xLookupAnon(anonSet(nftTypeICMPType, 1, byteKeys(3, 11, 12)...), false, false), th(8, 1), xCmp(nftCmpEq, []byte{0x45}),
							th(17, 1), xCmp(nftCmpEq, []byte{1}), th(28, 1), xCmp(nftCmpEq, []byte{8}), th(32, 2), errMap())})
			} else {
				icmpErr := func() nftExpr {
					return xLookupAnon(anonSet(nftTypeICMPv6Type, 1, byteKeys(1, 2, 3, 4)...), false, false)
				}
				rules = append(rules,
					nftRule{Text: fmt.Sprintf("ip6 daddr %s meta l4proto { tcp, udp, sctp } th dport vmap @%s_l4", eip, pfx),
						Exprs: dst(xLookupAnon(l4protoSet(6, false), false, false), th(2, 2), xLookupNamed(pfx+"_l4", true))},
					nftRule{Text: fmt.Sprintf("ip6 daddr %s icmpv6 type echo-reply icmpv6 id vmap @%s_echo", eip, pfx),
						Exprs: dst(xCmp(nftCmpEq, []byte{58}), th(0, 1), xCmp(nftCmpEq, []byte{129}), th(4, 2), xLookupNamed(pfx+"_echo", true))},
					// Assumes no extension headers in the quoted IPv6 header.
					nftRule{Text: fmt.Sprintf("ip6 daddr %s icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,112,8 { 6, 17, 132 } @th,384,16 vmap { %s }", eip, elems),
						Exprs: dst(xCmp(nftCmpEq, []byte{58}), th(0, 1), icmpErr(), th(14, 1), xLookupAnon(anonSet(nftTypeInteger, 1, byteKeys(6, 17, 132)...), false, false), th(48, 2), errMap())},
					nftRule{Text: fmt.Sprintf("ip6 daddr %s icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,112,8 58 @th,384,8 128 @th,416,16 vmap { %s }", eip, elems),
						Exprs: dst(xCmp(nftCmpEq, []byte{58}), th(0, 1), icmpErr(), th(14, 1), xCmp(nftCmpEq, []byte{58}), th(48, 1), xCmp(nftCmpEq, []byte{128}), th(52, 2), errMap())})
			}
		}
	}
	for i, sv := range svcs {
		pfx := fmt.Sprintf("x%d_v%d", i, sv.fam)
		ownChain := pfx + "_own"
		rx, loc, uns := counterName(CounterRx, sv.fam, sv.egress), counterName(CounterLocal, sv.fam, sv.egress), counterName(CounterUnsteered, sv.fam, sv.egress)
		type elem struct {
			r     PortRange
			chain string
		}
		var es []elem
		for _, rb := range sv.remote {
			if rn, ok := remoteByName[rb.NodeName]; ok {
				es = append(es, elem{rb.Range, fmt.Sprintf("to_n%d", rn.Slot)})
			}
		}
		for _, r := range sv.own {
			es = append(es, elem{r, ownChain})
		}
		slices.SortFunc(es, func(a, b elem) int { return cmpRange(a.r, b.r) })
		elemText := joinMap(es, func(x elem) string { return rangeElem(x.r) + " : jump " + x.chain })
		portMap := func(name string, keyType uint32, anon bool) *nftSet {
			m := &nftSet{Name: name, Flags: nftSetInterval | nftSetMap, KeyType: keyType, KeyLen: 2, Verdict: true}
			if anon {
				m.Flags |= nftSetAnonymous | nftSetConstant
			}
			for _, x := range es {
				m.Elems = append(m.Elems, nftElem{Key: be16(x.r.Start), KeyEnd: be16(x.r.End), Verdict: &nftVerdict{Code: nftJump, Chain: x.chain}})
			}
			return m
		}
		ipKw := "ip"
		if sv.fam == 6 {
			ipKw = "ip6"
		}
		eip := sv.eip.String()
		dst := func(l4 ...nftExpr) []nftExpr {
			return slices.Concat(xNfproto(sv.fam), []nftExpr{xAddr(sv.fam, false), xCmp(nftCmpEq, addrBytes(sv.eip)), xMeta(nftMetaL4proto)}, l4)
		}
		daddr := slices.Concat(xNfproto(sv.fam), []nftExpr{xAddr(sv.fam, false), xCmp(nftCmpEq, addrBytes(sv.eip))})
		th := func(off, l uint32) nftExpr { return xPayload(nftPayloadTransport, off, l) }
		errMap := func() nftExpr { return xLookupAnon(portMap("", nftTypeInteger, true), true, false) }

		own := newChain(ownChain, nil)
		own.Rules = []nftRule{{Text: fmt.Sprintf("counter name \"%s\" accept", loc), Exprs: []nftExpr{xObjref(loc), xVerdict(nfAccept, "")}}}
		x := newChain(pfx, nil)
		x.Rules = append(x.Rules, nftRule{Text: fmt.Sprintf("%s daddr %s counter name \"%s\"", ipKw, eip, rx), Exprs: append(slices.Clone(daddr), xObjref(rx))})
		if len(es) > 0 {
			body.f(1, "# egress %s IPv%d (announce mode Service): blocks by destination port / echo id", sv.egress, sv.fam)
			body.f(1, "map %s_l4 {", pfx)
			body.f(2, "typeof th dport : verdict")
			body.f(2, "flags interval")
			body.f(2, "elements = { %s }", elemText)
			body.f(1, "}")
			body.f(1, "map %s_echo {", pfx)
			body.f(2, "typeof icmp id : verdict")
			body.f(2, "flags interval")
			body.f(2, "elements = { %s }", elemText)
			body.f(1, "}")
			tbl.Sets = append(tbl.Sets, portMap(pfx+"_l4", nftTypeInetService, false), portMap(pfx+"_echo", nftTypeInetService, false))
			if sv.fam == 4 {
				x.Rules = append(x.Rules,
					nftRule{Text: fmt.Sprintf("ip daddr %s meta l4proto { tcp, udp, sctp } th dport vmap @%s_l4", eip, pfx),
						Exprs: dst(xLookupAnon(l4protoSet(4, false), false, false), th(2, 2), xLookupNamed(pfx+"_l4", true))},
					nftRule{Text: fmt.Sprintf("ip daddr %s icmp type echo-reply icmp id vmap @%s_echo", eip, pfx),
						Exprs: dst(xCmp(nftCmpEq, []byte{1}), th(0, 1), xCmp(nftCmpEq, []byte{0}), th(4, 2), xLookupNamed(pfx+"_echo", true))},
					nftRule{Text: fmt.Sprintf("ip daddr %s icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,64,8 0x45 @th,136,8 { 6, 17, 132 } @th,224,16 vmap { %s }", eip, elemText),
						Exprs: dst(xCmp(nftCmpEq, []byte{1}), th(0, 1), xLookupAnon(anonSet(nftTypeICMPType, 1, byteKeys(3, 11, 12)...), false, false), th(8, 1), xCmp(nftCmpEq, []byte{0x45}),
							th(17, 1), xLookupAnon(anonSet(nftTypeInteger, 1, byteKeys(6, 17, 132)...), false, false), th(28, 2), errMap())},
					nftRule{Text: fmt.Sprintf("ip daddr %s icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,64,8 0x45 @th,136,8 1 @th,224,8 8 @th,256,16 vmap { %s }", eip, elemText),
						Exprs: dst(xCmp(nftCmpEq, []byte{1}), th(0, 1), xLookupAnon(anonSet(nftTypeICMPType, 1, byteKeys(3, 11, 12)...), false, false), th(8, 1), xCmp(nftCmpEq, []byte{0x45}),
							th(17, 1), xCmp(nftCmpEq, []byte{1}), th(28, 1), xCmp(nftCmpEq, []byte{8}), th(32, 2), errMap())})
			} else {
				icmpErr := func() nftExpr {
					return xLookupAnon(anonSet(nftTypeICMPv6Type, 1, byteKeys(1, 2, 3, 4)...), false, false)
				}
				x.Rules = append(x.Rules,
					nftRule{Text: fmt.Sprintf("ip6 daddr %s meta l4proto { tcp, udp, sctp } th dport vmap @%s_l4", eip, pfx),
						Exprs: dst(xLookupAnon(l4protoSet(6, false), false, false), th(2, 2), xLookupNamed(pfx+"_l4", true))},
					nftRule{Text: fmt.Sprintf("ip6 daddr %s icmpv6 type echo-reply icmpv6 id vmap @%s_echo", eip, pfx),
						Exprs: dst(xCmp(nftCmpEq, []byte{58}), th(0, 1), xCmp(nftCmpEq, []byte{129}), th(4, 2), xLookupNamed(pfx+"_echo", true))},
					nftRule{Text: fmt.Sprintf("ip6 daddr %s icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,112,8 { 6, 17, 132 } @th,384,16 vmap { %s }", eip, elemText),
						Exprs: dst(xCmp(nftCmpEq, []byte{58}), th(0, 1), icmpErr(), th(14, 1), xLookupAnon(anonSet(nftTypeInteger, 1, byteKeys(6, 17, 132)...), false, false), th(48, 2), errMap())},
					nftRule{Text: fmt.Sprintf("ip6 daddr %s icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,112,8 58 @th,384,8 128 @th,416,16 vmap { %s }", eip, elemText),
						Exprs: dst(xCmp(nftCmpEq, []byte{58}), th(0, 1), icmpErr(), th(14, 1), xCmp(nftCmpEq, []byte{58}), th(48, 1), xCmp(nftCmpEq, []byte{128}), th(52, 2), errMap())})
			}
		}
		if sv.fam == 6 {
			// neighbour discovery for the egress IP is answered by the kernel
			// where the address is local (kube-vip, kube-proxy IPVS)
			x.Rules = append(x.Rules, nftRule{Text: fmt.Sprintf("ip6 daddr %s icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } fib daddr type local accept", eip),
				Exprs: slices.Concat(dst(xCmp(nftCmpEq, []byte{58}), th(0, 1), xLookupAnon(anonSet(nftTypeICMPv6Type, 1, byteKeys(133, 134, 135, 136, 137)...), false, false)),
					xFibDaddrLocal(), []nftExpr{xVerdict(nfAccept, "")})})
		}
		x.Rules = append(x.Rules, nftRule{Text: fmt.Sprintf("%s daddr %s counter name \"%s\" drop", ipKw, eip, uns),
			Exprs: slices.Concat(daddr, []nftExpr{xObjref(uns), xVerdict(nfDrop, "")})})
		for _, c := range []*nftChain{own, x} {
			tbl.Chains = append(tbl.Chains, c)
		}
		body.f(1, "# egress %s IPv%d (announce mode Service): blocks owned by this node -> local conntrack", sv.egress, sv.fam)
		body.f(1, "chain %s {", ownChain)
		body.f(2, "%s", own.Rules[0].Text)
		body.f(1, "}")
		body.f(1, "# egress %s IPv%d (announce mode Service): steer remote blocks, keep own blocks, drop the rest", sv.egress, sv.fam)
		body.f(1, "chain %s {", pfx)
		for _, r := range x.Rules {
			body.f(2, "%s", r.Text)
		}
		body.f(1, "}")
		// packets decapsulated here (iif berth-tnl) were dispatched by the
		// node that received them; dispatching them again would count them
		// twice and, with block tables briefly out of sync between nodes,
		// could bounce them between nodes
		rules = append(rules, nftRule{Text: fmt.Sprintf("%s daddr %s iifname != \"%s\" jump %s", ipKw, eip, TunnelDev, pfx),
			Exprs: slices.Concat(daddr, xIifname(TunnelDev, true), []nftExpr{xVerdict(nftJump, pfx)})})
	}
	body.f(1, "# gateway: stateless steering before conntrack; blocks owned by this node")
	body.f(1, "# are not listed and stay with local conntrack")
	baseChain("steer", &nftBase{Type: "filter", Hook: nfInetPrerouting, Prio: nftPrioRaw, Policy: nfAccept},
		"type filter hook prerouting priority raw; policy accept;", rules)

	// A return packet that does not fit into the tunnel is answered by this
	// node with "fragmentation needed". The kernel sends it from a node
	// address (the packet was routed into the tunnel, so the egress IP does
	// not count as its local destination, even where it is one), and networks
	// that route or filter by source address do not deliver that to the
	// peer, which then never learns the path MTU. Send it from the egress
	// IP, where the peer's packet was addressed to. (IPv6: the kernel uses
	// the egress IP where it is a local address.)
	var pmtu []nftRule
	var pmtuEIPs []netip.Addr
	for _, st := range steers {
		pmtuEIPs = append(pmtuEIPs, st.eip)
	}
	for _, sv := range svcs {
		pmtuEIPs = append(pmtuEIPs, sv.eip)
	}
	slices.SortFunc(pmtuEIPs, netip.Addr.Compare)
	for _, eip := range slices.Compact(pmtuEIPs) {
		if !eip.Is4() {
			continue
		}
		// the quoted packet's destination address is the egress IP
		pmtu = append(pmtu, nftRule{Text: fmt.Sprintf("icmp type destination-unreachable icmp code frag-needed @th,192,32 0x%x ip saddr set %s", addrBytes(eip), eip),
			Exprs: slices.Concat(xNfproto(4), []nftExpr{xMeta(nftMetaL4proto), xCmp(nftCmpEq, []byte{1}),
				xPayload(nftPayloadTransport, 0, 2), xCmp(nftCmpEq, []byte{3, 4}),
				xPayload(nftPayloadTransport, 24, 4), xCmp(nftCmpEq, addrBytes(eip))}, xSaddr4Set(eip))})
	}
	body.f(1, "# \"fragmentation needed\" for return traffic that does not fit into the tunnel: from the egress IP")
	baseChain("pmtu", &nftBase{Type: "filter", Hook: nfInetLocalOut, Prio: nftPrioRaw, Policy: nfAccept},
		"type filter hook output priority raw; policy accept;", pmtu)

	var w nftWriter
	w.f(0, "# managed by berth (node %s); updated in place, do not edit", s.NodeName)
	w.f(0, "table %s %s {", NFTFamily, NFTTable)
	w.b.WriteString(body.b.String())
	w.f(0, "}")
	return w.b.String(), tbl, counters
}

// podGroup is a set of local pods (one family) selected by exactly the same
// set of egresses.
type podGroup struct {
	names    []string                     // egress names
	pods     []netip.Addr                 // sorted
	egs      []DestEgress                 // input of FlattenDestinations
	excluded []netip.Prefix               // union of the hard exclusions of the egresses
	chain    map[string]string            // egress name -> its SNAT chain
	guard    map[string]string            // egress name -> its guard chain
	policy   map[string]UnavailablePolicy // egress name -> onUnavailable
}

// podGroups groups the local pods of family fam by the set of egresses
// (with an egress IP of that family) that select them. Egresses without an
// active port block take part (inactive) but never produce a verdict.
func podGroups(s State, fam int) []podGroup {
	type key = string
	sel := map[netip.Addr][]int{} // pod -> egress indices
	for i, e := range s.Egresses {
		for _, f := range e.Families {
			if f.Family != fam {
				continue
			}
			for _, ip := range f.LocalPodIPs {
				if !slices.Contains(sel[ip], i) {
					sel[ip] = append(sel[ip], i)
				}
			}
		}
	}
	groups := map[key]*podGroup{}
	var keys []key
	for ip, idx := range sel {
		slices.Sort(idx)
		k := fmt.Sprint(idx)
		g, ok := groups[k]
		if !ok {
			g = &podGroup{chain: map[string]string{}, guard: map[string]string{}, policy: map[string]UnavailablePolicy{}}
			for _, i := range idx {
				e := s.Egresses[i]
				for _, f := range e.Families {
					if f.Family != fam {
						continue
					}
					g.names = append(g.names, e.Name)
					g.egs = append(g.egs, DestEgress{Name: e.Name, Destinations: f.Destinations, Bypass: f.BypassCIDRs,
						Active: len(f.ActiveBlocks) > 0, Policy: f.OnUnavailable})
					g.excluded = append(g.excluded, f.ExcludedCIDRs...)
					g.chain[e.Name] = fmt.Sprintf("e%d_v%d", i, fam)
					g.guard[e.Name] = fmt.Sprintf("u%d_v%d", i, fam)
					g.policy[e.Name] = f.OnUnavailable
				}
			}
			g.excluded = mergePrefixes(g.excluded)
			groups[k] = g
			keys = append(keys, k)
		}
		g.pods = append(g.pods, ip)
	}
	slices.Sort(keys)
	out := make([]podGroup, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		slices.SortFunc(g.pods, netip.Addr.Compare)
		out = append(out, *g)
	}
	return out
}
