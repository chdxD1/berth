# The return tunnel: VXLAN

Return traffic for an egress IP arrives on a gateway node, which forwards each packet to the node
that owns its destination port. That hop is the only place where Berth tunnels. It is **VXLAN
(RFC 7348) on a dedicated UDP port, between node addresses, over IPv4 or IPv6**. This page describes
the tunnel, the settings and network requirements that come with it, and the other transports that
were looked at.

- [What it looks like](#what-it-looks-like)
- [Settings and requirements](#settings-and-requirements)
- [Next to the CNI's own tunnels](#next-to-the-cnis-own-tunnels)
- [Why VXLAN: the transports considered](#why-vxlan-the-transports-considered)
- [Kernel details](#kernel-details)
- [Tested](#tested)

## What it looks like

```
world --> gateway node                                    owning node --> pod
          nft: port -> mark                               conntrack: reverse NAT
          rule: mark -> table N                           nft: only egress IPs
          route: default via berth-tnl                    berth-tnl: decapsulate
                 encap dst <owning node>                        ^
                     |                                          |
                     +------ UDP 4797, VXLAN, VNI 83 -----------+
                             outer: gateway address -> owning node's address
                             inner: world -> egress IP, unchanged
```

Every node that owns a port block or steers has one device, `berth-tnl`:

- **VXLAN in `external` (collect_md) mode.** The device has no remote address of its own. On the
  gateway the route that forwards a packet names the destination (`encap ip dst <node>` or `encap ip6
  dst <node>`), so one device reaches every node, over both address families. On the owning node the
  same device decapsulates whatever arrives on the port.
- **The outer addresses are node addresses**: the InternalIP a node publishes in its `PortBlock`
  objects (`spec.nodeAddress`), and the gateway's address towards it. The network between the nodes
  sees ordinary UDP between nodes. Nothing has to be routed or announced for the tunnel.
- **The inner packet is the reply as it arrived**, IPv4 or IPv6, whatever the underlay is: an
  IPv4-only cluster can carry an IPv6 egress IP and the other way round.
- **The UDP source port is a hash of the inner flow** (the kernel's default), so ECMP between the
  nodes and receive-side scaling on the owning node spread the flows.

After decapsulation the packet enters the stack on `berth-tnl`, the node's connection tracking
reverses the NAT, and the packet is routed to the pod like any other. A rule in Berth's nftables
table drops what arrives on `berth-tnl` for anything but an egress IP, so the tunnel port gives no
other way into the node or its pods than the egress IP itself does.

## Settings and requirements

| Agent flag | Default | Meaning |
|---|---|---|
| `--tunnel-port` | `4797` | UDP port of the tunnel. The same on every node. |
| `--tunnel-family` | `auto` | Which InternalIP of the node other nodes send its return traffic to: `ipv4`, `ipv6`, or `auto` for the node's first InternalIP (its primary family). |

- **Allow UDP `4797` between the nodes** (security groups, host firewalls), as for the CNI's own
  overlay. Only nodes need to reach it.
- **No requirement on the address family of the network between the nodes.** Each node chooses the
  family of its own endpoint, and a gateway encapsulates per owning node in the family of that
  node's address; it needs a route to it. (Tested with all nodes on IPv4 and all nodes on IPv6, not
  with a mix.) A `PortBlock` keeps the address it was claimed with: after `--tunnel-family` is
  changed, gateways may keep sending to a node's old address until the blocks it claimed before
  are released.
- **Overhead**: 50 bytes over IPv4, 70 bytes over IPv6. The gateway sets the MTU of `berth-tnl` to
  the MTU of the device towards the nodes minus that, and answers larger packets with "fragmentation
  needed" / "packet too big", so the outside peer learns the path MTU (measured: 1450 and 1430 with
  1500-byte links).
- **Linux**: VXLAN in `external` mode and tunnel routes exist since 4.3, which is older than what
  the rest of the agent needs. Module: `vxlan` (loaded on demand).
- A node without an InternalIP of the family `--tunnel-family` names does not take part (event
  `NoTunnelAddress` on the Node).

## Next to the CNI's own tunnels

A second VXLAN device cannot share a UDP port with a collect_md one, so Berth uses its own port and
never touches the CNI's device:

| CNI | Its tunnel | Port / protocol | `berth-tnl` (UDP 4797) next to it |
|---|---|---|---|
| kindnet | none (routes) | | no interaction |
| Calico, VXLAN or VXLANCrossSubnet | `vxlan.calico`, `vxlan-v6.calico` | UDP 4789 | separate socket and device |
| Calico, IP-in-IP | `tunl0` | IP protocol 4 | nothing shared (not tested; see [below](#why-vxlan-the-transports-considered) for why Berth does not use IP-in-IP itself) |
| Calico eBPF data plane | as above | | the outer packet is host traffic between two nodes; the inner packet is handled by the stack as before |
| Cilium, tunnel routing | `cilium_vxlan` (or `cilium_geneve`, not tested) | UDP 8472 (6081) | separate socket and device |
| Cilium, kube-proxy replacement (legacy and eBPF host routing, veth and netkit) | as above | | Cilium attaches its programs to `eth0` (and, on the gateway node, to `berth-eip`), not to `berth-tnl` |

Other properties that matter next to a CNI:

- The outer packet is sent by the node itself, from its own address, so it passes the CNI's
  masquerading and policy like any host traffic. The steering mark of the inner packet is inside
  Berth's mark mask (`--fwmark-mask`), which is chosen clear of the marks kube-proxy, Calico and
  Cilium use.
- `berth-tnl` has no IPv6 address and one IPv4 address that is never used on the wire
  (`169.254.255.83/32`, scope host, needed for the kernel's reverse-path check). It has no route in
  the main table. Reverse-path filtering is set to loose **on this device only**; the node-wide
  setting is not changed.
- The results per CNI are in [Tested](#tested).
- Not a CNI matter, but the same idea: any other VXLAN or Geneve user on the node (Flannel on
  8472, Antrea on 4789 or 6081, OVN-Kubernetes on 6081) keeps its port; if one of them uses 4797,
  set `--tunnel-port`.

## Why VXLAN: the transports considered

What the hop needs:

1. IPv4 and IPv6 packets inside, over an IPv4 or an IPv6 network, in any combination.
2. One stateless device on the gateway for all nodes, with the destination chosen per packet by
   policy routing (fwmark → table → route). No per-node tunnel devices.
3. A packet that, after decapsulation, passes netfilter `PREROUTING` of the owning node, where
   connection tracking reverses the NAT.
4. No conflict with what the CNI and other components on the node already do with the same protocol.
5. Passes common networks: cloud VPCs, firewalls that only know TCP, UDP and ICMP.
6. Nothing to configure in the network, and no kernel newer than what distributions ship.

| Transport | 1: families | 2: one device | 4: coexistence | 5: networks | Verdict |
|---|---|---|---|---|---|
| **SRv6** (`End.DT46` on the node, IPv6-in-IPv6 without SRH from the gateway): what Berth used before | IPv6 underlay only | yes | needs a SID prefix beside the node addresses, `net.vrf.strict_mode=1` (no two VRFs may share a table), a VRF | IPv6 with next header 4 / 41 to an address that is no node address | Works, but asks for an IPv6 network between the nodes and for kernel features few clusters use. Replaced. |
| **IP-in-IP** (`ipip`, `ip6tnl`, `sit`) | four device types for the four combinations; `sit` has no collect_md mode | one collect_md device per type and network namespace | **conflicts**: a collect_md `ipip` device takes the packets of Calico's `tunl0` ([measured](#kernel-details)); Cilium's IP-in-IP modes use collect_md devices of their own (`cilium_ipip4`, `cilium_ipip6`; as far as known, not tried), and a second one cannot exist | IP protocols 4 and 41 are filtered in some clouds and need source/destination checks off in others | Rejected: cannot share a node with the CNIs that use the same protocol. |
| **GRE** (`gre`, `ip6gre`) | both inside; one device type per underlay family | one collect_md device per type and namespace | conflicts with any other GRE user on the node | IP protocol 47: filtered in some clouds | Rejected for 5. |
| **FoU / GUE** (IP-in-IP inside UDP; what Coil uses inside pods) | as IP-in-IP | as IP-in-IP | after the UDP header is removed, the packet goes through the same `ipip` / `ip6tnl` tunnel lookup as plain IP-in-IP: same conflict | UDP: fine | Rejected for 4. |
| **VXLAN** (RFC 7348) | both inside, both underlays, **one device** | yes (collect_md) | own UDP port: separate socket, nothing shared with the CNI's VXLAN | UDP: fine | **Chosen.** Costs an inner Ethernet header (14 bytes, and per-node inner MAC addresses, see below). |
| **VXLAN-GPE** (`vxlan gpe external`) | as VXLAN, without the inner Ethernet header | yes | as VXLAN | UDP: fine | Works in the kernel. Not chosen: an expired Internet-Draft rather than the VXLAN every tool and NIC knows. |
| **Geneve** (RFC 8926) with `innerprotoinherit` | as VXLAN-GPE | yes | own UDP port | UDP: fine | Would do the same job without Ethernet inside; needs Linux 5.18 for bare IP payloads. Not chosen for 6. |
| **No tunnel**: the gateway rewrites the destination MAC (direct return) | n/a | n/a | n/a | only when gateway and owning node share a layer-2 segment | Rejected: announce mode `Service` with BGP puts gateways anywhere. |

So the choice is between the UDP encapsulations, and among them plain VXLAN is the one with the
widest support: every kernel, every capture tool, NIC offloads, and it is what the CNIs themselves
use between nodes.

## Kernel details

Verified on Linux 6.18 with [hack/spike/vxlan.sh](../hack/spike/vxlan.sh) (network namespaces, no
root needed) and in the kind suite. [observed] marks what a test showed; the kernel function named
with it is where the behaviour comes from as far as known (the 6.18 source was not checked line by
line).

**On the gateway**, per owning node in mark slot *s* (routing table *N*):

```
ip neigh replace 169.254.0.<s> lladdr <MAC of the node's berth-tnl> dev berth-tnl nud permanent
ip -6 neigh replace fe80::<s>  lladdr <the same>                    dev berth-tnl nud permanent
ip route replace throw <node address> table N
ip -4 route replace default encap ip id 83 dst <node address> ttl 64 via 169.254.0.<s> dev berth-tnl onlink table N
ip -6 route replace default encap ip id 83 dst <node address> ttl 64 via fe80::<s> dev berth-tnl table N
ip rule add pref 100 fwmark <mark of s>/<mask> lookup N       # both families
```

(`encap ip6 id 83 dst <node address> hoplimit 64 csum` when the node address is IPv6.)

- **Inner MAC addresses.** VXLAN carries Ethernet frames. The owning node accepts a frame only if
  its destination is the MAC address of its `berth-tnl`, and [observed] a VXLAN device drops a frame
  whose *source* is its own address (loop protection, `vxlan_set_mac`), so the nodes cannot
  all use one fixed address. Each node's address is derived from its node name (a hash, locally
  administered), which the gateway already knows from the `PortBlock`. Nothing is learned or
  published. The gateway reaches it through an on-link next hop that exists only as a
  permanent neighbour entry; the next-hop addresses (`169.254.0.0` + slot, `fe80::` + slot) never
  appear in a packet.
- **The throw route.** VXLAN looks up the route to the remote node with the mark of the packet it
  encapsulates (`udp_tunnel_dst_lookup`). The steering mark sends that lookup into table *N* again,
  to the default route through `berth-tnl`: [observed] without the throw route every packet is
  dropped as a circular route (`tx_errors` and `collisions` of the device count, `NOTHROW=1` in the
  script). With it the lookup falls through to the main table.
- **Checksums.** Over IPv6 the route asks for a UDP checksum (`csum`): [observed] without it the
  owning node drops every packet (a VXLAN device accepts IPv6 UDP without a checksum only when
  created with `udp6zerocsumrx`). Over IPv4 the checksum is zero, as with other VXLAN users.
- **Path MTU.** The inner packet is forwarded into a device with a smaller MTU, so the gateway's
  normal forwarding path answers with ICMP "fragmentation needed" / ICMPv6 "packet too big"
  [observed: the outside peer's route cache shows 1450 / 1430].
  The kernel sends the IPv4 message from a node address; the `pmtu` chain (output hook) rewrites its
  source to the egress IP, because networks that route or filter by source address do not deliver a
  message from the node address to the peer [observed: without the rule the download of a full-size
  response hung]. Over IPv6 the kernel uses the egress IP itself where it is a local address
  (kube-vip); elsewhere the message leaves from the node address [inferred, not measured].

**On the owning node:**

```
ip link add berth-tnl address <MAC> type vxlan external dstport 4797 nolearning
ip link set berth-tnl addrgenmode none up
ip addr replace 169.254.255.83/32 dev berth-tnl scope host
sysctl net.ipv4.conf.berth-tnl.rp_filter=2
```

- **Reverse-path filter.** The decapsulated packet has the outside peer as source and arrives on
  `berth-tnl`, which no route to the peer uses: strict mode would drop it, so the device is in loose
  mode. [observed] A device **without an IPv4 address** fails the check in loose mode too, unless
  `rp_filter` is 0 for the device *and* for `all` (`__fib_validate_source`); hence the address.
  It has scope host and is link-local, so it is never chosen as a source address.
- **No VRF.** The SRv6 decapsulation needed one (`End.DT46 vrftable`). Putting `berth-tnl` into
  that VRF, with the address on the VRF as before, was tried and brings nothing: [observed] IPv4
  replies were dropped on the owning node while IPv6 passed, which fits the reverse-path check
  being applied to the device the packet arrived on (the tunnel device, without an address) and not
  to the VRF. The agent removes a `berth-vrf` an older version left.
- **`addrgenmode none`.** With a link-local address the kernel would send neighbour discovery and
  MLD through the device, which has no destination for them (transmit errors).
- **One device for both directions.** [observed] A second collect_md VXLAN device on the same port
  is refused (`A VXLAN device with the specified VNI already exists`), so the device that
  encapsulates on a gateway is the one that decapsulates on the same node.

**IP-in-IP next to Calico** [observed], the reason for criterion 4 above: two namespaces with a
Calico-style `tunl0` each (route via the peer `onlink`) ping each other through IP-in-IP. After `ip
link add x type ipip external; ip link set x up` on the receiver the ping is lost: the packet is
counted on the new device, not on `tunl0` (`ip_tunnel_lookup` prefers the collect_md device to the
fallback device). A second collect_md device of the same type is refused (`File exists`), also for
`ip6tnl` and `gre`.

## Tested

Kind, three nodes, dual-stack egress IPs, so every run carries IPv4 and IPv6 inside the tunnel;
counts per group, versions and the three failures (none of them in the tunnel) are in
[compatibility.md](compatibility.md#vxlan-return-tunnel).

| CNI | IPv4 underlay | IPv6 underlay |
|---|---|---|
| kindnet + kube-proxy | full suite without `svc-*`: 411/0/3 | alloc, matrix, negative, ICMP errors, bulk, failover, restart: 216/0 |
| Calico (iptables), VXLANCrossSubnet pools | all but `metrics` and `svc-*`: 372/0/3 | matrix, negative, ICMP errors, bulk: 45/0 |
| Calico eBPF, `natOutgoing` enabled | matrix, negative, ICMP errors, bulk, destinations: 138/0 | not run |
| Calico eBPF, `natOutgoing` disabled, `--bpf-divert=on` | matrix, ICMP errors, bulk pass; 52/2 (unselected pods keep their pod IP, as before) | not run |
| Cilium with kube-proxy (tunnel routing, VXLAN) | all but `metrics` and `svc-*`: 372/0/3 | matrix, negative, ICMP errors, bulk: 45/0 |
| Cilium KPR, `bpf.hostLegacyRouting=true` | matrix, negative, ICMP errors, bulk, destinations, restart: 263/1, restart rerun 126/0 | not run |
| Cilium KPR, eBPF host routing, `--bpf-divert=on`, veth | matrix, negative, ICMP errors, bulk, destinations, restart: 273/0 | not run |
| the same with netkit | matrix, negative, ICMP errors, bulk: 54/0 | not run |

Not tested with the VXLAN tunnel: announce mode `Service` on a cluster (MetalLB, kube-vip; the
dataplane part is covered by a root test on a real kernel), Calico with IP-in-IP pools, Cilium with
Geneve or native routing, clusters whose nodes use different underlay families, and any network
other than kind's single layer-2 segment.

Unit and kernel tests: `go test ./internal/dataplane` renders the routes, neighbour entries and
rules for both underlay families (golden files `gateway.ip`, `gateway_v4.ip`); as root in a
scratch network namespace (`BERTH_NETNS_TEST=1`) it applies them over netlink, reads them back,
compares with iproute2's view and sends packets through the tunnel device.
