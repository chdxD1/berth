# Attracting the egress IP: announce modes

Berth's source nodes send their packets directly with the egress IP as source. The return traffic
has to reach *some* node that knows the block table; that node steers each packet statelessly to the
node owning the port (see the [README](../README.md#the-idea)). How the egress IP is attracted to the
cluster is selected per `EgressNAT` with `spec.announce.mode`:

| | `Builtin` (default) | `Service` |
|---|---|---|
| Who announces | berth: the elected gateway answers ARP / NDP (proxy entries) and sends gratuitous ARP / unsolicited NA on takeover | a load-balancer implementation (MetalLB, kube-vip, ...) for a `LoadBalancer` Service berth creates |
| Nodes receiving return traffic | one (Lease per `EgressNAT`) | whatever the implementation sends traffic to: one node in layer 2 mode, **several at once with BGP ECMP** |
| Nodes that steer | the gateway | every node of `gatewayNodeSelector` |
| Network | one shared layer-2 segment | anything the implementation supports (L2, BGP to routers) |
| Dependencies | none | a load-balancer implementation |

- [API](#api)
- [How Service mode works](#how-service-mode-works)
- [Node selection per implementation](#node-selection-per-implementation)
- [The egress IP as a local address](#the-egress-ip-as-a-local-address)
- [kube-proxy and CNIs](#kube-proxy-and-cnis)
- [Setup per implementation](#setup-per-implementation)
- [Status, events, metrics](#status-events-metrics)
- [Switching modes](#switching-modes)
- [Supported matrix (tested)](#supported-matrix-tested)
- [Limitations](#limitations)
- [Could Builtin mode be removed?](#could-builtin-mode-be-removed)

## API

```yaml
apiVersion: egress.berth.dev/v1alpha1
kind: EgressNAT
metadata:
  name: web-egress
spec:
  egressIPs: ["198.51.100.10", "2001:db8:100::10"]
  podSelector: {matchLabels: {app: web}}
  gatewayNodeSelector: {node-role.kubernetes.io/egress: ""}   # the nodes that may attract and steer
  announce:
    mode: Service                       # Builtin (default) | Service
    service:                            # all optional, passed through to the Service
      loadBalancerClass: kube-vip.io/kube-vip-class
      annotations: {}                   # added; an entry wins over the controller's request annotations
      labels: {}                        # e.g. for an implementation's service selectors
      externalTrafficPolicy: Local      # Local (default) | Cluster
      ipFamilyPolicy: RequireDualStack  # default: RequireDualStack with two egress IPs, else SingleStack
```

The controller requests exactly the egress IPs with the annotations of the implementations it knows,
all set to the egress IPs (comma separated): `metallb.io/loadBalancerIPs` (MetalLB >= 0.14),
`kube-vip.io/loadbalancerIPs` (kube-vip >= 0.5.12) and `lbipam.cilium.io/ips` (Cilium LB IPAM).
Implementations that are not installed ignore them. `spec.loadBalancerIP` is not used (deprecated, single
stack only).

## How Service mode works

**Control plane.** For every valid `EgressNAT` in mode `Service` the controller owns one Service in its
own namespace (`berth-system`), named `berth-<egressnat>` (shortened with a hash if needed), with an owner
reference to the `EgressNAT`:

- `type: LoadBalancer`, no selector, `allocateLoadBalancerNodePorts: false`, the IP families of the egress
  IPs, `externalTrafficPolicy: Local` (default);
- the label `service.kubernetes.io/service-proxy-name: berth` (overridable through
  `announce.service.labels`): kube-proxy (all modes) and Cilium's kube-proxy replacement **ignore Services
  with this label**, so nothing programs forwarding rules for the egress IPs. Load-balancer
  implementations do not look at the label (checked in the MetalLB 0.16.1 and kube-vip 1.3.1 sources and in
  the e2e runs). See [kube-proxy and CNIs](#kube-proxy-and-cnis);
- one declared port, TCP 9 (or another port outside the egress' port range), because a Service needs one.
  It is never used;
- EndpointSlices maintained by the controller (`endpointslice.kubernetes.io/managed-by:
  berth-controller.egress.berth.dev`), one per family, with **one endpoint per node of
  `gatewayNodeSelector`**: address = the node's InternalIP, `nodeName` = the node, `ready`/`serving` while
  the node is Ready, its berth agent pod is Ready **and the agent reports that it has synced the egress**:
  the agent lists the Service-mode egresses it is eligible for in the annotation `egress.berth.dev/steering`
  on its own pod, written after the dataplane apply of the sync that saw them (steering is installed for
  every egress IP that is assigned at that point). A node is thus not announced before its agent knows the
  egress. The report is deliberately not tied to the assignment: kube-vip (`svc_election`) assigns the
  address only once a node with a ready endpoint is elected, so waiting for the assignment would deadlock.
  When the address gets assigned the agents add the steering within their next sync (about a second).

The controller reads the Service's `status.loadBalancer.ingress` and reports it in
`status.loadBalancer`, the condition `LoadBalancerAssigned` (with an event on every change) and
`status.steeringNodes` (the ready endpoints while at least one egress IP is assigned). **An egress IP
the implementation did not assign is not steered** by any node (an assigned address that is not an
egress IP is reported in the condition message and ignored).

**Data plane.** There is no election. Every node of `gatewayNodeSelector` steers each assigned family:

- nothing is attracted by berth: no proxy ARP / NDP entry, no `berth-eip` dummy device or route to it, no
  gratuitous ARP / unsolicited NA;
- every packet to the egress IP is dispatched in a raw-priority prerouting chain (before conntrack):
  a port / echo id / quoted port of an ICMP error in **another node's block** is marked, untracked and
  routed into the tunnel to that node (as in Builtin mode); a port in **one of this node's blocks** goes to
  its own conntrack, which reverses the SNAT; **everything else is dropped** (counted), so it cannot be
  forwarded back upstream (a loop between router and node);
- neighbour discovery for the egress IP is let through only where the address is local (`fib daddr type
  local`, the kube-vip case below);
- an unsolicited connection to an own block (conntrack `new`/`invalid`, not untracked) that would be
  forwarded is dropped in the forward hook, also on source nodes that do not steer (a packet steered to
  them by another node);
- a packet decapsulated on the owning node is not dispatched a second time;
- a node that stops being eligible (label removed, IP unassigned) keeps steering for `--steer-grace`
  (10 s) while the implementation withdraws the announcement.

Because steering is stateless, it does not matter which node a reply arrives on: in the BGP test the
router spread the replies of one egress IP over three nodes, each forwarding the flows of the other
nodes' blocks and keeping its own.

## Node selection per implementation

The one generic mechanism is the EndpointSlices with `nodeName` plus `externalTrafficPolicy: Local`:
implementations announce a `Local` Service only from nodes with a ready (serving) local endpoint, so
`gatewayNodeSelector` decides. Agent pods as endpoints would not work (one DaemonSet for all egresses,
no per-egress node filter), and implementation-specific node selectors would have to be kept in sync
for every implementation.

| Implementation | Mode | Which nodes announce (eTP Local) | Verified |
|---|---|---|---|
| MetalLB 0.16 | layer 2 | one node, elected per address among the nodes with a ready local endpoint (memberlist for liveness); v4 and v6 may be announced by different nodes | yes (e2e `svc-l2`) |
| MetalLB 0.16 (FRR-K8s) | BGP | every node with a ready local endpoint advertises a /32, /128 with itself as next hop -> ECMP on the router | yes (e2e `svc-bgp`) |
| kube-vip 1.3 | ARP (`svc_election`) | the per-Service leader, elected only among nodes with a serving local endpoint (kube-vip reads EndpointSlices by default and compares `nodeName`); it binds the VIP to `vip_interface` on the leader | yes (e2e `svc-kubevip`) |
| kube-vip 1.3 | BGP (`svc_election=false`) | every node with a serving local endpoint advertises the route; the address is not bound (`bgpAttachIPToInterface` off) | yes (e2e `svc-kubevip`: a node leaving the selector lost its route) |
| Cilium LB IPAM + L2 announcements / BGP control plane | | not tried (Cilium as CNI with MetalLB was tested) | no |

Notes:

- MetalLB and other implementations honour `node.kubernetes.io/exclude-from-external-load-balancers`;
  kubeadm sets it on control-plane nodes. Such a node can be in `gatewayNodeSelector` (it steers if
  traffic arrives) but is never announced from. The e2e groups that want three announcing nodes remove
  the label from the kind control-plane node for their duration.
- With `externalTrafficPolicy: Cluster` node selection is left to the implementation (MetalLB L2 elects
  among all speakers, BGP announces from all); nodes outside `gatewayNodeSelector` then receive return
  traffic they do not steer (it is forwarded per their routing table, not dropped). The `Valid` condition
  carries a warning. Use it only together with the implementation's own node selectors.

## The egress IP as a local address

Steering relies on policy routing by fwmark. The rule `0: from all lookup local` is evaluated first, so a
steered packet whose destination is a local address of the receiving node would be delivered locally
instead of being routed into the tunnel. Where that happens:

| Who | Egress IP local? |
|---|---|
| MetalLB (L2 and BGP) | no: the speaker answers ARP/NDP itself or advertises a route |
| kube-vip ARP | yes, on the leader: the VIP is added to the interface (`vip_interface`) |
| kube-vip BGP | no by default (`bgpAttachIPToInterface` off; it is local where that is on) |
| kube-proxy IPVS mode | no, because of the `service-proxy-name` label. Without it every LoadBalancer IP is bound to `kube-ipvs0` on every node; steering worked then too (e2e run `ipvs-svc-1`, before the label was introduced, see [compatibility.md](compatibility.md#announce-mode-service)) |
| kube-proxy iptables / nftables mode | no |

**Solution:** on a node that steers in Service mode the fwmark rules are installed at **priority 0, in
front of the local rule**. A new rule is always inserted behind the existing rules of its priority, so the
agent re-adds the local rule (same protocol) behind its own rules and then deletes the first one: at
every moment a local rule exists, it stays at priority 0 (tools that look for it still find it), and the
agent repeats this on every sync if something reorders the rules. Only packets carrying a steering mark
(inside berth's mark mask, which is chosen clear of kube-proxy, Cilium and Calico) match the rules, so
nothing else changes. A CNI that has already moved the local rule (Cilium does so for its proxy rules) is
left alone: the rules at priority 0 are in front of it anyway. In Builtin mode nothing changed (priority
100, local rule untouched). `berth cleanup` removes the rules and leaves the local rule where it is.

Forwarding a packet whose destination is local works once the route lookup returns the tunnel route
(verified for IPv4 and IPv6: `TestNetnsServiceMode` sends real packets from a second namespace with the
egress IP local and not local, and shows the negative control: with the local rule in front, `ip route get
... mark` resolves to `local`). Alternatives considered and rejected:

- nft `fwd` in the netdev ingress hook, with a tunnel metadata object per owning node: it pushes the
  received Ethernet header back before transmitting, so the inner frame would carry the wrong
  addresses for the owning node's VXLAN device (rejected when the tunnel was a layer-3 device, which
  cannot take the header at all; not tried again with VXLAN);
- tc flower + `tunnel_key` + `mirred`: possible for ports, but ICMP echo ids and the ports quoted in ICMP
  errors need u32 offsets or BPF, and it duplicates the block table into a second classifier;
- moving the local rule to another priority (what Cilium does): works too, but changes the system-wide
  rule order visibly and collides with components that manage that rule.

Effects of a local egress IP on the rest of the node (kube-vip leader):

- replies for the node's **own blocks** are de-NATed by conntrack in prerouting before the routing
  decision, so they reach the pod as before (`svc-kubevip` matrix);
- an unsolicited connection to the egress IP is delivered locally there (nothing listens: a TCP RST or
  ICMP port unreachable from the egress IP) instead of being dropped in the forward hook;
- the node's own traffic: the address is a secondary address of the interface; IPv4 source selection
  keeps the primary address. With IPv6 a /128 on the uplink could be chosen as source by RFC 6724 rules
  for some destinations; that is a property of kube-vip, not of berth (berth's NAT only applies to pod
  traffic and the leak guard is unaffected).

## kube-proxy and CNIs

Because of the `service.kubernetes.io/service-proxy-name: berth` label, kube-proxy and Cilium's kube-proxy
replacement leave the Service alone (e2e: no iptables, ip6tables or nftables rule of kube-proxy mentions the
egress IPs and `kube-ipvs0` holds none of them, on kindnet with iptables, nftables and IPVS mode, Calico and
Cilium with kube-proxy).

Why the label is needed:

- **Cilium with kube-proxy replacement** handles LoadBalancer IPs in its BPF program on the uplink (tc
  ingress), before netfilter. Without the label it dropped every TCP/UDP/SCTP reply to the egress IP
  (`cilium-dbg monitor --type drop`: `drop (Service backend not found) ... bpf_host.c:510 ...
  [world]:9003 -> [egress IP]:22472 tcp SYN, ACK`); only ICMP passed (run `cilium-kpr-svc-1`: svc-l2 matrix
  0 of 18 TCP/UDP/SCTP checks). With the label it works like everywhere else.
- **kube-proxy IPVS** binds every LoadBalancer IP to `kube-ipvs0`, making the egress IP local on every
  node. That is handled (previous section), but there is no reason to have it.
- **kube-proxy iptables / nftables** would install DNAT rules for `<egress IP>:9`; they never matched
  berth's traffic (steered packets are untracked, replies belong to existing connections, the rest is
  dropped in raw prerouting before kube-proxy's chains), but they are not needed either.

Without kube-proxy rules for the Service the health check node port of a `Local` Service is not served;
MetalLB and kube-vip do not use it.

## Setup per implementation

The e2e harness (`hack/e2e/announce.sh`) contains working configurations for all of these.

**MetalLB, layer 2:** an `IPAddressPool` containing the egress IPs (`autoAssign: false` keeps it out of
automatic assignment) and an `L2Advertisement` for it. No `loadBalancerClass` needed.

```yaml
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: egress, namespace: metallb-system}
spec: {addresses: [192.0.2.200/32, 2001:db8::200/128], autoAssign: false}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: egress, namespace: metallb-system}
spec: {ipAddressPools: [egress]}
```

**MetalLB, BGP (dual stack: FRR-K8s mode, the native mode has no IPv6 BGP):** a pool, a
`BGPAdvertisement` and one `BGPPeer` per address family; the router needs multipath (FRR: `maximum-paths`,
and for per-flow spreading a layer-4 hash, Linux `net.ipv{4,6}.fib_multipath_hash_policy=1`).

```yaml
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: egress, namespace: metallb-system}
spec: {addresses: [198.51.100.10/32, 2001:db8:100::10/128], autoAssign: false}
---
apiVersion: metallb.io/v1beta1
kind: BGPAdvertisement
metadata: {name: egress, namespace: metallb-system}
spec: {ipAddressPools: [egress]}
---
apiVersion: metallb.io/v1beta2
kind: BGPPeer
metadata: {name: router-v4, namespace: metallb-system}
spec: {myASN: 64513, peerASN: 64512, peerAddress: 172.18.255.226}
---
apiVersion: metallb.io/v1beta2
kind: BGPPeer
metadata: {name: router-v6, namespace: metallb-system}
spec: {myASN: 64513, peerASN: 64512, peerAddress: "fc00:f853:ccd:e793::fe"}
```

**kube-vip:** services enabled with per-Service election for ARP (`svc_enable=true`,
`svc_election=true`, `vip_arp=true`, `vip_interface=<uplink>`), or `bgp_enable=true` with `bgp_peers`
(IPv6 peers in brackets: `[2001:db8::1]:64512::false`). Set
`announce.service.loadBalancerClass: kube-vip.io/kube-vip-class` when kube-vip shares the cluster with
another implementation (kube-vip also handles Services without a class).

In every case: the egress IPs must not be used by anything else, and the network must accept packets with
the egress IP as source from every source node (see the README).

## Status, events, metrics

```console
$ kubectl get enat web-egress -o wide
NAME         EGRESSIPS                              ANNOUNCE   GATEWAY   V4 BLOCKS   V6 BLOCKS   AGE   STEERING
web-egress   ["198.51.100.10","2001:db8:100::10"]   Service              3           3           5m    ["node-a","node-b","node-c"]
```

- `status.loadBalancer.{service,ingressIPs}`, `status.steeringNodes`, condition `LoadBalancerAssigned`
  (`Assigned`, `Pending`, `PartiallyAssigned`); events `LoadBalancerAssigned` / `LoadBalancerNotAssigned`
  and `ServiceError`. `status.gatewayNode` and the `GatewayElected` condition are Builtin only.
- Metrics ([monitoring.md](monitoring.md)): agent `berth_node_is_gateway` (1 on every steering node),
  `berth_steering_packets_total{result=received|local|dropped}`; controller `berth_egress_announce_mode`,
  `berth_egress_steering_nodes`, `berth_egress_lb_ip_assigned`.

## Switching modes

`spec.announce.mode` can be changed on a live `EgressNAT`. Port blocks are not touched (same names and
UIDs, e2e `svc-switch`), so established connections keep their source ports. Builtin -> Service: the
lease is released, the old gateway removes its proxy entries and dummy device, the Service is created and
the implementation starts announcing; a connection waits for the neighbour (or route) change like during
a gateway failover. Service -> Builtin: the Service is deleted (the implementation withdraws), a gateway
is elected and announces itself with gratuitous ARP / unsolicited NA. The measured gaps are in
[compatibility.md](compatibility.md#announce-mode-service).

## Supported matrix (tested)

All PASS/FAIL per group from fresh clusters with the final code (commit `35496ee`); every cell covers
IPv4 and IPv6 and, for the matrix, TCP, UDP, SCTP and ICMP from pods on all three nodes.

| CNI / kube-proxy | MetalLB L2 (`svc-l2`) | MetalLB BGP + ECMP (`svc-bgp`) | drops (`svc-drop`) | kube-vip ARP + BGP (`svc-kubevip`) | mode switch (`svc-switch`) |
|---|---|---|---|---|---|
| kindnet, kube-proxy iptables | 82/0 | 103/0 | 6/0 | 71/0 | 22/0 |
| kindnet, kube-proxy nftables | 82/0 | 103/0 | 6/0 | not run | not run |
| kindnet, kube-proxy IPVS | 82/0 | 103/0 | 6/0 | 71/0 | not run |
| Calico v3.33.0 (iptables) | 82/0 | 103/0 | 6/0 | not run | not run |
| Cilium 1.20.4 with kube-proxy | 82/0 | 103/0 | 6/0 | not run | not run |
| Cilium 1.20.4 KPR, `bpf.hostLegacyRouting=true` | 82/0 | 103/0 | 6/0 | not run | not run |
| Cilium KPR, eBPF host routing (default) | not run: unsupported for berth as a whole (pod traffic bypasses netfilter) | | | | |
| Cilium LB IPAM / L2 announcements / BGP control plane as the implementation | not tried | | | | |

Notes on the cells:

- Cilium KPR works only because the Service carries `service.kubernetes.io/service-proxy-name`; without
  it Cilium drops the return traffic (measured, see [kube-proxy and CNIs](#kube-proxy-and-cnis)).
- kube-vip ARP is the case where the egress IP is a local address on the receiving node (the fwmark rules
  in front of the local rule make it work). An earlier IPVS run without the label (egress IPs on
  `kube-ipvs0` everywhere) passed as well.
- "not run" = not part of the requested matrix for that CNI; nothing indicates it would behave differently
  (kube-vip and the mode switch do not interact with the CNI beyond what svc-l2 covers), but it was not
  measured.

Counts per group, run details and the earlier runs: [compatibility.md](compatibility.md#announce-mode-service).

## Limitations

- A load-balancer implementation is required, and it has to announce exactly the requested addresses
  (berth refuses to steer anything else).
- An endpoint becomes ready only after the node's agent reported the egress (pod annotation).
  If the agent cannot write the annotation (API unreachable), the node is not announced: fail safe, but it
  also means a newly eligible node is announced only once its agent reached the API server. Withdrawal
  works the other way round: the controller marks the endpoint not ready as soon as the node leaves
  `gatewayNodeSelector`, and the agent keeps steering for `--steer-grace` while the implementation
  withdraws.
- IPv6 neighbour discovery in layer 2 mode is answered by the implementation; berth only lets ND to the
  egress IP pass where the address is local.
- Inbound fragments and port-less protocols cannot be steered (as in Builtin mode); in Service mode they
  are dropped and counted.

## Could Builtin mode be removed?

See the end of [compatibility.md](compatibility.md#announce-mode-service) for the evidence. Summary of the
trade-off:

- **Lost with removal:** zero dependencies (a layer-2 egress works with berth alone, also where no
  load-balancer implementation may be installed or where MetalLB's single-node L2 failover is not wanted);
  berth-controlled failover timing (lease 15 s, GARP/NA sent by berth) and the metrics/events around the
  election; the ability to use a node labelled `exclude-from-external-load-balancers` as the announcing
  node; one fewer object type (Service + EndpointSlices) per egress.
- **Gained:** less code (about 630 lines in election.go, announce_linux.go and their tests, plus proxy
  neighbour and dummy-device handling in the dataplane, the gateway status code and the failover e2e
  group), one code path for steering, BGP and every other network the implementations support.
- **Recommendation:** keep both for now. Make Service mode the documented default for new installations
  that already run MetalLB or kube-vip, keep Builtin as the dependency-free fallback, and revisit removal
  once Service mode has seen production use.
