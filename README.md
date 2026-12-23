<p align="center">
  <img src="assets/icon.svg" width="112" height="112" alt="Berth logo">
</p>

<h1 align="center">Berth</h1>

<p align="center">
  Distributed egress NAT for Kubernetes.<br>
  One egress IP, shared by many nodes, each sending from its own berth of ports.
</p>

> **Status: experimental.** Built and tested on kind only (see [Tested](#tested)). Not production-proven.

## The problem

Workloads often have to reach the outside world from a **fixed, known source address**: a partner
allow-lists it, a firewall rule names it, an audit log expects it. Kubernetes gives you the opposite
by default: a pod leaves with the IP of whatever node it happens to run on.

The usual fix is an **egress gateway**: send the pod's traffic to a dedicated node or pod, and NAT it
there. That works, but the gateway becomes a stateful middlebox:

- **It holds every connection.** The NAT table lives on the gateway, so when the gateway fails or the
  traffic is moved to another one, established connections break.
- **It is hard to scale out.** Two gateways cannot share one egress IP without sharing connection
  state, so you get one active gateway per IP, or flow pinning.
- **All traffic takes a detour**, in both directions, through the gateway's CPU and uplink.

### How existing options handle it

| | Where NAT happens | Egress IP shared by several nodes | Gateway failure | Notes |
|---|---|---|---|---|
| **Calico** (open source) | Pod's node, to the *node* IP (`natOutgoing`) | n/a: no fixed egress IP | n/a | Egress gateways are, to our knowledge, a Calico Enterprise / Cloud feature. |
| **Cilium** egress gateway | Gateway node | No | [Changing the gateway node breaks existing connections][cilium-egw] | Needs BPF masquerading and kube-proxy replacement. |
| **Coil** egress | NAT pods behind a Service | Via several NAT pods, each with its own connection state | Flows on the lost pod break | Tunnel (FoU) is set up *inside each client pod*; the CNI only sees UDP to a ClusterIP. |
| **kube-vip** egress | Pod's node | No: the VIP must sit on the pod's node | VIP moves with the pod | In effect one egress IP per pod. |
| **Berth** | **Pod's node** | **Yes** | **Established connections survive** | Gateway holds no connection state. |

Coil was the starting point for this project: the question was whether its egress NAT could be done on
the node instead of inside the pod, without a tunnel on the way out, and without a stateful NAT pod.

## The idea

Berth borrows the outbound-NAT design of Microsoft's [Ananta][ananta] load balancer (SIGCOMM 2013):
do the NAT on the host where the workload runs, and make that safe by handing each host its own
**range of source ports** from a central authority. Because the port alone identifies the owning host,
the device that receives the return traffic needs no connection table at all.

Applied to Kubernetes:

1. **A node claims port blocks.** The source port range of an egress IP is cut into fixed-size blocks
   (512 ports by default). When a selected pod lands on a node, that node's agent claims a block by
   creating a `PortBlock` object with a deterministic name. The Kubernetes API server is the
   registration authority: the create either succeeds or the block is already taken.
2. **NAT happens locally.** The node SNATs the pod's traffic to the egress IP, using only source ports
   (or ICMP echo ids) from its own blocks, and sends the packet straight out. No tunnel, no detour.
3. **Return traffic is steered, not tracked.** A gateway node attracts the egress IP. For each packet it
   looks at the destination port, finds the block's owner, and forwards the packet to that node through
   a VXLAN tunnel. It keeps no per-connection state, so any number of nodes can do this at the same time.
4. **The owning node reverses the NAT** with its own connection tracking and delivers to the pod.

Blocks are dynamic: a node claims another block when its ports fill up, and drains and releases blocks
it no longer needs.

<p align="center">
  <img src="assets/architecture.svg" width="860" alt="Berth data path: each node NATs locally from its own port block and sends directly; replies reach a stateless gateway, which forwards them to the owning node">
</p>

### Why this helps

- **Gateway failover keeps connections alive.** Any node that knows the block table can steer. In the
  tests, long-lived TCP sessions survived a gateway change with a pause of about one lease period.
- **No connection state to synchronise.** State lives only on the node that owns the flow, and it dies
  with that node's pods anyway.
- **Outbound traffic takes the direct path.** Only replies pass the gateway.

## Features

- **IPv4 and IPv6**, with **TCP, UDP, SCTP and ICMP** (echo ids are allocated from the same blocks).
  The network between the nodes can be IPv4 or IPv6, independent of the egress IP's family.
- **Dynamic per-node port blocks**: grow under load, drain and release when idle.
- **Several egresses per pod**, each with its own destinations; the longest matching prefix wins.
- **Coil-style private-range fallback**: with destination `0.0.0.0/0`, `10.0.0.0/8` is still routed
  normally, unless a more specific destination such as `10.1.0.0/24` says otherwise. The bypass list is
  configurable per egress. See [docs/destinations.md](docs/destinations.md).
- **Live changes**: editing destinations takes effect in under a second without touching port blocks.
  Connections to a destination that was removed are cut; all others continue.
- **Leak protection**: traffic without a port assignment is dropped or held, never sent with the wrong
  source. An optional chained CNI plugin installs a pod's rules *before* its containers start.
  See [docs/leak-protection.md](docs/leak-protection.md) and [docs/cni-chaining.md](docs/cni-chaining.md).
- **Restart-safe**: restarting the agent, the controller, kube-proxy or the CNI does not interrupt
  established connections.
- **ICMP errors find their way back**, so "connection refused" and path-MTU discovery work.
- **Two ways to attract the egress IP**: the built-in gateway election (one active gateway per egress, ARP /
  neighbour discovery on a shared layer 2), or a `LoadBalancer` Service announced by **MetalLB, kube-vip or
  another load-balancer implementation**. In the Service mode every eligible node steers, so **BGP ECMP**
  spreads return traffic over several nodes at once. See [docs/announcement.md](docs/announcement.md).
- **Prometheus metrics and alert rules** for block allocation and usage.
  See [docs/monitoring.md](docs/monitoring.md).

## Usage

```yaml
apiVersion: egress.berth.dev/v1alpha1
kind: EgressNAT
metadata:
  name: web-egress
spec:
  egressIPs: ["192.0.2.200", "2001:db8::200"]   # at most one per family
  podSelector:
    matchLabels: {app: web}
  gatewayNodeSelector:
    node-role.kubernetes.io/gateway: ""
  # announce: {mode: Service}                         # attract via MetalLB / kube-vip instead (docs/announcement.md)
  blockSize: 512
  destinations: ["0.0.0.0/0", "::/0", "10.1.0.0/24"]
  # bypassCIDRs defaults to the RFC 1918, link-local and IPv6 ULA ranges; [] disables it
  excludedCIDRs: ["10.244.0.0/16", "10.96.0.0/16"]   # pod and service CIDRs: never NATed
  onUnavailable: Drop                                 # Drop | Hold | Allow
```

```console
$ kubectl get portblocks
NAME               EGRESSNAT    FAMILY   START   END     NODE
web-egress-v4-1024 web-egress   IPv4     1024    1535    worker-1
web-egress-v4-1536 web-egress   IPv4     1536    2047    worker-2
```

Install (builds the image locally; there is no published image yet):

```sh
make docker-build
kubectl apply -k config
```

`make docker-build` compiles everything inside the image build, including the BPF object of
`--bpf-divert`; the host needs only docker.

The image is distroless (static binaries and CA certificates; no shell, no `nft`, `ip` or
`conntrack`): the agent programs nftables, routes and conntrack over netlink and executes no
external command. To inspect what it programmed, use the node's tools, e.g.
`nft list table inet berth`.

## How the pieces fit

| Component | Runs as | Does |
|---|---|---|
| **Agent** | DaemonSet, host network | Claims and releases port blocks, programs NAT and steering rules, takes part in gateway election (Builtin mode). |
| **Controller** | Deployment | Validates `EgressNAT` objects, garbage-collects orphaned or invalid blocks, maintains status and, in Service mode, the `LoadBalancer` Service and its EndpointSlices. |
| **CNI plugin** (optional) | Chained after the main CNI | Makes pod start wait until the agent has installed that pod's rules. |

- **Gateway election** (announce mode `Builtin`, the default). Nodes matching `gatewayNodeSelector`
  compete for a Lease per `EgressNAT`. The holder answers ARP and neighbour discovery for the egress IPs
  without owning them, and announces a takeover with gratuitous ARP and unsolicited neighbour
  advertisements.
- **LoadBalancer Service** (announce mode `Service`). The controller creates a `LoadBalancer` Service per
  `EgressNAT` that requests exactly the egress IPs, with every node of `gatewayNodeSelector` as an endpoint.
  MetalLB, kube-vip & co. announce the addresses from those nodes (one in layer 2 mode, all of them with BGP);
  every eligible node steers. Berth announces nothing itself in this mode.
- **Data path.** Rules live in one nftables table (`inet berth`), updated in place.
- **Return tunnel.** The gateway forwards return traffic to the owning node in VXLAN, on its own UDP
  port (4797) and between the nodes' addresses, over IPv4 or IPv6, whatever the family of the egress
  IP. It does not use or touch the CNI's tunnel. How it works, what it needs from the network and
  which other transports were considered: [docs/transport.md](docs/transport.md).

## Tested

End-to-end suite on three-node dual-stack kind clusters (`hack/e2e/run.sh`), covering the protocol
matrix, dynamic allocation, destinations, leak protection, gateway failover, restarts and metrics:

| CNI | Result |
|---|---|
| kindnet + kube-proxy | passes |
| Calico (iptables data plane) | passes |
| Calico eBPF data plane, `natOutgoing` enabled, agent flag `--snat-mark=0x03000000` | passes the groups that were run (protocol matrix, destinations, ICMP errors, bulk); see [docs/calico-ebpf.md](docs/calico-ebpf.md) |
| Calico eBPF data plane, `natOutgoing` disabled, agent flags `--bpf-divert=on --snat-mark=0x03000000` | protocol matrix, ICMP errors, bulk pass (only these were run); unselected pods keep their pod IP, as that pool setting implies |
| Cilium with kube-proxy | passes |
| Cilium, kube-proxy replacement, `bpf.hostLegacyRouting=true` | passes |
| Cilium, kube-proxy replacement, eBPF host routing (its default), veth and netkit, agent flag `--bpf-divert=on` | protocol matrix, negative, ICMP errors, bulk, destinations: pass; leak protection and restarts: pass except timing checks (one per run in leak; on netkit, stalls of surviving sessions when everything restarts at once), never a packet with a wrong source; see [docs/cilium-ebpf.md](docs/cilium-ebpf.md#test-results) |
| as above (veth), plus Grafana Beyla 3.42.0 (OBI) network metrics on tcx | chain order OBI, Berth, Cilium in both start orders, no re-attachment; protocol matrix, negative, ICMP errors, destinations pass; two timing checks in leak protection and restart failed (also seen without Beyla). See [docs/cilium-ebpf.md](docs/cilium-ebpf.md#with-obi--beyla) |
| Cilium, kube-proxy replacement, eBPF host routing, **without** `--bpf-divert=on` | **does not work** |

Announce mode `Service` was tested with MetalLB 0.16 (layer 2, and BGP with ECMP over three nodes to an
FRR router) on kindnet (kube-proxy iptables, nftables and IPVS), Calico, Cilium with kube-proxy and Cilium
kube-proxy replacement (`bpf.hostLegacyRouting=true`), and with kube-vip 1.3 (ARP and BGP) on kindnet;
see [docs/announcement.md](docs/announcement.md#supported-matrix-tested).

With the VXLAN return tunnel, which replaced an IPv6-only one, these were run again: kindnet, Calico
(iptables and eBPF) and Cilium (with kube-proxy, and kube-proxy replacement with legacy and with
eBPF host routing, veth and netkit) over an IPv4 underlay; kindnet, Calico and Cilium with
kube-proxy over an IPv6 underlay as well. Not run again: the Beyla row, leak protection on the
kube-proxy replacement rows, and announce mode `Service`.
[Results](docs/compatibility.md#vxlan-return-tunnel).

Exact versions, counts and required settings are in [docs/compatibility.md](docs/compatibility.md).

## Limitations

- **Cilium with eBPF host routing (its kube-proxy replacement default, and every netkit setup) needs
  the agent flag `--bpf-divert=on`, Linux 6.6 or newer and `net.ipv4.conf.all.rp_filter=0`.** Berth's
  NAT is netfilter-based and that datapath bypasses netfilter; the flag loads a small BPF program that
  sends selected pods' traffic through the host stack. Selected pods then get less single-flow
  throughput. See [docs/cilium-ebpf.md](docs/cilium-ebpf.md).
- **Calico eBPF needs the agent flag `--snat-mark=0x03000000`**, and with `natOutgoing` disabled on
  the pools also `--bpf-divert=on`. See [docs/calico-ebpf.md](docs/calico-ebpf.md).
- **UDP port 4797 must be open between the nodes** (the VXLAN return tunnel, `--tunnel-port`), and
  return traffic that passes a gateway loses 50 bytes of MTU (70 over IPv6); the outside peer is told
  by path-MTU discovery. See [docs/transport.md](docs/transport.md).
- **Announce mode `Builtin`: one active gateway per egress**, on a shared layer-2 segment. For several
  receiving nodes (BGP ECMP) or routed networks use announce mode `Service`, which needs a load-balancer
  implementation (MetalLB, kube-vip, ...). Supported combinations: [docs/announcement.md](docs/announcement.md).
- **Direct breakout must be allowed**: nodes send packets with the egress IP as source, so the network
  must not filter that (anti-spoofing, port security).
- **Inbound fragments** other than the first carry no port and cannot be steered.
- **Protocols without ports or ids** (GRE, ESP, …) cannot share an egress IP this way.
- **With the CNI plugin in fail-closed mode, an agent that is down blocks pod starts** on that node.

## Development

```sh
make build                                 # binaries in bin/ (needs clang, see below)
make test                                  # unit tests
hack/e2e/run.sh                            # full suite on kind (kindnet)
CNI=calico hack/e2e/run.sh
CNI=cilium CILIUM_MODE=kubeproxy hack/e2e/run.sh
CNI=cilium CILIUM_MODE=kpr BPF_DIVERT=1 hack/e2e/run.sh   # Cilium eBPF host routing + --bpf-divert=on
```

Local builds need **clang and the libbpf headers** (Debian/Ubuntu: `clang libbpf-dev`) for the BPF
object of `--bpf-divert`: `make bpf` compiles `internal/divert/bpf/divert.c` with bpf2go into
`internal/divert/obj/` (not committed); `make build`, `make vet` and `make test` run it first, and
`hack/e2e/run.sh` with `PREBUILT=1` as well. A plain `go build` without it still works, but that
binary refuses `--bpf-divert=on`, and `go test ./internal/divert` fails with a message that says to
run `make bpf`.

## References

- **Ananta**: Patel et al., [*Ananta: Cloud Scale Load Balancing*][ananta], SIGCOMM 2013. Source of the
  host-side SNAT with centrally allocated port ranges and a stateless return path.
- **Coil**: [cybozu-go/coil][coil] and its [design document][coil-design]. Pod-side FoU tunnels to NAT
  pods; the private-range fallback semantics come from here.
- **kube-vip egress**: [documentation][kubevip-egress].
- **Cilium egress gateway**: [documentation][cilium-egw].
- **VXLAN**: [RFC 7348][rfc7348].
- **Port-set sharing of an address** in the IETF world: [RFC 6346][rfc6346] (A+P) and
  [RFC 7597][rfc7597] (MAP-E).

[ananta]: https://www.cs.princeton.edu/courses/archive/fall13/cos597E/papers/ananta.pdf
[coil]: https://github.com/cybozu-go/coil
[coil-design]: https://github.com/cybozu-go/coil/blob/main/docs/design.md
[kubevip-egress]: https://kube-vip.io/docs/usage/egress/
[cilium-egw]: https://docs.cilium.io/en/stable/network/egress-gateway/egress-gateway/
[rfc7348]: https://www.rfc-editor.org/rfc/rfc7348
[rfc6346]: https://www.rfc-editor.org/rfc/rfc6346
[rfc7597]: https://www.rfc-editor.org/rfc/rfc7597

## License

berth is licensed under the [Apache License, Version 2.0](LICENSE), except for
the BPF program in [`internal/divert/bpf/`](internal/divert/bpf/), which is
dual-licensed under the [GNU General Public License, Version 2.0](internal/divert/bpf/LICENSE.GPL-2.0)
(only) and the [BSD 2-Clause License](internal/divert/bpf/LICENSE.BSD-2-Clause),
as Cilium does with its datapath. The kernel's verifier requires a
GPL-compatible license for the program to call GPL-only BPF helpers; the BSD
option keeps the compiled object compatible with the Apache-licensed agent
that embeds and loads it. Each source file names its license with an
`SPDX-License-Identifier` line.
