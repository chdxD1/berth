# Berth on Calico's eBPF dataplane

Status: **supported with the agent flag `--snat-mark=0x03000000`** and pools with `natOutgoing: Enabled`
(November 2026, measured on kind). Pools with `natOutgoing: Disabled` additionally need
`--bpf-divert=on` ([below](#the-bpf-divert-on-calico-natoutgoing-disabled)). The investigation below used a stand-in nft table in the e2e
harness (`CALICO_BYPASS_MARK=1`, since removed); the agent now sets the mark itself, see
[Agent flag](#agent-flag). Marks: **[observed]**
(test cluster), **[source]** (Calico v3.33.0 source or docs, linked), **[inferred]**.

## Verdict

| Configuration | Result |
|---|---|
| Calico eBPF, pools with `natOutgoing: Enabled` (the usual setup), Berth unchanged | **Works for pods on non-gateway nodes, fails for pods on the gateway node** (TCP, UDP, ICMP; SCTP works). Matrix 18/24. |
| as above + **bypass mark** for Berth-SNATed packets (`CALICO_BYPASS_MARK=1`, one nft rule per node) | **Works.** matrix 24/0, negative 7/0, icmperr 6/0, bulk 6/0, dest 93/0, leak 58/1/3, restart 118/1. The 2 remaining FAILs are one-offs (see [e2e](#e2e-results)). Needs a small agent change to be supported. |
| `natOutgoing: Disabled`, Berth unchanged | **Does not work**: pod traffic is FIB-redirected past netfilter and leaves with the pod IP (matrix 0/24). |
| `natOutgoing: Disabled` + agent flags **`--bpf-divert=on --snat-mark=0x03000000`** (the BPF divert, [cilium-ebpf.md](cilium-ebpf.md)) | **Works for selected pods**: matrix 24/0, icmperr 6/0, bulk 6/0, divert 9/0; negative 5/2 (unselected pods leave with their pod IP: that is what `natOutgoing: Disabled` means). The `--snat-mark` value is also the mark the divert program hands SNATed packets to Calico with; without it (the Cilium setting, 0) the gateway-node pod fails as above (18/24, measured with the proof of concept). Not needed when `natOutgoing` is on. |

| Calico eBPF, `natOutgoing: Enabled`, agents started with **`--snat-mark=0x03000000`** (no stand-in table) | **Works.** matrix 24/0, negative 7/0, icmperr 6/0, bulk 6/0, dest 93/0 (138/0 in total, 599 s). Leak, restart, failover and announce mode Service were not re-run with the flag. |

So Calico eBPF is much closer to "works" than Cilium's eBPF host routing: **with `natOutgoing`
enabled, Calico itself sends pod egress to outside destinations through the host stack**, where
Berth's nft SNAT runs before Calico's MASQUERADE. The one problem is the return path on the gateway
node itself, where Calico's BPF conntrack has seen the SNATed tuple and short-circuits the reply.

## What was tested

- Calico v3.33.0, tigera-operator from the official manifests, `Installation.spec.calicoNetwork.linuxDataplane: BPF`,
  manual path of [Enabling the eBPF data plane][enable]: ConfigMap `tigera-operator/kubernetes-services-endpoint`
  with `KUBERNETES_SERVICE_HOST=<control-plane node IPv4>`, `KUBERNETES_SERVICE_PORT=6443`; no kube-proxy
  (kind `kubeProxyMode: none`). Dual-stack pools 10.244.0.0/16 and fd00:10:244::/56, `VXLANCrossSubnet`
  (all kind nodes share a subnet, so no encapsulation is used). No APIServer/Goldmane/Whisker.
- FelixConfiguration as the operator writes it (`bpfEnabled: true`, `bpfConnectTimeLoadBalancing: TCP`,
  `bpfHostNetworkedNATWithoutCTLB: Enabled`, `bpfKubeProxyHealthzPort: 0`, `nftablesMode: Enabled`);
  everything else default.
- kind v1.34.0 nodes, 3 nodes, kernel 7.0.0-30, Berth at `f31c824` + the uncommitted working tree.
- Harness: `CNI=calico CALICO_MODE=bpf hack/e2e/run.sh` (new, see [hack/e2e/cni.sh](../hack/e2e/cni.sh)).

[observed] Felix attaches `cali_tc_preamble` to `eth0` and to the `cali*` workload veths with **tcx**
(no clsact qdisc); workload devices are veth (the CNI default), not netkit, although
`bpfAttachType` defaults to `Netkit` in 3.33 ([source][cfg]: that only drives existing netkit devices
via the netkit API; "TCX on every other interface").

### IPv6, dual-stack, SCTP

- [source] The 3.33 docs list IPv6 as supported in eBPF mode (pointing to the dual-stack guide) and
  **SCTP as not supported** ("lack of kernel support for the SCTP checksum in BPF", policy and
  services) ([enable]).
- [observed] Dual-stack works, IPv6 included, for everything in the matrix. **SCTP works for Berth
  flows**: Calico's BPF conntrack tracks SCTP without ports (entries `SCTP a:0 -> b:0`) and the packets
  are NATed by netfilter, not by Calico. SCTP is also the only protocol that worked on the gateway
  node without the workaround, because Calico's port-less SCTP entry for the reply is a new flow
  flagged `skip-fib` (see below).

## How pod egress flows (natOutgoing enabled)

- [source] `felix/bpf-gpl/tc.c` ([tc.c]): the workload ingress program (`from-WEP`) sets
  `CALI_ST_NAT_OUTGOING` when the source pool has `natOutgoing` and the destination is outside the
  pools; `update_fib_mark()` then **disables the FIB short-cut** and marks the packet
  `CALI_SKB_MARK_NAT_OUT` (0x01800000): "We are going to SNAT this traffic, using iptables SNAT".
  Felix's nftables `postrouting` rule `meta mark & 0x01f00000 == 0x01800000 masquerade fully-random`
  does the MASQUERADE.
- [observed] Berth's `inet berth` postrouting chain (`srcnat - 10`) runs first and binds the flow to
  the egress IP; Calico's masquerade (`srcnat + 10`, `ip calico` / `ip6 calico`) is not evaluated for an
  already-NATed flow. Unselected pods leave with the node IP (negative group).
- [observed] Felix's forward filter accepts the packets (`iifname "cali*" ... accept`, the BPF seen
  mark is set); Berth's guard chain (forward, `filter + 10`) runs as usual. Leak protection works
  unchanged (leak group, chain on).
- Return via the gateway, worker case [observed]: on the gateway, `eth0`'s ingress program sees
  `world -> EIP:port` for a flow it does not know, creates a new BPF CT entry flagged `skip-fib`
  (`calico-bpf conntrack dump --raw`: `172.18.255.235:26048 <-> 172.18.255.245:9001 ... Flags: 0x8108
  skip-fib B-A`) and passes it to the stack; Berth's raw `steer` chain encapsulates it to the owner.
  On the owner, the outer packet goes to the stack (destination local), decapsulation and
  conntrack reverse NAT happen in the stack (the inner packet never meets a Calico HEP program), and
  the `cali*` egress program (`to-WEP`) matches the pod's own entry `pod -> world` created by
  `from-WEP`, i.e. a reply. **Calico never needs to have seen the EIP tuple on the owner.**

## Why the gateway node's own pods fail, and the fix

[observed] For a pod on the gateway node the world saw the request from the EIP and answered, the
reply reached the gateway's `eth0`, but never appeared in netfilter (an nft trace at prerouting
`-400` stayed empty, netfilter conntrack stayed `[UNREPLIED]`), and `berth-eip` (Berth's dummy that
the EIP is routed to on the gateway) counted one TX packet per lost reply.

Mechanism [source + observed]:

1. After Berth's SNAT the packet leaves through `eth0`'s egress program (`to-HEP`). Its skb still
   carries Calico's NAT-outgoing seen mark, so Calico treats it as forwarded traffic and creates a
   BPF CT entry for the **post-SNAT tuple** `EIP:port <-> world` (comment in `tc.c`: "connections ...
   had CT miss at HEP. That is because of SNAT happened between bpfnatout and here"). Observed entry:
   `172.18.255.235:44627 <-> 172.18.255.245:9001 ... Flags: <none>`.
2. The reply `world -> EIP:port` hits that entry at `eth0` ingress (`from-HEP`) as *established*.
   Established, non-`skip-fib` traffic takes the FIB short-cut in `fib_co_re.h` ([fib]):
   `bpf_fib_lookup()` for the EIP returns `berth-eip`, and the program `bpf_redirect_neigh()`s the
   packet there, past netfilter. The dummy discards it.

On other nodes step 1 also happens, but their replies arrive encapsulated, so the IPv4 entry is
never consulted.

No FelixConfiguration option controls this ([source] `felix/config/config_params.go` [cfg]: no FIB or
"skip CT on HEP egress" knob; in `tc.c` the CT flag `CALI_CT_FLAG_SKIP_FIB` is only set when a
flow is created on a to-host hook in the skip-FIB state, or at `to-WEP`, never at `to-HEP`).

**Fix used in the tests** (`CALICO_BYPASS_MARK=1`, one table per node, after Berth's SNAT):

```
table inet calicocompat {
  chain post {
    type filter hook postrouting priority 300; policy accept;
    ct direction original ct status snat ct reply ip daddr != <node IPv4> meta mark set meta mark | 0x03000000
    ct direction original ct status snat ct reply ip6 daddr != <node IPv6> meta mark set meta mark | 0x03000000
  }
}
```

`0x03000000` is `CALI_SKB_MARK_BYPASS` ([bpf.h]: "pre-approved by another program"); `calico_tc_main`
returns `TC_ACT_UNSPEC` immediately for it on the hooks that see packets leaving the host stack
(`CALI_F_FROM_HOST`: `to-HEP`, `to-WEP`), so no CT entry is created and the
reply is a new flow that goes to the stack, exactly as for the other nodes. Flows Calico
masqueraded itself (reply destination = node IP) are not touched. Berth's own marks use mask `0xff`,
no overlap.

### Agent flag

`berth agent --snat-mark=0x03000000` (default `0`: off) makes the agent render this chain into its
own table, one rule per egress IP the node translates to:

```
chain snat_mark {
  type filter hook postrouting priority srcnat + 10; policy accept;
  ip saddr <egress IPv4> meta mark set meta mark | 0x03000000
  ip6 saddr <egress IPv6> meta mark set meta mark | 0x03000000
}
```

It runs after the nat hook, so it sees the translated source on every packet of the flow (a
statement next to `snat` would only see the first packet). The flag is not auto-detected; set it in
the agent DaemonSet on clusters running Calico's eBPF dataplane. The value must not overlap
`--fwmark-mask`. The e2e harness sets it for `CALICO_MODE=bpf` (`CALICO_SNAT_MARK=0` turns it off).

Alternative, also verified by hand for TCP/UDP v4 on the gateway: route the EIP as `local` on the
gateway (`ip route add local <EIP> dev lo table local`); the FIB lookup then returns "not forwarded"
and Calico passes the packet up. Not pursued: the gateway kernel would own the EIP (answers echo
requests and TCP RSTs for unallocated ports).

## The BPF divert on Calico (natOutgoing disabled)

Agent flags `--bpf-divert=on --snat-mark=0x03000000` ([cilium-ebpf.md](cilium-ebpf.md) describes
the divert). Measured with the integrated agent (run 9 below): matrix 24/0, negative 5/2, icmperr
6/0, bulk 6/0. The observations in this section were made with the proof of concept, a standalone
version of the same program attached by hand before it became part of the agent (its
`RETURN_MARK` option is now the agent's `--snat-mark`).


- [observed] With `natOutgoing: false` on both IPPools (patched directly on the
  `crd.projectcalico.org` IPPools: the operator refuses to change pools while the Calico API server
  is not installed), `from-WEP` FIB-redirects pod egress to `eth0`: world saw `10.244.240.200:44940 ->
  world`, no netfilter conntrack entry, matrix 0/24.
- [source] Calico's tcx attach uses libbpf `bpf_program__attach_tcx()` with empty options, i.e.
  **appends at the tail**, and on every restart first tries `link.Update()` on its pinned link, which
  keeps the position (`felix/bpf/tc/attach.go` `tryUpdateExistingLink`, [attach]; [libbpf_api.h]).
  It removes only its own pins. Same properties the divert relies on with Cilium.
- [observed] Attached at the head of the chain, `berth_divert` ran first: `eth0 TCXEgress: 1. berth_divert
  2. cali_tc_preamble`.
- (a) **Second pass, src = EIP**: Calico's `to-HEP` treats it like Berth's SNATed packets above:
  it tracks the EIP tuple, and on the gateway node the reply is FIB-redirected to `berth-eip`
  (matrix 18/24, the same six gateway-node failures). With `RETURN_MARK=0x03000000` (now
  `--snat-mark=0x03000000`) the second pass hands the packet over with Calico's bypass mark instead of mark 0 and Calico lets it
  through untouched: **matrix 24/0, icmperr 6/0, bulk 6/0**.
- (b) **Decapsulated reply for a flow Calico never saw with the EIP**: no Calico program sees the
  inner packet before netfilter; after reverse NAT the `to-WEP` program matches the pod's
  `from-WEP` entry (`172.18.255.245:9001 <-> 10.244.240.254:33659 ... B-A`, opener = pod) and delivers.
- Not run on Calico with the divert: dest, leak, restart (they were run on Cilium, see
  [cilium-ebpf.md](cilium-ebpf.md#test-results)).
- The configuration has no practical use as long as `natOutgoing` can be enabled: with it disabled,
  unselected pods leave with their pod IP (negative 5/2: "unselected pod leaves with node IP" fails by
  design of that pool setting).

## Other knobs

| Knob | Result |
|---|---|
| IPPool `natOutgoing` | **The** knob: Enabled makes Calico route pod egress through the host stack (see above). |
| `bpfHostConntrackBypass: true` (default false in 3.33 code, [cfg]) | [observed] matrix 24/0 with the bypass mark. Felix then NOTRACKs forwarded traffic in raw prerouting unless it carries a Calico seen mark; Berth's flows carry the NAT-outgoing or skip-FIB mark (the `notrack` rule counted 0 packets). The decapsulated inner packet presumably inherits the outer packet's mark [inferred]. |
| `bpfForceTrackPacketsFromIfaces` | Not needed: it only exempts interfaces from that NOTRACK rule. Not tested. |
| `bpfConnectTimeLoadBalancing`, `bpfExternalServiceMode`, `bpfExcludeCIDRsFromNAT`, `bpfRedirectToPeer` | Service / peer-redirect paths; none touches pod-to-outside egress or the HEP FIB short-cut [source]. Not tested. |
| Local route for the EIP on the gateway | Works (see above); side effects. |

## CNI chaining and announce mode Service

- [observed] The chained plugin installs in `auto` mode exactly as with Calico iptables: run header
  `CNI chain auto (10-calico.conflist: chained)`; the leak group's chain-on variants, the
  "cni calico restart while selected pods start" check (6/6 pods gated, re-assert gaps 4-10 ms) and
  the restart group pass.
- Announce mode Service: **not run.** [source] Calico's BPF kube-proxy replacement ignores Services
  labelled `service.kubernetes.io/service-proxy-name` (`felix/bpf/proxy/proxy.go`, [proxy]), which
  Berth sets on its Service, so Calico should not program the egress IPs as service frontends. A
  load-balancer implementation (MetalLB) would then announce them as on Calico iptables [inferred].
  In Service mode every eligible node steers; a node's own pods hit the same gateway-local problem
  as above, so the bypass mark is needed there too [inferred].

## e2e results

`CNI=calico CALICO_MODE=bpf`, cluster built once (`PREBUILT=1`), then `REUSE=1 SKIP_BUILD=1`:

| run | configuration | groups | result |
|---|---|---|---|
| 1 | natOutgoing on, Berth unchanged (fresh cluster) | matrix | **20 PASS / 6 FAIL** (matrix 18/6, final 2/0), 379 s. FAIL: `berth-control-plane` v4/v6 tcp, udp, icmp (gateway-local return) |
| 2 | + `CALICO_BYPASS_MARK=1` | matrix negative icmperr bulk | **44/1**: matrix 24/0, negative 6/1, icmperr 6/0, bulk 6/0, final 2/0 (193 s). FAIL: kube-dns check looked only in netfilter conntrack; Calico translates the ClusterIP in BPF. Harness fixed (reads Calico's BPF CT, as for Cilium) |
| 3 | + `CALICO_BYPASS_MARK=1` | negative dest leak restart | **277 PASS / 3 FAIL / 3 XFAIL** (2060 s): negative 7/0, dest 92/1, leak 58/1/3, restart 118/1, final 2/0 |
| 8 | same | dest | **95/0** (dest 93/0, final 2/0), 333 s |
| 7 | + `bpfHostConntrackBypass: true` | matrix | **26/0** |
| 4 | natOutgoing off, Berth unchanged | matrix | **2/24** (matrix 0/24) |
| 5 | natOutgoing off + divert (proof of concept), `RETURN_MARK=0` | matrix | **20/6** (matrix 18/6, the same gateway-local six) |
| 6 | natOutgoing off + divert (proof of concept), `RETURN_MARK=0x03000000` | matrix negative icmperr bulk | **43/2**: matrix 24/0, negative 5/2 (unselected pods keep their pod IP: no natOutgoing), icmperr 6/0, bulk 6/0, final 2/0 |
| 9 | natOutgoing off, integrated agent with `--bpf-divert=on --snat-mark=0x03000000` (fresh cluster, `CALICO_MODE=bpf CALICO_NAT_OUTGOING=Disabled BPF_DIVERT=1 PREBUILT=1`) | matrix negative icmperr bulk | **52/2** (412 s): matrix 24/0, negative 5/2 (as in run 6: the unselected pod's v4 and v6 connections time out, it leaves with its pod IP), icmperr 6/0, bulk 6/0, divert 9/0 (program pinned on `eth0`, 156-161 packets diverted per node, as many returned, 0 leak drops, 0 re-attachments), final 2/0 |

Runs 1-9 used the previous return path (IPv6-in-IPv6 to an SRv6 SID). With the VXLAN tunnel
([transport.md](transport.md); fresh clusters, kernel 6.18):

| run | configuration | groups | result |
|---|---|---|---|
| 10 | natOutgoing on, `--snat-mark=0x03000000` | matrix negative icmperr bulk dest | **138/0** (523 s): matrix 24/0, negative 7/0, icmperr 6/0, bulk 6/0, dest 93/0, final 2/0. `berth-tnl` (UDP 4797) beside `vxlan.calico` (UDP 4789) |
| 11 | natOutgoing off, `--bpf-divert=on --snat-mark=0x03000000` | matrix negative icmperr bulk | **52/2** (353 s), the same as run 9: matrix 24/0, negative 5/2 (the unselected pod leaves with its pod IP), icmperr 6/0, bulk 6/0, divert 9/0, final 2/0 |

The three FAILs of run 3:
- dest "coil: default dest+bypass: v4 icmp to WORLD -> node": the ping got its reply, but world's
  tcpdump captured nothing. Not reproduced in run 8 (dest 93/0); most likely the capture started late
  [inferred], unexplained.
- leak "chain on + Hold: DEL removes the pod address from the nft sets": the address was still in
  `inet berth` 3 s after the pod was deleted, gone when checked minutes later. Not root-caused; the
  agent pod's log was lost to a later restart scenario.
- restart "cni calico: new conns during restart client-cp 67/68" (one UDP6 probe at +54.5 s of a 95 s
  calico-node rollout, on the gateway node). Established sessions survived (longest gaps
  0.73-0.93 s, 0 retransmits). Not root-caused.

XFAILs: the documented chain-off leaks, as on every CNI. The restart group has 118 instead of the
144 checks of Calico iptables because there is no kube-proxy scenario.

## Open problems

- The bypass mark is a harness stand-in; the agent would need the one-statement change (and a way
  to enable it) before Calico eBPF can be called supported.
- Announce mode Service and failover were not run on Calico eBPF.
- The divert on Calico was only run with matrix/negative/icmperr/bulk.
- Calico eBPF with real VXLAN encapsulation between nodes (different subnets) was not tested; kind's
  single subnet makes `VXLANCrossSubnet` route directly.

[enable]: https://docs.tigera.io/calico/3.33/operations/ebpf/enabling-ebpf
[cfg]: https://github.com/projectcalico/calico/blob/v3.33.0/felix/config/config_params.go
[tc.c]: https://github.com/projectcalico/calico/blob/v3.33.0/felix/bpf-gpl/tc.c
[fib]: https://github.com/projectcalico/calico/blob/v3.33.0/felix/bpf-gpl/fib_co_re.h
[bpf.h]: https://github.com/projectcalico/calico/blob/v3.33.0/felix/bpf-gpl/bpf.h
[attach]: https://github.com/projectcalico/calico/blob/v3.33.0/felix/bpf/tc/attach.go
[libbpf_api.h]: https://github.com/projectcalico/calico/blob/v3.33.0/felix/bpf/libbpf/libbpf_api.h
[proxy]: https://github.com/projectcalico/calico/blob/v3.33.0/felix/bpf/proxy/proxy.go
