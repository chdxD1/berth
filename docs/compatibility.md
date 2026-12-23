# CNI compatibility

How berth behaves next to kindnet, Calico and Cilium, as measured by the
kind end-to-end suite (`hack/e2e/run.sh`). This includes behaviour while each
component is restarted under traffic. Every number here comes from an actual
run on the machine in [Test environment](#test-environment). Partial runs are
labelled as such.

**Return path of the runs.** Return traffic now travels from the gateway to
the owning node in VXLAN ([transport.md](transport.md)); the runs with it are
in [VXLAN return tunnel](#vxlan-return-tunnel). All other runs recorded on
this page were made with the previous return path (IPv6-in-IPv6 from the
gateway to an SRv6 SID of the node, decapsulated into the VRF `berth-vrf`;
counter `sid_rx`, chain `sid_watch`). Their records are kept as they were
measured; what they say about the outbound path, NAT, leak protection,
restarts and announcements does not depend on the tunnel.

- [Summary matrix](#summary-matrix)
- [Destination selection (group `dest`)](#destination-selection-group-dest)
- [Leak protection (group `leak`)](#leak-protection-group-leak)
- [How to rerun](#how-to-rerun)
- [Test environment](#test-environment)
- [The restart group](#the-restart-group)
- [kindnet](#kindnet)
- [Calico](#calico)
- [Cilium variant A: kube-proxy kept](#cilium-variant-a-kube-proxy-kept)
- [Cilium variant B: kube-proxy replacement](#cilium-variant-b-kube-proxy-replacement)
- [Changes on the berth side](#changes-on-the-berth-side)
- [Netlink dataplane (no `ip` / `conntrack` binaries)](#netlink-dataplane-no-ip--conntrack-binaries)
- [Announce mode Service](#announce-mode-service)
- [VXLAN return tunnel](#vxlan-return-tunnel)
- [Known limitations](#known-limitations)

## Summary matrix

Final from-scratch runs: a new kind cluster, CNI installed, image built, with
the final code and harness. They include the `dest` group (per-egress
destination selection, [destinations.md](destinations.md)) and the `leak`
group (leak protection, [leak-protection.md](leak-protection.md)).

| variant | CNI chain | alloc | matrix | negative | icmperr | bulk | failover | dest | leak | restart | final | total | elapsed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| kindnet | auto | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 144/0 | 2/0 | **372/0/3** | 1636 s |
| Calico v3.33.0 | auto | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 144/0 | 2/0 | **372/0/3** | 1794 s |
| Cilium 1.20.4 A: kube-proxy (`kubeproxy`) | native | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 144/0 | 2/0 | **372/0/3** | 2040 s |
| Cilium 1.20.4 B: KPR + `bpf.hostLegacyRouting=true` (`kpr-legacy`), **partial**: `ONLY="matrix dest leak restart"` | native | n/a | 24/0 | n/a | n/a | n/a | n/a | 93/0 | 59/0/3 | 126/0 | 2/0 | **304/0/3** | 1974 s |

The latest kindnet run (`kindnet-full-4`, with announce mode Service, commit `35496ee`) gave the same for
the builtin groups plus `metrics` 39/0: 411/0/3; the announce mode Service groups are in
[Announce mode Service](#announce-mode-service).

Cells are PASS/FAIL/XFAIL (XFAIL omitted where 0). All three XFAILs per run
are the "chain off + Drop" rounds. They are the documented limitation: without
the CNI chain a pod can send before the agent knows its address, see
[below](#leak-protection-group-leak). Cilium B has 4 leak checks fewer (no
kube-proxy restart scenario) and 126 restart checks (no kube-proxy scenario,
18 checks). All three nodes were used for every variant.

Previous final runs (before leak protection: no `leak` group, 120 restart
checks): kindnet, Calico and Cilium A 285/0 each. Cilium B 177/0, run before
the `dest` group existed. `dest` results for Cilium B (93/0) now exist from
the partial run above.

Cilium kube-proxy replacement with its default datapath (eBPF host routing and BPF masquerade)
works only with the agent flag **`--bpf-divert=on`** (harness: `BPF_DIVERT=1`), which sends selected
pods' traffic through the host stack with a small BPF program; details and measurements in
[cilium-ebpf.md](cilium-ebpf.md#test-results). Runs with the flag (`CILIUM_MODE=kpr BPF_DIVERT=1`,
partial: no alloc, failover, metrics, `svc-*`; group `divert` checks the program's state):

| variant | CNI chain | matrix | negative | icmperr | bulk | dest | leak | restart | divert | final | total | elapsed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Cilium 1.20.4 KPR, eBPF host routing, veth, `--bpf-divert=on` | native | 24/0 | 7/0 | 6/0 | 6/0 | 93/0 | 58/1/3 | 126/0 | 9/0 | 2/0 | **331/1/3** | 1810 s |
| same cluster, rerun `ONLY=leak` | native | | | | | | 59/0/3 | | 9/0 | 2/0 | **70/0/3** | 855 s |
| Cilium 1.20.4 KPR, eBPF host routing, netkit, `--bpf-divert=on` | native | 24/0 | 7/0 | 6/0 | 6/0 | 93/0 | 58/1/3 | 124/2 | 9/0 | 2/0 | **329/3/3** | 1931 s |
| same cluster, rerun `ONLY=restart` | native | | | | | | | 118/1 | 9/0 | 2/0 | **129/1** | 794 s |

The FAILs (two leak-group timing checks of the fresh-node round, and stalls of 4.3-6.5 s of
surviving sessions in the netkit "all at once" restart scenario) are described in
[cilium-ebpf.md](cilium-ebpf.md#test-results); none of them was a packet with a wrong source.

Regression run with the flag off after `--bpf-divert` was added (kindnet, from scratch,
`PREBUILT=1 ONLY="matrix dest leak restart"`): matrix 24/0, dest 93/0, leak 63/0/3, restart 144/0,
final 2/0, **326/0/3** (1464 s); no `berth-div` device and nothing under `/sys/fs/bpf` on the nodes.

The KPR row with pure Cilium defaults and **without** `--bpf-divert` (the common settings including
`sctp.enabled=true` still applied) does not work. That run was partial, covering the data-path
groups only:

| variant | alloc | matrix | negative | icmperr | bulk | final |
|---|---|---|---|---|---|---|
| Cilium KPR, pure defaults (`CILIUM_MODE=kpr`), `ONLY="alloc matrix negative icmperr bulk"` | 5/3 | 0/24 | 7/0 | 3/3 | 6/0 | 2/0 |

(PASS/FAIL per group.) See [why](#pure-defaults-ebpf-host-routing--bpf-masquerade-unsupported).

Earlier runs, before the fixes described below, for the record:

| run | result | what it showed |
|---|---|---|
| kindnet, restart group only (`REUSE=1`, old agent image) | aborted after 3 scenarios | table handle changed and `sid_rx` reset on agent restart; gateway agent re-rendered without the gateway role (fix 1, fix 3) |
| kindnet full #1 | 188/4 | ~1% probe "no reply": test echo-server race |
| kindnet full #2 | 192/0 | |
| Calico full #1 | 192/0 | |
| Cilium A full #1, default Cilium settings | 168/24 | SCTP dropped by Cilium (22 checks); kube-dns evidence looked only at netfilter conntrack; one 1.34 s stall on cilium-agent restart |
| Cilium A full #2 (`sctp.enabled=true`) | 191/1 | one SCTP probe whose INIT came late after "all at once" |
| Cilium B `kpr-legacy` full #1 | 176/1 | one 1.11 s stall with 0 retransmits; led to the stricter explained-stall evidence (both-side retransmits + time-correlated control) |

Runs during the leak-protection work (PASS/FAIL/XFAIL), before the final runs above:

| run | result | what it showed / what was fixed |
|---|---|---|
| kindnet `ONLY=leak` #1 | aborted in the exhaustion test | harness: unbound variable; ICMPv6 neighbour discovery from the nodes counted as "leak" (now filtered explicitly); busybox `date` has no `%N` (tools image got coreutils); socat prints IPv6 peers bracketed and fully expanded |
| kindnet `ONLY=leak` #2 | 59/4/3 | harness: the long-lived UDP flow starved world's UDP echo server (now sent to a sink); the registration check counted tombstones of deleted pods |
| kindnet full #1 | 367/5/3 | the same UDP echo starvation; the restart check counted the registration of the controller pod the restart itself deleted (now: only pods that still exist) |
| Calico full #1 | aborted at deploy | **product**: agents crash-looped with "too many open files": no inotify instance left on the host (fs.inotify.max_user_instances 128, 140 in use). The agent now falls back to polling |
| Calico full #2 | 371/1/3 | **product**: agent error "10-calico.conflist: EOF": calico's install-cni writes in place and the agent read the truncated file. It is now retried, and only an error if it lasts more than 5 s. The gap is now measured from the first event |
| Cilium A full (shakedown) | 372/0/3 | binary before the gap-measurement change |
| final round 1: kindnet, Calico | 372/0/3, 372/0/3 | superseded by the event-rate-limit fix below |
| final round 1: Cilium A | aborted at setup | harness: with the berth entry in Cilium's ConfigMap before the agent existed, every pod start failed; Cilium endpoints churned and `cilium status --wait` timed out after 10 min. The harness now adds the entry after the agents run ([cni-chaining.md](cni-chaining.md#native-mode)) |
| final round 1: Cilium A (rerun) | 371/1/3 | one agent error line whose text the harness did not capture (it now prints error texts); not seen again in 2 later Cilium runs |
| final round 1: Cilium B partial | 303/1/3 | **product**: no `LeakGuardDrop` event. `PortsExhausted` on every sync used up client-go's per-object event burst. It is now rate-limited, and guard counters are also observed when an Apply fails |

## Destination selection (group `dest`)

93 checks per run, identical on all three CNIs: the Coil-style fallback
(default destinations and bypass: private destination not NATed; explicit
`/32` or `/128` or the world's subnet added: NATed with the EIP and a port from the
node's block; removed again: not NATed), explicit empty `bypassCIDRs`, two
egresses selecting one pod (disjoint, longest prefix, identical prefix with
`DestinationOverlap`), a pod selected by one egress only, hard exclusion of pod
and service CIDRs, the Go client round trip against the API server, and
unchanged PortBlock names and UIDs. IPv4 and IPv6, TCP everywhere plus ICMP and SCTP,
from a remote source node. Established TCP v4 and v6 sessions started while
NATed survived the removal of their destination (same world-side port, longest
echo gap 1 s). Time from `kubectl patch` until new connections show the new
behaviour (16 transitions per run, probe resolution about 0.4 s): kindnet 0.5-0.9 s,
Calico 0.6-0.9 s, Cilium A 0.6-0.9 s.

The other groups create their EgressNAT with `bypassCIDRs: []`, because the world
container lives in the kind docker subnets (172.18.0.0/16, a ULA /64), which
are inside the default bypass ranges. Every earlier check asserts the same as before.

## Leak protection (group `leak`)

What it guarantees and how it works: [leak-protection.md](leak-protection.md),
[cni-chaining.md](cni-chaining.md). The group (`hack/e2e/leak.sh`) uses its
own world address `WL` (v4 + v6). A tcpdump on world records the source of
every packet sent to it, so any source other than the leak egress' IP is a
leak, for every protocol. IPv6 neighbour discovery from nodes and the gateway's
proxy NDP is filtered out explicitly. The flood pods' first instruction sends,
for 8 s and over v4 and v6:

- UDP: new flows, plus one long-lived flow from a fixed source port;
- TCP connects;
- SCTP associations;
- a continuous ping (one ICMP id, i.e. one conntrack entry).

"Time to first EIP" is measured per pod from its first instruction to the
first TCP/UDP/SCTP reply showing that world saw the egress IP.

Each mode uses a fresh EgressNAT (round 1 runs on a node with no PortBlock of
it) and 3 rounds: 4 pods on a non-gateway worker, 4 more (warm), and 4 more
plus 1 on the gateway node. That is 13 pods per mode.

### Results per mode (final runs)

Leaked / total packets at world, per round (r1 = fresh node):

| mode | expectation | kindnet | Calico | Cilium A | Cilium B `kpr-legacy` |
|---|---|---|---|---|---|
| chain on + Drop | no leak | 0/2731, 0/2737, 0/3267 | 0/2743, 0/2719, 0/3216 | 0/2398, 0/2925, 0/3303 | 0/2740, 0/2830, 0/3678 |
| chain on + Hold | no leak | 0/2715, 0/2647, 0/3325 | 0/2764, 0/2420, 0/3368 | 0/2218, 0/2904, 0/3456 | 0/2773, 0/2697, 0/3138 |
| chain off + Drop | XFAIL (not guaranteed) | 126/2699, 125/2622, 141/3457 | 214/2724, 224/2659, 218/3200 | 197/1684, 228/2774, 308/3307 | 205/2431, 251/2946, 328/3674 |
| chain off + Allow | control: must leak | 762/2832, 733/2672, 882/3194 | 1489/2835, 1213/2699, 1462/2903 | 1103/2160, 1510/2805, 1758/3354 | 1457/2834, 1473/2856, 1705/3313 |

- **chain on (Drop and Hold): no leaked packet in any round, on any CNI.**
  Every pod reached world with the EIP over TCP, UDP and SCTP, v4 and v6, and
  with ICMP v4 and v6.
- **chain off + Drop leaks (XFAIL, the expected limitation).** Each leaked
  packet came at most 1.03 s (kindnet), 0.91 s (Calico), 0.86 s (Cilium A) or
  0.82 s (Cilium B) after the latest pod start before it. The leaks are the
  packets a pod sends before the agent learns its address from the pod status.
  After that, new flows are NATed or guarded. The continuous ping and the
  fixed-port UDP flow, which leaked at first, are cut by the conntrack hygiene
  and continue with the EIP (ICMP from the EIP was seen in every round).
  Sources were the node IPs (CNI masquerade). On Cilium, pods of one round
  started up to 11.6 s apart, which is why the per-round leak window alone
  looks longer.
- **chain off + Allow leaks for the whole flood** (up to 8 s after a pod
  start): the continuous ping and the fixed-port UDP flow keep their
  masqueraded conntrack entry, because Allow means legacy behaviour, without
  guard or hygiene. This is the control: it shows that the test detects leaks.

Time to first reply showing the EIP, median/max over the 13 pods (s):

| mode | CNI | tcp4 | tcp6 | udp4 | udp6 | sctp4 | sctp6 |
|---|---|---|---|---|---|---|---|
| chain on + Drop | kindnet | 0.24/0.29 | 2.08/2.11 | 1.54/1.59 | 3.28/3.37 | 0.34/0.41 | 2.55/2.66 |
| chain on + Drop | Calico | 0.31/0.56 | 0.32/0.89 | 1.64/1.74 | 1.61/1.74 | 0.41/0.58 | 0.42/0.79 |
| chain on + Drop | Cilium A | 0.31/0.48 | 0.33/0.65 | 1.59/1.89 | 1.64/1.86 | 0.37/0.53 | 0.47/0.61 |
| chain on + Hold | kindnet | 0.28/0.32 | 2.07/2.12 | 1.56/1.66 | 3.24/3.42 | 0.36/0.39 | 2.55/2.76 |
| chain on + Hold | Calico | 0.29/0.82 | 0.30/0.93 | 1.57/1.72 | 1.58/1.98 | 0.42/0.79 | 0.39/0.82 |
| chain on + Hold | Cilium A | 0.30/0.67 | 0.35/0.67 | 1.62/1.95 | 1.62/1.92 | 0.42/0.80 | 0.43/0.80 |
| chain off + Drop | kindnet | 1.17/1.61 | 1.53/2.14 | 3.29/3.46 | 2.08/3.33 | 0.98/1.56 | 2.16/2.66 |
| chain off + Drop | Calico | 1.19/1.41 | 1.16/1.38 | 3.31/3.67 | 3.38/3.80 | 1.40/1.65 | 1.37/1.53 |
| chain off + Drop | Cilium A | 1.22/1.86 | 1.27/1.77 | 3.43/4.15 | 3.41/4.15 | 1.58/1.97 | 1.50/2.14 |
| chain on + Drop | Cilium B | 0.24/1.05 | 0.25/0.90 | 1.54/1.91 | 1.55/1.85 | 0.39/1.14 | 0.37/1.04 |
| chain on + Hold | Cilium B | 0.30/0.53 | 0.31/0.53 | 1.61/1.88 | 1.60/1.88 | 0.43/0.65 | 0.39/0.62 |
| chain off + Drop | Cilium B | 1.08/1.81 | 1.08/1.50 | 3.25/3.81 | 3.27/3.70 | 1.36/1.53 | 1.35/1.89 |

How to read this table:

- **Chain on**: the pod starts only after its rules are in the kernel, so the
  first TCP reply arrives about 0.3 s after the first instruction (process
  start plus one round trip through the return tunnel).
- **Drop vs Hold with the chain on**: they look the same, because the block
  is claimed during CNI ADD. The guard never holds or drops anything in this
  scenario (all guard counters were 0).
- **Chain off + Drop**: the first replies come about 1 s later. Packets sent
  before the agent knew the address leaked (above). The guard's drop counter
  stayed 0 on kindnet and Calico. By the end of round 3 it reached v4 0 /
  v6 9 on Cilium A and v4 44 / v6 53 on Cilium B. Which packets those were was not analysed.
- **The udp columns** are about 1.3 s above tcp in every mode. The first UDP
  probe of each pod got no reply in time (probe timing, 0.5 s stdin hold plus
  `-t1`). TCP and SCTP show the actual path latency.
- **kindnet's v6 columns** (about 2 s) come from IPv6 neighbour resolution of
  the pod's gateway at pod start: the first IPv6 packet of any new pod, an
  unselected one included, waited about 1 s (`ip -6 neigh` INCOMPLETE ->
  REACHABLE). This is not berth.

### Exhaustion, agent down, restarts

Port range 60000-60010, smaller than one block, so no node can ever claim
one. 2 flood pods (chain on):

| check | kindnet | Calico | Cilium A | Cilium B |
|---|---|---|---|---|
| Drop: packets at world / drop counter v4/v6 | 0 / 374/375 | 0 / 366/366 | 0 / 377/377 | 0 / 352/351 |
| Hold: packets at world / hold counter v4/v6 / timed out | 0 / 264/258 / 344 | 0 / 237/235 / 332 | 0 / 246/243 / 320 | 0 / 260/259 / 345 |
| Hold, port range widened during the flood: released / first EIP packet after the patch / leaked | 192 / 0.28 s / 0 | 173 / 0.22 s / 0 | 198 / 0.21 s / 0 | 191 / 0.25 s / 0 |
| Allow (control): leaked / total | 1314/1314 | 1430/1430 | 1452/1452 | 1458/1458 |
| agent down: selected pod blocked, nothing sent; unselected pod blocked too | yes | yes | yes | yes |
| agent back: selected pod Running after | 19 s | 5 s | 11 s | 9 s |
| agent restart while 3 pods start: registrations kept, no leak | yes | yes | yes | yes |
| CNI restart while 6 pods start: leaks / pods without ADD / re-assert gaps | 0 / 0 / 1, 2, 1 ms | 0 / 0 / 6, 4, 8 ms | 0 / 0 / none (native: Cilium writes the entry itself) | 0 / 0 / none (native) |
| kube-proxy restart while 6 pods start: leaks / pods without ADD | 0 / 0 | 0 / 0 | 0 / 0 | n/a (no kube-proxy) |
| DEL: address gone from the nft sets, no conntrack entry on the egress IPs (checked once per mode) | 4/4 | 4/4 | 4/4 | 4/4 |

About these rows:

- **The Hold release row** is Hold working end to end in kind: packets held
  while no block existed were accepted after the agent claimed one and
  applied the rule in place, and they left SNATed. The same is verified on
  the kernel for TCP, UDP, SCTP and ICMP over v4 and v6 by
  `TestHoldNetnsIntegration`.
- **The auto-mode gap.** kindnet rewrites `10-kindnet.conflist` when kindnetd
  starts. Calico's `install-cni` rewrites `10-calico.conflist` (in place:
  truncate, then write) when calico-node starts. The agent re-asserted the
  entry 1-8 ms after the filesystem event. All 6 pods created during each
  CNI restart went through the plugin (the agent logged their ADD), and none
  leaked. The gap exists, but no pod fell into it in these runs, and it is
  far smaller than a pod start. kube-proxy does not touch the CNI
  configuration.
- **Cilium** keeps the entry itself in native mode, so there is no gap. A
  foreign edit of its conflist was undone within about 1 s (manual test), so
  auto mode stops after its fight detection and logs that native mode is
  needed.
- **Unselected pods while the agent is down** also stay in
  ContainerCreating. The plugin cannot know the selection without the agent,
  and `failurePolicy: Fail` fails closed. They start as soon as the agent is
  back.

## How to rerun

Each command creates the kind cluster `berth` from scratch and deletes an
existing one first. Only one cluster exists at a time.

```sh
hack/e2e/run.sh                                        # kindnet (default)
CNI=calico hack/e2e/run.sh
CNI=cilium CILIUM_MODE=kubeproxy hack/e2e/run.sh       # Cilium variant A
CNI=cilium CILIUM_MODE=kpr-legacy hack/e2e/run.sh      # Cilium variant B, supported config
CNI=cilium CILIUM_MODE=kpr hack/e2e/run.sh             # Cilium variant B, pure defaults (fails, see below)
CNI=cilium CILIUM_MODE=kpr BPF_DIVERT=1 hack/e2e/run.sh # pure defaults with --bpf-divert=on
CNI=cilium CILIUM_MODE=kpr CILIUM_EXTRA="--set bpf.datapathMode=netkit" BPF_DIVERT=1 hack/e2e/run.sh   # netkit
```

Useful switches:
- `PREBUILT=1` builds the binary on the host, which is faster than the Dockerfile.
- `REUSE=1` keeps the cluster; the CNI is not reinstalled.
- `SKIP_BUILD=1` (with `REUSE=1`) reuses the images already loaded into kind.
- `ONLY="matrix dest restart"` runs only the named groups (`alloc matrix negative icmperr bulk failover dest leak metrics restart`
  and the announce mode Service groups `svc-l2 svc-switch svc-bgp svc-drop svc-kubevip`, see
  [announcement.md](announcement.md) and [below](#announce-mode-service)).
- `KUBE_PROXY_MODE=iptables|nftables|ipvs` sets kube-proxy's mode in the kind cluster (default: iptables).
- `CHAIN=auto|native|off` sets how the CNI chain plugin is installed. The default is `native` for Cilium (`cni.configMap`) and `auto` otherwise; see [cni-chaining.md](cni-chaining.md).
- `TUNNEL_FAMILY=ipv4|ipv6` starts the agents with `--tunnel-family`, i.e. chooses the underlay of the VXLAN return tunnel (default: the nodes' first InternalIP, IPv4 in kind).
- `SUDO=` (empty) runs docker and kind without sudo, for a user in the docker group. The `svc-*` groups still need root on the host.
- `CILIUM_EXTRA="--set k=v"` passes extra `cilium install` settings.
- `CALICO_VERSION` / `CILIUM_VERSION` override the pinned versions.

The CNI installers live in `hack/e2e/cni.sh`. Cilium needs the `cilium` CLI
(v0.20.2 was used, from the official GitHub release).

## Test environment

- Host: Ubuntu 26.04, kernel 7.0.0-30-generic, 2 CPUs, 3.8 GB RAM + 4 GB swap.
- kind v0.30.0, node image k8s v1.34.0 (Debian 12, nft 1.0.6, iptables 1.8.9 nf_tables).
- Cluster: dual-stack, 1 control-plane + 2 workers. Pod CIDRs 10.244.0.0/16 and
  fd00:10:244::/56; service CIDRs 10.96.0.0/16 and fd00:10:96::/112.
- All three nodes were used for every variant. Cilium did not need the
  2-node fallback: peak usage was about 2.6 GB RAM plus swap, with Hubble,
  Hubble relay/UI and the Envoy DaemonSet disabled and one operator replica.
- `fs.inotify.max_user_instances` on the host was raised from 128 to 512 (`sysctl -w`,
  the remedy kind documents for multi-node clusters) before the final runs.
  With 128, the host had 140 inotify instances in use once Calico ran on three
  kind nodes. The agent's first version then crashed on start ("too many open
  files" from the conflist watcher). The agent now falls back to polling
  instead (unit test `TestRunWithoutInotifyPolls`), but the gap numbers below
  were measured with inotify.

## The restart group

`phase_restart` in `hack/e2e/run.sh` runs for every CNI. It runs the same
scenario once for each of these restarts:

| scenario | how |
|---|---|
| `agent@source delete` | delete the berth agent pod on the remote source node; wait for the DaemonSet's replacement to be Ready |
| `agent@source kill-9` | `pkill -9` of the agent process on that node; kubelet restarts the container |
| `agent@gateway delete` / `kill-9` | the same on the current gateway node |
| `controller` | `kubectl rollout restart deploy/berth-controller` |
| `kube-proxy` | `rollout restart ds/kube-proxy`; skipped when there is no kube-proxy (Cilium KPR) |
| `cni <name>` | kindnet: `ds/kindnet`; Calico: `ds/calico-node` + `deploy/calico-kube-controllers`; Cilium: `ds/cilium` + `deploy/cilium-operator` |
| `all at once` | all of the above restarted together (agents DaemonSet, controller, kube-proxy, CNI) |

During each scenario:
- Four long-lived TCP echo sessions run, one line every 0.2 s:
  - v4 and v6 from a client pod on a remote source node (return traffic through the tunnel from the gateway);
  - v4 and v6 from the client pod on the gateway node (gateway-local return path).
- Both pods keep opening new TCP and UDP v4/v6 connections, one round every
  5 s. The rate is capped on purpose: TIME_WAIT conntrack entries count as
  block usage, and a higher rate makes the agent correctly claim a second
  block, which changes the dataplane during the scenario.
- One control session runs from an *unselected* pod on each of those two
  nodes. It is NATed by the CNI, not by berth.
- The run starts from a quiet allocation state: one block per family per
  node, none draining.

Checks per scenario (group `restart`):
1. Each established session is still alive, with the same world-side source
   port, still echoing after the restart. Its longest echo gap is at most
   **1.0 s**, or 25 s if the gateway role moved.
   - Why 1.0 s: the echo period is 0.2 s, and one lost segment already costs
     at least TCP's 200 ms minimum RTO plus the next echo. A dataplane flushed
     for one agent sync period (5 s) would show as a gap of ≥ 5 s.
   - Normal measured jitter here is 0.21-0.30 s.
   - A gap above 1.0 s passes only if it is shown not to be a network event:
     zero TCP retransmissions on both ends of the session, and the unselected
     control session on the same node also stalled ≥ 0.5 s in the same time
     window. That is CPU starvation on this 2-CPU host, not packet loss (see
     [Cilium](#restart-results-cilium)). Raw gap, retransmits and control gap
     are always printed.
2. No new connection failed during the restart.
3. Right after the restart, new TCP/UDP/SCTP/ICMP connections over v4 and v6
   work from both pods (the same assertions as the matrix group: EIP seen by
   world, port in the node's own blocks, tunnelled return counted).
4. PortBlocks are the same objects: same names and UIDs, nothing re-claimed.
5. Per node, our dataplane is unchanged byte for byte:
   - nft table handle (detects a delete+recreate) and the stateless ruleset;
   - `berth-*` devices including ifindex (detects recreation);
   - routes, rules and proxy entries with protocol 83.
6. The `tunnel_rx` nft counter of the remote source nodes did not go backwards
   (it is not reset).
7. On every node, the CNI plugin's registrations (files under
   `/run/berth/registrations`) of pods that still exist are all still
   there. A pod the restart itself deleted, such as the old controller pod,
   is correctly unregistered by CNI DEL. 3 checks per scenario: 144 restart
   checks instead of 120.

Gateway lease timing, the reason for the 25 s bound: the lease lasts 15 s and
is renewed every 5 s, and other candidates retry every 5 s. In every final
run the gateway role stayed where it was, so the 25 s bound was never used.

## kindnet

- Versions: kindnetd v20250512-df8de77b (kind v0.30.0 default) with
  kube-proxy (iptables mode).
- Required settings, CNI side: none. berth side: none.

Final from-scratch run (with leak protection, CNI chain `auto`): **372 PASS / 0 FAIL / 3 XFAIL** (1636 s). Per group: alloc 8/0, matrix 24/0, negative 7/0, icmperr 6/0, bulk 6/0, failover 19/0, dest 93/0, leak 63/0/3 XFAIL, restart 144/0, final 2/0.

Failover timeline: agent removal requested t=0, agent pod gone +3s, old dataplane wiped +5s, lease acquired by berth-worker2 +15s (= 12s after the old agent stopped).

| restart scenario | restart took | gateway | longest echo gap (4 sessions) | retransmits pod/world | new conns during restart |
|---|---|---|---|---|---|
| agent@source delete | 13.24s | stayed | 0.22 s | 0/0 | 39/39 |
| agent@source kill-9 | 2.68s | stayed | 0.22 s | 0/0 | 27/27 |
| agent@gateway delete | 2.49s | stayed | 0.24 s | 0/0 | 27/27 |
| agent@gateway kill-9 | 2.69s | stayed | 0.22 s | 0/0 | 27/27 |
| controller | 3.82s | stayed | 0.25 s | 0/0 | 28/28 |
| kube-proxy | 3.75s | stayed | 0.25 s | 0/0 | 27/27 |
| cni kindnet | 6.17s | stayed | 0.27 s | 0/0 | 31/31 |
| all at once | 21.24s | stayed | 0.36 s | 0/0 | 47/47 |

No session exceeded the 1.0 s bound; the explained-stall rule was not used. "agent@source delete" took 13.24 s in this run (the replacement agent pod was Ready late; 2.5 s in the previous runs). The sessions were not affected. "all at once" now takes about 20 s instead of 7.5 s: the restarted controller pod's sandbox goes through the berth plugin while the agents restart too, so kubelet retries it (failurePolicy Fail, [cni-chaining.md](cni-chaining.md#failure-modes)).

## Calico

- Versions: Calico v3.33.0 installed with the tigera-operator (v1.44.0) from
  the official manifests (`operator-crds.yaml`, `tigera-operator.yaml`), plus
  this Installation:
  - `linuxDataplane: Iptables` (the default; Felix picked the iptables-nft backend);
  - `nodeAddressAutodetectionV4/V6: kubernetes: NodeInternalIP`;
  - two pools covering kubeadm's cluster CIDRs, 10.244.0.0/16 (blockSize 26)
    and fd00:10:244::/56 (blockSize 122), both
    `encapsulation: VXLANCrossSubnet` and `natOutgoing: Enabled`.
- APIServer, Goldmane and Whisker were not installed. kube-proxy kept (iptables mode).
- Required settings, CNI side: none beyond a normal dual-stack install. Felix
  defaults were used, including `chainInsertMode: Insert`. berth side: none.

Why it works:
- Felix's `cali-nat-outgoing` MASQUERADE sits in the iptables-nft `ip nat` /
  `ip6 nat` POSTROUTING chains at priority `srcnat` (100). Our SNAT chain is a
  separate table at `srcnat - 10`, so it runs first.
- Once a NAT binding exists for the connection, later nat chains at the same
  hook are not evaluated. Observed on a worker: `table inet berth ... type
  nat hook postrouting priority srcnat - 10` next to `table ip nat ... priority
  srcnat` holding `cali-nat-outgoing ... -j MASQUERADE --random-fully`.
  World saw the EIP, never the node IP, for selected pods.
- `chainInsertMode` (Insert/Append) only orders rules inside the iptables
  chains, so it does not matter: our rules are in our own nft table with
  their own hook priority.
- Calico's marks (0x10000/0x1b0000, mask 0xffff0000 by default) do not
  overlap our steering mask 0xff.
- Felix does not touch the `berth-*` devices, routes in tables 21249+,
  or rules with protocol 83.
- The de-NATed return packet (in on Berth's tunnel device, out `cali*`) is
  accepted by Calico's `cali-tw-*` chain as RELATED/ESTABLISHED.

Final from-scratch run (with leak protection, CNI chain `auto`): **372 PASS / 0 FAIL / 3 XFAIL** (1794 s). Per group: alloc 8/0, matrix 24/0, negative 7/0, icmperr 6/0, bulk 6/0, failover 19/0, dest 93/0, leak 63/0/3 XFAIL, restart 144/0, final 2/0.

Failover timeline: agent removal requested t=0, agent pod gone +2s, old dataplane wiped +5s, lease acquired by berth-worker2 +14s (= 12s after the old agent stopped).

| restart scenario | restart took | gateway | longest echo gap (4 sessions) | retransmits pod/world | new conns during restart |
|---|---|---|---|---|---|
| agent@source delete | 2.53s | stayed | 0.29 s | 0/0 | 27/27 |
| agent@source kill-9 | 2.73s | stayed | 0.23 s | 0/0 | 27/27 |
| agent@gateway delete | 2.53s | stayed | 0.24 s | 0/0 | 27/27 |
| agent@gateway kill-9 | 2.74s | stayed | 0.23 s | 0/0 | 27/27 |
| controller | 1.63s | stayed | 0.36 s | 0/0 | 27/27 |
| kube-proxy | 3.72s | stayed | 0.31 s | 0/0 | 28/28 |
| cni calico | 46.31s | stayed | 0.35 s | 0/0 | 75/75 |
| all at once | 51.75s | stayed | 0.55 s | 0/0 | 80/80 |

No session exceeded the 1.0 s bound; the explained-stall rule was not used.

## Cilium variant A: kube-proxy kept

- Versions: Cilium 1.20.4 (cilium CLI v0.20.2), kube-proxy kept (iptables mode).
- `cilium install` settings (`hack/e2e/cni.sh`):
  - `kubeProxyReplacement=false`, `bpf.masquerade=false` (iptables masquerade);
  - `enableIPv4Masquerade=true`, `enableIPv6Masquerade=true`;
  - `ipv4.enabled=true`, `ipv6.enabled=true`, `ipam.mode=kubernetes`;
  - default routing mode (tunnel/vxlan);
  - `hubble.enabled=false`, `envoy.enabled=false`, `operator.replicas=1`;
  - **`sctp.enabled=true`**.
- Required settings, CNI side:
  - **`sctp.enabled=true`**. Without it Cilium drops all SCTP from pods,
    berth or not. With default Cilium settings the run was 168/24; 22 of
    those failures were SCTP. The unselected pod failed the same way.
    `cilium-dbg monitor --type drop`:
    `xx drop (CT: Unknown L4 protocol) ... file bpf_lxc.c:499 ... 10.244.1.247:55202 -> 172.18.255.245:9002 sctp`.
  - `ipam.mode=kubernetes`, or any IPAM whose pod ranges are listed in the
    EgressNAT's `excludedCIDRs`. Cilium's default `cluster-pool` uses
    10.0.0.0/8 and fd02::/104, not kubeadm's cluster CIDR. The harness now
    refuses to run if pod IPs fall outside the excluded pod CIDRs
    (`check_pod_cidrs`).
- Required settings, berth side: none.

Notes:
- Even with `kubeProxyReplacement=false`, Cilium 1.20 translates ClusterIPs
  in BPF and tunnels pod-to-pod traffic without host netfilter. In-cluster
  flows therefore never reach our nft chain: an even stronger "not NATed".
- The negative group's kube-dns check now takes its evidence from the
  datapath in use: netfilter conntrack, or Cilium's BPF CT, where it showed
  `UDP OUT 10.244.1.174:36690 -> 10.244.2.70:53 ... NatPort=0`.

Final from-scratch run (with leak protection, CNI chain `native` via `cni.configMap`): **372 PASS / 0 FAIL / 3 XFAIL** (2040 s). Per group: alloc 8/0, matrix 24/0, negative 7/0, icmperr 6/0, bulk 6/0, failover 19/0, dest 93/0, leak 63/0/3 XFAIL, restart 144/0, final 2/0.

Failover timeline: agent removal requested t=0, agent pod gone +2s, old dataplane wiped +5s, lease acquired by berth-worker2 +19s (= 17s after the old agent stopped).

| restart scenario | restart took | gateway | longest echo gap (4 sessions) | retransmits pod/world | new conns during restart |
|---|---|---|---|---|---|
| agent@source delete | 2.56s | stayed | 0.25 s | 0/0 | 27/27 |
| agent@source kill-9 | 2.74s | stayed | 0.23 s | 0/0 | 27/27 |
| agent@gateway delete | 2.55s | stayed | 0.22 s | 0/0 | 27/27 |
| agent@gateway kill-9 | 2.81s | stayed | 0.22 s | 0/0 | 27/27 |
| controller | 3.30s | stayed | 0.25 s | 0/0 | 27/27 |
| kube-proxy | 4.58s | stayed | 0.23 s | 0/0 | 28/28 |
| cni cilium | 27.20s | stayed | 2.02 s | 0/0 | 55/55 |
| all at once | 45.25s | stayed | 2.69 s | 0/0 | 68/68 |

Sessions above the 1.0 s bound that passed by the explained-stall rule (0 retransmits on both ends; the unselected control session on the same node stalled too):
- cni cilium: client-w1 v4 1.42 s, v6 1.22 s (control 1.01 s); client-w2 v4 2.02 s, v6 1.69 s (control 1.61 s)
- all at once: client-w1 v4 2.69 s, v6 2.10 s (control 1.29 s); client-w2 v4 1.22 s, v6 1.56 s (control 1.30 s)

These gaps are longer than in the earlier run (1.10-1.14 s; the cause of the difference was not investigated). The evidence is the same as there: no retransmission on either end, and traffic berth never touches stalled as well.

## Cilium variant B: kube-proxy replacement

kind with `kubeProxyMode: none`. Common settings as in variant A, plus
`kubeProxyReplacement=true`, `bpf.masquerade=true`,
`k8sServiceHost=berth-control-plane`, `k8sServicePort=6443`.

### Pure defaults (eBPF host routing + BPF masquerade): needs `--bpf-divert=on`

Without the agent flag `--bpf-divert=on` this mode does not work, as described below. With it,
it passes; see [cilium-ebpf.md](cilium-ebpf.md) (the flag implements the "tc program ... before
Cilium's `bpf_host`" mentioned at the end of this section, but sends the packets through
netfilter instead of keeping NAT state in BPF).

`CILIUM_MODE=kpr`, no divert. Cilium status on a worker:

```
KubeProxyReplacement:   True   [eth0 ... (Direct Routing), berth-vrf 127.0.0.1]
Routing:                Network: Tunnel [vxlan]   Host: BPF
Masquerading:           BPF   [eth0, berth-vrf]   10.244.2.0/24 fd00:10:244:2::/64
```

Partial run (`ONLY="alloc matrix negative icmperr bulk"`): 23 PASS / 30 FAIL.
- **matrix 0/24**: world saw the *node* IP (e.g. 172.18.0.3:60738) for every
  selected pod, including pods on the gateway node, and `sid_rx` never moved.
- **alloc 3 FAIL**: no NAT happens in conntrack, so block usage stays 0 and
  no second block is claimed.
- **icmperr v6 3 FAIL**: ICMPv6 errors are not returned to the pod by
  Cilium's BPF NAT.
- Passing groups are those that do not depend on our SNAT: negative, bulk
  (byte count only), icmperr v4.

Evidence that the pod's packets never reach netfilter:
- A probe table counting `ip saddr <pod>` at the netfilter postrouting hook
  (priority -500) on the source node saw **0 packets** while the pod opened
  TCP and UDP connections to world.
- `conntrack -L --orig-src <pod>` on that node: **0 entries**.
- Cilium's BPF NAT table had the masquerade:
  `TCP OUT 10.244.2.106:60738 -> 172.18.255.245:9000 XLATE_SRC 172.18.0.3:60738`.
- `cilium-dbg monitor --type trace` showed the endpoint's packet going
  straight to the uplink: `-> network flow ... identity 26855->world-ipv4
  state new ifindex eth0 ... 10.244.2.106:33360 -> 172.18.255.245:9001 udp`.
  There is no to-stack hop: `bpf_lxc` FIB-redirects (`bpf_redirect_neigh`) to
  eth0, and `bpf_host` on eth0 does the BPF masquerade on egress.

Why this cannot work with the netfilter design:
- berth's SNAT is an nft `nat` postrouting chain. Its port-block mapping
  lives in netfilter conntrack, which also de-NATs the decapsulated return
  packet in prerouting.
- With eBPF host routing, pod egress never enters the host stack, so neither
  the SNAT nor the conntrack entry exists.
- No Cilium masquerade exclusion can fix that:
  - ip-masq-agent `nonMasqueradeCIDRs`, `egressMasqueradeInterfaces`, or
    `ipv4NativeRoutingCIDR` would only make the packet leave with the
    unroutable pod IP;
  - it still bypasses netfilter.

What would be needed for pure eBPF host routing without going through netfilter (not
implemented; `--bpf-divert` takes the other way):
- SNAT and its reverse in BPF on the egress path, in the same place as
  Cilium's BPF masquerade. That is either Cilium's own egress gateway / BPF
  NAT taught to use per-node port ranges, or a tc program of ours that runs
  *before* Cilium's `bpf_host` on the uplink and keeps its own NAT state.
- The decapsulation would have to hand the de-NATed packet to Cilium's endpoint
  delivery (`bpf_lxc` ingress) with the original tuple, which means reverse
  NAT in BPF on the decap side as well, since netfilter conntrack would hold
  no entry.
- In practice this means integrating with Cilium's datapath (or Cilium's
  egress-gateway feature) rather than coexisting next to it.

### Supported: `bpf.hostLegacyRouting=true` (`CILIUM_MODE=kpr-legacy`)

The least invasive change found: keep KPR and BPF masquerade, and only turn
off eBPF host routing. Pod traffic then goes through the host stack, where our
nft SNAT runs at `srcnat - 10`. Cilium's BPF masquerade on eth0 leaves the
packet alone because its source (the EIP) is not a local endpoint. The return
path (decapsulation -> prerouting -> conntrack de-NAT -> route via
`cilium_host` -> `bpf_lxc`) works unchanged.

Cilium status shows `Host: Legacy` with `Masquerading: BPF`.

Final run with leak protection, from scratch, **partial** (`ONLY="matrix dest leak restart"`, CNI chain `native`): **304 PASS / 0 FAIL / 3 XFAIL** (1974 s). Per group: matrix 24/0, dest 93/0, leak 59/0/3 XFAIL, restart 126/0, final 2/0. The earlier full run (before `dest` and `leak` existed) was 177/0.

| restart scenario | restart took | gateway | longest echo gap (4 sessions) | retransmits pod/world | new conns during restart |
|---|---|---|---|---|---|
| agent@source delete | 2.51s | stayed | 0.24 s | 0/0 | 27/27 |
| agent@source kill-9 | 2.77s | stayed | 0.23 s | 0/0 | 27/27 |
| agent@gateway delete | 2.54s | stayed | 0.28 s | 0/0 | 27/27 |
| agent@gateway kill-9 | 2.72s | stayed | 0.23 s | 0/0 | 27/27 |
| controller | 2.35s | stayed | 0.27 s | 0/0 | 27/27 |
| cni cilium | 27.89s | stayed | 1.45 s | 0/0 | 56/56 |
| all at once | 64.15s | stayed | 2.64 s | 0/0 | 86/86 |

Sessions above the 1.0 s bound that passed by the explained-stall rule (0 retransmits on both ends; the unselected control session stalled too):
- cni cilium: client-cp v4 1.45 s, v6 1.31 s (control 0.97 s)
- all at once: client-w1 v4 1.03 s (control 0.83 s), v6 1.01 s (control 0.72 s); client-cp v4 2.64 s, v6 2.31 s (control 2.01 s)

Candidates considered:
- `bpf.masquerade=false` (iptables masquerade) with KPR would also force
  legacy host routing, since eBPF host routing requires BPF masquerade. It
  changes two behaviours instead of one and was not run.
- Masquerade exclusions (ip-masq-agent, `egressMasqueradeInterfaces`,
  native-routing CIDR) do not help, per the evidence above.

In the pure-defaults run, Cilium's runtime device detection had added
`berth-vrf` (the VRF of the previous return path) to its KPR/masquerade
devices. With the VXLAN tunnel there is no such device, and `berth-tnl` is
not picked up: Cilium lists and attaches its programs to `eth0` on a worker,
and to `eth0` and `berth-eip` (the dummy device the egress IP is routed to)
on the gateway node, in `kpr-legacy` and with eBPF host routing
([below](#vxlan-return-tunnel)). No check was affected either way. Operators
who want to rule it out can pin Cilium's `devices` to the uplink (not tested).

### Restart results (Cilium)

Restarting `cilium-agent` loads and compiles BPF and saturates both CPUs of
this host for a few seconds. In a dedicated experiment the cilium pod on one
worker was deleted three times, with sessions from both an unselected pod
(Cilium masquerade, no berth) and a selected pod on that worker:

| round | unselected v4 | unselected v6 | selected v4 | selected v6 | retransmits |
|---|---|---|---|---|---|
| 1 | 0.49 s | 0.35 s | 0.31 s | 0.38 s | 0 |
| 2 | 0.70 s | **1.25 s** | 0.64 s | 0.73 s | 0 |
| 3 | 0.45 s | 0.41 s | 0.35 s | 0.36 s | 0 |

The stall hits traffic that berth never touches just as hard, with zero
retransmissions, so it is host scheduling, not the data path. That is the
basis of the "explained stall" rule in [the restart group](#the-restart-group).

## Changes on the berth side

1. **Gateway agent restart blipped traffic** (fixed, `internal/agent/election.go`).
   - Root cause: `LeaseElector.Sync` started the acquire/renew loop in a
     goroutine, so the reconcile that called it saw `IsLeader=false` on a
     fresh agent. A restarted gateway agent therefore applied a dataplane
     without the gateway role (tunnel, EIP dummy and proxy ARP/NDP deleted,
     steering removed) and cleared `status.gatewayNode`. A moment later it
     renewed its own lease and recreated everything.
   - Evidence from the old image, gateway agent log after a pod delete:
     `dataplane changed ... "gateway":false ... "deletes":...` then
     `"gateway":true,"remotes":2,"linkCmds":4`. The remote sessions showed a
     0.41 s gap at the same instant, against 0.21 s otherwise.
   - Fix: the first acquire/renew of a newly wanted lease runs synchronously
     inside `Sync`, so a restarted holder keeps its lease and its gateway
     role without a gap. The gateway never moved in any restart scenario.
   - Unit test: `TestLeaseElectorRestartKeepsLeaseSynchronously`.
2. **Lease release race** (fixed, same file).
   - Found as a flaky `TestLeaseElectorLifecycle`. A renewal still in flight
     could land after `ReleaseLease`, whose conflict error is ignored, and
     keep the lease for a full lease duration.
   - `Sync` now cancels a loop and waits for its goroutine to exit before
     releasing. Test passed 30/30 afterwards.
3. **nft table replaced and counters reset on every agent start** (fixed,
   `internal/dataplane/linux.go`).
   - The first sync of a new process always reloaded the table: a new table
     handle, and `sid_rx` back to 0. The restart group observed this with the
     old image as `sid_rx counter kept berth-worker 30 -> 0` and a changed
     table handle.
   - Fix: on the first sync, if the table exists, the agent loads the
     rendered script into a throwaway network namespace
     (`unshare --net -- sh -c 'nft -f - && nft -s list table inet berth'`)
     and compares that canonical listing with the kernel's. If they are
     identical it adopts the table instead of replacing it. Any difference or
     error falls back to the atomic replace.
   - Result: same table handle and monotonic counters across every restart
     scenario.
   - Unit test: `TestApplyAdoptsIdenticalTableAfterRestart`.
   - Superseded by the netlink applier (see "nftables over netlink" below):
     the agent reads the live table back over netlink and compares it
     structurally with the rendered model; no throwaway netns, no `nft`.

4. **Leak protection** ([leak-protection.md](leak-protection.md), [cni-chaining.md](cni-chaining.md)).
   - `onUnavailable` and a guard chain at `forward` (`filter + 10`) in the same table.
   - The nft table is now updated **in place** (flush + redefine in one
     transaction) instead of being replaced. Reason: every hook
     unregistration drops all packets held in nfqueue, verified on kernel 7.0.
     The base chains (`sid_watch`, `guard`, `postrouting`, `steer`) exist
     whenever the table does. Side effects: the table handle and all
     counters survive every update. The restart group's "dataplane
     unchanged" check (handle + ruleset) passes as before.
   - The CNI chain plugin and the agent's socket API.
   - Blocks are claimed when a selected pod is bound to the node.
   - An API error during a claim no longer prevents the Apply.
   - Conntrack hygiene for new and deleted pod addresses.

No change was needed for any CNI in rule priorities, mark masks or rp_filter.
- Our marks (mask 0xff) stay clear of kube-proxy 0x4000/0x8000, Calico's
  0xffff0000 bits and Cilium's 0x0f00 magic marks.
- `srcnat - 10` beats every CNI's masquerade that runs in netfilter.

### Destination selection (see destinations.md)

The nft rule per egress changed from `daddr != @nonat ... snat` to a per-pod-group
interval verdict map (`ip daddr vmap @gN_v4_dst`) that jumps to the egress's SNAT chain.
It is the same netfilter hook (`srcnat - 10`), so nothing in the CNI interplay
above changed. The agent-restart scenarios still adopt the live table without
replacing it (same handle), with the new ruleset.

### Test-harness fixes found on the way

- World with several addresses: SCTP is multi-homed, so a wildcard SCTP listener
  answered from another address than the one contacted and the NATed association
  failed (v4 and v6). SCTP listeners are now bound per address. The IPv6
  secondary addresses are marked deprecated (`preferred_lft 0`), otherwise the
  wildcard UDP6 listener replied from the wrong source address.
- `REUSE=1` recreates the world container, which gets new MACs; nodes kept stale
  neighbour entries, so the first connections to its addresses hung for about
  8 s. The world's addresses are flushed from the nodes' neighbour tables on start.

They caused failures that were not berth's:
- `put_file` via `kubectl exec -i` stdin sometimes wrote an empty file under
  load. Content now goes base64-encoded on the command line, and its size is
  verified.
- Test pods had `sleep` as PID 1, which never reaped, so `kill -0` reported
  zombies as alive. Pods now use `shareProcessNamespace: true` (pause reaps),
  and liveness checks ignore zombies.
- The world container also never reaped and has a pids limit (3647). It now
  runs with `docker run --init`.
- World's reply server `SYSTEM:echo $SOCAT_PEERADDR ...` raced: the shell
  could exit before socat wrote the request into it, and socat then failed
  with EPIPE and dropped the reply. Seen as about 1% "no reply" probes;
  world logged `write(6, ..., 3): Broken pipe`; a capture showed FIN+RST
  without data. The server now reads the request first.
- SCTP probes keep stdin open for 4 s instead of 2 s. That tolerates one INIT
  retransmission (RTO.Initial 3 s), as the TCP probe tolerates one SYN
  retransmission (1 s).

## Netlink dataplane (no `ip` / `conntrack` binaries)

The agent programs links, addresses, routes, rules and proxy neighbour entries
over rtnetlink and reads / deletes conntrack entries over ctnetlink. (At
that step the only binary it still executed was `nft`; since "nftables over
netlink" below it executes none.) Design, kernel
quirks and measurements: [hack/spike/NOTES.md](../hack/spike/NOTES.md),
"Addendum: netlink".

Kernel requirements are unchanged (nothing beyond what the dataplane
already needed). The conntrack usage sample uses the kernel-side dump filter
(`CTA_FILTER`, Linux >= 5.8) only for the address families where a probe at
agent start (throwaway netns, synthetic entries) verified it; otherwise it
filters in userspace with the same result. On Linux 5.10 to 7.0 the IPv6
filter matches inverted (kernel bug), so IPv6 is filtered in userspace there;
the agent logs the mode once per family (`conntrack usage sampling`).

None of the tested CNIs uses netfilter conntrack marks (`ct mark` in nft,
`CONNMARK` / `connmark` in iptables-nft and iptables-legacy): 0 rules on a
worker with kindnet + kube-proxy, Calico v3.33.0 and Cilium A. Tagging flows
with a ct mark was not needed anyway (see NOTES).

Runs with this change (kernel 7.0, same environment as above):

| run | alloc | matrix | negative | icmperr | bulk | failover | dest | leak | metrics | restart | final | total | elapsed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| kindnet, from scratch, Dockerfile build | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 39/0 | 144/0 | 2/0 | **411/0/3** | 2087 s |
| Calico v3.33.0, from scratch (`PREBUILT=1`) | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 32/7 | 144/0 | 2/0 | 404/7/3 | 2490 s |
| Calico, **partial** rerun `REUSE=1 ONLY=metrics` on the same cluster | | | | | | | | | 39/0 | | 2/0 | 41/0 | 276 s |
| Cilium 1.20.4 A (`kubeproxy`), from scratch (`PREBUILT=1`) | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 39/0 | 144/0 | 2/0 | **411/0/3** | 2307 s |

The 7 Calico failures were the host disk running full during the metrics
group (`promtool`: "mkdir /tmp/test_storage...: no space left on device"; the
Prometheus checks then returned empty results). Dangling image layers of
earlier builds were pruned and the metrics group passed on the same cluster
(39/0). Cilium B (`kpr-legacy`) was not rerun.

Agent upgrade under traffic (kindnet cluster after the full run): all agents
rolled to the old image (previous commit, `ip` / `conntrack` exec), traffic
started (long-lived TCP v4 and v6 sessions on both workers, 20 UDP flows per
worker), then rolled to the new image. Result: the four sessions stayed alive
on the same NAT port (longest echo gap 2 s); the PortBlock objects were
identical before and after (names, UIDs, state), no block was released or
claimed; `berth_node_ports_in_use` (IPv4) equalled the node's `conntrack -L`
count of the block ports at every 2 s sample through the roll (21 = 21 on both
workers). No ruleset change was involved, so existing flows needed no
migration. A first attempt with an ad-hoc UDP generator lost the generator
flows on one worker (11 of 20 already before the roll); its metric also
matched the node's conntrack afterwards (1 = 1), and the run was repeated
with the suite's load generator as above.

## nftables over netlink (no binaries in the image)

The agent programs its nftables table over nfnetlink with
`github.com/google/nftables` (one batch = one transaction per update) and
executes no external command at all. The image is distroless static
(`gcr.io/distroless/static-debian12`, pinned by digest): `berth`,
`berth-cni`, CA certificates, tzdata, `/etc/passwd`; no shell, no `nft`,
`ip`, `conntrack`, `cp` (checked by listing the built image). The CNI
plugin is copied to the host in Go, probes are HTTP, `berth cleanup` runs
as the container's arguments (or `kubectl exec <agent> -- berth cleanup`,
no shell needed). To inspect the ruleset use the node's `nft list table
inet berth`. Image size: 211 MB on disk / 52.8 MB compressed content before
(debian bookworm-slim + nftables), 89.3 MB / 21.5 MB after (`docker images`).

The live table is read back over netlink and compared structurally with the
rendered model; equal means no transaction (restart and upgrade adoption),
different means an in-place update of only the differing sets and chains
(base chains are never deleted, counters never re-created). Design, library
gaps and byte-order findings: [hack/spike/NOTES.md](../hack/spike/NOTES.md),
"Addendum: nftables over netlink".

Runs with this change (kernel 7.0, same environment as above):

| run | alloc | matrix | negative | icmperr | bulk | failover | dest | leak | metrics | restart | final | total | elapsed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| kindnet, from scratch, Dockerfile build | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 39/0 | 144/0 | 2/0 | **411/0/3** | 2136 s |
| Calico v3.33.0, from scratch (`PREBUILT=1`, same distroless base) | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 39/0 | 144/0 | 2/0 | **411/0/3** | 2018 s |
| Cilium 1.20.4 A (`kubeproxy`), from scratch (`PREBUILT=1`) | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 39/0 | 144/0 | 2/0 | **411/0/3** | 2230 s |
| Cilium 1.20.4 B (`kpr-legacy`), from scratch (`PREBUILT=1`) | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 58/1/3 | 39/0 | 126/0 | 1/1 | 387/2/3 | 2348 s |
| Cilium B, **partial** rerun `REUSE=1 ONLY=leak`, new image | | | | | | | | 58/1/3 | | | 2/0 | 60/1/3 | |
| Cilium B, **partial** rerun `REUSE=1 ONLY=leak`, previous commit's image (comparison) | | | | | | | | 57/2/3 | | | 2/0 | 59/2/3 | |
| Cilium B, **partial** rerun `REUSE=1 ONLY=leak`, new image, agents at debug log level | | | | | | | | 59/0/3 | | | 2/0 | **61/0/3** | |

Cilium B notes (restart has 18 checks fewer without kube-proxy). The two
failures of the full run: (1) leak "chain off + Drop: every pod reached
world with the EIP within 6 s" (slowest 7.29 s, pods r1-1/r1-2 of the
fresh-node round; medians as in every other run). The agents' logs show the
worker's block and nft update at the claim second and the gateway's
steering in the same second, and those pods left nothing un-NATed, so
their rules were in place before they sent. (2) final "agents logged no
errors": one `Reconciler error` on a PortBlock API call during the
agent-restart-while-pods-start scenario (agent code untouched by this
change; the pod was replaced before its full message could be read; not
reproduced in the three reruns). Leak-group reruns on the same cluster:
the timing check failed once more with the new image (8.36 s, again
r1-1/r1-2) and passed in the third (4.27 s, whole leak group 59/0/3);
with the previous commit's image it passed (3.42 s), but two other leak
checks failed there ("exhaustion Allow (control)": world saw 0 packets;
"agent down: selected pod does not start"). On this 2-CPU host the Cilium B
leak group is therefore not stable with either image; a regression in the
timing check is not proven, but also not excluded by 3 + 1 runs. Dataplane apply duration on the worker during
those reruns: mean 34 ms (81 applies, 83 % < 50 ms) with the new agent,
78 ms (80 applies, 54 % < 50 ms) with the previous one.

Agent upgrade under traffic (kindnet cluster after the full run, script
reusing the restart group's scenario): every berth pod rolled to the
previous commit's image (`nft -f`), a Hold egress with no obtainable block
created (its guard chain queues new flows; a pod sending to world the
whole time), long-lived TCP sessions v4 + v6 on both workers plus a new
connection every ~1.25 s, then every berth pod rolled to the new image.
27 PASS / 0 FAIL: sessions alive on the same world port (longest echo gap
0.27 s, no retransmission), 28/28 new connections during the roll ok,
PortBlocks identical (names + UIDs), nft table and base chain handles
unchanged on all nodes, the `nft -s` ruleset, devices, routes, rules and
proxies unchanged, no named counter decreased (`sid_rx` 28191 -> 28424 on
the remote source), the new agents logged 0 nftables transactions (they
adopted the old agent's table as is), the Hold egress's queue rules stayed,
its hold counters kept rising (180/176 -> 187/183) and world received 0
packets from that pod (fail closed throughout). Held packets themselves
live in the agent process's nfqueue socket: those in flight when the old
process exits are dropped by the kernel (no bypass), at any version.

## Announce mode Service

Groups `svc-l2`, `svc-switch`, `svc-bgp`, `svc-drop`, `svc-kubevip` (`hack/e2e/announce.sh`); what the
mode does and how to set it up: [announcement.md](announcement.md). Versions: MetalLB v0.16.1 in FRR-K8s
mode (frr-k8s v0.0.25, FRR 10.4.3), kube-vip v1.3.1, an FRR 10.4.3 container as the upstream router
(`bgp listen range` over the kind subnets, `maximum-paths 8`, `fib_multipath_hash_policy=1` for v4 and v6),
`world2` on its own docker network behind the router. Every group creates its own `EgressNAT` in mode
`Service` and client pods on all three nodes.

What the groups check (IPv4 and IPv6 throughout):

- **svc-l2** (MetalLB L2, candidates: both workers): Service shape (LoadBalancer, eTP Local, no node
  ports, dual stack, no selector, label `service.kubernetes.io/service-proxy-name: berth`), no
  kube-proxy rule or `kube-ipvs0` address for the egress IPs on any node, EndpointSlices = the eligible
  nodes, `LoadBalancerAssigned`,
  `steeringNodes`; on the steering nodes the fwmark rules in front of the local rule and no proxy entry,
  dummy route or berth-eip for the egress IPs; the control-plane node (not eligible) does not steer;
  tcp/udp/sctp/icmp from pods on all three nodes, each check naming the node that received the reply
  (counters) and whether it was kept locally or steered (owner's `sid_rx`); ICMP errors; 500 kB bulk
  (world learns PMTU 1460); failover with long-lived sessions (0.5 s echo) from the other two nodes:
  *graceful* (the announcer leaves `gatewayNodeSelector`) and *hard* (the announcer frozen with
  `docker pause` and its link cut on the host side of its veth: a paused container's kernel keeps
  forwarding); MetalLB speaker + controller rollout restart; metrics.
- **svc-switch**: the base egress (Builtin, gateway elected, 6 PortBlocks) switched to Service and back
  while 6 long-lived sessions run.
- **svc-bgp** (MetalLB BGP, all three nodes; the control-plane node's
  `exclude-from-external-load-balancers` label is removed for the group): ECMP routes on the router via 3
  nodes (v6 next hops are link-local and mapped through the router's neighbour table); the matrix; 24
  sequential TCP flows per family from the pod on `berth-worker`, each flow attributed to the one node
  whose `rx` counter grew, confirmed by the owner's `local` counter or `sid_rx`; ICMP errors and bulk
  through ECMP; withdrawal of the node that receives most of 12 long-lived sessions (*label*: out of
  `gatewayNodeSelector`; *frr*: its frr-k8s pod removed, i.e. its BGP session down), with a capture on
  every node's uplink showing on which node each session's replies arrive before and after.
- **svc-drop**: from world2 (BGP) and world (L2): UDP to port 999, TCP to port 80 and ICMP echo requests
  to the egress IPs. They must be counted as received and dropped (`unsteered`) on the receiving node, and a
  capture on the router's cluster side (BGP) / on world for frames from other MACs (L2) must see nothing
  to the egress IPs coming back.
- **svc-kubevip**: ARP mode with `svc_election` (candidates: both workers): the egress IP is a local
  address on the leader, the matrix, ICMP errors, bulk, failover of the leader (out of the selector) with
  sessions; BGP mode (all nodes): routes on the router, the matrix, a node out of the selector loses its
  route and gets it back.

### Results

Final runs, code of commit `35496ee` (with the `service-proxy-name` label), fresh cluster each:

| run | CNI / kube-proxy | groups (PASS/FAIL/XFAIL) | total |
|---|---|---|---|
| `kindnet-full-4` | kindnet, kube-proxy iptables | all builtin groups 411/0/3 (as before), svc-l2 82/0, svc-switch 22/0, svc-bgp 103/0, svc-drop 6/0, svc-kubevip 71/0, final 2/0 | **695/0/3**, 2726 s |
| `calico-svc-4` | Calico v3.33.0 (iptables), kube-proxy iptables | svc-l2 82/0, svc-bgp 103/0, svc-drop 6/0, final 2/0 | **193/0** |
| `cilium-kp-svc-6` | Cilium 1.20.4 with kube-proxy (`kubeproxy`) | svc-l2 82/0, svc-bgp 103/0, svc-drop 6/0, final 2/0 | **193/0** |
| `cilium-kpr-svc-3` | Cilium 1.20.4 KPR + `bpf.hostLegacyRouting=true` (`kpr-legacy`), no kube-proxy | svc-l2 82/0, svc-bgp 103/0, svc-drop 6/0, final 2/0 | **193/0** |
| `ipvs-svc-2` | kindnet, kube-proxy **IPVS** | matrix (Builtin) 24/0, svc-l2 82/0, svc-bgp 103/0, svc-drop 6/0, svc-kubevip 71/0, final 2/0 | **288/0** |
| `nftables-svc-2` | kindnet, kube-proxy **nftables** | matrix (Builtin) 24/0, svc-l2 82/0, svc-bgp 103/0, svc-drop 6/0, final 2/0 | **217/0** |

Earlier runs, in order, for the record (all checks of a group are listed in the log; "partial" = not all
groups):

| run | code | result | what it showed / what changed |
|---|---|---|---|
| kindnet builtin only | `3d60de0` | 411/0/3 | builtin unchanged by the new mode |
| kindnet svc-l2 (REUSE) | dev | 79/1 | harness: endpoint list compared unsorted; **product**: the owning node dispatched packets decapsulated from another node a second time (counted twice; with briefly inconsistent block tables they could bounce between nodes) -> skipped for `iif berth-vrf` |
| kindnet svc groups (REUSE, several) | dev | various | harness only: `docker pause` alone does not stop a kind node's kernel from forwarding (link now cut too); MetalLB ignores the control-plane node (`exclude-from-external-load-balancers`); merge patch merged the node selectors; FRR next hops for IPv6 are link-local; `ip route get` does not reproduce the router's multipath choice (replaced by counters per flow and a capture per node); **product**: a PortBlock deleted by garbage collection while draining was logged as an agent error |
| `kindnet-full-1`, `kindnet-full-2` | `8d306ef`, `dcf5620` | 693/0/3 each | |
| `calico-svc-1` | `8d306ef` | svc-l2 80/0, svc-bgp 103/0, svc-drop 6/0 | |
| `cilium-kp-svc-1` | `8d306ef` | 185/6 | harness: expected the local rule at priority 0, Cilium moves it to 100 (now: steering rules before the first local rule wherever it is); counters read non-atomically (an IPv6 NUD probe between two reads) |
| `calico-svc-2`, `cilium-kp-svc-4` | `dcf5620` | 190/1, 189/2 | a node lost its Service-mode dispatch right after it appeared. **Product**: the controller reported an empty ingress list when its Service update failed (conflicts with MetalLB writing the Service), the status flapped to unassigned. Fixed in `35496ee`; not seen in the 7 runs since |
| `calico-svc-3`, `cilium-kp-svc-5`, `nftables-svc-1` | `dcf5620` + that fix | 191/0, 191/0, matrix 24/0 + 191/0 | |
| `ipvs-svc-1` | same | matrix 24/0, svc-l2 80/0, svc-bgp 103/0, svc-drop 6/0, svc-kubevip 69/2 | **without the label**: the egress IPs were bound to `kube-ipvs0` on every node, i.e. local everywhere, and steering worked (fwmark rules in front of the local rule). The 2 FAILs: the harness took "address local on a node" as "kube-vip leader", which IPVS made true on every node (now: on the uplink only) |
| `cilium-kpr-svc-1` (partial, stopped in svc-bgp) | same | svc-l2 matrix: TCP/UDP/SCTP 0/18, ICMP 6/6 | **without the label** Cilium's BPF datapath dropped the return traffic to the egress IP: `drop (Service backend not found) ... bpf_host.c:510` |
| `cilium-kpr-svc-2` (REUSE of that cluster) | label | svc-l2 82/0, svc-bgp 103/0 | with the label |

Measured in `kindnet-full-4`:

- **ECMP**: replies of the 24 v4 flows arrived on control-plane 9, berth-worker 8 (the owner: kept
  locally), berth-worker2 7; v6: 8 / 11 / 5. Packet counters during the v4 flows: `rx` control-plane 45,
  berth-worker 40, berth-worker2 35; `local` berth-worker 40; `sid_rx` on berth-worker 80 (= 16 steered
  flows x 5 packets). All 48 flows answered; every flow counted on exactly one node and confirmed by the
  owner's `local` or `sid_rx` counter.
- **Withdrawal under ECMP**: *label*: the router dropped the node 7.62 s after the label was removed (the
  node kept steering meanwhile, `--steer-grace`); *frr*: 1.12 s. All sessions whose replies had arrived on
  the withdrawn node (6 of 12 and 5 of 12) arrived on other nodes afterwards; all 12 sessions survived each
  time with the same world-side port; longest echo gap over the group 0.70 s.
- **L2 failover**: graceful: world's neighbour entry moved after 0.31 s, longest session gap 0.5 s (the old
  announcer keeps steering during the grace period). Hard (node frozen, link cut): moved after 6.51 s
  (MetalLB memberlist); sessions survived, longest gap 7.12 s. (In `kindnet-full-1` the same test gave
  8.56 s and a 13.99 s gap for one v4 session: TCP retransmission backoff on top.)
- **MetalLB restart** (speaker + controller, 40.2 s): announcer unchanged, 6 sessions, longest gap 0.5 s.
- **Mode switch**: Builtin -> Service and back, longest session gap 0.76 s, PortBlocks unchanged (names
  and UIDs) both ways; the lease was released, the old gateway's proxy entries and berth-eip removed.
- **kube-vip ARP**: the egress IP was local on the leader and steering worked (replies received there,
  steered to the other nodes); leader failover 4.55 s, longest gap 0.51 s. BGP: kube-vip followed the
  endpoints (a node out of the selector lost its route) and did not bind the address.
- **Unallocated ports**: dropped and counted on whichever node received them (several with ECMP),
  nothing came back out (0 packets captured on the router / world).
- **Convergence**: a node's dispatch existed 2-5 s after the assignment showed in the status.

## VXLAN return tunnel

The return path between gateway and owning node is VXLAN on UDP 4797
between node addresses ([transport.md](transport.md)). Runs with it, each on a
fresh cluster (`PREBUILT=1`); "IPv4" / "IPv6" is the underlay
(`TUNNEL_FAMILY`; kind nodes list their IPv4 InternalIP first, so IPv4 is the
default there). The egress IPs are dual stack in every run, so each run carries
IPv4 and IPv6 packets inside the tunnel.

Environment of these runs (not the machine of the runs above): Manjaro, kernel
6.18.63, 16 CPUs; kind v0.30.0, node image k8s v1.34.0; Calico v3.33.0; Cilium
1.20.4 (cilium CLI v0.20.2).

| CNI | underlay | alloc | matrix | negative | icmperr | bulk | failover | dest | leak | metrics | restart | divert | final | total | elapsed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| kindnet | IPv4 | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | 39/0 | 144/0 | | 2/0 | **411/0/3** | 1856 s |
| kindnet | IPv6 | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | | | | 144/0 | | 2/0 | **216/0** | 1005 s |
| Calico v3.33.0 (iptables, VXLANCrossSubnet pools) | IPv4 | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | | 144/0 | | 2/0 | **372/0/3** | 1819 s |
| Calico (iptables) | IPv6 | | 24/0 | 7/0 | 6/0 | 6/0 | | | | | | | 2/0 | **45/0** | 315 s |
| Calico eBPF, `natOutgoing` enabled, `--snat-mark=0x03000000` | IPv4 | | 24/0 | 7/0 | 6/0 | 6/0 | | 93/0 | | | | | 2/0 | **138/0** | 523 s |
| Calico eBPF, `natOutgoing` disabled, `--bpf-divert=on --snat-mark=0x03000000` | IPv4 | | 24/0 | 5/2 | 6/0 | 6/0 | | | | | | 9/0 | 2/0 | 52/2 | 353 s |
| Cilium 1.20.4 A: kube-proxy (`kubeproxy`) | IPv4 | 8/0 | 24/0 | 7/0 | 6/0 | 6/0 | 19/0 | 93/0 | 63/0/3 | | 144/0 | | 2/0 | **372/0/3** | 1914 s |
| Cilium A | IPv6 | | 24/0 | 7/0 | 6/0 | 6/0 | | | | | | | 2/0 | **45/0** | 337 s |
| Cilium B: KPR + `bpf.hostLegacyRouting=true` (`kpr-legacy`) | IPv4 | | 24/0 | 7/0 | 6/0 | 6/0 | | 93/0 | | | 125/1 | | 2/0 | 263/1 | 1191 s |
| Cilium B `kpr-legacy`, second fresh cluster | IPv4 | | 24/0 | | | | | | | | 126/0 | | 2/0 | **152/0** | 959 s |
| Cilium KPR, eBPF host routing, veth, `--bpf-divert=on` | IPv4 | | 24/0 | 7/0 | 6/0 | 6/0 | | 93/0 | | | 126/0 | 9/0 | 2/0 | **273/0** | 1203 s |
| Cilium KPR, eBPF host routing, netkit, `--bpf-divert=on` | IPv4 | | 24/0 | 7/0 | 6/0 | 6/0 | | | | | | 9/0 | 2/0 | **54/0** | 368 s |

Cells are PASS/FAIL/XFAIL; an empty cell is a group that was not run. The
XFAILs are the "chain off + Drop" rounds, as [above](#summary-matrix).

- **Same counts as with the previous return path** wherever the same groups
  were run: kindnet 411/0/3, Calico and Cilium A 372/0/3 (without `metrics`),
  Calico eBPF 138/0. The matrix group requires, for every pod that is not on
  the gateway node, that the owning node's `tunnel_rx` counter (packets that
  entered on `berth-tnl`) grew during the check.
- **Path MTU**: on kindnet (pod MTU 1500), after the bulk group the world's
  route to the egress IP shows MTU 1450 over the IPv4 and 1430 over the IPv6
  underlay, for both families inside (the harness prints `world PMTU towards
  EIP`). With Cilium the world learned 1430 over the IPv6 underlay and
  nothing over IPv4; with Calico nothing in either run: the packets fit,
  presumably because these CNIs give pods a smaller MTU for their own
  overlay (not checked on the nodes). The 500 kB download passed in all runs.
- **Restart group**: no established session had an echo gap above 0.29 s in
  any scenario of any run, and none had a retransmission (bound 1.0 s; the
  host has 16 CPUs, the earlier one had 2). The
  "dataplane unchanged" check of that group covers `berth-tnl` (same
  ifindex, i.e. not recreated) and the tunnel and throw routes.
- **Next to the CNI's devices** (recorded during the matrix group):
  `berth-tnl` (`vxlan external ... dstport 4797`) beside `vxlan.calico` /
  `vxlan-v6.calico` (dstport 4789) and beside `cilium_vxlan`; no transmit or
  receive errors on either. With Cilium's kube-proxy replacement
  (`bpftool net show` in the Cilium agent): programs on `eth0`, `cilium_host`,
  `cilium_net`, `cilium_vxlan`, on the gateway node also `berth-eip`; none on
  `berth-tnl`. With `--bpf-divert=on`: `berth_divert` ahead of
  `cil_to_netdev` on `eth0`'s egress.
- **The three FAILs** are not about the tunnel:
  - Calico eBPF with `natOutgoing` disabled, negative 5/2: the unselected
    pod leaves with its pod IP, which is what that pool setting means; the
    same result as before ([calico-ebpf.md](calico-ebpf.md), runs 9 and 11).
  - Cilium B, restart 125/1: in the `controller` scenario one of the eight new
    connections of the pod **on the gateway node** got no reply (SCTP over
    IPv6). Replies to that pod do not pass the tunnel (the gateway keeps its
    own blocks). Not reproduced on a second fresh cluster (restart 126/0);
    single late SCTP probes were seen on Cilium before
    ([earlier runs](#summary-matrix)).
- **Not run with the VXLAN tunnel**: the announce mode Service groups
  (`svc-*`; they need root on the host, which this environment did not have).
  Steering in that mode uses the same routes and device; the root test
  `TestNetnsServiceMode` sends real packets through `berth-tnl` on a real
  kernel (steered, own block, no block; egress IP local and not local) and
  passes. `metrics` was run on kindnet only.

## Known limitations

- **Announce mode Service** needs a load-balancer implementation; with Cilium's own LB IPAM / L2
  announcements / BGP control plane it was not tried (Cilium as CNI, in every mode tested, with MetalLB).
  See [announcement.md](announcement.md#limitations).

- **Cilium with eBPF host routing** (the KPR default, and every netkit
  setup) needs the agent flag `--bpf-divert=on`, Linux >= 6.6 and
  `net.ipv4.conf.all.rp_filter=0`, see [cilium-ebpf.md](cilium-ebpf.md).
  Alternative on veth: `bpf.hostLegacyRouting=true`.
- **Calico eBPF mode** works with `natOutgoing` enabled and the agent flag
  `--snat-mark=0x03000000`; with `natOutgoing` disabled it also needs
  `--bpf-divert=on`. See [calico-ebpf.md](calico-ebpf.md) for what was run.
- **Cilium needs `sctp.enabled=true`** for SCTP, independent of berth.
- **Pod CIDR knowledge**: the EgressNAT's `excludedCIDRs` must cover the
  CNI's real pod ranges. Watch for IPAM modes that do not use the kubeadm
  cluster CIDR, such as Cilium cluster-pool or extra Calico pools.
- **Gateway takeover window**: if the gateway agent stays down longer than
  the lease (15 s since its last renewal), another candidate takes over. That
  takes up to about 20 s, as measured in the failover group: 11-17 s after
  the old agent stopped. A plain restart never came close: the restarted
  agent was Ready in about 2.5 s and kept its lease.
- The "explained stall" rule needs an unselected control pod on the same
  node; the harness creates `plain-*` pods for that.
- **Leak protection needs the CNI chain.** Without it (or for a pod that
  slips through the auto-mode gap) a new pod's first packets leak until the
  agent learns its address. Measured: each leak at most 0.82-1.03 s after a pod
  start. See [leak-protection.md](leak-protection.md#residual-gaps).
- **Agent down blocks pod starts on its node** with `failurePolicy: Fail`,
  for unselected pods too (measured: they start 5-19 s after the agent is
  back, at kubelet's next retry).
- **Auto mode cannot be used with Cilium** (it rewrites its conflist), and
  **native mode is not available with the Calico operator** (no field for
  extra plugins). Calico from manifests (`cni_network_config`) was not tested.
- **Hold** loses held packets when anything in the node's netns unregisters a
  netfilter hook (kernel behaviour, fails closed), and with the chain on it is
  rarely exercised: the block is claimed during CNI ADD. It acts when no block
  can be had at that moment (exhaustion, API errors).
