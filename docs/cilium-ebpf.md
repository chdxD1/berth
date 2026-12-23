# Berth on Cilium's eBPF datapath: the BPF divert

Status (November 2026): **supported with the agent flag `--bpf-divert=on`** (default `off`), tested
on kind with Cilium 1.20.4 in kube-proxy replacement mode with its default datapath (eBPF host
routing, BPF masquerade), with the veth and the netkit device mode. See [Test results](#test-results).

Without the flag, Berth does not work on that datapath: Cilium sends pod traffic past netfilter, so
Berth's nftables SNAT never sees it (selected pods leave with the node IP). The alternatives without
the flag are Cilium with kube-proxy, or kube-proxy replacement with `bpf.hostLegacyRouting=true`
(veth only; see [compatibility.md](compatibility.md)).

- [Do I need it?](#do-i-need-it)
- [How to enable](#how-to-enable)
- [How it works](#how-it-works)
- [Test results](#test-results)
- [Limitations and risks](#limitations-and-risks)
- [Background: why pod traffic bypasses netfilter](#background-why-pod-traffic-bypasses-netfilter)
- the investigation that led here: [netkit](#netkit), [B: Berth's own BPF NAT](#b-berths-own-full-bpf-nat-beside-cilium-paper-assessment),
  [C: Cilium knobs](#c-existing-cilium-knobs-v1204), [C': the mechanism inside Cilium](#c-implementing-berths-mechanism-inside-cilium)

Statements from the investigation are marked **[observed]** (seen on the test cluster), **[source]**
(read in the Cilium v1.20.4 or kernel source) or **[inferred]**.

## Do I need it?

| Cluster | `--bpf-divert` |
|---|---|
| kindnet, Calico (iptables or nftables dataplane), Cilium with kube-proxy, Cilium kube-proxy replacement with `bpf.hostLegacyRouting=true` | `off` (not needed) |
| Cilium kube-proxy replacement with eBPF host routing (Cilium's default with kube-proxy replacement), veth or netkit device mode | **`on`** |
| Calico eBPF dataplane, pools with `natOutgoing: Enabled` | `off`; needs `--snat-mark=0x03000000` ([calico-ebpf.md](calico-ebpf.md)) |
| Calico eBPF dataplane, pools with `natOutgoing: Disabled` | `on` together with `--snat-mark=0x03000000` ([calico-ebpf.md](calico-ebpf.md)) |

Turning it on where it is not needed does no harm to correctness, but selected pods' packets then
take one extra trip through the host stack.

## How to enable

Requirements:

- **Linux 6.6 or newer** (tcx, the link-based attachment of BPF programs to the tc hooks). With
  `--bpf-divert=on` the agent checks this at start and **exits with an error** if the kernel cannot
  do it; it never runs without the divert when it was asked for it. netkit needs Linux 6.8 anyway.
- **The host's bpffs at `/sys/fs/bpf`.** The agent pins the program, its maps and the tcx links under
  `/sys/fs/bpf/berth`, so that they (and the traffic they divert) survive agent restarts. The
  DaemonSet in `config/agent-daemonset.yaml` mounts the host's `/sys/fs/bpf` (hostPath, read-write,
  `mountPropagation: HostToContainer`). Cilium mounts bpffs there on every node; on other setups the
  host must mount it (`mount -t bpf bpffs /sys/fs/bpf`, systemd does this by default).
- **`net.ipv4.conf.all.rp_filter = 0`.** Diverted IPv4 packets enter the host stack on the helper
  device `berth-div`, which has no IPv4 address; the kernel drops such packets whenever reverse-path
  filtering applies to the device (the effective value is the larger of `conf.all` and the device's
  own value). The agent sets the device's value to 0 and reports an error on every sync if
  `conf.all` is not 0. Cilium sets `conf.all.rp_filter = 0` itself.
- **Privileges**: none beyond what the agent already has (the DaemonSet runs it `privileged`, which
  includes `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_SYS_ADMIN`). The agent loads the program with the
  `bpf(2)` system call (github.com/cilium/ebpf); it runs no external command (no `bpftool`, `tc`,
  `ip`) and the image stays distroless.
- **Cilium settings**: nothing beyond what Berth needs on Cilium anyway: `sctp.enabled=true` for SCTP,
  and the CNI chain plugin through Cilium's own configuration (`cni.configMap`, see
  [cni-chaining.md](cni-chaining.md)) for leak protection at pod start. eBPF host routing, BPF
  masquerade, kube-proxy replacement and `enable-tcx` (default `true`) stay at their defaults.

Agent flags:

| Flag | Default | Meaning |
|---|---|---|
| `--bpf-divert` | `off` | `on` loads and attaches the divert. With `off` nothing is loaded; if pins of an earlier run with `on` exist, the agent detaches that program and removes the pins at start (they would keep diverting with stale maps). |
| `--bpf-divert-devices` | empty | Comma-separated devices to attach to. Empty: the devices of the IPv4 and IPv6 default routes, re-evaluated on every resync. |
| `--bpf-divert-ahead-of` | `cil_*,cali_*` | Comma-separated glob patterns of tcx program names the divert program must run before (the CNI's). Programs of other names may run before it. |
| `--snat-mark` | `0` | Also the skb mark the program sets on packets it hands to the next program after their trip through the stack: `0` for Cilium, `0x03000000` for Calico eBPF. |

Add `--bpf-divert=on` to the agent's arguments in the DaemonSet (a commented line is there). The e2e
harness does it with `BPF_DIVERT=1`.

To remove everything, `berth cleanup` (on the node, as for the rest of the dataplane) detaches the
program, removes the pins under `/sys/fs/bpf/berth` and deletes `berth-div`.

Building: the BPF object is compiled from `internal/divert/bpf/divert.c` with clang (via bpf2go) and
embedded into the agent binary. It is not committed: `make bpf` builds it (needs clang and the
libbpf headers; `make build`/`make test` run it), and the Dockerfile builds it in its build stage,
so `make docker-build` needs no clang on the host. A binary built without the object refuses
`--bpf-divert=on` with an error that says so.

## How it works

```
pod ──bpf_lxc (policy, Cilium CT, FIB)──redirect_neigh──▶ eth0 tcx egress
                                                          │ 1. berth_divert (ahead of cil_to_netdev)
                                                          │    source = selected pod and destination translated
                                                          │    by its egresses? ── no ──▶ 2. cil_to_netdev ─▶ wire
                                                          │    yes: destination MAC := berth-div's MAC,
                                                          │         mark := divert mark (0x5be40000),
                                                          │         bpf_redirect(berth-div, ingress)
                                                          ▼
                                   berth-div ingress (dummy, no address, rp_filter 0)
                                   → prerouting (conntrack) → forward (Berth's guard chain)
                                   → postrouting (Berth's SNAT from the node's port block)
                                   → eth0 tcx egress again, source = egress IP, mark = divert mark
                                     1. berth_divert sees the divert mark (second pass):
                                        source still a selected pod and the destination fail-closed?
                                          → drop (counted as a leak drop)
                                        else mark := --snat-mark value, next program
                                     2. cil_to_netdev: the source is not a local endpoint → no masquerade ─▶ wire
```

Replies take Berth's usual path (gateway steering, the VXLAN tunnel of [transport.md](transport.md),
conntrack reverse NAT, then Cilium delivers to the pod through `cilium_host`). Cilium's egress
policy is enforced in `bpf_lxc` before the packet reaches the uplink [observed: a
CiliumNetworkPolicy `egressDeny` to the world address dropped the selected pod's SYN in
`bpf_lxc.c`, and the divert counter did not move].

### What is diverted

The program and its maps live in `internal/divert` (the C source is `internal/divert/bpf/divert.c`).
The agent writes the maps from the same desired state and with the same functions that produce the
nftables table (`dataplane.RenderDivert`; pod groups, the flattened destination resolution with
hard exclusions, bypass ranges and `onUnavailable`, see [destinations.md](destinations.md)). It
never reads the nft table back.

- `pods4` / `pods6`: pod IP → pod group (the pods selected by exactly the same set of egresses).
- `dst4` / `dst6`: longest-prefix-match map `{group, destination}` → action. A destination range is
  diverted exactly where the nft table has a verdict for the pod: the SNAT map (the winning egress
  has an active block) or the guard map (the winning egress has no block and `onUnavailable: Drop` or
  `Hold`). It is marked **fail-closed** where the winning egress has `onUnavailable: Drop` or `Hold`.
  Ranges are split into prefixes. Excluded, bypassed and unlisted destinations are not diverted:
  that traffic of a selected pod stays on Cilium's path and is masqueraded by Cilium as before.
- `cfg`: helper ifindex and MAC, divert mark, return mark (`--snat-mark`). `stats`: per-CPU counters.
  `groups`: group key → numeric group id, so that ids stay stable across syncs and restarts.

A unit test checks for sample states, and for random ones, that the verdict computed from the map
entries the way the program looks them up equals the one derived from `dataplane.Resolve`, the
function that specifies the destination resolution.

Without the helper device, fail-closed traffic is dropped (`berth_divert_no_helper_drops_total`) and
other traffic is left to the CNI.

### Update order

One dataplane sync updates the nftables table (one atomic transaction) and then the BPF maps
(one entry at a time):

1. nftables first. Something added (a pod selected, a destination added, a block arriving) is
   diverted only after its SNAT and guard rules exist, so a diverted packet always meets its rules.
2. Then the maps, in this order: new group ids are recorded; destination entries are written; pod
   entries are written (a pod switches to its new group with one write, and that group's entries
   are already complete); stale pod entries are deleted; stale destination entries are deleted;
   unused group ids are removed. A unit test replays this order entry by entry between sample states
   and checks that every (pod, destination) pair gets either the old or the new verdict at every
   step, never a third one.
3. Something removed (a pod no longer selected, a destination removed): its rules are gone first,
   its divert entry a moment later. In between, a new flow is still diverted but not translated;
   for a fail-closed destination the second pass drops it, so it never leaves with the pod or node
   address. Established flows keep their conntrack translation in that moment, as they would on a
   netfilter-only CNI. Once the entry is gone, the traffic takes Cilium's path (node IP), which is
   the new desired state; flows to a removed destination are cut by the agent anyway
   ([destinations.md](destinations.md#changing-a-spec)).
4. The maps are written even if the nftables update failed: a diverted packet without its rule is
   dropped (fail-closed) instead of leaking through Cilium's masquerade.
5. A pending CNI ADD (chain plugin) is answered only after the whole sync, maps included, has
   succeeded, so the plugin's gate covers the BPF maps as well: a pod's first packet finds its
   divert entry. A failed map update fails the sync, and the ADD waits.

### Restarts and upgrades

- Everything is pinned under `/sys/fs/bpf/berth`: the program (`prog`), the maps (`maps-v1/`) and
  one tcx link per device (`links/<device>`). When the agent exits, the links stay attached and the
  program keeps diverting with the last map content; nftables keeps the rules. Nothing is detached
  on shutdown.
- At start the agent loads the program from its binary, opens the pinned maps (or creates them),
  and on its first sync rewrites the maps from its state. A pinned link of the device is reused: if
  it runs a different program (an agent upgrade), the agent replaces the program **inside the
  link** (`BPF_LINK_UPDATE`): atomic, no gap, same position in the chain.
- A future release that changes a map's layout puts its maps into a new directory (`maps-v2/`),
  fills them, and then replaces the program in the links the same way.
- Measured: the restart group (agent deleted and killed with SIGKILL on a source node and on the
  gateway, Cilium DaemonSet rollout, everything at once) passes with the divert on; see
  [Test results](#test-results).

### Position in the chain

The program must run before Cilium's `cil_to_netdev`, otherwise Cilium masquerades the pod's packet
to the node IP first and passes it (end of the chain).

- The agent attaches with tcx at the **head** of the device's egress chain. Cilium 1.20.4 attaches
  its own tcx links at the **tail** and, on restarts, replaces the program inside its existing links
  (position kept); it never removes foreign tcx links [source: `pkg/datapath/loader/tcx.go`
  `attachTCX()` uses `link.Tail()`, `upsertTCXProgram()` updates the pinned link first]. A Cilium
  that falls back to legacy tc filters would still run after any tcx program (the kernel runs tcx
  first).
- The rule is "ahead of the CNI's programs", not "first". The CNI's programs are those whose name
  matches `--bpf-divert-ahead-of` (default `cil_*,cali_*`). A first attachment goes directly
  before the first of them (`BPF_F_BEFORE` on that program), or at the head when there is none.
- Programs of other parties may run before the divert program. Observers such as OBI/Beyla attach
  at the head, read the packet and pass it on, so the agent leaves them there and nobody competes
  for the head. See [With OBI / Beyla](#with-obi--beyla).
- On every resync (`--resync-period`, 60 s) and every change the agent queries each device's tcx
  egress chain. If a CNI program runs before its link, it attaches a second instance of the
  program directly before that CNI program, pins the new link in place of the old one (atomic
  rename) and only then closes the old link, so there is always one attached instance. It logs an
  error and counts `berth_divert_reattachments_total{reason="not_ahead"}`. Device re-created
  (`reason="device_changed"`) and an unusable pinned link (`link_lost`) are handled the same way.
- A program in front of the divert program that redirects or drops pod packets would take them
  away from it. The agent cannot tell that from a program's name; only run observers there.
- Devices dropped from the configured list (or no longer carrying a default route) are detached. If
  no default route exists at all, the existing attachments are kept.

### With OBI / Beyla

Tested with Grafana Beyla 3.42.0 (the OpenTelemetry eBPF instrumentation, programs
`obi_egress_flow_parse` / `obi_ingress_flow_parse`) with `network.source: tc` and
`ebpf.traffic_control_backend: tcx`, on Cilium 1.20.4 with eBPF host routing (veth) and
`--bpf-divert=on`, in kind on one 2-CPU machine.

- [observed] Beyla attaches at the head of the tcx chains of every interface. The uplink's egress
  chain is `obi_egress_flow_parse`, `berth_divert`, `cil_to_netdev` in both start orders: Beyla
  restarted while the divert was attached, and the divert attached while Beyla was already there.
- [observed] With that order, `berth_divert_reattachments_total` stayed 0 on all nodes over the
  run, and Beyla's pods kept running without restarts.
- [observed] e2e groups matrix, negative, icmperr, dest, leak, restart, divert: 324 passed, 2
  failed, 3 expected failures. The two failures are timing bounds (leak "chain on + Drop" within
  6 s; restart "all at once" session gap, with the control pod stalled 2.97 s in the same window).
  Both checks also failed in some runs without Beyla on this machine; whether Beyla's load makes
  them more likely was not measured.
- [observed] Beyla reports two flow records for a translated connection, one with the pod address
  as source and one with the egress IP as source: its program on the uplink sees the packet on
  the first pass (before the divert) and on the second pass (after the SNAT).
- Agents before this rule required the divert to be first. With Beyla they attached again in
  front of it once (`reason="not_first"`, one error log line per node), after which Beyla's uplink
  program only saw the second pass. Beyla did not attach again, so there was no loop.
- Not tested: Beyla's application instrumentation and trace-context propagation (which also use
  tc programs), netkit, Calico eBPF, and other observers.

### Metrics

`berth_divert_diverted_packets_total{family}`, `berth_divert_returned_packets_total`,
`berth_divert_leak_drops_total`, `berth_divert_no_helper_drops_total`,
`berth_divert_not_translated_packets_total` (the program's per-CPU counters) and
`berth_divert_reattachments_total{device,reason}`; alerts `BerthDivertLeakDrops` and
`BerthDivertReattached`. See [monitoring.md](monitoring.md).

### Interplay with Cilium, details [observed]

- Cilium's conntrack accepts the reply: `cilium-dbg bpf ct list global` holds the pod's
  `TCP OUT 10.244.2.42:43882 -> 172.18.255.245:9000 ... NatPort=0` entry, and `cilium-dbg monitor`
  shows the de-NATed reply as `state reply` to the endpoint. Cilium's BPF NAT never sees the flow;
  netfilter conntrack has the mapping to the egress IP.
- `cilium-dbg status`: `Routing: Network: Tunnel [vxlan] Host: BPF`, `Masquerading: BPF [eth0]` on
  a worker and `[eth0, berth-eip]` on the gateway node (the dummy device the egress IP is routed
  to). `berth-div` (no address) and `berth-tnl` (the VXLAN device of the return path, whose only
  address is link-local with host scope) are not picked up by Cilium's device detection, and
  Cilium attaches no program to them (`bpftool net show`).
- The program overwrites `skb->mark` (Cilium leaves identity and magic bits there) with the divert
  mark `0x5be40000` (clear of Cilium's `0x0f00` magic, Berth's steering mask `0xff` and kube-proxy's
  `0x4000/0x8000`) and replaces it with the `--snat-mark` value on the second pass. The second pass
  is recognised with the `--snat-mark` bits ignored, because Berth's `snat_mark` nft chain ORs them
  into the mark of SNATed packets. The divert mark must not overlap `--fwmark-mask` (checked at
  start): on the gateway the steering rules would otherwise route diverted pod packets into the
  tunnel.
- TTL / hop limit is decremented twice (once by `bpf_lxc`, once by the kernel's forwarding); visible
  in traceroute only.
- Pods on the gateway node, destinations that are nodes, pods or Services (excluded, not diverted),
  hostNetwork pods (their source is a node IP, never in the maps): covered by the matrix and negative
  groups.
- Hold (`onUnavailable: Hold`, nfqueue) works unchanged: diverted packets traverse the forward hook.

### Cost

[observed, proof-of-concept measurement] Single TCP flow, 400 MB upload pod → world (socat, 3 runs
each), and 200 pings, on the 2-vCPU test host, so only indicative:

| | selected (diverted) | unselected (Cilium only) |
|---|---|---|
| worker, veth (return via gateway + tunnel) | 1292 / 1460 / 1337 Mbit/s, RTT avg 0.246 ms | 2036 / 2281 / 2086 Mbit/s, RTT avg 0.093 ms |
| gateway node, veth (local return) | 1431 / 1455 / 1645 Mbit/s, RTT avg 0.138 ms | 1850 / 1851 / 2185 Mbit/s, RTT avg 0.090 ms |
| worker, netkit | 1311 / 1242 / 1283 Mbit/s, RTT avg 0.212 ms | 1991 / 2301 / 1822 Mbit/s, RTT avg 0.079 ms |
| gateway node, netkit | 1405 / 1518 / 1688 Mbit/s, RTT avg 0.135 ms | 2265 / 2260 / 2254 Mbit/s, RTT avg 0.083 ms |

The difference contains the divert (extra pass through the stack, nft, conntrack) and, on workers,
the steered return path, which `kpr-legacy` has as well. Unselected pods pay one hash lookup per
packet on the uplink. Not re-measured with the integrated agent (same program logic).

## Test results

Environment: kind v0.30.0, Kubernetes 1.34.0, three nodes (control plane + 2 workers), dual stack,
kernel 7.0.0-30, 2 vCPUs. Cilium 1.20.4 installed by `hack/e2e/cni.sh` with `CILIUM_MODE=kpr`:
kube-proxy replacement, BPF masquerade, eBPF host routing (`Host: BPF` in `cilium-dbg status`),
tunnel (VXLAN), `sctp.enabled=true`, CNI chain plugin through Cilium's `cni.configMap` (native
mode). Agents started with `--bpf-divert=on` by the harness (`BPF_DIVERT=1`), default devices
(the program attached to `eth0` on every node), `--snat-mark` not set (0).

Cells are PASS/FAIL/XFAIL. The `divert` group (new, run when `BPF_DIVERT=1`) checks on every node
that the link is pinned on the uplink, that packets were diverted, and that
`berth_divert_reattachments_total` is 0 at the end of the run (after the Cilium restarts of the
restart group).

| device mode | run | matrix | negative | icmperr | bulk | dest | leak | restart | divert | final | total | elapsed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| veth | from scratch (`PREBUILT=1`) | 24/0 | 7/0 | 6/0 | 6/0 | 93/0 | 58/1/3 | 126/0 | 9/0 | 2/0 | **331/1/3** | 1810 s |
| veth | rerun on the same cluster (`REUSE=1 SKIP_BUILD=1 ONLY=leak`) | | | | | | 59/0/3 | | 9/0 | 2/0 | **70/0/3** | 855 s |
| netkit (`CILIUM_EXTRA="--set bpf.datapathMode=netkit"`, `Device Mode: netkit`) | from scratch | 24/0 | 7/0 | 6/0 | 6/0 | 93/0 | 58/1/3 | 124/2 | 9/0 | 2/0 | **329/3/3** | 1931 s |
| netkit | rerun on the same cluster (`ONLY=restart`) | | | | | | | 118/1 | 9/0 | 2/0 | **129/1** | 794 s |

The XFAILs are the documented "chain off + Drop" leaks (no CNI chain: a pod can send before the
agent knows its address), as on every CNI. The restart group has no kube-proxy scenario here.

These runs used the previous return path (IPv6-in-IPv6 to an SRv6 SID). With the VXLAN tunnel
([transport.md](transport.md), kernel 6.18, 16 CPUs): veth, from scratch, `ONLY="matrix negative
icmperr bulk dest restart"`: matrix 24/0, negative 7/0, icmperr 6/0, bulk 6/0, dest 93/0, restart
126/0, divert 9/0, final 2/0, **273/0** (1203 s); netkit, `ONLY="matrix negative icmperr bulk"`:
**54/0** (368 s). `leak` was not rerun. See
[compatibility.md](compatibility.md#vxlan-return-tunnel).

The failures:

- veth, leak "chain on + Drop: every pod reached world with the EIP (within 6 s)": the slowest pods
  of the fresh-node round took 6.1-8.2 s (medians 0.25-1.55 s). No packet left untranslated and the
  guard counted no drop in that round. It passed in the rerun (max 0.83 s). Not root-caused. The
  chain-off variant of this timing check, with the same fresh-node pods, failed the same way on
  Cilium with `bpf.hostLegacyRouting=true` and no divert at all (7.29 s and 8.36 s,
  [compatibility.md](compatibility.md)).
- netkit, leak "chain off + Drop: every pod reached world with the EIP (within 6 s)": 6.5-7.1 s for
  two pods of the fresh-node round (medians 1.0-3.3 s). This is the check that failed with the
  proof of concept (7.9-8.5 s), where a 0.5 s polling copy of the nft table was suspected. The agent
  has no polling (the maps are written in the same sync as the nft table; the agent log shows both
  in the same second), and the round's leaks ended 1.25 s after the first pod start, so the pods
  were in the maps by then. The polling was therefore not the cause. The same check failed on
  Cilium `kpr-legacy` without any divert (see above). Not root-caused; it passed in both veth runs
  (max 1.73 s and 1.82 s).
- netkit, restart "all at once" (Berth agents, controller and Cilium restarted together): the
  established TCP sessions of the worker pod stalled for 6.45 s / 5.42 s (first run) and 4.32 s
  (rerun, IPv6 only) against a bound of 1 s. The sessions survived (alive, still the same world-side
  port, 0-1 retransmits), and the unselected control pod on the same node stalled 2.0-2.3 s in the
  same window; the harness counts a stall as explained only when the control pod stalls as long.
  The other sessions of that scenario stalled 1.3-3.5 s and passed. Not root-caused; the 2-CPU host
  is saturated while Cilium regenerates its endpoints. The agent does not touch the attached program
  on a restart (same program: no link update; dataplane snapshot unchanged, checked by the group).

What the run shows beyond the counts:

- Divert counters at the end of the veth run: worker 41364 diverted / 40007 returned, gateway node
  7355 / 7343, second worker 181 / 169; netkit similar. Leak drops 0 and no-helper drops 0 on every
  node. Diverted minus returned are packets the guard dropped or Hold queued inside the stack.
- dest 93/0 includes "coil: established TCP v4/v6 session through the egress ends with the
  removal" (removing a destination under an established flow), the case the proof of concept never
  ran on Cilium with the destination-gated program.
- The restart group (agent deleted and killed on a source node and on the gateway, controller,
  Cilium DaemonSet rollout, all at once) kept the established sessions alive in every scenario, and
  the divert program stayed first (no re-attachment) through all Cilium restarts.

Not run with the integrated agent: groups alloc, failover, metrics and announce mode Service
(`svc-*`), and netkit-l2. With the proof of concept: failover 19/0 and `svc-l2` (MetalLB layer 2)
82/0 on veth, netkit-l2 matrix/negative/icmperr/bulk 45/0; a CiliumNetworkPolicy deny check showed
egress policy still enforced (veth and netkit).

Without the divert (`CILIUM_MODE=kpr`, flag off): matrix 0/24, world sees the node IP.

Unit tests (`make test`): the map model against `dataplane.Resolve` (sample and random states), the
update order (old-or-new verdict at every step), group ids, and the object's map layout. Root tests
that run only with `BERTH_BPF_TESTS=1`, each in a new network and mount namespace with a private
bpffs (`internal/divert/divert_linux_test.go`), run the program on synthetic packets
(`BPF_PROG_TEST_RUN`: divert, second pass, fail-closed drop, return mark, no helper) and exercise
attaching at the head in front of an existing program, restart (link and map content kept),
in-place program replacement, re-attachment when another program is put in front, device list
changes and cleanup.

## Limitations and risks

- **Ordering depends on Cilium** attaching its tcx links at the tail and updating them in place.
  Both are explicit in Cilium 1.20.4's source. If a future Cilium attached at the head, selected
  pods would be masqueraded to the node IP until the agent's next resync re-attaches (at most
  `--resync-period`); `BerthDivertReattached` fires. A tcx revision race between the check and
  Cilium's attach is possible in principle; the next resync fixes it.
- **IPv4 needs `net.ipv4.conf.all.rp_filter = 0`** (see [requirements](#how-to-enable)).
- **Throughput** of selected pods is lower (one extra pass through the stack; ~25-40 % on a single
  flow in the proof-of-concept measurement).
- **A pod that is no longer selected** (label change) loses its established translated flows at the
  moment its divert entry is removed: its packets then take Cilium's path. On netfilter-only CNIs
  conntrack would keep translating them. Not covered by a test.
- Cilium with legacy tc only (kernel < 6.6) is not supported.
- Announce mode Service and the failover group were run with the proof of concept, not with the
  integrated agent (see [Test results](#test-results)).

## Background: why pod traffic bypasses netfilter

[observed, see [compatibility.md](compatibility.md#pure-defaults-ebpf-host-routing--bpf-masquerade-unsupported)]
With eBPF host routing, `bpf_lxc` (`cil_from_container`) does a FIB lookup and
`bpf_redirect_neigh()`s the packet straight to the uplink; `cil_to_netdev` on the uplink's egress
masquerades it to the node IP in BPF. No netfilter hook runs. Baseline on a `CILIUM_MODE=kpr`
cluster without the divert: **matrix 0 PASS / 24 FAIL** (world saw the node IP).

[source] `bpf/bpf_lxc.c` (v1.20.4) around line 1337: `if (CONFIG(enable_bpf_host_routing)) { ret =
fib_redirect_v4(...); ... case CTX_ACT_REDIRECT: send_trace_notify(..., TRACE_TO_NETWORK, ...)`.
The redirect goes through `neigh_output()`/`dev_queue_xmit()` of the uplink, so the uplink's
**tc/tcx egress hook still runs**; that is where `cil_to_netdev` does the BPF masquerade, and where
a program can be placed in front of it.

Other findings of the investigation:

- [source] `pkg/datapath/loader/tc.go`: `attachSKBProgram()` calls `removeTCFilters()` after a
  successful tcx attach, which deletes **all** legacy tc filters on the device, Cilium's or not. A
  program attached with a legacy `tc filter ... bpf` is therefore wiped by every Cilium
  (re)attach; the divert must use tcx. Cilium never removes foreign tcx links.
- [observed, proof of concept] `kubectl rollout restart ds/cilium`: Cilium's program id changed, its
  link id stayed, the divert program stayed first. A forced fresh attach by Cilium (its link pin
  removed, Cilium pod deleted) created Cilium's new link behind the divert program.
- [observed, proof of concept] A pod missing from the pod map leaks (its next connection left with
  the node IP through Cilium's masquerade): the BPF map is part of the leak guard, which is why the
  CNI ADD waits for the map update (see [Update order](#update-order)). A proof-of-concept version
  that copied the nft table into the maps 0.5 s after each change leaked packets in the leak group;
  the integrated agent writes the maps inside the same sync.
- [observed, proof of concept] Fail-closed check: an extra nft chain doing `snat to <pod IP>` before
  Berth's SNAT made the second pass drop the packets (`leak drops 4`), world saw nothing.

## The investigation

The sections below are the investigation (November 2026) that compared three routes: **A**, divert
selected flows into the host stack with a small program in front of Cilium (what `--bpf-divert`
now implements); **B**, Berth's own BPF NAT beside Cilium; **C**, letting Cilium do it. Where they
say "the proof of concept", they refer to a standalone version of the same program that was
attached by hand before it became part of the agent.

## netkit

Cilium 1.20.4's default device mode is still **veth** (`bpf.datapathMode` default `veth`,
`Documentation/helm-values.rst`). The docs ("netkit configuration",
`Documentation/operations/performance/tuning.rst`) call netkit a **beta** feature, require
**kernel >= 6.8 and eBPF host routing**, and say: "Once the base kernels become more ubiquitous, the
veth device mode of Cilium will be deprecated." Modes: `veth`, `netkit` (L3), `netkit-l2`, `auto`.
With netkit "Cilium also utilizes tcx for all attachments to non-netkit devices".

Important consequence: **netkit cannot be combined with `bpf.hostLegacyRouting=true`**, so the
`kpr-legacy` workaround does not exist for netkit clusters. Approach A is the only way Berth works
there today.

Tested: fresh cluster with `CILIUM_MODE=kpr CILIUM_EXTRA="--set bpf.datapathMode=netkit"` (Cilium
1.20.4, tunnel/vxlan, KPR, BPF masquerade, eBPF host routing). [observed] `cilium-dbg status`:
`Routing: Network: Tunnel [vxlan] Host: BPF`, `Device Mode: netkit`, `Masquerading: BPF [eth0,
berth-vrf]` (the VRF of the return path at that time; `[eth0]` with the VXLAN tunnel); the
host-side `lxc*` devices are netkit in L3 mode (MAC `00:00:00:00:00:00`, NOARP).

Answers, with evidence:

- **Does pod egress still pass the uplink's tcx egress hook?** Yes. [observed] eth0's tcx egress
  chain is the same as with veth (`1. cil_from_netdev` on ingress; egress `1. berth_divert 2.
  cil_to_netdev`); baseline without the divert fails exactly like veth (**matrix 0/24**, world sees the
  node IP, i.e. `cil_to_netdev` masquerades on the uplink); with the divert its counters rise and
  `cilium-dbg monitor` shows `-> network ... identity 21265->world-ipv4 state new ifindex eth0 ...
  10.244.1.15:58875 -> 172.18.255.245:9001 udp`. [source] `bpf_lxc.c` uses the same
  `fib_redirect_v4()` path; on netkit `cil_from_container` runs as the netkit **peer** program
  (`pkg/datapath/loader/netkit.go`: `HANDLE_MIN_INGRESS` → `AttachNetkitPeer`).
- **Does `bpf_redirect(helper, BPF_F_INGRESS)` still work?** Yes: matrix/negative/icmperr/bulk below.
  At the uplink the packet has an Ethernet header (added by `bpf_redirect_neigh`), even with L3
  netkit in the pod.
- **Return delivery into the pod.** [observed] The netkit pair carries only Cilium's peer program
  (querying the device's netkit attach points: `NetkitPeer: cil_from_container`, no primary program, no tcx), so
  nothing runs "on the pod device" for ingress. The de-NATed reply is routed via `cilium_host`;
  Cilium's host program tail-calls the endpoint's **ingress policy program** (`tail_call_policy()`,
  `lib/local_delivery.h`), which checks policy and the endpoint's CT, then redirects into the netkit
  device (`should_redirect_peer()`: from the host it uses a plain `redirect()`, netkit switches the
  netns). [observed] `-> endpoint 420 ... identity world-ipv4->21265 state reply ifindex
  lxc5b0290f84af9 ... 172.18.255.245:9001 -> 10.244.1.15:58875 udp`, i.e. CT classifies it as reply.
- **Policy** [observed]: the same CiliumNetworkPolicy deny test on netkit: v4/v6 to world denied
  (`xx drop (Policy denied by denylist) ... bpf_lxc.c:1654 ... 10.244.1.15:39562 ->
  172.18.255.245:9000 tcp SYN`), the allowed destination NATed (`172.18.255.235:26078`).
- **Skb metadata/marks**: nothing different from veth; the same mark overwrite/clear was enough.
- **Agent restart / ordering**: netkit programs are links too ([source] `attachNetkit()`:
  `link.AttachNetkit(... Anchor: link.Tail())`, updated in place like tcx), but they live on the pod
  devices, not on the uplink where our program sits. The uplink uses tcx exactly as in veth mode.
  Restart results: below.

Results of the proof of concept (the same program, attached by hand before the integration; the
integrated agent's netkit results are under [Test results](#test-results)):

| variant | run | result |
|---|---|---|
| netkit (L3) | baseline, no divert | matrix **0 PASS / 24 FAIL** (+ final 2/0) |
| netkit (L3) | proof of concept; matrix negative icmperr bulk restart | **171 PASS / 0 FAIL** (910 s): matrix 24, negative 7, icmperr 6, bulk 6, restart 126, final 2 |
| netkit-l2 | proof of concept; matrix negative icmperr bulk | **45 PASS / 0 FAIL** (257 s) |

Restart group on netkit, "cni cilium" (Cilium DaemonSet rollout restart, 29.7 s): all checks passed;
longest echo gaps 1.15-2.61 s with 0 retransmits on both ends, unselected control pods stalled in
the same window (the host's two CPUs are saturated while Cilium compiles). [observed] After the
restart group (and after the Cilium restart in each run's deploy step, netkit and netkit-l2), every
node still showed `1. berth_divert 2. cil_to_netdev` with new `cil_to_netdev` program ids and
unchanged link ids; `leakdrop 0`.

Cost on netkit: see [Cost](#cost).

Effect on the verdicts: **A works on netkit unchanged** (it only touches the uplink). **B** is
unaffected (uplink hooks). **Native-in-Cilium**: unaffected in substance — the decisions are in
`bpf_lxc` (peer program) and `bpf_host`. No per-endpoint or per-flow "send through the stack" escape
hatch exists in 1.20.4 for either device mode ([source] `CONFIG(enable_bpf_host_routing)` is
node-wide; netkit even *requires* eBPF host routing), and none was found planned.

## B: Berth's own full BPF NAT beside Cilium (paper assessment)

Where it would attach: tcx egress head on the uplink (SNAT, like A's divert but rewriting in place)
and tcx ingress head on the uplink (gateway: port → owner lookup and IPv6 encapsulation; source
node: decapsulation and reverse NAT), both ahead of `cil_*`.

| Topic | Assessment |
|---|---|
| Coexistence with Cilium | After our SNAT the source is the egress IP and `cil_to_netdev` leaves it alone ([observed] in A's second pass: no BPF NAT entry). On ingress we would reverse-NAT to the pod IP and `TCX_NEXT` to `cil_from_netdev`, which then delivers to the endpoint with ingress policy and its CT (the pod's egress CT entry exists, so it is a reply) [inferred from `bpf_host.c` `handle_ipv4` → `ipv4_local_delivery`]. Same ordering risk as A, on two hooks. |
| Connection table | Two LRU hash entries per flow (orig tuple → mapping, reply tuple → orig), like Cilium's `cilium_snat_v4_external` ([source] `nat.h` `snat_v4_new_mapping()`), plus our own timeouts: LRU evicts by pressure, not age, so the agent needs a GC that walks the map, and TCP FIN/RST tracking to free ports early. |
| Port allocation | Random start inside the node's active blocks + bounded retries (Cilium: `SNAT_COLLISION_RETRIES` = 32 [source] `node_config.h`, `__snat_clamp_port_range`); the block set per egress in an array map; draining blocks excluded from new mappings but still reverse-NATed. |
| ICMP echo ids / ICMP errors | Same tables keyed by echo id; errors need inner-header rewrite with both checksums ([source] Cilium's `snat_v4_nat_handle_icmp_error` / `snat_v4_rev_nat_handle_icmp_error`, ~110 lines each per family). |
| Fragments | Needs a fragment-id → ports map for egress (Cilium: `lib/ipfrag.h`); inbound non-first fragments stay unsteerable (as today). |
| **SCTP** | **Lost.** Changing an SCTP port requires recomputing CRC32c over the whole packet; there is no BPF helper for it. [source] Cilium itself returns `DROP_CSUM_L4` when an SCTP port would change (`nat.h` `snat_v4_rewrite_headers()`: `case IPPROTO_SCTP: return DROP_CSUM_L4;`) and only NATs SCTP when `__snat_try_keep_port()` can keep the source port. Berth must move the port into its block, so SCTP would not work. |
| Usage accounting (grow/drain) | Iterate the NAT map per sync and count entries per block (today: conntrack dump). Fine up to ~100k entries per node. |
| Hold | No BPF equivalent of nfqueue; Hold degrades to Drop (or a userspace AF_XDP/redirect path, out of proportion). |
| Leak guard | Natural in BPF (fail closed in the program), but the netfilter guard and its counters would have to be re-implemented. |
| Gateway steering | Stateless port → node lookup + IPv6 encapsulation with `bpf_skb_adjust_room` or a collect_md ip6tnl and `bpf_skb_set_tunnel_key`; decap on the owner. Doable; netfilter steering could also stay. |
| Kernel | tcx 6.6+; everything else is old. |
| Size / risk | BPF ~2,000-3,000 lines (Cilium's `nat.h` alone is 2,332 lines for v4+v6, `conntrack.h` 1,416), Go loader/GC/accounting ~1,500 lines, plus `BPF_PROG_TEST_RUN` unit tests. Verifier complexity similar to Cilium's NAT (needs tail calls or careful inlining). It duplicates Cilium's NAT next to Cilium's NAT, and must track two datapaths (ours, Cilium's ordering) across Cilium releases. |

Verdict: only worth it if A became impossible (e.g. Cilium stops honouring foreign tcx ordering),
and even then the native route is the better investment.

## C: existing Cilium knobs (v1.20.4)

| Knob | Why it does not help |
|---|---|
| `bpf.hostLegacyRouting=true` | Works (`kpr-legacy`, supported today) but is **node-wide**, all pods lose eBPF host routing. [source] `pkg/option/config.go`: `BPFHostRoutingEnabled := !c.UnsafeDaemonConfigOption.EnableHostLegacyRouting`; the per-endpoint `CONFIG(enable_bpf_host_routing)` in `bpf_lxc.c` is filled from that global. With netkit it is not available at all (netkit requires eBPF host routing, see [netkit](#netkit)). Per-node granularity via `CiliumNodeConfig` exists, not per pod. |
| Egress gateway (`CiliumEgressGatewayPolicy`) | SNAT happens on the **gateway** node with the global port range; one gateway per endpoint; changing the gateway breaks connections ([source] `Documentation/network/egress-gateway/egress-gateway.rst`: "changing the gateway node will break existing egress connections", tracked in discussion cilium/cilium#39245; HA request cilium/cilium#18230 open since 2021). No per-node port ranges. |
| Masquerade port range | [source] `nat.h`: the target range is `nat_min_egress()` (`NODEPORT_PORT_MIN_NAT` = `nodeport_port_max + 1` with KPR, else `ephemeral_min`) .. 65535, global per node, not per destination or per egress IP. |
| ip-masq-agent `nonMasqueradeCIDRs`, `egressMasqueradeInterfaces`, `ipv4NativeRoutingCIDR` | Destination- or interface-based; they only stop the masquerade, the packet still bypasses netfilter and leaves with the pod IP. |
| Per-endpoint "no SNAT" | [source] `bpf/lib/eps.h`: `ENDPOINT_F_NO_SNAT_V4/V6` exist and `__snat_v4_needs_masquerade()` honours them (`ENDPOINT_MASK_SKIP_MASQ_V4`), but they are set by Cilium only (multi-pool IPAM pools with masquerade disabled); there is no annotation, and again it only stops masquerade, the pod still bypasses netfilter. |
| FIB fallback to the stack | [source] `bpf_lxc.c`: if `fib_redirect_v4()` fails with `BPF_FIB_LKUP_RET_NOT_FWDED` Cilium passes the packet to the stack. The FIB lookup uses the policy rules (no `BPF_FIB_LOOKUP_DIRECT` unless a table id is set) but no mark and no L4 protocol, so in principle an `ip rule` that only matches in the BPF lookup could trigger it. That would rely on undocumented details of Cilium's FIB parameters and was not pursued. |

## C': implementing Berth's mechanism inside Cilium

Analysis from the v1.20.4 source and docs, plus the running cluster. Nothing was patched.

### How Cilium's BPF SNAT and egress gateway work today [source]

- **Decision** — `bpf/lib/nat.h` `__snat_v4_needs_masquerade()` (v6: `__snat_v6_needs_masquerade()`),
  called from `cil_to_netdev` (`bpf_host.c` → `nodeport_egress.h`): (1) host connections from the
  masquerade IP are tracked to reserve ports; (2) local endpoint lookup (`__lookup_ip4_endpoint`),
  replies of inbound connections are punted; (3) **egress gateway**: `egress_gw_snat_needed_hook()`
  → target address = the policy's `egress_ip`, `target->egress_gateway = true`, `needs_ct` if the
  endpoint is not local (the gateway case); (4) exclusions (native-routing CIDR, endpoint
  `ENDPOINT_F_NO_SNAT_*`, ip-masq-agent LPM, remote-node rules); (5) local endpoint → node IP.
- **Target** — `struct ipv4_nat_target { addr; min_port; max_port; from_local_endpoint; egress_gateway;
  cluster_id; needs_ct; ifindex; tbid; }`. The port range is already a per-call field; callers fill
  it with `nat_min_egress()` (= `nodeport_port_max + 1` with KPR, else `ephemeral_min`) .. 65535.
  ICMP echo: `snat_v4_nat()` sets `min_port = 0, max_port = UINT16_MAX` ("Don't clamp the ID field").
- **Port selection** — `snat_v4_new_mapping()`: keep the original source port if it is in range
  (`__snat_try_keep_port`), else a random one (`__snat_clamp_port_range`); up to
  `SNAT_COLLISION_RETRIES` (32, `node_config.h`) attempts to insert the **reverse** entry with
  `BPF_NOEXIST` (first a random port, then linear `port + 1`), then the forward entry (rollback on
  failure); a retry histogram (`cilium_snat_v4_alloc_retries`) and a signal to the agent to run GC
  when more than 16 retries were needed.
- **NAT map** — `cilium_snat_v4_external`: LRU hash, key `ipv4_ct_tuple`, value `ipv4_nat_entry`
  (`nat_entry{created, needs_ct}` + `to_saddr/to_sport` or `to_daddr/to_dport`; `build_bug_on(sizeof
  > 64)`); per-cluster inner maps for cluster mesh. [observed] `cilium-dbg bpf nat list` on the test
  cluster: e.g. `TCP OUT 10.244.2.106:60738 -> 172.18.255.245:9000 XLATE_SRC 172.18.0.3:60738` for a
  masqueraded pod (compatibility.md).
- **SCTP** — `snat_v4_rewrite_headers()`: `case IPPROTO_SCTP: return DROP_CSUM_L4;` when the port
  changes: Cilium NATs SCTP only if it can keep the port.
- **Egress policy map** — `cilium_egress_gw_policy_v4` / `_v4_v2` / `_v6` (`lib/egress_gateway.h`):
  LPM trie, key `{saddr (endpoint /32), daddr prefix}`, value `{egress_ip, gateway_ip}` (+
  `egress_ifindex`, reserved words in v2/v6; the v6 entry still has an IPv4 `gateway_ip`). Special
  `gateway_ip` values: `0` = no gateway (drop), `1` = excluded CIDR. The agent (`pkg/egressgateway`)
  computes the same map on every node; with `egressGateways` (CFP-38341, merged) an endpoint is
  assigned to one gateway by its CiliumEndpoint UID.
- **Forward path** — source node: `bpf_lxc` → `egress_gw_handle_packet()` → `CTX_ACT_REDIRECT` with the
  gateway's IP → tunnel (VXLAN/Geneve) to the gateway; gateway: `cil_to_netdev` SNATs to the egress IP
  (which must be on a local interface, `egress_ifindex`; FIB redirect via
  `egress_gw_fib_lookup_and_redirect()`).
- **Return path** — gateway `cil_from_netdev`: reverse SNAT (`snat_v4_rev_nat()`, NAT map lookup),
  then `egress_gw_reply_needs_redirect_hook()` (`nodeport.h` ~line 2257) tunnels the reply to the
  pod's node (`tunnel_endpoint` from the ipcache). State lives on the gateway: changing it breaks
  connections (docs, discussion #39245).

### What a native "local SNAT to a shared IP, per-node port range, stateless return" would need

**(a) Per-(egress IP, node) port ranges in the NAT target.** The least invasive part: `min_port/max_port`
already exist in the target. Needed: a "local SNAT" variant of the egress-gateway decision (gateway =
this node, egress IP *not* a local address), the node's ranges per egress IP in a map (array of
blocks, active vs draining), block choice per new mapping (hash or round-robin, like Berth's numgen),
`snat_v4_rev_nat_can_skip()` taught that the valid reverse range is the block set, and the ICMP echo
id no longer unclamped for these flows. Map value layouts: a new policy value version (the v2/v6
reserved words are too small for a range list; a separate map keyed by egress IP is cleaner). Roughly
a few hundred lines in `nat.h`/`egress_gateway.h`, mostly in the hottest, most verifier-sensitive
code of Cilium.

**(b) Control plane.** New fields on `CiliumEgressGatewayPolicy` (e.g. `spec.distributed: {portRange,
blockSize}`) or a new CRD. Block registry options: CRD per block with deterministic names (Berth's
approach: the API server is the arbiter, works without a kvstore); operator-central allocation
written into a status (single writer, simpler, but the operator is in the path of every new node);
kvstore allocator like identities (only in kvstore mode). Agent: feed ranges, grow/drain logic,
events/metrics. This is new Go in `pkg/egressgateway`, the operator, `pkg/k8s/apis/cilium.io/v2`
(+ generated code, CRD docs).

**(c) Stateless return path.** The node that receives a reply for the egress IP (announcing node)
must look up `(egress IP, dport/echo id) → owner node` without state: an LPM trie keyed by
`{egress IP, port}` works if blocks are power-of-two aligned (Berth's are). The natural place is
`cil_from_netdev` before the nodeport/rev-SNAT logic (or XDP). Forwarding to the owner: in tunnel
mode reuse the overlay encapsulation (`encap_and_redirect_*` with the owner's node IP as tunnel
endpoint; the owner receives on `cilium_vxlan`, where `from-overlay` would need to run the reverse
SNAT, which today only runs on native devices). In native-routing mode there is no overlay; the KPR
**DSR dispatch** encapsulation (`loadBalancer.dsrDispatch=ipip|geneve`, nodeport.h) already
forwards packets statelessly from an LB node to a backend node and is the closest existing building
block [inferred]; Cilium also has SRv6 encap/decap helpers (`lib/srv6.h`,
`srv6_encapsulation()/srv6_decapsulation()`, 475 lines) from its SRv6 L3VPN support. ICMP errors
need the same lookup on the inner header.

**(d) Announcement.** LB-IPAM + L2 announcements or the BGP control plane can attract the egress IP;
with BGP every receiving node steers (ECMP) because the lookup is stateless. Caveat from the open
CFP-45965 ("Use Service LoadBalancer IP as backend pod egress source", cilium/design-cfps#98, 2026-05):
maintainers note that Service VIPs and egress-gateway IPs currently conflict in the return path.

**(e) Protocol coverage.** ICMP echo: use ids from the block (today unclamped). ICMP errors: Cilium's
`snat_v4_rev_nat_handle_icmp_error()` exists; the steering node needs the inner lookup. **SCTP: not
possible without a CRC32c rewrite** (see above) — a regression versus Berth on netfilter. Fragments:
Cilium tracks fragment ids for egress (`enable_ipv4_fragments`, `lib/ipfrag.h`); inbound non-first
fragments stay unsteerable (as in Berth). IPv6: egress gateway supports IPv6 in this version (docs
line 13; CFP "Egress gateway support for IPv6 traffic" #36201), but the policy value has an IPv4
`gateway_ip` only, i.e. an IPv4 underlay; owning nodes with an IPv6 endpoint would need the reserved fields.

**(f) Existing HA work.** Upstream egress gateway has no HA (issue #18230 open since 2021; users glue
kube-vip or operators around it). Isovalent documents an enterprise "Egress Gateway High
Availability" feature (linked in #18230); its design is not public, so overlap cannot be judged.
The multigateway CFP-38341 was merged; connection preservation on gateway change is discussed in
#39245, where a maintainer called growing the CT entry "the holy grail of Cilium datapath
engineering" — Berth's design avoids that, since the return path needs no per-connection state
outside the owning node.

**(g) GC and usage accounting.** Cilium's agent GC walks the CT map and purges NAT entries without a
CT entry (`pkg/maps/ctmap` GC, `pkg/maps/nat`); per-block usage could be counted in the same walk
(entries whose `to_sport` falls into a block), driving grow/drain. Draining = removing the block
from the allocation set while keeping it valid for reverse lookups.

### Effort and risk

- Areas: BPF `nat.h`, `egress_gateway.h`, `nodeport.h`/`bpf_host.c` (steering lookup, rev-SNAT on
  overlay), new maps; Go `pkg/egressgateway`, operator allocator, CRD/API, `pkg/maps`, LB-IPAM/L2/BGP
  wiring, metrics, docs.
- Rough size: 2,000-4,000 changed lines; **3-6 engineer-months** including Cilium's BPF unit tests
  (`bpf/tests`, `BPF_PROG_TEST_RUN`), verifier-complexity tests across kernels, Go unit tests,
  `cilium connectivity test` coverage and CI matrices — before review.
- Verifier: `cil_from_netdev` and the NAT path are already split by tail calls; another lookup and
  encap path is feasible but needs care on old kernels.
- Upstreamability: needs a CFP. Positive signals: multigateway CFP merged; contributions to EGW HA
  were described as welcome (a user relaying a maintainer conversation in #18230). Negative: HA is a
  commercial (Isovalent Enterprise) feature, which may reduce appetite for a competing upstream
  design; the SCTP gap; and the per-node port-range model is new to Cilium. No existing upstream
  proposal for per-node SNAT port ranges or stateless egress return was found
  (`gh search issues` in cilium/cilium and cilium/design-cfps for "egress gateway port range",
  "distributed egress gateway", "egress gateway local SNAT", "SNAT port range per node": no hits).

### Comparison

| | A: divert beside Cilium | B: own BPF NAT beside Cilium | Native in Cilium |
|---|---|---|---|
| Effort | implemented: ~270 lines BPF C, ~1,100 lines Go (map model, loader, chain check, metrics) plus ~1,000 lines of tests | 4,000-5,000 lines | 2,000-4,000 lines + CFP/review, 3-6 months |
| Who carries it | Berth | Berth | Cilium upstream (after acceptance) |
| Maintenance across Cilium releases | Depends on two stable facts (tcx tail attach + in-place link update; `bpf_redirect_neigh` to the uplink); checkable by a watchdog and e2e | Same ordering dependency on two hooks + a full NAT to maintain | None for Berth; Cilium owns it |
| SCTP | yes (netfilter) | **no** | **no** (Cilium NAT cannot rewrite SCTP ports) |
| Hold (nfqueue) | yes | no | no (would need new design) |
| Leak guard | nft guard + BPF fail-closed second pass | in BPF | Cilium's EGW has a documented startup gap ("Delay for enforcement of egress policies on new pods") |
| Performance | selected pods: one extra stack pass (~25-40 % single-flow throughput, proof-of-concept measurement); others: one hash lookup | best (no stack) | best |
| Works with netkit | yes (observed, see [netkit](#netkit)) | yes [inferred] (uplink hooks) | yes [inferred] |

### Recommendation for this question

Route A is implemented (`--bpf-divert`); B stays off the table. A native Cilium feature is the
right long-term home if Cilium users want Ananta-style egress, but it is a multi-month upstream
project with an SCTP regression, and Berth does not need it to support Cilium's default datapath.

## Calico eBPF

Tested separately, see [calico-ebpf.md](calico-ebpf.md).
