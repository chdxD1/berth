# Berth on Cilium's default eBPF datapath (kube-proxy replacement, eBPF host routing)

Status: **investigation + proof of concept** (November 2026). Nothing here is part of the agent yet.
The PoC lives in [`hack/bpf-poc/`](../hack/bpf-poc/) and is uncommitted work.

Question: can Berth work with Cilium in kube-proxy-replacement mode with its *default* datapath, i.e.
eBPF host routing and BPF masquerade, **without** `bpf.hostLegacyRouting=true`? And how hard would
the alternatives be (Berth's own BPF NAT; implementing the mechanism inside Cilium)?

Every statement below is marked **[observed]** (seen on the test cluster, with the evidence) or
**[source]** (read in the Cilium v1.20.4 / kernel source; file and function named) or
**[inferred]**.

## Verdict

| Route | Verdict |
|---|---|
| **A: divert selected flows into the stack** (small tcx program ahead of Cilium on the uplink; Berth keeps its netfilter data plane) | **Works** on Cilium 1.20.4, kernel 7.0, with veth, netkit and netkit-l2 (see [netkit](#netkit)). Protocol matrix 24/24 on every variant; negative, icmperr, bulk, failover, dest, restart (incl. Cilium restarts), announce mode Service (MetalLB L2) pass; egress policy still enforced. One open item: a chain-off (no CNI gate) timing check fails reproducibly (see [results](#e2e-results-with-the-poc-veth)). Costs ~25-40 % single-flow throughput for selected pods only. Recommended; on netkit it is the *only* option (no legacy host routing there). |
| **B: Berth's own full BPF NAT** beside Cilium | Feasible but large (several thousand lines of BPF + Go), loses **SCTP** (no CRC32c port rewrite in BPF) and **Hold**, and duplicates what Cilium's `nat.h` already does. Not recommended. |
| **C: let Cilium do it (existing knobs)** | **No.** No knob restricts SNAT ports per node for a shared IP, and none exempts specific pods from eBPF host routing. |
| **C': implement Berth's mechanism inside Cilium** | Possible design (egress-gateway policy + per-node port range + stateless steering), but touches `nat.h`, the egress-gateway map/value layout, `bpf_host` from-netdev, operator/agent control plane and CRDs; months of work and an upstream design (CFP) process. See [native in Cilium](#c-implementing-berths-mechanism-inside-cilium). |

Required Cilium settings for A: none beyond what Berth already needs on Cilium (`sctp.enabled=true` for
SCTP, native CNI chaining for leak protection). eBPF host routing, BPF masquerade, KPR and tcx
(`enable-tcx`, default `true`) stay at their defaults. Kernel: **>= 6.6** (tcx) for robust ordering;
netkit needs >= 6.8 anyway.

## Background: why the netfilter data plane does not see pod traffic

[observed, earlier, see [compatibility.md](compatibility.md#pure-defaults-ebpf-host-routing--bpf-masquerade-unsupported)]
With eBPF host routing, `bpf_lxc` (`cil_from_container`) does a FIB lookup and
`bpf_redirect_neigh()`s the packet straight to the uplink; `cil_to_netdev` on the uplink's egress
masquerades it to the node IP in BPF. No netfilter hook runs. Baseline on a fresh `CILIUM_MODE=kpr`
cluster at HEAD `f31c824` in this investigation: **matrix 0 PASS / 24 FAIL** (world saw the node IP,
`sid_rx` never moved), final 2/0.

[source] `bpf/bpf_lxc.c` (v1.20.4) around line 1337: `if (CONFIG(enable_bpf_host_routing)) { ret =
fib_redirect_v4(...); ... case CTX_ACT_REDIRECT: send_trace_notify(..., TRACE_TO_NETWORK, ...)`.
The redirect goes through `neigh_output()`/`dev_queue_xmit()` of the uplink, so the uplink's
**tc/tcx egress hook still runs**; that is where `cil_to_netdev` does the BPF masquerade, and where
a foreign program can be placed in front of it.

## A: divert selected flows into the stack

### How it works

```
pod ──bpf_lxc (policy, Cilium CT, FIB)──redirect_neigh──▶ eth0 tcx egress
                                                          │ 1. berth_divert (head)
                                                          │    src ∈ selected pods and dst NATed? ── no ──▶ 2. cil_to_netdev ─▶ wire
                                                          │    yes: dst MAC := bdiv0 MAC, mark := 0x5be40000,
                                                          │         bpf_redirect(bdiv0, BPF_F_INGRESS)
                                                          ▼
                                   bdiv0 ingress (dummy, no address, rp_filter 0)
                                   → prerouting (conntrack) → forward (berth guard chain)
                                   → postrouting (berth SNAT from the node's port block)
                                   → eth0 tcx egress again, src = egress IP, mark = divert mark
                                     1. berth_divert: mark matches → second pass:
                                        src still a selected pod and dst NATed? → DROP (fail closed)
                                        else mark := 0, TCX_NEXT
                                     2. cil_to_netdev: src is not a local endpoint → no masquerade ─▶ wire
```

The return path is the existing one (gateway steering → ip6tnl → `End.DT46` into `berth-vrf` →
conntrack reverse NAT → main table → `cilium_host` → Cilium delivers to the endpoint).

Files:
- [`hack/bpf-poc/bpf/divert.c`](../hack/bpf-poc/bpf/divert.c): the tcx program (~200 lines).
  Maps: `cfg` (helper ifindex/MAC, mark), `pods4`/`pods6` (pod IP → pod group), `dst4`/`dst6`
  (LPM `{group, daddr}` → action bits *divert* / *fail closed*, the group's flattened destinations
  and guard ranges), per-CPU `stats`.
- [`hack/bpf-poc/divertctl/`](../hack/bpf-poc/divertctl/): pure-Go loader (`github.com/cilium/ebpf`
  v0.22.0, object embedded, separate Go module so the main `go.mod` is untouched). `attach` loads
  and pins under `/sys/fs/bpf/berth-poc`, attaches with **`link.AttachTCX(... Anchor: link.Head())`**
  and pins the link; `sync` is a stand-in for the agent: it mirrors `nft -j list table inet berth`
  (pod sets, `g*_dst` and `g*_guard` maps) into the BPF maps on every `nft monitor` event and every
  0.5 s.
- [`hack/bpf-poc/attach.sh`](../hack/bpf-poc/attach.sh): per kind node (`docker exec`, never on the
  host): create `bdiv0` (dummy, rp_filter 0), copy and run `divertctl attach -dev eth0`, start
  `divertctl sync`. `attach.sh status` shows the tcx chains and counters, `attach.sh detach` removes
  everything.

Two things learnt while building it:
- The helper must not be called `berth-*`: the agent deletes unknown devices with its prefix
  ([observed]: `berth-div` disappeared after the next reconcile; an integrated version would own it).
- **Which packets to divert.** The e2e results below were measured with a version that diverted
  *all* uplink traffic of a selected pod, because the agent then kept an established flow NATed
  after its destination was removed from the egress, and a destination-gated divert broke that.
  The agent now deletes such flows from conntrack when a destination is removed
  ([destinations.md](destinations.md#changing-a-spec)), so the program was changed to divert only
  destinations the egress translates: other traffic of a selected pod stays on Cilium's path.
  **This version was run on Calico eBPF only** (matrix, negative, icmperr, bulk,
  [calico-ebpf.md](calico-ebpf.md)); it has not been re-run on Cilium, and removing a destination
  under an established flow is untested with it.

### Program ordering and Cilium restarts

- [observed] Cilium 1.20.4 on kernel 7.0 uses **tcx links**, pinned under
  `/sys/fs/bpf/cilium/devices/eth0/links/{cil_from_netdev,cil_to_netdev}` (agent log: `--enable-tcx='true'`,
  "Program attached to device using tcx"). No clsact qdisc on eth0.
- [source] `pkg/datapath/loader/tcx.go`: `attachTCX()` uses `Anchor: link.Tail()`;
  `upsertTCXProgram()` first tries `updateTCX()` = `bpf.UpdateLink(pin, prog)`, i.e. **replaces the
  program inside the existing link, which keeps its position**. Only a defunct/missing link is
  re-created, again at the **tail**.
- [source] `pkg/datapath/loader/tc.go`: `attachSKBProgram()` calls `removeTCFilters()` after a
  successful tcx attach — that deletes **all** legacy tc filters on the device, Cilium's or not. A
  foreign program attached with legacy `tc filter ... bpf` is therefore wiped by every Cilium
  (re)attach; it **must** use tcx. Cilium never removes foreign tcx links: `hasCiliumTCXLinks()`
  only looks for programs named `cil_*`, and `detachSKBProgram()` only removes Cilium's own pins.
- [observed] After attaching with `link.Head()`, `divertctl show`:
  `eth0 TCXEgress: 1. berth_divert (link 3477)  2. cil_to_netdev (link 3444)`.
- [observed] `kubectl rollout restart ds/cilium` (run 1 deploy step, and the restart group's
  "cni cilium" and "all at once" scenarios): Cilium's program id changed (295759 → 300534), its
  **link id stayed** (3444) and `berth_divert` stayed first.
- [observed] Forced fresh attach: unpinned Cilium's `cil_to_netdev` link on worker2 (Cilium's
  program detached, unselected traffic broke until Cilium came back), deleted the Cilium pod: the
  new agent logged "Program attached to device using tcx" and created link 3501 **behind**
  `berth_divert`. This is the path of a first install, an upgrade from legacy tc, or a device that
  was re-created.
- [inferred, kernel] Legacy tc (Cilium with `enable-tcx=false`, or kernels < 6.6): tcx programs run
  before the clsact filters (`sch_handle_egress`: `tcx_run()`, then `tc_run()` on `TC_ACT_UNSPEC`),
  so a tcx `berth_divert` would still run first. On kernels without tcx Cilium keeps foreign filters
  (`removeStaleTCFilters()` only removes `cil_*` filters with another priority) and its priority is
  configurable (`bpf-filter-priority`, default 1): a legacy filter at a lower priority number would
  work, but Berth should simply require tcx.
- **Risk**: ordering relies on Cilium continuing to (a) attach with `link.Tail()` and (b) update links
  in place. Both are explicit in the source today. If a future Cilium attached with `link.Head()` or
  `BPF_F_REPLACE`/`BPF_F_BEFORE` relative to all programs, our program would end up behind
  `cil_to_netdev` and pod traffic would be masqueraded to the node IP. Mitigation in the integrated
  version: the agent re-checks the chain on every resync (`link.QueryPrograms`) and, if
  `berth_divert` is not first, re-attaches with `link.Head()` / `BPF_F_BEFORE <cil_to_netdev>` and
  raises an alert metric; plus an e2e check after every Cilium restart.

### Policy, Cilium conntrack and reply delivery

- [observed] Egress policy is enforced before the uplink. CiliumNetworkPolicy
  `egressDeny: toCIDR world/32 + world/128` for the selected pods: TCP v4 and v6 to world timed out,
  `cilium-dbg monitor --type drop`: `xx drop (Policy denied by denylist) ... file bpf_lxc.c:1654 ...
  10.244.2.42:45034 -> 172.18.255.245:9000 tcp SYN`; the divert counter did not move for them; a
  connection to another world address (WA) was allowed and NATed (`172.18.255.235:26090`).
- [observed] Cilium's CT accepts the reply: `cilium-dbg bpf ct list global` holds
  `TCP OUT 10.244.2.42:43882 -> 172.18.255.245:9000 ... RxFlagsSeen=0x1b ... NatPort=0`, and
  `cilium-dbg monitor --type trace` for one UDP flow shows `-> network ... identity 57687->world-ipv4
  state new ifindex eth0 ... 10.244.2.42:53057 -> 172.18.255.245:9001` followed by
  `-> endpoint 1747 ... identity world-ipv4->57687 state reply ifindex lxcb021c233cf71 ...
  172.18.255.245:9001 -> 10.244.2.42:53057`.
- [observed] Cilium's BPF NAT never sees the flow: `cilium-dbg bpf nat list` has no entry for the
  pod or the egress IP; netfilter conntrack has the mapping:
  `src=10.244.2.42 dst=172.18.255.245 sport=43882 dport=9000 src=172.18.255.245 dst=172.18.255.235
  sport=9000 dport=26065 [ASSURED]`.
- [observed] `cilium-dbg status`: `Routing: Network: Tunnel [vxlan] Host: BPF`, `Masquerading: BPF
  [eth0, berth-vrf]`, `Device Mode: veth`. `bdiv0` is not picked up by Cilium's device detection.
- rp_filter: `net.ipv4.conf.all.rp_filter=0` on kind nodes, `default=1`, so `bdiv0` must get 0
  explicitly (done by `attach.sh`); `accept_local=1` is set but was not needed.
- Skb state: the program overwrites `skb->mark` (Cilium leaves identity/magic bits there) with the
  divert mark `0x5be40000` (clear of Cilium's `0x0F00` magic, of Berth's steering mask `0xff`, of
  kube-proxy's `0x4000/0x8000`) and clears it again on the second pass before `cil_to_netdev`.
  Nothing else had to be cleared. **The mark must not overlap Berth's steering mask**: on the gateway
  the fwmark rules would otherwise route diverted pod packets into the tunnel.
- TTL/hop limit is decremented twice (once by `bpf_lxc`'s `ipv4_l3()`, once by `ip_forward()`)
  [source + inferred]; harmless, visible in traceroute.

### Gateway side and hairpins

- Builtin mode [observed]: matrix and failover pass; `sid_rx` increases on source nodes, i.e. the
  gateway's raw-prerouting steering sees packets for the egress IP: `cil_from_netdev` passes them to
  the stack (the egress IP is neither a Cilium service nor a local endpoint).
- Service mode [observed]: group `svc-l2` (MetalLB layer 2 with the `service-proxy-name` label)
  82 PASS / 0 FAIL with the divert attached, including announcer failover and MetalLB restarts.
- Pod on the gateway node: matrix `berth-control-plane` 8/8 (local return).
- Destinations that are nodes / pods / services: excluded from NAT by the agent; diverted packets
  come back unchanged and Cilium handles them (negative group 7/7: pod→pod, pod→ClusterIP, DNS keep
  the pod IP). In tunnel mode pod-to-pod traffic never reaches eth0 with a pod source. In native
  routing mode it would be diverted needlessly: the integrated version should skip hard-excluded
  CIDRs (never NATed, so there is no established mapping to keep).
- hostNetwork pods: their source is a node IP, never in `pods4/6` → not diverted (by construction).

### Leak window and fail-closed behaviour

- [observed] **Pod not (yet) in the map → leak**: removing client-w1 from `pods4` made the next
  connection leave as `172.18.0.2:51822` (Cilium masquerade). So the BPF map is part of the leak
  guard and must be populated before the pod runs, exactly like the nft rules.
- With the CNI chain this is already the protocol: the plugin's ADD waits until the agent has applied
  the pod's dataplane. In the integrated version the agent writes the BPF maps inside `Apply`, right
  after the nft commit and before it acknowledges, so the window is closed the same way.
  The PoC's `sync` runs *after* the agent's nft commit, so it has a small window of its own:
  with a 0.5 s poll, run 2 saw `leak: chain on + Hold r2` leak 4 packets and `exhaustion Hold` leak
  28 (all with the node IP) — both FAIL. With `nft monitor`-driven sync (runs 3 and 4) both checks passed.
- [observed] **Fail closed when the SNAT is missing**: with an extra nft chain at `srcnat - 20`
  doing `snat to <pod IP>` (simulating "netfilter did not NAT"), the second pass dropped the
  packets (`leakdrop 4`) and world saw nothing. Without the check Cilium would have masqueraded
  them to the node IP.
- Existing nft guard (forward hook, drop/Hold, invalid/untracked) applies unchanged because the
  diverted packet traverses forward. `onUnavailable: Hold` (nfqueue) works (leak group: held
  packets released into the fresh SNAT rule, 0 leaked after the range widened).
- No helper device configured → the program drops traffic of fail-closed destinations instead of
  passing it to Cilium (`nohelper` counter).

### Cost

[observed] Single TCP flow, 400 MB upload pod → world (socat, 3 runs each), and 200 pings; 2-vCPU
host, so only indicative:

| | selected (diverted) | unselected (Cilium only) |
|---|---|---|
| worker (return via gateway + SRv6) | 1292 / 1460 / 1337 Mbit/s, RTT avg 0.246 ms | 2036 / 2281 / 2086 Mbit/s, RTT avg 0.093 ms |
| gateway node (local return) | 1431 / 1455 / 1645 Mbit/s, RTT avg 0.138 ms | 1850 / 1851 / 2185 Mbit/s, RTT avg 0.090 ms |

The difference contains the divert (extra pass through the stack, nft, conntrack) and, on the
worker, the steered return path, which `kpr-legacy` has too. A same-node `kpr-legacy` comparison was
not run. Unselected pods pay one hash lookup per packet on the uplink.

### e2e results with the PoC (veth)

All on `CNI=cilium CILIUM_MODE=kpr` (Cilium 1.20.4, eBPF host routing, BPF masquerade, KPR, tunnel/vxlan,
native CNI chaining), k8s 1.34.0, kernel 7.0.0-30, the PoC attached by hand with
`hack/bpf-poc/attach.sh` before the run and left attached (`REUSE=1 SKIP_BUILD=1`):

| run | groups | result |
|---|---|---|
| baseline (no PoC) | matrix | **0 PASS / 24 FAIL** (+ final 2/0) |
| run 1 (dst-only divert, 0.5 s poll sync) | matrix negative icmperr bulk | **45 PASS / 0 FAIL**: matrix 24, negative 7, icmperr 6, bulk 6, final 2 |
| run 2 (same PoC) | matrix failover dest leak restart svc-l2 | **401 PASS / 4 FAIL / 3 XFAIL** (2172 s): matrix 24/0, failover 19/0, dest 91/2, leak 57/2/3, restart 126/0, svc-l2 82/0, final 2/0. FAILs: dest "coil: established TCP v4/v6 session survives the removal" (fixed by diverting all traffic of selected pods), leak "chain on + Hold r2" (4 leaked) and "exhaustion Hold: nothing leaves" (28 leaked) — the PoC's sync lag |
| run 3 (divert-all, `nft monitor` sync) | matrix dest leak | **177 PASS / 1 FAIL / 3 XFAIL** (1208 s): matrix 24/0, dest 93/0 (coil session checks fixed), leak 58/1/3 (chain-on Hold and exhaustion Hold leaks gone), final 2/0 |
| run 4 (same PoC) | leak | **60 PASS / 1 FAIL / 3 XFAIL** (1018 s): leak 58/1/3, final 2/0 |

The remaining FAIL in runs 3 and 4 (reproducible) is a timing check in the **chain-off** variant
(no CNI gate), first round on a fresh node: "chain off + Drop: every pod reached world with the EIP
(within 6 s)" — max 7.87 s / 8.52 s for a few pods (medians 1.1-3.3 s; run 2's PoC: max 1.59 s).
No packet leaked beyond the expected chain-off XFAILs. Not root-caused; most likely [inferred]: with
the event-driven sync the divert starts earlier, so more first packets hit the nft guard's
"no active block → drop new flows" while the fresh node is still claiming its first block (run 2's
slower sync let them leak via Cilium instead, which the XFAIL counts), and TCP/SCTP retransmission
backoff then pushes the first successful connection past 6 s. Chain-on variants (the supported
leak-protection mode) passed with max 0.9-1.9 s.

XFAILs are the documented "chain off" leaks (no CNI chain), as on every CNI.

Restart group details (run 2): every scenario passed; "cni cilium" (rollout restart of the Cilium
DaemonSet, 27.4 s): longest echo gap 0.85-1.30 s with 0 retransmits, control pods stalled in the
same window, new connections 27/27 and 32/32 during the restart, `berth_divert` still first in the
chain afterwards.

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
berth-vrf]`; the host-side `lxc*` devices are netkit in L3 mode (MAC `00:00:00:00:00:00`, NOARP).

Answers, with evidence:

- **Does pod egress still pass the uplink's tcx egress hook?** Yes. [observed] eth0's tcx egress
  chain is the same as with veth (`1. cil_from_netdev` on ingress; egress `1. berth_divert 2.
  cil_to_netdev`); baseline without the PoC fails exactly like veth (**matrix 0/24**, world sees the
  node IP, i.e. `cil_to_netdev` masquerades on the uplink); with the PoC the divert counters rise and
  `cilium-dbg monitor` shows `-> network ... identity 21265->world-ipv4 state new ifindex eth0 ...
  10.244.1.15:58875 -> 172.18.255.245:9001 udp`. [source] `bpf_lxc.c` uses the same
  `fib_redirect_v4()` path; on netkit `cil_from_container` runs as the netkit **peer** program
  (`pkg/datapath/loader/netkit.go`: `HANDLE_MIN_INGRESS` → `AttachNetkitPeer`).
- **Does `bpf_redirect(helper, BPF_F_INGRESS)` still work?** Yes: matrix/negative/icmperr/bulk below.
  At the uplink the packet has an Ethernet header (added by `bpf_redirect_neigh`), even with L3
  netkit in the pod.
- **Return delivery into the pod.** [observed] The netkit pair carries only Cilium's peer program
  (`divertctl show -dev lxc…`: `NetkitPeer: cil_from_container`, no primary program, no tcx), so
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

Results (PoC attached with `hack/bpf-poc/attach.sh` after the baseline run):

| variant | run | result |
|---|---|---|
| netkit (L3) | baseline, no PoC | matrix **0 PASS / 24 FAIL** (+ final 2/0) |
| netkit (L3) | PoC; matrix negative icmperr bulk restart | **171 PASS / 0 FAIL** (910 s): matrix 24, negative 7, icmperr 6, bulk 6, restart 126, final 2 |
| netkit-l2 | PoC; matrix negative icmperr bulk | **45 PASS / 0 FAIL** (257 s) |
| veth (for comparison) | PoC run 1 / run 2 | 45/0 and 401/4/3 (see above) |

Restart group on netkit, "cni cilium" (Cilium DaemonSet rollout restart, 29.7 s): all checks passed;
longest echo gaps 1.15-2.61 s with 0 retransmits on both ends, unselected control pods stalled in
the same window (the host's two CPUs are saturated while Cilium compiles). [observed] After the
restart group (and after the Cilium restart in each run's deploy step, netkit and netkit-l2), every
node still showed `1. berth_divert 2. cil_to_netdev` with new `cil_to_netdev` program ids and
unchanged link ids; `leakdrop 0`.

Cost on netkit (same method as veth): worker selected 1311 / 1242 / 1283 Mbit/s vs unselected
1991 / 2301 / 1822; gateway node selected 1405 / 1518 / 1688 vs unselected 2265 / 2260 / 2254;
RTT avg 0.212 vs 0.079 ms (worker), 0.135 vs 0.083 ms (gateway node).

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
`gateway_ip` only, i.e. an IPv4 underlay; Berth's IPv6 underlay would need the reserved fields.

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
| Effort | ~300 lines BPF+Go PoC → ~1,500 integrated (loader, maps from State, watchdog, metrics, tests) | 4,000-5,000 lines | 2,000-4,000 lines + CFP/review, 3-6 months |
| Who carries it | Berth | Berth | Cilium upstream (after acceptance) |
| Maintenance across Cilium releases | Depends on two stable facts (tcx tail attach + in-place link update; `bpf_redirect_neigh` to the uplink); checkable by a watchdog and e2e | Same ordering dependency on two hooks + a full NAT to maintain | None for Berth; Cilium owns it |
| SCTP | yes (netfilter) | **no** | **no** (Cilium NAT cannot rewrite SCTP ports) |
| Hold (nfqueue) | yes | no | no (would need new design) |
| Leak guard | nft guard + BPF fail-closed second pass | in BPF | Cilium's EGW has a documented startup gap ("Delay for enforcement of egress policies on new pods") |
| Performance | selected pods: one extra stack pass (~25-35 % single-flow throughput in the PoC); others: one hash lookup | best (no stack) | best |
| Works with netkit | yes (observed, see [netkit](#netkit)) | yes [inferred] (uplink hooks) | yes [inferred] |

### Recommendation for this question

Implement A in Berth now (behind a flag); keep B off the table. A native Cilium feature is the
right long-term home if Cilium users want Ananta-style egress, but it is a multi-month upstream
project with an SCTP regression, and Berth does not need it to support Cilium's default datapath.

## Calico eBPF

Tested separately, see [calico-ebpf.md](calico-ebpf.md).

## Recommendation and integration plan

**Recommendation: integrate approach A behind a default-off agent flag**, keep the netfilter data
plane as the single NAT implementation, and document Cilium eBPF host routing (veth and netkit) as
supported with the flag on and tcx available. `kpr-legacy` remains the zero-code alternative for
veth clusters (not for netkit, which requires eBPF host routing).

Integration plan (not implemented in this task):

1. **Build**: `bpf/divert.c` compiled with clang in the Dockerfile's builder stage (or checked-in
   object generated by `bpf2go`), embedded with `go:embed`; loaded with `github.com/cilium/ebpf`
   (pure Go). The runtime image stays distroless; the agent executes nothing.
2. **Flag** `--bpf-divert=off|auto|on` (default `off`). `auto`: enable when an uplink's tcx egress
   chain contains a `cil_to_netdev` program and Cilium reports eBPF host routing (`cilium_host`
   present and pod routes without per-endpoint routes); `on`: always.
3. **Desired state** (`internal/dataplane/render.go`): a `Divert` part of `Desired`, rendered from the
   same `podGroups()` / `FlattenDestinations()` that produce the nft sets and verdict maps (pods →
   group id; NAT and guard ranges → LPM prefixes with action bits); helper link `berth-div` (dummy,
   owned by the agent like `berth-vrf`, `rp_filter=0`); uplinks = default-route devices
   (`Facts.DefaultDev4/6`) plus every device whose tcx egress carries `cil_to_netdev`.
4. **Apply ordering**: nft commit → BPF map adds → BPF map deletes → only then acknowledge pending
   CNI ADDs. A pod's map entries are deleted after its nft entries. This makes the CNI chain gate
   cover the BPF map (the PoC's run 2 showed what a lag means).
5. **Pins and restarts**: maps and one link per uplink pinned under `/sys/fs/bpf/berth/` (hostPath
   bpffs mount; the agent already runs privileged in the host netns). On restart the agent opens the
   pins and `link.Update()`s the program: no gap, position kept. New uplink → attach with
   `link.Head()`.
6. **Ordering watchdog**: on every resync `link.QueryPrograms()` per uplink; if `berth_divert` is not
   first, re-attach before the first `cil_*` program (`link.BeforeProgram`), log an error, bump
   `berth_divert_misordered_total`; export the program's counters (diverted, returned, leak drops,
   no-helper drops) as metrics; leak drops also as `LeakGuardDrop` events.
7. **Fail closed**: keep the second-pass drop for Drop/Hold destinations; `onUnavailable: Allow`
   destinations pass (act bit 2 not set).
8. **Native routing**: skip hard-excluded CIDRs (pod/service/node) in the divert decision.
9. **Cleanup** (`berth cleanup --dataplane`): unpin and close the links (detaches), delete the maps
   and the helper device. Uninstalling Cilium does not affect our links.
10. **e2e**: new `CILIUM_MODE=kpr BPF_DIVERT=on` (and `CILIUM_EXTRA="--set bpf.datapathMode=netkit"`)
    variants running the full suite; extra checks: chain order after every Cilium restart in the
    restart group, a CiliumNetworkPolicy deny check (egress policy still enforced), and the fail-closed
    injection test (nft `snat to <pod IP>` → zero packets at world, leak counter rises). `make test`:
    rendering tests for the divert model; a root/netns test that loads the object with
    `BPF_PROG_TEST_RUN` (cilium/ebpf `Program.Run`) on synthetic packets.

Why not commit an integration now: A is proven, but the integration touches the agent's Apply
ordering, RBAC/mounts (bpffs), the Dockerfile and the e2e matrix, and it needs a full kindnet
regression plus a full Cilium kpr run with the flag; that did not fit next to the netkit and
native-Cilium analysis requested in the same task. The PoC is left uncommitted under `hack/bpf-poc/`.
