# Leak protection

Goal: traffic of a selected pod to a destination of its egress never leaves
the node un-NATed, whether masqueraded by the CNI to the node IP or with the
pod IP. Two mechanisms work together:

1. **`spec.onUnavailable`** (`Drop` default, `Hold`, `Allow`): what the node does
   while the winning egress for a destination has no active port block on
   this node (see [destinations.md](destinations.md) for "winning").
2. **The CNI chain plugin** ([cni-chaining.md](cni-chaining.md)): a selected
   pod starts only after its address is in the egress' nft sets, so its first
   packet already meets the SNAT rule or the guard.

Measured behaviour per CNI: [compatibility.md](compatibility.md#leak-protection-group-leak).

## Guarantees per mode

| CNI chain | onUnavailable | first packets of a new pod | while no block can be had (exhausted, API down) |
|---|---|---|---|
| on | Drop | NATed (the block is claimed during CNI ADD) or dropped | dropped, counted |
| on | Hold | NATed, or held until a block is applied, then NATed | held up to `--hold-timeout` (2 s), then dropped |
| on | Allow | NATed, or CNI masquerade (node IP) if no block | CNI masquerade (legacy) |
| off | Drop | **not guaranteed**: the pod can send before the agent knows its address (pod status, watch, sync); those packets take the CNI's path | dropped once the address is known |
| off | Allow | as before this feature | CNI masquerade |

"Guaranteed" assumes the plugin really runs for the pod: see the auto-mode gap
and the residual gaps below.

Measured in the e2e group `leak` on kindnet, Calico and Cilium (kube-proxy
and `kpr-legacy`), 13 flood pods per mode (TCP, UDP, SCTP, ICMP over v4 and
v6, world records every packet's source):

- chain on + Drop / Hold: 0 packets left un-NATed.
- chain off + Drop: 125-328 packets per round leaked, each at most 0.82-1.03 s
  after a pod start.
- chain off + Allow (control): leaks during the whole flood.
- Exhaustion with Drop: nothing reached world, and the drop counters rose.
- Exhaustion with Hold: nothing reached world, packets timed out after 2 s,
  and after the range was widened the held packets were released with the
  EIP 0.21-0.28 s after the patch.

Details: [compatibility.md](compatibility.md#leak-protection-group-leak).

## The guard

The agent renders a filter chain `guard` at the `forward` hook (priority
`filter + 10`), in the same table as the SNAT chain:

```
chain guard {
	type filter hook forward priority filter + 10; policy accept;
	ip saddr @g0_v4_pods ip daddr vmap @g0_v4_guard      # per pod group, like the SNAT map
}
chain u1_v4 {                                             # egress "beta", IPv4, no active block, Hold
	meta l4proto != { tcp, udp, sctp, icmp } counter name "drop_v4_beta" drop
	ct state { invalid, untracked } counter name "drop_v4_beta" drop
	ct state new counter name "hold_v4_beta" queue num 4600
}
```

Why it is placed there:

- **forward, before NAT.** Pod-to-external traffic is routed through the node
  with all three CNIs (kindnet ptp, Calico, Cilium with legacy host routing),
  and that includes pods on the gateway node. A filter chain there sees every
  packet, unlike a nat chain, which only sees the first packet of a flow.
  Queueing must also happen before nat postrouting: a reinjected packet
  continues with the next hook, and the nat hook then installs the SNAT
  binding with the rule present at that moment. A packet queued from inside a
  nat chain would bypass the remaining NAT logic.
- **Only what the SNAT map would NAT.** The guard map holds exactly the
  destination ranges that the egress wins (hard exclusions, bypass, other
  egresses and longest prefix already resolved, see
  [destinations.md](destinations.md)). So excluded, bypassed and in-cluster
  traffic (pod and service CIDRs, node IPs) never hits it, and unselected pods
  are not in any set.
- **Only new flows** are dropped or held while there is no block (`ct state
  new`). Established flows, including those already NATed through a draining
  block, are untouched. A dropped first packet leaves no conntrack entry, so
  every retry is new again.
- **What can never be SNATed is dropped**, even with an active block:
  conntrack state `invalid` or `untracked`, which would leave with the pod IP,
  and protocols other than tcp/udp/sctp/icmp, which the CNI would masquerade.
  This applies to `Drop` and `Hold` egresses only. `Allow` keeps the legacy
  behaviour exactly: no guard at all.
- Counters `drop_v<f>_<egress>` and `hold_v<f>_<egress>` exist per
  egress/family. The agent exports their increase as
  `berth_guard_packets_total{egress,family,action}` and logs it. It also
  raises a `LeakGuardDrop` Warning event on the EgressNAT, at most once a
  minute per egress/family. `PortsExhausted` is now also limited to once a
  minute per egress/family. Emitted on every sync (5 s), it used up
  client-go's per-object event burst (25) and the spam filter then silently
  dropped the `LeakGuardDrop` event (seen once in the e2e suite, Cilium
  `kpr-legacy`).

## Hold

`ct state new ... queue num 4600` without `bypass`: if no agent listens, the
kernel drops. The agent's listener (pure Go, `github.com/florianl/go-nfqueue/v2`,
no cgo) does the following:

1. It resolves each packet against the applied state.
2. If the egress has an active block (the packet raced the Apply), it accepts
   at once. If the egress is no longer ours, or its policy is Allow, it
   accepts. If the policy changed to Drop, it drops.
3. Otherwise it holds the packet and triggers a sync, rate limited to one per
   200 ms. The sync claims a block (as for any pod without one) and applies
   the SNAT rule.
4. After every successful Apply, every held packet is re-evaluated. Accepted
   packets continue with nat postrouting and get SNATed by the fresh rule.
5. Packets held longer than `--hold-timeout` (default 2 s) are dropped. At most
   `--hold-max` (1024) are held (kernel queue length and agent bound); more
   are dropped.

Outcomes are counted in `berth_hold_packets_total{result=released|passed|dropped|timeout|overflow}`,
and the time to release in `berth_hold_release_seconds`.

**Hook unregistration drops held packets.** On kernel 7.0, every netfilter
hook unregistration in a network namespace makes the kernel drop all packets
held in any nfqueue of that namespace (`nfqnl_nf_hook_drop`). Verified with a
netns experiment: 8 held packets (UDP, TCP, SCTP, ICMP over v4 and v6). After
an atomic table replace (`delete table` + definition) all 8 verdicts failed
with ENOENT and none reached the destination. After deleting an unrelated
table's base chain, same result. After an in-place update, all 8 left SNATed
with the new rule. Consequences:

- The agent updates its table **in place** in one netlink transaction: it
  reads the live table back, compares it structurally with the rendered one
  and only flushes and refills the sets and chains that differ, adds what is
  new and deletes what is no longer rendered. The base chains (`tunnel_watch`,
  `guard`, `postrouting`, `steer`, `pmtu`) are rendered whenever the table exists and
  are never deleted, so an update never unregisters a hook. Counters and the
  table handle survive every update. The atomic replace (delete table +
  definition) is only a fallback if the in-place transaction fails.
- Other components that delete base chains in the node's netns (rare:
  iptables-nft and kube-proxy keep their base chains) make the held packets
  of that moment drop. That fails closed, and TCP/SCTP retransmit.
- `TestHoldNetnsIntegration` (`internal/agent`, root, netns) runs the real
  dataplane and listener: held UDP, TCP, SCTP and ICMP over v4 and v6 must
  leave with the egress IP after the block is applied, and with no block
  must be dropped after the timeout.

## Earlier claiming

A block is claimed as soon as a selected pod is bound to the node
(`spec.nodeName` set, not terminal), for every family of the egress while the
pod has no address yet. Before, the agent waited until the pod was Running
with an IP. An address in the pod status is used in any non-terminal phase,
including Pending. Addresses reported by the CNI plugin are used before the
status has them. A claim failure (API error) no longer stops the sync: the
pod is applied without a block, i.e. under its guard, and the claim is
retried.

## Conntrack hygiene

- **New address of a young pod** (created less than 2 minutes ago): the agent
  deletes conntrack entries of that address whose destination one of its
  `Drop`/`Hold` egresses wins but whose reply goes to none of our egress IPs.
  These are flows that left un-NATed before the pod's rules existed (chain
  off). Their next packet is NATed or guarded. A flow with a fixed source port
  therefore stops leaking once the agent knows the pod. Flows of pods that
  were selected later (label change) are not touched.
- **Address gone** (CNI DEL, pod deleted): entries of that address with a
  reply to one of our egress IPs are deleted, so a later pod with the same
  address does not inherit them.

## Residual gaps

- **Chain absent or bypassed** (chain off, pods created in the auto-mode gap,
  a runtime that does not use the conflist): the first packets of a new pod
  can leave via the CNI until the agent learns the address from the pod status
  (measured: see compatibility.md). Nothing cheap can close this without
  touching unrelated pods. A guard on the pod CIDR without the pod's address
  would have to drop traffic of *all* new pods on the node, selected or not,
  until the agent has classified them. That is the plugin's job, done per pod.
  The conntrack hygiene above limits such a leak to the packets sent before
  the agent knew the address.
- **Pod selected later** (labels changed, EgressNAT created afterwards):
  established flows keep the NAT they had (CNI masquerade). New flows are
  NATed or guarded within one agent sync.
- **eBPF datapaths** that bypass netfilter (Cilium eBPF host routing, Calico
  eBPF) bypass the guard as well; they are unsupported anyway
  (compatibility.md).
- A CNI that `notrack`s pod traffic: such packets are dropped by the guard for
  `Drop`/`Hold` egresses (untracked can never be SNATed).

## Operational impact

- **Agent down blocks pod starts on its node** (`failurePolicy: Fail`, the
  default): every pod with pod networking, selected or not, waits until the
  agent answers. Kubelet retries the sandbox creation. Existing pods keep
  working. Use `Ignore` to trade protection for availability.
- `Drop` (the default) means a node that cannot get a block (range exhausted,
  API server unreachable at claim time) drops the selected pods' new external
  flows instead of masquerading them. Watch `PortsExhausted` and
  `LeakGuardDrop` events and `berth_guard_packets_total`.
- `Hold` adds at most `--hold-timeout` latency to the first packets of flows
  that arrive before their block. It needs the agent's nfqueue listener
  (queue `--hold-queue-num`, default 4600; pick another number if something
  else on the node uses 4600).
- `Allow` restores the previous behaviour.

## Agent flags

| flag | default | |
|---|---|---|
| `--hold-queue-num` | 4600 | nfqueue number (0: no listener, held packets are dropped) |
| `--hold-timeout` | 2s | held packets not released in time are dropped |
| `--hold-max` | 1024 | queue length / max held packets |
