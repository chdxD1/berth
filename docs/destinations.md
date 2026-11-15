# Destination selection per egress

By default an `EgressNAT` NATs every packet of a selected pod, except those to
`excludedCIDRs` and node IPs. Three spec fields restrict that per egress and make
overlapping egresses deterministic.

| field | default (in the stored object) | meaning |
|---|---|---|
| `destinations` | `["0.0.0.0/0", "::/0"]` | CIDRs (IPv4 and IPv6 mixed) this egress applies to. Only prefixes of a family for which the egress has an egress IP are used. At least one entry. |
| `bypassCIDRs` | `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fc00::/7, fe80::/10` | CIDRs routed normally (no NAT by this egress) unless a more specific `destinations` entry of the same egress covers them. An explicit `[]` disables the fallback. |
| `excludedCIDRs` | none (+ every node InternalIP, added by the agent) | Hard exclusion. Always wins. Use it for pod and service CIDRs. |

## Resolution

For a packet from pod P to destination D:

1. D is in a hard exclusion (`excludedCIDRs`, node IPs): no NAT.
2. For each EgressNAT selecting P that has an egress IP of D's family, take the
   longest-prefix match of D over that egress's `destinations` and `bypassCIDRs`.
   - The longest match is a destination: the egress is a candidate with that
     prefix length.
   - The longest match is a bypass entry, or nothing matches: this egress does
     not apply to D.
   - The same prefix in both lists: the destination wins.
3. Among the candidates the longest matched destination prefix wins. A tie goes
   to the lexicographically smallest EgressNAT name.
4. No candidate: no NAT by berth. The packet follows the CNI's normal
   behaviour (typically masquerade to the node IP).

The winning egress has to be able to NAT on this node (an active port block).
If it is not, its `onUnavailable` decides ([leak-protection.md](leak-protection.md)):
`Drop` (default) drops new flows to D on the node, `Hold` queues them until a
block is applied, `Allow` lets D fall through to "no NAT by berth". In no
case does D fall back to a less specific egress, so traffic never leaves with
the address of an egress that the more specific rule excluded it from.

## Examples

**Coil-style: everything public, private ranges only when asked.**

```yaml
spec:
  egressIPs: [203.0.113.10, 2001:db8::10]
  # destinations and bypassCIDRs omitted: defaults
```
D = `93.184.216.34`: matches `0.0.0.0/0`, NATed. D = `10.1.0.5`: the longest match
is the bypass entry `10.0.0.0/8`, routed normally. Adding `10.1.0.0/24` to
`destinations` makes D = `10.1.0.5` NATed (the /24 beats the /8), while
`10.2.0.5` is still bypassed.

**Everything, including private space.** `bypassCIDRs: []` (explicit empty list;
`kubectl apply` and the typed Go client both keep it). Needed when the external
network itself uses private addresses, as the kind docker subnets in the e2e suite do.

**Per-destination egress IPs.** Egress `a` has `destinations: [192.0.2.0/24]`,
egress `b` has `destinations: [198.51.100.0/24]`, and both select the same pod:
traffic to 192.0.2.x leaves with a's address and ports from a's blocks, traffic
to 198.51.100.x with b's, everything else is not NATed by berth.

**Longest prefix and ties.** `a: [192.0.2.0/24]`, `b: [192.0.2.7/32]`: D = 192.0.2.7
uses b, the rest of the /24 uses a. If both list exactly `192.0.2.0/24`, the
smaller name (`a`) wins for pods selected by both, and both objects get the
`DestinationOverlap` condition.

## Validation and conditions

- CIDR syntax is checked by the CRD schema (`isCIDR`) and again by the controller.
  Host bits are **normalized**, not rejected: `10.1.2.3/24` means `10.1.2.0/24`,
  the same as for `excludedCIDRs`. IPv4-mapped IPv6 prefixes (`::ffff:0:0/96`
  range) and zones are rejected. An invalid entry sets `Valid=False` with a
  message naming it, and agents ignore the egress until it is fixed (its blocks
  are kept).
- Family warnings do not make the object invalid. They are appended to the `Valid=True`
  message (and raised as a `SpecWarning` event): destinations of a family
  without an egress IP are ignored, and an egress none of whose destinations is
  usable never NATs.
- `DestinationOverlap` (status condition, `True`, informational): another
  EgressNAT lists an identical destination prefix of the same family (both
  having an egress IP of that family). The message names the prefixes and the
  other egresses. The selectors are not compared (the controller cannot know
  which pods overlap cheaply), so it also appears for egresses that select
  different pods. It never blocks anything, and disappears when the overlap does.
  Default `destinations` is `0.0.0.0/0` and `::/0`, so two egresses that keep
  the default overlap.
- The Go type of `bypassCIDRs` has no `omitempty`, so an empty list is sent as
  `[]` and the CRD default only applies to an absent field. (`destinations`
  cannot be empty: `minItems: 1`.) Verified against the API server by the e2e
  step "Go client round trip".

## Rendering

Resolution happens in the agent at render time. Local pod IPs are grouped by
the exact set of egresses selecting them (per family). For each group the
renderer flattens all prefixes into sorted, non-overlapping ranges
(`FlattenDestinations` in `internal/dataplane/destmap.go`, a pure function with
a naive per-address oracle in its property tests, IPv4 and IPv6) with the winning
egress as the verdict, and emits one interval verdict map plus one rule:

```
map g0_v4_dst {
	type ipv4_addr : verdict
	flags interval
	elements = { 0.0.0.0-9.255.255.255 : jump e0_v4, 11.0.0.0-169.253.255.255 : jump e0_v4, ... }
}
...
chain postrouting {
	type nat hook postrouting priority srcnat - 10; policy accept;
	ip saddr @g0_v4_pods ip daddr vmap @g0_v4_dst
	ip6 saddr @g0_v6_pods ip6 daddr vmap @g0_v6_dst
}
```
A second interval map per group (`gN_vF_guard`, used by the `guard` chain at
the forward hook) holds the ranges won by `Drop`/`Hold` egresses, active or
not, and jumps to the egress' guard chain (see leak-protection.md).
Each `jump` of the `_dst` map goes to the egress's SNAT chain (`meta l4proto { tcp, udp, sctp, icmp } snat ip to EIP:range`, or a
numgen vmap over per-block chains when several blocks are active). A destination
without an element is not NATed. Hard exclusions are subtracted while flattening,
so the old `daddr != @nonat` sets are gone. The union of the hard exclusions of
all egresses in a group applies to the whole group.

The same constructs work for IPv6 (checked with nft 1.0.6 and 1.1.6 when the
agent still loaded the table with `nft -f`; the agent now programs the same
expressions over netlink, see NOTES.md "Addendum: nftables over netlink"):
`type ipv6_addr : verdict` with `flags interval` and range keys
`a-b : jump chain`. Only the single-statement `snat to numgen map` form is broken
for IPv6 (NOTES.md); this design does not use it.

## Changing a spec

Edits to `destinations`, `bypassCIDRs` and `excludedCIDRs` are picked up by every
agent through its EgressNAT watch and re-render the table (updated in place in one
transaction, skipped if the live table already equals the rendered one). Flows that are
translated to the egress IP but that the new rules would no longer send through it (the destination
was removed, became excluded or bypassed, moved to another egress, or the pod is no longer selected)
are deleted from conntrack right after the table update, so they end instead of using the egress
indefinitely. Their next packet is handled like a new connection to that destination. Flows the
new rules still cover are not touched. The deletions are counted in
`berth_conntrack_flushes_total{reason="stale"}`. No PortBlock is created, deleted or changed:
they depend on the egress IPs, the port range and the block size, not on destinations.
