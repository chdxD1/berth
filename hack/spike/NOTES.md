# Egress-NAT data-path spike: notes

> **The return path described in the first part is no longer what the agent programs.** The spike
> (`spike.sh`, kept as it was) forwarded return traffic IPv6-in-IPv6 to an SRv6 SID and
> decapsulated it with `End.DT46` into a VRF. The agent now uses a VXLAN tunnel between node
> addresses instead: see [Addendum: VXLAN return tunnel](#addendum-vxlan-return-tunnel) and
> [docs/transport.md](../../docs/transport.md). Everything else here (NAT rules, port blocks, ICMP
> ids, attracting the egress IP, steering marks, ICMP errors, the netlink and nftables addenda) still
> applies; where the text below says SID, `sid_rx`, `berth-vrf`, `ip6tnl` or `seg6`, it describes
> the spike.

Environment: Ubuntu 26.04 host, kernel 7.0.0-30-generic, kind v0.30.0 (node image Debian 12,
k8s v1.34.0, nft 1.0.6, iptables 1.8.9 nf_tables backend), kindnet + kube-proxy (iptables mode),
`ipFamily: dual`. Host nft is 1.1.6.

Files:
- `kind-config.yaml`: 1 control-plane and 2 workers, dual-stack.
- `image/Dockerfile`: alpine with socat (built with SCTP), ncat, iputils, tcpdump, iproute2. Used for the world container and the client pods.
- `spike.sh [all|dataplane|checks]`: creates whatever is missing, applies the dataplane, then runs the 16 checks plus 8 extras. `GW_MODE=ip6tnl|seg6|seg6red`.
- `teardown.sh [all|dataplane]`.
- `.kubeconfig` (gitignored) is written by `spike.sh`. Use it with `kubectl --kubeconfig hack/spike/.kubeconfig`.

## Result

`./spike.sh` gives **16/16 PASS** in the default `GW_MODE=ip6tnl`. All 16 also pass with
`GW_MODE=seg6` and `GW_MODE=seg6red`, but only with a kube-proxy workaround, and those modes fail
the IPv4 bulk extra (see the gateway section).

What each check does: a client pod on `berth-worker` or `berth-worker2` talks to the world
container (172.18.250.10 / fc00:f853:ccd:e793::250:10) over TCP, UDP or SCTP, v4 or v6, using
socat. The world-side socat server replies with `$SOCAT_PEERADDR $SOCAT_PEERPORT`, which is the
source it saw. For ICMP, the check runs `ping` and a tcpdump on world records the src address and
echo id. A check passes only when all of these hold:
1. The pod got the reply.
2. The source world saw is the EIP.
3. The port or echo id is inside that worker's block(s).
4. The worker's `sid_rx` nft counter (packets with `ip6 daddr <its SID>`) increased during the check.
   This shows the reply came back SRv6-encapsulated from the gateway. tcpdump on the worker's eth0
   shows the outer packet: `fc00:..::4 (gateway) > fd5e:6e61:74:1::1: IP 172.18.250.10 > 172.18.200.1 ...`.

Other evidence:
- World's neighbour entries for both EIPs point at the gateway's MAC.
- Negative control: I deleted worker2's block from the gateway maps, and all 8 worker2 checks FAILed with `sid_rx` unchanged. So no other return path exists.

Sample output (ip6tnl mode, worker1 owns 1024-1535 and 4096-4607):
```
PASS  berth-worker   v4 tcp   world saw 172.18.200.1 port/id 1087   SRv6 rx pkts +5
PASS  berth-worker   v4 udp   world saw 172.18.200.1 port/id 4398   SRv6 rx pkts +1
PASS  berth-worker   v4 sctp  world saw 172.18.200.1 port/id 1260   SRv6 rx pkts +6
PASS  berth-worker   v4 icmp  world saw 172.18.200.1 port/id 4529   SRv6 rx pkts +1
PASS  berth-worker   v6 tcp   world saw fc00:f853:ccd:e793::c8:1 port/id 1381   SRv6 rx pkts +5
...
PASS  berth-worker2  v6 icmp  world saw fc00:f853:ccd:e793::c8:1 port/id 1947   SRv6 rx pkts +1
EXTRA PASS berth-worker v4 icmp-error: port-unreachable steered back (ECONNREFUSED in pod)
EXTRA PASS berth-worker v4 bulk: 300000 bytes
...
RESULT: 16 PASS / 0 FAIL
```
Extras, not part of the 16, per worker and family:
- **icmp-error**: UDP to a closed port on world. The ICMP port-unreachable has to be steered by the port quoted inside it and come back to the pod as ECONNREFUSED.
- **bulk**: a 300 kB TCP download, so full-size segments go through the encapsulation and PMTUD.

| GW_MODE | 16 checks | icmp-error | bulk v4 | bulk v6 |
|---|---|---|---|---|
| ip6tnl (default) | 16/16 | 4/4 | PASS (world learns PMTU 1460) | PASS |
| seg6red (+ip6tables hole) | 16/16 | 4/4 | **FAIL, 0 bytes (black hole)** | PASS (PMTU 1460) |
| seg6 (+ip6tables hole) | 16/16 | 4/4 | **FAIL, 0 bytes (black hole)** | PASS (PMTU 1436) |

## Addressing used

| | value |
|---|---|
| docker `kind` net | 172.18.0.0/16, fc00:f853:ccd:e793::/64 (nodes got .2/.3/.4 in a **non-deterministic** order: here control-plane = .4) |
| EIP | 172.18.200.1, fc00:f853:ccd:e793::c8:1 (unused addresses of that subnet) |
| world | 172.18.250.10, fc00:f853:ccd:e793::250:10 (fixed with `--ip/--ip6`) |
| pod / svc CIDRs | 10.244.0.0/16, fd00:10:244::/56 / 10.96.0.0/16, fd00:10:96::/112 |
| SIDs | fd5e:6e61:74:**i**::1/128 (i = 1 worker, 2 worker2). Not a local address on any node |
| fwmark / table | node i → mark 0x100+i, table 100+i (0x101/101, 0x102/102) |
| VRF on source nodes | `berth-vrf`, table 4600 |

## Final commands per role

### Source node (`berth-worker`, i=1, blocks 1024-1535 + 4096-4607)

```sh
# sysctls (all per-netns)
sysctl -w net.vrf.strict_mode=1                       # End.DT4/DT46 vrftable refuses to work without it
sysctl -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1   # set defensively, see "unknowns"

# decap: End.DT46 into a VRF, then leak back to the main table
ip link add berth-vrf type vrf table 4600 && ip link set berth-vrf up
ip -4 addr add 127.0.0.1/8 dev berth-vrf            # needed for IPv4 rp_filter, see gotchas
sysctl -w net.ipv4.conf.berth-vrf.rp_filter=2
ip -6 route add fd5e:6e61:74:1::1/128 encap seg6local action End.DT46 vrftable 4600 dev berth-vrf
ip -4 rule add pref 900 iif berth-vrf lookup main   # before the l3mdev rule (pref 1000)
ip -6 rule add pref 900 iif berth-vrf lookup main
```
```
table inet berth {
  set egress_pods4 { type ipv4_addr; elements = { 10.244.1.2 } }
  set egress_pods6 { type ipv6_addr; elements = { fd00:10:244:1::2 } }
  set no_nat4 { type ipv4_addr; flags interval; elements = { 10.244.0.0/16, 10.96.0.0/16, 172.18.0.2, 172.18.0.3, 172.18.0.4 } }
  set no_nat6 { type ipv6_addr; flags interval; elements = { fd00:10:244::/56, fd00:10:96::/112, fc00:f853:ccd:e793::2, fc00:f853:ccd:e793::3, fc00:f853:ccd:e793::4 } }
  chain blk0_4 { meta l4proto { tcp, udp, sctp, icmp }   snat ip  to 172.18.200.1:1024-1535 }
  chain blk1_4 { meta l4proto { tcp, udp, sctp, icmp }   snat ip  to 172.18.200.1:4096-4607 }
  chain blk0_6 { meta l4proto { tcp, udp, sctp, icmpv6 } snat ip6 to [fc00:f853:ccd:e793::c8:1]:1024-1535 }
  chain blk1_6 { meta l4proto { tcp, udp, sctp, icmpv6 } snat ip6 to [fc00:f853:ccd:e793::c8:1]:4096-4607 }
  chain egress {
    type nat hook postrouting priority srcnat - 10; policy accept;     # -> runs before kindnet/kube-proxy MASQUERADE
    ip  saddr @egress_pods4 ip  daddr != @no_nat4 meta l4proto { tcp, udp, sctp, icmp }   numgen inc mod 2 vmap { 0 : jump blk0_4, 1 : jump blk1_4 }
    ip6 saddr @egress_pods6 ip6 daddr != @no_nat6 meta l4proto { tcp, udp, sctp, icmpv6 } numgen inc mod 2 vmap { 0 : jump blk0_6, 1 : jump blk1_6 }
  }
}
```
A node with a single block gets the snat statement inline, for example
`... meta l4proto { tcp, udp, sctp, icmp } snat ip to 172.18.200.1:1536-2047`.
The `rx_debug` chain / `sid_rx` counter in spike.sh only provides observability.

### Gateway (`berth-control-plane`)

```sh
# attract the EIP on the L2 without owning it
ip link add berth-eip type dummy && ip link set berth-eip up
ip -4 route add 172.18.200.1/32 dev berth-eip                # REQUIRED for proxy ARP (route must leave via another dev)
ip -6 route add fc00:f853:ccd:e793::c8:1/128 dev berth-eip    # not needed for proxy NDP; sinks unsteered packets
ip -4 neigh add proxy 172.18.200.1 dev eth0
sysctl -w net.ipv6.conf.eth0.proxy_ndp=1
ip -6 neigh add proxy fc00:f853:ccd:e793::c8:1 dev eth0
sysctl -w net.ipv4.neigh.eth0.proxy_delay=0 net.ipv6.neigh.eth0.proxy_delay=0   # optional (default random 0-0.8s delay for proxied answers)
sysctl -w net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0 # precaution, not shown to be needed

# encap device: collect_md ip6tnl, IPv4-in-IPv6 and IPv6-in-IPv6
ip link add berth-tnl type ip6tnl mode any external
ip link set berth-tnl mtu 1460 up

# per source node i (SID_i, node IPv6 NH_i)
ip -6 route add fd5e:6e61:74:1::1/128 via fc00:f853:ccd:e793::2 dev eth0
ip -4 route add default encap ip6 dst fd5e:6e61:74:1::1 hoplimit 64 dev berth-tnl table 101
ip -6 route add default encap ip6 dst fd5e:6e61:74:1::1 hoplimit 64 dev berth-tnl table 101
ip -4 rule add pref 100 fwmark 0x101 lookup 101
ip -6 rule add pref 100 fwmark 0x101 lookup 101
# (same with ::2 / fd5e:6e61:74:2::1 / 0x102 / 102 for worker2)
```
```
table inet berth {
  map blk_l4   { typeof th dport : meta mark; flags interval; elements = { 1024-1535 : 0x101, 4096-4607 : 0x101, 1536-2047 : 0x102 } }
  map blk_echo { typeof icmp id  : meta mark; flags interval; elements = { 1024-1535 : 0x101, 4096-4607 : 0x101, 1536-2047 : 0x102 } }
  chain steer {
    type filter hook prerouting priority raw; policy accept;           # before conntrack (-200)
    ip  daddr 172.18.200.1 meta l4proto { tcp, udp, sctp } meta mark set th dport map @blk_l4
    ip  daddr 172.18.200.1 icmp type echo-reply           meta mark set icmp id map @blk_echo
    ip6 daddr fc00:f853:ccd:e793::c8:1 meta l4proto { tcp, udp, sctp } meta mark set th dport map @blk_l4
    ip6 daddr fc00:f853:ccd:e793::c8:1 icmpv6 type echo-reply         meta mark set icmpv6 id map @blk_echo
    jump steer_icmp_err
    ip  daddr 172.18.200.1 notrack
    ip6 daddr fc00:f853:ccd:e793::c8:1 notrack
  }
  chain steer_icmp_err { ... see "ICMP errors" below ... }
}
```
On the wire this is IPv6 (src = gateway eth0, dst = SID, next-header 4 or 41, no SRH, no
dest-opt/encap-limit header). That is exactly the SRv6 H.Encaps.Red form with one SID, so
End.DT46 on the node accepts it.

## Answers to the unknowns

### 1. ICMP echo id restricted to the block (VERIFIED)
`meta l4proto icmp snat ip to EIP:1024-1535` and `meta l4proto icmpv6 snat ip6 to [EIP6]:1024-1535`
are accepted by nft 1.0.6 and applied by the kernel. NAT treats the echo id as the "port".
World observed ids such as 1151, 1279, 4529 (worker1) and 1701, 2040 (worker2), always inside the
right block. The ICMP rule can share one rule with tcp/udp/sctp:
`meta l4proto { tcp, udp, sctp, icmp } snat ip to EIP:lo-hi`. The `meta l4proto` match is what makes
nft accept a port range. No iptables fallback was needed.

### 2. Multi-block egress (VERIFIED for both families, with a caveat)
- **Works (v4 and v6):** `numgen inc mod N vmap { 0 : jump blk0, 1 : jump blk1 }`, where each block
  chain holds one `snat ... to EIP:range` rule, as shown above. Verified: worker1 flows landed in
  both 1024-1535 and 4096-4607.
- **Works for v4 only:** `snat ip to numgen inc mod 2 map { 0 : 172.18.200.1 . 1024-1535, 1 : 172.18.200.1 . 4096-4607 }`.
- **Fails for v6:** the same form with an IPv6 address is rejected with `Could not process rule: No data available`,
  in both nft 1.0.6 (node) and 1.1.6 (host). `nft --debug=netlink` shows that userspace emits
  `nat snat ip6 addr_min reg 1 addr_max reg 3 proto_min reg 2 proto_max reg 4`. Those are 16-byte register indices
  that don't match the 40-byte concatenated data layout. The kernel's register-initialisation
  tracking rejects the load of an unwritten register (ENODATA). This is a userspace bug, so avoid
  this form.
- **When a block runs out (VERIFIED with tiny blocks):** the kernel does not fall back to the other block.
  - Two 2-port blocks: 4 concurrent UDP flows got 1024, 4096, 1025, 4097. Flows 5-8 were dropped (`conntrack -S` showed insert_failed/drop).
  - Blocks of 1 and 4 ports with numgen alternating: flows 1,2,3,4,5,6 got 1024, 4096, *drop*, 4097, *drop*, 4098. Flows sent to the full block are dropped while the other block still has free ports.
  - The controller should prefer contiguous allocations, or weight the numgen distribution by block size. Exhaustion is per (dst ip, dst port, proto) tuple, as usual for NAT.

### 3. Attracting the EIP on the gateway without owning it (VERIFIED)
- **IPv4:** `ip neigh add proxy EIP dev eth0` works **only together with** `ip route add EIP/32 dev <dummy>`.
  Without that route world's ARP stays INCOMPLETE. The kernel answers a proxy entry only when the
  route to the target leaves through a device other than the one the request came in on. No
  `proxy_arp` sysctl is needed. Forwarding must be on, which it is in kind.
- **IPv6:** `proxy_ndp=1` plus `ip -6 neigh add proxy EIP6 dev eth0` works **without** any route.
  I kept the dummy route anyway as a sink for unsteered packets.
- World's neighbour table showed both EIPs pointing at the gateway's MAC. The EIP is never a local
  address, so packets go through policy routing, not to INPUT.
- Workers sending with src=EIP do not poison world's ARP cache: world's entry stayed on the gateway
  MAC throughout. By code reading, `arp_solicit` uses the packet's source only if it is a local
  address, and the EIP isn't one on the workers, so `arp_announce` was not needed.

### 4. Return steering on the gateway (VERIFIED)
- A filter chain at priority raw sets the mark from an interval map (`th dport` covers tcp, udp and sctp, since the dst port sits at offset 2 in all three), then `notrack`.
- **ICMP echo id gotcha:** `icmp id map @m` fails if `@m` is typed `inet_service` ("datatype mismatch").
  Use `typeof icmp id : meta mark`. The same map works for `icmpv6 id`. tcp/udp/sctp need a
  separate `typeof th dport` map, so the controller fills two maps with the same intervals.
- **Mark bits:** stay clear of kube-proxy's 0x4000 (masquerade) and 0x8000. The skb mark survives encapsulation, so a 0x4000 bit would get the *outer* packet masqueraded. Cilium uses 0x0F00, which collides with 0x1xx. The controller should make mark and mask configurable.
- **seg6 lwtunnel encap (`encap seg6 mode encap|encap.red`) is broken by kube-proxy.** The inner
  route lookup redirects to `seg6_input`, which encapsulates (resetting ct) and hands the outer
  packet to `ip6_forward`. The outer packet never went through conntrack, so it is `ct state invalid` in FORWARD and
  kube-proxy's `KUBE-FORWARD -m conntrack --ctstate INVALID -j DROP` (ip6 filter) drops it.
  Verified with nft trace and that rule's counter. Not tracking the inner packet makes no
  difference. `nf_hooks_lwtunnel` doesn't help either: it only adds a POSTROUTING hook for the inner packet.
  - Workaround used in `GW_MODE=seg6*`: `ip6tables -I FORWARD 1 -m mark --mark 0x100/0xff00 -j ACCEPT`.
    Removing it makes every return drop again (verified).
  - Assumption, not tested: kube-proxy skips that DROP rule when `conntrack.tcpBeLiberal` is set.
- **seg6 lwtunnel also black-holes oversized IPv4.** With `GW_MODE=seg6/seg6red`, the IPv4 300 kB download
  got 0 bytes and world never learned a PMTU, while IPv6 worked (PMTU 1436/1460).
- **The chosen `ip6tnl ... external` + `encap ip6 dst SID hoplimit 64` avoids both problems.** The inner packet is forwarded
  normally (it is untracked, which the INVALID rule doesn't match). The tunnel transmits the outer packet as a
  locally generated packet (OUTPUT → conntrack NEW → POSTROUTING) and generates frag-needed/PTB
  towards world (world learned PMTU 1460 for both families, and bulk passes).
  - `hoplimit 64` is mandatory. A collect_md key with ttl 0 would produce hop limit 0 (code-reading assumption; I always set it).
  - The device MTU defaults to 1452 (it reserves room for an encap-limit option that external mode doesn't send). I set it to 1460.
- The seg6 outer route lookup carries the skb mark, so in seg6 modes the SID /128 route must also be in table T or it loops back into the default encap. ip6tnl mode doesn't need this (tunnel fwmark 0), but spike.sh adds it anyway.

### 5. Decap on the source node: End.DT46 vrftable + VRF (VERIFIED, chosen)
- `seg6local action End.DT46 vrftable 4600 dev berth-vrf` handles both families with one SID.
- After decap the VRF receive path runs PREROUTING with `iif berth-vrf`. nft trace showed the inner packet entering prerouting with `iif "berth-vrf"` and conntrack de-NATing it (dst 172.18.200.1 id 1500 became 10.244.1.2 id 18681) **without** `nf_hooks_lwtunnel`. That sysctl stayed 0 everywhere. It is a global static key that can't be turned off again, so it's good not to need it.
- The rule `iif berth-vrf lookup main` (pref 900, before l3mdev 1000) then routes the de-NATed packet to the pod's /32 veth route in main.
- IPv6 worked right away. IPv4 needed a fix (see gotchas: rp_filter on an address-less VRF).
- Alternatives:
  - `End.DT6 table 254` (legacy, no VRF): **fails** without nf_hooks_lwtunnel. The inner packet never hits PREROUTING (counter stayed 0), so there is no de-NAT and no reply (verified for v6).
  - End.DX4/DT4 legacy would need `nf_hooks_lwtunnel=1` for the same reason. Not tried, because that sysctl is global and irreversible.
  - A local SID plus an `ip6tnl external` decap device should also work (full PREROUTING on the tunnel device). Not tried, since DT46 was enough.
- `seg6_enabled`: the transit packets carry no SRH (ip6tnl mode) or SRH with segleft 0. I set it to 1 on all/eth0 and did not test with 0.
- No conntrack zone issues were seen. Everything is in zone 0, and the outer packet's own ct entry (proto 4/41 generic) is harmless.

### 6. Gateway that is also a source node (NOT tested, analysis)
No fundamental obstacle. Its own blocks must be excluded from both the mark maps and the notrack
rule, so that conntrack on the gateway can de-NAT the replies in PREROUTING. After de-NAT, dst is a
local pod IP and plain routing delivers it (the dummy EIP route only applies before de-NAT, and
reverse NAT happens in the conntrack/nat PREROUTING hook, before the routing decision).

Required change: `notrack` must apply only to steered packets. For example:
`... meta mark set th dport map @blk_l4` + `meta mark & 0xff00 == 0x100 notrack`, or a verdict map
whose entries for the gateway's own blocks are `accept`.

Its egress side is the same as any source node. Its own echo replies and ICMP errors follow the same logic.

### 7. Stretch: steering inbound ICMP errors (VERIFIED for port-unreachable, v4+v6)
Raw payload offsets relative to the ICMP header (`@th`) work:
```
ip  daddr EIP4 icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,64,8 0x45 @th,136,8 { 6, 17, 132 } meta mark set @th,224,16 map { <blocks> }
ip  daddr EIP4 icmp type { ... } @th,64,8 0x45 @th,136,8 1 @th,224,8 8 meta mark set @th,256,16 map { <blocks> }     # quoted echo request -> id
ip6 daddr EIP6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,112,8 { 6, 17, 132 } meta mark set @th,384,16 map { <blocks> }
ip6 daddr EIP6 icmpv6 type { ... } @th,112,8 58 @th,384,8 128 meta mark set @th,416,16 map { <blocks> }
```
- The quoted packet is EIP→world, so the quoted **source** port (or echo id) selects the node.
- The maps are anonymous because raw-payload keys are plain integers. A `typeof th dport` named map gives a type mismatch, by analogy with the icmp id case (not separately tried).
- Limitations: this assumes no IPv4 options in the quoted header (checked via `0x45`) and no IPv6 extension headers in the quote.
- Verified: without these rules, UDP to a closed port on world just timed out in the pod. With them, the pod gets ECONNREFUSED (v4 and v6), so conntrack on the node treated the error as RELATED and reverse-NATed it.
- PTB / frag-needed use the same rules but were not sent explicitly.

## Gotchas and dead ends (chronological)

1. **Docker build had no network** on the default bridge here (apk fetch "temporary error"). Fixed with `docker build --network host`.
2. kind node IPs are handed out in a non-deterministic order (control-plane got .4). Discover them; don't hardcode.
3. `docker cp` into a kind node's `/tmp` is invisible (tmpfs over it). Pipe into `nft -f -` instead.
4. kind nodes have no tcpdump. I used the host tcpdump in the node netns (`nsenter -n -t <pid> tcpdump ...`) instead of `apt-get install`. `conntrack` and `nft` are present in the node image.
5. `fwd` is a reserved word in nft (chain name `fwd` gives a syntax error).
6. nft one-liners: the closing `}` of a chain needs a newline or `;` before it.
7. A jumped-to chain that holds `snat ... :port-range` needs its own `meta l4proto {...}` match, or nft refuses the port range.
8. `icmp id map` needs a `typeof icmp id` map. See unknown 4.
9. IPv6 `snat to numgen map { k : addr . range }` is an nft userspace register bug (ENODATA). See unknown 2.
10. **seg6 input encap vs kube-proxy INVALID drop** and the IPv4 PMTU black hole. See unknown 4. This is why the default is the ip6tnl gateway.
11. **IPv4 after End.DT46 into the VRF was dropped silently.** `ip route get <pod> from <world> iif berth-vrf` returned EINVAL. `trace-cmd -p function_graph -g ip_route_input_slow` showed `__fib_validate_source` failing: a VRF device with **no IPv4 address** takes the `no_addr → last_resort → e_rpf` path whenever effective rp_filter != 0. Effective rp_filter is max(conf.all, conf.dev), and kind sets all=1. Two fixes, both verified:
    - `conf.all.rp_filter=0` plus `conf.berth-vrf.rp_filter=0`. This changes the node-wide `all` value.
    - Give the VRF an IPv4 address (`127.0.0.1/8`, the usual VRF idiom) and set `rp_filter=2` on it. Chosen, because it leaves `all` alone.
12. socat SCTP client with `echo hi | socat ...` gets no answer. On stdin EOF socat does `shutdown(SHUT_WR)`, and since SCTP has no half-close that ends the association. Keep stdin open (`(echo hi; sleep 2) | socat ...`).
13. In the seg6-mode experiments the ACCEPT hole I added by hand (`0x100/0xf00`) didn't match the script's delete pattern (`0x100/0xff00`). That briefly made "seg6 works without a hole" look true. It doesn't.
14. `/proc/sys` is read-only in an unprivileged container (world), so `ip route flush cache` fails there. To get a clean PMTU state, recreate world.
15. `set -o pipefail` + `cmd | grep -q` can falsely fail (SIGPIPE to cmd). The script uses `grep >/dev/null`.

## Kernel / sysctl prerequisites
- Modules (host): `vrf`, `ip6_tunnel` (gateway encap device), `sctp`, `nft_nat`/`nf_nat`. SCTP conntrack is built in (`CONFIG_NF_CT_PROTO_SCTP=y`). `CONFIG_IPV6_SEG6_LWTUNNEL=y`. The vrf and ip6_tunnel modules were already loaded; nothing extra was modprobed.
- Source node:
  - `net.vrf.strict_mode=1`. This is per-netns, and it means no two VRFs may share a table, which could clash with other VRF users.
  - `net.ipv6.conf.{all,eth0}.seg6_enabled=1` (set defensively).
  - `net.ipv4.conf.berth-vrf.rp_filter=2` plus an IPv4 address on the VRF.
  - Forwarding on (kind default).
- Gateway:
  - `net.ipv6.conf.eth0.proxy_ndp=1`.
  - Forwarding on (proxy ARP and NDP both require it).
  - Optional: `proxy_delay=0`, `send_redirects=0`.
- **Not** needed: `net.netfilter.nf_hooks_lwtunnel` (stayed 0), `proxy_arp`, `arp_announce`, changes to `conf.all.rp_filter`.

## What the controller must do differently from this manual setup
- **Discover everything dynamically:**
  - Node InternalIPs (both families) feed the no-NAT set and the gateway's SID next hops.
  - Selected pod IPs per node: update the set as pods come and go, and flush conntrack for removed pods or reassigned blocks.
  - Pod and service CIDRs.
- **Exclusions:** world/external destinations can share the node subnet, so exclude only cluster CIDRs and node IPs, never the whole node subnet. Protocols other than tcp/udp/sctp/icmp fall through to kindnet's MASQUERADE (node IP). Decide whether that is wanted or whether those should be dropped.
- **Gateway encap:** use the **ip6tnl external** device (or write an explicit FORWARD exception and accept the IPv4 PMTU black hole if SRH/seg6 is required).
- **SID routes:** program the gateway's route to each node SID (`SID/128 via nodeIPv6`). In a real fabric this would be advertised. The source node must **not** own its SID as a local address (seg6local route only).
- **Notrack scope:** notrack only steered packets if the gateway can also be a source (see unknown 6). As written, everything to the EIP is notracked and unmatched packets sink into the dummy.
- **Marks and tables:** make mark, mask, table numbers, rule prefs (100 on the gateway, 900 on nodes) and the VRF table configurable, and check them against the CNI (kube-proxy 0x4000/0x8000, Cilium 0x0F00).
- **Multi-block:** use one chain per block plus a numgen vmap. Expect drops when the chosen block is exhausted (no fallback), and prefer contiguous blocks.
- **Hardcoded pieces:** the spike hardcodes the VRF address `127.0.0.1/8` and the `rp_filter=2` workaround. Keep both in the agent.
- **Undocumented failure modes:** watch kube-proxy's `KUBE-FORWARD` INVALID drop (any design where a forwarded packet skips conntrack hits it), and the `nf_hooks_lwtunnel` global static key (don't enable it).
- **Real networks:** the source node emits packets with src=EIP, a non-local address. Clouds with source/destination checks, or anti-spoofing on the L2, will drop them. The docker bridge doesn't.
- **MTU:** encapsulation costs 40 bytes (64 with SRH). PMTUD works in ip6tnl mode. Consider MSS clamping on source nodes for paths where ICMP is filtered.
- **Unverified:** I did not test gateway-as-source, explicit PTB/frag-needed steering, `seg6_enabled=0`, or behaviour with kube-proxy in nftables mode or with other CNIs.

## Addendum: per-egress destination selection (interval verdict maps)
Verified for both families against nft 1.0.6 (agent image / kind node) and 1.1.6 (host), kernel 7.0:
```
map g0_v6_dst { type ipv6_addr : verdict; flags interval
  elements = { ::-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff : jump e0_v6, fc00:f853:ccd:e793::250:10 : jump e1_v6, ... } }
ip6 saddr @g0_v6_pods ip6 daddr vmap @g0_v6_dst
```
- Ranges `a-b : jump chain` (any alignment, including `0.0.0.0-...` / `...-ffff:ffff:...`) load and look up correctly (`nft get element` hits inside a range, misses in a gap = no NAT).
- No v6 problem here: the broken form is only `snat to numgen map { k : addr . range }`.
- Each `jump` target is an ordinary SNAT chain (`meta l4proto {...} snat ... to EIP:range`, or a numgen vmap over block chains).
- One-line chains `chain x { ... }` are a syntax error (see gotcha 6); the renderer writes chains on separate lines.
- Test-harness gotcha: a world with several addresses breaks SCTP (multi-homed association, replies may come from another address) and wildcard UDP6 replies (source selection). Bind SCTP listeners per address and mark secondary IPv6 addresses deprecated (`preferred_lft 0`).

## Addendum: netlink instead of `ip`, `conntrack` and `sysctl`
The agent no longer executes `ip` or `conntrack`. (At this step the only binary it still ran
was `nft`; see "Addendum: nftables over netlink" below: it now runs none.) Verified on kernel 7.0 (root tests in
`internal/dataplane`, run in a scratch netns, plus the kind e2e suite, see docs/compatibility.md).

**rtnetlink** (`internal/dataplane/netlink_linux.go`, `github.com/vishvananda/netlink` v1.3.1):
links (vrf, dummy, ip6tnl `external`), addresses, route replace/delete, rules; the plan is a
list of typed operations whose `String()` is the equivalent iproute2 command (logs, tests).
Each object created over netlink reads back exactly as rendered (netlink decode) and shows in
iproute2 6.19 exactly like the iproute2-created object did, including
`encap seg6local action End.DT46 vrftable 4600 dev berth-vrf` and
`default encap ip6 id 0 src :: dst <SID> hoplimit 64 tc 0 dev berth-tnl table N scope link`
(`TestNetnsIntegration`). Things to keep identical to iproute2:
- IPv4 routes without a gateway get `scope link` (iproute2 does that implicitly).
- `127.0.0.1/8` on the VRF gets `scope host` and no broadcast address (the library computes a
  broadcast address unless one is given; `0.0.0.0` means none).
- `ip6tnl external`: iproute2 sends only `IFLA_IPTUN_COLLECT_METADATA`, so the library's
  `FlowBased: true` (same single attribute) is equivalent; `mode any` is the kernel default.
- Route deletes must carry `RT_SCOPE_NOWHERE`: the library copies the route's scope (0 =
  universe) into the delete message, which would not match the `scope link` routes.

Library gaps worked around (hand-rolled on the library's `nl` package):
- `SEG6_LOCAL_ACTION_END_DT46` (16) is not defined; the encoder takes the number as is.
- `IP6tnlEncap` (`encap ip6`): the encoder writes a 20-byte SRC attribute with no address when
  `Src` is unset, and the decoder returns an error for the TC / FLAGS attributes the kernel
  always dumps (and reads the 8-byte ID from a 4-byte slice). The agent has its own encap type
  that sends only DST and HOPLIMIT, like iproute2.
- Route dumps are decoded by the agent (prefix, table, protocol, oif, gateway, the two encaps),
  so a foreign route with an attribute the library cannot decode never fails `Apply`. This also
  replaces the text parsing that iproute2's duplicate `"dst"` key in `-j` output forced.
- Proxy neighbour entries: the library neither sets nor reads `NDA_PROTOCOL`; add, delete and
  dump (`ndm_flags = NTF_PROXY`) are hand-rolled.

**Sysctls** were already written to `/proc/sys` directly; nothing changed.

**Adoption probe after a restart**: the probe that loads the rendered table into a throwaway
netns used `unshare --net -- sh -c 'nft -f - && nft -s list table'`. It now runs both `nft`
commands from a goroutine locked to an OS thread that called `unshare(CLONE_NEWNET)` (children
fork from the calling thread and inherit its netns; the thread is discarded afterwards). One
`nft -s -f -` with `list table` appended to the script does not work: the listing inside the
batch is taken before the commit and misses the rules.

**ctnetlink** (`internal/dataplane/ctnetlink_linux.go`, raw `NETLINK_NETFILTER` sockets, no
library): dumps are parsed in place from one reused 64 KiB buffer (no allocation per entry);
entries are deleted one by one by sending back the dump's raw `CTA_TUPLE_ORIG`, `CTA_ZONE` and
`CTA_ID` (any protocol, any zone; an entry replaced in the meantime is not touched).
- Usage sample = one dump per egress IP with `CTA_FILTER` on the reply destination
  (Linux >= 5.8): the kernel still walks the whole table, but serialises and copies only the
  matching entries. Count semantics unchanged: reply destination = EIP, reply port (tcp, udp,
  sctp) or echo id (icmp, icmpv6) inside the block, all zones.
- **Kernel bug**: `ctnetlink_filter_match_tuple()` compares IPv6 addresses with
  `!ipv6_addr_cmp(...)`, i.e. inverted (present in v5.10, v6.1, v6.12 and v7.0; fixed in master
  after 7.0). A filtered IPv6 dump returns exactly the entries whose address differs. Seen
  here: filter reply-dst = A returned only the entries of B. Kernels < 5.8 ignore `CTA_FILTER`
  silently. Neither case can be detected from the result alone (an inverted filter on a table
  with only our entries returns nothing, i.e. usage 0, i.e. premature release). So the agent
  probes once per process in a throwaway netns (two synthetic entries per family, three filter
  shapes) and uses the kernel filter only for families where it returned exactly the expected
  entry; otherwise it dumps the family and filters in userspace. Every entry is re-checked in
  userspace in both modes. On this kernel: IPv4 kernel-filtered, IPv6 userspace. The probe takes
  about 250 ms (netns setup/teardown), once.
- Measured (`TestConntrackLargeTable`, scratch netns, 200 000 unrelated entries + 3 000 of ours on
  one EIP, `nf_conntrack_max` raised to 262144 for the test, mean of 10 samples):

  | usage sample of one EIP | wall | CPU (user + sys) | Go allocations |
  |---|---|---|---|
  | old: exec `conntrack -L -f ipv4 --reply-dst EIP` (1.4.7 from the old image) + text parse | 463.5 ms | 465.1 ms (207.0 + 258.1) | 6 088 (5.0 MiB), 472 KB of text |
  | new: ctnetlink, kernel filter | 59.8 ms | 59.3 ms (1.1 + 58.2) | 67 (0.1 MiB) |
  | new: ctnetlink, userspace filter (fallback, IPv6 here) | 280.5 ms | 279.7 ms (33.7 + 246.0) | 2 835 (0.3 MiB) |

  All three returned the exact per-block counts (1024, 1024, 952, 0). The remaining ~58 ms are
  the kernel's walk over the table, which every dump pays whatever the filter.
- Alternatives considered: (a) tagging connections at SNAT time (`ct mark` / `ct label`) and
  filtering on `CTA_MARK`: the kernel walk stays the same (the mark is compared per entry like
  the tuple), so no gain over the reply-destination filter, plus a ruleset change, ct-mark
  coexistence with the CNIs and untagged entries after an upgrade (undercount). (b) event-driven
  counting (NEW/DESTROY groups): avoids the walk, but still needs periodic full dumps to correct
  drift and ENOBUFS loss under churn; not worth the state for a sample taken every few seconds
  once the dump costs ~60 ms on a 200k-entry table.

## Addendum: nftables over netlink (no binaries at all)
The agent executes no external command any more. The table `inet berth` is programmed with
`github.com/google/nftables` v0.3.0 over nfnetlink; the image is distroless static (CA
certificates, tzdata, `/etc/passwd`; no shell, no `nft`, `ip` or `conntrack`). To look at
the ruleset, use the node's own `nft list table inet berth`.

**Design** (`internal/dataplane/nftmodel.go`, `nftnl_linux.go`):
- `Render` builds a structured model next to the nft text: counters, sets / verdict maps with
  their elements (inclusive ranges for interval sets), chains (base chains with type, hook,
  priority, policy), rules as expression lists, exactly the expressions nft generates for the
  text (meta nfproto dependency in front of the first `ip`/`ip6` match, `ct state new` as a
  bitwise test, `!=` as an inverted lookup, NAT with `imm` registers ...). Every rule carries its
  nft text too (logs, op dumps); the text of the whole table is still the golden file.
- `Read` dumps the live table over netlink into the same model. Interval set elements are
  decoded back into ranges, anonymous sets are inlined into the lookup that uses them, so the
  comparison is structural (expression by expression, set by content) and independent of
  handles, element order, interval encoding, nft display metadata (set datatype / userdata)
  and NAT max registers the kernel fills in.
- `planNFT(want, live)` is pure: nothing at all when equal; otherwise counters only added /
  deleted (never re-created: values survive), changed sets flushed and refilled (re-created
  only if flags / key length changed), changed chains flushed and refilled, a chain that looks
  up a re-created set rewritten, stale chains / sets / counters deleted after their users.
  Base chains are never deleted while they exist (a policy change is an in-place chain update);
  only a base chain with another type/hook/priority (hand edit) is re-registered. The ops go
  out as ONE netlink batch (one transaction). Only if that batch fails is the table replaced
  atomically (delete + full load, one batch; drops held packets, logged).
- Agent restart and upgrade: the first sync reads the live table and finds no difference, so
  no transaction (counters and handles stay). The previous agent's table (created and updated
  with `nft -f`) reads back identical to the model for every golden scenario
  (`TestNFTNetlinkMatchesGolden`, step 2), so an upgrade adopts it without a transaction.

**Library gaps filled locally** (all in `nftnl_linux.go`, small and tested):
- Set dump: the library's set decoder stores a verdict data type in `KeyType` (overwriting the
  key type and length of every verdict map), and its element decoder returns a verdict as raw
  nested bytes (`VerdictData` stays nil). Sets and elements are dumped with the raw
  `NETLINK_NETFILTER` helpers of ctnetlink_linux.go and decoded by the agent.
- Anonymous sets with many elements: `SetAddElements` refuses anonymous sets, and `AddSet`
  puts all elements into one attribute whose length field is 16 bits. Elements are sent in
  chunks of 256; later chunks of an anonymous set go through a non-anonymous copy of the
  library's `Set` (same `__set%d` name and transaction id, which is how the kernel resolves
  it). A constant set is capped by the kernel at its declared size, so the size is the full
  count. Covered by the "edges" scenario (anonymous vmap with ~600 intervals).
- Key byte order in set userdata: the library always declares big endian for anonymous,
  constant and interval sets. That is display metadata only (the kernel ignores it), but nft
  would then print host-order keys (`ct state` sets, the `numgen` vmap) byte-swapped. The value
  is patched in the queued NEWSET message (reflection on the Conn's batch; fails loudly if the
  layout changes, pinned by `TestSetKeyByteOrder`, no root needed).
- Big transactions: socket buffers raised with `SO_SNDBUFFORCE` / `SO_RCVBUFFORCE` (as nft).

**Byte order and encodings** (all verified against the kernel: loaded over netlink, read back,
and compared with what `nft -f` of the golden text produces):
- Network order: addresses, ports (`th dport`, NAT proto range registers), ICMP / ICMPv6 echo
  id, raw payload matches (`@th,224,16` = transport offset 28, 2 bytes).
- Host order: `meta mark` (bitwise mask and xor), `ct state` bits (u32), `numgen` results (u32
  keys of the vmap).
- Interval sets: each range `[lo, hi]` is a start element `lo` plus an interval-end element
  `hi+1` (end-exclusive), none when `hi` is the maximum key (`255.255.255.255`, `ffff:...`,
  port 65535). nft adds a leading interval-end element at 0 for named sets when the first range
  does not start at 0 and keeps the end element between adjacent ranges; for anonymous sets it
  drops such redundant end elements. The agent encodes the same way (no auto-merge; the
  renderer already merges adjacent equal verdicts). Reading back accepts either encoding.
- Verdict map elements with `jump`: the target chain must exist in the same batch before the
  elements (chains are added first).
- NAT: `snat ip|ip6 to ADDR:LO-HI` = `imm reg1 ADDR; imm reg2 LO; imm reg3 HI; nat snat family
  ip|ip6 addr reg1 proto reg2 reg3 flags NF_NAT_RANGE_PROTO_SPECIFIED`; a single port omits
  reg3 (the kernel dumps max = min). Family is the NAT family, not the table's (inet).
- Priorities: raw = -300, filter + 10 = 10, srcnat - 10 = 90; the `inet` nat chain at
  postrouting works as before.
- `queue num 4600` = queue expression num 4600, total 1, no flags (no bypass: fail closed).
- The ICMP echo steering map was declared `typeof icmp id : verdict` by nft; over netlink it is
  `type inet_service : verdict` (same 16-bit network-order key; the kernel ignores the type).
  `nft list` therefore shows the type line and the keys as numbers either way.

**Tests**: pure model / diff tests without root (`nftmodel_test.go`, plus a simulator with the
kernel's reference rules, `nftsim_test.go`); root tests in a scratch netns with the host's
`nft` as a test-only oracle: for every golden scenario plus "edges", (1) load over netlink and
read back: no difference, (2) load the golden text with `nft -f` and read back over netlink: no
difference, (3) `nft -s list table inet berth` of both tables is identical (normalised).
`TestNetnsIntegration` applies a sequence of states in place (table and base chain handles
unchanged, each result equal to a fresh load, a second apply sends nothing, drift repaired,
restart adoption sends nothing, cleanup leaves nothing); `TestHoldNetnsIntegration` keeps
passing (held packets survive the in-place update).

## Addendum: VXLAN return tunnel
The return hop (gateway to owning node) is VXLAN in collect_md mode on UDP 4797 between node
InternalIPs, IPv4 or IPv6. Why, the alternatives (IP-in-IP, GRE, FoU, Geneve, VXLAN-GPE) and the
kernel details are in [docs/transport.md](../../docs/transport.md); `vxlan.sh` here is the recipe by
hand in network namespaces (no root, no cluster: `hack/spike/vxlan.sh`, 20 checks over both underlay
families; `NOTHROW=1` is the negative control for the throw route). What changed against the notes
above, all verified on kernel 6.18 with that script, the root tests of `internal/dataplane` and
the kind suite:

- **Source node**: no SID, no `seg6local` route, no VRF, no `net.vrf.strict_mode`, no `seg6_enabled`,
  no rule at priority 900. Instead the device `berth-tnl` (`vxlan external dstport 4797 nolearning`,
  `addrgenmode none`, a MAC address derived from the node's name, `169.254.255.83/32` scope host,
  `rp_filter=2` on the device). Decapsulated packets enter `PREROUTING` with `iif berth-tnl`;
  conntrack reverses the NAT as before; the main table routes them to the pod. Gotcha 11 (IPv4
  reverse-path check on a device without an address) applies to the tunnel device exactly as it did
  to the VRF, hence the address.
- **Gateway**: the same `berth-tnl` instead of the `ip6tnl` device; per node a throw route for the
  node's address and two default routes (`encap ip` / `encap ip6` with `id 83`, via an on-link next
  hop that a permanent neighbour entry maps to the node's MAC address) in the node's table. Fwmark
  rules, steering maps and `notrack` are unchanged. What made `ip6tnl` the choice over `seg6` (the
  inner packet is forwarded untracked, the outer one is sent as a locally generated packet, the
  forwarding path produces the ICMP errors for path-MTU discovery) holds for VXLAN too: the world
  learned PMTU 1450 over an IPv4 and 1430 over an IPv6 underlay.
- **The mark survives into the tunnel's own route lookup** (unknown 4 noted it for `seg6`; `ip6tnl`
  used its own fwmark 0): VXLAN looks up the remote node with `skb->mark`, hence the throw route.
- **Counter**: `tunnel_rx` (packets with `iifname "berth-tnl"`) replaces `sid_rx`; the chain is
  `tunnel_watch`, which also drops packets from the tunnel that are not addressed to an egress IP.
- **netlink**: `LWTUNNEL_ENCAP_IP` has no type in `vishvananda/netlink` (attributes ID, DST, TTL are
  encoded by the agent, like the `ip6` encap before, which now also sends ID and FLAGS = csum); the
  VXLAN device is the library's (`FlowBased`, `Port`); permanent neighbour entries carry
  `NDA_PROTOCOL` 83 and are hand-rolled like the proxy entries; an IPv6 throw route is dumped with
  the loopback device as output device.
