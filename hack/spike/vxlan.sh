#!/usr/bin/env bash
# VXLAN return-path spike: the kernel recipe of docs/transport.md by hand, in
# network namespaces. Needs no root and no cluster:
#
#   hack/spike/vxlan.sh            # IPv4 and IPv6 underlay
#   hack/spike/vxlan.sh 6          # one underlay family
#   NOTHROW=1 hack/spike/vxlan.sh  # negative control: without the throw route
#
# Topology (one layer-2 segment, like the kind network):
#
#   pod --veth-- node --+
#                gw   --+-- bridge
#                world -+
#
# The pod's traffic is SNATed on "node" to the egress IP with a port from the
# block 1024-1535 and sent directly; "gw" attracts the egress IP (proxy ARP /
# NDP), marks replies by destination port and forwards them to "node" through
# the VXLAN device; "node" decapsulates and its conntrack reverses the NAT.
# Per underlay family it checks ICMP, TCP, a 300 kB download (full-size
# segments) and the path MTU the world learns, for IPv4 and IPv6 egress IPs.
#
# Needs: unshare (user namespaces), iproute2, nft, python3, ping.
set -u
if [ "${1:-}" != --inside ]; then
  rc=0
  for ul in ${1:-4 6}; do unshare -Urnm "$0" --inside "$ul" || rc=1; done
  exit $rc
fi
UL=$2
HERE=$(cd "$(dirname "$0")" && pwd)
mount -t tmpfs none /run && mkdir -p /run/netns && mount -t sysfs none /sys || exit 1

EIP4=172.18.200.1; EIP6=fc00::c8:1
PORT=4797; VNI=83
MAC_GW=02:00:00:00:00:02; MAC_NODE=02:00:00:00:00:03   # the agent derives them from the node name
X() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

for n in sw world gw node pod; do ip netns add $n; ip -n $n link set lo up; done
X sw ip link add br0 type bridge; X sw ip link set br0 up
i=0
for n in world gw node; do
  i=$((i+1))
  ip -n sw link add p-$n type veth peer name eth0 netns $n
  X sw ip link set p-$n master br0 up
  X $n ip link set eth0 up
  X $n ip addr add 172.18.0.$i/16 dev eth0
  X $n ip -6 addr add fc00::$i/64 dev eth0 nodad
done
for n in gw node; do
  X $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.eth0.rp_filter=2
done
ip -n node link add veth0 type veth peer name eth0 netns pod
X node ip link set veth0 up; X pod ip link set eth0 up
X pod ip addr add 10.244.1.2/32 dev eth0; X pod ip -6 addr add fd00:10:244:1::2/128 dev eth0 nodad
X pod ip route add 169.254.1.1 dev eth0; X pod ip route add default via 169.254.1.1 dev eth0
X node ip addr add 169.254.1.1/32 dev veth0; X node ip route add 10.244.1.2/32 dev veth0
X node sysctl -qw net.ipv4.conf.veth0.proxy_arp=1
X node ip -6 addr add fe80::1/64 dev veth0 nodad; X pod ip -6 route add default via fe80::1 dev eth0
X node ip -6 route add fd00:10:244:1::2/128 dev veth0
sleep 1

# --- the tunnel device, the same on every node (except its address) -------
tunnel() { # netns mac
  # external: collect_md, the route supplies the remote address and the VNI
  X $1 ip link add berth-tnl address $2 type vxlan external dstport $PORT nolearning
  X $1 ip link set berth-tnl addrgenmode none mtu $(( UL == 4 ? 1450 : 1430 )) up
  # an address and loose mode: IPv4 reverse-path filtering rejects every
  # packet on a device without an address unless rp_filter is 0 for "all" too
  X $1 ip addr add 169.254.255.83/32 dev berth-tnl scope host
  X $1 sysctl -qw net.ipv4.conf.berth-tnl.rp_filter=2
}

# --- owning node: SNAT from its block; replies arrive on berth-tnl --------
tunnel node $MAC_NODE
X node nft -f - <<EOF
table inet berth {
  counter tunnel_rx { }
  chain tunnel_watch {
    type filter hook prerouting priority raw; policy accept;
    iifname "berth-tnl" counter name "tunnel_rx"
    iifname "berth-tnl" ip daddr != $EIP4 drop
    iifname "berth-tnl" ip6 daddr != $EIP6 drop
  }
  chain postrouting {
    type nat hook postrouting priority srcnat - 10; policy accept;
    ip saddr 10.244.1.2 meta l4proto { tcp, udp, icmp } snat ip to $EIP4:1024-1535
    ip6 saddr fd00:10:244:1::2 meta l4proto { tcp, udp, icmpv6 } snat ip6 to [$EIP6]:1024-1535
  }
}
EOF

# --- gateway: attract the egress IP, steer by port into the tunnel --------
X gw ip link add berth-eip type dummy; X gw ip link set berth-eip up
X gw ip route add $EIP4/32 dev berth-eip; X gw ip -6 route add $EIP6/128 dev berth-eip
X gw ip neigh add proxy $EIP4 dev eth0
X gw sysctl -qw net.ipv6.conf.eth0.proxy_ndp=1 net.ipv4.neigh.eth0.proxy_delay=0 net.ipv6.neigh.eth0.proxy_delay=0
X gw ip -6 neigh add proxy $EIP6 dev eth0
tunnel gw $MAC_GW
# the inner frame is addressed to the node's device: an on-link next hop per
# node that exists only as a neighbour entry
X gw ip neigh replace 169.254.0.1 lladdr $MAC_NODE dev berth-tnl nud permanent
X gw ip -6 neigh replace fe80::1 lladdr $MAC_NODE dev berth-tnl nud permanent
if [ "$UL" = 4 ]; then node=172.18.0.3/32; enc="encap ip id $VNI dst 172.18.0.3 ttl 64"
else node=fc00::3/128; enc="encap ip6 id $VNI dst fc00::3 hoplimit 64 csum"; fi
# VXLAN looks up the route to the node with the packet's mark, i.e. in table
# 101 again: the throw route sends that lookup on to the main table
[ "${NOTHROW:-0}" = 1 ] || X gw ip -$UL route add throw $node table 101
X gw ip -4 route add default $enc via 169.254.0.1 dev berth-tnl onlink table 101
X gw ip -6 route add default $enc via fe80::1 dev berth-tnl table 101
X gw ip -4 rule add pref 100 fwmark 0x1/0xff lookup 101
X gw ip -6 rule add pref 100 fwmark 0x1/0xff lookup 101
X gw nft -f - <<EOF
table inet berth {
  chain steer {
    type filter hook prerouting priority raw; policy accept;
    ip daddr $EIP4 meta l4proto { tcp, udp } th dport 1024-1535 meta mark set 0x1 notrack
    ip daddr $EIP4 icmp type echo-reply icmp id 1024-1535 meta mark set 0x1 notrack
    ip6 daddr $EIP6 meta l4proto { tcp, udp } th dport 1024-1535 meta mark set 0x1 notrack
    ip6 daddr $EIP6 icmpv6 type echo-reply icmpv6 id 1024-1535 meta mark set 0x1 notrack
  }
}
EOF

# --- checks ----------------------------------------------------------------
X world python3 "$HERE/vxlan-peer.py" serve &
sleep 0.5
fail=0
ok() { # name expected got
  if [ "$2" = "$3" ]; then echo "PASS  underlay v$UL  $1  $3"; else echo "FAIL  underlay v$UL  $1  got '$3', want '$2'"; fail=1; fi
}
rx() { X node nft list counter inet berth tunnel_rx | awk '/packets/{print $2}'; }
for f in 4 6; do
  if [ $f = 4 ]; then w=172.18.0.1; eip=$EIP4; else w=fc00::1; eip=$EIP6; fi
  r0=$(rx)
  ok "v$f icmp" "2 received" "$(X pod ping -$f -c2 -i0.2 -W1 $w | grep -o '[0-9] received')"
  ok "v$f tcp: world saw the egress IP" "$eip" "$(X pod python3 "$HERE/vxlan-peer.py" get $w 9000 | awk '{print $1}')"
  ok "v$f bulk bytes" 300000 "$(X pod python3 "$HERE/vxlan-peer.py" get $w 9003 | wc -c)"
  ok "v$f path MTU learned by world" "mtu $(( UL == 4 ? 1450 : 1430 ))" "$(X world ip -$f route get $eip | grep -o 'mtu [0-9]*')"
  r1=$(rx)
  ok "v$f replies came through the tunnel" yes "$( [ "$r1" -gt "$r0" ] && echo yes || echo "tunnel_rx $r0 -> $r1" )"
done
kill %1 2>/dev/null
exit $fail
