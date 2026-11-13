#!/usr/bin/env bash
# SRv6 egress-NAT data-path spike.
#
# Builds (if absent) a 3-node dual-stack kind cluster "srv6nat", a "world"
# container on the docker "kind" network, one client pod per worker, then
# programs the data path by hand (nft + ip) and runs the 16-check matrix:
#   {worker, worker2} x {IPv4, IPv6} x {tcp, udp, sctp, icmp}
#
# Roles:
#   source nodes : srv6nat-worker (blocks 1024-1535 + 4096-4607), srv6nat-worker2 (1536-2047)
#   gateway      : srv6nat-control-plane (proxy ARP/NDP for EIP, stateless steering, encap)
#
# Usage:
#   ./spike.sh               # setup everything + run checks
#   ./spike.sh checks        # only run the checks
#   ./spike.sh dataplane     # only (re)apply the manual data path
#   GW_MODE=seg6 ./spike.sh  # gateway encap mode: ip6tnl (default) | seg6 | seg6red
#
# Needs: sudo docker, kind + kubectl in ~/.local/bin (or PATH).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.local/bin:$PATH"
CLUSTER=srv6nat
KCFG="$HERE/.kubeconfig"
IMAGE=srv6nat-tools:spike
WORLD=srv6nat-world
GW=srv6nat-control-plane
WORKERS=(srv6nat-worker srv6nat-worker2)
GW_MODE="${GW_MODE:-ip6tnl}"

# Shared egress IPs: unused addresses of the docker "kind" network.
EIP4=172.18.200.1
EIP6=fc00:f853:ccd:e793::c8:1
WORLD4=172.18.250.10
WORLD6=fc00:f853:ccd:e793::250:10

# Cluster CIDRs (kind defaults) that must never be NATed.
POD4=10.244.0.0/16;  SVC4=10.96.0.0/16
POD6=fd00:10:244::/56; SVC6=fd00:10:96::/112

# Per source node: index (-> SID, fwmark, route table) and port blocks.
declare -A IDX=([srv6nat-worker]=1 [srv6nat-worker2]=2)
declare -A BLOCKS=([srv6nat-worker]="1024-1535 4096-4607" [srv6nat-worker2]="1536-2047")
SID_PREFIX=fd5e:6e61:74          # /48 ULA, node i gets SID fd5e:6e61:74:<i>::1/128
VRF_TABLE=4600                   # VRF table used by End.DT46 on source nodes
sid()   { echo "$SID_PREFIX:$1::1"; }
mark()  { printf '0x%x' $((0x100 + $1)); }   # 0x101, 0x102 (stay clear of kube-proxy 0x4000/0x8000)
table() { echo $((100 + $1)); }

log()  { printf '\033[1;34m==> %s\033[0m\n' "$*" >&2; }
d()    { sudo docker "$@"; }
nx()   { local n=$1; shift; sudo docker exec "$n" "$@"; }       # exec in node
nsh()  { local n=$1; shift; sudo docker exec "$n" sh -c "$*"; } # shell in node
nftf() { sudo docker exec -i "$1" nft -f -; }                   # nft script on stdin
kc()   { kubectl --kubeconfig "$KCFG" "$@"; }
ip4of() { d inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' "$1"; }
ip6of() { d inspect -f '{{.NetworkSettings.Networks.kind.GlobalIPv6Address}}' "$1"; }

# ---------------------------------------------------------------- infra ----
ensure_cluster() {
  if ! sudo env "PATH=$PATH" kind get clusters 2>/dev/null | grep -x "$CLUSTER" >/dev/null; then
    log "creating kind cluster $CLUSTER"
    sudo env "PATH=$PATH" kind create cluster --config "$HERE/kind-config.yaml"
  fi
  sudo env "PATH=$PATH" kind export kubeconfig --name "$CLUSTER" --kubeconfig "$KCFG" >/dev/null 2>&1
  sudo chown "$(id -u):$(id -g)" "$KCFG"
  kc wait --for=condition=Ready node --all --timeout=180s >/dev/null
}

ensure_image() {
  if ! d image inspect "$IMAGE" >/dev/null 2>&1; then
    log "building $IMAGE"
    # --network host: apk inside the default bridge had no outbound connectivity on this host
    d build --network host -t "$IMAGE" "$HERE/image"
  fi
  if ! nx "$GW" crictl images 2>/dev/null | grep "srv6nat-tools" >/dev/null; then
    sudo env "PATH=$PATH" kind load docker-image "$IMAGE" --name "$CLUSTER"
  fi
}

ensure_world() {
  if ! d inspect "$WORLD" >/dev/null 2>&1; then
    log "starting world container"
    d run -d --name "$WORLD" --hostname world --network kind --ip "$WORLD4" --ip6 "$WORLD6" \
      --cap-add NET_ADMIN --cap-add NET_RAW "$IMAGE" sleep infinity >/dev/null
  fi
  d start "$WORLD" >/dev/null
  # echo servers that answer with the peer address/port they saw
  nsh "$WORLD" 'pkill socat 2>/dev/null; true'
  local reply='SYSTEM:echo \$SOCAT_PEERADDR \$SOCAT_PEERPORT'
  for spec in "TCP4-LISTEN:9000,fork,reuseaddr" "TCP6-LISTEN:9000,fork,reuseaddr,ipv6only=1" \
              "UDP4-RECVFROM:9001,fork" "UDP6-RECVFROM:9001,fork,ipv6only=1" \
              "SCTP4-LISTEN:9002,fork,reuseaddr" "SCTP6-LISTEN:9002,fork,reuseaddr,ipv6only=1"; do
    d exec -d "$WORLD" sh -c "socat $spec '$reply'"
  done
  # bulk server (full-size segments towards EIP -> exercises encap overhead / PMTUD)
  d exec -d "$WORLD" sh -c "socat TCP4-LISTEN:9003,fork,reuseaddr SYSTEM:'head -c 300000 /dev/zero'"
  d exec -d "$WORLD" sh -c "socat TCP6-LISTEN:9003,fork,reuseaddr,ipv6only=1 SYSTEM:'head -c 300000 /dev/zero'"
}

ensure_pods() {
  for n in "${WORKERS[@]}"; do
    local p="client-${n#srv6nat-}"
    kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $p, labels: {app: srv6nat-client}}
spec:
  nodeName: $n
  terminationGracePeriodSeconds: 0
  containers:
  - {name: c, image: $IMAGE, imagePullPolicy: Never, command: [sleep, infinity]}
EOF
  done
  kc wait --for=condition=Ready pod -l app=srv6nat-client --timeout=120s >/dev/null
}

podips() { # $1=node $2=4|6 -> selected pod IPs on that node, comma separated
  kc get pods -l app=srv6nat-client -o json | jq -r --arg n "$1" --arg f "$2" '
    [.items[] | select(.spec.nodeName==$n) | .status.podIPs[].ip
     | select(if $f=="6" then test(":") else (test(":")|not) end)] | join(", ")'
}

# ------------------------------------------------------ source node role ----
apply_source_node() {
  local n=$1 i=${IDX[$1]} s; s=$(sid "${IDX[$1]}")
  local p4 p6 nodes4="" nodes6=""
  p4=$(podips "$n" 4); p6=$(podips "$n" 6)
  for x in "$GW" "${WORKERS[@]}"; do nodes4+="$(ip4of "$x"), "; nodes6+="$(ip6of "$x"), "; done
  log "source node $n: SID $s, blocks ${BLOCKS[$n]}, pods $p4 / $p6"

  # --- decap: End.DT46 into a VRF, leak back to main for the de-NATed packet
  nsh "$n" "
    set -e
    sysctl -qw net.vrf.strict_mode=1                 # required by End.DT46/DT4 vrftable
    sysctl -qw net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1
    ip link show srv6nat-vrf >/dev/null 2>&1 || ip link add srv6nat-vrf type vrf table $VRF_TABLE
    ip link set srv6nat-vrf up
    # IPv4 rp_filter: a VRF without an IPv4 address fails __fib_validate_source (no_addr ->
    # last_resort -> e_rpf) unless rp_filter is 0 on all+dev; an address + loose mode avoids
    # touching conf.all.
    ip -4 addr replace 127.0.0.1/8 dev srv6nat-vrf
    sysctl -qw net.ipv4.conf.srv6nat-vrf.rp_filter=2
    ip -6 route replace $s/128 encap seg6local action End.DT46 vrftable $VRF_TABLE dev srv6nat-vrf
    # decapsulated packets show iif=srv6nat-vrf; after conntrack de-NAT their dst is a pod IP that
    # lives in the main table -> look up main before the l3mdev rule (pref 1000)
    ip -4 rule show pref 900 | grep -q . || ip -4 rule add pref 900 iif srv6nat-vrf lookup main
    ip -6 rule show pref 900 | grep -q . || ip -6 rule add pref 900 iif srv6nat-vrf lookup main
  "

  # --- egress SNAT to EIP with the node's port block(s)
  local blocks=(${BLOCKS[$n]}) snat4 snat6 chains="" k
  if [ ${#blocks[@]} -eq 1 ]; then
    snat4="snat ip to $EIP4:${blocks[0]}"
    snat6="snat ip6 to [$EIP6]:${blocks[0]}"
  else
    # multi-block: numgen picks a block chain per new connection.  (A single
    # 'snat ip6 to numgen ... map { 0 : addr . port-range }' is rejected: nft 1.0.6 and 1.1.6
    # emit wrong registers for 128-bit addr . range map data -> kernel ENODATA. IPv4 form works.)
    local vm4="" vm6=""
    for k in "${!blocks[@]}"; do
      chains+="  chain blk${k}_4 { meta l4proto { tcp, udp, sctp, icmp } snat ip to $EIP4:${blocks[$k]}; }
  chain blk${k}_6 { meta l4proto { tcp, udp, sctp, icmpv6 } snat ip6 to [$EIP6]:${blocks[$k]}; }
"
      vm4+="$k : jump blk${k}_4, "; vm6+="$k : jump blk${k}_6, "
    done
    snat4="numgen inc mod ${#blocks[@]} vmap { ${vm4%, } }"
    snat6="numgen inc mod ${#blocks[@]} vmap { ${vm6%, } }"
  fi

  nftf "$n" <<EOF
table inet srv6nat
delete table inet srv6nat
table inet srv6nat {
  set egress_pods4 { type ipv4_addr; elements = { $p4 } }
  set egress_pods6 { type ipv6_addr; elements = { $p6 } }
  # never NAT towards the cluster itself; "world" shares the node subnet, so only node IPs are excluded
  set no_nat4 { type ipv4_addr; flags interval; elements = { $POD4, $SVC4, ${nodes4%, } } }
  set no_nat6 { type ipv6_addr; flags interval; elements = { $POD6, $SVC6, ${nodes6%, } } }
  counter sid_rx { }
$chains
  chain egress {
    # before kindnet/kube-proxy MASQUERADE (iptables-nft nat POSTROUTING, priority 100)
    type nat hook postrouting priority srcnat - 10; policy accept;
    ip  saddr @egress_pods4 ip  daddr != @no_nat4 meta l4proto { tcp, udp, sctp, icmp }   $snat4
    ip6 saddr @egress_pods6 ip6 daddr != @no_nat6 meta l4proto { tcp, udp, sctp, icmpv6 } $snat6
  }
  chain rx_debug {
    # observability only: counts SRv6-encapsulated return traffic for this node
    type filter hook prerouting priority raw; policy accept;
    ip6 daddr $s counter name sid_rx
  }
}
EOF
}

# ---------------------------------------------------------- gateway role ----
apply_gateway() {
  log "gateway $GW (mode $GW_MODE)"
  local l4="" n i b
  for n in "${WORKERS[@]}"; do i=${IDX[$n]}; for b in ${BLOCKS[$n]}; do l4+="$b : $(mark "$i"), "; done; done

  nsh "$GW" "
    set -e
    # attract EIP on the L2 without owning it
    ip link show srv6nat-eip >/dev/null 2>&1 || ip link add srv6nat-eip type dummy
    ip link set srv6nat-eip up
    ip -4 route replace $EIP4/32 dev srv6nat-eip     # proxy ARP only answers if route leaves via another dev
    ip -6 route replace $EIP6/128 dev srv6nat-eip    # not needed for proxy NDP, but sinks unsteered packets
    ip -4 neigh replace proxy $EIP4 dev eth0
    sysctl -qw net.ipv6.conf.eth0.proxy_ndp=1
    ip -6 neigh replace proxy $EIP6 dev eth0
    sysctl -qw net.ipv4.neigh.eth0.proxy_delay=0 net.ipv6.neigh.eth0.proxy_delay=0
    sysctl -qw net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
    ip link show srv6nat-tnl >/dev/null 2>&1 || ip link add srv6nat-tnl type ip6tnl mode any external
    ip link set srv6nat-tnl mtu 1460 up             # external ip6tnl adds no encap-limit option: 1500-40
    ip6tables -D FORWARD -m mark --mark 0x100/0xff00 -j ACCEPT 2>/dev/null || true
  "

  nftf "$GW" <<EOF
table inet srv6nat
delete table inet srv6nat
table inet srv6nat {
  map blk_l4   { typeof th dport : meta mark; flags interval; elements = { ${l4%, } } }
  # icmp id is a plain integer, not inet_service -> separate typeof map (also used for icmpv6 id)
  map blk_echo { typeof icmp id  : meta mark; flags interval; elements = { ${l4%, } } }
  chain steer {
    type filter hook prerouting priority raw; policy accept;
    ip  daddr $EIP4 meta l4proto { tcp, udp, sctp } meta mark set th dport map @blk_l4
    ip  daddr $EIP4 icmp type echo-reply           meta mark set icmp id map @blk_echo
    ip6 daddr $EIP6 meta l4proto { tcp, udp, sctp } meta mark set th dport map @blk_l4
    ip6 daddr $EIP6 icmpv6 type echo-reply         meta mark set icmpv6 id map @blk_echo
    jump steer_icmp_err
    ip  daddr $EIP4 counter notrack
    ip6 daddr $EIP6 counter notrack
  }
  chain steer_icmp_err {
    # Inbound ICMP errors quoting our own packet (src = EIP:port): steer by the quoted source
    # port / echo id via raw payload offsets from the ICMP header (@th). Assumes the quoted IPv4
    # header has no options (IHL=5) and the quoted IPv6 header has no extension headers.
    #   v4: quote starts @th,64; quoted proto @th,136,8; quoted L4 sport @th,224,16; echo id @th,256,16
    #   v6: quote starts @th,64; quoted nexthdr @th,112,8; quoted L4 sport @th,384,16; echo id @th,416,16
    ip  daddr $EIP4 icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,64,8 0x45 @th,136,8 { 6, 17, 132 } meta mark set @th,224,16 map { ${l4%, } }
    ip  daddr $EIP4 icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,64,8 0x45 @th,136,8 1 @th,224,8 8 meta mark set @th,256,16 map { ${l4%, } }
    ip6 daddr $EIP6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,112,8 { 6, 17, 132 } meta mark set @th,384,16 map { ${l4%, } }
    ip6 daddr $EIP6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,112,8 58 @th,384,8 128 meta mark set @th,416,16 map { ${l4%, } }
  }
}
EOF

  for n in "${WORKERS[@]}"; do
    i=${IDX[$n]}
    local s t m nh
    s=$(sid "$i"); t=$(table "$i"); m=$(mark "$i"); nh=$(ip6of "$n")
    local enc
    case $GW_MODE in
      ip6tnl)  enc="encap ip6 dst $s hoplimit 64 dev srv6nat-tnl" ;;
      seg6)    enc="encap seg6 mode encap segs $s dev eth0" ;;
      seg6red) enc="encap seg6 mode encap.red segs $s dev eth0" ;;
      *) echo "bad GW_MODE"; exit 1 ;;
    esac
    nsh "$GW" "
      set -e
      ip -6 route replace $s/128 via $nh dev eth0
      ip -6 route replace $s/128 via $nh dev eth0 table $t   # seg6 outer lookup keeps skb->mark
      ip -4 route replace default $enc table $t
      ip -6 route replace default $enc table $t
      ip -4 rule show pref 100 | grep -q 'fwmark $m ' || ip -4 rule add pref 100 fwmark $m lookup $t
      ip -6 rule show pref 100 | grep -q 'fwmark $m ' || ip -6 rule add pref 100 fwmark $m lookup $t
    "
  done
  if [[ $GW_MODE == seg6* ]]; then
    # seg6 lwtunnel input encap resets ct and forwards the outer packet without it ever passing
    # conntrack -> kube-proxy's "KUBE-FORWARD ct state INVALID drop" kills it. Punch a hole.
    nx "$GW" ip6tables -I FORWARD 1 -m mark --mark 0x100/0xff00 -j ACCEPT
  fi
}

dataplane() {
  for n in "${WORKERS[@]}"; do apply_source_node "$n"; done
  apply_gateway
}

# --------------------------------------------------------------- checks ----
canon() { python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]))' "$1" 2>/dev/null || echo "$1"; }
sid_rx() { nx "$1" nft list counter inet srv6nat sid_rx | awk '/packets/{print $2}'; }
in_blocks() { local p=$1 b; for b in $2; do (( p >= ${b%-*} && p <= ${b#*-} )) && return 0; done; return 1; }

PASS=0; FAIL=0
check() { # node fam proto
  local n=$1 f=$2 proto=$3 pod="client-${1#srv6nat-}" eip dst out addr port before after why=""
  if [ "$f" = 4 ]; then eip=$EIP4; dst=$WORLD4; else eip=$EIP6; dst="[$WORLD6]"; fi
  before=$(sid_rx "$n")
  case $proto in
    tcp|udp|sctp)
      local port=9000 sp=TCP; [ $proto = udp ] && { port=9001; sp=UDP; }; [ $proto = sctp ] && { port=9002; sp=SCTP; }
      # keep stdin open: an early EOF makes socat shutdown(SHUT_WR), which for SCTP ends the
      # whole association before the server can answer
      out=$(kc exec "$pod" -- sh -c "(echo hi; sleep 2) | timeout 8 socat -T3 - $sp$f:$dst:$port" 2>&1 | tail -1) || true
      addr=$(canon "$(echo "$out" | awk '{print $1}' | tr -d '[]')"); port=$(echo "$out" | awk '{print $2}')
      ;;
    icmp)
      local filt="icmp[icmptype]==8 and src $eip"; [ "$f" = 6 ] && filt="icmp6 and ip6[40]==128 and src $eip"
      d exec "$WORLD" sh -c "rm -f /tmp/icmp.txt; timeout 6 tcpdump -nni eth0 -c1 '$filt' >/tmp/icmp.txt 2>/dev/null" &
      local tp=$!; sleep 1
      if kc exec "$pod" -- ping -c1 -W3 "${dst//[\[\]]/}" >/dev/null 2>&1; then out=reply; else out=noreply; fi
      wait $tp || true
      local line; line=$(nx "$WORLD" cat /tmp/icmp.txt 2>/dev/null | head -1)
      addr=$(echo "$line" | awk '{print $3}' | sed 's/:$//')
      port=$(echo "$line" | sed -n 's/.*id \([0-9]*\).*/\1/p')
      [ "$out" = reply ] || why+=" no-echo-reply"
      ;;
  esac
  after=$(sid_rx "$n")
  [ "$addr" = "$eip" ] || why+=" src=$addr"
  [[ "$port" =~ ^[0-9]+$ ]] && in_blocks "$port" "${BLOCKS[$n]}" || why+=" port/id=$port-not-in-[${BLOCKS[$n]}]"
  (( after > before )) || why+=" no-SRv6-rx(sid_rx $before->$after)"
  if [ -z "$why" ]; then
    PASS=$((PASS+1)); printf 'PASS  %-16s v%s %-5s world saw %s port/id %-5s  SRv6 rx pkts +%d\n' "$n" "$f" "$proto" "$addr" "$port" $((after-before))
  else
    FAIL=$((FAIL+1)); printf 'FAIL  %-16s v%s %-5s (%s) out=%q\n' "$n" "$f" "$proto" "${why# }" "$out"
  fi
}

extra() { # not part of the 16: ICMP-error steering (port unreachable) and a 300 kB bulk download
  local n=$1 f=$2 pod="client-${1#srv6nat-}" dst out bytes
  if [ "$f" = 4 ]; then dst=$WORLD4; else dst="[$WORLD6]"; fi
  out=$(kc exec "$pod" -- sh -c "(echo a; sleep 1; echo b; sleep 2) | timeout 6 socat -T3 - UDP$f:$dst:9999" 2>&1 || true)
  if echo "$out" | grep -q "Connection refused"; then echo "EXTRA PASS $n v$f icmp-error: port-unreachable steered back (ECONNREFUSED in pod)"
  else echo "EXTRA FAIL $n v$f icmp-error: no ECONNREFUSED"; fi
  bytes=$(kc exec "$pod" -- sh -c "timeout 15 socat -T5 -u TCP$f:$dst:9003 - | wc -c" 2>/dev/null || true)
  if [ "${bytes// /}" = 300000 ]; then echo "EXTRA PASS $n v$f bulk: 300000 bytes"
  else echo "EXTRA FAIL $n v$f bulk: got ${bytes:-0} of 300000 bytes"; fi
}

checks() {
  log "checks (gateway mode $GW_MODE)"
  for n in "${WORKERS[@]}"; do for f in 4 6; do for p in tcp udp sctp icmp; do check "$n" "$f" "$p"; done; done; done
  for n in "${WORKERS[@]}"; do for f in 4 6; do extra "$n" "$f"; done; done
  echo "world PMTU towards EIP: v4 $(nx "$WORLD" ip -4 route get "$EIP4" | grep -o 'mtu [0-9]*' || echo none), v6 $(nx "$WORLD" ip -6 route get "$EIP6" | grep -o 'mtu [0-9]*' || echo none)"
  local gwmac; gwmac=$(nx "$GW" cat /sys/class/net/eth0/address)
  echo "world neigh: $(nx "$WORLD" ip neigh show "$EIP4" | head -1) | $(nx "$WORLD" ip -6 neigh show "$EIP6" | head -1)  (gateway eth0 = $gwmac)"
  echo "gateway notrack counters: $(nx "$GW" nft list chain inet srv6nat steer | grep -o 'packets [0-9]*' | xargs)"
  echo "RESULT: $PASS PASS / $FAIL FAIL"
  [ "$FAIL" -eq 0 ]
}

case "${1:-all}" in
  all)       ensure_cluster; ensure_image; ensure_world; ensure_pods; dataplane; checks ;;
  dataplane) dataplane ;;
  checks)    checks ;;
  *) echo "usage: $0 [all|dataplane|checks]"; exit 2 ;;
esac
