# shellcheck shell=bash
# Groups of announce mode Service (docs/announcement.md). Sourced by run.sh.
#
#   svc-l2      MetalLB layer 2: protocol matrix, ICMP errors, bulk, failover of
#               the announcing node (graceful: out of gatewayNodeSelector; hard:
#               the node frozen with `docker pause`) and a MetalLB restart, with
#               long-lived TCP sessions
#   svc-switch  Builtin <-> Service on the live base EgressNAT (L2, MetalLB)
#   svc-bgp     MetalLB BGP (FRR-K8s) to an FRR router with ECMP over 3 nodes;
#               world2 sits behind the router on its own docker network
#   svc-drop    packets to the egress IP outside every block are dropped on the
#               receiving node and never loop (BGP and L2 topology)
#   svc-kubevip kube-vip ARP and BGP: the egress IP is a local address on the
#               announcing node(s)
#
# Each group uses its own EgressNAT (announce mode Service) and its own client
# pods on all three nodes, and removes them at the end.

METALLB_VERSION=${METALLB_VERSION:-v0.16.1}
KUBEVIP_VERSION=${KUBEVIP_VERSION:-v1.3.1}
FRR_IMAGE=${FRR_IMAGE:-quay.io/frrouting/frr:10.4.3}  # the FRR of MetalLB's FRR-K8s
ROUTER=${ROUTER:-berth-e2e-router}
WORLD2=${WORLD2:-berth-e2e-world2}
WAN_NET=berth-wan
WAN4_NET=192.168.250.0/24; WAN6_NET=fd42:250::/64
ROUTER_WAN4=192.168.250.254; ROUTER_WAN6=fd42:250::fe
WORLD2_4=192.168.250.10;   WORLD2_6=fd42:250::10
BEIP4=198.51.100.10;       BEIP6=2001:db8:100::10    # MetalLB BGP egress IPs
VBEIP4=198.51.100.20;      VBEIP6=2001:db8:100::20   # kube-vip BGP egress IPs
ASN_ROUTER=64512; ASN_METALLB=64513; ASN_KUBEVIP=64514
SVC_GW_LABEL=berth.dev/svc-gw
NO_FRR_LABEL=berth.dev/no-frr   # takes MetalLB's frr-k8s pod off a node
SVC_LL_INTERVAL=0.5             # echo period of the long-lived sessions (s)
SVC_ECMP_FLOWS=${SVC_ECMP_FLOWS:-24}

svc_ctr_pid() { d inspect -f '{{.State.Pid}}' "$1"; }
# host tools in a container's network namespace (the FRR image has no tcpdump)
ctr_netns() { local c=$1; shift; sudo nsenter -t "$(svc_ctr_pid "$c")" -n "$@"; }
famkw() { if [ "$1" = 4 ]; then echo IPv4; else echo IPv6; fi; }
bracket() { case $1 in *:*) echo "[$1]";; *) echo "$1";; esac; }

# ------------------------------------------------------------ counters ----
nft_counter() { # node name -> packets (0 if absent)
  nx "$1" nft list counter inet berth "$2" 2>/dev/null | awk '/packets/{print $2}' | head -1 | grep . || echo 0
}
# "rx local unsteered" of egress/family on node
svc_counters() { # node egress fam
  echo "$(nft_counter "$1" "rx_v$3_$2") $(nft_counter "$1" "local_v$3_$2") $(nft_counter "$1" "unsteered_v$3_$2")"
}
# snapshot of all nodes: "node:rx:local:unsteered:tunnel_rx ..."; one atomic
# counter dump per node (a packet between separate reads would make the
# counters of one node disagree)
svc_snap() { # egress fam
  local n out=""
  for n in "$CP" "$W1" "$W2"; do
    out+="$n:$(nx "$n" nft list counters table inet berth 2>/dev/null | awk -v e="$1" -v f="$2" '
      /^\tcounter / {name=$2}
      /packets/ {v[name]=$2}
      END {printf "%d:%d:%d:%d", v["rx_v" f "_" e], v["local_v" f "_" e], v["unsteered_v" f "_" e], v["tunnel_rx"]}') "
  done
  echo "$out"
}
# svc_delta <before> <after> <field 1=rx 2=local 3=unsteered 4=tunnel_rx> -> "node:delta ..." (nonzero only)
svc_delta() {
  python3 - "$1" "$2" "$3" <<'EOF'
import sys
def parse(s):
    out = {}
    for item in s.split():
        p = item.split(":")
        out[p[0]] = [int(x) for x in p[1:]]
    return out
a, b, k = parse(sys.argv[1]), parse(sys.argv[2]), int(sys.argv[3]) - 1
print(" ".join("%s:%d" % (n, b[n][k] - a[n][k]) for n in sorted(b) if n in a and b[n][k] != a[n][k]))
EOF
}

# --------------------------------------------------------------- setup ----
svc_label_nodes() { # nodes...: exactly these nodes match the Service-mode selector
  kc label node --all "$SVC_GW_LABEL-" >/dev/null 2>&1
  local n; for n in "$@"; do kc label node "$n" "$SVC_GW_LABEL=true" --overwrite >/dev/null; done
}
# kubeadm labels the control-plane node node.kubernetes.io/exclude-from-external-load-balancers,
# which MetalLB honours (no announcement from it). Groups that want three
# announcing nodes take the label off for their duration.
LB_EXCLUDE=node.kubernetes.io/exclude-from-external-load-balancers
CP_EXCLUDED=""
lb_include_cp() {
  if kc get node "$CP" -o json | jq -e --arg l "$LB_EXCLUDE" '.metadata.labels|has($l)' >/dev/null; then
    CP_EXCLUDED=1; kc label node "$CP" "$LB_EXCLUDE-" >/dev/null
  fi
}
lb_restore_cp() { [ -n "$CP_EXCLUDED" ] && kc label node "$CP" "$LB_EXCLUDE=" --overwrite >/dev/null; CP_EXCLUDED=""; }

# svc_egress_create <name> <eip4> <eip6> [announce.service yaml (one line, flow style)]
svc_egress_create() {
  local name=$1 e4=$2 e6=$3 svc=${4:-} c excl=""
  for c in $POD_CIDRS $SVC_CIDRS; do excl+="    - $c"$'\n'; done
  kc apply -f - >/dev/null <<EOF || die "EgressNAT $name apply failed"
apiVersion: egress.berth.dev/v1alpha1
kind: EgressNAT
metadata: {name: $name}
spec:
  egressIPs: [$e4, $e6]
  podSelector: {matchLabels: {berth-e2e: $name}}
  gatewayNodeSelector: {$SVC_GW_LABEL: "true"}
  announce:
    mode: Service
${svc:+    service: $svc}
  blockSize: $BLOCK_SIZE
  bypassCIDRs: []
  onUnavailable: Drop
  excludedCIDRs:
$excl
EOF
}
svc_egress_delete() {
  kc delete egressnat "$1" --ignore-not-found --wait=true >/dev/null
  wait_until 120 '[ "$(kc get portblocks -o json | jq --arg e "$1" "[.items[]|select(.spec.egressNAT==\$e)]|length")" = 0 ]' ||
    warn "$1: PortBlocks not garbage-collected"
  wait_until 60 '! kc -n "$SYS_NS" get svc "berth-$1" >/dev/null 2>&1' || warn "$1: Service not garbage-collected"
}
svc_pods() { # egress: client pods <egress>-cp/-w1/-w2 selected by it
  local e=$1
  make_pod "$e-cp" "$CP" "$e"; make_pod "$e-w1" "$W1" "$e"; make_pod "$e-w2" "$W2" "$e"
  kcn wait --for=condition=Ready pod "$e-cp" "$e-w1" "$e-w2" --timeout=180s >/dev/null || die "$e pods not ready"
  local n
  for n in "$CP" "$W1" "$W2"; do wait_until 60 'EGRESS=$e has_blocks "$n"' || warn "$e: $n has no blocks"; done
}
svc_pods_delete() { kcn delete pod "$1-cp" "$1-w1" "$1-w2" --ignore-not-found --wait=false >/dev/null 2>&1; }
svc_pod_on() { case $2 in "$CP") echo "$1-cp";; "$W1") echo "$1-w1";; "$W2") echo "$1-w2";; esac; }

svc_assigned() { # egress: condition LoadBalancerAssigned=True
  [ "$(kc get egressnat "$1" -o jsonpath='{.status.conditions[?(@.type=="LoadBalancerAssigned")].status}')" = True ]
}
svc_steering() { kc get egressnat "$1" -o jsonpath='{.status.steeringNodes[*]}'; }

# the steering rules are in front of the local rule, nothing is attracted by berth
svc_dataplane_ok() { # node egress -> prints problems
  local n=$1 e=$2 out="" f rules lf ll
  # every steering rule (fwmark, protocol 83) is evaluated before the first
  # "lookup local" rule, wherever that is (priority 0, or moved, e.g. by Cilium)
  for f in 4 6; do
    rules=$(nx "$n" ip -$f rule show)
    lf=$(echo "$rules" | grep -n 'fwmark.*proto 83' | tail -1 | cut -d: -f1)
    ll=$(echo "$rules" | grep -n 'lookup local' | head -1 | cut -d: -f1)
    if [ -z "$lf" ]; then out+="v$f: no steering rule; "
    elif [ -z "$ll" ] || [ "$lf" -gt "$ll" ]; then out+="v$f: local rule before a steering rule [$(echo "$rules" | grep -e fwmark -e 'lookup local' | tr '\n' '|')]; "; fi
  done
  local ip
  for ip in $(kc get egressnat "$e" -o jsonpath='{.spec.egressIPs[*]}'); do
    nx "$n" ip route show table all proto 83 | grep -q "^$ip dev berth-eip" && out+="route $ip -> berth-eip; "
    nx "$n" ip -6 route show table all proto 83 | grep -q "^$ip dev berth-eip" && out+="route $ip -> berth-eip; "
    [ -n "$(nx "$n" ip neigh show proxy to "$ip")$(nx "$n" ip -6 neigh show proxy to "$ip" 2>/dev/null)" ] && out+="proxy entry for $ip; "
  done
  local steer rc; steer=$(nx "$n" nft list chain inet berth steer 2>&1); rc=$?
  echo "$steer" | grep -q "jump x" || out+="no Service-mode dispatch (nft rc=$rc: $(echo "$steer" | grep -v '^\s*$' | tail -3 | tr '\n\t' '  ' | cut -c1-200)); "
  echo "$out"
}

# ------------------------------------------------------------- traffic ----
# world_listeners <container> <addr4> <addr6>: the echo servers of start_world
# on a second world (single address per family)
world_listeners() {
  local w=$1 a4=$2 a6=$3 spec n=0
  local reply='SYSTEM:read l; echo \$SOCAT_PEERADDR \$SOCAT_PEERPORT'
  for spec in "TCP4-LISTEN:9000,fork,reuseaddr" "TCP6-LISTEN:9000,fork,reuseaddr,ipv6only=1" \
              "UDP4-RECVFROM:9001,fork" "UDP6-RECVFROM:9001,fork,ipv6only=1" \
              "SCTP4-LISTEN:9002,fork,reuseaddr,bind=$a4" "SCTP6-LISTEN:9002,fork,reuseaddr,ipv6only=1,bind=[$a6]"; do
    n=$((n+1)); d exec -d "$w" sh -c "socat -lf /tmp/socat-$n.log -d $spec '$reply'"
  done
  d exec -d "$w" sh -c "socat TCP4-LISTEN:9003,fork,reuseaddr SYSTEM:'head -c $BULK_BYTES /dev/zero'"
  d exec -d "$w" sh -c "socat TCP6-LISTEN:9003,fork,reuseaddr,ipv6only=1 SYSTEM:'head -c $BULK_BYTES /dev/zero'"
  local ll='SYSTEM:while read l; do echo \"\$l \$SOCAT_PEERPORT\"; done'
  d exec -d "$w" sh -c "socat TCP4-LISTEN:9004,fork,reuseaddr '$ll'"
  d exec -d "$w" sh -c "socat TCP6-LISTEN:9004,fork,reuseaddr,ipv6only=1 '$ll'"
  sleep 1
}

# svc_check <group> <egress> <node> <pod> <4|6> <proto> <world-ctr> <dst4> <dst6> [label]
# One flow from the pod; passes when world saw the egress IP and a port of the
# node's blocks, and the counters show where the reply arrived: on the
# owning node itself (local) or on another node that steered it there
# (tunnel_rx of the owner grew). Prints the receiving node to SVC_LAST_RX.
SVC_LAST_RX=""
svc_check() {
  local g=$1 e=$2 n=$3 pod=$4 f=$5 proto=$6 w=$7 dst4=$8 dst6=$9 label=${10:-} eip blocks before after out addr port why="" rx loc sid path
  eip=$(kc get egressnat "$e" -o json | jq -r --arg f "$f" '.spec.egressIPs[]|select(if $f=="6" then test(":") else (test(":")|not) end)')
  blocks=$(EGRESS=$e blocks_of "$n" "$(famkw "$f")" | xargs)
  before=$(svc_snap "$e" "$f")
  if [ "$proto" = icmp ]; then
    local dst=$dst4; [ "$f" = 6 ] && dst=$dst6
    read -r out addr port < <(WORLD=$w ping_seen "$pod" "$f" "$eip" "$dst")
    [ "$out" = reply ] || why+=" no-echo-reply"
  else
    out=$(talk "$pod" "$f" "$proto" "" "$( [ "$f" = 4 ] && echo "$dst4" || echo "$dst6")")
    addr=$(echo "$out" | awk '{print $1}'); port=$(echo "$out" | awk '{print $2}')
    [[ "$port" =~ ^[0-9]+$ ]] || why+=" no-reply"
  fi
  addr=$(canon "$addr")
  after=$(svc_snap "$e" "$f")
  rx=$(svc_delta "$before" "$after" 1); loc=$(svc_delta "$before" "$after" 2); sid=$(svc_delta "$before" "$after" 4)
  [ "$addr" = "$(canon "$eip")" ] || why+=" world-saw=$addr"
  { [[ "$port" =~ ^[0-9]+$ ]] && in_blocks "$port" "$blocks"; } || why+=" port/id=$port-not-in-own-blocks[$blocks]"
  SVC_LAST_RX=$(echo "$rx" | tr ' ' '\n' | sort -t: -k2 -n | tail -1 | cut -d: -f1)
  if [ "${SVC_NOPATH:-0}" = 1 ]; then
    path="other traffic of the egress running: receiving node not attributed (rx [$rx])"
  elif [ -z "$rx" ]; then
    why+=" no-node-counted-the-reply"
  elif [ "$SVC_LAST_RX" = "$n" ]; then
    path="local on $n (local +$(echo "$loc" | tr ' ' '\n' | grep "^$n:" | cut -d: -f2))"
    echo "$loc" | tr ' ' '\n' | grep -q "^$n:" || why+=" received-on-owner-but-local-counter-unchanged"
  else
    path="received on $SVC_LAST_RX, steered to $n (tunnel_rx +$(echo "$sid" | tr ' ' '\n' | grep "^$n:" | cut -d: -f2))"
    echo "$sid" | tr ' ' '\n' | grep -q "^$n:" || why+=" no-tunnel-return-on-owner"
  fi
  if [ -z "$why" ]; then
    mrecord "$g" "${label:-$n v$f $proto}" PASS "world saw $addr port/id $port in [$blocks]; $path"
  else
    mrecord "$g" "${label:-$n v$f $proto}" FAIL "${why# } rx=[$rx] local=[$loc] sid=[$sid] out=$(printf %q "$out")"
  fi
}

svc_matrix() { # group egress world dst4 dst6
  local n pod f p
  for n in "$CP" "$W1" "$W2"; do
    pod=$(svc_pod_on "$2" "$n")
    for f in 4 6; do for p in tcp udp sctp icmp; do svc_check "$1" "$2" "$n" "$pod" "$f" "$p" "$3" "$4" "$5"; done; done
  done
}
svc_icmperr() { # group egress dst4 dst6
  local n pod f dst out
  for n in "$CP" "$W1" "$W2"; do
    pod=$(svc_pod_on "$2" "$n")
    for f in 4 6; do
      dst=$3; [ "$f" = 6 ] && dst="[$4]"
      out=$(kcn exec "$pod" -- sh -c "(echo a; sleep 1; echo b; sleep 2) | timeout 6 socat -T3 - UDP$f:$dst:9999" 2>&1 || true)
      check "$1" "icmperr $n v$f udp closed port" "pod: $(echo "$out" | grep -m1 -o "Connection refused" || echo "$out" | tail -1)" grep -q "Connection refused" <<<"$out"
    done
  done
}
svc_bulk() { # group egress dst4 dst6 world-ctr
  local n pod f dst bytes
  for n in "$CP" "$W1" "$W2"; do
    pod=$(svc_pod_on "$2" "$n")
    for f in 4 6; do
      dst=$3; [ "$f" = 6 ] && dst="[$4]"
      bytes=$(kcn exec "$pod" -- sh -c "timeout 20 socat -T5 -u TCP$f:$dst:9003 - | wc -c" 2>/dev/null | tr -d ' ')
      check "$1" "bulk $n v$f" "got ${bytes:-0} bytes" test "${bytes:-0}" = "$BULK_BYTES"
    done
  done
  echo "    $5 PMTU towards the egress IPs: v4 $(nx "$5" ip -4 route get "$(kc get egressnat "$2" -o jsonpath='{.spec.egressIPs[0]}')" | grep -o 'mtu [0-9]*' || echo none), v6 $(nx "$5" ip -6 route get "$(kc get egressnat "$2" -o jsonpath='{.spec.egressIPs[1]}')" | grep -o 'mtu [0-9]*' || echo none)"
}

# long-lived TCP echo sessions (uptime-stamped): svc_ll_start <pod> <4|6> <dst> <tag>
svc_ll_start() {
  local pod=$1 f=$2 dst=$3 tag=$4
  put_file "$pod" "/tmp/sl-$tag-$f.sh" <<EOF
i=0
while :; do
  i=\$((i+1)); echo \$i
  read r || exit 1
  echo "\$(cut -d' ' -f1 /proc/uptime) \$r" >> /tmp/sl-$tag-$f.log
  sleep $SVC_LL_INTERVAL
done
EOF
  kcn exec "$pod" -- sh -c "rm -f /tmp/sl-$tag-$f.log; setsid socat TCP$f:$(bracket "$dst"):9004 SYSTEM:'sh /tmp/sl-$tag-$f.sh' >/dev/null 2>&1 & echo \$! > /tmp/sl-$tag-$f.pid"
}
# "alive|dead <distinct world ports> <longest gap> <last uptime> <world port> <lines>"
svc_ll_stats() { # pod f tag
  kcn exec "$1" -- sh -c "$PID_ALIVE; l=/tmp/sl-$3-$2.log; pid_alive \$(cat /tmp/sl-$3-$2.pid) && echo alive || echo dead
    awk '{print \$3}' \$l | sort -u | wc -l
    awk 'NR>1 && \$1-p>m {m=\$1-p} {p=\$1} END{printf \"%.2f\\n\", m+0}' \$l
    tail -1 \$l | awk '{print \$1, \$3}'; wc -l < \$l" 2>/dev/null | xargs
}
svc_ll_stop() { kcn exec "$1" -- sh -c "kill \$(cat /tmp/sl-$3-$2.pid) 2>/dev/null; true" >/dev/null 2>&1; }
# svc_ll_check <group> <name> <pod> <f> <tag> <t-event (uptime)> <gap bound s>: alive, one
# world port, longest gap within bound, still echoing after the event
svc_ll_check() {
  local g=$1 name=$2 pod=$3 f=$4 tag=$5 tev=$6 bound=$7 st alive ports gap last wport lines now
  now=$(uptime_now)
  st=$(svc_ll_stats "$pod" "$f" "$tag"); read -r alive ports gap last wport lines <<<"$st"
  check "$g" "$name" "$alive, $ports world port(s) ($wport), longest gap ${gap}s (bound ${bound}s), $lines echoes, last $(fsub "${last:-0}" "$now")s ago, event at $(fsub "$tev" "$now")s" \
    bash -c "$(declare -f fle); [ '$alive' = alive ] && [ '$ports' = 1 ] && fle '${gap:-99}' '$bound' && fle '$tev' '${last:-0}' && fle '$now' \"\$(python3 -c 'print(${last:-0} + 3)')\""
}

# ------------------------------------------------------------- MetalLB ----
metallb_install() {
  kc get ns metallb-system >/dev/null 2>&1 && kc -n metallb-system get deploy controller >/dev/null 2>&1 && return 0
  log "installing MetalLB $METALLB_VERSION (FRR-K8s mode: dual-stack BGP)"
  kc apply -f "https://raw.githubusercontent.com/metallb/metallb/$METALLB_VERSION/config/manifests/metallb-frr-k8s.yaml" >/dev/null || die "MetalLB install failed"
  # frr-k8s can be taken off a node with $NO_FRR_LABEL (BGP withdrawal test)
  kc -n metallb-system patch ds frr-k8s-daemon --type=json -p "[{\"op\":\"add\",\"path\":\"/spec/template/spec/affinity\",\"value\":{\"nodeAffinity\":{\"requiredDuringSchedulingIgnoredDuringExecution\":{\"nodeSelectorTerms\":[{\"matchExpressions\":[{\"key\":\"$NO_FRR_LABEL\",\"operator\":\"DoesNotExist\"}]}]}}}}]" >/dev/null ||
    warn "could not patch frr-k8s-daemon"
  kc -n metallb-system rollout status deploy/controller --timeout=300s >/dev/null || die "MetalLB controller not ready"
  kc -n metallb-system rollout status ds/speaker --timeout=300s >/dev/null || die "MetalLB speaker not ready"
  kc -n metallb-system rollout status ds/frr-k8s-daemon --timeout=300s >/dev/null || die "frr-k8s not ready"
  echo "    MetalLB: $(kc -n metallb-system get deploy controller -o jsonpath='{.spec.template.spec.containers[0].image}'), $(kc -n metallb-system get ds frr-k8s-daemon -o jsonpath='{.spec.template.spec.containers[*].image}' | tr ' ' '\n' | grep frr: | head -1)"
}
metallb_apply() { # yaml on stdin; the webhook needs a moment after the install
  local y; y=$(cat); local i
  for i in $(seq 30); do kc apply -f - >/dev/null 2>&1 <<<"$y" && return 0; sleep 4; done
  kc apply -f - <<<"$y" || die "MetalLB configuration rejected"
}
metallb_uninstall() {
  kc get ns metallb-system >/dev/null 2>&1 || return 0
  log "removing MetalLB"
  kc delete -f "https://raw.githubusercontent.com/metallb/metallb/$METALLB_VERSION/config/manifests/metallb-frr-k8s.yaml" --ignore-not-found --wait=true >/dev/null 2>&1
  wait_until 180 '! kc get ns metallb-system >/dev/null 2>&1'
}
metallb_l2_config() { # addresses...
  local a list=""; for a in "$@"; do list+="$a,"; done
  metallb_apply <<EOF
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: berth-l2, namespace: metallb-system}
spec: {addresses: [${list%,}], autoAssign: false}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: berth-l2, namespace: metallb-system}
spec: {ipAddressPools: [berth-l2]}
EOF
}
metallb_bgp_config() {
  metallb_apply <<EOF
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: berth-bgp, namespace: metallb-system}
spec: {addresses: [$BEIP4/32, $BEIP6/128], autoAssign: false}
---
apiVersion: metallb.io/v1beta1
kind: BGPAdvertisement
metadata: {name: berth-bgp, namespace: metallb-system}
spec: {ipAddressPools: [berth-bgp]}
---
apiVersion: metallb.io/v1beta2
kind: BGPPeer
metadata: {name: router4, namespace: metallb-system}
spec: {myASN: $ASN_METALLB, peerASN: $ASN_ROUTER, peerAddress: $ROUTER_K4}
---
apiVersion: metallb.io/v1beta2
kind: BGPPeer
metadata: {name: router6, namespace: metallb-system}
spec: {myASN: $ASN_METALLB, peerASN: $ASN_ROUTER, peerAddress: $ROUTER_K6}
EOF
}
# the node MetalLB / kube-vip announces an L2 address from, as world sees it
l2_owner() { # addr
  local mac n
  mac=$(nx "$WORLD" ip neigh show "$1" | grep -o 'lladdr [0-9a-f:]*' | awk '{print $2}')
  for n in "$CP" "$W1" "$W2"; do [ "${NODE_MAC[$n]}" = "$mac" ] && { echo "$n"; return; }; done
  echo "${mac:-none}"
}
l2_refresh() { # addr: make world resolve it now (a ping) and print the owner
  local f=4; [[ $1 == *:* ]] && f=6
  nx "$WORLD" ip neigh flush to "$1" >/dev/null 2>&1
  nx "$WORLD" ping -"$f" -c1 -W1 "$1" >/dev/null 2>&1
  l2_owner "$1"
}

# ------------------------------------------------------ BGP topology ----
bgp_topology_up() {
  if ! d network inspect "$WAN_NET" >/dev/null 2>&1; then
    d network create --ipv6 --subnet "$WAN4_NET" --subnet "$WAN6_NET" "$WAN_NET" >/dev/null || die "docker network $WAN_NET"
  fi
  local dir="$HERE/.router"; mkdir -p "$dir"
  cat >"$dir/daemons" <<EOF
zebra=yes
bgpd=yes
vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
bgpd_options="   -A 127.0.0.1"
EOF
  cat >"$dir/frr.conf" <<EOF
frr defaults datacenter
hostname router
log stdout informational
router bgp $ASN_ROUTER
 bgp router-id $ROUTER_WAN4
 no bgp ebgp-requires-policy
 bgp bestpath as-path multipath-relax
 ! MetalLB ($ASN_METALLB) or kube-vip ($ASN_KUBEVIP) on the nodes, whichever runs
 neighbor CLUSTER peer-group
 neighbor CLUSTER remote-as external
 bgp listen range $KIND_NET4 peer-group CLUSTER
 bgp listen range $KIND_NET6 peer-group CLUSTER
 address-family ipv4 unicast
  maximum-paths 8
  neighbor CLUSTER activate
 exit-address-family
 address-family ipv6 unicast
  maximum-paths 8
  neighbor CLUSTER activate
 exit-address-family
EOF
  d rm -f "$ROUTER" "$WORLD2" >/dev/null 2>&1
  log "starting FRR router $ROUTER ($ROUTER_K4/$ROUTER_K6 on kind, $ROUTER_WAN4/$ROUTER_WAN6 on $WAN_NET; ECMP with L4 hash) and $WORLD2 ($WORLD2_4/$WORLD2_6)"
  d run -d --name "$ROUTER" --hostname router --network kind --ip "$ROUTER_K4" --ip6 "$ROUTER_K6" \
    --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.fib_multipath_hash_policy=1 --sysctl net.ipv6.fib_multipath_hash_policy=1 \
    --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.conf.default.rp_filter=0 \
    -v "$dir:/etc/frr" "$FRR_IMAGE" >/dev/null || die "router failed"
  d network connect --ip "$ROUTER_WAN4" --ip6 "$ROUTER_WAN6" "$WAN_NET" "$ROUTER" || die "router: connect $WAN_NET"
  d run -d --init --name "$WORLD2" --hostname world2 --network "$WAN_NET" --ip "$WORLD2_4" --ip6 "$WORLD2_6" \
    --cap-add NET_ADMIN --cap-add NET_RAW "$TOOLS_IMAGE" sleep infinity >/dev/null || die "world2 failed"
  nx "$WORLD2" ip route replace default via "$ROUTER_WAN4" || die "world2 route"
  nx "$WORLD2" ip -6 route replace default via "$ROUTER_WAN6" || die "world2 route6"
  world_listeners "$WORLD2" "$WORLD2_4" "$WORLD2_6"
  # the nodes reach the WAN through the router (in a real network it would be their default gateway)
  local n
  for n in "$CP" "${WORKERS[@]}"; do
    nx "$n" ip route replace "$WAN4_NET" via "$ROUTER_K4" || die "$n: route to $WAN4_NET"
    nx "$n" ip -6 route replace "$WAN6_NET" via "$ROUTER_K6" || die "$n: route to $WAN6_NET"
  done
  wait_until 30 'nx "$ROUTER" vtysh -c "show bgp summary" >/dev/null 2>&1' || die "FRR on the router did not start"
  ROUTER_WAN_DEV=$(nx "$ROUTER" ip -o -4 addr show to "$ROUTER_WAN4" | awk '{print $2}')
}
bgp_topology_down() {
  d rm -f "$ROUTER" "$WORLD2" >/dev/null 2>&1
  local n
  for n in "$CP" "${WORKERS[@]}"; do
    nx "$n" ip route del "$WAN4_NET" >/dev/null 2>&1; nx "$n" ip -6 route del "$WAN6_NET" >/dev/null 2>&1
  done
  d network rm "$WAN_NET" >/dev/null 2>&1
}
# node of a router next hop (an address of the node, or an IPv6 link-local
# address resolved through the router's neighbour table)
router_hop_node() { # via
  local via=$1 n mac=""
  for n in "$CP" "$W1" "$W2"; do
    if [ "$via" = "${NODE_IP4[$n]}" ] || [ "$(canon "$via")" = "$(canon "${NODE_IP6[$n]}")" ]; then echo "$n"; return; fi
  done
  case $via in fe80:*) mac=$(nx "$ROUTER" ip -6 neigh show "$via" | grep -o 'lladdr [0-9a-f:]*' | awk '{print $2}');; esac
  for n in "$CP" "$W1" "$W2"; do [ -n "$mac" ] && [ "${NODE_MAC[$n]}" = "$mac" ] && { echo "$n"; return; }; done
  echo "${via:-none}"
}
router_nexthops() { # addr -> sorted node names of the router's (ECMP) route
  local f=-4 v out=""
  [[ $1 == *:* ]] && f=-6
  for v in $(nx "$ROUTER" ip "$f" route show "$1" 2>/dev/null | grep -o 'via [0-9a-f:.]*' | awk '{print $2}'); do
    out+="$(router_hop_node "$v") "
  done
  echo "$out" | tr ' ' '\n' | grep . | sort | xargs
}
# ======================================================== group svc-l2 ====
phase_svc_l2() {
  local g=svc-l2 e=sl2 n f a4 a6 st t
  log "group $g: MetalLB layer 2, egress $e ($SEIP4 / $SEIP6), announcing candidates $W1 $W2"
  metallb_install
  metallb_l2_config "$SEIP4/32" "$SEIP6/128" "$EIP4/32" "$EIP6/128"
  svc_label_nodes "$W1" "$W2"
  svc_egress_create "$e" "$SEIP4" "$SEIP6"
  svc_pods "$e"
  wait_until 90 'svc_assigned "$e" && [ "$(svc_steering "$e")" = "$W1 $W2" ]'
  check $g "LoadBalancer Service assigned both egress IPs" "$(kc get egressnat $e -o jsonpath='{.status.conditions[?(@.type=="LoadBalancerAssigned")].message}'); steeringNodes [$(svc_steering $e)]" \
    bash -c "[ '$(svc_assigned $e && echo y)' = y ] && [ '$(svc_steering $e)' = '$W1 $W2' ]"
  local svcj; svcj=$(kc -n "$SYS_NS" get svc "berth-$e" -o json)
  check $g "Service: LoadBalancer, eTP Local, no node ports, dual-stack, selector-less" \
    "$(jq -c '{type:.spec.type,etp:.spec.externalTrafficPolicy,np:.spec.allocateLoadBalancerNodePorts,fam:.spec.ipFamilies,sel:.spec.selector,ingress:[.status.loadBalancer.ingress[].ip],ann:.metadata.annotations["metallb.io/loadBalancerIPs"]}' <<<"$svcj")" \
    jq -e '.spec.type=="LoadBalancer" and .spec.externalTrafficPolicy=="Local" and .spec.allocateLoadBalancerNodePorts==false and (.spec.ipFamilies|length)==2 and .spec.selector==null' <<<"$svcj"
  check $g "Service labelled service-proxy-name=berth" "$(jq -c '.metadata.labels' <<<"$svcj")" \
    jq -e '.metadata.labels["service.kubernetes.io/service-proxy-name"]=="berth"' <<<"$svcj"
  # kube-proxy (any mode) programs nothing for the egress IPs: no iptables /
  # nftables rule mentions them, IPVS does not bind them to kube-ipvs0
  local kp="" n2 hits
  for n2 in "$CP" "$W1" "$W2"; do
    hits=$(nsh "$n2" "{ iptables-save 2>/dev/null; ip6tables-save 2>/dev/null; nft list table ip kube-proxy 2>/dev/null; nft list table ip6 kube-proxy 2>/dev/null; ip addr show kube-ipvs0 2>/dev/null; } | grep -c -F -e '$SEIP4' -e '$(canon "$SEIP6")' -e '$SEIP6'")
    [ "${hits:-0}" = 0 ] || kp+="$n2:$hits "
  done
  check $g "kube-proxy programs nothing for the egress IPs" "${kp:-no rule or kube-ipvs0 address on any node}" test -z "$kp"
  local eps want; eps=$(kc -n "$SYS_NS" get endpointslices -l "kubernetes.io/service-name=berth-$e" -o json | jq -r '.items[].endpoints[]|"\(.nodeName)=\(.conditions.ready)"' | sort -u | xargs)
  want=$(printf '%s\n' "$W1=true" "$W2=true" | sort -u | xargs)
  check $g "EndpointSlices: the eligible nodes, ready" "$eps" test "$eps" = "$want"
  # the agents apply after they saw the assignment in the status
  local t0c; t0c=$(now)
  wait_until 30 '[ -z "$(svc_dataplane_ok "$W1" "$e")$(svc_dataplane_ok "$W2" "$e")" ]'
  for n in "$W1" "$W2"; do
    local p; p=$(svc_dataplane_ok "$n" "$e")
    [ -n "$p" ] && { echo "    $n agent log (last 8 lines):"; kc -n "$SYS_NS" logs "$(agent_pod "$n")" --tail=8 2>&1 | cut -c1-300 | sed 's/^/      /'; }
    check $g "$n: steering rules before the local rule, no attraction by berth" "${p:-ok} (converged within $(( $(now) - t0c ))s of the status)" test -z "$p"
  done
  local cpj; cpj=$(nx "$CP" nft list chain inet berth steer 2>/dev/null | grep -c "$SEIP4")
  check $g "$CP (not eligible) does not steer $SEIP4" "rules for it in the steer chain: $cpj" test "$cpj" = 0
  a4=$(l2_refresh "$SEIP4"); a6=$(l2_refresh "$SEIP6")
  check $g "MetalLB announces from an eligible node" "world: $SEIP4 -> $a4, $SEIP6 -> $a6" bash -c "[[ ' $W1 $W2 ' == *' $a4 '* ]] && [[ ' $W1 $W2 ' == *' $a6 '* ]]"

  svc_matrix $g "$e" "$WORLD" "$WORLD4" "$WORLD6"
  svc_icmperr $g "$e" "$WORLD4" "$WORLD6"
  svc_bulk $g "$e" "$WORLD4" "$WORLD6" "$WORLD"

  # ---- failover 1 (graceful): the v4 announcer leaves gatewayNodeSelector
  svc_l2_failover $g "$e" graceful
  # ---- failover 2 (hard): the v4 announcer is frozen (docker pause)
  svc_l2_failover $g "$e" pause
  # ---- MetalLB restart (speaker + controller) under sessions
  svc_l2_metallb_restart $g "$e"
  svc_metrics_check $g "$e" "$W1 $W2"
  svc_pods_delete "$e"
  svc_egress_delete "$e"
}

svc_metrics_check() { # group egress "steering nodes"
  local g=$1 e=$2 steer=$3 n v out="" t
  for n in "$CP" "$W1" "$W2"; do
    t=$(mscrape "$n" 2>/dev/null) || { out+="$n: scrape failed; "; continue; }
    v=$(python3 "$METRIC" sum berth_node_is_gateway "egress=$e" <<<"$t")
    if [[ " $steer " == *" $n "* ]]; then
      [ "$v" = 1 ] || out+="$n is_gateway=$v; "
      [ "$(python3 "$METRIC" count berth_steering_packets_total "egress=$e" <<<"$t")" -ge 3 ] || out+="$n: no steering_packets series; "
      v=$(python3 "$METRIC" sum berth_steering_packets_total "egress=$e" "result=received" <<<"$t"); [ "${v%.*}" -gt 0 ] 2>/dev/null || out+="$n received=$v; "
    else
      [ "$v" = 0 ] || out+="$n is_gateway=$v; "
    fi
  done
  t=$(mscrape controller)
  [ "$(python3 "$METRIC" sum berth_egress_announce_mode "egress=$e" "mode=Service" <<<"$t")" = 1 ] || out+="announce_mode; "
  [ "$(python3 "$METRIC" sum berth_egress_lb_ip_assigned "egress=$e" <<<"$t")" = 2 ] || out+="lb_ip_assigned; "
  [ "$(python3 "$METRIC" sum berth_egress_steering_nodes "egress=$e" <<<"$t")" = "$(echo $steer | wc -w)" ] || out+="steering_nodes; "
  check "$g" "metrics: is_gateway on the steering nodes, steering_packets, controller announce/LB/steering series" "${out:-ok}" test -z "$out"
}

# the host side of a kind node's eth0 veth (on the docker bridge)
node_host_veth() {
  local idx; idx=$(nx "$1" cat /sys/class/net/eth0/iflink)
  ip -o link | awk -F': ' -v i="$idx" '$1==i {sub(/@.*/, "", $2); print $2}'
}

# svc_l2_failover <group> <egress> graceful|pause
svc_l2_failover() {
  local g=$1 e=$2 how=$3 a4 a6 other pods=() pod f tag=fo-$3 t_ev t_moved n4 st veth=
  a4=$(l2_refresh "$SEIP4"); a6=$(l2_refresh "$SEIP6")
  other=$W1; [ "$a4" = "$W1" ] && other=$W2
  log "group $g: failover ($how$( [ "$how" = pause ] && echo ": node frozen and its link cut") ) of the $SEIP4 announcer $a4 ($SEIP6: $a6) with long-lived sessions from $CP and $other"
  pods=("$(svc_pod_on "$e" "$CP")" "$(svc_pod_on "$e" "$other")")
  for pod in "${pods[@]}"; do svc_ll_start "$pod" 4 "$WORLD4" "$tag"; svc_ll_start "$pod" 6 "$WORLD6" "$tag"; done
  sleep 4
  t_ev=$(uptime_now)
  if [ "$how" = graceful ]; then
    kc label node "$a4" "$SVC_GW_LABEL-" >/dev/null
  else
    # a dead node: processes frozen and (the kernel keeps forwarding in a
    # paused container) its link cut on the host side of its veth
    veth=$(node_host_veth "$a4")
    d pause "$a4" >/dev/null || warn "docker pause $a4 failed"
    sudo ip link set "$veth" down || warn "cutting $a4's link ($veth) failed"
  fi
  wait_until 60 '[ "$(l2_owner "$SEIP4")" = "$other" ]'
  t_moved=$(uptime_now)
  n4=$(l2_owner "$SEIP4")
  check "$g" "$how: $SEIP4 moved to $other" "world: $SEIP4 -> $n4 after $(fsub "$t_moved" "$t_ev")s" test "$n4" = "$other"
  sleep 8
  for pod in "${pods[@]}"; do for f in 4 6; do
    svc_ll_check "$g" "$how: est. TCP v$f $pod survives" "$pod" "$f" "$tag" "$t_moved" 20
  done; done
  svc_check "$g" "$e" "$CP" "$(svc_pod_on "$e" "$CP")" 4 tcp "$WORLD" "$WORLD4" "$WORLD6" "$how: new conn $CP v4 tcp"
  svc_check "$g" "$e" "$other" "$(svc_pod_on "$e" "$other")" 6 udp "$WORLD" "$WORLD4" "$WORLD6" "$how: new conn $other v6 udp"
  if [ "$how" = graceful ]; then
    st=$(svc_steering "$e")
    check "$g" "$how: status.steeringNodes without $a4" "[$st]" test "$st" = "$other"
    kc label node "$a4" "$SVC_GW_LABEL=true" --overwrite >/dev/null
  else
    sudo ip link set "$veth" up
    d unpause "$a4" >/dev/null
    wait_until 120 '[ "$(kc get node "$a4" -o jsonpath="{.status.conditions[?(@.type==\"Ready\")].status}")" = True ]'
  fi
  wait_until 90 '[ "$(svc_steering "$e")" = "$W1 $W2" ]'
  sleep 5
  for pod in "${pods[@]}"; do for f in 4 6; do
    svc_ll_check "$g" "$how: est. TCP v$f $pod after $a4 is back" "$pod" "$f" "$tag" "$t_moved" 20
    svc_ll_stop "$pod" "$f" "$tag"
  done; done
  svc_check "$g" "$e" "$a4" "$(svc_pod_on "$e" "$a4")" 4 tcp "$WORLD" "$WORLD4" "$WORLD6" "$how: new conn $a4 v4 tcp after it is back"
}

svc_l2_metallb_restart() { # group egress
  local g=$1 e=$2 pods=() pod f tag=mlb t0 t1 n
  pods=("$(svc_pod_on "$e" "$CP")" "$(svc_pod_on "$e" "$W1")" "$(svc_pod_on "$e" "$W2")")
  log "group $g: MetalLB speaker + controller restart with long-lived sessions from all nodes"
  for pod in "${pods[@]}"; do svc_ll_start "$pod" 4 "$WORLD4" "$tag"; svc_ll_start "$pod" 6 "$WORLD6" "$tag"; done
  sleep 4
  t0=$(uptime_now)
  kc -n metallb-system rollout restart ds/speaker deploy/controller >/dev/null
  kc -n metallb-system rollout status ds/speaker --timeout=300s >/dev/null && kc -n metallb-system rollout status deploy/controller --timeout=300s >/dev/null
  local rc=$?
  t1=$(uptime_now)
  check "$g" "MetalLB restart completed" "rc=$rc in $(fsub "$t1" "$t0")s; world: $SEIP4 -> $(l2_owner "$SEIP4"), $SEIP6 -> $(l2_owner "$SEIP6")" test "$rc" = 0
  sleep 8
  for pod in "${pods[@]}"; do for f in 4 6; do
    svc_ll_check "$g" "MetalLB restart: est. TCP v$f $pod" "$pod" "$f" "$tag" "$t1" 20
    svc_ll_stop "$pod" "$f" "$tag"
  done; done
  wait_until 60 'svc_assigned "$e"'
  check "$g" "MetalLB restart: still assigned" "$(kc get egressnat $e -o jsonpath='{.status.conditions[?(@.type=="LoadBalancerAssigned")].reason}')" svc_assigned "$e"
  for pod in "${pods[@]}"; do
    n=$(kcn get pod "$pod" -o jsonpath='{.spec.nodeName}')
    svc_check "$g" "$e" "$n" "$pod" 6 tcp "$WORLD" "$WORLD4" "$WORLD6" "MetalLB restart: new conn $n v6 tcp"
  done
}

# ==================================================== group svc-switch ====
# The base EgressNAT (Builtin, gateway elected) is switched to Service and
# back while long-lived sessions run; blocks must not be released.
phase_svc_switch() {
  local g=svc-switch pod f tag=sw t_ev blk0 blk1 gw0 a4 st
  log "group $g: base EgressNAT $EGRESS Builtin -> Service -> Builtin under long-lived sessions"
  metallb_install
  metallb_l2_config "$SEIP4/32" "$SEIP6/128" "$EIP4/32" "$EIP6/128"
  gw0=$(gateway_node)
  lb_include_cp
  svc_label_nodes "$CP" "$W1" "$W2"
  local pods=(client-w1 client-w2 client-cp)
  for pod in "${pods[@]}"; do svc_ll_start "$pod" 4 "$WORLD4" "$tag"; svc_ll_start "$pod" 6 "$WORLD6" "$tag"; done
  sleep 4
  blk0=$(rs_blocks_snapshot)
  t_ev=$(uptime_now)
  kc patch egressnat "$EGRESS" --type=json -p "[{\"op\":\"add\",\"path\":\"/spec/announce\",\"value\":{\"mode\":\"Service\"}},{\"op\":\"replace\",\"path\":\"/spec/gatewayNodeSelector\",\"value\":{\"$SVC_GW_LABEL\":\"true\"}}]" >/dev/null
  wait_until 90 'svc_assigned "$EGRESS" && [ "$(svc_steering "$EGRESS" | wc -w)" = 3 ] && [ -z "$(gateway_node)" ]'
  a4=$(l2_refresh "$EIP4")
  local asg holder gwn; asg=$(svc_assigned "$EGRESS" && echo yes); holder=$(kc -n "$SYS_NS" get lease "berth-gw-$EGRESS" -o jsonpath='{.spec.holderIdentity}'); gwn=$(gateway_node)
  check $g "-> Service: assigned, 3 steering nodes, no gateway, lease released" \
    "assigned=${asg:-no}, steering [$(svc_steering "$EGRESS")], gatewayNode '$gwn', lease holder '$holder', world $EIP4 -> $a4" \
    test "${asg:-no}:$(svc_steering "$EGRESS" | wc -w):$gwn:$holder" = "yes:3::"
  local leftovers; leftovers=$(nsh "$gw0" "ip link show berth-eip 2>/dev/null | head -1; ip neigh show proxy; ip -6 neigh show proxy")
  check $g "-> Service: old gateway $gw0 removed proxy entries and berth-eip" "[$(echo "$leftovers" | xargs)]" test -z "$leftovers"
  sleep 8
  for pod in "${pods[@]}"; do for f in 4 6; do
    svc_ll_check "$g" "-> Service: est. TCP v$f $pod" "$pod" "$f" "$tag" "$t_ev" 25
  done; done
  blk1=$(rs_blocks_snapshot)
  check $g "-> Service: PortBlocks same names+UIDs" "$(echo "$blk0" | wc -w) blocks" test "$blk0" = "$blk1"
  local n
  for n in "$CP" "$W1" "$W2"; do SVC_NOPATH=1 svc_check "$g" "$EGRESS" "$n" "$(client_pod_on "$n")" 4 tcp "$WORLD" "$WORLD4" "$WORLD6" "-> Service: new conn $n v4 tcp"; done

  t_ev=$(uptime_now)
  kc patch egressnat "$EGRESS" --type=json -p "[{\"op\":\"remove\",\"path\":\"/spec/announce\"},{\"op\":\"replace\",\"path\":\"/spec/gatewayNodeSelector\",\"value\":{\"$GW_LABEL\":\"true\"}}]" >/dev/null
  wait_until 90 '[ -n "$(gateway_node)" ] && ! kc -n "$SYS_NS" get svc "berth-$EGRESS" >/dev/null 2>&1'
  sleep 3
  a4=$(l2_owner "$EIP4")
  st=$(kc get egressnat "$EGRESS" -o json | jq -c '{gw:.status.gatewayNode,steer:.status.steeringNodes,lb:.status.loadBalancer}')
  check $g "-> Builtin: gateway elected, Service deleted, world follows the gateway" "$st; world $EIP4 -> $a4" \
    bash -c "[ -n '$(gateway_node)' ] && [ '$a4' = '$(gateway_node)' ] && ! kubectl --kubeconfig '$KCFG' -n '$SYS_NS' get svc 'berth-$EGRESS' >/dev/null 2>&1"
  sleep 8
  for pod in "${pods[@]}"; do for f in 4 6; do
    svc_ll_check "$g" "-> Builtin: est. TCP v$f $pod" "$pod" "$f" "$tag" "$t_ev" 25
    svc_ll_stop "$pod" "$f" "$tag"
  done; done
  blk1=$(rs_blocks_snapshot)
  check $g "-> Builtin: PortBlocks same names+UIDs" "$(echo "$blk0" | wc -w) blocks" test "$blk0" = "$blk1"
  for n in "$W1" "$W2"; do matrix_check "$g" "$n" "$(client_pod_on "$n")" 6 tcp; done
  kc label node --all "$SVC_GW_LABEL-" >/dev/null 2>&1
  lb_restore_cp
}

# ======================================================= group svc-bgp ====
phase_svc_bgp() {
  local g=svc-bgp e=sbgp n
  log "group $g: MetalLB BGP (FRR-K8s) -> FRR router ($ASN_ROUTER) with ECMP, egress $e ($BEIP4 / $BEIP6), all three nodes announce"
  metallb_install
  bgp_topology_up
  metallb_bgp_config
  lb_include_cp
  svc_label_nodes "$CP" "$W1" "$W2"
  svc_egress_create "$e" "$BEIP4" "$BEIP6"
  svc_pods "$e"
  wait_until 120 'svc_assigned "$e" && [ "$(svc_steering "$e" | wc -w)" = 3 ] && [ "$(router_nexthops "$BEIP4" | wc -w)" = 3 ] && [ "$(router_nexthops "$BEIP6" | wc -w)" = 3 ]'
  local asg; asg=$(svc_assigned "$e" && echo yes)
  check $g "assigned, 3 steering nodes" "assigned=${asg:-no}, steering [$(svc_steering "$e")]" test "${asg:-no}:$(svc_steering "$e" | wc -w)" = "yes:3"
  check $g "router: ECMP route for $BEIP4 via 3 nodes" "$(nx "$ROUTER" ip -4 route show "$BEIP4" | tr '\n' ' ')" test "$(router_nexthops "$BEIP4" | wc -w)" = 3
  check $g "router: ECMP route for $BEIP6 via 3 nodes" "$(nx "$ROUTER" ip -6 route show "$BEIP6" | tr '\n' ' ')" test "$(router_nexthops "$BEIP6" | wc -w)" = 3
  local t0c; t0c=$(now)
  wait_until 30 '[ -z "$(svc_dataplane_ok "$CP" "$e")$(svc_dataplane_ok "$W1" "$e")$(svc_dataplane_ok "$W2" "$e")" ]'
  for n in "$CP" "$W1" "$W2"; do
    local p; p=$(svc_dataplane_ok "$n" "$e")
    [ -n "$p" ] && { echo "    $n agent log (last 8 lines):"; kc -n "$SYS_NS" logs "$(agent_pod "$n")" --tail=8 2>&1 | cut -c1-300 | sed 's/^/      /'; }
    check $g "$n: steering rules before the local rule, no attraction by berth" "${p:-ok} (converged within $(( $(now) - t0c ))s of the status)" test -z "$p"
  done
  svc_matrix $g "$e" "$WORLD2" "$WORLD2_4" "$WORLD2_6"
  svc_ecmp_flows $g "$e"
  svc_icmperr $g "$e" "$WORLD2_4" "$WORLD2_6"
  svc_bulk $g "$e" "$WORLD2_4" "$WORLD2_6" "$WORLD2"
  svc_bgp_withdraw $g "$e" label
  svc_bgp_withdraw $g "$e" frr
  svc_metrics_check $g "$e" "$CP $W1 $W2"
  lb_restore_cp
}

# Sequential TCP flows (v4 and v6) from the pod on W1, nothing else talking to
# the egress IP: every flow's replies must be counted (rx) by exactly one
# node, and the owner W1 either kept them (its local counter) or got them over
# the tunnel (its tunnel_rx); the distribution over the nodes is the router's ECMP hash.
svc_ecmp_flows() { # group egress
  local g=$1 e=$2 pod f i before after out port okc tot per local steered rxn conf bad
  pod=$(svc_pod_on "$e" "$W1")
  for f in 4 6; do
    local dst=$WORLD2_4; [ "$f" = 6 ] && dst="[$WORLD2_6]"
    local -A cnt=(); okc=0; tot=0; local=0; steered=0; conf=0; bad=""
    local tbefore tafter; tbefore=$(svc_snap "$e" "$f")
    for i in $(seq "$SVC_ECMP_FLOWS"); do
      before=$(svc_snap "$e" "$f")
      out=$(kcn exec "$pod" -- sh -c "(echo hi; sleep 0.3) | timeout 4 socat -T2 - TCP$f:$dst:9000" 2>&1 | tail -1)
      after=$(svc_snap "$e" "$f")
      tot=$((tot+1)); port=$(echo "$out" | awk '{print $2}')
      [[ "$port" =~ ^[0-9]+$ ]] || { bad+="flow$i:no-reply "; continue; }
      okc=$((okc+1))
      rxn=$(svc_delta "$before" "$after" 1 | tr ' ' '\n' | grep . | cut -d: -f1)
      if [ "$(echo "$rxn" | grep -c .)" != 1 ]; then bad+="flow$i:rx-on[$(echo $rxn)] "; continue; fi
      cnt[$rxn]=$(( ${cnt[$rxn]:-0} + 1 ))
      if [ "$rxn" = "$W1" ]; then
        local=$((local+1))
        svc_delta "$before" "$after" 2 | tr ' ' '\n' | grep -q "^$W1:" && conf=$((conf+1)) || bad+="flow$i:local-counter-unchanged "
      else
        steered=$((steered+1))
        svc_delta "$before" "$after" 4 | tr ' ' '\n' | grep -q "^$W1:" && conf=$((conf+1)) || bad+="flow$i:via-$rxn-but-no-tunnel_rx-on-$W1 "
      fi
    done
    tafter=$(svc_snap "$e" "$f")
    per=""; for n in "$CP" "$W1" "$W2"; do per+="$n=${cnt[$n]:-0} "; done
    check "$g" "ECMP v$f: $SVC_ECMP_FLOWS TCP flows from $W1 all answered" "$okc/$tot ok ${bad:+($bad)}" test "$okc" = "$tot"
    check "$g" "ECMP v$f: replies arrived on >= 2 different nodes" "flows per receiving node: $per" test "$( for n in "$CP" "$W1" "$W2"; do [ "${cnt[$n]:-0}" -gt 0 ] && echo x; done | wc -l)" -ge 2
    check "$g" "ECMP v$f: on the owner ($W1: local) and on others (steered to it)" "local=$local steered=$steered; every flow on exactly one node and confirmed by local/tunnel_rx: $conf/$okc ${bad:+($bad)}" \
      test "$local" -ge 1 -a "$steered" -ge 1 -a "$conf" = "$okc"
    echo "    ECMP v$f per-node packet counters during the flows: rx [$(svc_delta "$tbefore" "$tafter" 1)] local [$(svc_delta "$tbefore" "$tafter" 2)] tunnel_rx [$(svc_delta "$tbefore" "$tafter" 4)]"
    unset cnt
  done
}

# svc_landing <eip4> <eip6> <seconds>: which node receives the packets of which
# egress-side port: "node:port" pairs from a tcpdump on every node's eth0
svc_landing() {
  local n pids=()
  for n in "$CP" "$W1" "$W2"; do
    ctr_netns "$n" timeout "$3" tcpdump -nni eth0 -l "inbound and (dst host $1 or dst host $2) and tcp" 2>/dev/null |
      sed -n 's/.* > [^ ]*\.\([0-9]*\): .*/\1/p' | sort -u | sed "s/^/$n:/" > "$HERE/.land-$n.txt" &
    pids+=($!)
  done
  wait "${pids[@]}" 2>/dev/null
  cat "$HERE/.land-$CP.txt" "$HERE/.land-$W1.txt" "$HERE/.land-$W2.txt"; rm -f "$HERE"/.land-*.txt
}
land_of() { # landing-output port -> node(s)
  echo "$1" | awk -F: -v p="$2" '$2==p {print $1}' | sort -u | xargs
}

# withdraw one node (label: out of gatewayNodeSelector; frr: its BGP speaker
# stopped) while long-lived sessions run whose replies the router hashes to
# several nodes
svc_bgp_withdraw() { # group egress label|frr
  local g=$1 e=$2 how=$3 tag=wd-$3 pod f n x before_map="" after_map="" wport t_ev t_gone moved=0 sessions=()
  for n in "$CP" "$W1" "$W2"; do pod=$(svc_pod_on "$e" "$n"); for f in 4 6; do
    svc_ll_start "$pod" "$f" "$( [ "$f" = 4 ] && echo "$WORLD2_4" || echo "$WORLD2_6")" "$tag-a"
    svc_ll_start "$pod" "$f" "$( [ "$f" = 4 ] && echo "$WORLD2_4" || echo "$WORLD2_6")" "$tag-b"
    sessions+=("$pod/$f/$tag-a" "$pod/$f/$tag-b")
  done; done
  sleep 5
  # which node receives each session's replies now (capture on the nodes)
  local -A land0 land1 wp
  local s eip cap
  for s in "${sessions[@]}"; do
    IFS=/ read -r pod f x <<<"$s"
    wp[$s]=$(svc_ll_stats "$pod" "$f" "$x" | awk '{print $5}')
  done
  cap=$(svc_landing "$BEIP4" "$BEIP6" 3)
  for s in "${sessions[@]}"; do land0[$s]=$(land_of "$cap" "${wp[$s]}"); done
  # withdraw the node that receives most sessions
  x=$(for s in "${sessions[@]}"; do echo "${land0[$s]}"; done | sort | uniq -c | sort -rn | awk 'NR==1{print $2}')
  log "group $g: withdrawing $x ($how) under ${#sessions[@]} sessions; replies before: $(for s in "${sessions[@]}"; do echo "${land0[$s]}"; done | sort | uniq -c | xargs)"
  t_ev=$(uptime_now)
  if [ "$how" = label ]; then kc label node "$x" "$SVC_GW_LABEL-" >/dev/null; else kc label node "$x" "$NO_FRR_LABEL=true" --overwrite >/dev/null; fi
  wait_until 120 '! router_nexthops "$BEIP4" | grep -qw "$x" && ! router_nexthops "$BEIP6" | grep -qw "$x"'
  t_gone=$(uptime_now)
  check "$g" "$how: router withdrew $x" "v4 via [$(router_nexthops "$BEIP4")], v6 via [$(router_nexthops "$BEIP6")] $(fsub "$t_gone" "$t_ev")s after" \
    bash -c "! echo '$(router_nexthops "$BEIP4") $(router_nexthops "$BEIP6")' | grep -qw '$x'"
  sleep 8
  cap=$(svc_landing "$BEIP4" "$BEIP6" 3)
  for s in "${sessions[@]}"; do
    land1[$s]=$(land_of "$cap" "${wp[$s]}")
    [ "${land0[$s]}" = "$x" ] && [ -n "${land1[$s]}" ] && [ "${land1[$s]}" != "$x" ] && moved=$((moved+1))
  done
  local was; was=$(for s in "${sessions[@]}"; do [ "${land0[$s]}" = "$x" ] && echo x; done | wc -l)
  check "$g" "$how: sessions whose replies went to $x now arrive on other nodes" "$moved of $was moved (capture on the nodes): $(for s in "${sessions[@]}"; do [ "${land0[$s]}" = "$x" ] && echo "${s%%/*}/v$(echo "$s" | cut -d/ -f2):$x->${land1[$s]:-none}"; done | xargs)" \
    test "$moved" -ge 1 -a "$moved" = "$was"
  for s in "${sessions[@]}"; do
    IFS=/ read -r pod f x2 <<<"$s"
    svc_ll_check "$g" "$how: est. TCP $pod v$f ($x2, ${land0[$s]}->${land1[$s]})" "$pod" "$f" "$x2" "$t_gone" 15
  done
  # back
  if [ "$how" = label ]; then kc label node "$x" "$SVC_GW_LABEL=true" --overwrite >/dev/null; else kc label node "$x" "$NO_FRR_LABEL-" >/dev/null; fi
  wait_until 180 '[ "$(router_nexthops "$BEIP4" | wc -w)" = 3 ] && [ "$(router_nexthops "$BEIP6" | wc -w)" = 3 ]'
  t_ev=$(uptime_now)
  check "$g" "$how: $x announces again" "v4 via [$(router_nexthops "$BEIP4")], v6 via [$(router_nexthops "$BEIP6")]" test "$(router_nexthops "$BEIP4" | wc -w)" = 3
  sleep 8
  for s in "${sessions[@]}"; do
    IFS=/ read -r pod f x2 <<<"$s"
    svc_ll_check "$g" "$how: est. TCP $pod v$f ($x2) after $x is back" "$pod" "$f" "$x2" "$t_ev" 15
    svc_ll_stop "$pod" "$f" "$x2"
  done
}

# ====================================================== group svc-drop ====
# Packets to the egress IP for which no block exists are dropped by the
# receiving node (counter unsteered), nothing comes back out of the cluster.
phase_svc_drop() {
  local g=svc-drop
  log "group $g: packets to the egress IP outside every block are dropped on the receiving node"
  if d inspect "$ROUTER" >/dev/null 2>&1 && kc get egressnat sbgp >/dev/null 2>&1; then
    svc_drop_run "$g" sbgp "$WORLD2" "$BEIP4" "$BEIP6" router
    svc_pods_delete sbgp
    svc_egress_delete sbgp
  else
    warn "$g: BGP topology / egress sbgp not present (run svc-bgp first): BGP part skipped"
  fi
  # L2: the base egress' addresses are not used; a fresh egress on SEIP
  metallb_install
  metallb_l2_config "$SEIP4/32" "$SEIP6/128" "$EIP4/32" "$EIP6/128"
  svc_label_nodes "$W1" "$W2"
  svc_egress_create sdrop "$SEIP4" "$SEIP6"
  svc_pods sdrop
  wait_until 90 'svc_assigned sdrop'
  svc_drop_run "$g" sdrop "$WORLD" "$SEIP4" "$SEIP6" l2
  svc_pods_delete sdrop
  svc_egress_delete sdrop
}

# svc_drop_run <group> <egress> <world-ctr> <eip4> <eip6> router|l2
svc_drop_run() {
  local g=$1 e=$2 w=$3 e4=$4 e6=$5 topo=$6 f eip port before after unst rx cap seen wmac
  # an unused port outside every block of the egress (the range starts at 1024)
  port=999
  wmac=$(nx "$w" cat /sys/class/net/eth0/address)
  # capture: packets to the egress IPs leaving the cluster again (router:
  # arriving from the kind side; l2: frames on world from any other MAC)
  if [ "$topo" = router ]; then
    local kdev; kdev=$(nx "$ROUTER" ip -o -4 addr show to "$ROUTER_K4" | awk '{print $2}')
    ctr_netns "$ROUTER" timeout 25 tcpdump -nni "$kdev" -l -e "inbound and (ip or ip6) and (dst host $e4 or dst host $e6)" > "$HERE/.drop-$e.txt" 2>/dev/null &
  else
    ctr_netns "$w" timeout 25 tcpdump -nni eth0 -l -e "(ip or ip6) and (dst host $e4 or dst host $e6) and not ether src $wmac" > "$HERE/.drop-$e.txt" 2>/dev/null &
  fi
  local tp=$!; sleep 2
  for f in 4 6; do
    eip=$e4; [ "$f" = 6 ] && eip=$e6
    before=$(svc_snap "$e" "$f")
    # UDP and TCP to a port outside every block, an ICMP echo request, and
    # a TTL-limited probe (a loop would show as time-exceeded)
    nx "$w" sh -c "for i in 1 2 3 4 5; do echo x | timeout 1 socat -u - UDP$f:$(bracket "$eip"):$port; done; timeout 2 socat -T1 - TCP$f:$(bracket "$eip"):80,connect-timeout=1 </dev/null; ping -$f -c3 -W1 $eip; true" >/dev/null 2>&1
    sleep 1
    after=$(svc_snap "$e" "$f")
    unst=$(svc_delta "$before" "$after" 3); rx=$(svc_delta "$before" "$after" 1)
    local su=0 x; for x in $unst; do su=$((su + ${x#*:})); done
    local sr=0; for x in $rx; do sr=$((sr + ${x#*:})); done
    check "$g" "$topo v$f: unallocated port / echo request dropped on the receiving node" "received [$rx], dropped (unsteered) [$unst]" \
      test "$su" -ge 8 -a "$su" = "$sr"
  done
  wait $tp 2>/dev/null
  seen=$(grep -c . "$HERE/.drop-$e.txt" 2>/dev/null)
  check "$g" "$topo: nothing to the egress IPs comes back out of the cluster (no loop)" "captured $seen packet(s)$( [ "${seen:-0}" -gt 0 ] && echo ": $(head -3 "$HERE/.drop-$e.txt" | tr '\n' ' ')")" test "${seen:-0}" = 0
  rm -f "$HERE/.drop-$e.txt"
}

# =================================================== group svc-kubevip ====
kubevip_install() { # arp|bgp
  local mode=$1 env
  kc apply -f https://kube-vip.io/manifests/rbac.yaml >/dev/null || die "kube-vip RBAC"
  if [ "$mode" = arp ]; then
    env='[{"name":"vip_arp","value":"true"},{"name":"vip_interface","value":"eth0"},{"name":"svc_enable","value":"true"},{"name":"svc_election","value":"true"},{"name":"cp_enable","value":"false"},{"name":"vip_leaseduration","value":"5"},{"name":"vip_renewdeadline","value":"3"},{"name":"vip_retryperiod","value":"1"},{"name":"prometheus_server","value":""}]'
  else
    env='[{"name":"bgp_enable","value":"true"},{"name":"vip_interface","value":"lo"},{"name":"svc_enable","value":"true"},{"name":"svc_election","value":"false"},{"name":"cp_enable","value":"false"},{"name":"bgp_as","value":"'$ASN_KUBEVIP'"},{"name":"bgp_peers","value":"'$ROUTER_K4':'$ASN_ROUTER'::false,['$ROUTER_K6']:'$ASN_ROUTER'::false"},{"name":"prometheus_server","value":""},{"name":"bgp_routerid","valueFrom":{"fieldRef":{"fieldPath":"status.hostIP"}}}]'
  fi
  kc apply -f - >/dev/null <<EOF || die "kube-vip DaemonSet"
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: kube-vip-ds, namespace: kube-system}
spec:
  selector: {matchLabels: {app: kube-vip}}
  template:
    metadata: {labels: {app: kube-vip}}
    spec:
      serviceAccountName: kube-vip
      hostNetwork: true
      tolerations: [{operator: Exists}]
      containers:
      - name: kube-vip
        image: ghcr.io/kube-vip/kube-vip:$KUBEVIP_VERSION
        args: [manager]
        env: $env
        securityContext: {capabilities: {add: [NET_ADMIN, NET_RAW, SYS_TIME]}}
EOF
  kc -n kube-system rollout status ds/kube-vip-ds --timeout=300s >/dev/null || die "kube-vip not ready"
}
kubevip_uninstall() { kc -n kube-system delete ds kube-vip-ds --ignore-not-found --wait=true >/dev/null 2>&1; }
# nodes on which kube-vip bound the address to the uplink (eth0; kube-proxy
# IPVS binds every LoadBalancer IP to kube-ipvs0 on all nodes as well)
local_on() { # addr
  local n out=""
  for n in "$CP" "$W1" "$W2"; do nx "$n" ip -o addr show dev eth0 | grep -qw "$1" && out+="$n "; done
  echo "${out% }"
}

phase_svc_kubevip() {
  local g=svc-kubevip e=skv n
  metallb_uninstall
  log "group $g: kube-vip $KUBEVIP_VERSION ARP mode (svc_election), egress $e ($KEIP4 / $KEIP6), candidates $W1 $W2"
  kubevip_install arp
  svc_label_nodes "$W1" "$W2"
  svc_egress_create "$e" "$KEIP4" "$KEIP6" "{loadBalancerClass: kube-vip.io/kube-vip-class}"
  svc_pods "$e"
  wait_until 120 'svc_assigned "$e" && [ -n "$(local_on "$KEIP4")" ]'
  local l4 l6 a4 a6
  l4=$(local_on "$KEIP4"); l6=$(local_on "$KEIP6"); a4=$(l2_refresh "$KEIP4"); a6=$(l2_refresh "$KEIP6")
  check $g "ARP: assigned; the egress IP is a local address on the kube-vip leader" \
    "$(kc get egressnat $e -o jsonpath='{.status.conditions[?(@.type=="LoadBalancerAssigned")].reason}'); $KEIP4 local on [$l4], world -> $a4; $KEIP6 local on [$l6], world -> $a6" \
    bash -c "[ '$(svc_assigned "$e" && echo yes)' = yes ] && [ -n '$l4' ] && [[ ' $W1 $W2 ' == *' $l4 '* ]] && [ '$a4' = '$l4' ]"
  local t0c; t0c=$(now)
  wait_until 30 '[ -z "$(svc_dataplane_ok "$W1" "$e")$(svc_dataplane_ok "$W2" "$e")" ]'
  for n in "$W1" "$W2"; do
    local p; p=$(svc_dataplane_ok "$n" "$e")
    [ -n "$p" ] && { echo "    $n agent log (last 8 lines):"; kc -n "$SYS_NS" logs "$(agent_pod "$n")" --tail=8 2>&1 | cut -c1-300 | sed 's/^/      /'; }
    check $g "ARP: $n steering rules before the local rule" "${p:-ok} (converged within $(( $(now) - t0c ))s of the status)" test -z "$p"
  done
  svc_matrix $g "$e" "$WORLD" "$WORLD4" "$WORLD6"
  svc_icmperr $g "$e" "$WORLD4" "$WORLD6"
  svc_bulk $g "$e" "$WORLD4" "$WORLD6" "$WORLD"
  svc_kubevip_failover $g "$e"
  svc_pods_delete "$e"
  svc_egress_delete "$e"
  kubevip_uninstall

  if [ "${KUBEVIP_BGP:-1}" = 1 ]; then
    d inspect "$ROUTER" >/dev/null 2>&1 || bgp_topology_up
    local eb=skvb
    log "group $g: kube-vip BGP mode, egress $eb ($VBEIP4 / $VBEIP6), all nodes"
    kubevip_install bgp
    svc_label_nodes "$CP" "$W1" "$W2"
    svc_egress_create "$eb" "$VBEIP4" "$VBEIP6" "{loadBalancerClass: kube-vip.io/kube-vip-class}"
    svc_pods "$eb"
    wait_until 120 'svc_assigned "$eb" && [ -n "$(router_nexthops "$VBEIP4")" ]'
    check $g "BGP: assigned, router route for $VBEIP4 / $VBEIP6" "v4 via [$(router_nexthops "$VBEIP4")], v6 via [$(router_nexthops "$VBEIP6")]; $VBEIP4 local on [$(local_on "$VBEIP4")]" \
      bash -c "[ '$(svc_assigned "$eb" && echo yes)' = yes ] && [ -n '$(router_nexthops "$VBEIP4")' ]"
    svc_matrix "$g" "$eb" "$WORLD2" "$WORLD2_4" "$WORLD2_6"
    # node selection: a node leaving gatewayNodeSelector loses its endpoint,
    # kube-vip withdraws its route (eTP Local)
    kc label node "$W2" "$SVC_GW_LABEL-" >/dev/null
    wait_until 60 '! router_nexthops "$VBEIP4" | grep -qw "$W2" && ! router_nexthops "$VBEIP6" | grep -qw "$W2"'
    check $g "BGP: $W2 out of gatewayNodeSelector -> its route withdrawn" "v4 via [$(router_nexthops "$VBEIP4")], v6 via [$(router_nexthops "$VBEIP6")]" \
      test "$(router_nexthops "$VBEIP4"):$(router_nexthops "$VBEIP6")" = "$CP $W1:$CP $W1"
    kc label node "$W2" "$SVC_GW_LABEL=true" --overwrite >/dev/null
    wait_until 60 'router_nexthops "$VBEIP4" | grep -qw "$W2"'
    check $g "BGP: $W2 back -> route again" "v4 via [$(router_nexthops "$VBEIP4")], v6 via [$(router_nexthops "$VBEIP6")]" \
      test "$(router_nexthops "$VBEIP4" | wc -w)" = 3
    svc_pods_delete "$eb"
    svc_egress_delete "$eb"
    kubevip_uninstall
  fi
}

svc_kubevip_failover() { # group egress: the leader leaves gatewayNodeSelector
  local g=$1 e=$2 l4 other pod f tag=kvfo t_ev t_moved pods=()
  l4=$(local_on "$KEIP4"); other=$W1; [ "$l4" = "$W1" ] && other=$W2
  pods=("$(svc_pod_on "$e" "$CP")" "$(svc_pod_on "$e" "$other")")
  for pod in "${pods[@]}"; do svc_ll_start "$pod" 4 "$WORLD4" "$tag"; svc_ll_start "$pod" 6 "$WORLD6" "$tag"; done
  sleep 4
  t_ev=$(uptime_now)
  kc label node "$l4" "$SVC_GW_LABEL-" >/dev/null
  wait_until 60 '[ "$(l2_owner "$KEIP4")" = "$other" ] && [ "$(local_on "$KEIP4")" = "$other" ]'
  t_moved=$(uptime_now)
  check "$g" "ARP failover: $KEIP4 moved $l4 -> $other" "local on [$(local_on "$KEIP4")], world -> $(l2_owner "$KEIP4") after $(fsub "$t_moved" "$t_ev")s" test "$(local_on "$KEIP4")" = "$other"
  sleep 8
  for pod in "${pods[@]}"; do for f in 4 6; do
    svc_ll_check "$g" "ARP failover: est. TCP v$f $pod survives" "$pod" "$f" "$tag" "$t_moved" 20
    svc_ll_stop "$pod" "$f" "$tag"
  done; done
  kc label node "$l4" "$SVC_GW_LABEL=true" --overwrite >/dev/null
}
