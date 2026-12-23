#!/usr/bin/env bash
# End-to-end test of berth in kind, from nothing.
#
#   hack/e2e/run.sh                 # recreate cluster "berth", build, deploy, run all checks
#   REUSE=1 hack/e2e/run.sh         # keep an existing cluster (redeploys image + manifests)
#   PREBUILT=1 hack/e2e/run.sh      # build the binary on the host (fast) instead of the Dockerfile
#   SKIP_BUILD=1 hack/e2e/run.sh    # (with REUSE=1) use the images already loaded in kind
#   CNI=kindnet|calico|cilium       # CNI to test with, see cni.sh (CILIUM_MODE=kubeproxy|kpr|kpr-legacy)
#   ONLY="matrix dest restart"      # run only these groups (alloc matrix negative icmperr bulk failover dest leak metrics restart
#                                   #   svc-l2 svc-switch svc-bgp svc-drop svc-kubevip; see announce.sh)
#   CHAIN=auto|native|off           # CNI chain plugin installation (default: native for Cilium, else auto)
#   BPF_DIVERT=1                    # start the agents with --bpf-divert=on (tcx divert; Cilium eBPF host
#                                   #   routing, netkit, Calico eBPF without natOutgoing; docs/cilium-ebpf.md)
#   TUNNEL_FAMILY=ipv4|ipv6         # underlay of the VXLAN return tunnel (--tunnel-family; default: the nodes'
#                                   #   first InternalIP, IPv4 in kind)
#   SUDO=                           # run docker and kind without sudo (user in the docker group; not for svc-*)
#
# Groups of checks (PASS/FAIL/XFAIL per check, summary table at the end, exit 1
# on any FAIL): alloc, matrix, negative, icmperr, bulk, failover, dest
# (per-egress destination selection, see dest.sh), leak (leak protection, see
# leak.sh), metrics (Prometheus monitoring, see metrics.sh and
# docs/monitoring.md), restart, final.
#
# Needs: sudo docker (builds use --network host), kind, kubectl, jq, python3; group metrics
# also pulls prom/prometheus (promtool and a real Prometheus, PROM_IMG).
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/cni.sh"
source "$(dirname "${BASH_SOURCE[0]}")/dest.sh"
source "$(dirname "${BASH_SOURCE[0]}")/leak.sh"
source "$(dirname "${BASH_SOURCE[0]}")/metrics.sh"
source "$(dirname "${BASH_SOURCE[0]}")/announce.sh"

# ================================================================ setup ====
create_cluster() {
  if kindc get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    if [ "${REUSE:-0}" = 1 ]; then
      log "reusing cluster $CLUSTER"
    else
      log "deleting existing cluster $CLUSTER (set REUSE=1 to keep it)"
      "$HERE/teardown.sh" >/dev/null 2>&1 || true
    fi
  fi
  local created=0
  if ! kindc get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    created=1
    local cfg="$HERE/.kind-config.yaml"
    cat >"$cfg" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: $CLUSTER
networking:
  ipFamily: dual
$(kind_networking_extra)
nodes:
- role: control-plane
- role: worker
- role: worker
EOF
    log "creating dual-stack kind cluster $CLUSTER (CNI=$CNI${CILIUM_MODE:+ CILIUM_MODE=$CILIUM_MODE}${CALICO_MODE:+ CALICO_MODE=$CALICO_MODE})"
    kindc create cluster --config "$cfg" --wait 0s || die "kind create cluster failed"
  fi
  kindc export kubeconfig --name "$CLUSTER" --kubeconfig "$KCFG" >/dev/null 2>&1
  $SUDO chown "$(id -u):$(id -g)" "$KCFG"
  (( created )) && install_cni
  kc wait --for=condition=Ready node --all --timeout=300s >/dev/null || die "nodes not ready"
}

build_images() {
  if [ "${SKIP_BUILD:-0}" = 1 ]; then log "SKIP_BUILD=1: using the images already loaded in kind"; return; fi
  log "building $TOOLS_IMAGE"
  d build -q --network host -t "$TOOLS_IMAGE" "$HERE/image" >/dev/null || die "tools image build failed"
  if [ "${PREBUILT:-0}" = 1 ]; then
    log "building $IMG from a host-built binary"
    local ctx; ctx=$(mktemp -d)
    (cd "$ROOT" && make -s bpf && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$ctx/berth" ./cmd/berth &&
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$ctx/berth-cni" ./cmd/berth-cni) || die "go build failed"
    cp "$HERE/Dockerfile.prebuilt" "$ctx/Dockerfile"
    d build -q --network host -t "$IMG" "$ctx" >/dev/null || die "image build failed"
    rm -rf "$ctx"
  else
    log "building $IMG (Dockerfile)"
    d build -q --network host -t "$IMG" "$ROOT" >/dev/null || die "image build failed"
  fi
  log "loading images into kind"
  kindc load docker-image "$IMG" "$TOOLS_IMAGE" --name "$CLUSTER" >/dev/null || die "kind load failed"
}

deploy() {
  log "deploying CRDs, controller and agents (kubectl apply -k hack/e2e/overlay), CNI chain $CHAIN"
  kc apply -k "$HERE/overlay" >/dev/null || die "apply failed"
  agent_chain "$CHAIN"
  # pick up a rebuilt image with the same tag when reusing a cluster
  kc -n "$SYS_NS" rollout restart ds/berth-agent deploy/berth-controller >/dev/null
  kc -n "$SYS_NS" rollout status ds/berth-agent --timeout=180s >/dev/null || die "agents not ready"
  kc -n "$SYS_NS" rollout status deploy/berth-controller --timeout=180s >/dev/null || die "controller not ready"
  cni_native_enable
}

start_world() {
  log "starting world container $WORLD ($WORLD4 / $WORLD6) on the kind network"
  d rm -f "$WORLD" >/dev/null 2>&1
  # --init: tini reaps the forked socat/sh children (world has a pids limit)
  d run -d --init --name "$WORLD" --hostname world --network kind --ip "$WORLD4" --ip6 "$WORLD6" \
    --cap-add NET_ADMIN --cap-add NET_RAW "$TOOLS_IMAGE" sleep infinity >/dev/null || die "world failed"
  # Secondary addresses (group "dest" tells destinations apart by address); the
  # TCP listeners are wildcard and answer on all of them. The IPv6 ones are
  # deprecated (preferred_lft 0) so that replies of the wildcard UDP6 listener to
  # the primary address keep the primary address as source.
  local a
  for a in "$WA4" "$WB4" "$WC4" "$WL4"; do d exec "$WORLD" ip addr add "$a/32" dev eth0 || die "world: adding $a failed"; done
  for a in "$WA6" "$WB6" "$WC6" "$WL6"; do d exec "$WORLD" ip -6 addr add "$a/128" dev eth0 nodad preferred_lft 0 || die "world: adding $a failed"; done
  # read the request before answering: a shell that exits before socat wrote
  # the request into it makes socat fail with EPIPE and drop the reply
  local reply='SYSTEM:read l; echo \$SOCAT_PEERADDR \$SOCAT_PEERPORT'
  local spec n=0
  # SCTP listeners are bound to one address each: SCTP is multi-homed, a
  # wildcard listener on a host with several addresses advertises all of them
  # and may answer from another one than the client contacted (breaks NAT).
  # The secondary addresses below get their own SCTP listener.
  local sctp=()
  sctp+=("SCTP4-LISTEN:9002,fork,reuseaddr,bind=$WORLD4" "SCTP6-LISTEN:9002,fork,reuseaddr,ipv6only=1,bind=[$WORLD6]")
  for a in "$WA4" "$WB4" "$WC4" "$WL4"; do sctp+=("SCTP4-LISTEN:9002,fork,reuseaddr,bind=$a"); done
  for a in "$WA6" "$WB6" "$WC6" "$WL6"; do sctp+=("SCTP6-LISTEN:9002,fork,reuseaddr,ipv6only=1,bind=[$a]"); done
  # group "leak": UDP echo bound to WL (a wildcard UDP6 listener would answer
  # from the primary address)
  sctp+=("UDP4-RECVFROM:9103,fork,bind=$WL4" "UDP6-RECVFROM:9103,fork,ipv6only=1,bind=[$WL6]")
  for spec in "TCP4-LISTEN:9000,fork,reuseaddr" "TCP6-LISTEN:9000,fork,reuseaddr,ipv6only=1" \
              "UDP4-RECVFROM:9001,fork" "UDP6-RECVFROM:9001,fork,ipv6only=1" "${sctp[@]}"; do
    n=$((n+1))
    d exec -d "$WORLD" sh -c "socat -lf /tmp/socat-$n.log -d $spec '$reply'"
  done
  # A recreated world (REUSE=1) gets new MACs: drop the nodes' stale neighbour
  # entries for its addresses, or the first connections to them are sent to
  # the old MAC and hang until the kernel re-probes (seen as 8 s timeouts).
  local n
  for n in "$CP" "${WORKERS[@]}"; do
    for a in "$WORLD4" "$WA4" "$WB4" "$WC4" "$WL4"; do nx "$n" ip -4 neigh flush to "$a" >/dev/null 2>&1; done
    for a in "$WORLD6" "$WA6" "$WB6" "$WC6" "$WL6"; do nx "$n" ip -6 neigh flush to "$a" >/dev/null 2>&1; done
  done
  # bulk download (full-size segments through the encapsulation, PMTUD)
  d exec -d "$WORLD" sh -c "socat TCP4-LISTEN:9003,fork,reuseaddr SYSTEM:'head -c $BULK_BYTES /dev/zero'"
  d exec -d "$WORLD" sh -c "socat TCP6-LISTEN:9003,fork,reuseaddr,ipv6only=1 SYSTEM:'head -c $BULK_BYTES /dev/zero'"
  # long-lived line echo that appends the peer port it sees
  local ll='SYSTEM:while read l; do echo \"\$l \$SOCAT_PEERPORT\"; done'
  d exec -d "$WORLD" sh -c "socat TCP4-LISTEN:9004,fork,reuseaddr '$ll'"
  d exec -d "$WORLD" sh -c "socat TCP6-LISTEN:9004,fork,reuseaddr,ipv6only=1 '$ll'"
  # UDP sink that never answers (load generator target)
  d exec -d "$WORLD" sh -c "socat -u UDP4-RECV:9005 /dev/null"
  d exec -d "$WORLD" sh -c "socat -u UDP6-RECV:9005,ipv6only=1 /dev/null"
  sleep 1
}

create_egress() {
  log "EgressNAT $EGRESS: EIPs $EIP4 / $EIP6, gateway selector $GW_LABEL=true (on $CP), excluded: $POD_CIDRS $SVC_CIDRS (+ node IPs by the agent); default destinations, bypassCIDRs: [] (world sits in the private kind subnets)"
  kc label node "$CP" "$GW_LABEL=true" --overwrite >/dev/null
  kc create namespace "$NS" --dry-run=client -o yaml | kc apply -f - >/dev/null
  local excl="" c
  for c in $POD_CIDRS $SVC_CIDRS; do excl+="    - $c"$'\n'; done
  kc apply -f - >/dev/null <<EOF || die "EgressNAT apply failed"
apiVersion: egress.berth.dev/v1alpha1
kind: EgressNAT
metadata:
  name: $EGRESS
spec:
  egressIPs: [$EIP4, $EIP6]
  podSelector:
    matchLabels: {berth-e2e: client}
  gatewayNodeSelector:
    $GW_LABEL: "true"
  blockSize: $BLOCK_SIZE
  # the world container lives in the kind docker subnets, i.e. inside the
  # default bypass ranges (172.16/12, fc00::/7). An explicit empty list turns the
  # bypass fallback off, so every non-excluded destination is NATed as before
  # destination selection existed (group "dest" covers the bypass logic).
  bypassCIDRs: []
  # the checks expect the EIP (never a CNI masquerade) for selected pods
  onUnavailable: Drop
  excludedCIDRs:
$excl
EOF
  wait_until 60 '[ "$(gateway_node)" = "$CP" ]' || die "no gateway elected (status.gatewayNode=$(gateway_node))"
}

# ===================================================== traffic helpers ====
# talk <pod> <4|6> <tcp|udp|sctp> [port] [dst-addr]: prints "addr port" as seen by world (or an error line)
talk() {
  local pod=$1 f=$2 proto=$3 port=${4:-} dst sp
  if [ "$f" = 4 ]; then dst=${5:-$WORLD4}; else dst="[${5:-$WORLD6}]"; fi
  case $proto in tcp) sp=TCP; port=${port:-9000};; udp) sp=UDP; port=${port:-9001};; sctp) sp=SCTP; port=${port:-9002};; esac
  # keep stdin open: an early EOF makes socat shutdown(SHUT_WR), which ends an
  # SCTP association. For SCTP keep it open past one INIT retransmission
  # (RTO.Initial 3 s), as TCP's 2 s already covers one SYN retransmission (1 s).
  local hold=2 to=8; [ "$proto" = sctp ] && { hold=4; to=10; }
  kcn exec "$pod" -- sh -c "(echo hi; sleep $hold) | timeout $to socat -T3 - $sp$f:$dst:$port" 2>&1 | tail -1
}

# ping_seen <pod> <4|6> <eip|any> [dst-addr]: pings world, prints "reply|noreply addr id" (addr/id seen by world)
ping_seen() {
  local pod=$1 f=$2 eip=$3 dst filt out line addr id srcf=""
  [ "$eip" = any ] || srcf=" and src $eip"
  if [ "$f" = 4 ]; then dst=${4:-$WORLD4}; filt="icmp[icmptype]==8 and dst $dst$srcf"; else dst=${4:-$WORLD6}; filt="icmp6 and ip6[40]==128 and dst $dst$srcf"; fi
  d exec "$WORLD" sh -c "rm -f /tmp/icmp.txt; timeout 7 tcpdump -nni eth0 -c1 '$filt' >/tmp/icmp.txt 2>/dev/null" &
  local tp=$!; sleep 1
  if kcn exec "$pod" -- ping -c1 -W3 "$dst" >/dev/null 2>&1; then out=reply; else out=noreply; fi
  wait $tp 2>/dev/null
  line=$(nx "$WORLD" cat /tmp/icmp.txt 2>/dev/null | head -1)
  addr=$(echo "$line" | awk '{print $3}' | sed 's/[:,]$//')
  id=$(echo "$line" | sed -n 's/.*id \([0-9]*\).*/\1/p')
  echo "$out ${addr:--} ${id:--}"
}

# matrix_check <group> <node> <pod> <4|6> <proto>
matrix_check() {
  local g=$1 n=$2 pod=$3 f=$4 proto=$5 eip fam blocks gw before after out addr port why="" path
  if [ "$f" = 4 ]; then eip=$EIP4; fam=IPv4; else eip=$EIP6; fam=IPv6; fi
  blocks=$(blocks_of "$n" "$fam" | xargs)
  gw=$(gateway_node)
  before=$(tunnel_rx "$n")
  if [ "$proto" = icmp ]; then
    read -r out addr port < <(ping_seen "$pod" "$f" "$eip")
    [ "$out" = reply ] || why+=" no-echo-reply"
  else
    out=$(talk "$pod" "$f" "$proto")
    addr=$(echo "$out" | awk '{print $1}'); port=$(echo "$out" | awk '{print $2}')
    [[ "$port" =~ ^[0-9]+$ ]] || why+=" no-reply"
  fi
  addr=$(canon "$addr")
  after=$(tunnel_rx "$n")
  [ "$addr" = "$eip" ] || why+=" world-saw=$addr"
  { [[ "$port" =~ ^[0-9]+$ ]] && in_blocks "$port" "$blocks"; } || why+=" port/id=$port-not-in-own-blocks[$blocks]"
  if [ "$n" = "$gw" ]; then
    path="local(gateway)"
  else
    path="tunnel rx +$((after-before))"
    (( after > before )) || why+=" no-tunnel-return(tunnel_rx $before->$after)"
  fi
  if [ -z "$why" ]; then
    mrecord "$g" "$n v$f $proto" PASS "world saw $addr port/id $port in [$blocks], $path"
  else
    mrecord "$g" "$n v$f $proto" FAIL "${why# } out=$(printf %q "$out")"
  fi
}

# matrix results go to the summary, or (MSINK_ON=1) are collected in MSINK
# so a caller can fold several of them into one check.
MSINK=(); MSINK_ON=0
mrecord() {
  if [ "$MSINK_ON" = 1 ]; then MSINK+=("$3 $2: $4"); else record "$@"; fi
}

# ======================================================== check groups ====
phase_alloc() {
  local g=alloc
  log "group $g: dynamic block allocation on $W1"
  check $g "no PortBlocks before any selected pod" "found $(total_blocks)" test "$(total_blocks)" = 0

  make_pod client-w1 "$W1" client
  kcn wait --for=condition=Ready pod/client-w1 --timeout=120s >/dev/null
  wait_until 60 'has_blocks "$W1"'
  local c4 c6 others
  c4=$(block_count "$W1" IPv4); c6=$(block_count "$W1" IPv6)
  others=$(( $(block_count "$W2" IPv4) + $(block_count "$W2" IPv6) + $(block_count "$CP" IPv4) + $(block_count "$CP" IPv6) ))
  check $g "first pod -> one block per family" "v4=$c4 v6=$c6" test "$c4:$c6" = "1:1"
  check $g "nodes without selected pods hold no block" "others=$others" test "$others" = 0
  local first; first=$(blocks_of "$W1" IPv4)

  # load: 52 concurrent UDP flows (> 0.7 x 64) to a sink that never replies;
  # each flow refreshes its conntrack entry every 4s (unreplied timeout 30s).
  put_file client-w1 /tmp/load.sh <<EOF
i=0
while [ \$i -lt 52 ]; do
  i=\$((i+1))
  (while :; do echo x; sleep 4; done | socat -u - UDP4:$WORLD4:9005) &
done
wait
EOF
  kcn exec client-w1 -- sh -c 'setsid sh /tmp/load.sh >/dev/null 2>&1 & echo $! > /tmp/load.pid'
  local t0; t0=$(now)
  wait_until 90 '[ "$(block_count "$W1" IPv4)" -ge 2 ]'
  local grown; grown=$(blocks_of "$W1" IPv4 | xargs)
  check $g "52 concurrent flows -> second block claimed" "blocks=[$grown] after $(( $(now)-t0 ))s" test "$(block_count "$W1" IPv4)" = 2

  # new flows (while loaded) must land in both blocks (numgen alternates)
  local ports="" p i out
  for i in $(seq 8); do
    out=$(talk client-w1 4 udp); p=$(echo "$out" | awk '{print $2}'); ports+="$p "
  done
  local hit_all=1 b used
  for b in $grown; do
    used=0; for p in $ports; do [[ "$p" =~ ^[0-9]+$ ]] && in_blocks "$p" "$b" && used=1; done
    (( used )) || hit_all=0
  done
  local outside=0; for p in $ports; do { [[ "$p" =~ ^[0-9]+$ ]] && in_blocks "$p" "$grown"; } || outside=1; done
  check $g "new flows use both blocks" "ports: $ports blocks: [$grown]" test "$hit_all$outside" = 10

  # load ends -> extra block drained (no new mappings) and released
  kcn exec client-w1 -- sh -c 'kill -9 -- -$(cat /tmp/load.pid) 2>/dev/null; pkill socat; true'
  t0=$(now)
  local saw_draining=0 end=$(( $(now) + 180 ))
  while (( $(now) < end )); do
    if kc get portblocks -l "egress.berth.dev/node=$W1" -o json | jq -e '.items[]|select(.status.state=="Draining")' >/dev/null 2>&1; then saw_draining=1; fi
    [ "$(block_count "$W1" IPv4)" = 1 ] && break
    sleep 2
  done
  check $g "after load: extra block drained + released" "saw Draining=$saw_draining, blocks=[$(blocks_of "$W1" IPv4 | xargs)] after $(( $(now)-t0 ))s" \
    test "$saw_draining:$(block_count "$W1" IPv4)" = "1:1"

  # last pod gone -> every block of the node released
  kcn delete pod client-w1 --wait=true >/dev/null
  t0=$(now)
  wait_until 150 '[ "$(( $(block_count "$W1" IPv4) + $(block_count "$W1" IPv6) ))" = 0 ]'
  check $g "last selected pod deleted -> all blocks released" "left v4=[$(blocks_of "$W1" IPv4|xargs)] v6=[$(blocks_of "$W1" IPv6|xargs)] after $(( $(now)-t0 ))s" \
    test "$(( $(block_count "$W1" IPv4) + $(block_count "$W1" IPv6) ))" = 0
  check $g "no overlapping blocks (all nodes)" "" no_overlaps
  : "$first"
}

setup_matrix_pods() {
  log "creating client pods on $W1, $W2, $CP (gateway) + plain and peer pods"
  make_pod client-w1 "$W1" client
  make_pod client-w2 "$W2" client
  make_pod client-cp "$CP" client
  make_pod plain-w1 "$W1" plain
  make_pod plain-w2 "$W2" plain
  make_pod plain-cp "$CP" plain
  make_pod peer-w2 "$W2" peer
  kcn wait --for=condition=Ready pod --all --timeout=180s >/dev/null || die "pods not ready"
  check_pod_cidrs
  # read the request before answering: a shell that exits before socat wrote
  # the request into it makes socat fail with EPIPE and drop the reply
  local reply='SYSTEM:read l; echo \$SOCAT_PEERADDR \$SOCAT_PEERPORT'
  kcn exec peer-w2 -- sh -c "nohup socat TCP4-LISTEN:9000,fork,reuseaddr '$reply' >/dev/null 2>&1 &"
  kcn exec peer-w2 -- sh -c "nohup socat TCP6-LISTEN:9000,fork,reuseaddr,ipv6only=1 '$reply' >/dev/null 2>&1 &"
  kcn apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata: {name: peer}
spec:
  ipFamilyPolicy: RequireDualStack
  ipFamilies: [IPv4, IPv6]
  selector: {berth-e2e: peer}
  ports: [{port: 9000, targetPort: 9000, protocol: TCP}]
EOF
  local n
  for n in "$W1" "$W2" "$CP"; do
    wait_until 60 'has_blocks "$n"' ||
      warn "$n has no blocks yet"
  done
  sleep 6   # let the agents apply the dataplane for the new pods
}

phase_matrix() {
  local g=matrix n pod f p
  log "group $g: {$W1, $W2, $CP(gateway)} x {v4,v6} x {tcp,udp,sctp,icmp}"
  for n in "$W1" "$W2" "$CP"; do
    case $n in "$W1") pod=client-w1;; "$W2") pod=client-w2;; *) pod=client-cp;; esac
    for f in 4 6; do for p in tcp udp sctp icmp; do matrix_check $g "$n" "$pod" "$f" "$p"; done; done
  done
}

phase_negative() {
  local g=negative f out addr want ip svc peerip
  log "group $g: unselected pod is not NATed; selected pods reach in-cluster destinations un-NATed"
  for f in 4 6; do
    out=$(talk plain-w1 "$f" tcp); addr=$(canon "$(echo "$out" | awk '{print $1}')")
    if [ "$f" = 4 ]; then want=${NODE_IP4[$W1]}; else want=$(canon "${NODE_IP6[$W1]}"); fi
    check $g "unselected pod v$f leaves with node IP" "world saw '$addr', want $want (out=$out)" test "$addr" = "$want"
  done
  for f in 4 6; do
    ip=$(pod_ip client-w1 "$f"); peerip=$(pod_ip peer-w2 "$f")
    [ "$f" = 6 ] && peerip="[$peerip]"
    out=$(kcn exec client-w1 -- sh -c "(echo hi; sleep 1) | timeout 6 socat -T3 - TCP$f:$peerip:9000" 2>&1 | tail -1)
    addr=$(canon "$(echo "$out" | awk '{print $1}')")
    check $g "selected pod -> pod v$f keeps pod IP" "peer saw '$addr', want $ip" test "$addr" = "$(canon "$ip")"
    if [ "$f" = 4 ]; then svc=$(kcn get svc peer -o jsonpath='{.spec.clusterIPs[0]}'); else svc="[$(kcn get svc peer -o jsonpath='{.spec.clusterIPs[1]}')]"; fi
    out=$(kcn exec client-w1 -- sh -c "(echo hi; sleep 1) | timeout 6 socat -T3 - TCP$f:$svc:9000" 2>&1 | tail -1)
    addr=$(canon "$(echo "$out" | awk '{print $1}')")
    check $g "selected pod -> ClusterIP v$f keeps pod IP" "peer saw '$addr' via $svc, want $ip" test "$addr" = "$(canon "$ip")"
  done
  # kube-dns: resolution works and the DNS flow is tracked with the pod's own
  # address as source (not SNATed to the EIP). Evidence comes from the
  # datapath that carries it: netfilter conntrack on the node (kube-proxy,
  # kindnet, Calico), or Cilium's BPF conntrack (Cilium translates the
  # ClusterIP in BPF and tunnels pod-to-pod traffic past host netfilter).
  ip=$(pod_ip client-w1 4)
  out=$(kcn exec client-w1 -- nslookup -type=A kubernetes.default.svc.cluster.local 2>&1)
  local ct ok=0 src=netfilter
  ct=$(nx "$W1" conntrack -L -p udp --orig-src "$ip" --orig-port-dst 53 2>/dev/null)
  if [ -z "$ct" ] && [ "$CNI" = cilium ]; then
    src=cilium-bpf-ct
    ct=$(kc -n kube-system exec "$(cilium_pod "$W1")" -c cilium-agent -- cilium-dbg bpf ct list global 2>/dev/null | grep -E "^UDP OUT $ip:[0-9]+ -> [0-9.]+:53 ")
  fi
  if [ -z "$ct" ] && [ "$CALICO_MODE" = bpf ]; then
    # Calico eBPF: the ClusterIP is translated in BPF (no netfilter entry);
    # entry "UDP <pod>:<port> -> <clusterIP>:53 -> <backend>:53"
    src=calico-bpf-ct
    ct=$(kc -n calico-system exec "$(kc -n calico-system get pod -l k8s-app=calico-node --field-selector spec.nodeName="$W1" -o name)" -c calico-node -- calico component node bpf conntrack dump 2>/dev/null | grep -E "^UDP $ip:[0-9]+ -> [0-9.]+:53 ")
  fi
  if echo "$out" | grep -q "Address.*$(kc get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}')" &&
     { echo "$ct" | grep -q "dst=$ip " || echo "$ct" | grep -q "^UDP OUT $ip:.*NatPort=0" || echo "$ct" | grep -qE "^UDP $ip:[0-9]+ -> [0-9.]+:53 -> [0-9.]+:53 "; } && ! echo "$ct" | grep -q "$EIP4"; then ok=1; fi
  check $g "selected pod -> kube-dns resolves, not NATed" "nslookup/$src: $(echo "$ct" | head -1 | cut -c1-160)" test "$ok" = 1
}

phase_icmperr() {
  local g=icmperr n pod f dst out
  log "group $g: ICMP port-unreachable from world is steered back (ECONNREFUSED in the pod)"
  for n in "$W1" "$W2" "$CP"; do
    case $n in "$W1") pod=client-w1;; "$W2") pod=client-w2;; *) pod=client-cp;; esac
    for f in 4 6; do
      if [ "$f" = 4 ]; then dst=$WORLD4; else dst="[$WORLD6]"; fi
      out=$(kcn exec "$pod" -- sh -c "(echo a; sleep 1; echo b; sleep 2) | timeout 6 socat -T3 - UDP$f:$dst:9999" 2>&1 || true)
      check $g "$n v$f udp closed port" "pod: $(echo "$out" | grep -m1 -o "Connection refused" || echo "$out" | tail -1)" grep -q "Connection refused" <<<"$out"
    done
  done
}

phase_bulk() {
  local g=bulk n pod f dst bytes before after det
  log "group $g: $BULK_BYTES-byte TCP download through the return path"
  for n in "$W1" "$W2" "$CP"; do
    case $n in "$W1") pod=client-w1;; "$W2") pod=client-w2;; *) pod=client-cp;; esac
    for f in 4 6; do
      if [ "$f" = 4 ]; then dst=$WORLD4; else dst="[$WORLD6]"; fi
      before=$(tunnel_rx "$n")
      bytes=$(kcn exec "$pod" -- sh -c "timeout 20 socat -T5 -u TCP$f:$dst:9003 - | wc -c" 2>/dev/null | tr -d ' ')
      after=$(tunnel_rx "$n")
      det="got ${bytes:-0} bytes"
      [ "$n" = "$(gateway_node)" ] || det+=", tunnel rx +$((after-before))"
      check $g "$n v$f bulk" "$det" test "${bytes:-0}" = "$BULK_BYTES"
    done
  done
  echo "    world PMTU towards EIP: v4 $(nx "$WORLD" ip -4 route get "$EIP4" | grep -o 'mtu [0-9]*' || echo none), v6 $(nx "$WORLD" ip -6 route get "$EIP6" | grep -o 'mtu [0-9]*' || echo none)"
}

# long-lived TCP echo session: one line per second, log "<epoch> <seq> <port seen by world>"
start_longlived() { # pod 4|6
  local pod=$1 f=$2 dst
  if [ "$f" = 4 ]; then dst=$WORLD4; else dst="[$WORLD6]"; fi
  put_file "$pod" /tmp/ll$f.sh <<EOF
i=0
while :; do
  i=\$((i+1)); echo \$i
  read r || exit 1
  echo "\$(date +%s) \$r" >> /tmp/ll$f.log
  sleep 1
done
EOF
  kcn exec "$pod" -- sh -c "rm -f /tmp/ll$f.log; setsid socat TCP$f:$dst:9004 SYSTEM:'sh /tmp/ll$f.sh' >/dev/null 2>&1 & echo \$! > /tmp/ll$f.pid"
}

# longlived_ok <pod> <4|6> <since-epoch>: alive, same connection, progress after since
longlived_status() {
  kcn exec "$1" -- sh -c "$PID_ALIVE; pid=\$(cat /tmp/ll$2.pid); pid_alive \$pid && echo alive || echo dead; awk '{print \$3}' /tmp/ll$2.log | sort -u | wc -l; tail -1 /tmp/ll$2.log; wc -l < /tmp/ll$2.log" 2>/dev/null | xargs
}

phase_failover() {
  local g=failover old new t_fail t_take
  old=$(gateway_node); new=$W2
  log "group $g: gateway $old -> $new while long-lived connections run"
  kc label node "$new" "$GW_LABEL=true" --overwrite >/dev/null
  local pod f
  for pod in client-w1 client-w2; do for f in 4 6; do start_longlived "$pod" "$f"; done; done
  sleep 4
  local st pre_ok=1
  for pod in client-w1 client-w2; do for f in 4 6; do
    st=$(longlived_status "$pod" "$f"); [[ "$st" == alive\ 1\ * ]] || pre_ok=0
    echo "    before: $pod v$f: $st"
  done; done
  check $g "long-lived sessions established" "4 sessions alive, one world-side port each" test "$pre_ok" = 1

  # capture announcements from the new gateway on world
  local newmac=${NODE_MAC[$new]} wdev=eth0
  d exec -d "$WORLD" sh -c "timeout 150 tcpdump -nni $wdev -e -l '(arp and ether src $newmac and arp[14:4] == arp[24:4]) or (icmp6 and ip6 dst ff02::1 and ip6[40] == 136 and ether src $newmac)' > /tmp/announce.txt 2>/dev/null"

  # the old gateway "dies": agent removed from the node, then its dataplane is wiped
  OLD_AGENT_ERRORS=$(agent_errors "$old")
  local t_gone t_clean t_acq
  t_fail=$(now)
  kc label node "$old" "$DISABLE_LABEL=true" --overwrite >/dev/null
  wait_until 60 '[ -z "$(kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent --field-selector spec.nodeName="$old" -o name)" ]'
  t_gone=$(now)
  kc -n "$SYS_NS" delete pod berth-cleanup --ignore-not-found >/dev/null
  kc -n "$SYS_NS" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: berth-cleanup}
spec:
  nodeName: $old
  hostNetwork: true
  restartPolicy: Never
  tolerations: [{operator: Exists}]
  containers:
  - name: cleanup
    image: $IMG
    imagePullPolicy: IfNotPresent
    args: [cleanup]
    securityContext: {privileged: true}
EOF
  wait_until 60 '[ "$(kc -n "$SYS_NS" get pod berth-cleanup -o jsonpath="{.status.phase}")" = Succeeded ]'
  t_clean=$(now)
  local leftovers
  leftovers=$(nsh "$old" "nft list table inet berth 2>/dev/null | head -1; ip -o link show | grep -o 'berth-[a-z]*'; ip rule show | grep 'proto 83'; ip -6 rule show | grep 'proto 83'; ip route show table all proto 83; ip -6 route show table all proto 83; ip neigh show proxy; ip -6 neigh show proxy" 2>/dev/null)
  check $g "'berth cleanup' wiped the old gateway" "pod $(kc -n "$SYS_NS" get pod berth-cleanup -o jsonpath='{.status.phase}'): $(kc -n "$SYS_NS" logs berth-cleanup 2>&1 | tail -1); leftovers: [$(echo "$leftovers" | xargs)]" test -z "$leftovers"

  wait_until 90 '[ "$(gateway_node)" = "$new" ]'
  t_take=$(now)
  t_acq=$(date -d "$(kc -n "$SYS_NS" get lease "berth-gw-$EGRESS" -o jsonpath='{.spec.acquireTime}')" +%s 2>/dev/null || echo 0)
  check $g "gateway taken over by $new" "status.gatewayNode=$(gateway_node), lease holder $(kc -n "$SYS_NS" get lease "berth-gw-$EGRESS" -o jsonpath='{.spec.holderIdentity}')" test "$(gateway_node)" = "$new"
  echo "    timeline: agent removal requested t=0, agent pod gone +$((t_gone - t_fail))s, old dataplane wiped +$((t_clean - t_fail))s, lease acquired by $new +$((t_acq - t_fail))s (= $((t_acq - t_gone))s after the old agent stopped)"
  t_take=$t_acq

  sleep 5
  local n4 n6
  n4=$(nx "$WORLD" ip -4 neigh show "$EIP4" | grep -o 'lladdr [0-9a-f:]*' | awk '{print $2}')
  n6=$(nx "$WORLD" ip -6 neigh show "$EIP6" | grep -o 'lladdr [0-9a-f:]*' | awk '{print $2}')
  check $g "world neighbour entry for EIPv4 moved" "world: $EIP4 -> $n4, $new=$newmac, $old=${NODE_MAC[$old]}" test "$n4" = "$newmac"
  check $g "world neighbour entry for EIPv6 moved" "world: $EIP6 -> $n6, $new=$newmac, $old=${NODE_MAC[$old]}" test "$n6" = "$newmac"
  local garp una
  garp=$(nx "$WORLD" sh -c "grep -c 'Request who-has $EIP4 tell $EIP4' /tmp/announce.txt" 2>/dev/null)
  una=$(nx "$WORLD" sh -c "grep -c 'neighbor advertisement.*tgt is $EIP6' /tmp/announce.txt" 2>/dev/null)
  check $g "gratuitous ARP from new gateway seen by world" "count=${garp:-0}" test "${garp:-0}" -ge 1
  check $g "unsolicited NA from new gateway seen by world" "count=${una:-0}" test "${una:-0}" -ge 1

  # established sessions survive: alive, still one source port, progress after takeover
  local deadline=$(( $(now) + 90 )) all_ok
  while :; do
    all_ok=1
    for pod in client-w1 client-w2; do for f in 4 6; do
      st=$(longlived_status "$pod" "$f")
      read -r alive ports last_ts _seq _port _lines <<<"$st"
      { [ "$alive" = alive ] && [ "$ports" = 1 ] && (( ${last_ts:-0} > t_take + 2 )); } || all_ok=0
    done; done
    (( all_ok )) || (( $(now) < deadline )) || break
    (( all_ok )) && break
    sleep 3
  done
  for pod in client-w1 client-w2; do for f in 4 6; do
    st=$(longlived_status "$pod" "$f")
    read -r alive ports last_ts _seq _port lines <<<"$st"
    local gap; gap=$(kcn exec "$pod" -- awk 'NR>1 && $1-p>m {m=$1-p} {p=$1} END{print m+0}' /tmp/ll$f.log 2>/dev/null)
    check $g "established TCP v$f from $pod survives" "status: $st (takeover at $t_take)" \
      bash -c "[ '$alive' = alive ] && [ '$ports' = 1 ] && (( ${last_ts:-0} > $t_take + 2 ))"
    echo "    $pod v$f: $lines echoes, same world-side port, longest gap ${gap}s, last at $((last_ts - t_take))s after takeover"
  done; done

  # new connections through the new gateway
  matrix_check $g "$W1" client-w1 4 tcp
  matrix_check $g "$W1" client-w1 6 tcp
  matrix_check $g "$W1" client-w1 4 icmp
  matrix_check $g "$W2" client-w2 4 tcp
  matrix_check $g "$W2" client-w2 6 udp

  # restore the old node's agent; the new gateway keeps the lease
  for pod in client-w1 client-w2; do kcn exec "$pod" -- sh -c 'pkill socat; true' >/dev/null 2>&1; done
  kc -n "$SYS_NS" delete pod berth-cleanup --ignore-not-found >/dev/null
  kc label node "$old" "$DISABLE_LABEL-" >/dev/null
  kc -n "$SYS_NS" rollout status ds/berth-agent --timeout=120s >/dev/null
  sleep 8
  check $g "gateway stays on $new after $old's agent returns" "gatewayNode=$(gateway_node)" test "$(gateway_node)" = "$new"
  matrix_check $g "$CP" client-cp 4 tcp
  check $g "no overlapping blocks (all nodes)" "" no_overlaps
}

# ============================================================== restart ====
# Every restart scenario holds established TCP sessions (v4+v6) from a client
# pod on a remote source node and from the client pod on the gateway node,
# keeps opening new TCP/UDP connections from both pods while the component
# restarts, then checks:
#   - sessions alive, same world-side port, longest echo gap <= RS_GAP_MAX
#     (or <= RS_MOVE_MAX if the gateway role moved to another node)
#   - no failed new connection during the restart
#   - new tcp/udp/sctp/icmp v4+v6 connections right after (matrix_check)
#   - PortBlocks are the same objects (names + UIDs: nothing re-claimed)
#   - our nft table (same handle, same rules), devices (same ifindex), routes,
#     rules and proxy entries unchanged on every node (when the gateway stayed)
#   - the tunnel_rx nft counters of the remote source nodes were not reset
# Timestamps are kernel uptime (/proc/uptime, 10 ms resolution), which pods,
# nodes and the host share.
RS_INTERVAL=0.2                 # echo period of the restart sessions (s)
RS_GAP_MAX=${RS_GAP_MAX:-1.0}   # allowed longest gap when the gateway stays (s)
# Agent lease: 15 s duration, renewed every 5 s; another eligible agent retries
# every 5 s, so a moved gateway takes over <= 15 s after the last renewal plus
# one retry period. Measured from the last echo before the move: 20 s + 5 s
# slack for the takeover sync and the TCP retransmission backoff.
RS_MOVE_MAX=${RS_MOVE_MAX:-25}
RS_SETTLE=${RS_SETTLE:-8}       # after the restart completed (> agent sync period)
uptime_now() { cut -d' ' -f1 /proc/uptime; }
fsub() { python3 -c "import sys; print('%.2f' % (float(sys.argv[1]) - float(sys.argv[2])))" "$1" "$2"; }
fle() { python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= float(sys.argv[2]) else 1)" "$1" "$2"; }
# alive, one world-side port, longest gap within bound, still echoing at t1
rs_session_ok() { # alive ports gap bound last t1
  [ "$1" = alive ] && [ "$2" = 1 ] && fle "$3" "$4" && fle "$6" "$(python3 -c "print(float('$5') + 1)")"
}
client_pod_on() { case $1 in "$W1") echo client-w1;; "$W2") echo client-w2;; "$CP") echo client-cp;; esac; }
plain_pod_on() { case $1 in "$W1") echo plain-w1;; "$W2") echo plain-w2;; "$CP") echo plain-cp;; esac; }
# A gap above the bound is accepted only when it is shown not to be a network
# event: no TCP retransmission on the session in either direction (pod and
# world side), and the control session of an unselected pod on the same node
# (not touched by berth, NATed by the CNI) also stalled >= RS_CTL_STALL in
# the same time window (+-1 s). That is what a restarting cilium-agent does to
# the 2 CPUs of this host. The raw gap, retransmits and control gap are always
# printed.
RS_CTL_STALL=${RS_CTL_STALL:-0.5}
rs_stall_explained() { # gap pod-retrans world-retrans ctl-window-gap
  [ "$2" = 0 ] && [ "$3" = 0 ] && fle "$1" 5 && fle "$RS_CTL_STALL" "$4"
}
# longest gap of a session log overlapping [from, to]
rs_window_gap() { # pod logtag f from to
  kcn exec "$1" -- awk -v a="$4" -v b="$5" 'NR>1 && $1>=a && p<=b && $1-p>m {m=$1-p} {p=$1} END{printf "%.2f\n", m+0}' "/tmp/rs-$2-$3.log" 2>/dev/null
}
# retransmissions of world's side of the 9004 session with the egress port
world_retrans() { # world-side peer port
  nsh "$WORLD" "ss -tni state established '( sport = :9004 and dport = :$1 )' | grep -o 'retrans:[0-9]*/[0-9]*' | cut -d/ -f2 | grep . || echo 0" | head -1
}

rs_session_start() { # pod 4|6 tag
  local pod=$1 f=$2 tag=$3 dst
  if [ "$f" = 4 ]; then dst=$WORLD4; else dst="[$WORLD6]"; fi
  put_file "$pod" "/tmp/rs-$tag-$f.sh" <<EOF
i=0
while :; do
  i=\$((i+1)); echo \$i
  read r || exit 1
  echo "\$(cut -d' ' -f1 /proc/uptime) \$r" >> /tmp/rs-$tag-$f.log
  sleep $RS_INTERVAL
done
EOF
  kcn exec "$pod" -- sh -c "rm -f /tmp/rs-$tag-$f.log; setsid socat TCP$f:$dst:9004 SYSTEM:'sh /tmp/rs-$tag-$f.sh' >/dev/null 2>&1 & echo \$! > /tmp/rs-$tag-$f.pid"
}

# "alive|dead <distinct world ports> <longest gap s> <gap end ts> <last ts> <world port> <lines> <tcp retransmits>"
rs_session_stats() { # pod 4|6 tag
  kcn exec "$1" -- sh -c "$PID_ALIVE; l=/tmp/rs-$3-$2.log; pid_alive \$(cat /tmp/rs-$3-$2.pid) && echo alive || echo dead
    awk '{print \$3}' \$l | sort -u | wc -l
    awk 'NR>1 && \$1-p>m {m=\$1-p; e=\$1} {p=\$1} END{printf \"%.2f %s\\n\", m+0, e+0}' \$l
    tail -1 \$l | awk '{print \$1, \$3}'; wc -l < \$l
    ss -tni state established '( dport = :9004 )' | grep -A1 '$(if [ "$2" = 4 ]; then echo "$WORLD4"; else echo "${WORLD6}"; fi)' | grep -o 'retrans:[0-9]*/[0-9]*' | cut -d/ -f2 | grep . || echo 0" 2>/dev/null | xargs
}

# keeps opening TCP and UDP v4/v6 connections until /tmp/rsp-<tag>.stop exists:
# one round (tcp4 tcp6 udp4 udp6, sequential) every RS_PROBE_PERIOD seconds.
# The rate is bounded on purpose: every closed TCP connection keeps a
# TIME_WAIT conntrack entry for 120 s and counts as block usage, and more than
# 0.7 x 64 entries per family would (correctly) make the agent claim another
# block, changing the dataplane during the scenario. 5 s gives ~30 entries.
RS_PROBE_PERIOD=${RS_PROBE_PERIOD:-5}
rs_probe_start() { # pod tag
  put_file "$1" "/tmp/rsp-$2.sh" <<EOF
while [ ! -e /tmp/rsp-$2.stop ]; do
  for s in TCP4:$WORLD4:9000 TCP6:[$WORLD6]:9000 UDP4:$WORLD4:9001 UDP6:[$WORLD6]:9001; do
    t=\$(cut -d' ' -f1 /proc/uptime)
    o=\$( (echo hi; sleep 0.3) | timeout 3 socat -T2 - \$s 2>&1 | tail -1)
    echo "\$t \$s \$o" >> /tmp/rsp-$2.log
    sleep $(python3 -c "print($RS_PROBE_PERIOD/4)")
  done
done
EOF
  kcn exec "$1" -- sh -c "rm -f /tmp/rsp-$2.log /tmp/rsp-$2.stop; setsid sh /tmp/rsp-$2.sh >/dev/null 2>&1 &"
}

# "<total> <failed> <first failures...>": a probe is ok when world answered
# with the egress IP of the family and a port number
rs_probe_eval() { # pod tag t0
  kcn exec "$1" -- sh -c "touch /tmp/rsp-$2.stop; sleep 4; cat /tmp/rsp-$2.log" 2>/dev/null |
    python3 -c '
import sys, ipaddress
eip4, eip6, t0 = sys.argv[1], ipaddress.ip_address(sys.argv[2]), float(sys.argv[3])
tot, bad = 0, []
for line in sys.stdin:
    f = line.split()
    if len(f) < 2: continue
    tot += 1
    ok = False
    if len(f) >= 4 and f[3].isdigit():
        a = f[2].strip("[]")
        try: ok = ipaddress.ip_address(a) in (ipaddress.ip_address(eip4), eip6)
        except ValueError: ok = False
        ok = ok and (("4:" in f[1]) == (":" not in a))
    if not ok: bad.append("%s@%+.1fs:%s" % (f[1].split(":")[0], float(f[0]) - t0, "_".join(f[2:]) or "no-reply"))
print(tot, len(bad), " ".join(bad[:4]))
' "$EIP4" "$EIP6" "$3"
}

rs_dp_snapshot() { # node
  nsh "$1" "nft -a list table inet berth 2>&1 | head -1; nft -s list table inet berth 2>&1
    ip -o link show | grep 'berth-'
    ip -4 route show table all proto 83; ip -6 route show table all proto 83
    ip -4 rule show | grep 'proto 83'; ip -6 rule show | grep 'proto 83'
    ip -4 neigh show proxy; ip -6 neigh show proxy" 2>&1
}
rs_quiet() { # one block per family on each node with a client pod, none draining
  local n
  for n in "$CP" "$W1" "$W2"; do
    [ "$(block_count "$n" IPv4):$(block_count "$n" IPv6)" = "1:1" ] || return 1
  done
  ! kc get portblocks -o json | jq -e '.items[]|select(.status.state=="Draining")' >/dev/null
}
rs_blocks_snapshot() { kc get portblocks -o json | jq -r '.items[]|"\(.metadata.name)/\(.metadata.uid)"' | sort | xargs; }

agent_pod() { kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent --field-selector spec.nodeName="$1" -o jsonpath='{.items[0].metadata.name}'; }
agent_ready() { # node [not-this-pod]
  local p; p=$(agent_pod "$1")
  [ -n "$p" ] && [ "$p" != "${2:-}" ] &&
    [ "$(kc -n "$SYS_NS" get pod "$p" -o jsonpath='{.status.containerStatuses[0].ready}')" = true ]
}
agent_restarts() { kc -n "$SYS_NS" get pod "$(agent_pod "$1")" -o jsonpath='{.status.containerStatuses[0].restartCount}'; }

# The CNI's node agent / controllers as "namespace kind/name" (kindnet,
# calico-node + calico-kube-controllers, cilium + cilium-operator).
cni_workloads() {
  case "$CNI" in
    kindnet) echo "kube-system ds/kindnet" ;;
    calico)  echo "calico-system ds/calico-node"; echo "calico-system deploy/calico-kube-controllers" ;;
    cilium)  echo "kube-system ds/cilium"; echo "kube-system deploy/cilium-operator" ;;
  esac
}
has_kube_proxy() { kc -n kube-system get ds kube-proxy >/dev/null 2>&1; }
rollout_all() { # "ns kind/name"...: restart all of them, then wait for all
  local w ns obj
  for w in "$@"; do read -r ns obj <<<"$w"; kc -n "$ns" rollout restart "$obj" >/dev/null || return 1; done
  for w in "$@"; do read -r ns obj <<<"$w"; kc -n "$ns" rollout status "$obj" --timeout=300s >/dev/null || return 1; done
}

# restart_<what>: perform the restart and return once it completed.
restart_agent_delete() { # node
  local node=$1 old; old=$(agent_pod "$1")
  kc -n "$SYS_NS" delete pod "$old" --wait=false >/dev/null
  wait_until 120 'agent_ready "$node" "$old"'
}
restart_agent_kill() { # node
  local node=$1 n0; n0=$(agent_restarts "$1")
  nsh "$node" "pkill -9 -f '^/usr/local/bin/berth agent'" || return 1
  wait_until 120 '[ "$(agent_restarts "$node")" -gt "$n0" ] && agent_ready "$node"'
}

# rs_scenario <name> <restart command...>
rs_scenario() {
  local sc=$1; shift
  local g=restart gw src gpod spod pod f n st tag t0 t1 tdone moved
  gw=$(gateway_node); gpod=$(client_pod_on "$gw")
  src=$W1; [ "$gw" = "$W1" ] && src=$W2
  spod=$(client_pod_on "$src")
  tag=$(echo "$sc" | tr -c 'a-z0-9\n' '-')
  log "group $g: $sc (gateway $gw / pod $gpod, remote source $src / pod $spod)"
  # start from a quiet allocation state (no growth/drain in progress from
  # earlier traffic), so that any dataplane change is due to the restart
  wait_until 200 'rs_quiet' || warn "$sc: allocation not quiet: $(kc get portblocks --no-headers 2>&1 | awk '{print $1, $6, $7}' | xargs)"

  for pod in "$spod" "$gpod"; do for f in 4 6; do rs_session_start "$pod" "$f" "$tag"; done; rs_probe_start "$pod" "$tag"; done
  for n in "$src" "$gw"; do rs_session_start "$(plain_pod_on "$n")" 4 "$tag-ctl"; done
  local -A dp0 sid0
  for n in "$CP" "$W1" "$W2"; do dp0[$n]=$(rs_dp_snapshot "$n"); sid0[$n]=$(tunnel_rx "$n"); done
  local blk0; blk0=$(rs_blocks_snapshot)
  sleep 3
  local pre_ok=1
  for pod in "$spod" "$gpod"; do for f in 4 6; do
    st=$(rs_session_stats "$pod" "$f" "$tag"); [[ "$st" == alive\ 1\ * ]] || pre_ok=0
  done; done
  (( pre_ok )) || warn "$sc: sessions not all established before the restart"

  local -A regs0
  for n in "$CP" "$W1" "$W2"; do regs0[$n]=$(active_regs "$n"); done
  agent_errors_snapshot
  t0=$(uptime_now)
  "$@"; local rc=$?
  tdone=$(uptime_now)
  echo "    $sc: restart completed in $(fsub "$tdone" "$t0")s (rc=$rc)"
  sleep "$RS_SETTLE"
  t1=$(uptime_now)
  local gw1; gw1=$(gateway_node); moved=0; [ "$gw1" = "$gw" ] || moved=1
  check $g "$sc: restart completed" "rc=$rc in $(fsub "$tdone" "$t0")s; gateway $gw -> $gw1" test "$rc" = 0

  # established sessions
  local alive ports gap gapend last wport lines retr wretr cg bound=$RS_GAP_MAX
  (( moved )) && bound=$RS_MOVE_MAX
  for pod in "$spod" "$gpod"; do for f in 4 6; do
    st=$(rs_session_stats "$pod" "$f" "$tag")
    read -r alive ports gap gapend last wport lines retr <<<"$st"
    wretr=$(world_retrans "${wport:-0}")
    local role=remote pn=$src why="" cgs=""; [ "$pod" = "$gpod" ] && { role=gateway-local; pn=$gw; }
    if ! fle "${gap:-99}" "$bound"; then
      cg=$(rs_window_gap "$(plain_pod_on "$pn")" "$tag-ctl" 4 "$(fsub "${gapend:-0}" "$(python3 -c "print(${gap:-0} + 1)")")" "$(python3 -c "print(${gapend:-0} + 1)")")
      cgs=", control pod on $pn stalled ${cg:-?}s in the same window"
      rs_stall_explained "${gap:-99}" "${retr:-1}" "${wretr:-1}" "${cg:-0}" &&
        why=" -> above bound but no retransmission either way and the unselected control pod stalled too: host CPU stall, not a network gap"
    fi
    check $g "$sc: est. TCP v$f $pod ($role)" \
      "$alive, $ports world port(s), longest gap ${gap}s (bound ${bound}s) ending at $(fsub "${gapend:-0}" "$t0")s, $lines echoes, retransmits pod/world ${retr:-?}/${wretr:-?}$cgs, last $(fsub "${last:-0}" "$t1")s after settle$why" \
      bash -c "$(declare -f fle rs_session_ok); rs_session_ok '$alive' '$ports' '${gap:-99}' '$bound' '${last:-0}' '$t1' || { [ -n '$why' ] && rs_session_ok '$alive' '$ports' 0 1 '${last:-0}' '$t1'; }"
  done; done
  for pod in "$spod" "$gpod"; do for f in 4 6; do
    kcn exec "$pod" -- sh -c "kill \$(cat /tmp/rs-$tag-$f.pid) 2>/dev/null; true" >/dev/null 2>&1
  done; done
  for n in "$src" "$gw"; do
    kcn exec "$(plain_pod_on "$n")" -- sh -c "kill \$(cat /tmp/rs-$tag-ctl-4.pid) 2>/dev/null; true" >/dev/null 2>&1
  done

  # new connections during the restart
  local tot bad first
  for pod in "$spod" "$gpod"; do
    read -r tot bad first < <(rs_probe_eval "$pod" "$tag" "$t0")
    check $g "$sc: new conns during restart $pod" "$((tot-bad))/$tot ok ${first:+(failed: $first)}" \
      test "${bad:-1}:$(( ${tot:-0} >= 8 ))" = "0:1"
  done

  # new connections right after
  for n in "$src" "$gw1"; do
    pod=$(client_pod_on "$n"); MSINK=(); MSINK_ON=1
    for f in 4 6; do for p in tcp udp sctp icmp; do matrix_check $g "$n" "$pod" "$f" "$p"; done; done
    MSINK_ON=0
    local nf; nf=$(printf '%s\n' "${MSINK[@]}" | grep -c '^FAIL')
    check $g "$sc: new tcp/udp/sctp/icmp v4+v6 $pod" \
      "$(( ${#MSINK[@]} - nf ))/${#MSINK[@]} ok$( ((nf)) && printf ' | %s' "$(printf '%s\n' "${MSINK[@]}" | grep '^FAIL' | head -3 | tr '\n' ' ')")" test "$nf" = 0
  done

  # CNI registrations (pod sandboxes the plugin reported) survive restarts
  local regs1 missing r
  for n in "$CP" "$W1" "$W2"; do
    regs1=$(active_regs "$n"); missing=$(regs_missing "${regs0[$n]}" "$regs1")
    check $g "$sc: CNI registrations kept $n" "$(echo "${regs0[$n]}" | wc -w) active before, $missing of pods that still exist missing after" test "$missing" = 0
  done

  # objects and dataplane
  local blk1; blk1=$(rs_blocks_snapshot)
  check $g "$sc: PortBlocks same names+UIDs" "$(echo "$blk0" | wc -w) blocks$( [ "$blk0" = "$blk1" ] || echo "; before: $blk0; after: $blk1")" test "$blk0" = "$blk1"
  local dp1 diff
  for n in "$CP" "$W1" "$W2"; do
    dp1=$(rs_dp_snapshot "$n")
    if (( moved )) && { [ "$n" = "$gw" ] || [ "$n" = "$gw1" ]; }; then
      echo "    $sc: $n: gateway role moved, dataplane change expected"
      continue
    fi
    diff=$(diff <(echo "${dp0[$n]}") <(echo "$dp1") | grep '^[<>]' | head -4 | tr '\n' ' ')
    check $g "$sc: dataplane unchanged $n" "$(echo "$dp1" | wc -l) lines (nft table handle, rules, devices+ifindex, routes, rules, proxies)${diff:+; diff: $diff}" test -z "$diff"
  done
  # the remote source node carries the sessions (counter > 0 before); other
  # non-gateway nodes are checked when they had received tunnelled return traffic before
  local s1
  for n in "$CP" "$W1" "$W2"; do
    [ "$n" = "$gw" ] || [ "$n" = "$gw1" ] && continue
    [ "$n" = "$src" ] || (( ${sid0[$n]:-0} > 0 )) || continue
    s1=$(tunnel_rx "$n")
    check $g "$sc: tunnel_rx counter kept $n" "${sid0[$n]} -> $s1" test "$s1" -ge "${sid0[$n]}" -a "${sid0[$n]}" -gt 0
  done
}

phase_restart() {
  local g=restart gw
  log "group $g: components restart under traffic (CNI=$CNI${CILIUM_MODE:+/$CILIUM_MODE})"
  gw=$(gateway_node)
  local src=$W1; [ "$gw" = "$W1" ] && src=$W2
  rs_scenario "agent@source delete" restart_agent_delete "$src"
  rs_scenario "agent@source kill-9" restart_agent_kill "$src"
  rs_scenario "agent@gateway delete" restart_agent_delete "$(gateway_node)"
  rs_scenario "agent@gateway kill-9" restart_agent_kill "$(gateway_node)"
  rs_scenario "controller" rollout_all "$SYS_NS deploy/berth-controller"
  if has_kube_proxy; then
    rs_scenario "kube-proxy" rollout_all "kube-system ds/kube-proxy"
  else
    echo "    no kube-proxy DaemonSet (kube-proxy replacement): scenario skipped"
  fi
  local cw all; mapfile -t cw < <(cni_workloads)
  rs_scenario "cni $CNI" rollout_all "${cw[@]}"
  all=("$SYS_NS ds/berth-agent" "$SYS_NS deploy/berth-controller" "${cw[@]}")
  has_kube_proxy && all+=("kube-system ds/kube-proxy")
  rs_scenario "all at once" rollout_all "${all[@]}"
}

# BPF_DIVERT=1: the divert program is pinned and attached on every node's
# uplink, it diverted the selected pods' traffic, and the agents never had to
# re-attach it (nothing got in front of it, also not across the CNI restarts
# of group restart).
phase_divert() {
  local g=divert n m piece dv rt ld nh ra
  log "group $g: tcx divert state on every node (--bpf-divert=on)"
  for n in "$CP" "${WORKERS[@]}"; do
    piece=$(nsh "$n" "ls /sys/fs/bpf/berth/links 2>/dev/null" | xargs)
    check $g "$n: divert link pinned on ${NODE_DEV[$n]}" "pinned links: [$piece]" grep -qw -- "${NODE_DEV[$n]}" <<<"$piece"
    m=$(nx "$n" curl -s -m 5 "http://${NODE_IP4[$n]}:9811/metrics")
    dv=$(awk '/^berth_divert_diverted_packets_total/{s+=$2} END{printf "%d", s}' <<<"$m")
    rt=$(awk '/^berth_divert_returned_packets_total/{printf "%d", $2}' <<<"$m")
    ld=$(awk '/^berth_divert_leak_drops_total/{printf "%d", $2}' <<<"$m")
    nh=$(awk '/^berth_divert_no_helper_drops_total/{printf "%d", $2}' <<<"$m")
    ra=$(awk '/^berth_divert_reattachments_total/{s+=$2} END{printf "%d", s}' <<<"$m")
    check $g "$n: selected pods' packets were diverted" "diverted $dv, returned $rt, leak drops $ld, no-helper drops $nh" test "${dv:-0}" -gt 0
    check $g "$n: no re-attachment was needed" "berth_divert_reattachments_total $ra" test "${ra:-x}" = 0
  done
}

dump_debug() {
  log "debug: agents' last log lines"
  kc -n "$SYS_NS" logs -l app.kubernetes.io/name=berth-agent --tail=5 --prefix 2>&1 | tail -30
  kc get portblocks -o wide 2>&1 | head -40
}

# error lines per agent pod (kept for pods that are later replaced/killed)
declare -A AGENT_ERR AGENT_ERR_TEXT
agent_errors_snapshot() {
  local p c l
  for p in $(kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent -o name); do
    l=$(kc -n "$SYS_NS" logs "$p" 2>/dev/null | grep '"level":"error"')
    c=$(grep -c . <<<"$l")
    if (( c > ${AGENT_ERR[$p]:-0} )); then
      AGENT_ERR[$p]=$c
      # keep the messages (ts, logger, msg, error) for the final check's detail
      AGENT_ERR_TEXT[$p]=$(sed -E 's/.*"ts":"([^"]*)".*"msg":"([^"]*)"(.*"error":"([^"]*)")?.*/\1 \2: \4/' <<<"$l" | cut -c1-220 | head -3 | tr '\n' ';')
    fi
    : "${AGENT_ERR[$p]:=0}"
  done
}

ONLY=${ONLY:-alloc matrix negative icmperr bulk failover dest leak metrics restart svc-l2 svc-switch svc-bgp svc-drop svc-kubevip}
want() { [[ " $ONLY " == *" $1 "* ]]; }

# ================================================================= main ====
main() {
  local t_start; t_start=$(now)
  [ "$(id -u)" != 0 ] || die "run as a normal user with passwordless sudo"
  create_cluster
  build_images
  discover_nodes
  discover_addresses
  discover_cidrs
  deploy
  start_world
  kc delete namespace "$NS" --ignore-not-found --wait=true >/dev/null
  kc delete egressnat --all >/dev/null 2>&1
  kc label node --all "$GW_LABEL-" "$DISABLE_LABEL-" >/dev/null 2>&1
  create_egress
  echo "    nodes: CP=$CP W1=$W1 W2=$W2; kind net $KIND_NET4 $KIND_NET6; world $WORLD4 $WORLD6; EIP $EIP4 $EIP6; CNI chain $CHAIN ($(chain_active_file "$W1"): $(chain_entry_ok "$W1" && echo chained || echo not chained))"
  echo "    CNI: $(cni_describe); kube-proxy: $(has_kube_proxy && kc -n kube-system get cm kube-proxy -o jsonpath='{.data.config\.conf}' | awk '/^mode:/{print "mode=" ($2==""||$2=="\"\"" ? "iptables(default)" : $2)}' || echo none); k8s $(kc version -o json | jq -r .serverVersion.gitVersion); kernel $(uname -r)"

  want alloc && phase_alloc
  setup_matrix_pods
  want matrix && phase_matrix
  want negative && phase_negative
  want icmperr && phase_icmperr
  want bulk && phase_bulk
  want failover && phase_failover
  want dest && phase_dest
  want leak && phase_leak
  want metrics && phase_metrics
  want restart && phase_restart
  # announce mode Service (announce.sh, docs/announcement.md)
  want svc-l2 && phase_svc_l2
  want svc-switch && phase_svc_switch
  want svc-bgp && phase_svc_bgp
  want svc-drop && phase_svc_drop
  want svc-kubevip && phase_svc_kubevip
  [ "${BPF_DIVERT:-0}" = 1 ] && phase_divert
  check final "no overlapping blocks at the end" "" no_overlaps
  agent_errors_snapshot
  local errs=${OLD_AGENT_ERRORS:-0} p
  for p in "${!AGENT_ERR[@]}"; do errs=$((errs + AGENT_ERR[$p])); done
  local etext=""; for p in "${!AGENT_ERR_TEXT[@]}"; do etext+="${p#pod/}: ${AGENT_ERR_TEXT[$p]} "; done
  check final "agents logged no errors" "$errs error lines (every agent pod of the run, incl. restarted/replaced ones, + the old gateway's agent before removal)${etext:+; $etext}" test "$errs" = 0

  echo "    world socat errors other than ECONNRESET (test server side): $(nsh "$WORLD" "grep -h ' E ' /tmp/socat-*.log | grep -vc 'Connection reset by peer'")"
  echo; echo "elapsed: $(( $(now) - t_start ))s"
  if ! summary; then dump_debug; exit 1; fi
}

[[ "${BASH_SOURCE[0]}" != "$0" ]] || main "$@"
