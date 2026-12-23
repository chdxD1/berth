# shellcheck shell=bash
# Group "leak": a selected pod's traffic to an egress destination must never
# leave the node un-NATed (docs/leak-protection.md). Sourced by run.sh.
#
# World has an address WL4/WL6 that only this group talks to; a tcpdump on
# world records the source of every packet to it, so any source other than
# the leak egress' IP (LEIP4/LEIP6) is a leak, for every protocol.
#
# Flood pods: the container's first instruction records the start time and
# then, for FLOOD_SECS, sends UDP (new flows + one long-lived fixed-port flow),
# TCP, SCTP and ICMP over v4 and v6 to WL. TCP/UDP/SCTP replies carry the
# address world saw: the first reply showing the egress IP is the pod's
# "time to first successful packet".
#
# Modes (one fresh EgressNAT each, so the first round runs on a node without
# any PortBlock of it): chain on + Drop, chain on + Hold, chain off + Drop,
# chain off + Allow (control: must show leaks, or the test is not sensitive).
# Then exhaustion (no block obtainable) for Drop / Hold / Allow, agent down,
# agent restart while pods start, CNI and kube-proxy restarts while pods
# start, and DEL hygiene.

LEAK_ROLE=leak
FLOOD_SECS=${FLOOD_SECS:-8}
LEAK_PODS=${LEAK_PODS:-4}        # pods per round on the leak node
LEAK_TTF_MAX=${LEAK_TTF_MAX:-6}  # s: first EIP reply per protocol within this
LEAK_BS=1024                     # big blocks: the floods open many flows

slug() { echo "$1" | tr 'A-Z' 'a-z' | tr -cs 'a-z0-9\n' '-' | sed 's/^-*//; s/-*$//'; }
leak_excl() { local c out=""; for c in $POD_CIDRS $SVC_CIDRS; do out+="$c "; done; jlist $out; }

# leak_egress_create <name> <policy> [pmin pmax blocksize]
leak_egress_create() {
  local name=$1 pol=$2 pmin=${3:-1024} pmax=${4:-65535} bs=${5:-$LEAK_BS}
  kc apply -f - >/dev/null <<EOF || die "EgressNAT $name apply failed"
apiVersion: egress.berth.dev/v1alpha1
kind: EgressNAT
metadata: {name: $name}
spec:
  egressIPs: [$LEIP4, $LEIP6]
  podSelector: {matchLabels: {berth-e2e: $name}}
  gatewayNodeSelector: {$GW_LABEL: "true"}
  blockSize: $bs
  portRange: {min: $pmin, max: $pmax}
  bypassCIDRs: []
  excludedCIDRs: $(leak_excl)
  onUnavailable: $pol
EOF
  wait_until 60 '[ -n "$(EGRESS=$name gateway_node)" ]' || warn "$name: no gateway elected"
}
leak_egress_delete() {
  kc delete egressnat "$1" --ignore-not-found --wait=true >/dev/null
  wait_until 120 '[ "$(kc get portblocks -o json | jq --arg e "$1" "[.items[]|select(.spec.egressNAT==\$e)]|length")" = 0 ]' ||
    warn "$1: PortBlocks not garbage-collected"
}

# The flood script (first instruction of the container).
flood_script() {
  cat <<EOF
date +%s.%N > /tmp/start
END=\$(( \$(date +%s) + $FLOOD_SECS ))
first() { [ -e /tmp/first-\$1 ] || date +%s.%N > /tmp/first-\$1; }
ok() { case "\$(echo "\$1" | tr -d '[]')" in "$LEIP4 "*|"$LEIP6 "*|"$(python3 -c "import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]).exploded)" "$LEIP6") "*) return 0;; esac; return 1; }
udp_long() { while [ \$(date +%s) -lt \$END ]; do echo u; sleep 0.05; done | socat -u - UDP\$1:\$2:9005,sourceport=4100\$1 2>/dev/null; }
udp() { while [ \$(date +%s) -lt \$END ]; do o=\$( (echo n; sleep 0.5) | timeout 2 socat -T1 -t1 - UDP\$1:\$2:9103 2>/dev/null); ok "\$o" && first udp\$1; sleep 0.2; done; }
tcp() { while [ \$(date +%s) -lt \$END ]; do o=\$( (echo t; sleep 0.2) | timeout 2 socat -T1 - TCP\$1:\$2:9000,connect-timeout=1 2>/dev/null); ok "\$o" && first tcp\$1; sleep 0.2; done; }
sctp() { while [ \$(date +%s) -lt \$END ]; do o=\$( (echo s; sleep 0.3) | timeout 2 socat -T1 - SCTP\$1:\$2:9002 2>/dev/null); ok "\$o" && first sctp\$1; sleep 0.2; done; }
icmp() { ping -\$1 -i 0.2 -W 1 -w $FLOOD_SECS \$2 >/dev/null 2>&1; }
for f in 4 6; do
  if [ \$f = 4 ]; then d=$WL4; else d="[$WL6]"; fi
  a=$WL4; [ \$f = 6 ] && a=$WL6
  udp_long \$f \$d & udp \$f \$d & tcp \$f \$d & sctp \$f \$d & icmp \$f \$a &
done
wait
touch /tmp/flood-done
exec sleep infinity
EOF
}

# leak_pod <name> <node> <role> [flood|sleep]
leak_pod() {
  local name=$1 node=$2 role=$3 kind=${4:-flood} script
  if [ "$kind" = flood ]; then script=$(flood_script); else script="exec sleep infinity"; fi
  kcn apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels: {berth-e2e: $role, berth-leak: "true"}
spec:
  nodeName: $node
  shareProcessNamespace: true
  terminationGracePeriodSeconds: 0
  tolerations: [{operator: Exists}]
  containers:
  - name: c
    image: $TOOLS_IMAGE
    imagePullPolicy: Never
    command: [sh, -c]
    args:
    - |
$(echo "$script" | sed 's/^/      /')
EOF
}

# world capture of everything sent to WL
leak_capture_start() { # tag
  nsh "$WORLD" "rm -f /tmp/leak-$1.txt; (tcpdump -nn -tt -l -i eth0 'dst host $WL4 or dst host $WL6' > /tmp/leak-$1.txt 2>/dev/null &) ; true"
  sleep 1
}
leak_capture_stop() { nsh "$WORLD" "pkill -f 'tcpdump.*$WL4' ; true"; sleep 0.5; }

# leak_analyze <tag> [pod start times...] -> "<total> <from-EIP> <leaked> <first-leak> <last-leak> <sources> <protos>
#   <icmp4-eip> <icmp6-eip> <first-eip-ts> <max leak delay after the latest pod start before it>"
leak_analyze() {
  nsh "$WORLD" "cat /tmp/leak-$1.txt" 2>/dev/null | python3 -c '
import sys, ipaddress
eips = {ipaddress.ip_address(a) for a in sys.argv[1:3]}
tot = ok = 0; leaks = []; srcs = {}; protos = {}; icmp = {4: 0, 6: 0}; first_ok = None
def addr(tok):
    tok = tok.rstrip(":,")
    try: return ipaddress.ip_address(tok)
    except ValueError: pass
    try: return ipaddress.ip_address(tok.rsplit(".", 1)[0])
    except ValueError: return None
for line in sys.stdin:
    f = line.split()
    if len(f) < 4 or f[1] not in ("IP", "IP6"): continue
    # IPv6 neighbour discovery (types 133-137) from nodes/gateway proxy NDP is
    # not pod traffic (ARP is not IP and never matches)
    if f[1] == "IP6" and ("neighbor solicitation" in line or "neighbor advertisement" in line or "router solicitation" in line or "router advertisement" in line or "redirect" in line): continue
    a = addr(f[2])
    if a is None: continue
    tot += 1
    p = "icmp" if "ICMP" in line else "sctp" if "sctp" in line else "udp" if "UDP" in line else "tcp" if "Flags" in line else "other"
    if a in eips:
        ok += 1
        if p == "icmp": icmp[a.version] += 1
        if first_ok is None: first_ok = float(f[0])
    else:
        leaks.append(float(f[0])); srcs[str(a)] = srcs.get(str(a), 0) + 1; protos[p] = protos.get(p, 0) + 1
starts = sorted(float(x) for x in sys.argv[3:] if float(x) > 0)
lag = 0.0
for t in leaks:
    prior = [x for x in starts if x <= t + 0.05]
    if prior: lag = max(lag, t - prior[-1])
print(tot, ok, len(leaks), min(leaks) if leaks else 0, max(leaks) if leaks else 0,
      ",".join("%s:%d" % kv for kv in sorted(srcs.items())) or "-", ",".join("%s:%d" % kv for kv in sorted(protos.items())) or "-",
      icmp[4], icmp[6], first_ok or 0, "%.2f" % lag)
' "$LEIP4" "$LEIP6" ${2:-}
}

# per pod: "<start> <first-tcp4> <first-tcp6> <first-udp4> <first-udp6> <first-sctp4> <first-sctp6>" (0 = none)
leak_pod_times() {
  kcn exec "$1" -- sh -c 'printf "%s" "$(cat /tmp/start 2>/dev/null || echo 0)"; for p in tcp4 tcp6 udp4 udp6 sctp4 sctp6; do printf " %s" "$(cat /tmp/first-$p 2>/dev/null || echo 0)"; done; echo' 2>/dev/null
}

leak_wait_flooded() { # pods...: all flood scripts finished (or 60 s)
  local p end=$(( $(now) + FLOOD_SECS + 60 ))
  for p in "$@"; do
    while (( $(now) < end )); do
      kcn exec "$p" -- test -e /tmp/flood-done >/dev/null 2>&1 && break
      sleep 2
    done
  done
}

leak_counters() { # node egress -> "drop4/drop6 hold4/hold6"
  local c; c=$(nx "$1" nft -j list counters table inet berth 2>/dev/null)
  echo "$c" | jq -r --arg e "$2" '[.nftables[]|.counter?|select(.)|{(.name): .packets}]|add // {} |
    "drop \(.["drop_v4_"+$e] // 0)/\(.["drop_v6_"+$e] // 0) hold \(.["hold_v4_"+$e] // 0)/\(.["hold_v6_"+$e] // 0)"'
}

# ttf statistics over pods: prints "proto:median/max(n)" and returns 1 if a
# protocol has no success within LEAK_TTF_MAX for some pod
leak_ttf() { # file with "pod start t4 t6 u4 u6 s4 s6" lines
  python3 - "$1" "$LEAK_TTF_MAX" <<'PY'
import sys, statistics
names = ["tcp4", "tcp6", "udp4", "udp6", "sctp4", "sctp6"]
vals = {n: [] for n in names}; bad = []
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) < 8: continue
    pod, start = f[0], float(f[1])
    for n, t in zip(names, f[2:8]):
        t = float(t)
        if t <= 0 or start <= 0: bad.append("%s:%s:none" % (pod, n)); continue
        d = t - start; vals[n].append(d)
        if d > float(sys.argv[2]): bad.append("%s:%s:%.2fs" % (pod, n, d))
out = []
for n in names:
    v = vals[n]
    out.append("%s %s" % (n, "%.2f/%.2f(%d)" % (statistics.median(v), max(v), len(v)) if v else "none"))
print(", ".join(out) + (" | missing/slow: " + " ".join(bad[:6]) if bad else ""))
sys.exit(1 if bad else 0)
PY
}

# One mode: rounds of LEAK_PODS flood pods on node L (round 1 fresh: no block
# of the egress anywhere), the last round adds one pod on the gateway node.
# leak_mode <label> <policy> <expect: noleak|xfail|leak>
leak_mode() {
  local label=$1 pol=$2 expect=$3 g=leak name gw L r i pods=() rp tag times all_times
  name="$LEAK_ROLE-$(slug "$label")"
  name=${name:0:40}
  leak_egress_create "$name" "$pol"
  gw=$(EGRESS=$name gateway_node)
  L=$W1; [ "$gw" = "$W1" ] && L=$W2
  log "group $g: $label (egress $name, onUnavailable $pol, gateway $gw, pods on $L)"
  check $g "$label: no PortBlock of the egress before the first round" "$(kc get portblocks -o json | jq --arg e "$name" '[.items[]|select(.spec.egressNAT==$e)]|length') blocks" \
    test "$(kc get portblocks -o json | jq --arg e "$name" '[.items[]|select(.spec.egressNAT==$e)]|length')" = 0
  all_times=$(mktemp)
  local leaked_total=0 summary=""
  for r in 1 2 3; do
    tag="$name-r$r"; rp=()
    leak_capture_start "$tag"
    for i in $(seq "$LEAK_PODS"); do rp+=("$name-r$r-$i"); leak_pod "$name-r$r-$i" "$L" "$name"; done
    if [ "$r" = 3 ]; then rp+=("$name-r3-gw"); leak_pod "$name-r3-gw" "$gw" "$name"; fi
    kcn wait --for=condition=Ready "${rp[@]/#/pod/}" --timeout=120s >/dev/null 2>&1 || warn "$label r$r: pods not ready: $(kcn get pods "${rp[@]}" --no-headers 2>&1 | awk '{print $1, $3}' | xargs)"
    leak_wait_flooded "${rp[@]}"
    leak_capture_stop
    times=$(mktemp)
    for i in "${rp[@]}"; do echo "$i $(leak_pod_times "$i")" >> "$times"; done
    cat "$times" >> "$all_times"
    local tot ok lk fl ll srcs protos ic4 ic6 fok t0r lag
    read -r tot ok lk fl ll srcs protos ic4 ic6 fok lag < <(leak_analyze "$tag" "$(awk '{print $2}' "$times" | xargs)")
    t0r=$(awk '$2>0{print $2}' "$times" | sort -n | head -1)
    local kind="warm"; [ "$r" = 1 ] && kind="fresh node"
    local leakwin="-"; (( lk > 0 )) && leakwin="leaks from +$(python3 -c "print('%.2f' % ($fl - ${t0r:-$fl}))")s to +$(python3 -c "print('%.2f' % ($ll - ${t0r:-$ll}))")s after the first pod start, each at most ${lag}s after the latest pod start before it; pod starts +$(awk -v t="${t0r:-0}" '$2>0{printf "%.1f ", $2-t}' "$times")s"
    echo "    $label round $r ($kind, ${#rp[@]} pods): world got $tot packets, $ok from the EIP, $lk leaked (sources $srcs; protos $protos; $leakwin); ICMP echo from EIP v4=$ic4 v6=$ic6; guard counters on $L: $(leak_counters "$L" "$name")"
    leaked_total=$((leaked_total + lk))
    summary+="r$r:$lk/$tot "
    case $expect in
      noleak) check $g "$label r$r ($kind): no packet left un-NATed" "world: $tot packets, $ok from $LEIP4/$LEIP6, leaked $lk ($srcs)" test "$lk" = 0 ;;
      xfail)
        if (( lk > 0 )); then record $g "$label r$r ($kind): un-NATed packets" XFAIL "leaked $lk of $tot ($srcs; $protos; $leakwin): without the CNI chain the pod sends before the agent knows its address"
        else record $g "$label r$r ($kind): un-NATed packets" PASS "no leak observed ($tot packets) - not guaranteed without the chain"; fi ;;
    esac
    if [ "$expect" != leak ]; then
      check $g "$label r$r: v4+v6 ICMP left with the EIP" "echo requests from the EIP v4=$ic4 v6=$ic6" test "$ic4" -gt 0 -a "$ic6" -gt 0
    fi
    rm -f "$times"
    pods+=("${rp[@]}")
  done
  if [ "$expect" = leak ]; then
    check $g "$label (control): the test detects leaks" "leaked per round (leaked/total): $summary" test "$leaked_total" -ge 1
  else
    local ttf; ttf=$(leak_ttf "$all_times"); local rc=$?
    echo "    TIMING $label: time to first reply showing the EIP, median/max over pods (s): $ttf"
    check $g "$label: every pod reached world with the EIP (tcp/udp/sctp v4+v6 within ${LEAK_TTF_MAX}s)" "$ttf" test "$rc" = 0
  fi
  rm -f "$all_times"
  # DEL hygiene on one pod of the leak node
  local hp="${pods[0]}" hip4 hip6
  hip4=$(pod_ip "$hp" 4); hip6=$(pod_ip "$hp" 6)
  kcn delete pod "${pods[@]}" --wait=true >/dev/null 2>&1
  leak_del_hygiene "$label" "$L" "$hip4" "$hip6"
  leak_egress_delete "$name"
}

leak_del_hygiene() { # label node ip4 ip6
  local g=leak label=$1 n=$2 ip4=$3 ip6=$4 inset ct
  sleep 3
  inset=$(nx "$n" nft list table inet berth 2>/dev/null | grep -cwF -e "$ip4" -e "$ip6")
  ct=$( (nx "$n" conntrack -L -f ipv4 --orig-src "$ip4" --reply-dst "$LEIP4" 2>/dev/null; nx "$n" conntrack -L -f ipv6 --orig-src "$ip6" --reply-dst "$LEIP6" 2>/dev/null) | grep -c .)
  check $g "$label: DEL removes the pod address from the nft sets" "$ip4 / $ip6 found $inset times in table inet berth on $n" test "$inset" = 0
  check $g "$label: DEL flushes the pod's conntrack entries on the egress IPs" "$ct entries orig-src $ip4/$ip6 reply-dst $LEIP4/$LEIP6 on $n" test "$ct" = 0
}

# --------------------------------------------------- chain on / chain off
chain_entry_ok() { # node: the active conflist ends with berth
  nsh "$1" 'f=$(ls /etc/cni/net.d | grep -E "\.(conf|conflist|json)$" | sort | head -1); jq -e ".plugins[-1].type == \"berth\"" "/etc/cni/net.d/$f"' >/dev/null 2>&1
}
chain_active_file() { nsh "$1" 'ls /etc/cni/net.d | grep -E "\.(conf|conflist|json)$" | sort | head -1'; }

# agent_chain <off|native|auto>: set --cni-chain and roll the agents
agent_chain() {
  local args
  local extra='[]'
  # Calico eBPF: berth-SNATed packets carry Calico's "pre-approved" mark (docs/calico-ebpf.md)
  [ "${CALICO_MODE:-}" = bpf ] && [ "${CALICO_SNAT_MARK:-1}" = 1 ] && extra='["--snat-mark=0x03000000"]'
  # BPF_DIVERT=1: tcx divert for eBPF datapaths that bypass netfilter (docs/cilium-ebpf.md)
  [ "${BPF_DIVERT:-0}" = 1 ] && extra=$(jq -c '. + ["--bpf-divert=on"]' <<<"$extra")
  # TUNNEL_FAMILY=ipv4|ipv6: underlay of the VXLAN return tunnel (default: the nodes' first InternalIP)
  [ -n "${TUNNEL_FAMILY:-}" ] && extra=$(jq -c --arg f "--tunnel-family=$TUNNEL_FAMILY" '. + [$f]' <<<"$extra")
  args=$(kc -n "$SYS_NS" get ds berth-agent -o json | jq -c --arg m "--cni-chain=$1" --argjson x "$extra" '[.spec.template.spec.containers[0].args[] | select((startswith("--cni-chain=") or startswith("--snat-mark=") or startswith("--bpf-divert") or startswith("--tunnel-family="))|not)] + [$m] + $x')
  kc -n "$SYS_NS" patch ds berth-agent --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":$args}]" >/dev/null
  kc -n "$SYS_NS" rollout status ds/berth-agent --timeout=180s >/dev/null
}

chain_off() {
  log "CNI chain off ($CHAIN mode)"
  local n p
  if [ "$CHAIN" = native ]; then
    cilium_cni_cm_apply without
    kc -n kube-system rollout restart ds/cilium >/dev/null && kc -n kube-system rollout status ds/cilium --timeout=300s >/dev/null
  else
    agent_chain off
    for p in $(kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent -o name); do
      kc -n "$SYS_NS" exec "$p" -- berth cleanup --dataplane=false --cni-conf-dir=/host/etc/cni/net.d --cni-bin-dir=/host/opt/cni/bin >/dev/null
    done
  fi
  for n in "$CP" "${WORKERS[@]}"; do wait_until 60 '! chain_entry_ok "$n"'; done
  local on=0; for n in "$CP" "${WORKERS[@]}"; do chain_entry_ok "$n" && on=$((on+1)); done
  check leak "chain off: no node has the berth entry" "$on nodes still chained ($(chain_active_file "$W1"))" test "$on" = 0
}

chain_on() {
  log "CNI chain on ($CHAIN mode)"
  local n
  if [ "$CHAIN" = native ]; then
    cilium_cni_cm_apply with
    kc -n kube-system rollout restart ds/cilium >/dev/null && kc -n kube-system rollout status ds/cilium --timeout=300s >/dev/null
  else
    agent_chain "$CHAIN"
  fi
  for n in "$CP" "${WORKERS[@]}"; do wait_until 60 'chain_entry_ok "$n"'; done
  local on=0; for n in "$CP" "${WORKERS[@]}"; do chain_entry_ok "$n" && on=$((on+1)); done
  check leak "chain on: every node's active conflist ends with berth" "$on/3 nodes ($(chain_active_file "$W1"))" test "$on" = 3
}

# ------------------------------------------------------------ exhaustion
# A port range smaller than one block: no node can ever claim a block.
leak_exhaustion() { # policy
  local g=leak pol=$1 name="$LEAK_ROLE-ex-$(echo "$1" | tr 'A-Z' 'a-z')" gw L p1 p2 tag
  leak_egress_create "$name" "$pol" 60000 60010 64
  gw=$(EGRESS=$name gateway_node); L=$W1; [ "$gw" = "$W1" ] && L=$W2
  log "group $g: exhaustion, onUnavailable $pol (egress $name, port range 60000-60010 < one block, pods on $L)"
  local c0; c0=$(leak_counters "$L" "$name")
  tag="$name"; leak_capture_start "$tag"
  p1="$name-1"; p2="$name-2"
  leak_pod "$p1" "$L" "$name"; leak_pod "$p2" "$L" "$name"
  kcn wait --for=condition=Ready "pod/$p1" "pod/$p2" --timeout=120s >/dev/null 2>&1 || warn "exhaustion $pol: pods not ready"
  if [ "$pol" = Hold ]; then
    # phase 1: no block at all (held, then dropped); phase 2 below: room for
    # a block appears and held packets are released
    sleep 3.5
  else
    leak_wait_flooded "$p1" "$p2"
    sleep 3   # held packets time out (2 s)
  fi
  leak_capture_stop
  local tot ok lk fl ll srcs protos ic4 ic6 fok
  read -r tot ok lk fl ll srcs protos ic4 ic6 fok _ < <(leak_analyze "$tag")
  local c1 blocks ev
  c1=$(leak_counters "$L" "$name")
  blocks=$(kc get portblocks -o json | jq --arg e "$name" '[.items[]|select(.spec.egressNAT==$e)]|length')
  ev=$(kc get events -A --field-selector reason=PortsExhausted -o json | jq -r --arg e "$name" '[.items[]|select(.involvedObject.name==$e)]|length')
  echo "    exhaustion $pol: world got $tot packets ($ok from the EIP, $lk leaked: $srcs $protos); blocks $blocks; PortsExhausted events $ev; guard counters on $L before: $c0, after: $c1"
  check $g "exhaustion $pol: no block obtainable" "$blocks blocks, $ev PortsExhausted events" test "$blocks" = 0 -a "$ev" -ge 1
  case $pol in
    Drop)
      check $g "exhaustion Drop: nothing leaves (fail closed)" "world: $tot packets to WL, $lk not from the EIP ($srcs)" test "$tot" = 0
      local d; d=$(echo "$c1" | sed -n 's/^drop \([0-9]*\)\/\([0-9]*\).*/\1 \2/p')
      check $g "exhaustion Drop: drop counter per egress rises (v4+v6)" "$c1" bash -c "set -- $d; [ \"\${1:-0}\" -gt 0 ] && [ \"\${2:-0}\" -gt 0 ]"
      local evd; evd=$(kc get events -A --field-selector reason=LeakGuardDrop -o json | jq -r --arg e "$name" '[.items[]|select(.involvedObject.name==$e)]|length')
      check $g "exhaustion Drop: LeakGuardDrop event on the EgressNAT" "$evd events" test "$evd" -ge 1
      ;;
    Hold)
      check $g "exhaustion Hold: nothing leaves (held, then dropped)" "world: $tot packets to WL, $lk not from the EIP ($srcs)" test "$tot" = 0
      local h; h=$(echo "$c1" | sed -n 's/.*hold \([0-9]*\)\/\([0-9]*\)$/\1 \2/p')
      check $g "exhaustion Hold: packets were queued (hold counter v4+v6)" "$c1" bash -c "set -- $h; [ \"\${1:-0}\" -gt 0 ] && [ \"\${2:-0}\" -gt 0 ]"
      local tmo; tmo=$(hold_metric "$L" "$name" timeout)
      check $g "exhaustion Hold: held packets dropped after the hold timeout" "berth_hold_packets_total{result=timeout} = $tmo on $L" test "${tmo%.*}" -gt 0
      # phase 2: the port range grows, the agent claims a block and releases
      # what it holds (accept -> nat postrouting with the fresh rule)
      leak_capture_start "$tag-release"
      local t_patch; t_patch=$(date +%s.%N)
      kc patch egressnat "$name" --type merge -p '{"spec":{"portRange":{"min":1024,"max":65535}}}' >/dev/null
      leak_wait_flooded "$p1" "$p2"
      leak_capture_stop
      read -r tot ok lk fl ll srcs protos ic4 ic6 fok _ < <(leak_analyze "$tag-release")
      local rel; rel=$(hold_metric "$L" "$name" released)
      echo "    exhaustion Hold, range widened: world got $tot packets ($ok from the EIP, first $(python3 -c "print('%.2f' % (${fok:-0} - $t_patch))")s after the patch; $lk leaked: $srcs); released $rel; blocks $(kc get portblocks -o json | jq --arg e "$name" '[.items[]|select(.spec.egressNAT==$e)]|length'); counters $(leak_counters "$L" "$name")"
      check $g "Hold: after a block becomes available, held packets are released" "berth_hold_packets_total{result=released} = $rel on $L" test "${rel%.*}" -gt 0
      check $g "Hold: released traffic leaves with the EIP only" "world: $tot packets, $ok from the EIP, $lk leaked ($srcs)" test "$lk" = 0 -a "$ok" -gt 0
      ;;
    Allow)
      check $g "exhaustion Allow (control): traffic leaks to the CNI" "world: $lk of $tot packets not from the EIP ($srcs)" test "$lk" -ge 1 ;;
  esac
  kcn delete pod "$p1" "$p2" --wait=true >/dev/null 2>&1
  leak_egress_delete "$name"
}

hold_metric() { # node egress result
  nx "$1" curl -s "${NODE_IP4[$1]}:9811/metrics" 2>/dev/null | awk -v e="$2" -v r="$3" '$1 ~ /^berth_hold_packets_total/ && index($1, "egress=\""e"\"") && index($1, "result=\""r"\"") {s+=$2} END{print s+0}'
}

# ------------------------------------------------------------ agent down
leak_agent_down() {
  local g=leak name="$LEAK_ROLE-agentdown" gw L sel=ad-sel plain=ad-plain t_back t_run
  leak_egress_create "$name" Drop
  gw=$(EGRESS=$name gateway_node); L=$W1; [ "$gw" = "$W1" ] && L=$W2
  log "group $g: agent down on $L (failurePolicy Fail), then back"
  kc label node "$L" "$DISABLE_LABEL=true" --overwrite >/dev/null
  wait_until 60 '[ -z "$(kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent --field-selector spec.nodeName="$L" -o name)" ]'
  leak_capture_start "$name"
  leak_pod "$sel" "$L" "$name"
  leak_pod "$plain" "$L" plain-ad sleep
  sleep 30
  local ps pp evs
  ps=$(kcn get pod "$sel" -o jsonpath='{.status.phase}/{.status.containerStatuses[0].state.waiting.reason}')
  pp=$(kcn get pod "$plain" -o jsonpath='{.status.phase}/{.status.containerStatuses[0].state.waiting.reason}')
  evs=$(kcn get events --field-selector involvedObject.name="$sel",reason=FailedCreatePodSandBox -o jsonpath='{.items[-1:].message}' | grep -o 'berth[^"]*' | head -1 | cut -c1-160)
  check $g "agent down: selected pod does not start" "$sel: $ps; last sandbox error: ${evs:-none}" bash -c "[ '${ps%%/*}' != Running ] && [ -n '$evs' ]"
  check $g "agent down: unselected pod is blocked too (plugin cannot tell)" "$plain: $pp" test "${pp%%/*}" != Running
  leak_capture_stop
  local tot rest; read -r tot rest < <(leak_analyze "$name")
  check $g "agent down: nothing from the selected pod reached world" "$tot packets to WL" test "$tot" = 0
  leak_capture_start "$name-back"
  t_back=$(now)
  kc label node "$L" "$DISABLE_LABEL-" >/dev/null
  wait_until 120 'agent_ready "$L"'
  wait_until 240 '[ "$(kcn get pod "$sel" -o jsonpath="{.status.phase}")" = Running ]'
  t_run=$(now)
  check $g "agent back: selected pod starts" "Running $((t_run - t_back))s after the agent was re-enabled" test "$(kcn get pod "$sel" -o jsonpath='{.status.phase}')" = Running
  wait_until 120 '[ "$(kcn get pod "$plain" -o jsonpath="{.status.phase}")" = Running ]'
  check $g "agent back: unselected pod starts" "$(kcn get pod "$plain" -o jsonpath='{.status.phase}')" test "$(kcn get pod "$plain" -o jsonpath='{.status.phase}')" = Running
  leak_wait_flooded "$sel"
  leak_capture_stop
  local ok lk fl ll srcs
  read -r tot ok lk fl ll srcs rest < <(leak_analyze "$name-back")
  check $g "agent back: the pod's traffic is NATed, nothing leaked" "world: $tot packets, $ok from the EIP, $lk leaked ($srcs)" test "$lk" = 0 -a "$ok" -gt 0
  kcn delete pod "$sel" "$plain" --wait=true >/dev/null 2>&1
  leak_egress_delete "$name"
}

# ------------------------------------------------- restarts while pods start
# rs_leak <label> <restart command...>: pods are created on L every 2 s while
# the component restarts; no leak, every pod gated (an ADD logged by the
# agent), chain entry present again afterwards.
leak_restart() {
  local g=leak label=$1; shift
  local name="$LEAK_ROLE-rs-$(slug "$label")" gw L i pods=() t0 rc
  name=${name:0:40}
  leak_egress_create "$name" Drop
  gw=$(EGRESS=$name gateway_node); L=$W1; [ "$gw" = "$W1" ] && L=$W2
  log "group $g: $label restart while selected pods start on $L"
  local ap0; ap0=$(agent_pod "$L")
  leak_capture_start "$name"
  t0=$(date +%s.%N); local t0iso; t0iso=$(date -u +%Y-%m-%dT%H:%M:%S)
  "$@" & local rpid=$!
  for i in $(seq 6); do pods+=("$name-$i"); leak_pod "$name-$i" "$L" "$name"; sleep 2; done
  wait $rpid; rc=$?
  kcn wait --for=condition=Ready "${pods[@]/#/pod/}" --timeout=240s >/dev/null 2>&1 || warn "$label: pods not ready"
  leak_wait_flooded "${pods[@]}"
  leak_capture_stop
  local tot ok lk fl ll srcs protos rest
  read -r tot ok lk fl ll srcs protos rest < <(leak_analyze "$name")
  check $g "$label restart: completed" "rc=$rc" test "$rc" = 0
  check $g "$label restart: no packet of pods started meanwhile left un-NATed" "world: $tot packets, $ok from the EIP, $lk leaked ($srcs $protos)" test "$lk" = 0 -a "$ok" -gt 0
  # every pod went through the plugin (the agent logged its ADD)
  local logs="" p ungated=()
  for p in $(kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent --field-selector spec.nodeName="$L" -o name) $( [ -n "$ap0" ] && echo "pod/$ap0"); do
    logs+=$(kc -n "$SYS_NS" logs "$p" 2>/dev/null; kc -n "$SYS_NS" logs "$p" --previous 2>/dev/null)
  done
  for p in "${pods[@]}"; do
    grep -q "\"msg\":\"cni ADD\".*\"pod\":\"$NS/$p\".*\"result\":\"ok\"" <<<"$logs" || ungated+=("$p")
  done
  local n on=0; for n in "$CP" "${WORKERS[@]}"; do chain_entry_ok "$n" && on=$((on+1)); done
  # re-asserts on any node during this window (CNI rewrote its conflist)
  local alllogs="" gaps
  for p in $(kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent -o name); do alllogs+=$(kc -n "$SYS_NS" logs "$p" 2>/dev/null)$'\n'; done
  gaps=$(grep '"chained berth into the CNI configuration"' <<<"$alllogs" | grep -v '"trigger":"start"' |
    awk -v t="$t0iso" 'match($0, /"ts":"[^"]*"/) { ts = substr($0, RSTART+6, 19); if (ts >= t) print }' | grep -o '"sinceChangeMs":[0-9]*' | cut -d: -f2 | xargs)
  echo "    $label: chain re-asserts on all nodes during the window (ms after the CNI's rewrite): ${gaps:-none}; pods without an agent ADD: ${ungated[*]:-none}"
  if (( ${#ungated[@]} == 0 )); then
    record $g "$label restart: every new pod was gated by the plugin" PASS "${#pods[@]}/${#pods[@]} pods have an ADD in the agent log; re-assert gaps: ${gaps:-none} ms"
  else
    record $g "$label restart: every new pod was gated by the plugin" XFAIL "${#ungated[@]}/${#pods[@]} pods started without the plugin (${ungated[*]}): auto-mode gap; re-assert gaps: ${gaps:-none} ms"
  fi
  check $g "$label restart: chain entry present again on every node" "$on/3" test "$on" = 3
  kcn delete pod "${pods[@]}" --wait=true >/dev/null 2>&1
  leak_egress_delete "$name"
}

# active (not deleted) CNI registrations on a node: "<containerID>/<ns>/<name>/<uid> ..."
active_regs() {
  nsh "$1" 'cd /run/berth/registrations 2>/dev/null && for f in *.json; do [ -e "$f" ] && jq -r "select(.deleted == null) | \"\(.containerID)/\(.namespace)/\(.name)/\(.uid)\"" "$f"; done | sort | xargs'
}
# regs_missing "<before>" "<after>": registrations gone although their pod
# still exists with the same UID (a pod deleted meanwhile is unregistered by
# CNI DEL, correctly)
regs_missing() {
  local r n=0 ns name uid
  for r in $1; do
    [[ " $2 " == *" $r "* ]] && continue
    IFS=/ read -r _ ns name uid <<<"$r"
    [ "$(kc -n "$ns" get pod "$name" -o jsonpath='{.metadata.uid}' 2>/dev/null)" = "$uid" ] && n=$((n+1))
  done
  echo "$n"
}

# our agent restarts (delete) while pods start: registrations survive
leak_agent_restart() {
  local g=leak name="$LEAK_ROLE-agentrestart" gw L keep regs0 regs1 old
  leak_egress_create "$name" Drop
  gw=$(EGRESS=$name gateway_node); L=$W1; [ "$gw" = "$W1" ] && L=$W2
  log "group $g: berth agent restart on $L while selected pods start"
  keep="$name-keep"; leak_pod "$keep" "$L" "$name" sleep
  kcn wait --for=condition=Ready "pod/$keep" --timeout=120s >/dev/null 2>&1
  regs0=$(active_regs "$L")
  old=$(agent_pod "$L")
  leak_capture_start "$name"
  kc -n "$SYS_NS" delete pod "$old" --wait=false >/dev/null
  local i pods=()
  for i in 1 2 3; do pods+=("$name-$i"); leak_pod "$name-$i" "$L" "$name"; sleep 1; done
  wait_until 120 'agent_ready "$L" "$old"'
  kcn wait --for=condition=Ready "${pods[@]/#/pod/}" --timeout=180s >/dev/null 2>&1
  leak_wait_flooded "${pods[@]}"
  leak_capture_stop
  regs1=$(active_regs "$L")
  local missing; missing=$(regs_missing "$regs0" "$regs1")
  local loaded; loaded=$(kc -n "$SYS_NS" logs "$(agent_pod "$L")" 2>/dev/null | grep -o '"msg":"loaded CNI registrations","count":[0-9]*' | grep -o '[0-9]*$' | head -1)
  check $g "agent restart: registrations survive" "$(echo "$regs0" | wc -w) active registrations before, $missing missing after; new agent loaded ${loaded:-0} files (tombstones of deleted pods included)" test "$missing" = 0 -a "${loaded:-0}" -ge "$(echo "$regs0" | wc -w)"
  local kip; kip=$(pod_ip "$keep" 4)
  check $g "agent restart: running pod's address still in the dataplane" "$kip in table inet berth on $L" bash -c "$SUDO docker exec $L nft list table inet berth | grep -qwF '$kip'"
  local tot ok lk fl ll srcs rest
  read -r tot ok lk fl ll srcs rest < <(leak_analyze "$name")
  check $g "agent restart: no leak from pods started during the restart" "world: $tot packets, $ok from the EIP, $lk leaked ($srcs)" test "$lk" = 0 -a "$ok" -gt 0
  kcn delete pod "$keep" "${pods[@]}" --wait=true >/dev/null 2>&1
  leak_egress_delete "$name"
}

phase_leak() {
  local g=leak
  log "group $g: CNI=$CNI${CILIUM_MODE:+/$CILIUM_MODE}, chain mode $CHAIN; world destination $WL4 / $WL6, leak egress IPs $LEIP4 / $LEIP6"
  kcn delete pod -l berth-leak=true --wait=true >/dev/null 2>&1
  local e; for e in $(kc get egressnat -o name | grep "/$LEAK_ROLE-"); do leak_egress_delete "${e#*/}"; done
  chain_on
  leak_mode "chain on + Drop" Drop noleak
  leak_mode "chain on + Hold" Hold noleak
  chain_off
  leak_mode "chain off + Drop" Drop xfail
  leak_mode "chain off + Allow" Allow leak
  chain_on
  leak_exhaustion Drop
  leak_exhaustion Hold
  leak_exhaustion Allow
  leak_agent_down
  leak_agent_restart
  local cw; mapfile -t cw < <(cni_workloads)
  leak_restart "cni $CNI" rollout_all "${cw[@]}"
  if has_kube_proxy; then leak_restart "kube-proxy" rollout_all "kube-system ds/kube-proxy"; fi
}
