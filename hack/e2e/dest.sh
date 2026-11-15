# shellcheck shell=bash
# Group "dest": per-egress destination selection (docs/destinations.md).
# Sourced by run.sh.
#
# Two extra EgressNATs (e2e-dest-a, e2e-dest-b, own egress IP pairs and disjoint
# port ranges (so a port tells which egress's blocks were used), gateway
# selector as the base egress) select pods on the remote source node $W1:
#   dpod-ab (role dest-ab): selected by A and B
#   dpod-a  (role dest-a):  selected by A only
# The world container has three secondary addresses WA/WB/WC (v4 and v6) in
# the kind subnets so destinations can be told apart. Every destination edit
# is a `kubectl patch`; the time until new connections show the new behaviour
# is measured and printed.

DEST_A=e2e-dest-a
DEST_B=e2e-dest-b
DEST_LIVE_MAX=${DEST_LIVE_MAX:-10}   # seconds: an edit must be effective within this
DEFAULT_BYPASS_JSON='["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","fc00::/7","fe80::/10"]'

now_f() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.1f", b-a}'; }
jlist() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@"; }
famname() { if [ "$1" = 4 ]; then echo IPv4; else echo IPv6; fi; }
dest_eip() { # egress family(4|6)
  case "$1:$2" in "$DEST_A:4") echo "$DEIPA4";; "$DEST_A:6") echo "$DEIPA6";; "$DEST_B:4") echo "$DEIPB4";; "$DEST_B:6") echo "$DEIPB6";; esac
}
world_addr() { # WORLD|WA|WB|WC family
  local v=$1$2; echo "${!v}"
}

# dest_create <name> <eip4> <eip6> <roles-json> <port-min> <port-max> [destinations-json] [bypass-json]
# (an omitted list is left out of the object: CRD defaulting applies)
dest_create() {
  local name=$1 e4=$2 e6=$3 roles=$4 pmin=$5 pmax=$6 dst=${7:-} byp=${8:-} extra="" c excl=""
  for c in $POD_CIDRS $SVC_CIDRS; do excl+="$c "; done
  [ -n "$dst" ] && extra+="  destinations: $dst"$'\n'
  [ -n "$byp" ] && extra+="  bypassCIDRs: $byp"$'\n'
  kc apply -f - >/dev/null <<EOF || die "EgressNAT $name apply failed"
apiVersion: egress.berth.dev/v1alpha1
kind: EgressNAT
metadata: {name: $name}
spec:
  egressIPs: [$e4, $e6]
  podSelector:
    matchExpressions: [{key: berth-e2e, operator: In, values: $roles}]
  gatewayNodeSelector: {$GW_LABEL: "true"}
  blockSize: $BLOCK_SIZE
  portRange: {min: $pmin, max: $pmax}
  # the checks expect "NATed with the EIP" or "not ours (node IP)", never a
  # CNI masquerade of a destination this egress owns
  onUnavailable: Drop
  excludedCIDRs: $(jlist $excl)
$extra
EOF
}
dest_set() { kc patch egressnat "$1" --type merge -p "{\"spec\":{\"$2\":$3}}" >/dev/null || die "patch $1 $2 failed"; } # name field json

dest_ready() { # egress node: gateway elected and blocks of both families on node
  [ -n "$(EGRESS=$1 gateway_node)" ] && EGRESS=$1 has_blocks "$2"
}
dest_blocks_snapshot() { # egress
  kc get portblocks -o json | jq -r --arg e "$1" '.items[]|select(.spec.egressNAT==$e)|"\(.metadata.name)/\(.metadata.uid)"' | sort | xargs
}
dest_spec() { kc get egressnat "$1" -o json | jq -c "$2"; } # name jq-expr over the object

# probe_tcp <pod> <4|6> <dst>: one short TCP exchange, prints "addr port" seen by world
probe_tcp() {
  local d=$3; [ "$2" = 6 ] && d="[$3]"
  kcn exec "$1" -- sh -c "(echo hi; sleep 0.3) | timeout 3 socat -T2 - TCP$2:$d:9000" 2>&1 | tail -1
}
# flip_wait <pod> <4|6> <dst> <want-addr> <t0> [timeout]: new connections until
# world sees <want-addr>; prints the seconds since t0 (or "timeout")
flip_wait() {
  local pod=$1 f=$2 dst=$3 want=$4 t0=$5 to=${6:-30} out addr end
  end=$(( $(now) + to ))
  while (( $(now) <= end )); do
    out=$(probe_tcp "$pod" "$f" "$dst"); addr=$(canon "$(echo "$out" | awk '{print $1}')")
    if [ "$addr" = "$want" ]; then elapsed "$t0" "$(now_f)"; return 0; fi
    sleep 0.1
  done
  echo timeout; return 1
}
# dest_flip <name> <pod> <node> <dst-kind> <want> <t0>: both families in parallel;
# records "<name> v4/v6 effective within Ns" and sets FLIP4/FLIP6 (seconds)
dest_flip() {
  local name=$1 pod=$2 n=$3 kind=$4 want=$5 t0=$6 f w tmp; tmp=$(mktemp -d)
  for f in 4 6; do
    case $want in
      node) if [ "$f" = 4 ]; then w=${NODE_IP4[$n]}; else w=$(canon "${NODE_IP6[$n]}"); fi ;;
      *) w=$(canon "$(dest_eip "$want" "$f")") ;;
    esac
    ( flip_wait "$pod" "$f" "$(world_addr "$kind" "$f")" "$w" "$t0" 40 >"$tmp/$f" ) &
  done
  wait
  for f in 4 6; do
    local v; v=$(cat "$tmp/$f")
    printf -v "FLIP$f" %s "$v"
    check dest "$name: v$f takes effect live" "${v}s after the edit (bound ${DEST_LIVE_MAX}s)" \
      awk -v v="$v" -v m="$DEST_LIVE_MAX" 'BEGIN{exit !(v+0 <= m && v != "timeout")}'
  done
  rm -rf "$tmp"
}

# dest_check <name> <pod> <node> <4|6> <tcp|udp|sctp|icmp> <dst-addr> <egress-name|node>
# What world sees from a new connection: the EIP of that egress with a port/id
# inside this node's blocks of it, or (node) the node's own address (not NATed
# by berth; the CNI masquerade applies).
dest_check() {
  local name=$1 pod=$2 n=$3 f=$4 proto=$5 dst=$6 want=$7 out addr port why="" wantaddr blocks=""
  if [ "$want" = node ]; then
    if [ "$f" = 4 ]; then wantaddr=${NODE_IP4[$n]}; else wantaddr=$(canon "${NODE_IP6[$n]}"); fi
  else
    wantaddr=$(canon "$(dest_eip "$want" "$f")")
    blocks=$(EGRESS=$want blocks_of "$n" "$(famname "$f")" | xargs)
  fi
  if [ "$proto" = icmp ]; then
    read -r out addr port < <(ping_seen "$pod" "$f" any "$dst")
    [ "$out" = reply ] || why+=" no-echo-reply"
  else
    out=$(talk "$pod" "$f" "$proto" "" "$dst")
    addr=$(echo "$out" | awk '{print $1}'); port=$(echo "$out" | awk '{print $2}')
    [[ "$port" =~ ^[0-9]+$ ]] || why+=" no-reply"
  fi
  addr=$(canon "$addr")
  [ "$addr" = "$wantaddr" ] || why+=" world-saw=$addr want=$wantaddr"
  if [ "$want" != node ]; then
    { [[ "$port" =~ ^[0-9]+$ ]] && in_blocks "$port" "$blocks"; } || why+=" port/id=$port-not-in-${want}-blocks[$blocks]"
  fi
  if [ -z "$why" ]; then
    record dest "$name" PASS "world saw $addr${blocks:+ port/id $port in [$blocks]}"
  else
    record dest "$name" FAIL "${why# } out=$(printf %q "$out")"
  fi
}

# dest_matrix <label> <pod> <node> <dst-kind WORLD|WA|WB|WC> <want>: tcp v4+v6 (+ extras: "icmp" "sctp")
dest_tcp() { # label pod node kind want
  local f
  for f in 4 6; do dest_check "$1: v$f tcp to $4 -> $5" "$2" "$3" "$f" tcp "$(world_addr "$4" "$f")" "$5"; done
}
dest_proto() { # label pod node kind want proto
  local f
  for f in 4 6; do dest_check "$1: v$f $6 to $4 -> $5" "$2" "$3" "$f" "$6" "$(world_addr "$4" "$f")" "$5"; done
}

# established session: alive, one world-side port, progress after <since>
dest_session_ok() { # pod f since
  local st alive ports last_ts
  st=$(longlived_status "$1" "$2"); read -r alive ports last_ts _ <<<"$st"
  echo "    session $1 v$2: $st" >&2
  [ "$alive" = alive ] && [ "$ports" = 1 ] && (( ${last_ts:-0} > $3 ))
}

# session cut: dead, or no progress after <until>
dest_session_cut() { # pod f until
  local st alive ports last_ts
  st=$(longlived_status "$1" "$2"); read -r alive ports last_ts _ <<<"$st"
  echo "    session $1 v$2: $st" >&2
  [ "$alive" = dead ] || (( ${last_ts:-0} <= $3 ))
}

phase_dest() {
  local g=dest S=$W1 p=dpod-ab p1=dpod-a f t0 t1 v4s v6s
  local NET4=$KIND_NET4 NET6=$KIND_NET6
  log "group $g: per-egress destination selection (source node $S, gateway(s) elsewhere; world $WORLD4/$WORLD6, WA $WA4/$WA6, WB $WB4/$WB6, WC $WC4/$WC6)"
  kc delete egressnat "$DEST_A" "$DEST_B" --ignore-not-found >/dev/null
  make_pod "$p" "$S" dest-ab
  make_pod "$p1" "$S" dest-a
  kcn wait --for=condition=Ready pod/$p pod/$p1 --timeout=120s >/dev/null || die "dest pods not ready"
  check_pod_cidrs

  # ---------------------------------------------------------------- Coil
  # A: destinations and bypassCIDRs both omitted -> CRD defaults
  dest_create "$DEST_A" "$DEIPA4" "$DEIPA6" '["dest-ab","dest-a"]' 1024 32767
  wait_until 90 'dest_ready "$DEST_A" "$S"' || warn "egress A not ready"
  sleep 6
  check $g "CRD defaults stored: destinations [0.0.0.0/0 ::/0], default bypass list" "$(dest_spec "$DEST_A" '[.spec.destinations,.spec.bypassCIDRs]')" \
    test "$(dest_spec "$DEST_A" '[.spec.destinations,.spec.bypassCIDRs]')" = "[[\"0.0.0.0/0\",\"::/0\"],$DEFAULT_BYPASS_JSON]"
  local blkA0; blkA0=$(dest_blocks_snapshot "$DEST_A")
  echo "    A: gateway $(EGRESS=$DEST_A gateway_node), blocks on $S: v4 [$(EGRESS=$DEST_A blocks_of "$S" IPv4 | xargs)] v6 [$(EGRESS=$DEST_A blocks_of "$S" IPv6 | xargs)]"

  dest_tcp "coil: default dest+bypass" "$p" "$S" WORLD node
  dest_proto "coil: default dest+bypass" "$p" "$S" WORLD node icmp
  dest_proto "coil: default dest+bypass" "$p" "$S" WORLD node sctp

  t0=$(now_f)
  dest_set "$DEST_A" destinations "$(jlist 0.0.0.0/0 ::/0 "$WORLD4/32" "$WORLD6/128")"
  dest_flip "coil: explicit world /32 and /128 added" "$p" "$S" WORLD "$DEST_A" "$t0"
  echo "    TIMING add destination: v4 ${FLIP4}s, v6 ${FLIP6}s"
  dest_tcp "coil: world host destination" "$p" "$S" WORLD "$DEST_A"
  dest_proto "coil: world host destination" "$p" "$S" WORLD "$DEST_A" icmp
  dest_proto "coil: world host destination" "$p" "$S" WORLD "$DEST_A" sctp
  # a private address next to it that is not an explicit destination stays bypassed
  dest_tcp "coil: other private address stays bypassed" "$p" "$S" WA node

  # long-lived sessions started while NATed
  for f in 4 6; do start_longlived "$p" "$f"; done
  sleep 4
  local pre_ok=1
  for f in 4 6; do [[ "$(longlived_status "$p" "$f")" == alive\ 1\ * ]] || pre_ok=0; done
  check $g "coil: long-lived sessions established while NATed" "$(longlived_status "$p" 4) | $(longlived_status "$p" 6)" test "$pre_ok" = 1
  local sess_port4 sess_port6
  sess_port4=$(kcn exec "$p" -- tail -1 /tmp/ll4.log | awk '{print $3}'); sess_port6=$(kcn exec "$p" -- tail -1 /tmp/ll6.log | awk '{print $3}')
  check $g "coil: session ports are inside A's blocks" "v4 port $sess_port4 in [$(EGRESS=$DEST_A blocks_of "$S" IPv4 | xargs)], v6 port $sess_port6 in [$(EGRESS=$DEST_A blocks_of "$S" IPv6 | xargs)]" \
    bash -c "$(declare -f in_blocks); in_blocks '$sess_port4' '$(EGRESS=$DEST_A blocks_of "$S" IPv4 | xargs)' && in_blocks '$sess_port6' '$(EGRESS=$DEST_A blocks_of "$S" IPv6 | xargs)'"

  t0=$(now_f); local t_rm; t_rm=$(now)
  dest_set "$DEST_A" destinations "$(jlist 0.0.0.0/0 ::/0)"
  dest_flip "coil: explicit world destination removed" "$p" "$S" WORLD node "$t0"
  echo "    TIMING remove destination: v4 ${FLIP4}s, v6 ${FLIP6}s"
  dest_tcp "coil: after removal" "$p" "$S" WORLD node
  dest_proto "coil: after removal" "$p" "$S" WORLD node icmp
  sleep 4
  for f in 4 6; do
    check $g "coil: established TCP v$f session through the egress ends with the removal" "$(longlived_status "$p" "$f") (removal at $t_rm)" \
      dest_session_cut "$p" "$f" "$((t_rm + 3))"
    local gap; gap=$(kcn exec "$p" -- awk 'NR>1 && $1-q>m {m=$1-q} {q=$1} END{print m+0}' /tmp/ll$f.log)
    echo "    session v$f: longest echo gap ${gap}s"
  done
  for f in 4 6; do kcn exec "$p" -- sh -c 'kill $(cat /tmp/ll'$f'.pid) 2>/dev/null; true' >/dev/null 2>&1; done

  # the world's whole subnet as an explicit destination (inside the bypass ranges)
  t0=$(now_f)
  dest_set "$DEST_A" destinations "$(jlist 0.0.0.0/0 ::/0 "$NET4" "$NET6")"
  dest_flip "coil: world subnet $NET4 / $NET6 added" "$p" "$S" WORLD "$DEST_A" "$t0"
  dest_tcp "coil: world subnet destination" "$p" "$S" WC "$DEST_A"
  dest_set "$DEST_A" destinations "$(jlist 0.0.0.0/0 ::/0)"
  t0=$(now_f)
  dest_flip "coil: world subnet removed" "$p" "$S" WORLD node "$t0"

  # --------------------------------------------------- explicit empty bypass
  t0=$(now_f)
  dest_set "$DEST_A" bypassCIDRs '[]'
  check $g "explicit empty bypassCIDRs is stored as []" "$(dest_spec "$DEST_A" .spec.bypassCIDRs)" test "$(dest_spec "$DEST_A" .spec.bypassCIDRs)" = '[]'
  dest_flip "empty bypass, default destinations: world NATed" "$p" "$S" WORLD "$DEST_A" "$t0"
  dest_tcp "empty bypass" "$p" "$S" WORLD "$DEST_A"
  dest_tcp "empty bypass" "$p" "$S" WA "$DEST_A"
  # the Go client round trip against the real API server (CRD defaulting, [] vs absent)
  local rt; rt=$(cd "$ROOT" && E2E_KUBECONFIG="$KCFG" CGO_ENABLED=0 go test ./api/... -run TestAPIRoundTrip -count=1 -v 2>&1 | grep -E '^(--- |ok|FAIL|PASS)' | tr '\n' ' ')
  check $g "Go client round trip against the API server keeps [] and defaults absent fields" "$rt" grep -q -- '--- PASS: TestAPIRoundTrip' <<<"$rt"

  # --------------------------------------------- two egresses, one pod
  dest_set "$DEST_A" bypassCIDRs "$DEFAULT_BYPASS_JSON"
  dest_set "$DEST_A" destinations "$(jlist "$WA4/32" "$WA6/128")"
  dest_create "$DEST_B" "$DEIPB4" "$DEIPB6" '["dest-ab"]' 33024 65535 "$(jlist "$WB4/32" "$WB6/128")"
  wait_until 90 'dest_ready "$DEST_B" "$S"' || warn "egress B not ready"
  sleep 6
  local blkB0; blkB0=$(dest_blocks_snapshot "$DEST_B")
  echo "    B: gateway $(EGRESS=$DEST_B gateway_node), blocks on $S: v4 [$(EGRESS=$DEST_B blocks_of "$S" IPv4 | xargs)] v6 [$(EGRESS=$DEST_B blocks_of "$S" IPv6 | xargs)]"
  echo "    A (gateway $(EGRESS=$DEST_A gateway_node)) = [WA], B = [WB], both select $p; only A selects $p1"
  dest_tcp "A=WA B=WB" "$p" "$S" WA "$DEST_A"
  dest_tcp "A=WA B=WB" "$p" "$S" WB "$DEST_B"
  dest_tcp "A=WA B=WB" "$p" "$S" WC node
  dest_proto "A=WA B=WB" "$p" "$S" WB "$DEST_B" icmp
  dest_proto "A=WA B=WB" "$p" "$S" WB "$DEST_B" sctp
  dest_proto "A=WA B=WB" "$p" "$S" WA "$DEST_A" sctp
  dest_tcp "A=WA B=WB, pod selected by A only" "$p1" "$S" WA "$DEST_A"
  dest_tcp "A=WA B=WB, pod selected by A only" "$p1" "$S" WB node

  # longest prefix: A = world subnet, B = WB/32 (+ /128)
  t0=$(now_f)
  dest_set "$DEST_A" destinations "$(jlist "$NET4" "$NET6")"
  dest_flip "longest prefix: A=subnet, WC now NATed by A" "$p" "$S" WC "$DEST_A" "$t0"
  dest_tcp "A=subnet B=WB" "$p" "$S" WA "$DEST_A"
  dest_tcp "A=subnet B=WB" "$p" "$S" WB "$DEST_B"
  dest_tcp "A=subnet B=WB" "$p" "$S" WC "$DEST_A"
  dest_proto "A=subnet B=WB" "$p" "$S" WB "$DEST_B" icmp
  dest_proto "A=subnet B=WB" "$p" "$S" WA "$DEST_A" sctp
  dest_tcp "A=subnet B=WB, pod selected by A only" "$p1" "$S" WB "$DEST_A"

  # identical prefix: smallest name (A) wins, DestinationOverlap appears
  t0=$(now_f)
  dest_set "$DEST_A" destinations "$(jlist "$WB4/32" "$WB6/128")"
  dest_flip "identical prefix: WB goes to A (smallest name)" "$p" "$S" WB "$DEST_A" "$t0"
  dest_tcp "A=B=WB identical" "$p" "$S" WB "$DEST_A"
  dest_proto "A=B=WB identical" "$p" "$S" WB "$DEST_A" icmp
  dest_tcp "A=B=WB identical" "$p" "$S" WA node
  local cA cB
  wait_until 30 '[ -n "$(dest_spec "$DEST_A" "[.status.conditions[]?|select(.type==\"DestinationOverlap\")]|.[0].message // empty")" ]'
  cA=$(kc get egressnat "$DEST_A" -o json | jq -r '[.status.conditions[]?|select(.type=="DestinationOverlap")][0] | "\(.status) \(.message // "")"')
  cB=$(kc get egressnat "$DEST_B" -o json | jq -r '[.status.conditions[]?|select(.type=="DestinationOverlap")][0] | "\(.status) \(.message // "")"')
  check $g "DestinationOverlap condition on A names B" "$cA" grep -q "^True .*$WB4/32 also used by $DEST_B" <<<"$cA"
  check $g "DestinationOverlap condition on B names A" "$cB" grep -q "^True .*$WB4/32 also used by $DEST_A" <<<"$cB"
  dest_set "$DEST_B" destinations "$(jlist "$WC4/32" "$WC6/128")"
  wait_until 30 '[ -z "$(dest_spec "$DEST_A" "[.status.conditions[]?|select(.type==\"DestinationOverlap\")]|.[0].type // empty")" ]'
  check $g "DestinationOverlap condition removed again" "A: $(dest_spec "$DEST_A" '[.status.conditions[].type]')" \
    test -z "$(dest_spec "$DEST_A" '[.status.conditions[]?|select(.type=="DestinationOverlap")]|.[0].type // empty')$(dest_spec "$DEST_B" '[.status.conditions[]?|select(.type=="DestinationOverlap")]|.[0].type // empty')"

  # ------------------------------------------- hard exclusion wins
  local podc="" c
  for c in $POD_CIDRS $SVC_CIDRS; do podc+="$c "; done
  t0=$(now_f)
  dest_set "$DEST_A" bypassCIDRs '[]'
  # shellcheck disable=SC2086
  dest_set "$DEST_A" destinations "$(jlist $podc "$NET4" "$NET6")"
  dest_flip "hard exclusion: destinations = pod+service CIDRs + world subnet" "$p" "$S" WORLD "$DEST_A" "$t0"
  local ip peerip svc out addr
  for f in 4 6; do
    ip=$(pod_ip "$p" "$f"); peerip=$(pod_ip peer-w2 "$f"); [ "$f" = 6 ] && peerip="[$peerip]"
    out=$(kcn exec "$p" -- sh -c "(echo hi; sleep 1) | timeout 6 socat -T3 - TCP$f:$peerip:9000" 2>&1 | tail -1)
    addr=$(canon "$(echo "$out" | awk '{print $1}')")
    check $g "hard exclusion: v$f pod -> pod keeps pod IP although a destination covers the pod CIDR" "peer saw '$addr', want $(canon "$ip")" test "$addr" = "$(canon "$ip")"
    if [ "$f" = 4 ]; then svc=$(kcn get svc peer -o jsonpath='{.spec.clusterIPs[0]}'); else svc="[$(kcn get svc peer -o jsonpath='{.spec.clusterIPs[1]}')]"; fi
    out=$(kcn exec "$p" -- sh -c "(echo hi; sleep 1) | timeout 6 socat -T3 - TCP$f:$svc:9000" 2>&1 | tail -1)
    addr=$(canon "$(echo "$out" | awk '{print $1}')")
    check $g "hard exclusion: v$f pod -> ClusterIP keeps pod IP although a destination covers the service CIDR" "peer saw '$addr' via $svc, want $(canon "$ip")" test "$addr" = "$(canon "$ip")"
  done
  dest_tcp "hard exclusion config" "$p" "$S" WORLD "$DEST_A"

  # ------------------------------------------- port blocks untouched
  local blkA1 blkB1
  blkA1=$(dest_blocks_snapshot "$DEST_A"); blkB1=$(dest_blocks_snapshot "$DEST_B")
  check $g "PortBlocks of A keep name+UID across all destination edits" "$(echo "$blkA0" | wc -w) blocks$( [ "$blkA0" = "$blkA1" ] || echo "; before: $blkA0; after: $blkA1")" test "$blkA0" = "$blkA1" -a -n "$blkA0"
  check $g "PortBlocks of B keep name+UID across all destination edits" "$(echo "$blkB0" | wc -w) blocks$( [ "$blkB0" = "$blkB1" ] || echo "; before: $blkB0; after: $blkB1")" test "$blkB0" = "$blkB1" -a -n "$blkB0"

  # ------------------------------------------------------------ cleanup
  kc delete egressnat "$DEST_A" "$DEST_B" --wait=true >/dev/null
  kcn delete pod "$p" "$p1" --wait=true >/dev/null
  wait_until 240 '[ "$(kc get portblocks -o json | jq "[.items[]|select(.spec.egressNAT|startswith(\"e2e-dest-\"))]|length")" = 0 ]'
  check $g "dest egresses deleted: their PortBlocks are garbage-collected" "left: $(kc get portblocks -o json | jq -r '[.items[]|select(.spec.egressNAT|startswith("e2e-dest-"))|.metadata.name]|join(" ")')" \
    test "$(kc get portblocks -o json | jq '[.items[]|select(.spec.egressNAT|startswith("e2e-dest-"))]|length')" = 0
}
