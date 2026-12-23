# shellcheck shell=bash
# Helpers for hack/e2e/run.sh. Sourced, not executed.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
export PATH="$HOME/.local/bin:$PATH"

CLUSTER="${CLUSTER:-berth}"
CNI="${CNI:-kindnet}"
KCFG="$HERE/.kubeconfig"
IMG="${IMG:-berth:dev}"
TOOLS_IMAGE="${TOOLS_IMAGE:-berth-tools:e2e}"
WORLD="${WORLD:-berth-e2e-world}"
NS=berth-e2e          # namespace of the test pods
EGRESS=e2e              # EgressNAT name
GW_LABEL=berth.dev/gateway
DISABLE_LABEL=berth.dev/agent-disabled
SYS_NS=berth-system
BLOCK_SIZE=64
BULK_BYTES=500000

log()  { printf '\033[1;34m==> %s\033[0m\n' "$*" >&2; }
warn() { printf '\033[1;33m!!  %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31mFATAL: %s\033[0m\n' "$*" >&2; exit 1; }
# SUDO= (empty) runs docker and kind without sudo, for a user in the docker
# group; the announce mode Service groups still need root on the host.
SUDO=${SUDO-sudo}
d()    { $SUDO docker "$@"; }
kindc() { $SUDO env "PATH=$PATH" kind "$@"; }
kc()   { kubectl --kubeconfig "$KCFG" "$@"; }
kcn()  { kubectl --kubeconfig "$KCFG" -n "$NS" "$@"; }
nx()   { local n=$1; shift; $SUDO docker exec "$n" "$@"; }        # exec in a kind node / world
nsh()  { local n=$1; shift; $SUDO docker exec "$n" sh -c "$*"; }  # shell in a kind node / world
canon() { python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1].strip("[]")))' "$1" 2>/dev/null || echo "$1"; }
now()  { date +%s; }

# wait_until <timeout-seconds> '<shell condition>': re-evaluates the
# condition (eval) every 2s until it holds or the timeout expires.
wait_until() {
  local t=$1; shift
  local end=$(( $(now) + t ))
  while (( $(now) < end )); do
    eval "$*" >/dev/null 2>&1 && return 0
    sleep 2
  done
  eval "$*" >/dev/null 2>&1
}

# ------------------------------------------------------------- results ----
declare -a R_GROUP R_NAME R_OK R_DETAIL
GROUPS_ORDER=()
record() { # group name PASS|FAIL|XFAIL detail
  local g=$1 n=$2 ok=$3 det=${4:-}
  R_GROUP+=("$g"); R_NAME+=("$n"); R_OK+=("$ok"); R_DETAIL+=("$det")
  [[ " ${GROUPS_ORDER[*]} " == *" $g "* ]] || GROUPS_ORDER+=("$g")
  case $ok in
    PASS)  printf '\033[32mPASS\033[0m  %-10s %-44s %s\n' "$g" "$n" "$det" ;;
    XFAIL) printf '\033[35mXFAIL\033[0m %-10s %-44s %s\n' "$g" "$n" "$det" ;;
    *)     printf '\033[31mFAIL\033[0m  %-10s %-44s %s\n' "$g" "$n" "$det" ;;
  esac
}
# check <group> <name> <detail> <command...>: the detail is printed either way
check() {
  local g=$1 n=$2 det=$3; shift 3
  if "$@"; then record "$g" "$n" PASS "$det"; else record "$g" "$n" FAIL "$det"; fi
}

# error-level log lines of the agent pods (all, or those on one node)
agent_errors() { # [node]
  local sel=() p total=0 c
  [ -n "${1:-}" ] && sel=(--field-selector "spec.nodeName=$1")
  for p in $(kc -n "$SYS_NS" get pods -l app.kubernetes.io/name=berth-agent "${sel[@]}" -o name); do
    c=$(kc -n "$SYS_NS" logs "$p" 2>/dev/null | grep -c '"level":"error"')
    total=$((total + c))
  done
  echo "$total"
}

# XFAIL: a documented limitation of the design was observed (does not fail the run)
summary() {
  local g i p f x tp=0 tf=0 tx=0
  echo
  echo "================================ SUMMARY ================================"
  printf '%-12s %6s %6s %6s\n' GROUP PASS FAIL XFAIL
  for g in "${GROUPS_ORDER[@]}"; do
    p=0; f=0; x=0
    for i in "${!R_GROUP[@]}"; do
      [ "${R_GROUP[$i]}" = "$g" ] || continue
      case ${R_OK[$i]} in PASS) p=$((p+1));; XFAIL) x=$((x+1));; *) f=$((f+1));; esac
    done
    printf '%-12s %6d %6d %6d\n' "$g" "$p" "$f" "$x"
    tp=$((tp+p)); tf=$((tf+f)); tx=$((tx+x))
  done
  printf '%-12s %6d %6d %6d\n' TOTAL "$tp" "$tf" "$tx"
  if (( tx > 0 )); then
    echo; echo "Expected failures (documented limitations, see docs/leak-protection.md):"
    for i in "${!R_GROUP[@]}"; do
      [ "${R_OK[$i]}" = XFAIL ] && printf '  %-10s %-44s %s\n' "${R_GROUP[$i]}" "${R_NAME[$i]}" "${R_DETAIL[$i]}"
    done
  fi
  if (( tf > 0 )); then
    echo; echo "Failed checks:"
    for i in "${!R_GROUP[@]}"; do
      [ "${R_OK[$i]}" = FAIL ] && printf '  %-10s %-44s %s\n' "${R_GROUP[$i]}" "${R_NAME[$i]}" "${R_DETAIL[$i]}"
    done
  fi
  echo "========================================================================="
  (( tf == 0 ))
}

# --------------------------------------------------------- discovery ------
# Fills CP, WORKERS, node IPs/MACs, kind subnets, world/EIP addresses and
# cluster CIDRs. Nothing CNI-specific.
declare -A NODE_IP4 NODE_IP6 NODE_DEV NODE_MAC
discover_nodes() {
  CP=$(kc get nodes -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].metadata.name}')
  mapfile -t WORKERS < <(kc get nodes -l '!node-role.kubernetes.io/control-plane' -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort)
  [ -n "$CP" ] && [ "${#WORKERS[@]}" -ge 2 ] || die "need 1 control-plane + 2 workers"
  W1=${WORKERS[0]}; W2=${WORKERS[1]}
  local n
  for n in "$CP" "${WORKERS[@]}"; do
    NODE_IP4[$n]=$(kc get node "$n" -o json | jq -r '[.status.addresses[]|select(.type=="InternalIP").address|select(test(":")|not)][0]')
    NODE_IP6[$n]=$(kc get node "$n" -o json | jq -r '[.status.addresses[]|select(.type=="InternalIP").address|select(test(":"))][0]')
    NODE_DEV[$n]=$(nx "$n" ip -o -4 addr show to "${NODE_IP4[$n]}" | awk '{print $2}' | head -1)
    NODE_MAC[$n]=$(nx "$n" cat "/sys/class/net/${NODE_DEV[$n]}/address")
  done
}

discover_addresses() {
  local net4 net6
  net4=$(d network inspect kind -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | grep -v : | head -1)
  net6=$(d network inspect kind -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | grep : | head -1)
  [ -n "$net4" ] && [ -n "$net6" ] || die "docker network kind is not dual-stack ($net4 / $net6)"
  # Unused addresses from the top of the kind subnets (docker allocates from the bottom).
  # world; EIP of the base egress; secondary world addresses WA/WB/WC (tell
  # destinations apart, group "dest"); EIPs of the two "dest" egresses;
  # WL: a world address used only by group "leak"; LEIP: its egresses' IPs
  # SEIP: announce mode Service, layer 2 (MetalLB); KEIP: kube-vip ARP;
  # ROUTER_K: the FRR router of the BGP groups on the kind network
  read -r WORLD4 EIP4 WA4 WB4 WC4 DEIPA4 DEIPB4 WL4 LEIP4 SEIP4 KEIP4 ROUTER_K4 < <(python3 - "$net4" <<'EOF'
import ipaddress,sys
n=ipaddress.ip_network(sys.argv[1]); print(*[n[-i] for i in (11, 21, 12, 13, 14, 22, 23, 15, 24, 25, 26, 30)])
EOF
)
  read -r WORLD6 EIP6 WA6 WB6 WC6 DEIPA6 DEIPB6 WL6 LEIP6 SEIP6 KEIP6 ROUTER_K6 < <(python3 - "$net6" <<'EOF'
import ipaddress,sys
n=ipaddress.ip_network(sys.argv[1]); print(*[n[-i] for i in (11, 21, 12, 13, 14, 22, 23, 15, 24, 25, 26, 30)])
EOF
)
  local used
  used=$(d network inspect kind -f '{{range .Containers}}{{.IPv4Address}} {{.IPv6Address}} {{end}}')
  for a in "$EIP4" "$EIP6" "$WA4" "$WB4" "$WC4" "$DEIPA4" "$DEIPB4" "$WA6" "$WB6" "$WC6" "$DEIPA6" "$DEIPB6" "$WL4" "$WL6" "$LEIP4" "$LEIP6" "$SEIP4" "$SEIP6" "$KEIP4" "$KEIP6"; do
    [[ " $used " == *" $a/"* ]] && die "chosen egress IP $a is in use on the kind network"
  done
  KIND_NET4=$net4; KIND_NET6=$net6
}

# Cluster CIDRs: from kube-controller-manager / kube-apiserver flags (kubeadm),
# falling back to the nodes' podCIDRs. Independent of the CNI.
discover_cidrs() {
  local kcm api
  kcm=$(kc -n kube-system get pods -l component=kube-controller-manager -o jsonpath='{.items[0].spec.containers[0].command}' 2>/dev/null)
  api=$(kc -n kube-system get pods -l component=kube-apiserver -o jsonpath='{.items[0].spec.containers[0].command}' 2>/dev/null)
  POD_CIDRS=$(echo "$kcm" | grep -o -- '--cluster-cidr=[^"]*' | cut -d= -f2 | tr ',' ' ')
  SVC_CIDRS=$( (echo "$api"; echo "$kcm") | grep -o -- '--service-cluster-ip-range=[^"]*' | head -1 | cut -d= -f2 | tr ',' ' ')
  if [ -z "$POD_CIDRS" ]; then
    POD_CIDRS=$(kc get nodes -o jsonpath='{range .items[*]}{.spec.podCIDRs[*]}{" "}{end}')
  fi
  [ -n "$POD_CIDRS" ] && [ -n "$SVC_CIDRS" ] || die "could not discover pod/service CIDRs"
}

# ----------------------------------------------------------- objects ------
blocks_of() { # node family(IPv4|IPv6) -> "start-end" lines
  kc get portblocks -o json | jq -r --arg n "$1" --arg f "$2" --arg e "$EGRESS" \
    '.items[]|select(.spec.egressNAT==$e and .spec.nodeName==$n and .spec.family==$f)|"\(.spec.start)-\(.spec.end)"' | sort -n
}
block_count() { blocks_of "$1" "$2" | grep -c . ; }
has_blocks() { [ "$(block_count "$1" IPv4)" -ge 1 ] && [ "$(block_count "$1" IPv6)" -ge 1 ]; }
total_blocks() { kc get portblocks -o json | jq '.items|length'; }
in_blocks() { local p=$1 b; for b in $2; do (( p >= ${b%-*} && p <= ${b#*-} )) && return 0; done; return 1; }
gateway_node() { kc get egressnat "$EGRESS" -o jsonpath='{.status.gatewayNode}'; }   # EGRESS=<name> overrides
tunnel_rx() { nx "$1" nft list counter inet berth tunnel_rx 2>/dev/null | awk '/packets/{print $2}' | head -1 | grep . || echo 0; }

# no two blocks of the same egress/family overlap (across all nodes)
no_overlaps() {
  kc get portblocks -o json | jq -e '
    [.items[] | {e:.spec.egressNAT, f:.spec.family, s:.spec.start, t:.spec.end, n:.spec.nodeName}]
    | group_by([.e,.f]) | map(sort_by(.s) | [range(1;length) as $i | select(.[$i].s <= .[$i-1].t)] | length) | add // 0 | . == 0' >/dev/null
}

pod_ip() { # pod family(4|6)
  kcn get pod "$1" -o json | jq -r --arg f "$2" '[.status.podIPs[].ip|select(if $f=="6" then test(":") else (test(":")|not) end)][0]'
}

make_pod() { # name node role(label value) [extra yaml lines for spec]
  local name=$1 node=$2 role=$3
  kcn apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels: {berth-e2e: $role}
spec:
  nodeName: $node
  # the pause container becomes PID 1 and reaps orphans (test scripts start
  # many background socat/timeout processes; "sleep" as PID 1 would leave
  # zombies that look alive to kill -0)
  shareProcessNamespace: true
  terminationGracePeriodSeconds: 0
  tolerations: [{operator: Exists}]
  containers:
  - {name: c, image: $TOOLS_IMAGE, imagePullPolicy: Never, command: [sleep, infinity]}
EOF
}

# Write a file into a pod: put_file pod path < content. The content travels
# base64-encoded in the command line: streaming it through `kubectl exec -i`
# stdin occasionally produced an empty file under load. Verified by size.
put_file() {
  local b64 n
  b64=$(base64 -w0)
  n=$(printf %s "$b64" | base64 -d | wc -c)
  kcn exec "$1" -- sh -c "echo '$b64' | base64 -d > $2; [ \$(wc -c < $2) = $n ]" ||
    die "put_file: writing $2 into pod $1 failed"
}
# pid_alive: running (not a zombie) process in a pod shell
PID_ALIVE='pid_alive() { [ -n "$1" ] && [ -r /proc/$1/status ] && ! grep -q "^State:.*Z" /proc/$1/status; }'


# Every test pod IP must be inside the discovered pod CIDRs (they are excluded
# from NAT); a CNI with its own IPAM range (e.g. Cilium cluster-pool) would
# otherwise make in-cluster traffic look external.
check_pod_cidrs() {
  local ips
  ips=$(kcn get pods -o jsonpath='{range .items[*]}{range .status.podIPs[*]}{.ip}{" "}{end}{end}')
  python3 - "$POD_CIDRS" $ips <<'PY' || die "pod IPs outside the discovered pod CIDRs ($POD_CIDRS): $ips"
import ipaddress, sys
nets = [ipaddress.ip_network(c) for c in sys.argv[1].split()]
bad = [a for a in sys.argv[2:] if not any(ipaddress.ip_address(a) in n for n in nets)]
sys.exit(1 if bad else 0)
PY
}
