# shellcheck shell=bash
# Group "metrics": Prometheus monitoring (docs/monitoring.md). Sourced by run.sh.
#
# The agents' and the controller's endpoints are scraped from a pod (the
# unselected plain-w1) with curl, the way Prometheus reaches them, and the
# series are compared with the live objects and with the node's conntrack
# table. The alert rules are validated with promtool (official image), and a
# real Prometheus (one pod, annotation based discovery, the rules loaded) must
# scrape every target and evaluate every rule without error. Finally the
# controller is switched to --metrics-secure (HTTPS + token authentication)
# and back.

MON_NS=srv6nat-e2e-mon
PROM_IMG=${PROM_IMG:-prom/prometheus:v3.0.1}
PROM_LOCAL=srv6nat-prom:e2e
SCRAPER=plain-w1
METRIC="$HERE/metric.py"
RULES_FILE="$ROOT/config/prometheus/prometheusrule.yaml"
DOCS_FILE="$ROOT/docs/monitoring.md"
MG=metrics
M_EGRESS=e2e-metrics
M_LOAD_PODS=()

# ---------------------------------------------------------------- scraping
ctrl_ip() { kc -n "$SYS_NS" get pod -l app.kubernetes.io/name=srv6-nat-controller -o json | jq -r '[.items[]|select(.metadata.deletionTimestamp==null and .status.phase=="Running")|.status.podIP][0]'; }
m_url() { # node | controller
  if [ "$1" = controller ]; then echo "http://$(ctrl_ip):8080/metrics"; else echo "http://${NODE_IP4[$1]}:9811/metrics"; fi
}
mscrape() { kcn exec "$SCRAPER" -- curl -sf -m 10 "$(m_url "$1")"; }
msum()    { local t=$1; shift; mscrape "$t" | python3 "$METRIC" sum "$@"; }
mcount()  { local t=$1; shift; mscrape "$t" | python3 "$METRIC" count "$@"; }
mlabels() { local t=$1; shift; mscrape "$t" | python3 "$METRIC" labels "$@"; }
# of every target of the cluster: series that carry egress=<name>
egress_series_total() {
  local n t=0 c
  for n in "$CP" "${WORKERS[@]}" controller; do c=$(mscrape "$n" | python3 "$METRIC" lines "egress=$1") || return 1; t=$((t + c)); done
  echo "$t"
}
fnum() { awk -v v="$1" 'BEGIN{printf "%g", v}'; }
fle() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a<=b)}'; }
mrec() { # name detail ok(0|1)
  if [ "$3" = 0 ]; then record $MG "$1" PASS "$2"; else record $MG "$1" FAIL "$2"; fi
}

# ------------------------------------------------------ objects (ground truth)
pb_json() { kc get portblocks -o json; }
pb_n() { # json egress node family active|draining|all
  jq --arg e "$2" --arg n "$3" --arg f "$4" --arg s "$5" '[.items[]|select(.spec.egressNAT==$e and .spec.nodeName==$n and .spec.family==$f)
    | select($s=="all" or (($s=="draining") == ((.status.state // "Active")=="Draining")))]|length' <<<"$1"
}
pb_starts() { # json egress node family
  jq -r --arg e "$2" --arg n "$3" --arg f "$4" '[.items[]|select(.spec.egressNAT==$e and .spec.nodeName==$n and .spec.family==$f)|.spec.start]|sort|map(tostring)|join(" ")' <<<"$1"
}

# every node/family: node_blocks by state == the PortBlock objects (prints the mismatches)
m_blocks_diff() {
  local pb n fam a d ma md out=""
  pb=$(pb_json)
  for n in "$CP" "${WORKERS[@]}"; do for fam in IPv4 IPv6; do
    a=$(pb_n "$pb" "$EGRESS" "$n" "$fam" active); d=$(pb_n "$pb" "$EGRESS" "$n" "$fam" draining)
    ma=$(msum "$n" srv6nat_node_blocks "egress=$EGRESS" "family=$fam" state=active)
    md=$(msum "$n" srv6nat_node_blocks "egress=$EGRESS" "family=$fam" state=draining)
    [ "$ma" = "$a" ] && [ "$md" = "$d" ] || out+="$n/$fam: metric active/draining=$ma/$md objects=$a/$d; "
  done; done
  [ -z "$out" ] || { echo "$out"; return 1; }
}
m_capacity_diff() {
  local pb n fam a cap out=""
  pb=$(pb_json)
  for n in "$CP" "${WORKERS[@]}"; do for fam in IPv4 IPv6; do
    a=$(pb_n "$pb" "$EGRESS" "$n" "$fam" active); cap=$(msum "$n" srv6nat_node_port_capacity "egress=$EGRESS" "family=$fam")
    [ "$cap" = "$((a * BLOCK_SIZE))" ] || out+="$n/$fam: capacity=$cap, $a active x $BLOCK_SIZE; "
  done; done
  [ -z "$out" ] || { echo "$out"; return 1; }
}
m_perblock_diff() { # per-block series (label block=<start>) == the owned blocks
  local pb n fam have want out=""
  pb=$(pb_json)
  for n in "$CP" "${WORKERS[@]}"; do for fam in IPv4 IPv6; do
    want=$(pb_starts "$pb" "$EGRESS" "$n" "$fam")
    have=$(mlabels "$n" block srv6nat_node_block_capacity_ports "egress=$EGRESS" "family=$fam")
    [ "$have" = "$(echo "$want" | tr ' ' '\n' | sort -n | xargs)" ] || out+="$n/$fam: series blocks [$have] objects [$want]; "
    have=$(mlabels "$n" block srv6nat_node_block_ports_in_use "egress=$EGRESS" "family=$fam")
    [ "$have" = "$(echo "$want" | tr ' ' '\n' | sort -n | xargs)" ] || out+="$n/$fam: in-use series blocks [$have]; "
  done; done
  [ -z "$out" ] || { echo "$out"; return 1; }
}

# live NAT mappings of the node's blocks, straight from the node's conntrack
# table (ground truth for srv6nat_node_ports_in_use, IPv4 only)
ct_truth() { # node
  local pb blocks eip=$EIP4
  pb=$(pb_json)
  blocks=$(jq -r --arg e "$EGRESS" --arg n "$1" '[.items[]|select(.spec.egressNAT==$e and .spec.nodeName==$n and .spec.family=="IPv4" and ((.status.state // "Active")!="Draining"))|"\(.spec.start)-\(.spec.end)"]|join(" ")' <<<"$pb")
  nx "$1" conntrack -L -f ipv4 --reply-dst "$eip" 2>/dev/null | awk -v blocks="$blocks" '
    BEGIN{nb=split(blocks, B, " ")}
    $1 ~ /^(tcp|udp|sctp|icmp)$/ { n=0; port=-1
      for(i=1;i<=NF;i++) if ($i ~ /^(dport|id)=/) { n++; split($i, a, "="); if (n==2) port=a[2]+0 }
      for(j=1;j<=nb;j++){ split(B[j], r, "-"); if (port>=r[1]+0 && port<=r[2]+0) { c++; break } } }
    END{print c+0}'
}

# ------------------------------------------------------------------ load
m_load_start() { # pod tag n
  put_file "$1" "/tmp/mload-$2.sh" <<EOT
i=0
while [ \$i -lt $3 ]; do
  i=\$((i+1))
  (while :; do echo x; sleep 4; done | socat -u - UDP4:$WORLD4:9005) &
done
wait
EOT
  kcn exec "$1" -- sh -c "setsid sh /tmp/mload-$2.sh >/dev/null 2>&1 & echo \$! > /tmp/mload-$2.pid"
}
m_load_stop() {
  kcn exec "$1" -- sh -c 'for f in /tmp/mload-*.pid; do [ -f "$f" ] && kill -9 -- -$(cat "$f") 2>/dev/null; done; pkill socat; rm -f /tmp/mload-*; true' >/dev/null 2>&1
}

# --------------------------------------------------------------- Prometheus
prom_up() {
  log "group $MG: starting Prometheus ($PROM_IMG) in namespace $MON_NS"
  d image inspect "$PROM_IMG" >/dev/null 2>&1 || d pull -q "$PROM_IMG" >/dev/null || { warn "cannot pull $PROM_IMG"; return 1; }
  # the pulled image is a multi-platform index that `kind load` cannot import
  # (missing content of the other platforms): a build with one (empty) layer
  # makes it a plain single-platform image (same user: nobody)
  printf 'FROM %s\nUSER root\nRUN true\nUSER nobody\n' "$PROM_IMG" | d build -q --network host -t "$PROM_LOCAL" - >/dev/null || return 1
  kindc load docker-image "$PROM_LOCAL" --name "$CLUSTER" >/dev/null || return 1
  kc delete namespace "$MON_NS" --ignore-not-found --wait=true >/dev/null
  kc delete clusterrole,clusterrolebinding srv6nat-e2e-prom --ignore-not-found >/dev/null
  local tmp; tmp=$(mktemp -d)
  extract_rules >"$tmp/rules.yaml" || return 1
  kc create namespace "$MON_NS" >/dev/null || return 1
  cat >"$tmp/prometheus.yml" <<EOT
global:
  scrape_interval: 5s
  evaluation_interval: 5s
rule_files:
  - /etc/prom/rules.yaml
scrape_configs:
  # annotation based discovery, as documented in docs/monitoring.md
  - job_name: srv6nat
    kubernetes_sd_configs:
      - role: pod
        namespaces: {names: [$SYS_NS]}
    relabel_configs:
      - source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_scrape]
        regex: "true"
        action: keep
      - source_labels: [__meta_kubernetes_pod_container_port_name]
        regex: metrics
        action: keep
      - source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_path]
        regex: (.+)
        target_label: __metrics_path__
      - source_labels: [__address__, __meta_kubernetes_pod_annotation_prometheus_io_port]
        regex: '(.+?)(?::\d+)?;(\d+)'
        replacement: '\$1:\$2'
        target_label: __address__
      - source_labels: [__meta_kubernetes_pod_node_name]
        target_label: node
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name]
        target_label: component
EOT
  kc -n "$MON_NS" create configmap prom-config --from-file="$tmp/rules.yaml" --from-file="$tmp/prometheus.yml" >/dev/null || { rm -rf "$tmp"; return 1; }
  rm -rf "$tmp"
  kc apply -f - >/dev/null <<EOT || return 1
apiVersion: v1
kind: ServiceAccount
metadata: {name: prom-e2e, namespace: $MON_NS}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: srv6nat-e2e-prom}
rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list, watch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: srv6nat-e2e-prom}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: srv6nat-e2e-prom}
subjects: [{kind: ServiceAccount, name: prom-e2e, namespace: $MON_NS}]
---
apiVersion: v1
kind: Pod
metadata: {name: prom, namespace: $MON_NS}
spec:
  serviceAccountName: prom-e2e
  terminationGracePeriodSeconds: 0
  tolerations: [{operator: Exists}]
  containers:
    - name: prometheus
      image: $PROM_LOCAL
      imagePullPolicy: Never
      args: [--config.file=/etc/prom/prometheus.yml, --storage.tsdb.path=/prometheus, --storage.tsdb.retention.time=2h, --web.listen-address=:9090]
      volumeMounts: [{name: cfg, mountPath: /etc/prom}, {name: data, mountPath: /prometheus}]
  volumes:
    - {name: cfg, configMap: {name: prom-config}}
    - {name: data, emptyDir: {}}
EOT
  kc -n "$MON_NS" wait --for=condition=Ready pod/prom --timeout=180s >/dev/null
}
prom_down() {
  kc delete namespace "$MON_NS" --ignore-not-found --wait=false >/dev/null 2>&1
  kc delete clusterrole,clusterrolebinding srv6nat-e2e-prom --ignore-not-found >/dev/null 2>&1
}
prom_q() { # promql -> API response
  local q; q=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))' "$1")
  kc -n "$MON_NS" exec prom -- wget -qO- "http://localhost:9090/api/v1/query?query=$q"
}
prom_val() { prom_q "$1" | jq -r '.data.result[0].value[1] // "none"'; }

# the rule file: spec of the PrometheusRule, dedented (docs/monitoring.md holds the same text)
extract_rules() { sed -n '/^  groups:/,$p' "$RULES_FILE" | sed 's/^  //'; }

# promtool of the official image: check the rules, run the unit tests next to them
phase_metrics_rules() {
  local dir out rules n
  d image inspect "$PROM_IMG" >/dev/null 2>&1 || d pull -q "$PROM_IMG" >/dev/null
  dir=$(mktemp -d); chmod 755 "$dir"
  rules=$(extract_rules); echo "$rules" >"$dir/rules.yaml"
  cp "$ROOT/config/prometheus/rules_test.yaml" "$dir/rules_test.yaml"; chmod 644 "$dir"/*
  out=$(d run --rm --entrypoint sh -v "$dir:/in:ro" "$PROM_IMG" -c 'cp /in/* /tmp/ && promtool check rules /tmp/rules.yaml' 2>&1); rc=$?
  n=$(grep -o '[0-9]* rules found' <<<"$out")
  mrec "promtool check rules" "$(tr '\n' ' ' <<<"$out" | cut -c1-200)" "$rc"
  out=$(d run --rm --entrypoint sh -v "$dir:/in:ro" "$PROM_IMG" -c 'cp /in/* /tmp/ && promtool test rules /tmp/rules_test.yaml' 2>&1); rc=$?
  mrec "promtool test rules (alert unit tests)" "$(tr '\n' ' ' <<<"$out" | cut -c1-300)" "$rc"
  rm -rf "$dir"
  # the same rules are in the docs, verbatim
  python3 -I - "$DOCS_FILE" "$RULES_FILE" <<'PY'
import re, sys
docs = open(sys.argv[1]).read()
lines = open(sys.argv[2]).read().split("\n")
i = next(k for k, l in enumerate(lines) if l.startswith("  groups:"))
rules = "\n".join(l[2:] if l.startswith("  ") else l for l in lines[i:]).rstrip("\n") + "\n"
sys.exit(0 if rules in docs else 1)
PY
  mrec "alert rules in docs/monitoring.md identical to config/prometheus/prometheusrule.yaml" "" "$?"
}

# ------------------------------------------------------------------ checks
phase_metrics_scrape() {
  local n t missing out gwn exp
  log "group $MG: scraping the agents and the controller from pod $SCRAPER"
  out=""
  for n in "$CP" "${WORKERS[@]}"; do
    t=$(mscrape "$n") || { out+="$n: scrape failed; "; continue; }
    [ "$(python3 "$METRIC" count srv6nat_node_blocks <<<"$t")" -ge 1 ] || out+="$n: no srv6nat_node_blocks; "
  done
  t=$(mscrape controller) || out+="controller: scrape failed; "
  mrec "agent (3 nodes, node IP:9811) and controller (pod IP:8080) endpoints scraped from a pod" "${out:-HTTP 200 from all four targets}" "$([ -z "$out" ]; echo $?)"

  # every documented series exists on every agent (gateway-election series only on gateway candidates)
  local agent_names="srv6nat_node_blocks srv6nat_node_block_ports_in_use srv6nat_node_block_capacity_ports srv6nat_node_ports_in_use
    srv6nat_node_port_capacity srv6nat_node_port_utilization_ratio srv6nat_node_selected_pods srv6nat_node_grow_threshold_ratio
    srv6nat_node_shrink_threshold_ratio srv6nat_block_claims_total srv6nat_block_releases_total srv6nat_block_drains_total
    srv6nat_block_undrains_total srv6nat_conntrack_usage_errors_total srv6nat_conntrack_usage_last_success_timestamp_seconds
    srv6nat_dataplane_apply_duration_seconds_count srv6nat_dataplane_apply_errors_total srv6nat_dataplane_apply_last_success_timestamp_seconds
    srv6nat_node_is_gateway srv6nat_gateway_remote_blocks srv6nat_gateway_remote_nodes srv6nat_guard_packets_total srv6nat_cni_requests_total
    srv6nat_cni_add_seconds_count"
  missing=""
  for n in "$CP" "${WORKERS[@]}"; do
    t=$(mscrape "$n")
    for exp in $agent_names; do
      # guard counters exist only after a drop/hold, CNI series only with the chain plugin in use
      case $exp in srv6nat_guard_packets_total) continue;; esac
      [ "$(python3 "$METRIC" count "$exp" <<<"$t")" -ge 1 ] || missing+="$n:$exp "
    done
  done
  t=$(mscrape "$CP"); [ "$(python3 "$METRIC" count srv6nat_gateway_transitions_total event=acquired <<<"$t")" -ge 1 ] || missing+="$CP:gateway_transitions "
  [ "$(python3 "$METRIC" count srv6nat_gateway_lease_renew_failures_total <<<"$t")" -ge 1 ] || missing+="$CP:lease_renew_failures "
  t=$(mscrape controller)
  for exp in srv6nat_egress_blocks_allocated srv6nat_egress_blocks_total srv6nat_egress_allocation_ratio srv6nat_egress_nodes_with_blocks \
             srv6nat_egress_valid srv6nat_egress_gateway_elected srv6nat_egress_destination_overlap srv6nat_controller_portblock_gc_total; do
    [ "$(python3 "$METRIC" count "$exp" <<<"$t")" -ge 1 ] || missing+="controller:$exp "
  done
  mrec "all documented agent and controller series are exported" "${missing:+missing: $missing}" "$([ -z "$missing" ]; echo $?)"
}

phase_metrics_state() {
  local out pb n fam gw v e t now_s rc
  log "group $MG: series vs. live objects"
  wait_until 60 'm_blocks_diff >/dev/null'; out=$(m_blocks_diff); rc=$?
  pb=$(pb_json)
  mrec "srv6nat_node_blocks{state} == PortBlock objects of the node (3 nodes x 2 families)" "${out:-active/draining equal; total $(jq '.items|length' <<<"$pb") PortBlocks}" "$rc"
  wait_until 60 'm_capacity_diff >/dev/null'; out=$(m_capacity_diff); rc=$?
  mrec "srv6nat_node_port_capacity == blockSize($BLOCK_SIZE) x active blocks" "${out:-all nodes/families}" "$rc"
  wait_until 60 'm_perblock_diff >/dev/null'; out=$(m_perblock_diff); rc=$?
  mrec "per-block series (block=<start port>) == owned PortBlocks" "${out:-block labels equal spec.start of the objects}" "$rc"

  out=""
  for n in "$CP" "${WORKERS[@]}"; do
    v=$(msum "$n" srv6nat_node_grow_threshold_ratio); e=$(msum "$n" srv6nat_node_shrink_threshold_ratio)
    [ "$v" = 0.7 ] && [ "$e" = 0.3 ] || out+="$n: grow=$v shrink=$e; "
  done
  mrec "grow/shrink thresholds exported (defaults 0.7 / 0.3)" "${out:-all nodes}" "$([ -z "$out" ]; echo $?)"

  # is_gateway: exactly one node, the one in status.gatewayNode
  out=""; gw=$(gateway_node); t=0
  for n in "$CP" "${WORKERS[@]}"; do
    v=$(msum "$n" srv6nat_node_is_gateway "egress=$EGRESS"); t=$((t + ${v//none/0}))
    if [ "$n" = "$gw" ]; then [ "$v" = 1 ] || out+="gateway $n reports $v; "; else [ "$v" = 0 ] || out+="$n reports $v; "; fi
  done
  [ "$t" = 1 ] || out+="sum=$t; "
  mrec "node_is_gateway is 1 on exactly one node (the status.gatewayNode)" "${out:-gateway $gw}" "$([ -z "$out" ]; echo $?)"

  # the gateway steers every block of the other nodes
  out=""; pb=$(pb_json)
  for fam in IPv4 IPv6; do
    local others=0 nodes=0 c
    for n in "$CP" "${WORKERS[@]}"; do
      [ "$n" = "$gw" ] && continue
      c=$(pb_n "$pb" "$EGRESS" "$n" "$fam" all); others=$((others + c)); (( c > 0 )) && nodes=$((nodes + 1))
    done
    v=$(msum "$gw" srv6nat_gateway_remote_blocks "egress=$EGRESS" "family=$fam"); e=$(msum "$gw" srv6nat_gateway_remote_nodes "egress=$EGRESS" "family=$fam")
    [ "$v" = "$others" ] && [ "$e" = "$nodes" ] || out+="$fam: remote blocks/nodes=$v/$e expected $others/$nodes; "
  done
  mrec "gateway_remote_blocks/nodes on the gateway == blocks/nodes of the others" "${out:-ok}" "$([ -z "$out" ]; echo $?)"

  # selected pods (one client pod per node, dual stack)
  out=""
  for n in "$CP" "${WORKERS[@]}"; do for fam in IPv4 IPv6; do
    v=$(msum "$n" srv6nat_node_selected_pods "egress=$EGRESS" "family=$fam"); [ "$v" = 1 ] || out+="$n/$fam=$v; "
  done; done
  mrec "node_selected_pods == 1 (one selected pod per node)" "${out:-ok}" "$([ -z "$out" ]; echo $?)"

  # freshness gauges
  out=""; now_s=$(now)
  for n in "$CP" "${WORKERS[@]}"; do
    v=$(msum "$n" srv6nat_dataplane_apply_last_success_timestamp_seconds); t=$(msum "$n" srv6nat_conntrack_usage_last_success_timestamp_seconds "egress=$EGRESS" family=IPv4)
    fle "$(awk -v a="$now_s" -v b="${v//none/0}" 'BEGIN{print a-b}')" 120 || out+="$n: apply $(awk -v a="$now_s" -v b="${v//none/0}" 'BEGIN{print a-b}')s old; "
    fle "$(awk -v a="$now_s" -v b="${t//none/0}" 'BEGIN{print a-b}')" 60 || out+="$n: usage sample $(awk -v a="$now_s" -v b="${t//none/0}" 'BEGIN{print a-b}')s old; "
    [ "$(msum "$n" srv6nat_dataplane_apply_errors_total)" = 0 ] || out+="$n: apply errors; "
    [ "$(msum "$n" srv6nat_conntrack_usage_errors_total "egress=$EGRESS")" = 0 ] || out+="$n: usage errors; "
  done
  mrec "last successful apply (<120s) and usage sample (<60s) are fresh, no apply/usage errors" "${out:-all nodes}" "$([ -z "$out" ]; echo $?)"
}

phase_metrics_controller() {
  local pb out fam n v st want nodes rc
  log "group $MG: controller series vs. live objects"
  m_ctrl_diff() {
    local pb st fam a tot nn out=""
    pb=$(pb_json); st=$(kc get egressnat "$EGRESS" -o json)
    for fam in IPv4 IPv6; do
      a=$(jq --arg e "$EGRESS" --arg f "$fam" '[.items[]|select(.spec.egressNAT==$e and .spec.family==$f)]|length' <<<"$pb")
      nn=$(jq --arg e "$EGRESS" --arg f "$fam" '[.items[]|select(.spec.egressNAT==$e and .spec.family==$f)|.spec.nodeName]|unique|length' <<<"$pb")
      tot=$(jq --arg f "$fam" '.status.blocks[if $f=="IPv4" then "ipv4" else "ipv6" end].total' <<<"$st")
      [ "$(msum controller srv6nat_egress_blocks_allocated "egress=$EGRESS" "family=$fam")" = "$a" ] || out+="$fam allocated=$(msum controller srv6nat_egress_blocks_allocated "egress=$EGRESS" "family=$fam") objects=$a; "
      [ "$(msum controller srv6nat_egress_blocks_total "egress=$EGRESS" "family=$fam")" = "$tot" ] || out+="$fam total=$(msum controller srv6nat_egress_blocks_total "egress=$EGRESS" "family=$fam") status=$tot; "
      [ "$(msum controller srv6nat_egress_nodes_with_blocks "egress=$EGRESS" "family=$fam")" = "$nn" ] || out+="$fam nodes=$(msum controller srv6nat_egress_nodes_with_blocks "egress=$EGRESS" "family=$fam") objects=$nn; "
    done
    [ -z "$out" ] || { echo "$out"; return 1; }
  }
  wait_until 90 'm_ctrl_diff >/dev/null'; out=$(m_ctrl_diff); rc=$?
  pb=$(pb_json)
  mrec "controller: allocated/total/nodes per family == PortBlocks + status.blocks" "${out:-allocated v4=$(msum controller srv6nat_egress_blocks_allocated "egress=$EGRESS" family=IPv4) v6=$(msum controller srv6nat_egress_blocks_allocated "egress=$EGRESS" family=IPv6)}" "$rc"
  # cluster-wide allocated == number of PortBlocks of the egress (sum over families)
  v=$(msum controller srv6nat_egress_blocks_allocated "egress=$EGRESS"); want=$(jq --arg e "$EGRESS" '[.items[]|select(.spec.egressNAT==$e)]|length' <<<"$pb")
  mrec "controller: sum of blocks_allocated == number of PortBlocks of the egress" "metric $v, objects $want" "$([ "$v" = "$want" ]; echo $?)"
  v=$(msum controller srv6nat_egress_allocation_ratio "egress=$EGRESS" family=IPv4)
  st=$(msum controller srv6nat_egress_blocks_allocated "egress=$EGRESS" family=IPv4); want=$(msum controller srv6nat_egress_blocks_total "egress=$EGRESS" family=IPv4)
  mrec "controller: allocation_ratio == allocated / total" "$v vs $st/$want" "$(awk -v r="$v" -v a="$st" -v t="$want" 'BEGIN{d=r-a/t; exit !(d<1e-9 && d>-1e-9)}'; echo $?)"
  out=""
  [ "$(msum controller srv6nat_egress_valid "egress=$EGRESS")" = 1 ] || out+="valid!=1; "
  [ "$(msum controller srv6nat_egress_gateway_elected "egress=$EGRESS")" = 1 ] || out+="gateway_elected!=1; "
  [ "$(msum controller srv6nat_egress_destination_overlap "egress=$EGRESS")" = 0 ] || out+="overlap!=0; "
  mrec "controller: egress_valid=1, gateway_elected=1, destination_overlap=0" "${out:-ok}" "$([ -z "$out" ]; echo $?)"
}

phase_metrics_load() {
  local pod=client-w1 n=$W1 v4="egress=$EGRESS family=IPv4" base b0 inuse truth t0 i claimed0 drains0 rel0 und0 out
  log "group $MG: in-use / claim / drain / release counters under load on $n"
  # quiet start: one active IPv4 block, none draining
  wait_until 200 '[ "$(msum "$n" srv6nat_node_blocks $v4 state=active)" = 1 ] && [ "$(msum "$n" srv6nat_node_blocks $v4 state=draining)" = 0 ]'
  mrec "precondition: $n holds one active and no draining IPv4 block" "active=$(msum "$n" srv6nat_node_blocks $v4 state=active) draining=$(msum "$n" srv6nat_node_blocks $v4 state=draining)" \
    "$([ "$(msum "$n" srv6nat_node_blocks $v4 state=active)" = 1 ] && [ "$(msum "$n" srv6nat_node_blocks $v4 state=draining)" = 0 ]; echo $?)"
  sleep 12   # let conntrack entries of earlier traffic settle (usage is cached for 3 s)
  b0=$(msum "$n" srv6nat_node_ports_in_use $v4)
  claimed0=$(msum "$n" srv6nat_block_claims_total $v4 result=claimed); drains0=$(msum "$n" srv6nat_block_drains_total $v4)
  rel0=$(msum "$n" srv6nat_block_releases_total $v4); und0=$(msum "$n" srv6nat_block_undrains_total $v4)

  # 20 concurrent flows (< grow threshold): in use rises by about 20
  m_load_start "$pod" a 20
  wait_until 45 '[ "$(msum "$n" srv6nat_node_ports_in_use $v4)" -ge 20 ]'
  sleep 6
  inuse=$(msum "$n" srv6nat_node_ports_in_use $v4); truth=$(ct_truth "$n")
  mrec "20 concurrent flows: ports_in_use rises (before $b0, now $inuse)" "expected >= 20 and <= $((20 + b0 + 3)); node conntrack: $truth" \
    "$([ "$inuse" -ge 20 ] && [ "$inuse" -le $((20 + b0 + 3)) ]; echo $?)"
  mrec "ports_in_use matches the node's conntrack table (+-5)" "metric $inuse, conntrack $truth" "$(awk -v a="$inuse" -v b="$truth" 'BEGIN{d=a-b; exit !(d<=5 && d>=-5)}'; echo $?)"
  v=$(mscrape "$n" | python3 "$METRIC" sum srv6nat_node_block_ports_in_use $v4)
  mrec "sum of per-block ports_in_use == aggregated ports_in_use" "$v vs $(msum "$n" srv6nat_node_ports_in_use $v4)" "$(awk -v a="$v" -v b="$(msum "$n" srv6nat_node_ports_in_use $v4)" 'BEGIN{d=a-b; exit !(d<=3 && d>=-3)}'; echo $?)"
  mrec "no growth below the threshold (claims unchanged, 1 active block)" "claimed $(msum "$n" srv6nat_block_claims_total $v4 result=claimed) (was $claimed0)" \
    "$([ "$(msum "$n" srv6nat_block_claims_total $v4 result=claimed)" = "$claimed0" ] && [ "$(msum "$n" srv6nat_node_blocks $v4 state=active)" = 1 ]; echo $?)"
  out=$(msum "$n" srv6nat_node_port_utilization_ratio $v4)
  mrec "utilization_ratio == ports_in_use / capacity" "$out vs $inuse/$(msum "$n" srv6nat_node_port_capacity $v4)" \
    "$(awk -v r="$out" -v a="$inuse" -v c="$(msum "$n" srv6nat_node_port_capacity $v4)" 'BEGIN{d=r-a/c; exit !(d<0.08 && d>-0.08)}'; echo $?)"

  # 52 flows: second block
  m_load_start "$pod" b 32
  t0=$(now)
  wait_until 120 '[ "$(msum "$n" srv6nat_node_blocks $v4 state=active)" = 2 ]'
  wait_until 30 'm_capacity_diff >/dev/null'
  mrec "52 flows: claims{claimed} +1, 2 active blocks, capacity $((2 * BLOCK_SIZE))" "claimed $claimed0 -> $(msum "$n" srv6nat_block_claims_total $v4 result=claimed), active $(msum "$n" srv6nat_node_blocks $v4 state=active), capacity $(msum "$n" srv6nat_node_port_capacity $v4) after $(( $(now) - t0 ))s" \
    "$([ "$(msum "$n" srv6nat_block_claims_total $v4 result=claimed)" = $((claimed0 + 1)) ] && [ "$(msum "$n" srv6nat_node_blocks $v4 state=active)" = 2 ] && [ "$(msum "$n" srv6nat_node_port_capacity $v4)" = $((2 * BLOCK_SIZE)) ]; echo $?)"
  mrec "after the claim: blocks, capacity and per-block series still equal the objects" "$(m_blocks_diff; m_capacity_diff; m_perblock_diff)" "$(m_blocks_diff >/dev/null && m_capacity_diff >/dev/null && m_perblock_diff >/dev/null; echo $?)"

  # load ends: in use falls, the block drains and is released
  m_load_stop "$pod"
  t0=$(now)
  wait_until 120 '[ "$(msum "$n" srv6nat_node_ports_in_use $v4)" -le $((b0 + 2)) ]'
  mrec "after the load: ports_in_use falls back (before $b0)" "now $(msum "$n" srv6nat_node_ports_in_use $v4) after $(( $(now) - t0 ))s; node conntrack: $(ct_truth "$n")" \
    "$([ "$(msum "$n" srv6nat_node_ports_in_use $v4)" -le $((b0 + 2)) ]; echo $?)"
  local saw_draining=0 end=$(( $(now) + 180 ))
  while (( $(now) < end )); do
    [ "$(msum "$n" srv6nat_node_blocks $v4 state=draining)" -ge 1 ] 2>/dev/null && saw_draining=1
    [ "$(msum "$n" srv6nat_block_releases_total $v4)" -gt "$rel0" ] && break
    sleep 2
  done
  mrec "drain + release counted (drains +1, releases +1, back to 1 active, 0 draining)" \
    "drains $drains0 -> $(msum "$n" srv6nat_block_drains_total $v4), releases $rel0 -> $(msum "$n" srv6nat_block_releases_total $v4), saw draining=$saw_draining, undrains $und0 -> $(msum "$n" srv6nat_block_undrains_total $v4), active $(msum "$n" srv6nat_node_blocks $v4 state=active) draining $(msum "$n" srv6nat_node_blocks $v4 state=draining)" \
    "$([ "$(msum "$n" srv6nat_block_drains_total $v4)" -ge $((drains0 + 1)) ] && [ "$(msum "$n" srv6nat_block_releases_total $v4)" = $((rel0 + 1)) ] && [ "$(msum "$n" srv6nat_node_blocks $v4 state=active)" = 1 ] && [ "$(msum "$n" srv6nat_node_blocks $v4 state=draining)" = 0 ]; echo $?)"
  wait_until 60 'm_blocks_diff >/dev/null && m_perblock_diff >/dev/null'
  mrec "after the release: blocks and per-block series equal the objects" "$(m_blocks_diff; m_perblock_diff)" "$(m_blocks_diff >/dev/null && m_perblock_diff >/dev/null; echo $?)"
}

phase_metrics_egress_lifecycle() {
  local pod=mpod-w2 n=$W2 pb c out
  log "group $MG: egress $M_EGRESS created and deleted: its series must appear and disappear"
  kc delete egressnat "$DEST_A" "$DEST_B" --ignore-not-found >/dev/null
  dest_create "$M_EGRESS" "$DEIPA4" "$DEIPA6" '["metrics"]' 20000 20511
  make_pod "$pod" "$n" metrics
  kcn wait --for=condition=Ready pod/$pod --timeout=120s >/dev/null
  wait_until 90 'EGRESS=$M_EGRESS has_blocks "$n" && [ -n "$(EGRESS=$M_EGRESS gateway_node)" ]'
  sleep 3
  pb=$(pb_json)
  c=$(msum "$n" srv6nat_node_blocks "egress=$M_EGRESS" family=IPv4 state=active)
  out=""
  [ "$c" = "$(pb_n "$pb" "$M_EGRESS" "$n" IPv4 active)" ] && [ "$c" -ge 1 ] || out+="agent blocks=$c; "
  [ "$(msum "$n" srv6nat_block_claims_total "egress=$M_EGRESS" family=IPv4 result=claimed)" -ge 1 ] || out+="no claim counted; "
  wait_until 60 '[ "$(msum controller srv6nat_egress_blocks_allocated "egress=$M_EGRESS")" = "$(jq --arg e "$M_EGRESS" "[.items[]|select(.spec.egressNAT==\$e)]|length" <<<"$(pb_json)")" ]'
  [ "$(msum controller srv6nat_egress_blocks_allocated "egress=$M_EGRESS")" = "$(jq --arg e "$M_EGRESS" '[.items[]|select(.spec.egressNAT==$e)]|length' <<<"$(pb_json)")" ] || out+="controller allocated=$(msum controller srv6nat_egress_blocks_allocated "egress=$M_EGRESS"); "
  local gwsum=0 x
  for x in "$CP" "${WORKERS[@]}"; do v=$(msum "$x" srv6nat_node_is_gateway "egress=$M_EGRESS"); gwsum=$((gwsum + ${v//none/0})); done
  [ "$gwsum" = 1 ] || out+="is_gateway sum=$gwsum; "
  [ "$(msum controller srv6nat_egress_gateway_elected "egress=$M_EGRESS")" = 1 ] || out+="controller gateway_elected!=1; "
  mrec "new egress: series appear on the agent and the controller, one gateway" "${out:-agent $n: $c active block(s); series total $(egress_series_total "$M_EGRESS")}" "$([ -z "$out" ]; echo $?)"

  kc delete egressnat "$M_EGRESS" --wait=true >/dev/null
  wait_until 90 '[ "$(egress_series_total "$M_EGRESS")" = 0 ]'
  out=$(egress_series_total "$M_EGRESS")
  mrec "EgressNAT deleted: every series of it is gone from all agents and the controller" "$out series left; control: egress $EGRESS still has $(egress_series_total "$EGRESS") series" "$([ "$out" = 0 ] && [ "$(egress_series_total "$EGRESS")" -gt 0 ]; echo $?)"
  kcn delete pod "$pod" --wait=true >/dev/null 2>&1
}

phase_metrics_prom() {
  local out n v up total rules_json bad cnt q i
  log "group $MG: real Prometheus: targets, rules, queries"
  wait_until 120 'prom_q up | jq -e ".status==\"success\"" >/dev/null'
  total=$(( ${#WORKERS[@]} + 2 ))   # 3 agents (workers + control plane) + 1 controller
  wait_until 120 '[ "$(prom_val "count(up{job=\"srv6nat\"} == 1)")" = "$total" ]'
  up=$(prom_val 'count(up{job="srv6nat"} == 1)'); cnt=$(prom_val 'count(up{job="srv6nat"})')
  mrec "Prometheus scrapes all targets via the prometheus.io/* annotations (up == 1)" "up $up of $cnt targets (expected $total = 3 agents + controller); components: $(prom_q 'count by (component) (up{job="srv6nat"} == 1)' | jq -c '[.data.result[]|{(.metric.component): .value[1]}]|add')" "$([ "$up" = "$total" ] && [ "$cnt" = "$total" ]; echo $?)"
  out=$(prom_val 'count(srv6nat_node_blocks{egress="'$EGRESS'"})')
  mrec "Prometheus has the agent series with the node label" "$out srv6nat_node_blocks series for $EGRESS; nodes: $(prom_q 'count by (node) (srv6nat_node_blocks{egress="'$EGRESS'"})' | jq -r '[.data.result[].metric.node]|sort|join(",")')" "$([ "${out%.*}" -ge 6 ]; echo $?)"
  v=$(prom_val 'max_over_time(srv6nat_node_ports_in_use{egress="'$EGRESS'",family="IPv4",node="'$W1'"}[1h])')
  mrec "Prometheus recorded the load test (peak ports_in_use on $W1)" "peak $v (52 flows were started)" "$([ "$v" != none ] && fle 50 "$v"; echo $?)"
  v=$(prom_val 'max_over_time(srv6nat_node_blocks{egress="'$EGRESS'",family="IPv4",node="'$W1'",state="active"}[1h])')
  mrec "Prometheus recorded the second block (peak active blocks on $W1)" "peak $v" "$([ "$v" = 2 ]; echo $?)"

  # every rule is loaded and evaluates without error
  wait_until 60 'kc -n "$MON_NS" exec prom -- wget -qO- http://localhost:9090/api/v1/rules | jq -e "[.data.groups[].rules[]|select(.lastEvaluation!=\"0001-01-01T00:00:00Z\")]|length > 0" >/dev/null'
  sleep 8
  rules_json=$(kc -n "$MON_NS" exec prom -- wget -qO- http://localhost:9090/api/v1/rules)
  cnt=$(jq '[.data.groups[].rules[]]|length' <<<"$rules_json"); bad=$(jq -c '[.data.groups[].rules[]|select(.health!="ok")|{name,health,lastError}]' <<<"$rules_json")
  mrec "Prometheus loaded all alert rules and evaluates them without error" "$cnt rules; unhealthy: $bad; firing/pending now: $(jq -r '[.data.groups[].rules[]|select(.state!="inactive")|.name+"="+.state]|join(",")' <<<"$rules_json")" \
    "$([ "$cnt" = "$(extract_rules | grep -c '^ *- alert:')" ] && [ "$bad" = "[]" ]; echo $?)"
  # healthy cluster: the allocation / gateway / pods-without-block alerts are quiet
  out=$(jq -r '[.data.groups[].rules[]|select(.state=="firing" and (.name|test("RangeNearly|NoGateway|MultipleGateways|SelectedPodsWithoutBlock|ApplyStale|ApplyFailing")))|.name]|join(",")' <<<"$rules_json")
  mrec "no allocation/gateway/dataplane alert is firing on the healthy cluster" "firing among them: ${out:-none}" "$([ -z "$out" ]; echo $?)"

  # the PromQL examples of the docs run
  out=""; i=0
  while IFS= read -r q; do
    i=$((i + 1))
    v=$(prom_q "$q" | jq -r 'if .status=="success" then "ok \(.data.result|length)" else "error: \(.error)" end')
    [[ "$v" == ok* ]] || out+="query $i: $v; "
    echo "    docs query $i: $v results" >&2
  done < <(python3 -I - "$DOCS_FILE" <<'PY'
import re, sys
for m in re.finditer(r"```promql\n(.*?)```", open(sys.argv[1]).read(), re.S):
    print(" ".join(m.group(1).split()))
PY
)
  mrec "the PromQL examples of docs/monitoring.md execute ($i queries)" "${out:-all succeeded}" "$([ -z "$out" ] && [ "$i" -ge 3 ]; echo $?)"
}

# --metrics-secure on the controller: HTTPS + token review; then back to plain HTTP
phase_metrics_secure() {
  local ip tok code idx out body
  # (captured into a variable before grep: with pipefail a grep -q that exits early fails the pipeline)
  sec_body() { kcn exec "$SCRAPER" -- curl -sk -m 5 -H "Authorization: Bearer $tok" "https://$(ctrl_ip):8080/metrics"; }
  log "group $MG: controller with --metrics-secure"
  sed -e 's/name: prometheus-k8s.*/name: prom-e2e/' -e 's/namespace: monitoring/namespace: '"$MON_NS"'/' "$ROOT/config/prometheus/rbac-secure-metrics.yaml" | kc apply -f - >/dev/null || { mrec "secure metrics: apply rbac" "failed" 1; return; }
  kc -n "$SYS_NS" patch deploy srv6-nat-controller --type json -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--metrics-secure"}]' >/dev/null
  kc -n "$SYS_NS" rollout status deploy/srv6-nat-controller --timeout=180s >/dev/null
  ip=$(ctrl_ip)
  tok=$(kc -n "$MON_NS" create token prom-e2e)
  # (the new replica reconciles only after it acquired the leader lease, up to 15 s)
  wait_until 90 '[ "$(sec_body | grep -c "^srv6nat_egress_")" -ge 1 ]'
  ip=$(ctrl_ip)
  out=""
  code=$(kcn exec "$SCRAPER" -- curl -sk -m 5 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" "https://$ip:8080/metrics"); [ "$code" = 200 ] || out+="authorized token: $code; "
  body=$(sec_body); grep -q '^srv6nat_egress_' <<<"$body" || out+="no srv6nat_egress_ series; "
  code=$(kcn exec "$SCRAPER" -- curl -sk -m 5 -o /dev/null -w '%{http_code}' "https://$ip:8080/metrics"); [ "$code" = 401 ] || out+="no token: $code; "
  code=$(kcn exec "$SCRAPER" -- curl -sk -m 5 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(kc -n "$NS" create token default)" "https://$ip:8080/metrics"); [ "$code" = 403 ] || out+="unauthorized token: $code; "
  kcn exec "$SCRAPER" -- curl -sf -m 5 "http://$ip:8080/metrics" >/dev/null 2>&1 && out+="plain HTTP still answers; "
  mrec "--metrics-secure: HTTPS answers 200 to an authorized token, 401 without, 403 to an unauthorized one; no plain HTTP" "${out:-ok}" "$([ -z "$out" ]; echo $?)"
  # back to plain HTTP
  idx=$(kc -n "$SYS_NS" get deploy srv6-nat-controller -o json | jq '.spec.template.spec.containers[0].args|index("--metrics-secure")')
  kc -n "$SYS_NS" patch deploy srv6-nat-controller --type json -p "[{\"op\":\"remove\",\"path\":\"/spec/template/spec/containers/0/args/$idx\"}]" >/dev/null
  kc -n "$SYS_NS" rollout status deploy/srv6-nat-controller --timeout=180s >/dev/null
  wait_until 90 '[ "$(msum controller srv6nat_egress_valid "egress=$EGRESS")" = 1 ]'
  mrec "controller back on plain HTTP and reconciling" "valid=$(msum controller srv6nat_egress_valid "egress=$EGRESS")" "$([ "$(msum controller srv6nat_egress_valid "egress=$EGRESS")" = 1 ]; echo $?)"
  kc delete clusterrole,clusterrolebinding srv6-nat-metrics-auth srv6-nat-metrics-reader --ignore-not-found >/dev/null
}

phase_metrics() {
  log "group $MG: Prometheus monitoring"
  local prom_ok=1
  prom_up || prom_ok=0
  [ "$prom_ok" = 1 ] || mrec "Prometheus pod started" "see the log above" 1
  phase_metrics_scrape
  phase_metrics_state
  phase_metrics_controller
  phase_metrics_load
  phase_metrics_egress_lifecycle
  phase_metrics_rules
  if [ "$prom_ok" = 1 ]; then phase_metrics_prom; fi
  if [ "$prom_ok" = 1 ]; then phase_metrics_secure; fi
  prom_down
}
