# shellcheck shell=bash
# CNI installation for hack/e2e/run.sh. Sourced, not executed.
#
#   CNI=kindnet                       kind's default CNI (+ kube-proxy, iptables mode)
#   CNI=calico                        Calico (tigera-operator), iptables dataplane, kube-proxy,
#                                     dual-stack pools (VXLANCrossSubnet) with natOutgoing
#   CNI=calico CALICO_MODE=bpf        as above, but Calico's eBPF dataplane (linuxDataplane: BPF),
#                                     no kube-proxy, kubernetes-services-endpoint ConfigMap ->
#                                     control-plane node:6443 (see docs/calico-ebpf.md)
#   CALICO_FELIX='{"bpfX": ...}'      JSON merged into FelixConfiguration default after install
#   CALICO_NAT_OUTGOING=Enabled|Disabled  natOutgoing of both pools (default Enabled)
#   CALICO_SNAT_MARK=0               (bpf) do NOT start the agents with --snat-mark=0x03000000
#                                     (Calico's "pre-approved" mark on berth-SNATed packets;
#                                     without it replies to pods on the gateway node are
#                                     lost, docs/calico-ebpf.md)
#   CNI=cilium CILIUM_MODE=kubeproxy  Cilium, kube-proxy kept (kubeProxyReplacement=false),
#                                     default tunnel routing, iptables masquerade v4+v6
#   CNI=cilium CILIUM_MODE=kpr        Cilium kube-proxy replacement (no kube-proxy), BPF
#                                     masquerade, default (eBPF) host routing  -> needs the agent
#                                     flag --bpf-divert=on (BPF_DIVERT=1), see docs/cilium-ebpf.md
#   CNI=cilium CILIUM_MODE=kpr-legacy as kpr, plus bpf.hostLegacyRouting=true (supported)
#   CILIUM_EXTRA="--set a=b ..."      extra arguments for `cilium install` (e.g.
#                                     "--set sctp.enabled=false" to see Cilium's default SCTP drop)
# All Cilium modes set sctp.enabled=true: by default Cilium drops SCTP from pods
# ("CT: Unknown L4 protocol"), with or without berth.
#
# Versions are pinned; override with CALICO_VERSION / CILIUM_VERSION.

CALICO_VERSION=${CALICO_VERSION:-v3.33.0}
CILIUM_VERSION=${CILIUM_VERSION:-1.20.4}
CILIUM_MODE=${CILIUM_MODE:-kubeproxy}
[ "$CNI" = cilium ] || CILIUM_MODE=
CALICO_MODE=${CALICO_MODE:-iptables}
[ "$CNI" = calico ] || CALICO_MODE=
CALICO_NAT_OUTGOING=${CALICO_NAT_OUTGOING:-Enabled}

# How the berth CNI chain plugin is installed (docs/cni-chaining.md):
#   auto   the agent appends it to the active conflist (kindnet, Calico operator)
#   native the CNI's own configuration lists it (Cilium: cni.configMap; Cilium
#          rewrites any foreign edit of its conflist within ~1 s, so auto
#          cannot work there)
if [ "$CNI" = cilium ]; then CHAIN=${CHAIN:-native}; else CHAIN=${CHAIN:-auto}; fi
CILIUM_CNI_CM=berth-cni-chain
# Cilium's conflist (as Cilium 1.20 writes it by default) with or without berth
cilium_cni_conf() { # with|without
  local extra=""
  [ "$1" = with ] && extra=',{"type":"berth","socket":"/run/berth/cni.sock","timeout":"10s","failurePolicy":"Fail"}'
  printf '{"cniVersion":"1.0.0","name":"cilium","plugins":[{"type":"cilium-cni","enable-debug":false,"log-file":"/var/run/cilium/cilium-cni.log"}%s]}' "$extra"
}
# native chaining, after the agents are up: Cilium's conflist gets the entry
cni_native_enable() {
  [ "$CHAIN" = native ] || return 0
  local n
  cilium_cni_cm_apply with
  kc -n kube-system rollout restart ds/cilium >/dev/null && kc -n kube-system rollout status ds/cilium --timeout=300s >/dev/null || die "cilium restart failed"
  for n in $(kc get nodes -o name); do
    n=${n#node/}
    wait_until 120 'chain_entry_ok "$n"' || die "native chaining: $n's conflist has no berth entry"
  done
}
cilium_cni_cm_apply() { # with|without
  kc -n kube-system create configmap "$CILIUM_CNI_CM" --from-literal=cni-config="$(cilium_cni_conf "$1")" --dry-run=client -o yaml | kc apply -f - >/dev/null
}

# KUBE_PROXY_MODE=iptables|nftables|ipvs: kube-proxy's mode (default: kind's,
# iptables); not with Cilium kube-proxy replacement
KUBE_PROXY_MODE=${KUBE_PROXY_MODE:-}

# kind cluster networking stanza additions for the CNI
kind_networking_extra() {
  [ -n "$KUBE_PROXY_MODE" ] && echo "  kubeProxyMode: $KUBE_PROXY_MODE"
  case "$CNI" in
    kindnet) echo "  disableDefaultCNI: false" ;;
    calico)
      echo "  disableDefaultCNI: true"
      [ "$CALICO_MODE" = bpf ] && echo "  kubeProxyMode: none" ;;
    cilium)
      echo "  disableDefaultCNI: true"
      case "$CILIUM_MODE" in kpr*) echo "  kubeProxyMode: none" ;; esac ;;
    *) die "unknown CNI=$CNI (kindnet|calico|cilium)" ;;
  esac
}

install_cni() {
  case "$CNI" in
    kindnet) ;;
    calico) install_calico ;;
    cilium) install_cilium ;;
  esac
}

cni_describe() {
  case "$CNI" in
    kindnet) echo "kindnet ($(kc -n kube-system get ds kindnet -o jsonpath='{.spec.template.spec.containers[0].image}'))" ;;
    calico) echo "calico $CALICO_VERSION ($(kc get installation default -o jsonpath='{.status.calicoVersion}' 2>/dev/null)), dataplane $(kc get installation default -o jsonpath='{.spec.calicoNetwork.linuxDataplane}' 2>/dev/null), natOutgoing $CALICO_NAT_OUTGOING, felix $(kc get felixconfigurations.crd.projectcalico.org default -o json 2>/dev/null | jq -c '.spec | with_entries(select(.key|test("^bpf")))')" ;;
    cilium) echo "cilium $CILIUM_VERSION mode=$CILIUM_MODE ($(kc -n kube-system get cm cilium-config -o json | jq -r '.data | "kube-proxy-replacement=\(.["kube-proxy-replacement"]) enable-bpf-masquerade=\(.["enable-bpf-masquerade"]) enable-host-legacy-routing=\(.["enable-host-legacy-routing"] // "unset") routing-mode=\(.["routing-mode"]) ipam=\(.ipam)"'))" ;;
  esac
}

cilium_pod() { kc -n kube-system get pod -l k8s-app=cilium --field-selector spec.nodeName="$1" -o jsonpath='{.items[0].metadata.name}'; }

# ------------------------------------------------------------- calico ----
install_calico() {
  local base="https://raw.githubusercontent.com/projectcalico/calico/$CALICO_VERSION/manifests"
  discover_cidrs
  local v4 v6 c
  for c in $POD_CIDRS; do if [[ $c == *:* ]]; then v6=$c; else v4=$c; fi; done
  local dp
  case "$CALICO_MODE" in iptables) dp=Iptables ;; bpf) dp=BPF ;; *) die "unknown CALICO_MODE=$CALICO_MODE (iptables|bpf)" ;; esac
  log "installing Calico $CALICO_VERSION (tigera-operator), pools $v4 $v6, natOutgoing $CALICO_NAT_OUTGOING, dataplane $dp"
  kc apply --server-side -f "$base/operator-crds.yaml" >/dev/null || die "calico CRDs"
  kc apply --server-side -f "$base/tigera-operator.yaml" >/dev/null || die "tigera-operator"
  kc wait --for=condition=Established crd/installations.operator.tigera.io --timeout=60s >/dev/null
  if [ "$CALICO_MODE" = bpf ]; then
    # eBPF dataplane, manual path of "Enable the eBPF dataplane": Calico talks
    # to the API server directly (no kube-proxy, so no ClusterIP before Calico
    # runs). kind: the control-plane node's address, port 6443.
    local api
    api=$(d inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CLUSTER-control-plane")
    [ -n "$api" ] || die "control-plane address not found"
    kc -n tigera-operator create configmap kubernetes-services-endpoint \
      --from-literal=KUBERNETES_SERVICE_HOST="$api" --from-literal=KUBERNETES_SERVICE_PORT=6443 \
      --dry-run=client -o yaml | kc apply -f - >/dev/null || die "kubernetes-services-endpoint"
  fi
  # Only the Installation: no APIServer, Goldmane or Whisker (memory).
  kc apply -f - >/dev/null <<EOF || die "calico Installation"
apiVersion: operator.tigera.io/v1
kind: Installation
metadata:
  name: default
spec:
  calicoNetwork:
    linuxDataplane: $dp
    nodeAddressAutodetectionV4: {kubernetes: NodeInternalIP}
    nodeAddressAutodetectionV6: {kubernetes: NodeInternalIP}
    ipPools:
    - {name: default-ipv4-ippool, cidr: $v4, blockSize: 26, encapsulation: VXLANCrossSubnet, natOutgoing: $CALICO_NAT_OUTGOING, nodeSelector: all()}
    - {name: default-ipv6-ippool, cidr: $v6, blockSize: 122, encapsulation: VXLANCrossSubnet, natOutgoing: $CALICO_NAT_OUTGOING, nodeSelector: all()}
EOF
  wait_until 600 '[ "$(kc get tigerastatus calico -o jsonpath="{.status.conditions[?(@.type==\"Available\")].status}")" = True ]' ||
    die "calico not available: $(kc get tigerastatus 2>&1 | tail -3)"
  kc -n calico-system rollout status ds/calico-node --timeout=300s >/dev/null || die "calico-node not ready"
  calico_felix_apply
}
# CALICO_FELIX: JSON object merged into FelixConfiguration "default" (created by
# the operator), e.g. '{"bpfHostConntrackBypass":false}'
calico_felix_apply() {
  [ -n "${CALICO_FELIX:-}" ] || return 0
  wait_until 120 'kc get felixconfigurations.crd.projectcalico.org default' || die "no FelixConfiguration default"
  log "FelixConfiguration default += $CALICO_FELIX"
  kc patch felixconfigurations.crd.projectcalico.org default --type merge -p "{\"spec\":$CALICO_FELIX}" >/dev/null || die "felix patch"
  sleep 10
  kc -n calico-system rollout status ds/calico-node --timeout=300s >/dev/null || die "calico-node not ready"
}

# ------------------------------------------------------------- cilium ----
install_cilium() {
  command -v cilium >/dev/null || die "cilium CLI not found (install it into ~/.local/bin)"
  local args=(
    --version "$CILIUM_VERSION"
    --set ipam.mode=kubernetes
    --set ipv4.enabled=true --set ipv6.enabled=true
    --set enableIPv4Masquerade=true --set enableIPv6Masquerade=true
    --set hubble.enabled=false --set hubble.relay.enabled=false --set hubble.ui.enabled=false
    --set envoy.enabled=false
    --set operator.replicas=1
    --set sctp.enabled=true
    --set image.pullPolicy=IfNotPresent
  )
  if [ "$CHAIN" = native ]; then
    # Cilium writes the conflist from this ConfigMap itself and keeps it. It
    # starts WITHOUT the berth entry: the entry is added only after the
    # berth agents run and have installed the plugin binary
    # (cni_native_enable), otherwise every pod start fails until then (seen:
    # Cilium endpoint regeneration errors, `cilium status --wait` timing out).
    cilium_cni_cm_apply without
    args+=(--set cni.configMap="$CILIUM_CNI_CM")
  fi
  case "$CILIUM_MODE" in
    kubeproxy) args+=(--set kubeProxyReplacement=false --set bpf.masquerade=false) ;;
    kpr|kpr-legacy)
      args+=(--set kubeProxyReplacement=true --set bpf.masquerade=true
             --set k8sServiceHost="$CLUSTER-control-plane" --set k8sServicePort=6443)
      [ "$CILIUM_MODE" = kpr-legacy ] && args+=(--set bpf.hostLegacyRouting=true) ;;
    *) die "unknown CILIUM_MODE=$CILIUM_MODE (kubeproxy|kpr|kpr-legacy)" ;;
  esac
  # shellcheck disable=SC2206
  args+=(${CILIUM_EXTRA:-})
  log "installing Cilium $CILIUM_VERSION ($CILIUM_MODE): ${args[*]}"
  KUBECONFIG=$KCFG cilium install "${args[@]}" >/dev/null || die "cilium install failed"
  KUBECONFIG=$KCFG cilium status --wait --wait-duration 10m >/dev/null || die "cilium not ready: $(KUBECONFIG=$KCFG cilium status 2>&1 | tail -20)"
}
