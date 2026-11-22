# Monitoring

The agents (one per node) and the controller export Prometheus metrics. This
page lists them, shows how to scrape them, the alert rules and a few queries.

- [Scraping](#scraping)
- [Metric reference](#metric-reference)
- [Alerts](#alerts)
- [Useful queries](#useful-queries)
- [Notes](#notes)

## Scraping

| Component | Endpoint | Default bind | Notes |
|---|---|---|---|
| agent (DaemonSet, host network) | `http://<node InternalIP>:9811/metrics` | `$(HOST_IP):9811` (downward API `status.hostIP`) | plain HTTP, one target per node |
| controller (Deployment) | `http://<pod IP>:8080/metrics` | `:8080` | only the elected replica exports the allocation series |

Everything is in `config/` and part of the default kustomization except the
objects that need the prometheus-operator CRDs:

- `prometheus.io/scrape|port|path` annotations on the agent and controller pod
  templates and on the two Services, for annotation based discovery.
- Headless Services `berth-agent-metrics` and `berth-controller-metrics`
  (`config/metrics-services.yaml`) for endpoints based discovery. Because the
  agent is in the host network its endpoints are the nodes' addresses.
- `config/prometheus/` (not in `config/kustomization.yaml`, the CRDs may be
  absent): `servicemonitor.yaml` or `podmonitor.yaml` (use one of them),
  `prometheusrule.yaml`, `rbac-secure-metrics.yaml` (secure mode only).
  `kubectl apply -k config/prometheus` creates the ServiceMonitor and the
  PrometheusRule. Both monitors add `node` and `component` labels, which the
  example queries below use.

A plain Prometheus configuration that finds every target through the
annotations (this is what the e2e group `metrics` runs):

```yaml
scrape_configs:
  - job_name: berth
    kubernetes_sd_configs:
      - role: pod
        namespaces: {names: [berth-system]}
    relabel_configs:
      - {source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_scrape], regex: "true", action: keep}
      - {source_labels: [__meta_kubernetes_pod_container_port_name], regex: metrics, action: keep}
      - {source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_path], regex: (.+), target_label: __metrics_path__}
      - source_labels: [__address__, __meta_kubernetes_pod_annotation_prometheus_io_port]
        regex: '(.+?)(?::\d+)?;(\d+)'
        replacement: '$1:$2'
        target_label: __address__
      - {source_labels: [__meta_kubernetes_pod_node_name], target_label: node}
      - {source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name], target_label: component}
```

### Why the agent binds the node address

The agent used to listen on `127.0.0.1:9811`, which Prometheus cannot reach
(the pod is in the host network, so the loopback address is the node's). The
manifest now passes `--metrics-bind-address=$(HOST_IP):9811` with `HOST_IP`
from `status.hostIP`:

- **Reachable** from any pod or host that can reach the node, which is what
  Prometheus needs; no hostPort, Service or proxy is involved.
- **Not on all interfaces**: it listens on the node's primary address only,
  not on `0.0.0.0`, loopback-only addresses or every NIC of a multi-homed node.
- **Plain HTTP** because the content is not sensitive: egress names, port
  numbers and counts, node-level states. There are no pod addresses, no
  destinations and no secrets. Metrics are read-only and the endpoint has no
  other handlers (`/debug/pprof` is not served).
- **Still unauthenticated**: anyone who can reach `<node IP>:9811` can read
  them. Restrict the port like the kubelet's: security group or host firewall
  to the Prometheus nodes, or a NetworkPolicy/CiliumClusterwideNetworkPolicy for
  the host (host-network pods are not covered by plain Kubernetes
  NetworkPolicy). The port is configurable: change `9811` in
  `--metrics-bind-address`, in the `prometheus.io/port` annotations, in the
  container port and in `config/metrics-services.yaml` together.
- On an **IPv6-primary** node `status.hostIP` is an IPv6 address: use
  `--metrics-bind-address=[$(HOST_IP)]:9811`.
- The binary's own default is `127.0.0.1:9811` (never exposed by accident);
  `0` disables the endpoint.

### Secure alternative: HTTPS with authentication

`--metrics-secure` (agent and controller) serves the same metrics over HTTPS
with a self-signed certificate and requires a bearer token: controller-runtime's
`WithAuthenticationAndAuthorization` filter validates it with a TokenReview and
authorizes `GET /metrics` with a SubjectAccessReview. Unauthenticated requests
get 401, authenticated but unauthorized ones 403, and plain HTTP is not served
on that port.

1. Add `--metrics-secure` to the agent and/or controller args.
2. Apply `config/prometheus/rbac-secure-metrics.yaml` (after pointing the last
   subject at your Prometheus service account): the agent and controller
   service accounts need `tokenreviews` and `subjectaccessreviews` `create`,
   and Prometheus needs `get` on the non-resource URL `/metrics`.
3. Scrape with `scheme: https`, `bearerTokenFile:
   /var/run/secrets/kubernetes.io/serviceaccount/token` and a `tlsConfig` with
   `insecureSkipVerify: true`: the certificate is generated in memory at start
   (there is no flag for your own certificate), so it cannot be verified; the
   token is what protects the endpoint. The commented lines in
   `config/prometheus/servicemonitor.yaml` show the settings; use the monitors
   rather than annotation discovery for secure mode.

The e2e group `metrics` verifies the controller side: 200 with an authorized
token, 401 without a token, 403 with an unauthorized one, and no plain HTTP on
the port. The agent uses the same code path (`metricsOptions` in
`cmd/berth/main.go`) but is not covered by e2e.

## Metric reference

Prefix `berth_`. `family` is `IPv4` or `IPv6`; `egress` is the EgressNAT
name. Agent series carry no `node` label: the node is the scrape target (the
monitors add a `node` label). `block` is the first port of a PortBlock, at most
a handful of series per node and family.

Gauge families are rebuilt on every sync from what the agent decided, so the
series of a deleted EgressNAT, a removed family or a released block disappear
at the next sync. The counters of an egress (or family) are deleted with it
and its counters start at 0 if it is created again. Counters are created at 0
together with the first sight of an egress and family, so `increase()` sees the
first event.

### Agent: blocks and ports

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `berth_node_blocks` | gauge | egress, family, state | PortBlocks owned by this node, `state` is `active` (used for new connections) or `draining` (only replies accepted). Always exported (0) for every valid egress and family. |
| `berth_node_block_capacity_ports` | gauge | egress, family, block | Ports of one owned block, active and draining. |
| `berth_node_block_ports_in_use` | gauge | egress, family, block | Live NAT mappings (conntrack entries with the reply to the egress IP and a port in the block) of one owned block. Absent while the usage sample fails. |
| `berth_node_port_capacity` | gauge | egress, family | Ports of the **active** blocks: `blockSize x active blocks`. |
| `berth_node_ports_in_use` | gauge | egress, family | Live mappings in the active blocks (what the grow decision looks at). Absent while the usage sample fails. |
| `berth_node_port_utilization_ratio` | gauge | egress, family | `ports_in_use / port_capacity`. Absent without an active block or while the usage sample fails. |
| `berth_node_grow_threshold_ratio` | gauge | - | `--grow-threshold`: another block is obtained when the ratio reaches it. |
| `berth_node_shrink_threshold_ratio` | gauge | - | `--shrink-threshold`: a block is drained when the others would stay below it. |
| `berth_node_selected_pods` | gauge | egress, family | Pods on this node the egress selects that need a block of this family (an address of the family, or no address yet). |
| `berth_block_claims_total` | counter | egress, family, result | Claim attempts: `claimed`, `collision` (a candidate was taken by another node, the next one is tried), `exhausted` (no free block left in the range), `error` (API error). |
| `berth_block_releases_total` | counter | egress, family | Blocks this node released after draining. |
| `berth_block_drains_total` | counter | egress, family | Times a block started to drain. |
| `berth_block_undrains_total` | counter | egress, family | Draining blocks made active again instead of claiming a new one. |

The per-block `in_use` series sum to `ports_in_use` over the active blocks; a
draining block's series are there too, so the sum over all of a family's block
series can be larger than `ports_in_use`.

### Agent: sampling and dataplane

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `berth_conntrack_usage_errors_total` | counter | egress, family | Failed conntrack usage samples (while failing, nothing is drained or released and only the first block is claimed). |
| `berth_conntrack_usage_last_success_timestamp_seconds` | gauge | egress, family | Unix time of the last successful usage sample. Absent while the node owns no block of the egress and family. |
| `berth_dataplane_apply_duration_seconds` | histogram | - | Duration of a dataplane apply (nftables, routes, rules, devices), successful or not. |
| `berth_dataplane_apply_errors_total` | counter | - | Failed applies. |
| `berth_dataplane_apply_last_success_timestamp_seconds` | gauge | - | Unix time of the last successful apply; at least every `--resync-period` (60 s). |

### Agent: gateway

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `berth_node_is_gateway` | gauge | egress | 1 when this node steers return traffic of the egress: it holds the gateway lease (announce mode Builtin), or it matches `gatewayNodeSelector` and at least one egress IP is assigned to the Service (announce mode Service, also during `--steer-grace` after it stopped). Exported for every valid egress. |
| `berth_gateway_transitions_total` | counter | egress, event | Times this node `acquired` or `lost` the role; only on nodes that match `gatewayNodeSelector`. The first acquisition after an agent start counts. |
| `berth_gateway_lease_renew_failures_total` | counter | egress | Lease acquire/renew attempts that failed with an API error (lost races are not failures). |
| `berth_gateway_remote_blocks` | gauge | egress, family | Blocks of other nodes this node steers return traffic for (0 unless gateway). |
| `berth_gateway_remote_nodes` | gauge | egress, family | Distinct other nodes it steers to (0 unless gateway). |
| `berth_steering_packets_total` | counter | egress, family, result | Announce mode Service only ([announcement.md](announcement.md)): packets to the egress IP this node `received`, handed to its own conntrack because the port is in one of its blocks (`local`), or `dropped` (no block matches: a port outside every block, an unsteerable protocol, an unsolicited connection to an own block). Steered to another node = `received - local - dropped`. Comparing `received` across nodes shows how the load-balancer implementation spreads return traffic (one node in layer 2, several with BGP ECMP). From the nft counters `rx_v4_<egress>`, `local_v4_<egress>`, `unsteered_v4_<egress>` (and `_v6_`). |

### Agent: leak protection and CNI (unchanged names)

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `berth_guard_packets_total` | counter | egress, family, action | Packets of selected pods the leak guard dropped or queued (`drop`, `hold`), from the nft counters. |
| `berth_hold_packets_total` | counter | egress, family, result | Held packets by outcome: `released`, `passed`, `dropped`, `timeout`, `overflow`. |
| `berth_hold_release_seconds` | histogram | - | Time a held packet waited until it was released. |
| `berth_cni_requests_total` | counter | command, result | CNI requests handled by the agent. `result` is `ok`, `error` or (new) `timeout`: the agent answered 503 because the dataplane did not cover the pod in time. |
| `berth_cni_add_seconds` | histogram | - | Time a CNI ADD of a selected pod waited for the dataplane. |
| `berth_conntrack_flushes_total` | counter | reason | conntrack entries deleted for pod addresses (`leaked`: left un-NATed before the pod's rules existed, `deleted`: NATed flows of a removed pod, `stale`: NATed flows whose destination or pod the egress no longer covers). |
| `berth_cni_chain_reasserts_total` | counter | - | Re-asserts of the berth entry in the CNI conflist. |
| `berth_cni_chain_gap_seconds` | histogram | - | Time between a rewrite of the conflist and the re-assert. |

No existing metric was renamed. The only change to an existing one is the new
`timeout` value of `berth_cni_requests_total{result}` (before: `error`). The
series of `berth_guard_packets_total` and `berth_hold_packets_total` of a
deleted egress or family are now removed as well.

### Agent: BPF divert (`--bpf-divert=on` only)

Exported only by agents started with `--bpf-divert=on`
([cilium-ebpf.md](cilium-ebpf.md)). The packet counters are the BPF
program's per-CPU counters (summed over CPUs). The counter map is pinned, so
the counters survive agent restarts and upgrades; they reset only when the
pins are removed (`berth cleanup`).

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `berth_divert_diverted_packets_total` | counter | family | Packets of selected pods to destinations their egresses translate (or guard with `onUnavailable: Drop/Hold`) that the program sent through the host stack. |
| `berth_divert_returned_packets_total` | counter | - | Diverted packets that came back from the host stack and were handed to the next program in the chain (normally with the egress IP as source). |
| `berth_divert_leak_drops_total` | counter | - | Diverted packets that came back from the host stack still with a selected pod's source address, for a destination whose egress has `onUnavailable: Drop` or `Hold`: netfilter did not translate them, and the program dropped them instead of letting the CNI masquerade them. Should stay 0. |
| `berth_divert_no_helper_drops_total` | counter | - | Packets for such destinations dropped because they could not be diverted (the helper device `berth-div` was missing). |
| `berth_divert_not_translated_packets_total` | counter | - | Packets of selected pods to destinations their egresses do not translate (excluded, bypassed, not listed): left on the CNI's path. |
| `berth_divert_reattachments_total` | counter | device, reason | Times the agent attached the program again in a device's tcx egress chain: `not_ahead` (a CNI program, `--bpf-divert-ahead-of`, had been attached in front of it), `device_changed` (the device was re-created), `link_lost` (the pinned link was unusable). The first attachment on a device is not counted. |

### Controller (cluster-wide)

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `berth_egress_blocks_allocated` | gauge | egress, family | PortBlocks that exist for the egress and family (all nodes, active and draining). Equals `status.blocks`. |
| `berth_egress_blocks_total` | gauge | egress, family | Capacity of the port range in blocks. |
| `berth_egress_allocation_ratio` | gauge | egress, family | `allocated / total`. |
| `berth_egress_nodes_with_blocks` | gauge | egress, family | Distinct nodes holding at least one block. |
| `berth_egress_valid` | gauge | egress | 1 when the spec is valid (condition `Valid`), 0 when it is rejected (an invalid egress has no block series). |
| `berth_egress_gateway_elected` | gauge | egress | 1 when `status.gatewayNode` names an existing node (always 0 in announce mode Service, which elects no gateway). |
| `berth_egress_destination_overlap` | gauge | egress | 1 when another EgressNAT lists an identical destination prefix. |
| `berth_egress_announce_mode` | gauge | egress, mode | 1 for the announce mode of the egress (`Builtin` or `Service`); one series per egress. |
| `berth_egress_steering_nodes` | gauge | egress | Length of `status.steeringNodes`: 1 with an elected gateway (Builtin), the ready endpoints of the Service while an egress IP is assigned (Service). |
| `berth_egress_lb_ip_assigned` | gauge | egress, family | Announce mode Service only: 1 when the load-balancer implementation reported the egress IP of the family in the Service's `status.loadBalancer.ingress` (condition `LoadBalancerAssigned`). Return traffic of an unassigned family is not steered. |
| `berth_controller_portblock_gc_total` | counter | reason | PortBlocks the controller deleted as a safety net: `egress_deleted`, `node_deleted`, `egress_ip_mismatch`, `invalid_block`, `overlap`. Anything but `egress_deleted`/`node_deleted` points at a bug or a manual edit. |

## Alerts

`config/prometheus/prometheusrule.yaml` contains these rules as a
`PrometheusRule`; this is the same text as a plain rule file (`promtool check
rules` and `promtool test rules` with `config/prometheus/rules_test.yaml` run on it in
the e2e group `metrics`, which also checks that this block and the PrometheusRule
do not drift apart).

```yaml
groups:
  - name: berth.allocation
    rules:
      - alert: BerthEgressRangeNearlyExhausted
        expr: max by (egress, family) (berth_egress_allocation_ratio) > 0.9
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "Port range of egress {{ $labels.egress }} ({{ $labels.family }}) is {{ $value | humanizePercentage }} allocated"
          description: "Nodes will fail to claim blocks soon. Widen spec.portRange, shrink spec.blockSize or add an egress IP."
      - alert: BerthNodeUtilizationHighNoGrowth
        expr: |
          (
            berth_node_port_utilization_ratio
              >= on (instance) group_left () berth_node_grow_threshold_ratio
          )
          and on (instance, egress, family)
          (
            sum by (instance, egress, family) (increase(berth_block_claims_total{result="claimed"}[10m]))
            + sum by (instance, egress, family) (increase(berth_block_undrains_total[10m]))
            == 0
          )
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.instance }}: {{ $labels.egress }} ({{ $labels.family }}) is above the grow threshold but got no further block"
          description: "Utilization is {{ $value | humanizePercentage }}. Look at berth_block_claims_total{result=~\"exhausted|error|collision\"}: the range may be exhausted."
      - alert: BerthSelectedPodsWithoutBlock
        expr: |
          berth_node_selected_pods > 0
          and on (instance, egress, family)
          berth_node_blocks{state="active"} == 0
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "{{ $labels.instance }}: pods selected by {{ $labels.egress }} ({{ $labels.family }}) but no active port block"
          description: "Their traffic follows the egress' onUnavailable policy (Drop, Hold or Allow without NAT)."
  - name: berth.leak-protection
    rules:
      - alert: BerthLeakGuardDropping
        expr: sum by (instance, egress, family) (increase(berth_guard_packets_total{action="drop"}[10m])) > 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.instance }}: leak guard drops packets of {{ $labels.egress }} ({{ $labels.family }})"
          description: "Packets of selected pods were dropped instead of leaving un-NATed (no active block, or flows that cannot be SNATed)."
      - alert: BerthHoldTimeouts
        expr: sum by (instance, egress, family) (increase(berth_hold_packets_total{result=~"timeout|overflow"}[10m])) > 0
        for: 1m
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.instance }}: held packets of {{ $labels.egress }} ({{ $labels.family }}) were dropped (timeout or queue overflow)"
          description: "No block arrived within --hold-timeout, or more than --hold-max packets waited."
      - alert: BerthDivertLeakDrops
        expr: sum by (instance) (increase(berth_divert_leak_drops_total[10m])) > 0
        labels:
          severity: critical
        annotations:
          summary: "{{ $labels.instance }}: the BPF divert dropped packets that came back from the host stack without SNAT"
          description: "Selected pods' packets to fail-closed destinations were diverted into netfilter but not translated (no SNAT rule matched). They were dropped instead of leaving with the pod or node address; look at the nft table and the agent log."
      - alert: BerthDivertReattached
        expr: sum by (instance, device) (increase(berth_divert_reattachments_total[30m])) > 0
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.instance }}: the BPF divert program had to be attached again on {{ $labels.device }}"
          description: "Another program got in front of it in the tcx egress chain, or the device or link was replaced. Until the agent's next resync, selected pods' traffic on that device took the CNI's path (with the CNI's masquerade)."
  - name: berth.agent
    rules:
      - alert: BerthUsageSamplingFailing
        expr: sum by (instance, egress, family) (increase(berth_conntrack_usage_errors_total[10m])) >= 3
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.instance }}: conntrack usage cannot be sampled for {{ $labels.egress }} ({{ $labels.family }})"
          description: "Blocks are neither grown beyond the first one nor drained or released while this lasts."
      - alert: BerthUsageSampleStale
        expr: time() - berth_conntrack_usage_last_success_timestamp_seconds > 300
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.instance }}: no successful usage sample of {{ $labels.egress }} ({{ $labels.family }}) for {{ $value | humanizeDuration }}"
      - alert: BerthDataplaneApplyFailing
        expr: increase(berth_dataplane_apply_errors_total[10m]) >= 3
        labels:
          severity: critical
        annotations:
          summary: "{{ $labels.instance }}: the dataplane cannot be applied"
          description: "nftables/route programming fails; new blocks, pods and gateway changes are not in effect on this node."
      - alert: BerthDataplaneApplyStale
        expr: time() - berth_dataplane_apply_last_success_timestamp_seconds > 300
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "{{ $labels.instance }}: no successful dataplane apply for {{ $value | humanizeDuration }}"
          description: "The agent applies at least every --resync-period (60s by default); it is down, stuck or failing."
  - name: berth.gateway
    rules:
      - alert: BerthNoGatewayElected
        expr: |
          max by (egress) (berth_egress_gateway_elected) == 0
          or
          sum by (egress) (berth_node_is_gateway) == 0
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "Egress {{ $labels.egress }} has no gateway"
          description: "Return traffic of the egress IPs is not steered to the owning nodes: connections break. Check gatewayNodeSelector and the node labels."
      - alert: BerthMultipleGateways
        expr: sum by (egress) (berth_node_is_gateway) > 1
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "Egress {{ $labels.egress }} has {{ $value }} gateways"
      - alert: BerthGatewayFlapping
        expr: sum by (egress) (increase(berth_gateway_transitions_total{event="acquired"}[30m])) > 3
        labels:
          severity: warning
        annotations:
          summary: "The gateway of egress {{ $labels.egress }} changed hands {{ $value | printf \"%.0f\" }} times in 30 minutes"
          description: "Every change interrupts established flows that cross the gateway. Check berth_gateway_lease_renew_failures_total and the API server latency."
      - alert: BerthGatewayLeaseRenewFailing
        expr: sum by (instance, egress) (increase(berth_gateway_lease_renew_failures_total[10m])) >= 3
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.instance }}: gateway lease of {{ $labels.egress }} cannot be renewed"
  - name: berth.cni
    rules:
      - alert: BerthCNIAddFailing
        expr: sum by (instance) (increase(berth_cni_requests_total{command="ADD",result="error"}[10m])) > 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "{{ $labels.instance }}: CNI ADD requests fail"
          description: "With failurePolicy Fail the pods of selected egresses do not start."
      - alert: BerthCNIAddTimeouts
        expr: sum by (instance) (increase(berth_cni_requests_total{command="ADD",result="timeout"}[10m])) > 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "{{ $labels.instance }}: CNI ADD requests time out waiting for the dataplane"
          description: "The agent did not apply the dataplane for a new pod within the plugin timeout."
```

| Alert | Fires when | What to do |
|---|---|---|
| `BerthEgressRangeNearlyExhausted` | more than 90 % of the blocks of an egress and family are allocated (cluster-wide) for 10 min | widen `portRange`, lower `blockSize` or add an egress IP |
| `BerthNodeUtilizationHighNoGrowth` | a node's utilization is at or above the grow threshold for 10 min and it neither claimed a block nor revived a draining one in the last 10 min | `block_claims_total{result="exhausted"}` (range exhausted) or `error` (API) tell why |
| `BerthSelectedPodsWithoutBlock` | pods selected by an egress run on a node that has no active block of the family for 2 min | their traffic follows `onUnavailable`; check the claims and the API server |
| `BerthLeakGuardDropping` | the leak guard dropped packets in the last 10 min | expected briefly after pod starts with `Drop` and no chain plugin; persistent drops mean no block or flows that cannot be SNATed |
| `BerthHoldTimeouts` | held packets timed out or overflowed in the last 10 min | no block arrived within `--hold-timeout`; see `PortsExhausted` events |
| `BerthDivertLeakDrops` | the BPF divert dropped packets that came back from the host stack untranslated (last 10 min) | no SNAT rule matched a diverted packet: compare `nft list table inet berth` with the pod and destination, and check the agent log; the packets were dropped, not leaked |
| `BerthDivertReattached` | the agent had to attach the divert program again in the last 30 min | a CNI program was attached in front of it in the device's tcx egress chain, or the device was re-created; until the re-attach (at most one `--resync-period`), selected pods' traffic on that device was masqueraded by the CNI |
| `BerthUsageSamplingFailing` | 3 or more failed conntrack samples in 10 min | the ctnetlink dump fails on the node (agent log, `V(1)` "dataplane usage unavailable"; e.g. missing `CAP_NET_ADMIN` or `nf_conntrack_netlink`): blocks do not grow, drain or release |
| `BerthUsageSampleStale` | no successful usage sample for 5 min while the node owns blocks | as above, or the agent is stuck |
| `BerthDataplaneApplyFailing` | 3 or more failed applies in 10 min | agent logs; nothing new takes effect on the node |
| `BerthDataplaneApplyStale` | no successful apply for 5 min | the agent is down, stuck or failing (it applies at least every `--resync-period`) |
| `BerthNoGatewayElected` | an egress has no gateway for 5 min (controller view or no agent reports the role) | `gatewayNodeSelector` vs node labels; lease RBAC |
| `BerthMultipleGateways` | more than one node reports the role for 2 min | should be impossible; lease/clock problem |
| `BerthGatewayFlapping` | more than 3 acquisitions in 30 min | API latency or node instability; `lease_renew_failures_total` |
| `BerthGatewayLeaseRenewFailing` | 3 or more failed lease renewals in 10 min | API server reachability from the agent |
| `BerthCNIAddFailing` | CNI ADD requests answered with an error in the last 10 min | with `failurePolicy: Fail` selected pods do not start |
| `BerthCNIAddTimeouts` | CNI ADD requests timed out waiting for the dataplane | agent overloaded or its apply is failing |

The alerts match the agent series on `instance`, which is unique per node. If
your scrape configuration rewrites `instance`, adjust the `on (instance)`
clauses (or use the `node` label).

## Useful queries

Per-node utilization of the active blocks (headroom before a block is
claimed, compare with `berth_node_grow_threshold_ratio`):

```promql
max by (node, egress, family) (berth_node_port_utilization_ratio)
```

Egresses closest to exhausting their port range:

```promql
topk(5, max by (egress, family) (berth_egress_allocation_ratio))
```

Estimated time to exhaustion in hours, extrapolating the growth of the last 6
hours linearly (no value while the allocation is flat or falling):

```promql
(
  max by (egress, family) (berth_egress_blocks_total)
  - max by (egress, family) (berth_egress_blocks_allocated)
)
/ on (egress, family)
(deriv(max by (egress, family) (berth_egress_blocks_allocated)[6h:1m]) > 0)
/ 3600
```

Cluster-wide port utilization per egress (how much of the claimed capacity is
in use; much lower than the allocation ratio means blocks are held but idle):

```promql
sum by (egress, family) (berth_node_ports_in_use) / sum by (egress, family) (berth_node_port_capacity)
```

Block churn: blocks claimed per node in the last hour:

```promql
sum by (node, egress) (increase(berth_block_claims_total{result="claimed"}[1h]))
```

## Notes

- The state gauges describe what the agent decided in its last sync: they
  follow the PortBlock objects (and are verified against them in the e2e
  group), not the kernel. `berth_node_ports_in_use` is read from the
  conntrack table over ctnetlink (one dump per egress IP, cached for 3 s) and
  agrees with `conntrack -L` run on the node within a few entries (the e2e
  group compares both). The dump is filtered in the kernel (`CTA_FILTER` on
  the reply destination) where a probe at agent start verified that this
  works, and in userspace otherwise; the agent logs the mode once per family
  ("conntrack usage sampling", `filter`). Linux 5.10 to 7.0 match IPv6
  addresses in that filter inverted, so IPv6 is filtered in userspace there
  (see hack/spike/NOTES.md, "Addendum: netlink").
- A failing usage sample removes the `ports_in_use` and `utilization_ratio`
  series of that family instead of reporting 0: an unknown value is not zero.
  `conntrack_usage_errors_total` and the `last_success` timestamp show it.
- The controller runs one reconciler (leader election); with several replicas
  only the leader exports the allocation series, so aggregate with `max`.
- Cardinality: per node and family a few series per egress plus two per owned
  block; the per-block series are bounded by the blocks a node holds. Nothing
  is labeled by pod, address or port.
