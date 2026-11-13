# CNI chain plugin

The agent learns a pod's address from the API server only after the sandbox
exists, and by then the pod may already be sending. The `srv6-nat` CNI plugin
closes that window. It is chained after the main CNI. On ADD it hands the
pod's identity and addresses to the node agent and waits until the agent has
installed the nft rules that decide the pod's egress traffic. Only then does
the runtime finish the sandbox and start the pod's containers. See
[leak-protection.md](leak-protection.md) for what this guarantees together
with `onUnavailable`.

- [How it works](#how-it-works)
- [Plugin configuration](#plugin-configuration)
- [Installation](#installation): [auto](#auto-mode), [native](#native-mode), [removal](#removal)
- [Which CNIs rewrite their configuration](#which-cnis-rewrite-their-configuration)
- [Failure modes](#failure-modes)
- [Agent flags](#agent-flags)

## How it works

```
kubelet -> containerd -> main CNI (kindnet ptp / calico / cilium-cni)   -> prevResult (IPs)
                      -> srv6-nat (chained, last)                       -> POST /v1/cni on /run/srv6-nat/cni.sock
                                                                           agent: look the pod up, register its IPs,
                                                                           claim blocks, Apply, answer
                      <- prevResult unchanged
```

The plugin is a small static binary (`cmd/srv6-nat-cni`, standard library
only). The agent image ships it as `/usr/local/bin/srv6-nat-cni`, and the
agent copies it into the host's CNI bin directory as `srv6-nat`.

- It implements CNI spec 0.3.0, 0.3.1, 0.4.0, 1.0.0 and 1.1.0: ADD, DEL,
  CHECK, VERSION, GC and STATUS.
- **ADD**: reads `K8S_POD_NAMESPACE`, `K8S_POD_NAME` and `K8S_POD_UID` from
  `CNI_ARGS`, the container id, and the addresses from `prevResult`. It calls
  the agent and waits for its answer, up to `timeout`. On success it prints
  `prevResult` byte for byte.
  - Without `prevResult` it fails: the plugin must be chained.
  - Without `K8S_POD_*` (not a Kubernetes sandbox) it passes the result
    through.
- **Agent side of ADD** (`internal/agent/cniserver.go`):
  1. Look the pod up in the informer cache. If the cache does not have it yet,
     or has an older pod with the same name, read it directly from the API
     server.
  2. Register the sandbox (`internal/cni/registry.go`). This happens for every
     pod, selected or not, so that a later selection can use the address at
     once.
  3. Evaluate every valid EgressNAT against the pod's and namespace's labels.
     - Not selected: answer at once.
     - Selected: trigger a sync and wait for a sync that started after the
       registration. That sync claims a block for each selecting
       egress/family if none is active (or, if none can be had, renders the
       `onUnavailable` guard) and runs Apply.
  4. Answer only when the applied state contains the pod's addresses for
     every selecting egress/family. Then the rules that decide its traffic
     are in the kernel: SNAT with an active block, or the Drop/Hold guard.
- **DEL**: marks the registration deleted (a tombstone, so that a stale pod
  status does not bring the address back) and triggers a sync. The address
  leaves the nft sets, and the agent deletes conntrack entries of that address
  that are NATed to its egress IPs (pod IP reuse hygiene). DEL is idempotent
  and never fails: errors, including an unreachable agent, are only logged to
  stderr.
- **CHECK**: fails if the sandbox is not registered, or if a selected pod's
  address is missing from the applied dataplane.
- **GC** (1.1.0): registrations whose container id is not in
  `cni.dev/valid-attachments` are marked deleted. GC errors are ignored.
- **STATUS** (1.1.0): always succeeds. A failing STATUS makes the runtime
  report the node's network as not ready, which is far worse than gating
  individual pods.
- **Agent restarts**: registrations are files under
  `/run/srv6-nat/registrations/` (hostPath, tmpfs: cleared on reboot together
  with every sandbox). A restarted agent reloads them before its first sync,
  so a running pod's address never drops out of the dataplane. Registrations
  of pods that are gone are garbage-collected: a tombstone after a minute, an
  entry the informer never showed after two minutes once the API server
  confirms the pod is gone.
- Selection that happens later (labels change, an EgressNAT is created) stays
  on the agent's watch path. That path also uses registered addresses before
  the pod status has them.

## Plugin configuration

```json
{"type": "srv6-nat", "socket": "/run/srv6-nat/cni.sock", "timeout": "10s", "failurePolicy": "Fail"}
```

| key | default | meaning |
|---|---|---|
| `socket` | `/run/srv6-nat/cni.sock` | the agent's unix socket (hostPath `/run/srv6-nat`) |
| `timeout` | `10s` | how long ADD/CHECK/DEL wait for the agent; a duration string or a number of seconds |
| `failurePolicy` | `Fail` | `Fail`: if the agent is unreachable or does not answer in time, ADD fails (CNI error 11, "try again later"); kubelet retries, and the pod does not start unprotected. `Ignore`: the pod starts without the gate (logged). A refusal by a reachable agent (pod not found, UID mismatch, HTTP 4xx) fails with either policy (error 100). |

## Installation

`--cni-chain` on the agent: `off` (default, nothing is installed), `native` or
`auto`. Both modes need the DaemonSet's hostPath mounts (`/run/srv6-nat`,
`/etc/cni/net.d` at `/host/etc/cni/net.d`, `/opt/cni/bin` at
`/host/opt/cni/bin`), which `config/agent-daemonset.yaml` has. The agent is
`hostNetwork` with `priorityClassName: system-node-critical`, so it never
depends on the plugin it serves.

### Auto mode

`--cni-chain=auto`:

1. Copy the plugin into the CNI bin dir (temp file + rename; only when the
   content differs).
2. Take the active configuration: the lexicographically first `*.conf`,
   `*.conflist` or `*.json` in the conf dir, which is what containerd and
   CRI-O load.
3. Make `{"type":"srv6-nat",...}` the last element of its `plugins` list. The
   file is written next to the original under a hidden name and renamed over
   it, keeping its mode and owner. Everything else in the file is kept,
   including key order. Other `srv6-nat` entries are removed. Nothing is
   written if the file is already right.
4. Re-assert on every inotify event in the conf dir, and every 10 s. CNIs
   rewrite their conflist when their node agent restarts. inotify instances
   are a per-user kernel limit (`fs.inotify.max_user_instances`, default 128,
   shared by every container on the host). Without one, the agent logs a
   warning, polls the file every second (so the gap grows to up to 1 s), and
   retries inotify every 30 s. It does not fail. (Found on the test host: with
   Calico on three kind nodes the limit was exhausted and the first version
   of the agent crashed on start.)
5. A plain `.conf` (single plugin, no `plugins` list) is **refused** with a log
   line. Converting it would fight the CNI that owns it.
6. Fight detection: if the file has to be re-patched more than 5 times within
   a minute, another component owns it (Cilium does, see below). Patching that
   file stops for 5 minutes, and the log tells you to use native mode.
7. The agent never removes the entry on shutdown. A restarting agent must keep
   pods gated (and with `Fail` they wait for it).

Every re-assert is logged (`chained srv6-nat into the CNI configuration`, with
`sinceChangeMs`: the time from the filesystem event to our rename). It is also
counted in `srv6nat_cni_chain_reasserts_total` and
`srv6nat_cni_chain_gap_seconds`.

**The gap.** Between a CNI rewriting its conflist without our entry and our
re-assert, the runtime may load the unchained file. A pod created in that
window is not gated: it behaves as if the chain were off, i.e. it can send
before the agent knows its address (see [leak-protection.md](leak-protection.md)).
The window is the inotify latency plus our read/patch/rename. Measured values
are in [compatibility.md](compatibility.md#leak-protection-group-leak). Native
mode has no such window.

### Native mode

`--cni-chain=native`: the agent only installs the binary, and the CNI's own
configuration lists the plugin, so the CNI writes it itself every time.
The agent logs a warning if the active conflist does not end with `srv6-nat`.

**Cilium** (tested with 1.20.4): Cilium rewrites its `05-cilium.conflist`
within about a second of any foreign edit (observed: an appended plugin was
gone 1.0 s later). Auto mode therefore cannot work and stops after the fight
detection. Use Cilium's custom CNI configuration instead: a ConfigMap with the
complete conflist, passed with `cni.configMap`. The agent reads it from
`/tmp/cni-configuration/cni-config` (`read-cni-conf`) and writes it as its
conflist (`write-cni-conf-when-ready`), so Cilium itself keeps our entry in
place:

```sh
kubectl -n kube-system create configmap srv6nat-cni-chain --from-literal=cni-config='{
  "cniVersion": "1.0.0", "name": "cilium",
  "plugins": [
    {"type": "cilium-cni", "enable-debug": false, "log-file": "/var/run/cilium/cilium-cni.log"},
    {"type": "srv6-nat", "socket": "/run/srv6-nat/cni.sock", "timeout": "10s", "failurePolicy": "Fail"}
  ]}'
cilium install ... --set cni.configMap=srv6nat-cni-chain        # or helm: cni.configMap
```

Cilium reads the file at agent start, so a change of the ConfigMap needs a
`rollout restart ds/cilium`. Keep the `cilium-cni` entry identical to what
your Cilium version writes by default (check its conflist before switching).

**Order matters:** install srv6-nat (the agent DaemonSet with
`--cni-chain=native`) first, let it copy the plugin binary to every node, and
only then put the entry into Cilium's ConfigMap and restart Cilium. If Cilium
writes the entry first, every pod start on the cluster fails ("failed to find
plugin srv6-nat") until the agent has run. In one of two from-scratch e2e
installs that did it in this order, Cilium's endpoint regeneration kept
failing for the churned sandboxes and `cilium status --wait` did not become
ready within 10 minutes. The harness therefore installs Cilium with the
ConfigMap holding the plain conflist, deploys srv6-nat, then switches the
ConfigMap (`cni_native_enable` in `hack/e2e/cni.sh`). For new nodes the same
applies, and it is unavoidable: the node's Cilium may write the entry before
the srv6-nat agent has started there, so pods on that node wait for it
(failurePolicy Fail).

**Calico with the operator** (tested with v3.33.0, tigera-operator v1.44.0):
the operator owns the CNI configuration. `Installation.spec.cni` offers
`type`, `ipam`, `binDir`, `confDir`, `installMode` and `specVersion`, but no
way to add a plugin. Use auto mode. calico-node's `install-cni` init container
rewrites `10-calico.conflist` only when calico-node restarts.

**Calico from manifests** (`calico.yaml`, not tested here): the CNI
configuration template is `cni_network_config` in the `calico-config`
ConfigMap, which `install-cni` renders into `10-calico.conflist`. Append the
entry to its `plugins` list:

```json
      {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}},
      {"type": "srv6-nat", "socket": "/run/srv6-nat/cni.sock", "timeout": "10s", "failurePolicy": "Fail"}
```

**kindnet**: no way to configure extra plugins (kindnetd renders a fixed
template). Use auto mode.

### Removal

`srv6-nat cleanup` (run on the node with hostNetwork and the host dirs
visible, e.g. `--cni-conf-dir=/host/etc/cni/net.d
--cni-bin-dir=/host/opt/cni/bin` in a privileged pod) removes the
`srv6-nat` entry from every conflist in the conf dir, then the binary. The
binary is kept if some configuration still references it (native mode:
remove the entry from the CNI's own configuration first, otherwise every pod
start fails with "plugin not found"). `--dataplane=false` touches only the
CNI files. Set `--cni-chain=off` (or remove the agent) **before** the
cleanup, or an auto-mode agent re-adds the entry.

## Which CNIs rewrite their configuration

| CNI | rewrites its conflist | auto mode | native mode |
|---|---|---|---|
| kindnet (kind v0.30.0) | when kindnetd starts | yes | not possible |
| Calico v3.33 (operator) | when calico-node starts (`install-cni` init container) | yes | not possible with the operator (manifests: `cni_network_config`) |
| Cilium 1.20.4 | at agent start and **within ~1 s of any change** | no: Cilium removes the entry again (fight detection stops patching) | `cni.configMap` |

The e2e suite measures what happens when each of them restarts while pods are
being created: [compatibility.md](compatibility.md#leak-protection-group-leak).

## Failure modes

- **Agent down, `failurePolicy: Fail`**: no pod with pod networking can start
  on that node: ADD fails with "node agent unavailable" (CNI code 11) and
  kubelet retries. This includes pods no EgressNAT selects, because the plugin
  cannot know the selection without the agent. Existing pods are not affected
  (the dataplane stays as programmed). hostNetwork pods, the agent among them,
  are not affected. Once the agent is back, the next kubelet retry succeeds
  (measured in the e2e group `leak`: see compatibility.md).
- **Agent down, `Ignore`**: pods start ungated after `timeout`.
- **Agent up but the API server unreachable**: a pod the informer already has
  is handled from the cache. Block claims fail, so the pod is covered by its
  egress' `onUnavailable` guard, and ADD still succeeds. A pod the informer
  does not have yet cannot be evaluated, so ADD fails and kubelet retries.
- **Plugin binary missing** (auto/native before the agent ever ran on a new
  node): the runtime fails the ADD ("failed to find plugin srv6-nat"). It
  succeeds once the agent has started and copied the binary.

## Agent flags

| flag | default | |
|---|---|---|
| `--cni-chain` | `off` | `off`, `native`, `auto` |
| `--cni-conf-dir` | `/host/etc/cni/net.d` | host CNI conf dir as mounted |
| `--cni-bin-dir` | `/host/opt/cni/bin` | host CNI bin dir as mounted |
| `--cni-plugin-binary` | `/usr/local/bin/srv6-nat-cni` | the binary to install |
| `--cni-socket` | `/run/srv6-nat/cni.sock` | where the agent listens (empty: no server) |
| `--cni-entry-socket` | `/run/srv6-nat/cni.sock` | socket path written into the entry (auto) |
| `--cni-failure-policy` | `Fail` | written into the entry (auto) |
| `--cni-timeout` | `10s` | written into the entry (auto) |
| `--cni-state-dir` | `/run/srv6-nat/registrations` | persisted registrations |
