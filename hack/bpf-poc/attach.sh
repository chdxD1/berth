#!/usr/bin/env bash
# Attach the berth divert PoC to every node of the kind cluster (docs/cilium-ebpf.md).
# Everything happens INSIDE the kind node containers (own netns), never on the host.
#
#   hack/bpf-poc/attach.sh            # build, copy, create helper, attach at tcx head, start sync
#   hack/bpf-poc/attach.sh detach     # stop sync, detach, delete helper and pins
#   hack/bpf-poc/attach.sh status     # tcx chains + counters per node
#
# Per node:
#   ip link add bdiv0 type dummy (no addresses; rp_filter 0, up)
#   divertctl attach -dev <uplink> -helper bdiv0       (tcx egress, link.Head(), pinned
#                                                       under /sys/fs/bpf/berth-poc)
#   divertctl sync (background): mirrors nft table inet berth (pod sets and
#                                destination/guard maps) into the BPF maps every 0.5 s
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER=${CLUSTER:-berth}
HELPER=bdiv0   # not "berth-": the agent deletes unknown berth-* links
MARK=${MARK:-0x5be40000}
# skb mark of packets back from the stack: 0 for Cilium; Calico eBPF needs its
# bypass mark 0x03000000 (docs/calico-ebpf.md)
RETURN_MARK=${RETURN_MARK:-0}
nodes() { sudo docker ps --format '{{.Names}}' --filter "label=io.x-k8s.kind.cluster=$CLUSTER"; }
nx() { local n=$1; shift; sudo docker exec "$n" "$@"; }
uplink() { nx "$1" sh -c "ip -o route show default | awk '{print \$5; exit}'"; }

case "${1:-attach}" in
attach)
  make -s -C "$HERE" >/dev/null || exit 1
  for n in $(nodes); do
    dev=$(uplink "$n")
    sudo docker cp "$HERE/bin/divertctl" "$n:/usr/local/bin/divertctl" >/dev/null
    nx "$n" sh -c "ip link show $HELPER >/dev/null 2>&1 || ip link add $HELPER type dummy
      sysctl -qw net.ipv4.conf.$HELPER.rp_filter=0 net.ipv4.conf.$HELPER.accept_local=1
      ip link set $HELPER up"
    nx "$n" divertctl attach -dev "$dev" -helper "$HELPER" -mark "$MARK" -return-mark "$RETURN_MARK"
    nx "$n" sh -c "pkill -x divertctl ; true"
    sudo docker exec -d "$n" sh -c "divertctl sync >> /var/log/divert-sync.log 2>&1"
    echo "$n: attached on $dev"
  done ;;
detach)
  for n in $(nodes); do
    dev=$(uplink "$n")
    nx "$n" sh -c "pkill -x divertctl; divertctl detach -dev $dev; rm -rf /sys/fs/bpf/berth-poc; ip link del $HELPER" 2>&1 | sed "s/^/$n: /"
  done ;;
status)
  for n in $(nodes); do
    dev=$(uplink "$n")
    echo "== $n"; nx "$n" divertctl show -dev "$dev"; nx "$n" divertctl stats; nx "$n" tail -1 /var/log/divert-sync.log
  done ;;
esac
