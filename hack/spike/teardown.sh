#!/usr/bin/env bash
# Tear down the spike.
#   ./teardown.sh             # delete kind cluster "berth" + world container (+ kubeconfig)
#   ./teardown.sh dataplane   # only remove the manual data path, keep cluster/world/pods
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.local/bin:$PATH"
GW=berth-control-plane
WORKERS=(berth-worker berth-worker2)

dataplane() {
  for n in "${WORKERS[@]}"; do
    sudo docker exec "$n" sh -c '
      nft delete table inet berth 2>/dev/null
      ip -6 route show | awk "/seg6local/{print \$1}" | while read -r r; do ip -6 route del "$r"; done
      ip -4 rule del pref 900 2>/dev/null; ip -6 rule del pref 900 2>/dev/null
      ip link del berth-vrf 2>/dev/null; true'
  done
  sudo docker exec "$GW" sh -c '
    nft delete table inet berth 2>/dev/null
    for t in 101 102; do
      ip -4 rule del pref 100 lookup $t 2>/dev/null; ip -6 rule del pref 100 lookup $t 2>/dev/null
      ip -4 route flush table $t 2>/dev/null; ip -6 route flush table $t 2>/dev/null
    done
    ip -6 route show | awk "/^fd5e:6e61:74:/{print \$1}" | while read -r r; do ip -6 route del "$r"; done
    ip -4 neigh del proxy 172.18.200.1 dev eth0 2>/dev/null
    ip -6 neigh del proxy fc00:f853:ccd:e793::c8:1 dev eth0 2>/dev/null
    ip link del berth-eip 2>/dev/null; ip link del berth-tnl 2>/dev/null
    ip6tables -D FORWARD -m mark --mark 0x100/0xff00 -j ACCEPT 2>/dev/null; true'
  echo "data path removed (sysctls left as set)"
}

case "${1:-all}" in
  dataplane) dataplane ;;
  all)
    sudo docker rm -f berth-world >/dev/null 2>&1
    sudo env "PATH=$PATH" kind delete cluster --name berth
    rm -f "$HERE/.kubeconfig"
    echo "(image berth-tools:spike kept; 'sudo docker rmi berth-tools:spike' to remove)"
    ;;
  *) echo "usage: $0 [all|dataplane]"; exit 2 ;;
esac
