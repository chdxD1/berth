#!/usr/bin/env bash
# Tear down the e2e environment: kind cluster "srv6nat", the world container
# and the generated kubeconfig. Images are kept.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
d rm -f "$WORLD" >/dev/null 2>&1
kindc delete cluster --name "$CLUSTER"
rm -f "$KCFG" "$HERE/.kind-config.yaml"
echo "(images $IMG and $TOOLS_IMAGE kept)"
