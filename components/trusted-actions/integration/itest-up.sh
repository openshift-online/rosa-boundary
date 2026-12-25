#!/bin/bash
set -e

# Creates (or reuses) a disposable kind cluster and starts the localstack compose stack,
# waiting for both to be ready before returning. See integration/README.md Phase 1.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER_NAME=${ROSA_TA_KIND_CLUSTER_NAME:-"rosa-ta"}
KIND_IMAGE="kindest/node:v1.33.1"
KUBECONFIG_PATH="$SCRIPT_DIR/.kind-kubeconfig"
DB_SCRIPT="$SCRIPT_DIR/../scripts/localstack-db.sh"
FIXTURES_DIR="$SCRIPT_DIR/fixtures"
WAIT_TIMEOUT=${ROSA_TA_ITEST_WAIT_TIMEOUT:-120}

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log() { echo -e "${YELLOW}==>${NC} $*"; }
ok() { echo -e "${GREEN}✓${NC} $*"; }
fail() {
    echo -e "${RED}✗ $*${NC}" >&2
    exit 1
}

for bin in kind kubectl jq openssl curl go; do
    command -v "$bin" >/dev/null 2>&1 || fail "'$bin' is required but not found on PATH"
done

# --- kind cluster ---
old_umask=$(umask)
umask 077
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
    log "kind cluster '$CLUSTER_NAME' already exists, reusing it"
    kind get kubeconfig --name "$CLUSTER_NAME" >"$KUBECONFIG_PATH"
else
    log "Creating kind cluster '$CLUSTER_NAME'"
    kind create cluster --name "$CLUSTER_NAME" --kubeconfig "$KUBECONFIG_PATH" --wait "${WAIT_TIMEOUT}s" --image "$KIND_IMAGE"
fi
umask "$old_umask"
chmod 0600 "$KUBECONFIG_PATH"

log "Waiting for kube-system pods to be ready"
kubectl --kubeconfig "$KUBECONFIG_PATH" wait --for=condition=Ready pods --all -n kube-system --timeout "${WAIT_TIMEOUT}s"
ok "kind cluster '$CLUSTER_NAME' is ready (kubeconfig: $KUBECONFIG_PATH)"

# --- localstack (licensed, with RDS) ---
# The itest shares the development database stack provisioned by
# scripts/localstack-db.sh (ticket 03): one LocalStack for everything — the
# RDS PostgreSQL instance the server authenticates to with IAM tokens, and
# the AWS fixtures the aws-get actions read. RDS is a Pro feature, so this
# requires LOCALSTACK_AUTH_TOKEN in the environment; the token goes to the
# container only, never to the repo or any log.
log "Provisioning the LocalStack database stack (licensed, RDS)"
"$DB_SCRIPT" up
ok "LocalStack database stack is healthy (container rosa-ta-localstack-db)"

# --- fixtures ---
log "Applying test fixtures"
kubectl --kubeconfig "$KUBECONFIG_PATH" apply -f "$FIXTURES_DIR/pull-secret.yaml"
kubectl --kubeconfig "$KUBECONFIG_PATH" apply -f "$FIXTURES_DIR/prometheus.yaml"
ok "fixtures applied"

log "Waiting for prometheus pod to be ready"
kubectl --kubeconfig "$KUBECONFIG_PATH" wait --for=condition=Ready pod/prometheus-k8s-0 \
    -n openshift-monitoring --timeout "${WAIT_TIMEOUT}s"
ok "prometheus pod is ready"

log "Waiting for alerts to fire (2 evaluation cycles)"
sleep 12

elapsed=0
while true; do
    alert_count=$(kubectl --kubeconfig "$KUBECONFIG_PATH" exec -n openshift-monitoring prometheus-k8s-0 -c prometheus -- \
        wget -qO- 'http://localhost:9090/api/v1/query?query=ALERTS' 2>/dev/null |
        jq '.data.result | length' 2>/dev/null || echo "0")
    [ "$alert_count" -ge 2 ] && break
    if [ "$elapsed" -ge "$WAIT_TIMEOUT" ]; then
        fail "alerts did not fire within ${WAIT_TIMEOUT}s (got $alert_count alerts)"
    fi
    sleep 2
    elapsed=$((elapsed + 2))
done
ok "prometheus has $alert_count firing alerts"

echo
ok "Integration environment ready."
echo "Start the server with: make itest-run"
