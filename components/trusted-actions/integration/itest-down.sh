#!/bin/bash
set -e

# Tears down the kind cluster and localstack compose stack created by itest-up.sh, and removes
# generated local artifacts. Safe to run even if nothing is up. See integration/README.md Phase 1.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER_NAME=${ROSA_TA_KIND_CLUSTER_NAME:-"rosa-ta"}
KUBECONFIG_PATH="$SCRIPT_DIR/.kind-kubeconfig"
DB_SCRIPT="$SCRIPT_DIR/../scripts/localstack-db.sh"
SERVER_LOG="$SCRIPT_DIR/.server.log"
BOUNDARY_SERVER_LOG="$SCRIPT_DIR/.server-boundary.log"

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

command -v kind >/dev/null 2>&1 || fail "'kind' is required but not found on PATH"

# --- localstack database stack ---
# scripts/localstack-db.sh down tears down whichever runtime it provisioned
# (no license token needed) and removes the generated env file.
log "Stopping the LocalStack database stack"
"$DB_SCRIPT" down
ok "LocalStack database stack stopped"

# --- kind cluster ---
if kind get clusters 2>/dev/null | grep -Fqx "$CLUSTER_NAME"; then
    log "Deleting kind cluster '$CLUSTER_NAME'"
    kind delete cluster --name "$CLUSTER_NAME"
    ok "kind cluster '$CLUSTER_NAME' deleted"
else
    log "kind cluster '$CLUSTER_NAME' not found, nothing to delete"
fi

# --- generated artifacts ---
rm -f "$KUBECONFIG_PATH" "$SERVER_LOG" "$BOUNDARY_SERVER_LOG"
ok "removed generated local artifacts"

echo
ok "Integration environment torn down."
