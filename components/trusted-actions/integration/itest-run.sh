#!/bin/bash
set -e

# Retrieves a kubeconfig from the kind cluster created by itest-up.sh, starts the server
# against it with mock auth, and runs smoke tests for all workflow actions across both
# execution scopes — the Kubernetes actions against kind and 'aws-get' against
# localstack — to confirm the API works end-to-end. See integration/README.md Phase 1.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLUSTER_NAME=${ROSA_TA_KIND_CLUSTER_NAME:-"rosa-ta"}
KUBECONFIG_PATH="$SCRIPT_DIR/.kind-kubeconfig"
DB_ENV_FILE="$REPO_ROOT/.env.localstack-db"
SERVER_LOG="$SCRIPT_DIR/.server.log"
BOUNDARY_SERVER_LOG="$SCRIPT_DIR/.server-boundary.log"
# ACTIVE_SERVER_LOG is the log of the process currently listening on :8080.
# Helpers point failure messages at it so a post-restart flake does not send
# the reader to a stale file from the previous server.
ACTIVE_SERVER_LOG="$SERVER_LOG"
SERVER_BIN="$SCRIPT_DIR/.server-bin"
SERVER_URL="http://localhost:8080"
API_BASE="$SERVER_URL/api/v0/trusted-actions"
WAIT_TIMEOUT=${ROSA_TA_ITEST_WAIT_TIMEOUT:-60}
LOCALSTACK_CONTAINER="rosa-ta-localstack-db"
# 127.0.0.1 rather than localhost: the licensed stack binds its API port on
# IPv4 only, and on hosts where localhost resolves to ::1 first the
# connection is refused.
LOCALSTACK_URL="http://127.0.0.1:4567"
AWS_TEST_REGION="us-east-1"
AWS_TEST_TAG="rosa-ta-itest"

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

for bin in kind go curl jq; do
    command -v "$bin" >/dev/null 2>&1 || fail "'$bin' is required but not found on PATH"
done

# Container runtime: same selection as scripts/localstack-db.sh (honor the
# caller's COMPOSE, default podman-with-compose-backend else docker) so the
# seeding below talks to whichever runtime hosts the LocalStack container.
if [ -n "${COMPOSE:-}" ]; then
    case "$COMPOSE" in
        podman*) RUNTIME="podman" ;;
        docker*) RUNTIME="docker" ;;
        *) fail "unsupported COMPOSE value: $COMPOSE" ;;
    esac
elif command -v podman >/dev/null 2>&1; then
    RUNTIME="podman"
elif command -v docker >/dev/null 2>&1; then
    RUNTIME="docker"
else
    fail "neither podman nor docker is on PATH"
fi
runtime_exec() {
    if [ "$RUNTIME" = "podman" ]; then podman exec "$@"; else docker exec "$@"; fi
}
runtime_container_exists() {
    if [ "$RUNTIME" = "podman" ]; then
        podman container exists "$LOCALSTACK_CONTAINER" 2>/dev/null
    else
        [ -n "$(docker ps -aq --filter name="^${LOCALSTACK_CONTAINER}$" 2>/dev/null)" ]
    fi
}

# --- Helper: run an action and wait for completion ---
# Usage: run_action <action-name> <json-body>
# Sets: EXEC_ID, EXEC_RESPONSE
run_action() {
    local action="$1"
    local body="$2"

    local response
    response=$(curl -sf -X POST "$API_BASE/$action/run" \
        -H 'Content-Type: application/json' \
        -d "$body") ||
        fail "POST $API_BASE/$action/run failed — check $ACTIVE_SERVER_LOG"

    EXEC_ID=$(echo "$response" | jq -r '.id')
    [ -n "$EXEC_ID" ] && [ "$EXEC_ID" != "null" ] || fail "no execution id in response: $response"

    local status="pending"
    local elapsed=0
    while [ "$status" = "pending" ] || [ "$status" = "running" ]; do
        if [ "$elapsed" -ge "$WAIT_TIMEOUT" ]; then
            fail "execution $EXEC_ID ($action) did not complete within ${WAIT_TIMEOUT}s (last status: $status)"
        fi
        sleep 1
        elapsed=$((elapsed + 1))
        EXEC_RESPONSE=$(curl -sf "$API_BASE/runs/$EXEC_ID") ||
            fail "GET $API_BASE/runs/$EXEC_ID failed — check $ACTIVE_SERVER_LOG"
        status=$(echo "$EXEC_RESPONSE" | jq -r '.status')
    done

    [ "$status" = "succeeded" ] || fail "execution $EXEC_ID ($action) finished with status '$status': $EXEC_RESPONSE"
}

# --- Helper: run an action and return its final status ---
# Usage: read -r status execution_id <<< "$(run_action_status <action> <json-body>)"
#
# run_action above treats anything but success as a script failure, which is
# what every positive test wants. The AWS section also asserts that a bad
# request *fails*, so that case needs a path that reports the status instead of
# dying on it.
run_action_status() {
    local action=$1 body=$2 response execution_id status elapsed=0

    response=$(curl -sf -X POST "$API_BASE/$action/run" \
        -H 'Content-Type: application/json' -d "$body") ||
        fail "POST $API_BASE/$action/run failed — check $ACTIVE_SERVER_LOG"

    execution_id=$(echo "$response" | jq -r '.id')
    [ -n "$execution_id" ] && [ "$execution_id" != "null" ] ||
        fail "no execution id in response: $response"

    status="pending"
    while [ "$status" = "pending" ] || [ "$status" = "running" ]; do
        if [ "$elapsed" -ge "$WAIT_TIMEOUT" ]; then
            fail "execution $execution_id did not complete within ${WAIT_TIMEOUT}s (last status: $status)"
        fi
        sleep 1
        elapsed=$((elapsed + 1))
        response=$(curl -sf "$API_BASE/runs/$execution_id") ||
            fail "GET $API_BASE/runs/$execution_id failed — check $ACTIVE_SERVER_LOG"
        status=$(echo "$response" | jq -r '.status')
    done

    echo "$status $execution_id"
}

# --- Helper: get execution output ---
# Usage: get_output <exec-id>
# Sets: EXEC_OUTPUT
get_output() {
    EXEC_OUTPUT=$(curl -sf "$API_BASE/runs/$1/output") ||
        fail "GET $API_BASE/runs/$1/output failed — check $ACTIVE_SERVER_LOG"
}

# --- 1. Retrieve a kubeconfig from kind ---
kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME" ||
    fail "kind cluster '$CLUSTER_NAME' not found — run 'make itest-up' first"
old_umask=$(umask)
umask 077
kind get kubeconfig --name "$CLUSTER_NAME" >"$KUBECONFIG_PATH"
umask "$old_umask"
chmod 0600 "$KUBECONFIG_PATH"
ok "kubeconfig retrieved: $KUBECONFIG_PATH"

# --- 2. Set the server environment ---
# The database env file from `make localstack-db` carries the full runtime
# contract: IAM-token database coordinates (no password anywhere), AWS
# traffic pinned to the licensed LocalStack stack that hosts both the RDS
# instance and the seeded fixtures, mock auth, and the loopback listen
# address. Source it, then layer the kubeconfig on top — the server refuses
# to start with auth disabled and no kubeconfig, and the itest is the
# documented consumer of that guard.
[ -f "$DB_ENV_FILE" ] ||
    fail "$DB_ENV_FILE not found — run 'make localstack-db' first (or 'make itest-up', which provisions it)"
set -a
# shellcheck source=/dev/null
. "$DB_ENV_FILE"
set +a
export ROSA_TA_KUBECONFIG="$KUBECONFIG_PATH"

# Explicit AWS_REGION for the region-allowlist assertions below: the
# StaticProvider resolves every cluster to this region.
export AWS_REGION="$AWS_TEST_REGION"

# --- Server lifecycle ---
# start_server/stop_server so the cluster-region check at the end can restart
# the server with a ROSA_TA_ALLOWED_CLUSTER_REGIONS set. Both act on the SERVER_PID
# global; the server always listens on :8080, so only one runs at a time. The env
# the server reads is whatever the caller has exported.
SERVER_PID=""

start_server() {
    local log_file=$1
    ACTIVE_SERVER_LOG="$log_file"
    "$SERVER_BIN" --log-level debug --listen-addr ":8080" >"$log_file" 2>&1 &
    SERVER_PID=$!

    local elapsed=0
    until curl -sf "$SERVER_URL/health" >/dev/null 2>&1; do
        kill -0 "$SERVER_PID" 2>/dev/null || fail "server exited early — check $ACTIVE_SERVER_LOG"
        if [ "$elapsed" -ge "$WAIT_TIMEOUT" ]; then
            fail "server did not become healthy within ${WAIT_TIMEOUT}s — check $ACTIVE_SERVER_LOG"
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
}

stop_server() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi
}

cleanup() {
    stop_server
    rm -f "$SERVER_BIN"
}
trap cleanup EXIT

# --- 3. Build and start the server ---
go build -C "$REPO_ROOT" -o "$SERVER_BIN" ./cmd/server || fail "failed to build server binary"

log "Starting server"
start_server "$SERVER_LOG"
ok "server is healthy"

# --- 4. Test: get action (list pods in kube-system) ---
log "Running 'get' action (list pods in kube-system)"
run_action "get" '{"target_cluster": "local", "audit_reference_link": "ITEST-0", "params": {"version": "v1", "resource": "pods", "namespace": "kube-system"}}'
ok "get action succeeded (execution $EXEC_ID)"

# --- 5. Test: describe-nodes action ---
log "Running 'describe-nodes' action (all nodes)"
run_action "describe-nodes" '{"target_cluster": "local", "audit_reference_link": "ITEST-1"}'
get_output "$EXEC_ID"

node_count=$(echo "$EXEC_OUTPUT" | jq '.resources | length')
[ "$node_count" -ge 1 ] || fail "describe-nodes returned $node_count nodes, expected at least 1"

first_node_name=$(echo "$EXEC_OUTPUT" | jq -r '.resources[0].name')
[ -n "$first_node_name" ] && [ "$first_node_name" != "null" ] ||
    fail "describe-nodes: first node has no name"

has_conditions=$(echo "$EXEC_OUTPUT" | jq '.resources[0] | has("conditions")')
[ "$has_conditions" = "true" ] || fail "describe-nodes: first node has no conditions"

has_capacity=$(echo "$EXEC_OUTPUT" | jq '.resources[0] | has("capacity")')
[ "$has_capacity" = "true" ] || fail "describe-nodes: first node has no capacity"

has_pods=$(echo "$EXEC_OUTPUT" | jq '.resources[0] | has("pods")')
[ "$has_pods" = "true" ] || fail "describe-nodes: first node has no pods array"

ok "describe-nodes action succeeded: $node_count node(s), first node '$first_node_name' has conditions, capacity, and pods (execution $EXEC_ID)"

# Test: describe-nodes with a specific node name
log "Running 'describe-nodes' action (single node: $first_node_name)"
run_action "describe-nodes" "{\"target_cluster\": \"local\", \"audit_reference_link\": \"ITEST-2\", \"params\": {\"name\": \"$first_node_name\"}}"
get_output "$EXEC_ID"

single_node_count=$(echo "$EXEC_OUTPUT" | jq '.resources | length')
[ "$single_node_count" -eq 1 ] || fail "describe-nodes (single): expected 1 node, got $single_node_count"

returned_name=$(echo "$EXEC_OUTPUT" | jq -r '.resources[0].name')
[ "$returned_name" = "$first_node_name" ] ||
    fail "describe-nodes (single): expected node '$first_node_name', got '$returned_name'"

ok "describe-nodes (single node) succeeded (execution $EXEC_ID)"

# --- 6. Test: get-pull-secret-email action ---
log "Running 'get-pull-secret-email' action"
run_action "get-pull-secret-email" '{"target_cluster": "local", "audit_reference_link": "ITEST-3"}'
get_output "$EXEC_ID"

email=$(echo "$EXEC_OUTPUT" | jq -r '.resources[0].email')
[ "$email" = "itest@example.com" ] ||
    fail "get-pull-secret-email: expected 'itest@example.com', got '$email'"

ok "get-pull-secret-email action succeeded: email=$email (execution $EXEC_ID)"

# --- 7. Test: list-alerts action ---
log "Running 'list-alerts' action (firing alerts)"
run_action "list-alerts" '{"target_cluster": "local", "audit_reference_link": "ITEST-4", "params": {"namespace": "openshift-monitoring", "state": "firing"}}'
get_output "$EXEC_ID"

critical_count=$(echo "$EXEC_OUTPUT" | jq '.resources[0].alerts.critical | length')
warning_count=$(echo "$EXEC_OUTPUT" | jq '.resources[0].alerts.warning | length')

[ "$critical_count" -ge 1 ] || fail "list-alerts: expected at least 1 critical alert, got $critical_count"
[ "$warning_count" -ge 1 ] || fail "list-alerts: expected at least 1 warning alert, got $warning_count"

ok "list-alerts action succeeded: $critical_count critical, $warning_count warning alerts (execution $EXEC_ID)"

# Test: list-alerts with severity filter
log "Running 'list-alerts' action (critical only)"
run_action "list-alerts" '{"target_cluster": "local", "audit_reference_link": "ITEST-5", "params": {"namespace": "openshift-monitoring", "state": "firing", "severity": "critical"}}'
get_output "$EXEC_ID"

critical_only=$(echo "$EXEC_OUTPUT" | jq '.resources[0].alerts.critical | length')
warning_filtered=$(echo "$EXEC_OUTPUT" | jq '.resources[0].alerts.warning | length')

[ "$critical_only" -ge 1 ] || fail "list-alerts (critical): expected at least 1 critical alert, got $critical_only"
[ "$warning_filtered" -eq 0 ] || fail "list-alerts (critical): expected 0 warning alerts, got $warning_filtered"

ok "list-alerts (severity=critical) succeeded: $critical_only critical, $warning_filtered warning (execution $EXEC_ID)"

# --- 8. Run an AWS GET action against localstack ---
# Seeded here rather than in itest-up.sh so the fixture sits next to the assertion
# that depends on it. Re-running the script simply adds another instance, which the
# tag filter ignores.
log "Seeding an EC2 instance in localstack"
runtime_container_exists ||
    fail "localstack container '$LOCALSTACK_CONTAINER' not found — run 'make itest-up' first"

# localstack ships its own AMIs; ask for one rather than hardcoding an id that may
# change between image versions.
ami_id=$(runtime_exec "$LOCALSTACK_CONTAINER" awslocal ec2 describe-images \
    --query 'Images[0].ImageId' --output text 2>/dev/null) ||
    fail "failed to list AMIs in localstack"
[ -n "$ami_id" ] && [ "$ami_id" != "None" ] || fail "no AMI available in localstack"

instance_id=$(runtime_exec "$LOCALSTACK_CONTAINER" awslocal ec2 run-instances \
    --image-id "$ami_id" --count 1 --instance-type m5.large \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$AWS_TEST_TAG}]" \
    --query 'Instances[0].InstanceId' --output text 2>/dev/null) ||
    fail "failed to seed an EC2 instance in localstack"
ok "seeded EC2 instance $instance_id"

log "Running 'aws-get' action (list ec2-instances)"
run_action "aws-get" \
    "{\"target_cluster\": \"local\", \"audit_reference_link\": \"ITEST-6\", \"params\": {\"resource\": \"ec2-instances\", \"filters\": \"tag:Name=$AWS_TEST_TAG\"}}"
get_output "$EXEC_ID"

# Assert on the output, not just the status: a read action that succeeds while
# returning nothing would otherwise pass.
echo "$EXEC_OUTPUT" | jq -e --arg id "$instance_id" \
    'any(.resources[]; .InstanceId == $id)' >/dev/null ||
    fail "instance $instance_id not found in aws-get output: $EXEC_OUTPUT"
ok "aws-get action succeeded and returned $instance_id (execution $EXEC_ID)"

# --- 9. Cover the rest of the aws-get resources localstack can serve ---
# The community image has no elb, elbv2 or cloudtrail, so load-balancers,
# load-balancers-classic, target-groups, target-health and cloudtrail-events
# cannot be exercised here — they are covered by unit tests against fakes.
# See integration/README.md.

# assert_aws_get <resource> <extra-params-json> <jq-filter> — runs aws-get and
# checks the output, not just the status: a read that succeeds while returning
# nothing would otherwise pass.
assert_aws_get() {
    local resource=$1 extra=$2 filter=$3

    run_action "aws-get" \
        "{\"target_cluster\": \"local\", \"audit_reference_link\": \"ITEST-7\", \"params\": {\"resource\": \"$resource\"$extra}}"
    get_output "$EXEC_ID"

    echo "$EXEC_OUTPUT" | jq -e "$filter" >/dev/null ||
        fail "aws-get $resource returned unexpected output: $EXEC_OUTPUT"
    ok "aws-get $resource succeeded (execution $EXEC_ID)"
}

# A default localstack already has a VPC, subnets, a route table and a security
# group, so these need no fixture.
log "Running 'aws-get' for the remaining EC2 resources"
for resource in ec2-vpcs ec2-subnets ec2-route-tables ec2-security-groups; do
    assert_aws_get "$resource" "" '.resources | length > 0'
done

# DHCP option sets and hosted zones are not created by default, so both are
# seeded here. Re-running the script adds another of each, which is harmless:
# the assertions only require at least one.
log "Seeding a DHCP options set in localstack"
dhcp_id=$(runtime_exec "$LOCALSTACK_CONTAINER" awslocal ec2 create-dhcp-options \
    --dhcp-configurations 'Key=domain-name-servers,Values=[10.0.0.2]' \
    --tag-specifications "ResourceType=dhcp-options,Tags=[{Key=Name,Value=$AWS_TEST_TAG}]" \
    --query 'DhcpOptions.DhcpOptionsId' --output text 2>/dev/null) ||
    fail "failed to seed a DHCP options set in localstack"
assert_aws_get ec2-dhcp-options "" \
    "any(.resources[]; .DhcpOptionsId == \"$dhcp_id\")"

log "Seeding a Route 53 hosted zone in localstack"
zone_id=$(runtime_exec "$LOCALSTACK_CONTAINER" awslocal route53 create-hosted-zone \
    --name "$AWS_TEST_TAG.example.com" --caller-reference "$AWS_TEST_TAG-$$" \
    --query 'HostedZone.Id' --output text 2>/dev/null) ||
    fail "failed to seed a hosted zone in localstack"
assert_aws_get route53-hosted-zones "" \
    "any(.resources[]; .Id == \"$zone_id\")"

# route53-record-sets is the one read with a required id and a hand-written
# pagination loop, so it is asserted specifically rather than in the loop above.
# A new zone always has its NS and SOA records.
assert_aws_get route53-record-sets ", \"id\": \"$zone_id\"" \
    '[.resources[].Type] | contains(["NS", "SOA"])'

# --- 10. A rejected request must fail the execution, not quietly return more ---
# aws-get refuses a param the resource does not accept. That guarantee is only
# worth having if it survives the whole HTTP path, so it is checked here too.
# run_action_status rather than run_action, because this one must not succeed.
log "Running 'aws-get' with a param the resource does not accept"
read -r status execution_id <<<"$(run_action_status aws-get \
    '{"target_cluster": "local", "audit_reference_link": "ITEST-8", "params": {"resource": "route53-hosted-zones", "filters": "tag:Name=x"}}')"

[ "$status" = "failed" ] ||
    fail "aws-get with an unaccepted param finished as '$status', expected 'failed'"
ok "aws-get rejected an unaccepted param (execution $execution_id)"

# --- 11. Cluster-region allowlist: an out-of-region cluster must be denied ---
# Every step so far ran with ROSA_TA_ALLOWED_CLUSTER_REGIONS unset — the open
# default, where no region is judged at all and each action above was reached on
# its own merits. Restart with an allowlist that excludes the region clusters
# resolve to, so the region gate rejects before the scope; assert the denial in
# the server log (not yet in the API — see worker.Pool.process) for both 'get'
# and 'aws-get'.
assert_out_of_region() {
    local action=$1 body=$2 status execution_id
    read -r status execution_id <<<"$(run_action_status "$action" "$body")"
    [ "$status" = "failed" ] ||
        fail "out-of-region '$action' finished as '$status', expected 'failed'"
    grep "execution_id=$execution_id" "$ACTIVE_SERVER_LOG" | grep -q "is outside the regions this deployment may act on" ||
        fail "no cluster-region denial logged for execution $execution_id — check $ACTIVE_SERVER_LOG"
    ok "out-of-region '$action' denied by the cluster-region gate (execution $execution_id)"
}

log "Restarting server with an allowlist that excludes the clusters' region"
stop_server
export ROSA_TA_ALLOWED_CLUSTER_REGIONS="eu-west-1,eu-central-1"
start_server "$BOUNDARY_SERVER_LOG"
ok "server restarted (allowed cluster regions = $ROSA_TA_ALLOWED_CLUSTER_REGIONS, clusters resolve to $AWS_TEST_REGION)"

log "Running 'get' against an out-of-region cluster (must be denied)"
assert_out_of_region get \
    '{"target_cluster": "local", "audit_reference_link": "ITEST-9", "params": {"version": "v1", "resource": "pods", "namespace": "kube-system"}}'

log "Running 'aws-get' against an out-of-region cluster (must be denied)"
assert_out_of_region aws-get \
    '{"target_cluster": "local", "audit_reference_link": "ITEST-10", "params": {"resource": "ec2-instances"}}'

echo
ok "All integration tests passed."
