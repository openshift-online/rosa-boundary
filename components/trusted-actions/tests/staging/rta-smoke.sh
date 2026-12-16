#!/usr/bin/env bash
# RTA staging smoke test: every read-only action against real stage clusters.
# Runs INSIDE a Boundary task (RTA_SERVER, rta and OCM creds are ambient there);
# see README.md.
#
# Usage: rta-smoke.sh <classic-cluster-id> [hcp-cluster-id] [audit-reference]
#
# The AWS reads must run against BOTH flavors: backplane-cli hands back
# credentials through a different flow for HCP (local SRE assume-role chain)
# than for classic (backplane API), so one flavor passing proves nothing
# about the other. The kube reads run on the classic cluster only.
set -uo pipefail

: "${RTA_SERVER:?not set — this Boundary deployment has no rta_server_url configured}"
[[ $# -ge 1 ]] || {
    echo "usage: $0 <classic-cluster-id> [hcp-cluster-id] [audit-reference]" >&2
    exit 2
}
classic=$1
hcp=${2:-}
audit_reference=${3:-ROSAENG-76793}
[[ -n "$hcp" && "$hcp" == "$classic" ]] && {
    echo "classic and hcp cluster ids are identical — pass an HCP cluster or omit the argument" >&2
    exit 2
}
TMP_ERR=$(mktemp)
TMP_OUT=$(mktemp)
trap 'rm -f "$TMP_ERR" "$TMP_OUT"' EXIT
fail=0
CURRENT="" # cluster the run helpers target; set before each block
ID=""      # last value extracted by run_id

# run <name> <rta args...> — run to completion against $CURRENT; print one
# line. On failure the server's Reason: line (from the execution summary on
# stdout) and the CLI's error line are the detail.
run() {
    local name=$1
    shift
    local reason
    if rta action run "$@" --cluster "$CURRENT" --audit-reference-link "$audit_reference" >"$TMP_OUT" 2>"$TMP_ERR"; then
        echo "ok: $name"
    else
        # The CLI's error line omits the reason when the server left the
        # output message empty; the execution summary on stdout carries the
        # server's Reason: line instead.
        reason=$(sed -n 's/^Reason: *//p' "$TMP_OUT" | tail -n 1)
        echo "FAIL: $name (${reason:+reason: $reason; }$(tail -n 2 "$TMP_ERR" | tr '\n' ' '))"
        fail=$((fail + 1))
    fi
}

# show <name> <jq-count> <jq-sample> <rta args...> — like run, but captures
# the -o json result and prints a sample: the row count and up to three
# values extracted by the jq filter, so a passing step shows real data from
# the cluster instead of just an exit code.
show() {
    local name=$1 count=$2 sample=$3
    shift 3
    local out status n s
    if ! out=$(rta action run -o json "$@" --cluster "$CURRENT" --audit-reference-link "$audit_reference" 2>"$TMP_ERR"); then
        echo "FAIL: $name ($(tail -n 2 "$TMP_ERR" | tr '\n' ' '))"
        fail=$((fail + 1))
        return 1
    fi
    status=$(jq -r '.execution.status // empty' <<<"$out" 2>/dev/null)
    if [[ "$status" != "succeeded" ]]; then
        echo "FAIL: $name (execution status: ${status:-unparsable})"
        fail=$((fail + 1))
        return 1
    fi
    n=$(jq -r "$count" <<<"$out" 2>/dev/null)
    s=$(jq -r "$sample" <<<"$out" 2>/dev/null | head -n 3 | paste -sd, -)
    echo "ok: $name — $n rows: ${s:-<none>}"
}

# run_id <name> <jq-filter> <rta args...> — like run, but captures the -o json
# result, applies the jq filter and leaves the match in $ID. Fails when the
# command or the execution fails; a succeeded-but-empty listing is ok and
# leaves $ID empty, which skips (visibly) the dependent read.
run_id() {
    local name=$1 filter=$2
    shift 2
    local out status
    ID=""
    if ! out=$(rta action run -o json "$@" --cluster "$CURRENT" --audit-reference-link "$audit_reference" 2>/dev/null); then
        echo "FAIL: $name (command failed)"
        fail=$((fail + 1))
        return 1
    fi
    status=$(jq -r '.execution.status // empty' <<<"$out" 2>/dev/null)
    if [[ "$status" != "succeeded" ]]; then
        echo "FAIL: $name (execution status: ${status:-unparsable})"
        fail=$((fail + 1))
        return 1
    fi
    # A succeeded listing with no rows is not a failure — the dependent read
    # is skipped instead — but it is reported so the skip is explainable.
    ID=$(jq -r "$filter" <<<"$out" 2>/dev/null)
    if [[ -z "$ID" || "$ID" == "null" ]]; then
        ID=""
        echo "ok: $name (empty result)"
        return 0
    fi
    echo "ok: $name"
}

aws_get_all() { # every aws-get resource for $CURRENT, incl. id-chained ones
    local r zone tg
    for r in ec2-vpcs ec2-subnets ec2-route-tables ec2-security-groups ec2-dhcp-options \
        load-balancers load-balancers-classic cloudtrail-events; do
        run "aws-get/$r" aws-get --param "resource=$r"
    done
    show aws-get/ec2-instances '.output.resources | length' \
        '.output.resources[] | "\(.InstanceId) (\(.State.Name))"' \
        aws-get --param resource=ec2-instances
    # These two are counted steps whose captured output also feeds the
    # id-required reads, so each runs once, not once for the report and once
    # for the probe.
    run_id aws-get/route53-hosted-zones '.output.resources[0].Id // empty' \
        aws-get --param resource=route53-hosted-zones
    zone=$ID
    run_id aws-get/target-groups '.output.resources[0].TargetGroupArn // empty' \
        aws-get --param resource=target-groups
    tg=$ID
    if [[ -n "$zone" ]]; then
        run aws-get/route53-record-sets aws-get --param resource=route53-record-sets --param "id=$zone"
    else
        echo "skip: aws-get/route53-record-sets (no hosted zone id)"
    fi
    if [[ -n "$tg" ]]; then
        run aws-get/target-health aws-get --param resource=target-health --param "id=$tg"
    else
        echo "skip: aws-get/target-health (no target group arn)"
    fi
}

if curl -fsS "$RTA_SERVER/health" >/dev/null; then
    echo "ok: health"
else
    echo "FAIL: health"
    fail=$((fail + 1))
fi
if rta action list >/dev/null; then
    echo "ok: catalog"
else
    echo "FAIL: catalog"
    fail=$((fail + 1))
fi

echo "== kube reads (cluster $classic)"
CURRENT=$classic
run get/pods get --param resource=pods --param namespace=openshift-monitoring
run logs logs --param namespace=openshift-monitoring --param name=prometheus-k8s-0 --param container=prometheus --param tail_lines=50
show describe-nodes '.output.resources | length' '.output.resources[].name' describe-nodes
run get-pull-secret-email get-pull-secret-email
run list-alerts list-alerts

echo "== aws reads, classic flow (cluster $classic)"
CURRENT=$classic
aws_get_all

if [[ -n "$hcp" ]]; then
    echo "== aws reads, HCP flow (cluster $hcp)"
    CURRENT=$hcp
    aws_get_all
else
    echo "SKIP: no HCP cluster given — AWS actions have a different access flow on HCP; pass an hcp-cluster-id to cover it"
fi

# negative: a param the resource rejects must fail, not return a wider result
if rta action run aws-get --cluster "$classic" --audit-reference-link "$audit_reference" --param resource=route53-hosted-zones --param filters=x >/dev/null 2>&1; then
    echo "FAIL: rejected param succeeded"
    fail=$((fail + 1))
else
    echo "ok: rejected param"
fi

echo
if ((fail != 0)); then
    echo "$fail FAILED"
    exit 1
fi
echo "ALL PASSED"
