#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
    SCRIPT="${REPO_ROOT}/utils/rosa-boundary-backplane-expiry.sh"
    TEST_ROOT="${BATS_TEST_TMPDIR}/expiry-${BATS_TEST_NUMBER}"
    mkdir --parents "${TEST_ROOT}/home/.kube"
    KUBECONFIG_FILE="${TEST_ROOT}/home/.kube/config"
    command -v yq >/dev/null || skip "yq is not installed"
}

jwt() {
    local payload
    payload=$(jq --compact-output --null-input --argjson exp "$1" '{iss: "https://sso.example", sub: "me", exp: $exp}' |
        base64 --wrap=0 | tr '+/' '-_' | tr --delete '=')
    printf 'h.%s.s' "${payload}"
}

write_kubeconfig() {
    local exp="$1" current="${2:-ctx-bp}"
    cat >"${KUBECONFIG_FILE}" <<YAML
apiVersion: v1
kind: Config
current-context: ${current}
clusters:
- name: bp
  cluster: {server: "https://api.backplane.openshift.com/cluster/aaa"}
- name: plain
  cluster: {server: "https://api.example.com:6443"}
users:
- name: u-bp
  user: {token: "$(jwt "${exp}")"}
- name: u-plain
  user: {token: "$(jwt "${exp}")"}
contexts:
- {name: ctx-bp, context: {cluster: bp, user: u-bp}}
- {name: ctx-plain, context: {cluster: plain, user: u-plain}}
YAML
}

# Run the check at each listed fake time (seconds), printing stderr only.
check_at() {
    local times="$*"
    run env HOME="${TEST_ROOT}/home" KUBECONFIG="${KUBECONFIG_FILE}" TIMES="${times}" bash -c '
        source "$1"
        for t in ${TIMES}; do
            NOW=${t}
            __rb_bp_now() { echo "${NOW}"; }
            __rb_bp_check
        done
    ' bash "${SCRIPT}" 2>&1
}

@test "warns once when the current Backplane context token has expired" {
    write_kubeconfig 1000
    check_at 2000
    [ "${status}" -eq 0 ]
    [[ "${output}" == *'context "ctx-bp" expired at'* ]]
    [[ "${output}" == *"may be rejected"* ]]
    [[ "${output}" != *"401"* ]]
    [[ "${output}" == *"session credentials configure ocm <session-id> --auto-renew"* ]]
    [[ "${output}" == *"session join <session-id> --renew-ocm"* ]]
}

@test "stays silent while the token is still valid" {
    write_kubeconfig 5000
    check_at 2000 2100
    [ -z "${output}" ]
}

@test "ignores an expired token when the current context is not Backplane" {
    write_kubeconfig 1000 ctx-plain
    check_at 2000
    [ -z "${output}" ]
}

@test "checks at most once per interval and does not repeat the same warning" {
    write_kubeconfig 1000
    check_at 2000 2005 2100 2200
    [ "$(grep -c 'expired at' <<<"${output}")" -eq 1 ]
}

@test "warns again after a renewal and a later lapse" {
    write_kubeconfig 1000
    check_at 2000
    [ "$(grep -c 'expired at' <<<"${output}")" -eq 1 ]
    first="${output}"
    write_kubeconfig 3000
    check_at 2100 2200
    [ -z "${output}" ]
    write_kubeconfig 2150
    check_at 2300 2400
    [ "$(grep -c 'expired at' <<<"${output}")" -eq 1 ]
    [[ "${first}" != "" ]]
}

@test "is silent without a kubeconfig or with an unreadable one" {
    check_at 2000
    [ -z "${output}" ]
    printf 'clusters: [unterminated\n' >"${KUBECONFIG_FILE}"
    check_at 2000
    [ -z "${output}" ]
}

@test "preserves the exit status seen by the prompt" {
    write_kubeconfig 1000
    run env HOME="${TEST_ROOT}/home" KUBECONFIG="${KUBECONFIG_FILE}" bash -c '
        source "$1"
        __rb_bp_now() { echo 2000; }
        (exit 7)
        __rb_bp_check 2>/dev/null
        echo "status=$?"
    ' bash "${SCRIPT}"
    [[ "${output}" == *"status=7"* ]]
}

@test "registers the prompt hook only in interactive shells" {
    run env HOME="${TEST_ROOT}/home" bash --norc --noprofile -c 'source "$1"; echo "pc=[${PROMPT_COMMAND:-}]"' bash "${SCRIPT}"
    [ "${output}" = "pc=[]" ]
    run env HOME="${TEST_ROOT}/home" bash --norc --noprofile -i -c 'PROMPT_COMMAND="echo existing"; source "$1"; source "$1"; echo "pc=[${PROMPT_COMMAND}]"' bash "${SCRIPT}"
    [[ "${output}" == *"pc=[__rb_bp_check;echo existing]"* ]]
}
