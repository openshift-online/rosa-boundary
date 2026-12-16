#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
    HELPER="${REPO_ROOT}/utils/rosa-boundary-credential-helper"
    TEST_ROOT="${BATS_TEST_TMPDIR}/credential-helper-${BATS_TEST_NUMBER}"
    OCM_DIR="${TEST_ROOT}/ocm"
    KUBE_DIR="${TEST_ROOT}/kube"
    STUBS="${TEST_ROOT}/bin"
    login_pid=""
    mkdir --parents "${OCM_DIR}" "${KUBE_DIR}" "${STUBS}"

    cat >"${STUBS}/stty" <<'STUB'
#!/bin/bash
exit 0
STUB
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
if [[ "${OCM_TEST_RESULT:-success}" == success ]]; then
    jq --exit-status '.access_token != "" and .url != ""' "${OCM_CONFIG}" >/dev/null || exit 1
    if [[ -n "${OCM_TEST_GATE:-}" ]]; then
        touch "${OCM_TEST_GATE}.ready"
        read -r _ <"${OCM_TEST_GATE}"
    fi
else
    printf 'sensitive account response\n'
    exit 1
fi
STUB
    chmod 0755 "${STUBS}/stty" "${STUBS}/ocm"
}

request() {
    jq --compact-output --null-input \
        --arg access_token "$1" \
        --arg url "${2:-https://api.openshift.com}" \
        '{access_token: $access_token, url: $url}' |
        base64 --wrap=0
}

run_configure() {
    local encoded_request="$1"
    shift
    run credential_op "${encoded_request}" configure "$@"
}

credential_op() {
    local encoded="$1" operation="$2"
    shift 2
    env PATH="${STUBS}:${PATH}" "$@" bash -c '
        source "$1"
        OCM_CONFIG_DIR="$2"
        KUBECONFIG_DIR="$3"
        main "$4" ocm
    ' bash "${HELPER}" "${OCM_DIR}" "${KUBE_DIR}" "${operation}" <<<"${encoded}"
}

generation_request() {
    jq -cn --arg token "$1" --arg gen "$2" --arg expected "${3:-}" '
        {access_token: $token, url: "https://api.openshift.com", generation: $gen} +
        (if $expected == "" then {} else {expected_generation: $expected} end)
    ' | base64 --wrap=0
}

run_clear() {
    run env PATH="${STUBS}:${PATH}" "$@" bash -c '
        source "$1"
        OCM_CONFIG_DIR="$2"
        KUBECONFIG_DIR="$3"
        clear_ocm
    ' bash "${HELPER}" "${OCM_DIR}" "${KUBE_DIR}"
}

@test "helper is safely sourceable and rejects arbitrary operations" {
    run bash -c 'source "$1"; printf "sourced\n"' bash "${HELPER}"
    [ "${status}" -eq 0 ]
    [ "${output}" = sourced ]

    run bash "${HELPER}" configure other
    [ "${status}" -eq 2 ]
    [[ "${output}" != *READY* ]]
}

@test "configure writes a minimal mode-0600 OCM configuration" {
    token='raw-token-canary-success'
    encoded="$(request "${token}")"
    run_configure "${encoded}"

    [ "${status}" -eq 0 ]
    [[ "${output}" == *"__ROSA_BOUNDARY_CREDENTIAL_OCM_GENERATIONS_V1__"*"__ROSA_BOUNDARY_CREDENTIAL_OCM_READY__"* ]]
    [[ "${output}" == *"__ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__"* ]]
    [[ "${output}" != *"${token}"* ]]
    [[ "${output}" != *"${encoded}"* ]]
    [ "$(stat --format='%a' "${OCM_DIR}/ocm.json")" = 600 ]
    run jq --exit-status '
        (keys | sort) == ["access_token", "client_id", "scopes", "token_url", "url"] and
        .access_token == "raw-token-canary-success" and
        .client_id == "ocm-cli" and
        .scopes == ["openid"] and
        .url == "https://api.openshift.com" and
        (has("refresh_token") | not)
    ' "${OCM_DIR}/ocm.json"
    [ "${status}" -eq 0 ]
}

@test "configure rejects invalid base64 without leaking it" {
    encoded='not-base64-token-canary!'
    run_configure "${encoded}"
    [ "${status}" -ne 0 ]
    [[ "${output}" != *"${encoded}"* ]]
    [ ! -e "${OCM_DIR}/ocm.json" ]
}

@test "configure rejects malformed and non-object JSON" {
    for body in '{' '[]' '"value"' '{"access_token":"a","url":"https://api.openshift.com"} {"access_token":"b","url":"https://api.openshift.com"}'; do
        run_configure "$(printf '%s' "${body}" | base64 --wrap=0)"
        [ "${status}" -ne 0 ]
        [ ! -e "${OCM_DIR}/ocm.json" ]
    done
}

@test "configure rejects extra refresh offline and unknown fields" {
    for field in refresh_token offline_token token extra; do
        body="$(jq --compact-output --null-input --arg field "${field}" \
            '{access_token:"raw-token-canary",url:"https://api.openshift.com"} + {($field):"forbidden-canary"}')"
        encoded="$(printf '%s' "${body}" | base64 --wrap=0)"
        run_configure "${encoded}"
        [ "${status}" -ne 0 ]
        [[ "${output}" != *raw-token-canary* ]]
        [[ "${output}" != *forbidden-canary* ]]
        [[ "${output}" != *"${encoded}"* ]]
    done
}

@test "configure accepts only approved canonical OCM URLs" {
    for url in \
        https://api.openshift.com \
        https://api.stage.openshift.com \
        https://api.integration.openshift.com; do
        run_configure "$(request token "${url}")"
        [ "${status}" -eq 0 ]
        [ "$(jq --raw-output .url "${OCM_DIR}/ocm.json")" = "${url}" ]
    done

    for url in production http://api.openshift.com https://attacker.example $'https://api.openshift.com\n'; do
        run_configure "$(request token "${url}")"
        [ "${status}" -ne 0 ]
    done
}

@test "validation failure preserves the previous configuration and sanitizes output" {
    printf '%s\n' '{"access_token":"old-working-token"}' >"${OCM_DIR}/ocm.json"
    encoded="$(request raw-token-canary-failed)"
    run_configure "${encoded}" OCM_TEST_RESULT=failure

    [ "${status}" -ne 0 ]
    [ "$(cat "${OCM_DIR}/ocm.json")" = '{"access_token":"old-working-token"}' ]
    [[ "${output}" != *raw-token-canary-failed* ]]
    [[ "${output}" != *"${encoded}"* ]]
    [[ "${output}" != *"sensitive account response"* ]]
    [[ "${output}" == *"OCM credential validation failed"* ]]
    [ -z "$(find "${OCM_DIR}" -name '.rosa-boundary-credential-*' -print -quit)" ]
}

@test "installation failure preserves the previous configuration and does not report success" {
    printf '%s\n' '{"access_token":"old-working-token"}' >"${OCM_DIR}/ocm.json"
    cat >"${STUBS}/mv" <<'STUB'
#!/bin/bash
exit 1
STUB
    chmod 0755 "${STUBS}/mv"

    run_configure "$(request replacement-token)"

    [ "${status}" -ne 0 ]
    [ "$(cat "${OCM_DIR}/ocm.json")" = '{"access_token":"old-working-token"}' ]
    [[ "${output}" == *"unable to install OCM configuration"* ]]
    [[ "${output}" != *"__ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__"* ]]
    [ -z "$(find "${OCM_DIR}" -name '.rosa-boundary-credential-*' ! -name '.rosa-boundary-credential-lock' -print -quit)" ]
}

@test "configure bounds request input and restores terminal echo" {
    cat >"${STUBS}/stty" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >>"${TEST_ROOT}/stty.log"
STUB
    chmod 0755 "${STUBS}/stty"
    run_configure "$(head --bytes=65537 /dev/zero | tr '\0' A)"
    [ "${status}" -ne 0 ]
    [ "$(sed --quiet '1p' "${TEST_ROOT}/stty.log")" = -echo ]
    [ "$(sed --quiet '2p' "${TEST_ROOT}/stty.log")" = echo ]
}

@test "configure starts after one line while ECS stdin remains open" {
    encoded="$(request token-with-open-stdin)"
    fifo="${TEST_ROOT}/stdin.fifo"
    mkfifo "${fifo}"

    # The helper must return as soon as it has read one line, even though the
    # writer keeps stdin open. Give generous headroom for the configure path
    # (jq/base64/sourcing) under load while staying well below the writer's
    # hold time, so a timeout still proves the helper did not block on EOF.
    run env PATH="${STUBS}:${PATH}" timeout 10 bash -c '
        { printf "%s\n" "$5"; sleep 30; } >"$1" &
        writer=$!
        bash -c '\''
            source "$1"
            OCM_CONFIG_DIR="$2"
            KUBECONFIG_DIR="$3"
            main configure ocm
        '\'' bash "$2" "$3" "$4" <"$1"
        result=$?
        kill "${writer}" 2>/dev/null || true
        wait "${writer}" 2>/dev/null || true
        exit "${result}"
    ' bash "${fifo}" "${HELPER}" "${OCM_DIR}" "${KUBE_DIR}" "${encoded}"

    [ "${status}" -eq 0 ]
    [[ "${output}" == *"__ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__"* ]]
}

@test "clear removes OCM helper state and credential-bearing kubeconfig idempotently" {
    touch "${OCM_DIR}/ocm.json" \
        "${OCM_DIR}/.rosa-boundary-credential-request.old" \
        "${OCM_DIR}/.rosa-boundary-credential-candidate.old" \
        "${KUBE_DIR}/config"

    run_clear
    [ "${status}" -eq 0 ]
    [ "${output}" = __ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__ ]
    [ -z "$(find "${OCM_DIR}" -type f ! -name '.rosa-boundary-credential-lock' ! -name '.rosa-boundary-credential-clear-epoch' -print -quit)" ]
    [ ! -e "${KUBE_DIR}/config" ]

    run_clear
    [ "${status}" -eq 0 ]
}

@test "renew installs only the current generation and strips metadata" {
    first=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    next=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    last=cccccccccccccccccccccccccccccccc
    run_configure "$(generation_request initial-token "${first}")"
    [ "${status}" -eq 0 ]
    run credential_op "$(generation_request bad-token "${next}" "${first}")" renew OCM_TEST_RESULT=failure
    [ "${status}" -ne 0 ]
    [[ "${output}" != *bad-token* ]]
    [ "$(jq -r .access_token "${OCM_DIR}/ocm.json")" = initial-token ]
    run credential_op "$(generation_request renewed-token "${next}" "${first}")" renew
    [ "${status}" -eq 0 ]
    [[ "${output}" != *renewed-token* ]]
    jq -e '.access_token == "renewed-token" and (has("generation") | not)' "${OCM_DIR}/ocm.json"
    run credential_op "$(generation_request stale-token "${last}" "${first}")" renew
    [ "${status}" -ne 0 ]
    [[ "${output}" == *"generation changed"* ]]
    [ "$(jq -r .access_token "${OCM_DIR}/ocm.json")" = renewed-token ]
    run_configure "$(request manual-token)"
    [ "${status}" -eq 0 ]
    run credential_op "$(generation_request stale-token "${last}" "${next}")" renew
    [ "${status}" -ne 0 ]
    [ "$(jq -r .access_token "${OCM_DIR}/ocm.json")" = manual-token ]
}

@test "clear wins while a renewal is validating" {
    first=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    next=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    run_configure "$(generation_request initial-token "${first}")"
    [ "${status}" -eq 0 ]
    gate="${TEST_ROOT}/release"
    mkfifo "${gate}"
    credential_op "$(generation_request delayed-token "${next}" "${first}")" renew OCM_TEST_GATE="${gate}" >"${TEST_ROOT}/renew.log" 2>&1 &
    worker=$!
    for ((i = 0; i < 100; ++i)); do
        [[ -f "${gate}.ready" ]] && break
        sleep 0.02
    done
    if [[ ! -f "${gate}.ready" ]]; then
        kill "${worker}" 2>/dev/null || true
        wait "${worker}" || true
        return 1
    fi
    run_clear
    printf 'continue\n' >"${gate}"
    [ "${status}" -eq 0 ]
    ! wait "${worker}"
    [ ! -e "${OCM_DIR}/ocm.json" ]
    grep -q 'generation changed' "${TEST_ROOT}/renew.log"
    ! grep -Eq 'delayed-token|SUCCESS__' "${TEST_ROOT}/renew.log"
}

run_login() {
    run env PATH="${STUBS}:${PATH}" "$@" bash -c '
        source "$1"
        OCM_CONFIG_DIR="$2"
        KUBECONFIG_DIR="$3"
        BACKPLANE_LOGIN_TIMEOUT="${5:-40}"
        login_backplane "$4"
    ' bash "${HELPER}" "${OCM_DIR}" "${KUBE_DIR}" "${CLUSTER_ID-2abc}" "${LOGIN_TIMEOUT:-40}"
}

stub_backplane() {
    cat >"${STUBS}/ocm" <<STUB
#!/bin/bash
[[ "\$1 \$2" == "backplane login" ]] || exit 2
printf 'sensitive cluster detail\\n'
exit ${1}
STUB
    chmod 0755 "${STUBS}/ocm"
}

@test "backplane login succeeds with OCM configured" {
    stub_backplane 0
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"__ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__"* ]]
    [[ "${output}" != *"sensitive"* ]]
}

@test "backplane login failure reports Backplane's last lines" {
    stub_backplane 1
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login
    [ "${status}" -ne 0 ]
    [[ "${output}" != *"SUCCESS"* ]]
    [[ "${output}" == *"__ROSA_BOUNDARY_BACKPLANE_MESSAGE__ sensitive cluster detail"* ]]
}

@test "backplane login failure message is capped and sanitized" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
for n in 1 2 3 4 5; do printf 'line %s\n' "${n}"; done
printf '\033[31mred\033[0m bell\a %0400d\n' 0
exit 1
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login
    [ "${status}" -ne 0 ]
    [ "$(grep -c '__ROSA_BOUNDARY_BACKPLANE_MESSAGE__' <<<"${output}")" -eq 3 ]
    [[ "${output}" != *"line 1"* && "${output}" != *"line 2"* ]]
    [[ "${output}" == *"line 5"* ]]
    [[ "${output}" != *$'\033'* && "${output}" != *$'\a'* ]]
    ! grep -E "MESSAGE__ .{301,}" <<<"${output}"
}

@test "backplane login failure removes partial kubeconfig" {
    stub_backplane 1
    printf '{}' >"${OCM_DIR}/ocm.json"
    printf 'partial' >"${KUBE_DIR}/config"
    run_login
    [ "${status}" -ne 0 ]
    [ ! -e "${KUBE_DIR}/config" ]
}

@test "backplane login times out when Backplane hangs" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
sleep 30
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    SECONDS=0
    LOGIN_TIMEOUT=1 run_login
    [ "${status}" -ne 0 ]
    [ "${SECONDS}" -lt 15 ]
    [[ "${output}" != *"SUCCESS"* ]]
}

@test "backplane login requires OCM credentials" {
    stub_backplane 0
    run_login
    [ "${status}" -ne 0 ]
    [[ "${output}" != *"SUCCESS"* ]]
}

@test "backplane login passes the cluster ID to Backplane unmodified" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
printf '%s|%s\n' "$3" "$4" >"${OCM_ARGS_FILE}"
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    CLUSTER_ID='my-cluster.1' run_login OCM_ARGS_FILE="${TEST_ROOT}/args"
    [ "${status}" -eq 0 ]
    [ "$(cat "${TEST_ROOT}/args")" = '--|my-cluster.1' ]
}

@test "backplane login passes IDs that look like options or shell syntax unmodified after --" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
printf '%s|%s\n' "$3" "$4" >"${OCM_ARGS_FILE}"
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    for id in '--help' 'a b' 'foo;bar' '$(touch pwned)' "it's"; do
        CLUSTER_ID="${id}" run_login OCM_ARGS_FILE="${TEST_ROOT}/args"
        [ "${status}" -eq 0 ]
        [ "$(cat "${TEST_ROOT}/args")" = "--|${id}" ]
    done
    [ ! -e pwned ]
}

@test "backplane diagnostics cannot forge protocol markers" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
printf "failed to get cluster '__ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__'\n"
printf 'x __ROSA_BOUNDARY_CREDENTIAL_OCM_READY__ __ROSA_BOUNDARY_CREDENTIAL_OCM_GENERATIONS_V1__\n'
printf '__ROSA_BOUNDARY_CREDENTIAL_OCM_SUC\001CESS__\n'
exit 1
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login
    [ "${status}" -ne 0 ]
    [[ "${output}" != *"__ROSA_BOUNDARY_CREDENTIAL_OCM_"* ]]
    [[ "${output}" == *"__ROSA_BOUNDARY_BACKPLANE_MESSAGE__ failed to get cluster '[marker]'"* ]]
}

@test "backplane login that outlives clear leaves no kubeconfig and fails" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
printf 'late' >"${STUB_KUBE_DIR}/config"
rm --force -- "${STUB_OCM_DIR}/ocm.json"
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login STUB_KUBE_DIR="${KUBE_DIR}" STUB_OCM_DIR="${OCM_DIR}"
    [ "${status}" -ne 0 ]
    [[ "${output}" != *"SUCCESS"* ]]
    [ ! -e "${KUBE_DIR}/config" ]
}

@test "backplane login keeps the kubeconfig when OCM credentials remain" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
printf 'kept' >"${STUB_KUBE_DIR}/config"
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login STUB_KUBE_DIR="${KUBE_DIR}"
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"__ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__"* ]]
    [ "$(cat "${KUBE_DIR}/config")" = kept ]
}

@test "backplane login rejected when clear and reconfigure happen before it ends" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
bash -c 'source "$1"; OCM_CONFIG_DIR="$2"; KUBECONFIG_DIR="$3"; clear_ocm' bash \
    "${STUB_HELPER}" "${STUB_OCM_DIR}" "${STUB_KUBE_DIR}" >/dev/null
printf 'late' >"${STUB_KUBE_DIR}/config"
printf '{}' >"${STUB_OCM_DIR}/ocm.json"
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login STUB_HELPER="${HELPER}" STUB_KUBE_DIR="${KUBE_DIR}" STUB_OCM_DIR="${OCM_DIR}"
    [ "${status}" -ne 0 ]
    [[ "${output}" != *"SUCCESS"* ]]
    [ ! -e "${KUBE_DIR}/config" ]
}

@test "backplane login survives a credential renewal that is not a clear" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
printf '{"renewed":true}' >"${STUB_OCM_DIR}/ocm.json"
printf 'kept' >"${STUB_KUBE_DIR}/config"
STUB
    chmod 0755 "${STUBS}/ocm"
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_login STUB_KUBE_DIR="${KUBE_DIR}" STUB_OCM_DIR="${OCM_DIR}"
    [ "${status}" -eq 0 ]
    [ "$(cat "${KUBE_DIR}/config")" = kept ]
}

@test "clear removes credentials but keeps the epoch file and advances it" {
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_clear
    [ "${status}" -eq 0 ]
    [ ! -e "${OCM_DIR}/ocm.json" ]
    first="$(cat "${OCM_DIR}/.rosa-boundary-credential-clear-epoch")"
    [ -n "${first}" ]
    printf '{}' >"${OCM_DIR}/ocm.json"
    run_clear
    [ "$(cat "${OCM_DIR}/.rosa-boundary-credential-clear-epoch")" != "${first}" ]
}

# Keep the login in its own session so TERM targets its process group on both
# Linux and macOS, without depending on the Linux setsid executable.
start_interruptible_login() {
    command -v python3 >/dev/null || { echo 'Termination tests require python3 on PATH' >&2; return 1; }
    printf '{}' >"${OCM_DIR}/ocm.json"
    state="${TEST_ROOT}/state"
    mkdir -p "${state}"
    PATH="${STUBS}:${PATH}" STUB_STATE="${state}" STUB_KUBE_DIR="${KUBE_DIR}" \
        python3 -c 'import os, sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' bash -c '
            source "$1"
            OCM_CONFIG_DIR="$2"
            KUBECONFIG_DIR="$3"
            login_backplane 2abc
        ' bash "${HELPER}" "${OCM_DIR}" "${KUBE_DIR}" >"${state}/login.log" 2>&1 3>&- &
    login_pid=$!
}

wait_for_login_marker() {
    local marker="$1"
    for _ in $(seq 1 100); do
        [[ -e "${state}/${marker}" ]] && return 0
        kill -0 "${login_pid}" 2>/dev/null || break
        sleep 0.1
    done
    echo "Login did not reach ${marker}; launcher output:" >&2
    cat "${state}/login.log" >&2
    return 1
}

terminate_login() {
    local rc=0
    kill -TERM -- "-${login_pid}"
    # GNU timeout may put the stub in a separate group. Let the stub exit
    # after TERM is sent so Bash can finish the substitution and run its trap.
    : >"${state}/finish"
    wait "${login_pid}" || rc=$?
    unset login_pid
    [ "${rc}" -eq 143 ]
}

teardown() {
    if [[ -n "${login_pid:-}" ]]; then
        kill -TERM -- "-${login_pid}" 2>/dev/null || kill -TERM "${login_pid}" 2>/dev/null || true
        : >"${state}/go"
        : >"${state}/finish"
        wait "${login_pid}" 2>/dev/null || true
    fi
}

@test "terminated backplane login removes a kubeconfig written after a clear" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
: >"${STUB_STATE}/started"
while [[ ! -e "${STUB_STATE}/go" ]]; do sleep 0.1; done
printf 'late' >"${STUB_KUBE_DIR}/config"
: >"${STUB_STATE}/written"
while [[ ! -e "${STUB_STATE}/finish" ]]; do sleep 0.1; done
STUB
    chmod 0755 "${STUBS}/ocm"
    start_interruptible_login
    wait_for_login_marker started
    run_clear
    [ "${status}" -eq 0 ]
    : >"${state}/go"
    wait_for_login_marker written
    [ -e "${KUBE_DIR}/config" ]
    terminate_login
    [ ! -e "${KUBE_DIR}/config" ]
}

@test "terminated backplane login removes its kubeconfig even without a clear" {
    cat >"${STUBS}/ocm" <<'STUB'
#!/bin/bash
printf 'partial' >"${STUB_KUBE_DIR}/config"
: >"${STUB_STATE}/written"
while [[ ! -e "${STUB_STATE}/finish" ]]; do sleep 0.1; done
STUB
    chmod 0755 "${STUBS}/ocm"
    start_interruptible_login
    wait_for_login_marker written
    [ -e "${KUBE_DIR}/config" ]
    terminate_login
    [ ! -e "${KUBE_DIR}/config" ]
}

jwt() {
    local payload
    payload=$(jq --compact-output --null-input --arg iss "$1" --arg sub "$2" '{iss: $iss, sub: $sub}' |
        base64 --wrap=0 | tr '+/' '-_' | tr --delete '=')
    printf 'header.%s.%s' "${payload}" "${3:-sig}"
}

write_backplane_kubeconfig() {
    local iss=https://sso.example/realms/test
    cat >"${KUBE_DIR}/config" <<YAML
apiVersion: v1
kind: Config
current-context: ctx-stage
clusters:
- name: bp-prod
  cluster: {server: "https://api.backplane.openshift.com/cluster/aaa"}
- name: bp-stage
  cluster: {server: "https://api.stage.backplane.openshift.com/cluster/bbb"}
- name: plain
  cluster: {server: "https://api.example.com:6443"}
users:
- name: u-prod
  user: {token: "$(jwt "${iss}" me old-prod)"}
- name: u-stage
  user: {token: "$(jwt "${iss}" me old-stage)"}
- name: u-other-subject
  user: {token: "$(jwt "${iss}" someone-else old-other)"}
- name: u-opaque
  user: {token: "opaque-static-token"}
- name: u-plain
  user: {token: "$(jwt "${iss}" me old-plain)"}
contexts:
- {name: ctx-prod, context: {cluster: bp-prod, user: u-prod}}
- {name: ctx-stage, context: {cluster: bp-stage, user: u-stage}}
- {name: ctx-other, context: {cluster: bp-prod, user: u-other-subject}}
- {name: ctx-opaque, context: {cluster: bp-stage, user: u-opaque}}
- {name: ctx-plain, context: {cluster: plain, user: u-plain}}
YAML
    chmod 0600 "${KUBE_DIR}/config"
}

kube_token() {
    U="$1" yq '.users[] | select(.name == strenv(U)) | .user.token' "${KUBE_DIR}/config"
}

renew_with() {
    first=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    next=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    run_configure "$(generation_request "$(jwt "${INITIAL_ISS:-https://sso.example/realms/test}" me initial)" "${first}")"
    [ "${status}" -eq 0 ]
    new_token="$1"
    run credential_op "$(generation_request "${new_token}" "${next}" "${first}")" renew
}

@test "renew refreshes the token in the user's Backplane contexts only" {
    command -v yq >/dev/null || skip "yq is not installed"
    write_backplane_kubeconfig
    before=$(yq '.' "${KUBE_DIR}/config")
    renew_with "$(jwt https://sso.example/realms/test me fresh)"
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"__ROSA_BOUNDARY_CREDENTIAL_OCM_SUCCESS__"* ]]
    [[ "${output}" != *fresh* ]]
    [ "$(kube_token u-prod)" = "$(jwt https://sso.example/realms/test me fresh)" ]
    [ "$(kube_token u-stage)" = "$(jwt https://sso.example/realms/test me fresh)" ]
    [ "$(kube_token u-other-subject)" = "$(jwt https://sso.example/realms/test someone-else old-other)" ]
    [ "$(kube_token u-opaque)" = opaque-static-token ]
    [ "$(kube_token u-plain)" = "$(jwt https://sso.example/realms/test me old-plain)" ]
    # Only tokens differ: contexts, clusters and current-context are untouched.
    after=$(yq '.' "${KUBE_DIR}/config")
    [ "$(yq '.current-context' "${KUBE_DIR}/config")" = ctx-stage ]
    [ "$(yq '.contexts | length' "${KUBE_DIR}/config")" -eq 5 ]
    diff <(yq 'del(.users)' <<<"${before}") <(yq 'del(.users)' <<<"${after}")
    [ "$(stat -c %a "${KUBE_DIR}/config")" = 600 ]
    [ -z "$(find "${KUBE_DIR}" -name '.config.refresh.*' -print -quit)" ]
}

@test "renew leaves the kubeconfig alone when the new token is for another issuer or user" {
    command -v yq >/dev/null || skip "yq is not installed"
    write_backplane_kubeconfig
    before=$(cat "${KUBE_DIR}/config")
    export INITIAL_ISS=https://sso.example/realms/neutral
    renew_with "$(jwt https://sso.example/realms/other me fresh)"
    [ "${status}" -eq 0 ]
    [ "$(cat "${KUBE_DIR}/config")" = "${before}" ]
    renew_with "not-a-jwt"
    [ "${status}" -eq 0 ]
    [ "$(cat "${KUBE_DIR}/config")" = "${before}" ]
}

@test "renew succeeds without a kubeconfig and does not create one" {
    command -v yq >/dev/null || skip "yq is not installed"
    renew_with "$(jwt https://sso.example/realms/test me fresh)"
    [ "${status}" -eq 0 ]
    [ ! -e "${KUBE_DIR}/config" ]
}

@test "renew succeeds and keeps an unreadable kubeconfig unchanged" {
    command -v yq >/dev/null || skip "yq is not installed"
    printf 'clusters: [unterminated\n' >"${KUBE_DIR}/config"
    before=$(cat "${KUBE_DIR}/config")
    renew_with "$(jwt https://sso.example/realms/test me fresh)"
    [ "${status}" -eq 0 ]
    [ "$(cat "${KUBE_DIR}/config")" = "${before}" ]
}

@test "a cleared kubeconfig is not recreated by a later renewal" {
    command -v yq >/dev/null || skip "yq is not installed"
    write_backplane_kubeconfig
    run_clear
    [ "${status}" -eq 0 ]
    [ ! -e "${KUBE_DIR}/config" ]
    renew_with "$(jwt https://sso.example/realms/test me fresh)"
    [ "${status}" -eq 0 ]
    [ ! -e "${KUBE_DIR}/config" ]
}

@test "a symlinked kubeconfig is never rewritten" {
    command -v yq >/dev/null || skip "yq is not installed"
    write_backplane_kubeconfig
    mv "${KUBE_DIR}/config" "${TEST_ROOT}/real-config"
    ln -s "${TEST_ROOT}/real-config" "${KUBE_DIR}/config"
    before=$(cat "${TEST_ROOT}/real-config")
    renew_with "$(jwt https://sso.example/realms/test me fresh)"
    [ "${status}" -eq 0 ]
    [ "$(cat "${TEST_ROOT}/real-config")" = "${before}" ]
}
