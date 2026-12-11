#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
    UPLOADER="${REPO_ROOT}/scripts/upload-session-file.sh"
    TEST_ROOT="${BATS_TEST_TMPDIR}/session-upload-${BATS_TEST_NUMBER}"
    STUBS="${TEST_ROOT}/bin"
    mkdir -p "${STUBS}"

    cat >"${STUBS}/rosa-boundary" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" >"${UPLOAD_TEST_ARGS}"
exit "${UPLOAD_TEST_EXIT:-0}"
STUB
    chmod 0755 "${STUBS}/rosa-boundary"
}

@test "forwards upload options and paths to the streaming CLI command" {
    source_file="${TEST_ROOT}/local file 'with quote'.bin"
    destination="/tmp/remote file 'with quote'.bin"
    args_file="${TEST_ROOT}/args"
    printf 'arbitrary bytes\000\377' >"${source_file}"

    run env ROSA_BOUNDARY="${STUBS}/rosa-boundary" PROFILE=stage-east UPLOAD_TIMEOUT=45m \
        UPLOAD_VERBOSE=1 UPLOAD_TEST_ARGS="${args_file}" bash "${UPLOADER}" --overwrite \
        task-123 "${source_file}" "${destination}"

    [ "${status}" -eq 0 ]
    mapfile -t cli_args <"${args_file}"
    [ "${cli_args[0]}" = "--profile" ]
    [ "${cli_args[1]}" = "stage-east" ]
    [ "${cli_args[2]}" = "--timeout" ]
    [ "${cli_args[3]}" = "45m" ]
    [ "${cli_args[4]}" = "--verbose" ]
    [ "${cli_args[5]}" = "session" ]
    [ "${cli_args[6]}" = "upload" ]
    [ "${cli_args[7]}" = "--overwrite" ]
    [ "${cli_args[8]}" = "task-123" ]
    [ "${cli_args[9]}" = "${source_file}" ]
    [ "${cli_args[10]}" = "${destination}" ]
}

@test "propagates the CLI exit status" {
    run env ROSA_BOUNDARY="${STUBS}/rosa-boundary" UPLOAD_TEST_ARGS="${TEST_ROOT}/args" \
        UPLOAD_TEST_EXIT=37 bash "${UPLOADER}" task-123 "${TEST_ROOT}/source"

    [ "${status}" -eq 37 ]
}

@test "rejects missing arguments" {
    run env ROSA_BOUNDARY="${STUBS}/rosa-boundary" bash "${UPLOADER}" task-123

    [ "${status}" -eq 2 ]
    [[ "${output}" == *"usage: upload-session-file.sh"* ]]
}

@test "script is safely sourceable without running its CLI entrypoint" {
    run bash -c 'source "$1"; printf sourced' bash "${UPLOADER}"
    [ "${status}" -eq 0 ]
    [ "${output}" = sourced ]
}
