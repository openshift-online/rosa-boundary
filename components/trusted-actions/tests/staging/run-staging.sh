#!/usr/bin/env bash
# Workstation-side runner for the RTA staging smoke test: one command that
# creates a Boundary stage session, uploads rta-smoke.sh into it over ECS
# Exec and runs it, then closes the session and investigation.
#
# Usage: run-staging.sh <classic-cluster-id> [hcp-cluster-id] [audit-reference]
# Env:   PROFILE (default stage), ROSA_BOUNDARY (CLI path; default: repo
#        bin/rosa-boundary, then PATH), SMOKE_KEEP=1 (leave the session and
#        investigation open for debugging), SMOKE_VERBOSE=1 (show Boundary
#        CLI session setup/teardown chatter).
#
# Mechanics, shaped by observed Boundary CLI / ECS Exec behavior:
#  - Every `session join` ends by prompting "Close investigation? [y/N]" on
#    the controlling terminal. With -o json the hook skips the prompt, so
#    every join here passes -o json.
#  - The CLI hands /dev/tty to the session-manager-plugin: task output goes
#    to the controlling terminal, not to pipes. run_join wraps each join in
#    a pty (python3 stdlib) so the output is captured here instead.
#  - The task executes the join command WITHOUT a shell — no redirections,
#    no separators, no quoting, no expansion (observed live: wc received
#    '<' and ';' as file arguments; $$ printed literally). The shell()
#    helper therefore wraps every command in `sh -c '...'`, the same shape
#    as the CLI's own default exec command.
#  - `session create --no-connect -o json` launches the task shell-less with
#    OCM credentials injected (auth challenges on stderr, result JSON on
#    stdout).
#  - The script is uploaded in small chunks because one long command line
#    exceeds the session pty's canonical-mode line limit and never executes.
#    The task-side byte count is verified before running.
#  - The smoke script's exit status is not propagated by the session, so the
#    runner reads its final ALL PASSED line from the captured output.
#
# Output policy: one line per runner phase plus the smoke test's own one
# line per step. The Boundary CLI's session setup/teardown chatter (step
# banners, role assumptions, plugin banners, close-service reports) is
# hidden unless SMOKE_VERBOSE=1 — it is infrastructure, not results. Auth
# challenges are always shown: they are the human-in-the-loop approvals,
# and hiding them would hang the run.
set -euo pipefail

[[ $# -ge 1 && $# -le 3 ]] || {
    echo "usage: $0 <classic-cluster-id> [hcp-cluster-id] [audit-reference]" >&2
    exit 2
}
classic=$1 hcp=${2:-} audit_reference=${3:-ROSAENG-76793}
profile=${PROFILE:-stage}
verbose=${SMOKE_VERBOSE:-0}

# Cluster IDs are interpolated into sh -c; encode the reference separately
# so URLs and other text cannot change the command.
for arg in "$classic" "$hcp"; do
    [[ -z "$arg" || "$arg" =~ ^[A-Za-z0-9._-]+$ ]] || {
        echo "invalid argument: $arg" >&2
        exit 2
    }
done

# Fail fast before any session work: identical cluster ids would only re-run
# the classic AWS flow in the smoke script.
if [[ -n "$hcp" && "$hcp" == "$classic" ]]; then
    echo "classic and hcp cluster ids are identical — pass an HCP cluster or omit HCP_CLUSTER" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
smoke="$here/rta-smoke.sh"
[[ -f "$smoke" ]] || {
    echo "missing $smoke" >&2
    exit 1
}

rb=${ROSA_BOUNDARY:-}
if [[ -z "$rb" ]]; then
    for candidate in "$here/../../../bin/rosa-boundary" rosa-boundary; do
        command -v "$candidate" >/dev/null 2>&1 && {
            rb=$candidate
            break
        }
    done
fi
[[ -n "$rb" ]] || {
    echo "rosa-boundary not found; build it (make build-cli at the repo root) or set ROSA_BOUNDARY" >&2
    exit 1
}
command -v jq >/dev/null || {
    echo "jq is required" >&2
    exit 1
}
command -v python3 >/dev/null || {
    echo "python3 is required" >&2
    exit 1
}

# keep_line — output filter for join captures and CLI stderr. Whitelist,
# not a chatter blacklist: the runner owns the smoke output's vocabulary, so
# exactly those lines plus the auth challenges the run blocks on are kept.
# Any CLI/plugin chatter pattern cannot leak through, whatever its spacing.
# SMOKE_VERBOSE=1 bypasses the filter entirely.
keep_line() {
    if [[ "$verbose" == 1 || -n "${RAW:-}" ]]; then
        cat
        return
    fi
    # Whitelist: the runner owns the smoke output's vocabulary, so exactly
    # those lines plus the auth challenges the run blocks on are kept. CLI
    # and plugin chatter cannot leak through, whatever its spacing.
    grep -E '^(ok: |FAIL: |skip: |== |ALL PASSED|[0-9]+ FAILED|SMOKE FAILED|classic and hcp|usage: |Error: |reason: |Open this URL|https://sso\.|Waiting for OCM authorization|token acquired|Fresh OCM)' ||
        true
}

session_id=""
# Invoked by the EXIT trap below, including on early failure.
# shellcheck disable=SC2329
cleanup() {
    if [[ -n "$session_id" && "${SMOKE_KEEP:-0}" != 1 ]]; then
        echo "==> Cleaning up session $session_id" >&2
        "$rb" --profile "$profile" session close "$session_id" --yes --wait 2>&1 | keep_line >&2 || true
        if [[ -n "$investigation_id" ]]; then
            "$rb" --profile "$profile" investigation close "$classic" "$investigation_id" --yes 2>&1 | keep_line >&2 || true
        fi
    elif [[ -n "$session_id" ]]; then
        echo "Session kept: re-enter with  $rb --profile $profile session join $session_id" >&2
        echo "close later with  $rb --profile $profile session close $session_id --yes --wait" >&2
    fi
}
trap cleanup EXIT

# shell <command> — wrap a command for `session join --command`. The command
# must contain no single quotes; the runner's inputs are validated to a safe
# character set and the base64 payload cannot contain one.
shell() {
    printf "sh -c '%s'" "$1"
}

# run_join <timeout> <join args...> — run one `session join` under a pty and
# capture its output on stdout, chatter filtered. The pty becomes the
# child's controlling terminal, which is what the CLI's /dev/tty handoff
# needs; the CLI's own stderr is merged into the same capture.
run_join() {
    local timeout=$1
    shift
    python3 - "$rb" --profile "$profile" --timeout "$timeout" session join "$session_id" -o json "$@" <<'PYEOF' | keep_line
import os, pty, select, sys

pid, master = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])

chunks = []
while True:
    ready, _, _ = select.select([master], [], [], 60)
    if not ready:
        continue  # long-running command; keep waiting until the child exits
    try:
        data = os.read(master, 65536)
    except OSError:
        break
    if not data:
        break
    chunks.append(data)

_, status = os.waitpid(pid, 0)
sys.stdout.buffer.write(b"".join(chunks))
sys.exit(os.waitstatus_to_exitcode(status))
PYEOF
}

echo "==> Creating session on $classic (profile $profile)"
echo "    Approve the Boundary/OCM challenges as they appear."
result=$("$rb" --profile "$profile" --timeout 20m session create "$classic" --no-connect -o json 2> >(keep_line >&2)) || exit 1
session_id=$(jq -r '.session_id // empty' <<<"$result")
investigation_id=$(jq -r '.investigation_id // empty' <<<"$result")
[[ -n "$session_id" && "$session_id" != null ]] || {
    echo "no session_id in create result: $result" >&2
    exit 1
}
jq -r '.warnings[]?' <<<"$result" | sed 's/^/    warning: /' >&2 || true
echo "==> Session ready (id $session_id, investigation $investigation_id)"

# Probe that join commands actually execute and their output is captured:
# join exits 0 even when the command never ran, so exit codes alone prove
# nothing. A failed probe dumps the raw capture for diagnosis.
probe=$(RAW=1 run_join 5m --command "$(shell 'printf PROBE-OK-7f3a9')" 2>/dev/null)
if ! grep -q 'PROBE-OK-7f3a9' <<<"$probe"; then
    echo "probe: a join command did not produce observable output" >&2
    echo "----- raw join capture (first 2000 bytes) -----" >&2
    head -c 2000 <<<"$probe" | cat -v >&2
    echo >&2
    echo "-------------------------------------------------" >&2
    exit 1
fi

payload=$(gzip -c "$smoke" | base64 | tr -d '\n')
chunk_size=512
chunk_count=$(((${#payload} + chunk_size - 1) / chunk_size))
echo "==> Uploading rta-smoke.sh ($chunk_count chunks)"
if ! run_join 5m --command "$(shell 'rm -f /tmp/rta-smoke.sh.b64')" >/dev/null 2>&1; then
    echo "upload: could not start (first join failed)" >&2
    exit 1
fi
for ((i = 0; i < chunk_count; i++)); do
    chunk=${payload:i*chunk_size:chunk_size}
    if ! run_join 5m --command "$(shell "printf %s $chunk >> /tmp/rta-smoke.sh.b64")" >/dev/null 2>&1; then
        echo "upload: chunk $((i + 1))/$chunk_count failed" >&2
        exit 1
    fi
done

# Verify the task-side byte count before decoding: a truncated upload must
# fail here rather than run a corrupted script. On mismatch, dump the raw
# capture and the task-side file listing for diagnosis.
verify_out=$(RAW=1 run_join 5m --command "$(shell 'wc -c < /tmp/rta-smoke.sh.b64; echo MARK-END; ls -l /tmp/rta-smoke.sh.b64')" 2>/dev/null)
verify=$(grep -oE '^[0-9]+' <<<"$verify_out" | head -n 1)
if [[ -z "$verify" || "$verify" != "${#payload}" ]]; then
    echo "upload: byte count mismatch (task has '${verify:-nothing}', expected ${#payload})" >&2
    echo "----- raw verify capture (first 2000 bytes) -----" >&2
    head -c 2000 <<<"$verify_out" | cat -v >&2
    echo >&2
    echo "--------------------------------------------------" >&2
    exit 1
fi

reference_b64=$(printf %s "$audit_reference" | base64 | tr -d '\n')
inner="base64 -d /tmp/rta-smoke.sh.b64 | gunzip > /tmp/rta-smoke.sh && runuser --user=sre -- bash /tmp/rta-smoke.sh $classic \"$hcp\" \"\$(printf %s $reference_b64 | base64 -d)\""
echo "==> Running smoke test in the session"
echo
# The session does not carry the script's exit status back, so the runner
# reads its final verdict line from the captured pty output.
log=$(mktemp)
run_join 30m --command "$(shell "$inner")" 2>&1 | tee "$log" || true
if grep -q 'ALL PASSED' "$log"; then
    echo
    exit 0
fi
echo
echo "SMOKE FAILED — see FAILED/skip lines above (session $session_id; keep it with SMOKE_KEEP=1)" >&2
exit 1
