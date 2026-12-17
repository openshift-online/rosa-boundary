#!/usr/bin/env bats

setup() {
    PREFLIGHT="$BATS_TEST_DIRNAME/../../.agents/skills/smoke-test-boundary-environment/scripts/preflight.sh"
    export PATH="$BATS_TEST_TMPDIR:$PATH"
    export TRACE="$BATS_TEST_TMPDIR/cli-calls" SAVED_WEST_REGION=us-west-2
    cat >"$BATS_TEST_TMPDIR/rosa-boundary" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TRACE"
case "$*" in
    'config list-profiles')
        printf '%s\n' 'ACTIVE  PROFILE ACCOUNT ENVIRONMENT REGION' \
            '        west 111111111111 prod us-west-2' \
            '*       east 111111111111 prod us-east-1' \
            '        east-alt 111111111111 production us-east-1' \
            '        stage 222222222222 stage eu-west-1'
        ;;
    '--profile west config get account_id') printf '111111111111\n' ;;
    '--profile west config get environment') printf 'prod\n' ;;
    '--profile west config get aws_region') printf '%s\n' "$SAVED_WEST_REGION" ;;
    '--profile west config get ocm_url') printf 'https://api.openshift.com\n' ;;
    '--profile west config get '*) printf 'fixture-value\n' ;;
    'investigation close --help') printf '%s\n' '--status --dry-run --yes' ;;
    'session join --help') printf '%s\n' '--command' ;;
    *) exit 99 ;;
esac
STUB
    printf '#!/usr/bin/env bash\nexit 99\n' >"$BATS_TEST_TMPDIR/session-manager-plugin"
    chmod +x "$BATS_TEST_TMPDIR/"{rosa-boundary,session-manager-plugin}
}

@test "environment-only discovery returns every distinct saved region without selecting a profile" {
    run bash "$PREFLIGHT" --environment production
    [ "$status" -eq 0 ]
    [ "$(printf '%s\n' "$output" | grep '^TARGET_REGION=')" = $'TARGET_REGION=us-east-1\nTARGET_REGION=us-west-2' ]
    [[ "$output" != *'PREFLIGHT=passed'* ]]
    [ "$(<"$TRACE")" = 'config list-profiles' ]
}

@test "explicit region runs full preflight for that region only" {
    run bash "$PREFLIGHT" --environment prod --region us-west-2
    [ "$status" -eq 0 ]
    [[ "$output" == *'PROFILE=west'* && "$output" == *'REGION=us-west-2'* && "$output" == *'PREFLIGHT=passed'* ]]
    [[ "$output" != *'TARGET_REGION='* && "$(<"$TRACE")" != *'--profile east'* ]]
}

@test "ambiguous profile selection blocks only the requested region" {
    run bash "$PREFLIGHT" --environment prod --region us-east-1
    [ "$status" -ne 0 ]
    [[ "$output" == *'Multiple profiles match region us-east-1'* ]]
    [ "$(<"$TRACE")" = 'config list-profiles' ]
}

@test "unmatched region does not fall back to another target" {
    run bash "$PREFLIGHT" --environment prod --region us-wets-2
    [ "$status" -ne 0 ]
    [[ "$output" == *'No saved profile matches'* ]]
    [ "$(<"$TRACE")" = 'config list-profiles' ]
}

@test "preflight blocks when saved region disagrees with discovery" {
    export SAVED_WEST_REGION=us-east-1
    run bash "$PREFLIGHT" --environment prod --region us-west-2 --profile west
    [ "$status" -ne 0 ]
    [[ "$output" == *'Saved region mismatch'* && "$output" != *'PREFLIGHT=passed'* ]]
}
