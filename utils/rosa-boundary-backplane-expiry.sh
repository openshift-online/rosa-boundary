# shellcheck shell=bash
# Warn at the prompt when the current Backplane kubeconfig context has an
# expired token. Renewal replaces these tokens before they expire, so an expired
# one suggests renewal is not running (the workstation process that renews them was
# stopped or lost its connection). Installed as /etc/profile.d/ so it also
# reaches homes that predate it. Silent unless a Backplane token has expired.

__rb_bp_pattern='^https://([a-z0-9-]+\.)*backplane\.openshift\.com(:[0-9]+)?(/|$)'
__rb_bp_interval=30
__rb_bp_last_check=0
__rb_bp_last_warned=''

__rb_bp_now() {
    date +%s
}

# Print "<context> <exp>" when the current context targets Backplane with a JWT
# token; print nothing otherwise.
__rb_bp_current() {
    local kubeconfig="${KUBECONFIG:-${HOME}/.kube/config}"
    [[ -f "${kubeconfig}" ]] || return 0
    command -v yq >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 0
    local row context token payload pad exp
    row=$(yq --output-format=json '.' "${kubeconfig}" 2>/dev/null | jq --raw-output --arg pattern "${__rb_bp_pattern}" '
        . as $k | ($k["current-context"] // "") as $name |
        ([($k.contexts // [])[] | select(.name == $name)] | first) as $c |
        select($c != null) |
        ([($k.clusters // [])[] | select(.name == $c.context.cluster)] | first) as $cl |
        select($cl != null and (($cl.cluster.server // "") | test($pattern))) |
        ([($k.users // [])[] | select(.name == $c.context.user)] | first) as $u |
        select($u != null and (($u.user.token // "") | length) > 0) |
        [$name, $u.user.token] | @tsv' 2>/dev/null) || return 0
    [[ -n "${row}" ]] || return 0
    context=${row%%$'\t'*}
    token=${row#*$'\t'}
    payload=$(printf '%s' "${token}" | cut -d. -f2 | tr '_-' '/+')
    [[ -n "${payload}" ]] || return 0
    pad=$(((4 - ${#payload} % 4) % 4))
    payload+=$(printf '%*s' "${pad}" '' | tr ' ' '=')
    exp=$(printf '%s' "${payload}" | base64 --decode 2>/dev/null | jq --raw-output '.exp // empty | tostring' 2>/dev/null) || return 0
    [[ "${exp}" =~ ^[0-9]+$ ]] || return 0
    printf '%s %s\n' "${context}" "${exp}"
}

# Best effort: the session ID is the ECS task ID.
__rb_bp_session_id() {
    local arn=''
    if [[ -n "${ECS_CONTAINER_METADATA_URI_V4:-}" ]]; then
        arn=$(curl --silent --max-time 2 "${ECS_CONTAINER_METADATA_URI_V4}/task" 2>/dev/null | jq --raw-output '.TaskARN // empty' 2>/dev/null)
    fi
    printf '%s' "${arn##*/}"
}

__rb_bp_check_inner() {
    local now current context exp session
    now=$(__rb_bp_now)
    ((now - __rb_bp_last_check < __rb_bp_interval)) && return 0
    __rb_bp_last_check=${now}
    current=$(__rb_bp_current) || return 0
    if [[ -z "${current}" ]]; then
        __rb_bp_last_warned=''
        return 0
    fi
    context=${current% *}
    exp=${current##* }
    if ((exp > now)); then
        __rb_bp_last_warned=''
        return 0
    fi
    [[ "${__rb_bp_last_warned}" == "${context} ${exp}" ]] && return 0
    __rb_bp_last_warned="${context} ${exp}"
    session=$(__rb_bp_session_id)
    session=${session:-<session-id>}
    printf 'rosa-boundary: the Backplane token for kubeconfig context "%s" expired at %s UTC and may be rejected by oc/kubectl.\n' \
        "${context}" "$(date -u -d "@${exp}" +%H:%M:%S 2>/dev/null)" >&2
    printf 'Renewal does not appear to be running. From your workstation, run: rosa-boundary session credentials configure ocm %s --auto-renew\n' "${session}" >&2
    printf '(or reconnect with: rosa-boundary session join %s --renew-ocm). Either refreshes this context without a new Backplane login.\n' "${session}" >&2
}

# PROMPT_COMMAND runs before the prompt, so keep the user'"'"'s last exit status.
__rb_bp_check() {
    local status=$?
    __rb_bp_check_inner || true
    return "${status}"
}

case $- in
*i*)
    case ";${PROMPT_COMMAND:-};" in
    *";__rb_bp_check;"*) ;;
    *) PROMPT_COMMAND="__rb_bp_check${PROMPT_COMMAND:+;${PROMPT_COMMAND}}" ;;
    esac
    ;;
esac
