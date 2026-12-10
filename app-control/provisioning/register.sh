#!/usr/bin/env bash
# register.sh - declare a new host in the Team 2 CMDB (CM-8 / CM-3).
#
# The declared state of the estate IS inventory.json in this Git repository:
# what the box actually runs is observed state (scanner.py, T6 push) and is
# reconciled against this file.  Nothing is registered by hand on the box and
# nothing is registered through the API, so every change to the CMDB is a
# reviewed commit: that is CM-3 (configuration change control) and CM-8
# (system component inventory) in one mechanism.  The IP is the identity key -
# an entry is appended only when the address is new, so re-running the script
# is a no-op.
#
# Usage:
#   app-control/provisioning/register.sh \
#       --hostname t2-logs --ip 10.10.40.12 --zone mgmt --owner T7 --ports 6514,22
#
# The entry is escaped and formatted by jq, appended to the end of the hosts
# array, the whole document is re-validated with jq, and the file is written
# atomically (tmp + mv).  The resulting git diff is printed for the operator to
# review and commit.  Ordering inside the array carries no meaning:
# cmdb.reconcile sorts by address.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INVENTORY="${REPO_ROOT}/inventory.json"

HOSTNAME_ARG=""
IP=""
ZONE=""
OWNER=""
PORTS=""

log() { printf '[t2-register] %s\n' "$*"; }
die() { printf '[t2-register] FAIL: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
register.sh - declare a host in inventory.json (CM-8 / CM-3).

  --hostname NAME    unique hostname, e.g. t2-logs
  --ip ADDR          IPv4 address, the identity key of the entry
  --zone ZONE        one of dmz | core | enclave | mgmt
  --owner OWNER      owning team, e.g. T7
  --ports LIST       allowed TCP/UDP ports, comma separated, e.g. 6514,22
  -h, --help         this text

Exit status: 0 when the host is declared (added or already present),
1 when the input is rejected, 2 on a usage error.
EOF
}

parse_args() {
    while (($# > 0)); do
        case "$1" in
            --hostname | --ip | --zone | --owner | --ports)
                (($# >= 2)) || die "$1 needs a value"
                case "$1" in
                    --hostname) HOSTNAME_ARG="$2" ;;
                    --ip) IP="$2" ;;
                    --zone) ZONE="$2" ;;
                    --owner) OWNER="$2" ;;
                    --ports) PORTS="$2" ;;
                esac
                shift 2
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                usage >&2
                die "unknown argument: $1"
                ;;
        esac
    done
    [[ -n ${HOSTNAME_ARG} ]] || die "--hostname is required"
    [[ -n ${IP} ]] || die "--ip is required"
    [[ -n ${ZONE} ]] || die "--zone is required"
    [[ -n ${OWNER} ]] || die "--owner is required"
    [[ -n ${PORTS} ]] || die "--ports is required"
}

validate_hostname() {
    [[ ${HOSTNAME_ARG} =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] \
        || die "hostname ${HOSTNAME_ARG} is not a plain DNS label"
}

validate_ipv4() {
    [[ ${IP} =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] \
        || die "${IP} is not a dotted-quad IPv4 address"
    local octet
    for octet in "${BASH_REMATCH[@]:1}"; do
        ((10#${octet} <= 255)) || die "${IP} has an out-of-range octet ${octet}"
    done
}

validate_zone() {
    case "${ZONE}" in
        dmz | core | enclave | mgmt) ;;
        *) die "zone ${ZONE} is not one of dmz|core|enclave|mgmt" ;;
    esac
}

validate_owner() {
    [[ ${OWNER} =~ ^[A-Za-z0-9_-]+$ ]] || die "owner ${OWNER} is not a team id"
}

normalise_ports() {
    local port out=""
    IFS=',' read -r -a candidates <<<"${PORTS// /}"
    ((${#candidates[@]} > 0)) || die "--ports is empty"
    for port in "${candidates[@]}"; do
        [[ ${port} =~ ^[0-9]{1,5}$ ]] || die "port ${port} is not a number"
        ((port >= 1 && port <= 65535)) || die "port ${port} is outside 1-65535"
        out="${out:+${out},}${port}"
    done
    PORTS="${out}"
}

require_inventory() {
    [[ -r ${INVENTORY} ]] || die "inventory not readable: ${INVENTORY}"
    jq -e '.hosts | type == "array"' "${INVENTORY}" >/dev/null 2>&1 \
        || die "${INVENTORY} is not a valid inventory document"
}

check_existing() {
    local existing_hostname existing_ip
    existing_hostname="$(jq -r --arg ip "${IP}" '.hosts[] | select(.ip == $ip) | .hostname' "${INVENTORY}")"
    if [[ -n ${existing_hostname} ]]; then
        if [[ ${existing_hostname} == "${HOSTNAME_ARG}" ]]; then
            log "${HOSTNAME_ARG} (${IP}) is already declared - nothing to change"
            return 1
        fi
        die "${IP} is already declared for ${existing_hostname}; edit that entry by pull request"
    fi

    existing_ip="$(jq -r --arg hostname "${HOSTNAME_ARG}" '.hosts[] | select(.hostname == $hostname) | .ip' "${INVENTORY}")"
    if [[ -n ${existing_ip} ]]; then
        die "hostname ${HOSTNAME_ARG} is already declared at ${existing_ip}"
    fi
    return 0
}

append_host() {
    local entry_block tmp
    # jq escapes every value and formats the block in the file's own style; the
    # completed document is validated by jq again below, so a malformed entry
    # can never reach the commit.
    entry_block="$(jq -rn \
        --arg hostname "${HOSTNAME_ARG}" \
        --arg ip "${IP}" \
        --arg zone "${ZONE}" \
        --arg owner "${OWNER}" \
        --arg ports "${PORTS}" '
        "    {\n"
        + "      \"hostname\": \($hostname | @json),\n"
        + "      \"ip\": \($ip | @json),\n"
        + "      \"zone\": \($zone | @json),\n"
        + "      \"owner\": \($owner | @json),\n"
        + "      \"allowed_ports\": [\($ports | split(",") | join(", "))]\n"
        + "    }"
    ')"

    (( $(jq '.hosts | length' "${INVENTORY}") > 0 )) \
        || die "inventory has no hosts yet; add the first entry by hand"

    tmp="$(mktemp "${INVENTORY}.tmp.XXXXXX")"
    trap "rm -f -- '${tmp}'" EXIT

    # Append inside the "hosts" array instead of re-serialising the document:
    # jq would expand every existing allowed_ports array over four lines and
    # bury the one line the reviewer has to read (CM-3).
    awk -v entry="${entry_block}" '
        { line[NR] = $0 }
        END {
            close_at = 0
            for (i = NR; i >= 1; i--) {
                if (line[i] ~ /^[[:space:]]*\][[:space:]]*$/) { close_at = i; break }
            }
            if (close_at == 0) { exit 3 }
            last_line = close_at - 1
            while (last_line >= 1 && line[last_line] ~ /^[[:space:]]*$/) last_line--
            if (line[last_line] !~ /\}[[:space:]]*$/) { exit 4 }
            for (i = 1; i <= close_at - 1; i++) {
                if (i == last_line) { print line[i] "," } else { print line[i] }
            }
            print entry
            for (i = close_at; i <= NR; i++) print line[i]
        }
    ' "${INVENTORY}" >"${tmp}" || die "could not locate the end of the hosts array"

    jq -e '.hosts | length > 0' "${tmp}" >/dev/null \
        || die "the inserted entry produced an invalid inventory; nothing was written"
    chmod 0644 "${tmp}"
    mv -f "${tmp}" "${INVENTORY}"
    trap - EXIT
}

show_diff() {
    if git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
        log "resulting change (review, then commit it):"
        git -C "${REPO_ROOT}" --no-pager diff -- inventory.json || true
    else
        log "${REPO_ROOT} is not a git work tree; the new entry was:"
        jq --arg ip "${IP}" '.hosts[] | select(.ip == $ip)' "${INVENTORY}"
    fi
}

main() {
    parse_args "$@"
    validate_hostname
    validate_ipv4
    validate_zone
    validate_owner
    normalise_ports
    require_inventory

    if check_existing; then
        append_host
        log "declared ${HOSTNAME_ARG} ${IP} zone=${ZONE} owner=${OWNER} ports=${PORTS}"
        show_diff
        log "commit inventory.json, open a pull request and get the two approvals (CM-3)"
    fi
}

main "$@"
