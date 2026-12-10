#!/usr/bin/env bash
# setup.sh - install and prove the t2-ACCM application allowlist (CM-7(5)).
#
# What this does, in order:
#   1. install fapolicyd from the Debian archive (skipped when already present)
#   2. install 30-team2.rules into /etc/fapolicyd/rules.d/ (the ".rules"
#      suffix matters: fagenrules only concatenates files that match *.rules)
#   3. move the Debian sample rules aside - they reference a user called "mock"
#      and stop the policy from compiling
#   4. enable and restart fapolicyd - the daemon compiles the rules through
#      ExecStartPre=fagenrules and builds the trust database itself on start-up
#   5. wait for the daemon to finish its warm-up (it compiles the policy and
#      walks /usr before it enforces, and during that window executions are
#      not yet denied - the threat model calls this the warm-up window)
#   6. ask the running daemon to refresh its trust database (fapolicyd-cli
#      talks to it through a fifo that only exists while the daemon runs)
#   7. self-test: execute a payload from /tmp and require EPERM
#
# Usage:
#   sudo app-control/fapolicyd/setup.sh             # enable and self-test
#   sudo app-control/fapolicyd/setup.sh --disable   # stop, disable, clean up
#
# Exit status: 0 when the allowlist is enforcing, 1 when the self-test failed
# or fapolicyd is not running, 2 on a usage error.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULE_SOURCE="${SCRIPT_DIR}/30-team2.rules"
RULES_DIR="/etc/fapolicyd/rules.d"
INSTALLED_RULE="${RULES_DIR}/30-team2.rules"
SAMPLE_BACKUP="/root/fapolicyd-samples-backup"
PAYLOAD="/tmp/t2-payload.sh"
SERVICE="fapolicyd.service"
WARMUP_SECONDS=30
WARMUP_LINE="Starting to listen for events"

log() { printf '[t2-fapolicyd] %s\n' "$*"; }
die() { printf '[t2-fapolicyd] FAIL: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
setup.sh - install and prove the t2-ACCM application allowlist (CM-7(5)).

Usage:
  sudo app-control/fapolicyd/setup.sh             enable, wait, self-test
  sudo app-control/fapolicyd/setup.sh --disable   stop, disable, clean up
  sudo app-control/fapolicyd/setup.sh --help      this text

Exit status: 0 when the allowlist enforces the /tmp denial, 1 when it does
not, 2 on a usage error.
EOF
}

require_root() {
    if [[ ${EUID} -ne 0 ]]; then
        die "run as root (the box is a privileged LXC; fapolicyd needs CAP_SYS_ADMIN)"
    fi
}

disable_allowlist() {
    log "stopping and disabling ${SERVICE}"
    systemctl stop "${SERVICE}" 2>/dev/null || true
    systemctl disable "${SERVICE}" 2>/dev/null || true
    rm -f "${PAYLOAD}"
    log "removed the self-test payload ${PAYLOAD}"
    log "the rule file ${INSTALLED_RULE} stays on disk for the next enable"
    log "SUMMARY: DISABLED - executions are no longer filtered"
    exit 0
}

install_fapolicyd() {
    if command -v fapolicyd >/dev/null 2>&1; then
        log "fapolicyd is already installed"
        return
    fi
    log "installing fapolicyd"
    # A container image can have a stale package index; a failed refresh must
    # not abort an install that the local cache can still satisfy.
    apt-get update -qq || log "apt-get update failed, using the local package cache"
    DEBIAN_FRONTEND=noninteractive apt-get install -y fapolicyd
    command -v fapolicyd >/dev/null 2>&1 || die "fapolicyd is still missing after apt-get install"
}

install_rule() {
    [[ -r ${RULE_SOURCE} ]] || die "rule file not found: ${RULE_SOURCE}"
    install -d -m 0755 "${RULES_DIR}"
    # fagenrules (the ExecStartPre compiler) only reads files ending in
    # ".rules"; anything else leaves the compiled ruleset empty and the daemon
    # exits with "No rules in file".
    install -m 0644 "${RULE_SOURCE}" "${INSTALLED_RULE}"
    log "installed ${INSTALLED_RULE}"
}

retire_debian_samples() {
    install -d -m 0700 "${SAMPLE_BACKUP}"
    local moved=0 rule name
    shopt -s nullglob
    for rule in "${RULES_DIR}"/*; do
        name="$(basename "${rule}")"
        [[ ${name} == "$(basename "${INSTALLED_RULE}")" ]] && continue
        mv -f "${rule}" "${SAMPLE_BACKUP}/${name}"
        moved=$((moved + 1))
    done
    shopt -u nullglob
    if ((moved > 0)); then
        # The shipped samples (10-base-policy.rule, 15-* etc.) reference the
        # user "mock"; leaving them in place makes fapolicyd refuse to start.
        log "moved ${moved} Debian sample rule(s) to ${SAMPLE_BACKUP}"
    else
        log "no sample rules left in ${RULES_DIR}"
    fi
}

refresh_trust_database() {
    # fapolicyd 1.3.4 (Debian 13) resolves --update to "tell the daemon to
    # re-read the database": fapolicyd-cli opens /run/fapolicyd/fapolicyd.fifo,
    # a RuntimeDirectory the unit creates when the service starts.  Running it
    # before start_service therefore always fails with ENOENT, which is why the
    # call sits after the daemon is up.  A failure here is only a warning: the
    # daemon has just built a fresh database itself, and ExecStartPre already
    # compiled the rules.
    log "asking the daemon to refresh the trust database"
    if fapolicyd-cli --update; then
        log "trust database refreshed"
    else
        log "WARN: fapolicyd-cli --update failed; the daemon's start-up database stands"
    fi
}

start_service() {
    systemctl enable "${SERVICE}"
    systemctl restart "${SERVICE}"
}

wait_for_enforcement() {
    local deadline=$((SECONDS + WARMUP_SECONDS))
    log "waiting up to ${WARMUP_SECONDS}s for \"${WARMUP_LINE}\" in the journal"
    while ((SECONDS < deadline)); do
        if journalctl -u fapolicyd -n 50 --no-pager 2>/dev/null | grep -qF "${WARMUP_LINE}"; then
            log "fapolicyd reports it is listening for events"
            return 0
        fi
        sleep 2
    done
    return 1
}

self_test() {
    printf '#!/bin/sh\necho pwned\n' >"${PAYLOAD}"
    chmod 0755 "${PAYLOAD}"

    local output="" rc=0
    output="$("${PAYLOAD}" 2>&1)" || rc=$?
    case ${rc} in
        0)
            log "self-test: FAIL - ${PAYLOAD} executed successfully (${output:-no output})"
            return 1
            ;;
        126 | 1)
            ;;
        *)
            log "self-test: FAIL - unexpected exit ${rc} (${output})"
            return 1
            ;;
    esac

    if [[ ${output} != *"Operation not permitted"* ]]; then
        log "self-test: FAIL - exit ${rc} but the error was not EPERM (${output})"
        return 1
    fi
    if [[ ${output} == *"pwned"* ]]; then
        log "self-test: FAIL - the payload ran anyway (${output})"
        return 1
    fi

    log "self-test: PASS - ${PAYLOAD} refused with \"Operation not permitted\" (exit ${rc})"
    return 0
}

main() {
    case "${1:-}" in
        --disable) require_root; disable_allowlist ;;
        -h | --help) usage; exit 0 ;;
        "") ;;
        *) usage >&2; exit 2 ;;
    esac

    require_root
    install_fapolicyd
    install_rule
    retire_debian_samples
    start_service

    local warmup="OK" test_result="PASS"
    wait_for_enforcement || warmup="WARN (no warm-up line in ${WARMUP_SECONDS}s; checking enforcement anyway)"
    refresh_trust_database
    self_test || test_result="FAIL"
    rm -f "${PAYLOAD}"

    systemctl is-active --quiet "${SERVICE}" || test_result="FAIL"
    # A denied execution is written to the fapolicyd audit log; keep the last
    # two lines as evidence for the report.
    journalctl -u fapolicyd -n 2 --no-pager 2>/dev/null | sed 's/^/    /' || true

    printf '\n'
    log "SUMMARY"
    log "  rule file        : ${INSTALLED_RULE}"
    log "  sample rules     : ${SAMPLE_BACKUP}"
    log "  service          : $(systemctl is-active "${SERVICE}" 2>/dev/null || true) / $(systemctl is-enabled "${SERVICE}" 2>/dev/null || true)"
    log "  warm-up          : ${warmup}"
    log "  /tmp execution   : ${test_result}"
    if [[ ${test_result} == "PASS" ]]; then
        log "RESULT: PASS - allowlist is enforcing, /tmp execution denied"
        exit 0
    fi
    log "RESULT: FAIL - see the lines above"
    exit 1
}

main "$@"
