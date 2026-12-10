#!/usr/bin/env bash
# sign_and_verify.sh - key-based cosign signing for Team 2 (CM-14).
#
# Modes:
#   keygen              create the cosign key pair under KEY_DIR (idempotent)
#   sign   <target>     sign a file (blob) or a container image reference
#   verify <target>     verify the signature; exit 1 when verification fails
#   selftest            sign a temporary file, verify it, then tamper with one
#                       byte and assert verification FAILS
#
# The target is treated as a file when it exists on disk and as an image
# reference otherwise.  Keys live in KEY_DIR (default /root/.cosign, directory
# 0700, private key 0600); the passphrase is read from $COSIGN_PASSWORD or from
# $KEY_DIR/cosign.password, generated on keygen.  Private key material is never
# printed: only paths and the public key are echoed.
#
# Usage:
#   sudo KEY_DIR=/root/.cosign container-security/cosign/sign_and_verify.sh keygen
#   sudo container-security/cosign/sign_and_verify.sh sign   ./dist/agent.tar.gz
#   sudo container-security/cosign/sign_and_verify.sh verify ./dist/agent.tar.gz
#   sudo container-security/cosign/sign_and_verify.sh sign   ghcr.io/team2/agent:1.4.0
#   sudo container-security/cosign/sign_and_verify.sh selftest
#
# Exit status: 0 success, 1 verification failure, 2 usage, 3 cosign missing.
set -euo pipefail

KEY_DIR="${KEY_DIR:-/root/.cosign}"
PRIVATE_KEY="${KEY_DIR}/cosign.key"
PUBLIC_KEY="${KEY_DIR}/cosign.pub"
PASSWORD_FILE="${KEY_DIR}/cosign.password"

log() { printf '[t2-cosign] %s\n' "$*"; }
die() { printf '[t2-cosign] FAIL: %s\n' "$1" >&2; exit "${2:-1}"; }

usage() {
    cat <<'EOF'
sign_and_verify.sh - key-based cosign signing for Team 2 (CM-14).

  keygen               create KEY_DIR/cosign.key + cosign.pub (idempotent)
  sign   <target>      sign a file (blob) or an image reference
  verify <target>      verify the signature; exit 1 on failure
  selftest             sign, verify, tamper, and require verification to fail

Environment:
  KEY_DIR          key directory, default /root/.cosign (0700)
  COSIGN_PASSWORD  passphrase for cosign.key; falls back to $KEY_DIR/cosign.password

Exit status: 0 success, 1 verification failure, 2 usage, 3 cosign missing.
EOF
}

require_cosign() {
    if ! command -v cosign >/dev/null 2>&1; then
        log "SKIP: cosign is not installed on this host"
        exit 3
    fi
}

ensure_key_dir() {
    install -d -m 0700 "${KEY_DIR}"
}

load_password() {
    if [[ -n ${COSIGN_PASSWORD:-} ]]; then
        printf '%s' "${COSIGN_PASSWORD}"
        return
    fi
    if [[ -r ${PASSWORD_FILE} ]]; then
        cat "${PASSWORD_FILE}"
        return
    fi
    # 32 random bytes from the kernel, hex encoded; no external tool needed.
    local generated
    generated="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
    umask 077
    printf '%s' "${generated}" >"${PASSWORD_FILE}"
    chmod 0600 "${PASSWORD_FILE}"
    log "generated a passphrase in ${PASSWORD_FILE} (mode 600)" >&2
    printf '%s' "${generated}"
}

keygen() {
    require_cosign
    ensure_key_dir
    if [[ -s ${PRIVATE_KEY} && -s ${PUBLIC_KEY} ]]; then
        log "key pair already present: ${PUBLIC_KEY}"
        return 0
    fi
    local password
    password="$(load_password)"
    log "generating a cosign key pair in ${KEY_DIR}"
    (
        cd "${KEY_DIR}"
        COSIGN_PASSWORD="${password}" cosign generate-key-pair >/dev/null
    )
    chmod 0600 "${PRIVATE_KEY}"
    chmod 0644 "${PUBLIC_KEY}"
    log "private key ${PRIVATE_KEY} (600) - never commit, copy or cat it"
    log "public key  ${PUBLIC_KEY} (644) - publish this to T4 and T9"
}

sign_target() {
    local target="$1" password
    require_cosign
    ensure_key_dir
    [[ -s ${PRIVATE_KEY} ]] || die "no private key at ${PRIVATE_KEY}; run keygen first"
    password="$(load_password)"

    if [[ -f ${target} ]]; then
        COSIGN_PASSWORD="${password}" cosign sign-blob --yes \
            --key "${PRIVATE_KEY}" \
            --tlog-upload=false \
            --output-signature "${target}.sig" \
            "${target}"
        log "signed blob ${target}"
        log "signature written to ${target}.sig"
    else
        COSIGN_PASSWORD="${password}" cosign sign --yes --key "${PRIVATE_KEY}" "${target}"
        log "signed image ${target} (signature stored in the registry next to the digest)"
    fi
}

verify_target() {
    local target="$1"
    require_cosign
    [[ -s ${PUBLIC_KEY} ]] || die "no public key at ${PUBLIC_KEY}; run keygen first"

    if [[ -f ${target} ]]; then
        [[ -s ${target}.sig ]] || die "missing signature ${target}.sig for ${target}"
        if cosign verify-blob --key "${PUBLIC_KEY}" \
            --insecure-ignore-tlog=true \
            --signature "${target}.sig" "${target}"; then
            log "PASS: ${target} matches its signature"
            return 0
        fi
        log "FAIL: ${target} does not match ${target}.sig"
        return 1
    fi

    if cosign verify --key "${PUBLIC_KEY}" "${target}"; then
        log "PASS: ${target} carries a valid cosign signature"
        return 0
    fi
    log "FAIL: ${target} has no valid signature for ${PUBLIC_KEY}"
    return 1
}

selftest() {
    require_cosign
    ensure_key_dir
    keygen

    local workdir artifact tampered=0
    workdir="$(mktemp -d "${TMPDIR:-/tmp}/t2-cosign-selftest.XXXXXX")"
    # shellcheck disable=SC2064 # expand workdir now, the variable is gone on exit
    trap "rm -rf -- '${workdir}'" EXIT
    artifact="${workdir}/artifact.txt"
    printf 'team2 cosign self-test %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"${artifact}"

    log "self-test: signing ${artifact}"
    sign_target "${artifact}" >/dev/null

    if verify_target "${artifact}" >/dev/null; then
        log "self-test: PASS - signature verified"
    else
        log "self-test: FAIL - a freshly signed file does not verify"
        tampered=1
    fi

    # One extra byte is enough to change the digest and must break verification.
    printf 'tampered' >>"${artifact}"
    if verify_target "${artifact}" >/dev/null 2>&1; then
        log "self-test: FAIL - tampered file still verified"
        tampered=1
    else
        log "self-test: PASS - tampered file rejected"
    fi

    rm -rf -- "${workdir}"
    trap - EXIT

    if ((tampered == 0)); then
        log "SELFTEST: PASS"
        return 0
    fi
    log "SELFTEST: FAIL"
    return 1
}

main() {
    case "${1:-}" in
        keygen) keygen ;;
        sign)
            [[ -n ${2:-} ]] || die "sign needs a file path or an image reference" 2
            sign_target "$2"
            ;;
        verify)
            [[ -n ${2:-} ]] || die "verify needs a file path or an image reference" 2
            verify_target "$2"
            ;;
        selftest) selftest ;;
        -h | --help | help) usage ;;
        *) usage >&2; exit 2 ;;
    esac
}

main "$@"
