# Cosign signing and verification (CM-14)

Team 2 signs every artifact it publishes - the container image and the release
tarball - and refuses to promote an artifact whose signature cannot be verified.
A signature is the only thing that proves an artefact came from our build and
not from someone who can write to the registry or the release share.

`sign_and_verify.sh` is the single entry point; it runs on `t2-ACCM` with the
key pair held locally, and the same script runs in CI with a key from the CI
secret store.

> **cosign is pinned to v2.6.6.** Upstream v3.x removed `sign-blob
> --output-signature` in favour of `--bundle` (which v3 requires together with
> `--new-bundle-format`), so `sign` fails outright on a v3 binary. The box runs
> v2.6.6; before moving to v3, replace `--output-signature <target>.sig` with
> `--bundle <target>.bundle` and switch `verify-blob` from `--signature` to
> `--bundle`.

## 1. Key pair storage

* Keys live in `KEY_DIR`, default `/root/.cosign`.
* `KEY_DIR` is `0700 root:root`, `cosign.key` is `0600`, `cosign.pub` is `0644`.
* `cosign.password` (the passphrase generated on first `keygen`) is `0600` in
  the same directory.
* **Never commit, copy, mail or `cat` the private key.** `.gitignore` already
  excludes `cosign.key`, `cosign.password`, `*.key` and `*.sig`.
* Losing the key only means re-signing and re-publishing the public key; leaking
  it means anyone can sign as us, so the key is rotated by the same procedure and
  the leaked key is removed from T4/T9 and from the Kyverno policy.

```sh
sudo container-security/cosign/sign_and_verify.sh keygen
ls -l /root/.cosign            # 700 dir, 600 cosign.key, 644 cosign.pub
```

Only the public key is ever shared:

```sh
# hand the public key to T4 (registry/admission) and T9 (evidence) out of band
scp /root/.cosign/cosign.pub t9-owner@<t9-host>:/etc/t2/cosign.pub
cat /root/.cosign/cosign.pub   # this is public; the private key is not
```

The public key is also the value that is substituted into
`container-security/admission-policies/verify-signed-images.yaml` in place of
`{{COSIGN_PUBLIC_KEY}}`.

## 2. Two signing modes

**Key-based (default, used for the lab).** No internet, no OIDC provider and no
transparency log are required; the signature is a file next to the blob or an
annotation in the registry next to the image digest. `sign-blob` still uploads
every signature to the public Rekor transparency log unless upload is turned
off, so the script passes `--tlog-upload=false` (the v2.x spelling; v3 spells it
`--no-tlog-upload` and expects a bundle) and `verify-blob` passes
`--insecure-ignore-tlog=true` to match. That tradeoff is deliberate, not an
oversight: offline verification accepts a valid key signature **without** proof
of log inclusion, so a compromised key could sign artifacts that were never
publicly logged. In CI, where the runner has network access, drop both flags so
that verification requires a Rekor entry. Moving to v3 means replacing
`--output-signature <target>.sig` with `--bundle <target>.bundle` (plus
`--new-bundle-format`) and switching `verify-blob` from `--signature` to
`--bundle`.

```sh
# file artefact
container-security/cosign/sign_and_verify.sh sign   ./dist/agent.tar.gz
container-security/cosign/sign_and_verify.sh verify ./dist/agent.tar.gz

# container image
container-security/cosign/sign_and_verify.sh sign   ghcr.io/team2/agent:1.4.0
container-security/cosign/sign_and_verify.sh verify ghcr.io/team2/agent:1.4.0

# prove the whole loop, including that one tampered byte is rejected
container-security/cosign/sign_and_verify.sh selftest
```

**Keyless (only when a cluster with OIDC is available).** The signature is bound
to a workload identity and recorded in Rekor, so there is no long-lived key to
protect. This is the mode to use if the project is graded on a live cluster;
the lab has none, so key-based is the default and keyless stays documented:

```sh
cosign sign --yes ghcr.io/team2/agent:1.4.0            # in a CI job with an OIDC token
cosign verify ghcr.io/team2/agent:1.4.0 \
  --certificate-identity-regexp '^https://github.com/soumey-art/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## 3. How CI fails an unsigned artifact

The release job signs, then verifies, before it publishes anything. `verify`
exits `1` on a bad or missing signature and `3` when cosign is not installed, so
the job fails closed on a mismatch and fails *visibly* on a runner that cannot
sign:

```yaml
- name: Sign the release artifact
  run: KEY_DIR="$CI_KEYS" container-security/cosign/sign_and_verify.sh sign ./dist/agent.tar.gz

- name: Refuse to publish an unverified artifact
  run: KEY_DIR="$CI_KEYS" container-security/cosign/sign_and_verify.sh verify ./dist/agent.tar.gz
```

`KEY_DIR` and `COSIGN_PASSWORD` come from the CI secret store, never from the
repository. The passphrase file is not needed in CI when `COSIGN_PASSWORD` is
exported.

## 4. Admission control, and its fallback

`container-security/admission-policies/verify-signed-images.yaml` is the Kyverno
`ClusterPolicy` that enforces the same key at admission time: every Pod whose
image is not signed by our `cosign.pub` is rejected.

There is no Kubernetes cluster in this lab, so the **demonstrated** control is
the CI gate above - the same key, the same verification, executed one step
earlier. The policy file is the production form of that gate and is validated as
YAML in CI; when a cluster exists, substituting the key into the policy and
applying it moves the gate from build time to admission time without changing
what is trusted.

## 5. What is evidence for the report

| Evidence | Where |
|---|---|
| `SELFTEST: PASS` (sign, verify, tamper, reject) | script output, pasted in `docs/control-mapping.md` |
| signature file for the release tarball | `dist/agent.tar.gz.sig` (ignored by Git) |
| image signature | registry annotation on the image digest |
| policy that would enforce it | `container-security/admission-policies/verify-signed-images.yaml` |

`selftest` exits `0` only when the signed file verifies **and** the tampered copy
does not; that pair is the negative evidence for CM-14.
