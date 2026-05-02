# Security Policy

## Scope

This repository contains **test vectors and verifier code** for a post-quantum
signing profile proposal. The cryptographic keys in this repository are
**ephemeral test keys generated from fixed seeds for reproducibility**. They
carry no security value and must not be used in production.

## Reporting a Security Vulnerability

If you discover a security vulnerability in the verifier code, signing
protocol specification, or test vector generation logic, please report it
responsibly.

**Contact:** raymond@pqsafe.xyz  
**Subject line:** `[SECURITY] ap2-pq-test-vectors — <brief description>`

Please do not open a public GitHub issue for security reports. We will respond
within 5 business days.

## What Counts as a Security Issue Here

Given that this is a test vector repository, security issues of significance include:

1. **Incorrect verification logic** — a verifier that accepts invalid signatures
   or rejects valid ones would undermine the purpose of the test vectors as
   a conformance baseline.

2. **Non-determinism in test vector generation** — if `generate_vectors.ts`
   produces different signatures on different runs or platforms (beyond
   expected platform entropy differences in randomized signing), this
   constitutes a fidelity issue with security implications for conformance
   testing.

3. **Specification errors in the `pq_alg` protocol** — if the signing or
   verification protocol described in `AP2_v0.2_NOTE.md` or `FIDO_NOTE.md`
   contains a cryptographic error (e.g., incorrect pre-hashing semantics,
   wrong signing input construction), this should be reported immediately
   as it affects the proposal submitted to the FIDO Payments TWG.

4. **Dependency vulnerabilities** — if a known vulnerability is discovered
   in `@noble/post-quantum@0.6.0` or `@noble/curves@1.4.0` that affects the
   correctness or security of the test vectors, please report it so we can
   update the pinned versions and regenerate vectors.

## What Is Out of Scope

- The private keys in this repository are intentionally published — there is
  no confidentiality expectation for `generate_vectors.ts` seed material.
- Timing side-channels in the browser verifier (`browser-demo.html`) are
  acceptable for demonstration purposes; this is not production signing code.

## Known Limitations

- **ML-DSA-65 is pre-standardization material** — FIPS 204 carries the
  qualifier "initial public draft". NIST may make changes before finalization.
  These test vectors will require regeneration if FIPS 204 changes the
  signing algorithm in a breaking way.

- **Python verifier ML-DSA-65 path** — the `pqcrypto` Python library's
  availability varies by platform. If `pqcrypto>=0.4.0` is not installable
  on your platform, ML-DSA-65 verification will be skipped with a warning.
  The ECDSA verification path will still run.

- **`pq_alg` is a proposal, not a standard** — do not use the `pq_alg` JOSE
  header parameter in production systems until it is registered with IANA
  (RFC 7515 §4.2) and incorporated into a published specification.

## Cryptographic Primitives Used

| Primitive | Implementation | Version | Standard |
|---|---|---|---|
| ML-DSA-65 | @noble/post-quantum | 0.6.0 | FIPS 204 ipd |
| ECDSA P-256 | @noble/curves | 1.4.0 | ANSI X9.62 / SEC 2 |
| SHA-256 | Node.js `crypto` / WebCrypto | — | FIPS 180-4 |
| JCS | canonicalize npm / canonicalize PyPI | 2.0.0 | RFC 8785 |

---

*PQSafe AgentPay, Hong Kong — raymond@pqsafe.xyz*
