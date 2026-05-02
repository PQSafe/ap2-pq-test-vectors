# Changelog

All notable changes to the AP2 PQ test vector suite are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Planned
- TC6: negative vector — tampered payload must fail verification
- TC7: ML-DSA-44 algorithm profile variant
- Rust verifier (`verify.rs`) for memory-safe reference implementation

---

## [0.2.0] — 2026-05-02

### Added
- Cross-platform CI matrix covering Ubuntu 22.04, macOS 14, and Windows Server 2022
  via GitHub Actions (`.github/workflows/ci.yml`)
- CI runs all three reference verifiers: Python (`verify.py`), Node.js (`verify.js`),
  and TypeScript (`verify.ts` via ts-node) on every push and pull request
- `SECURITY.md` — responsible disclosure policy and contact address
- `AP2_v0.2_NOTE.md` — alignment notes for FIDO AP2 v0.2 draft mandate credentials
- `FIDO_NOTE.md` — background on FIDO Alliance Payments TWG context

### Changed
- `README.md` updated with CI badge and cross-platform verification status

---

## [0.1.0] — 2026-05-01

### Added
- Initial release of the AP2 PQ test vector suite
- Five deterministic test cases (TC1–TC5) covering hybrid ECDSA P-256 + ML-DSA-65
  dual-signature over RFC 8785 JCS-canonical AP2 mandate payloads:
  - **TC1** (`tc1-minimal`): Minimal 5-field mandate (agent_id, amount, currency,
    nonce, recipient) — the core conformance case
  - **TC2–TC5**: Extended mandate shapes (additional optional fields, currency
    variants, recipient DID method variants)
- `vectors/metadata.json` — global key material (ECDSA P-256 compressed public key,
  ML-DSA-65 public key, pubkey fingerprint) and generation provenance
- `vectors/all_vectors.json` — consolidated array of all test-case objects
- `vectors/tcN/vector.json` — per-case directory structure for clean diffs
- Python reference verifier (`verify.py`) — uses `pqcrypto`, `cryptography`, `jcs`
- Node.js reference verifier (`verify.js`) — uses `@noble/post-quantum`, `@noble/curves`
- TypeScript reference verifier (`verify.ts`) — same logic with full type annotations
- Browser WebCrypto verifier (`verify-browser.html`) — ECDSA via WebCrypto API;
  ML-DSA-65 noted as pending native browser support
- TypeScript vector generator (`generate_vectors.ts`) — fully deterministic; nonce
  derived from SHA-256 of a documented seed string for reproducibility
- `requirements.txt` — pinned Python dependency versions
- `package.json` / `package-lock.json` — pinned Node dependency versions
- `tsconfig.json` — TypeScript compiler configuration targeting ES2022
- `LICENSE` — Apache-2.0
- Signature files (`ecdsa-p256.sig`, `ml-dsa-65.sig`) and public key export
  (`mldsa-public-key.b64url`) for out-of-band verification workflows

### Spec alignment
- FIDO AP2 mandate credential spec v0.2 (April 2026 draft)
- FIPS 204 (ML-DSA-65, Final August 2024)
- FIPS 186-5 (ECDSA P-256, Final February 2023)
- RFC 8785 (JCS, February 2021)
- NIST IR 8547 ipd — PQC algorithm transition timeline (March 2024)

---

[Unreleased]: https://github.com/PQSafe/ap2-pq-test-vectors/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/PQSafe/ap2-pq-test-vectors/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/PQSafe/ap2-pq-test-vectors/releases/tag/v0.1.0
