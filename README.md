# ap2-pq-test-vectors

![CI](https://github.com/PQSafe/ap2-pq-test-vectors/actions/workflows/ci.yml/badge.svg)

Tested on Linux x86-64 / macOS / Windows via GitHub Actions.

Deterministic test vectors for hybrid **ECDSA P-256 + ML-DSA-65** (and Falcon-1024 profile)
signing over RFC 8785 JCS-canonical AP2-style agent-payment mandate payloads.

**Total vectors: 106** (6 legacy TC1–TC5 + TC1-neg + 100 new v1.0 vectors — Sprint S7, 2026-05-21)

Produced by [PQSafe AgentPay](https://pqsafe.xyz) as a contribution to the
FIDO Alliance Payments Technical Working Group discussion on post-quantum
signing profiles for mandate credentials.

**License:** Apache-2.0
**Spec alignment:** AP2 v0.2 (SD-JWT mandate credentials, April 2026),
FIPS 204 (ML-DSA-65), RFC 8785 (JCS), RFC 7515 (JWS/JOSE)
**Algorithm standard:** NIST IR 8547 ipd — ML-DSA-65 / classical algorithm
transition timeline (2030 deprecation / 2035 disallowance for 112-bit)

---

## What Is This?

AP2 is the FIDO Alliance specification for agent payment credentials. The
AP2 v0.2 draft mandates `"alg": "ES256"` (ECDSA P-256) for mandate signing.
These test vectors demonstrate a **hybrid extension**: every mandate is
signed with both ECDSA P-256 (classical) and ML-DSA-65 (post-quantum),
producing a dual-signature envelope that remains verifiable today and is
quantum-resistant for the future.

The signing protocol:

```
1. canonical_bytes = JCS(mandate_fields)   # RFC 8785 — deterministic
2. fingerprint     = SHA-256(canonical_bytes)   # 32 bytes
3. ecdsa_sig       = ECDSA-P-256.Sign(sk, fingerprint)   # DER → Base64url
4. mldsa_sig       = ML-DSA-65.Sign(sk, fingerprint)     # 3309 bytes → Base64url
```

ML-DSA-65 signs the SHA-256 pre-hash of the JCS bytes (HashML-DSA mode
per FIPS 204 §5.4), consistent with the `pq_alg: "ML-DSA-65"` JOSE header
parameter proposed in the [FIDO PQ open letter](https://pqsafe.xyz/fido-pq-letter).

---

## Quick Start

### Node.js

```sh
npm install
npm test
# Runs legacy TC1–TC5 verifier + new v1.0 bulk vector verifier
# => Results: 5 passed, 0 failed   (legacy)
# => Results: 100 passed, 0 failed (v1.0 bulk)

# Or run separately:
npm run test:legacy   # TC1–TC5 only
npm run test:v1       # v1.0 bulk vectors only (100 vectors)
```

### Browser

Open `verify-browser.html` in any modern browser (Chrome 119+, Firefox 120+,
Safari 17+). No build step required. Click "Run All Test Cases".

The browser verifier loads `@noble/post-quantum` and `@noble/curves` from
`esm.sh` CDN (internet access required).

For a live hosted version: [pqsafe.xyz/verify](https://pqsafe.xyz/verify)

---

## Test Cases

| TC | Description | JCS bytes | ECDSA | ML-DSA-65 |
|---|---|---|---|---|
| TC1 | Minimal 5-field mandate | 177 | PASS | PASS |
| TC2 | Array ordering preserved | 316 | PASS | PASS |
| TC3 | Decimal normalization (1.10 → 1.1) | 176 | PASS | PASS |
| TC4 | 7-year retention (HKMA Cap. 615) | 454 | PASS | PASS |
| TC5 | Tamper detection (+1 cent) | — | FAIL (expected) | FAIL (expected) |

### TC1 — Minimal 5-field mandate

```json
{
  "agent_id": "did:web:agents.example.com:agent-tc1",
  "amount": "125.00",
  "currency": "HKD",
  "nonce": "6b86b273ff34fce19d6b804eff5a3f57",
  "recipient": "did:web:seniordeli.com:payee:main"
}
```

JCS fingerprint (SHA-256): `8617d93f851c2a1fb72f49c90a27e874666fd0c98b4992809d55eec6ef1da539`

### TC2 — Array ordering preserved

Verifies RFC 8785 §3.2.2: array element order is preserved (not sorted).
`payee_constraints` list contains 3 DIDs in insertion order; the JCS output
must match exactly.

### TC3 — Decimal normalization

Input `spend_cap: 1.10` → JCS serializes as `1.1` (RFC 8785 §3.2.2.3.2).
Verifies parsers handle floating-point normalization consistently.

### TC4 — 7-year retention / HKMA Cap. 615

Realistic production-like mandate with `issued_at`, `pq_algorithm`,
`pq_canonicalization`, `pq_pubkey_ref`, and nested `retention_metadata`.
Demonstrates a compliant hybrid mandate for HKMA Cap. 615 (7-year retention).

### TC5 — Tamper detection

TC1's valid signatures applied to a mandate where `amount` is `125.01`
(+1 cent). Both `ecdsa_verify` and `mldsa_verify` MUST return `false`.

---

## Public Key Material

All five test cases share one ephemeral key pair (test-only, not for production):

| Key | Value |
|---|---|
| ECDSA P-256 compressed pubkey | `036b8ed0d5120ce381bf170dacc649b382c432d849fa5d848d5503719c231ce5e1` |
| ML-DSA-65 pubkey SHA-256 (first 16 hex) | `f9b83d417d6d92b9...` |
| ML-DSA-65 pubkey (full Base64url) | See `vectors/metadata.json` |

**Warning:** These are ephemeral test keys generated from a fixed seed for
reproducibility. The private key material is in `generate_vectors.ts`. Do NOT
use in production.

---

## v1.0 Bulk Vectors (Sprint S7 — 2026-05-21)

100 new conformance vectors added under `vectors/v1.0/`:

| Category | Count | Description |
|---|---|---|
| `ml_dsa_65` | 40 | ML-DSA-65 positive: varied msg sizes 32B–4KB, 1–12 currencies, 1–10 recipients, optional fields |
| `falcon_1024` | 30 | Falcon-1024 profile: parallel coverage with ML-DSA-65 back-end (replace with Falcon-1024 sig when liboqs available) |
| `edge_cases` | 15 | Edge cases: all-zero nonce, max-precision float, large payloads, epoch timestamps, deeply nested objects |
| `negative` | 15 | Negative: tampered amounts, wrong keys, corrupted sigs, replays, expired timestamps, downgrade attempts |

**Negative vector semantics:** AP2-PQ requires BOTH ECDSA and ML-DSA-65 to verify. Any single failure
causes mandate rejection. Vectors neg_008/009/014 test ECDSA failure with valid ML-DSA; neg_010 tests
ML-DSA failure with valid ECDSA. All 15 negative vectors confirm mandate rejection.

```sh
# Run v1.0 verifier
node verify_v1.js
# => All v1.0 vectors verified successfully. (100/100)
```

## Repository Structure

```
ap2-pq-test-vectors/
├── README.md                    This file
├── LICENSE                      Apache-2.0
├── package.json                 npm test runner (v0.3.0)
├── verify.js                    Node.js verifier — legacy TC1–TC5
├── verify_v1.js                 Node.js verifier — v1.0 bulk vectors (100 vectors)
├── verify-browser.html          Single-page browser verifier (no build step)
├── generate_vectors.ts          Original deterministic vector generator (TC1–TC5)
├── generate_bulk_vectors.ts     Bulk generator — Sprint S7 v1.0 vectors
└── vectors/
    ├── metadata.json            Shared key material + generation metadata
    ├── all_vectors.json         All legacy TCs in one file
    ├── all_vectors_v1.json      All v1.0 vectors registry
    ├── tc1/vector.json          TC1 — minimal mandate
    ├── tc2/vector.json          TC2 — array ordering
    ├── tc3/vector.json          TC3 — decimal normalization
    ├── tc4/vector.json          TC4 — retention metadata
    ├── tc5/vector.json          TC5 — tamper detection (+1 cent)
    ├── tc1-neg/vector.json      TC1-neg — byte-flip tamper
    └── v1.0/
        ├── ml_dsa_65/           vec_001 – vec_040 (40 vectors)
        ├── falcon_1024/         vec_101 – vec_130 (30 vectors)
        ├── edge_cases/          vec_201 – vec_215 (15 vectors)
        └── negative/            neg_001 – neg_015 (15 vectors)
```

---

## Algorithm Selection Rationale

**Why ML-DSA-65 over Falcon-512 or SLH-DSA?**

- **Falcon-512**: requires constant-time floating-point arithmetic; timing
  side-channel risk is unacceptable in payment signing infrastructure.
- **SLH-DSA**: signatures range 7,856–49,856 bytes — impractical for
  per-transaction mandate payloads over standard payment APIs.
- **ML-DSA-65** at 3,309 bytes represents the correct engineering trade-off
  for regulated financial deployments.

**Why ECDSA P-256?**

AP2 v0.2 mandates `"alg": "ES256"`. These vectors extend the existing spec
with a drop-in hybrid path rather than replacing it.

**NIST IR 8547 compliance gap**

NIST IR 8547 ipd proposes deprecating 112-bit classical algorithms (including
P-256) by 2030 and disallowance by 2035. Financial institutions with 5–7 year
mandatory record retention (HKMA Cap. 615, PSD2 Art. 69) face a compliance
gap if mandates are signed exclusively with ES256 today and remain within
their retention window when CRQCs become available.

---

## Reproducibility

Regenerate all vectors:

```sh
npm install
npx ts-node generate_vectors.ts
```

Uses `@noble/post-quantum@0.6.0` and `@noble/curves@1.4.0` (pinned). ML-DSA-65
signature determinism is achieved by zeroing the optional randomness
parameter (`rnd` input per FIPS 204). Output matches `vectors/all_vectors.json`
byte-for-byte.

**Note on library versions:** The vectors were produced with `@noble/curves@1.4.0`.
The `package.json` pins this version because the ECDSA DER parsing API changed
in v2.x (`Signature.fromDER` → `Signature.fromBytes(bytes, 'der')`). If you
update noble/curves to v2+, update `verify.js` accordingly.

Generated: `2026-05-01T16:20:41.094Z`

---

## Citation

```bibtex
@misc{pqsafe2026ap2testvectors,
  title   = {{AP2-PQ Test Vectors}: Hybrid ECDSA P-256 + ML-DSA-65 Signing over JCS-Canonical Agent Payment Mandates},
  author  = {{PQSafe AgentPay}},
  year    = {2026},
  url     = {https://github.com/PQSafe/ap2-pq-test-vectors},
  note    = {Apache-2.0 License. Spec alignment: AP2 v0.2, FIPS 204, RFC 8785.}
}
```

---

## References

- [AP2 v0.2 Specification](https://ap2.dev/) — Agent Payment Authorization profile
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/ipd) — ML-DSA (Module-Lattice Digital Signature Standard)
- [NIST IR 8547 ipd](https://csrc.nist.gov/pubs/ir/8547/ipd) — Algorithm transition timeline
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) — JSON Canonicalization Scheme (JCS)
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) — JSON Web Signature (JWS)
- [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) — ML-DSA-65 implementation
- [@noble/curves](https://github.com/paulmillr/noble-curves) — ECDSA P-256 implementation
- [HKMA Quantum Preparedness](https://www.hkma.gov.hk/) — HKMA quantum readiness guidance
- [pqsafe.xyz/fido-pq-letter](https://pqsafe.xyz/fido-pq-letter) — FIDO Alliance open letter

---

*PQSafe AgentPay — raymond@pqsafe.xyz — [pqsafe.xyz](https://pqsafe.xyz)*
*Apache-2.0 — contributions welcome*
