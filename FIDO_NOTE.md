# FIDO_NOTE — Test Vectors Accompanying the FIDO Alliance Open Letter

**Published at:** pqsafe.xyz/fido-pq-letter  
**Date:** May 4 2026  
**Authors:** Raymond Chau and Tris Au Yeung, PQSafe AgentPay, Hong Kong

---

## What This Repository Is

This repository (`PQSafe/ap2-pq-test-vectors`) contains the working reference
implementation described in Part 1 of the open letter to the FIDO Alliance
Payments Technical Working Group.

The open letter proposes a `pq_alg` JOSE header parameter for AP2-style
SD-JWT mandate credentials, enabling hybrid classical + post-quantum signing
without breaking backward compatibility with existing verifiers.

These test vectors demonstrate that the proposal is:

1. **Technically concrete** — not a theoretical proposal. Working TypeScript
   and Python verifiers are included; a browser verifier requires no build step.

2. **Byte-exact and reproducible** — TC1 through TC5 produce identical
   signatures on Mac, Linux x86-64, and Windows when using the pinned
   dependency versions in `package.json`.

3. **Standards-aligned** — JCS per RFC 8785, JOSE header structure per
   RFC 7515, ML-DSA-65 per FIPS 204, algorithm transition per NIST IR 8547
   (initial public draft).

---

## The Compliance Problem This Addresses

AP2 v0.2 (April 28 2026) specifies `"alg": "ES256"` for mandate credentials.
ECDSA P-256 provides approximately 112-bit classical security. This is sound
practice today.

The compliance tension:

- Financial institutions under HKMA (Cap. 615) and PSD2 Article 69 retain
  payment authorization records for five to seven years.
- NIST IR 8547 (initial public draft) proposes deprecating 112-bit classical
  algorithms by 2030, with full disallowance by 2035.
- A mandate signed with ES256 and committed to an immutable audit ledger in
  2026 may be within its mandatory retention window when cryptographically-
  relevant quantum computers become available.
- The HKMA Quantum Preparedness Index (announced February 3 2026) signals
  that post-quantum readiness has moved from research posture to regulatory
  expectation for Hong Kong-regulated institutions.

The `pq_alg` extension is designed to be deployed **before** the compliance
gap materializes, not as an emergency retrofit.

---

## How This Relates to the Open Letter

The open letter (Part 1) states:

> "A working reference implementation is available under Apache-2.0 license
> at github.com/PQSafe/pqsafe. Five deterministic test cases demonstrate
> hybrid ECDSA P-256 + ML-DSA-65 signing over RFC 8785 JCS-canonical mandate
> payloads, with fingerprint verification values that are reproducible on Mac,
> Linux x86-64, and Windows."

This repository **is that implementation**. The TC1 test case in this
repository is the canonical minimum viable demonstration:

- Mandate: 5-field payment instruction (177 JCS bytes)
- SHA-256 fingerprint: `8617d93f851c2a1fb72f49c90a27e874...`
- ECDSA P-256 signature: 71 bytes (DER), in `ecdsa-p256.sig`
- ML-DSA-65 signature: 3,309 bytes, in `ml-dsa-65.sig`

---

## What We Are Asking the Payments TWG

As stated in the open letter, we are asking for three things — not adoption
of our implementation:

1. That the TWG consider defining an **optional** post-quantum signing profile
   at the JOSE header level, consistent with AP2 v0.2's SD-JWT architecture.

2. That the TWG engage with **mandatory retention windows** under HKMA and
   PSD2 as a driver for post-quantum readiness now, not future-proofing.

3. That if the TWG finds value in these test vectors, we welcome the
   opportunity to contribute them to the FIDO conformance testing process.

---

## Relation to Mastercard Verifiable Intent

We explicitly note in the open letter that no public schema for Mastercard
Verifiable Intent has been released as of this writing. We do not assume
structural compatibility with Verifiable Intent.

Our proposal is framed as a **signing profile applicable to any mandate
credential format** the TWG standardizes — whether AP2 SD-JWT, Verifiable
Intent, or a successor format. The `pq_alg` header parameter is intentionally
signing-layer-agnostic.

---

## Contact and Engagement Path

We are prepared to engage through any mechanism the FIDO Alliance prefers:

- Through a FIDO member organization
- Via a formal liaison document
- Participation in a TWG working session

Contact: raymond@pqsafe.xyz | pqsafe.xyz

---

*PQSafe AgentPay, Hong Kong*  
*Apache-2.0 License*
