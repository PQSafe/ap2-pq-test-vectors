# AP2 v0.2 Alignment Note — `pq_alg` JOSE Header Parameter

**Status:** Proposal — not a final FIDO or AP2 specification  
**AP2 base version:** v0.2 (released April 28 2026)  
**Author:** PQSafe AgentPay, Hong Kong

---

## AP2 v0.2 SD-JWT Mandate Credential Architecture

AP2 v0.2 specifies mandate credentials as SD-JWTs (Selective Disclosure JWT,
draft-ietf-oauth-selective-disclosure-jwt). The JOSE protected header of an
AP2 v0.2 mandate SD-JWT currently specifies:

```json
{
  "alg": "ES256",
  "_sd_alg": "sha-256"
}
```

Where:
- `alg` is the standard JOSE algorithm identifier (RFC 7515 §4.1.1)
- `ES256` is ECDSA using P-256 and SHA-256 (approximately 112-bit classical security)
- `_sd_alg` identifies the hash algorithm used for selective disclosure commitments

---

## The `pq_alg` Extension

We propose adding two new JOSE header parameters to this structure:

```json
{
  "alg": "ES256",
  "pq_alg": "ML-DSA-65",
  "pq_sig": "<Base64url-encoded ML-DSA-65 signature, 4412 chars>",
  "_sd_alg": "sha-256"
}
```

### `pq_alg` — Post-Quantum Algorithm

- **Parameter name:** `pq_alg`
- **Type:** String
- **Allowed values:** `"ML-DSA-65"` | `"Ed25519+ML-DSA-65"`
- **Semantics:** Identifies the post-quantum or hybrid algorithm used to
  produce the `pq_sig` value. MUST be ignored by verifiers that do not
  implement the post-quantum profile.
- **Classical `alg` behavior:** The `alg` parameter MUST remain present
  and valid; `pq_alg` is additive, not a replacement.

### `pq_sig` — Post-Quantum Signature

- **Parameter name:** `pq_sig`
- **Type:** String (Base64url, RFC 4648 §5, unpadded)
- **Semantics:** The post-quantum signature over the JWS Signing Input
  (per RFC 7515 §7.2.1). Algorithm is identified by `pq_alg`.
- **Encoded length for `"ML-DSA-65"`:** 4,412 characters (3,309 raw bytes).

---

## Signing Input and Pre-Hashing

For the `pq_alg: "ML-DSA-65"` profile, implementations MUST use HashML-DSA
mode (FIPS 204 §5.4):

```
signing_input = ASCII(BASE64URL(header)) || 0x2E || ASCII(BASE64URL(payload))
fingerprint   = SHA-256(signing_input)          # 32 bytes
pq_sig_bytes  = ML-DSA-65.Sign(sk, fingerprint) # 3309 bytes
pq_sig        = BASE64URL(pq_sig_bytes)
```

This is consistent with the approach used in these test vectors, where the
"signing input" for the pre-JWT case is the RFC 8785 JCS canonical byte
sequence of the mandate payload directly (prior to SD-JWT encoding).

---

## Relationship to Test Vectors in This Repository

These test vectors demonstrate the **pre-JWT layer** of the signing protocol:
the RFC 8785 JCS canonical bytes of the raw mandate payload (before SD-JWT
encoding). This is the signing primitive that feeds the JOSE header `pq_sig`
computation.

TC1 (`tc1-minimal`) uses a 5-field mandate payload that maps directly to the
AP2 v0.2 mandate fields. The signing key, canonical form, and signatures are
exactly the values that would populate `pq_sig` in a conforming AP2 v0.2
SD-JWT mandate credential.

---

## Backward Compatibility

This extension is designed for **full backward compatibility**:

- Classical verifiers (AP2 v0.2 conformant, no PQ support) process `alg: "ES256"`
  normally and MUST ignore `pq_alg` and `pq_sig` per RFC 7515 §4.2
  (unrecognized header parameters are ignored).
- Post-quantum-capable verifiers verify both `alg` / ES256 and `pq_alg` / ML-DSA-65.
- No changes to the SD-JWT payload structure, `_sd` claims, or selective
  disclosure mechanism are required.

---

## OID Alignment

| Algorithm | OID | Standard |
|---|---|---|
| ML-DSA-65 | `2.16.840.1.101.3.4.3.18` | FIPS 204 (use with "(initial public draft)" qualifier until FIPS 204 is finalized) |
| ECDSA P-256 | `1.2.840.10045.4.3.2` | ANSI X9.62 / RFC 5480 |
| Ed25519 (hybrid profile) | `1.3.101.112` | RFC 8410 |

---

## Algorithm Identifier Registration Path

The `pq_alg` and `pq_sig` JOSE header parameters would require registration
in the IANA JSON Web Signature and Encryption Header Parameters registry
(per RFC 7515 §4.2) before use in a published standard. This note describes
a **proposal for TWG consideration**, not a finalized registration.

---

## Summary

The `pq_alg` JOSE header extension is the smallest possible change to the
AP2 v0.2 SD-JWT mandate credential structure that:

1. Adds post-quantum signing capability
2. Preserves full backward compatibility with classical verifiers
3. Requires no changes to the selective disclosure mechanism
4. Is aligned with FIPS 204 and NIST IR 8547 (initial public draft) algorithm
   transition guidance

These test vectors provide a concrete, runnable demonstration of the
signing protocol for FIDO Payments TWG review.

---

*PQSafe AgentPay, Hong Kong — raymond@pqsafe.xyz*  
*Apache-2.0 License*
