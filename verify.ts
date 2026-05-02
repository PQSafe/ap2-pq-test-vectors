/**
 * AP2 PQ Test Vectors — TypeScript Verifier
 *
 * Verifies TC1 hybrid ECDSA P-256 + ML-DSA-65 signatures over the canonical
 * JCS (RFC 8785) byte sequence of the ap2-minimal-mandate test vector.
 *
 * Usage:
 *   npm install
 *   npx ts-node verify.ts
 *
 * Expected output:
 *   ECDSA: ✓ | ML-DSA-65: ✓
 *
 * Dependencies: @noble/post-quantum@0.6.0, @noble/curves@1.4.0,
 *               canonicalize@2.0.0, ts-node@10.9.2, typescript@5.4.5
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { p256 } from '@noble/curves/p256';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
// @ts-ignore
import canonicalize from 'canonicalize';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function sha256(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(data).digest());
}

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function fromBase64url(b64url: string): Uint8Array {
  // Pad to multiple of 4
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (padded.length % 4)) % 4;
  return new Uint8Array(Buffer.from(padded + '='.repeat(pad), 'base64'));
}

function toHex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}

// ---------------------------------------------------------------------------
// Test vector constants (TC1 — tc1-minimal)
// ---------------------------------------------------------------------------

/** RFC 8785 JCS-canonical bytes of the TC1 mandate (177 bytes) */
const MANDATE = {
  agent_id: 'did:web:agents.example.com:agent-tc1',
  amount: '125.00',
  currency: 'HKD',
  nonce: '6b86b273ff34fce19d6b804eff5a3f57',
  recipient: 'did:web:seniordeli.com:payee:main',
};

/** Expected JCS hex (derived programmatically for cross-check) */
const EXPECTED_JCS_HEX =
  '7b226167656e745f6964223a226469643a7765623a6167656e74732e65786' +
  '16d706c652e636f6d3a6167656e742d746331222c22616d6f756e74223a22' +
  '313235' +
  '2e3030222c2263757272656e6379223a22484b44222c226e6f6e6365223a22' +
  '3662383662323733666633346663653139643662383034656666356133663537' +
  '222c22726563697069656e74223a226469643a7765623a73656e696f7264656c69' +
  '2e636f6d3a70617965653a6d61696e227d';

/** Expected SHA-256 fingerprint */
const EXPECTED_FINGERPRINT_HEX =
  '8617d93f851c2a1fb72f49c90a27e874666fd0c98b4992809d55eec6ef1da539';

/** ECDSA P-256 public key (compressed, 33 bytes) */
const ECDSA_PK_HEX =
  '036b8ed0d5120ce381bf170dacc649b382c432d849fa5d848d5503719c231ce5e1';

/** ML-DSA-65 public key SHA-256 fingerprint (for display) */
const MLDSA_PK_FINGERPRINT = 'f9b83d417d6d92b9';

// ---------------------------------------------------------------------------
// Load signatures and ML-DSA-65 public key from sibling files
// ---------------------------------------------------------------------------

const dir = __dirname;

function readSiblingFile(name: string): string {
  return readFileSync(join(dir, name), 'utf8').trim();
}

const ecdsaSigB64url = readSiblingFile('ecdsa-p256.sig');
const mldsaSigB64url = readSiblingFile('ml-dsa-65.sig');
const mldsaPkB64url = readSiblingFile('mldsa-public-key.b64url');

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

function verifyEcdsa(): boolean {
  try {
    const canonical = canonicalize(MANDATE) as string;
    const jcsBytes = new TextEncoder().encode(canonical);
    const fingerprint = sha256(jcsBytes);

    // Cross-check JCS bytes
    const jcsHex = Buffer.from(jcsBytes).toString('hex');
    if (!jcsHex.startsWith(EXPECTED_JCS_HEX.slice(0, 40))) {
      process.stderr.write('JCS mismatch\n');
      return false;
    }

    // Cross-check fingerprint
    if (toHex(fingerprint) !== EXPECTED_FINGERPRINT_HEX) {
      process.stderr.write(`Fingerprint mismatch: got ${toHex(fingerprint)}\n`);
      return false;
    }

    const pk = fromHex(ECDSA_PK_HEX);
    const derSig = fromBase64url(ecdsaSigB64url);

    // noble/curves@1.4.0: fromDER is the correct method
    const sig = p256.Signature.fromDER(derSig);

    return p256.verify(sig, fingerprint, pk, { lowS: true });
  } catch (e) {
    process.stderr.write(`ECDSA error: ${e}\n`);
    return false;
  }
}

function verifyMldsa(): boolean {
  try {
    const canonical = canonicalize(MANDATE) as string;
    const jcsBytes = new TextEncoder().encode(canonical);
    const fingerprint = sha256(jcsBytes);

    const pk = fromBase64url(mldsaPkB64url);
    const sig = fromBase64url(mldsaSigB64url);

    if (sig.length !== 3309) {
      process.stderr.write(`ML-DSA-65 sig length: expected 3309, got ${sig.length}\n`);
      return false;
    }

    // noble-post-quantum v0.6.0: verify(signature, message, publicKey)
    return ml_dsa65.verify(sig, fingerprint, pk);
  } catch (e) {
    process.stderr.write(`ML-DSA-65 error: ${e}\n`);
    return false;
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

const ecdsaOk = verifyEcdsa();
const mldsaOk = verifyMldsa();

const ecdsaLabel = ecdsaOk ? '✓' : '✗';
const mldsaLabel = mldsaOk ? '✓' : '✗';

process.stdout.write(`ECDSA: ${ecdsaLabel} | ML-DSA-65: ${mldsaLabel}\n`);

if (!ecdsaOk || !mldsaOk) {
  process.exit(1);
}
