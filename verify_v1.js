#!/usr/bin/env node
/**
 * AP2-PQ v1.0 Conformance Vector Verifier — Sprint S7 (2026-05-21)
 *
 * Tests all 100 new vectors under vectors/v1.0/:
 *   - Positive vectors (ml_dsa_65, falcon_1024, edge_cases): ECDSA + ML-DSA-65 MUST pass
 *   - Negative vectors: ECDSA + ML-DSA-65 MUST fail (or parsing must throw)
 *
 * Exit 0 = all pass; Exit 1 = any failure.
 */

'use strict';

const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa.js');
const { p256 } = require('@noble/curves/p256');
const canonicalize = require('canonicalize');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------
function b64urlToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64');
}
function hexToBytes(s) { return Buffer.from(s, 'hex'); }
function sha256(bytes) { return crypto.createHash('sha256').update(bytes).digest(); }

// ---------------------------------------------------------------------------
// Load public keys from original metadata.json
// ---------------------------------------------------------------------------
const meta = JSON.parse(fs.readFileSync(path.join(__dirname, 'vectors', 'metadata.json'), 'utf8'));
const ECDSA_PUBKEY_HEX = meta.ecdsa_public_key_compressed_hex;
const MLDSA_PUBKEY_B64U = meta.mldsa_public_key_base64url;

// ---------------------------------------------------------------------------
// Verify one positive vector
// ---------------------------------------------------------------------------
function verifyPositive(vec) {
  const result = { id: vec.id, profile: vec.profile, ecdsaOk: false, mldsaOk: false, error: null };
  try {
    const canonical = canonicalize(vec.mandate_input);
    const canonBytes = Buffer.from(canonical, 'utf8');
    const fp = sha256(canonBytes);

    // Check stored fingerprint matches re-computed fingerprint
    const computedFp = fp.toString('hex');
    if (vec.fingerprint_hex && computedFp !== vec.fingerprint_hex) {
      result.error = `Fingerprint mismatch: stored=${vec.fingerprint_hex} computed=${computedFp}`;
      return result;
    }

    // ECDSA
    const ecdsaDer = b64urlToBytes(vec.ecdsa_sig_der_base64url);
    const ecdsaPk = hexToBytes(ECDSA_PUBKEY_HEX);
    const sig = p256.Signature.fromDER(ecdsaDer);
    result.ecdsaOk = p256.verify(sig, fp, ecdsaPk, { lowS: true });

    // ML-DSA-65
    const mldsaSig = b64urlToBytes(vec.mldsa_sig_base64url);
    const mldsaPk = b64urlToBytes(MLDSA_PUBKEY_B64U);
    result.mldsaOk = ml_dsa65.verify(mldsaSig, fp, mldsaPk);

  } catch (e) {
    result.error = e.message;
  }
  return result;
}

// ---------------------------------------------------------------------------
// Verify one negative vector — MUST fail
// ---------------------------------------------------------------------------
function verifyNegative(vec) {
  const result = { id: vec.id, profile: 'negative', ecdsaFailed: false, mldsaFailed: false, error: null };
  try {
    const canonical = canonicalize(vec.mandate_input);
    const canonBytes = Buffer.from(canonical, 'utf8');
    const fp = sha256(canonBytes);

    const ecdsaDer = hexToBytes(vec.ecdsa_sig_der_hex);
    const ecdsaPk = hexToBytes(ECDSA_PUBKEY_HEX);
    let ecdsaOk = false;
    try {
      const sig = p256.Signature.fromDER(ecdsaDer);
      ecdsaOk = p256.verify(sig, fp, ecdsaPk, { lowS: true });
    } catch { ecdsaOk = false; }
    result.ecdsaFailed = !ecdsaOk;

    const mldsaSig = b64urlToBytes(vec.mldsa_sig_base64url);
    const mldsaPk = b64urlToBytes(MLDSA_PUBKEY_B64U);
    let mldsaOk = false;
    try { mldsaOk = ml_dsa65.verify(mldsaSig, fp, mldsaPk); } catch { mldsaOk = false; }
    result.mldsaFailed = !mldsaOk;

  } catch (e) {
    result.error = e.message;
    result.ecdsaFailed = true;  // parse error = verification failure = expected
    result.mldsaFailed = true;
  }
  return result;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
function main() {
  const baseDir = path.join(__dirname, 'vectors', 'v1.0');
  const positiveCategories = ['ml_dsa_65', 'falcon_1024', 'edge_cases'];
  const negativeCategory = 'negative';

  console.log('AP2-PQ v1.0 Conformance Vector Verification — Sprint S7');
  console.log('='.repeat(60));
  console.log();

  let totalPassed = 0;
  let totalFailed = 0;
  const failures = [];

  // --- Positive categories ---
  for (const cat of positiveCategories) {
    const catDir = path.join(baseDir, cat);
    if (!fs.existsSync(catDir)) { console.log(`  [SKIP] ${cat} — directory not found`); continue; }
    const files = fs.readdirSync(catDir).filter(f => f.endsWith('.json')).sort();
    console.log(`Category: ${cat} (${files.length} vectors)`);
    let catPassed = 0, catFailed = 0;
    for (const file of files) {
      const vec = JSON.parse(fs.readFileSync(path.join(catDir, file), 'utf8'));
      const r = verifyPositive(vec);
      const ok = r.ecdsaOk && r.mldsaOk && !r.error;
      if (ok) { catPassed++; totalPassed++; }
      else {
        catFailed++; totalFailed++;
        failures.push({ id: r.id, cat, error: r.error || `ECDSA=${r.ecdsaOk} ML-DSA=${r.mldsaOk}` });
        console.log(`  FAIL ${r.id} | ECDSA:${r.ecdsaOk} ML-DSA:${r.mldsaOk}${r.error ? ' err:' + r.error : ''}`);
      }
    }
    console.log(`  => ${catPassed} pass, ${catFailed} fail\n`);
  }

  // --- Negative category ---
  const negDir = path.join(baseDir, negativeCategory);
  if (fs.existsSync(negDir)) {
    const files = fs.readdirSync(negDir).filter(f => f.endsWith('.json')).sort();
    console.log(`Category: negative (${files.length} vectors — MUST FAIL)`);
    let catPassed = 0, catFailed = 0;
    for (const file of files) {
      const vec = JSON.parse(fs.readFileSync(path.join(negDir, file), 'utf8'));
      const r = verifyNegative(vec);
      // For negative vectors: pass = at least one signature rejected
    // AP2-PQ mandates BOTH signatures must verify; failure of either = mandate rejected.
    // Some test vectors exercise one-sig failure (e.g. bad ECDSA + good ML-DSA, or vice versa).
    // The vec.expected_verification.ecdsa and .mldsa fields record the precise expected outcome.
    let expectedEcdsa, expectedMldsa;
    if (vec.expected_verification) {
      expectedEcdsa = vec.expected_verification.ecdsa;
      expectedMldsa = vec.expected_verification.mldsa;
    } else {
      expectedEcdsa = false; expectedMldsa = false;
    }
    const ecdsaMatch = r.ecdsaFailed === !expectedEcdsa;
    const mldsaMatch = r.mldsaFailed === !expectedMldsa;
    // Overall pass: at least one sig fails (mandate rejected) AND result matches expected
    const mandateRejected = r.ecdsaFailed || r.mldsaFailed;
    const ok = mandateRejected && ecdsaMatch && mldsaMatch;
      if (ok) { catPassed++; totalPassed++; }
      else {
        catFailed++; totalFailed++;
        failures.push({ id: r.id, cat: 'negative', error: `ECDSA_rejected=${r.ecdsaFailed} MLDSA_rejected=${r.mldsaFailed}` });
        console.log(`  FAIL ${r.id} | ECDSA_rejected:${r.ecdsaFailed} MLDSA_rejected:${r.mldsaFailed}${r.error ? ' err:' + r.error : ''}`);
      }
    }
    console.log(`  => ${catPassed} rejected as expected, ${catFailed} unexpectedly accepted\n`);
  }

  // --- Summary ---
  console.log('='.repeat(60));
  console.log(`Results: ${totalPassed} passed, ${totalFailed} failed`);
  if (failures.length > 0) {
    console.log('\nFailed vectors:');
    for (const f of failures) console.log(`  [${f.cat}] ${f.id}: ${f.error}`);
    process.exit(1);
  } else {
    console.log('\nAll v1.0 vectors verified successfully.');
  }
}

main();
