#!/usr/bin/env node
// AP2-PQ Test Vector Verifier — Node.js (CommonJS)
// Verifies all 5 test cases: TC1-TC4 must pass, TC5 must fail (tamper detection).
//
// Usage:
//   npm install
//   npm test          # runs this file
//   node verify.js    # same
//
// Dependencies: @noble/post-quantum, @noble/curves, canonicalize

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

function hexToBytes(s) {
  return Buffer.from(s, 'hex');
}

function sha256(bytes) {
  return crypto.createHash('sha256').update(bytes).digest();
}

// ---------------------------------------------------------------------------
// Core verification
// ---------------------------------------------------------------------------

function verifyVector(tc, ecdsaPubkeyHex, mldsaPubkeyB64u) {
  const result = { id: tc.id, ecdsaOk: false, mldsaOk: false, error: null };

  try {
    // Get the mandate input (without signature field for TC1-TC4)
    const mandate = tc.mandate_input;
    const canonical = canonicalize(mandate);
    const canonicalBytes = Buffer.from(canonical, 'utf8');
    const fingerprint = sha256(canonicalBytes);

    // Compare fingerprint with expected
    const expectedFp = tc.fingerprint_hex;
    const actualFp = fingerprint.toString('hex');
    if (expectedFp && actualFp !== expectedFp) {
      result.error = `Fingerprint mismatch: expected ${expectedFp}, got ${actualFp}`;
      return result;
    }

    // ECDSA P-256 verify
    const ecdsaSigDer = b64urlToBytes(tc.ecdsa_sig_der_base64url);
    const ecdsaPk = hexToBytes(ecdsaPubkeyHex);
    const sig = p256.Signature.fromDER(ecdsaSigDer);
    result.ecdsaOk = p256.verify(sig, fingerprint, ecdsaPk, { lowS: true });

    // ML-DSA-65 verify: noble/post-quantum API is verify(sig, msg, pubkey)
    const mldsaSig = b64urlToBytes(tc.mldsa_sig_base64url);
    const mldsaPk = b64urlToBytes(mldsaPubkeyB64u);
    result.mldsaOk = ml_dsa65.verify(mldsaSig, fingerprint, mldsaPk);

  } catch (e) {
    result.error = e.message;
  }

  return result;
}

function verifyTC5Tamper(tc5, tc1, ecdsaPubkeyHex, mldsaPubkeyB64u) {
  // TC5: apply TC1's signatures to the tampered mandate — MUST fail
  const result = { id: tc5.id, ecdsaOk: null, mldsaOk: null, error: null };

  try {
    const canonical = canonicalize(tc5.tampered_mandate_input);
    const canonicalBytes = Buffer.from(canonical, 'utf8');
    const fingerprint = sha256(canonicalBytes);

    // Verify tampered fingerprint != original
    const tamperedFp = fingerprint.toString('hex');
    const expectedTamperedFp = tc5.tampered_fingerprint_hex;
    if (expectedTamperedFp && tamperedFp !== expectedTamperedFp) {
      result.error = `Tampered fingerprint mismatch: ${tamperedFp} vs ${expectedTamperedFp}`;
      return result;
    }

    // Apply TC1's signatures to the tampered mandate fingerprint
    const ecdsaSigDer = b64urlToBytes(tc1.ecdsa_sig_der_base64url);
    const ecdsaPk = hexToBytes(ecdsaPubkeyHex);
    const sig = p256.Signature.fromDER(ecdsaSigDer);
    result.ecdsaOk = p256.verify(sig, fingerprint, ecdsaPk, { lowS: true });

    const mldsaSig = b64urlToBytes(tc1.mldsa_sig_base64url);
    const mldsaPk = b64urlToBytes(mldsaPubkeyB64u);
    result.mldsaOk = ml_dsa65.verify(mldsaSig, fingerprint, mldsaPk);

  } catch (e) {
    result.error = e.message;
  }

  return result;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

function main() {
  const vectorsDir = path.join(__dirname, 'vectors');

  // Load metadata (public keys)
  const meta = JSON.parse(fs.readFileSync(path.join(vectorsDir, 'metadata.json'), 'utf8'));
  const ecdsaPubkey = meta.ecdsa_public_key_compressed_hex;
  const mldsaPubkey = meta.mldsa_public_key_base64url;

  // Load all vectors
  const all = JSON.parse(fs.readFileSync(path.join(vectorsDir, 'all_vectors.json'), 'utf8'));

  console.log('AP2-PQ Test Vector Verification');
  console.log('================================');
  console.log(`Generated: ${all.generated_at}`);
  console.log(`@noble/post-quantum: ${all.noble_pq_version}`);
  console.log(`@noble/curves:       ${all.noble_curves_version}`);
  console.log();

  let passed = 0;
  let failed = 0;

  // TC1-TC4: MUST pass
  for (const tcId of ['tc1', 'tc2', 'tc3', 'tc4']) {
    const tc = all.test_cases[tcId];
    const r = verifyVector(tc, ecdsaPubkey, mldsaPubkey);
    const ecdsaStr = r.ecdsaOk ? 'PASS' : 'FAIL';
    const mldsaStr = r.mldsaOk ? 'PASS' : 'FAIL';
    const overall = (r.ecdsaOk && r.mldsaOk) ? 'OK' : 'FAILED';
    if (r.ecdsaOk && r.mldsaOk) passed++;
    else failed++;
    console.log(`${tc.id.toUpperCase().padEnd(20)} | ECDSA: ${ecdsaStr} | ML-DSA-65: ${mldsaStr} | ${overall}`);
    if (r.error) console.log(`  Error: ${r.error}`);
    console.log(`  ${tc.description}`);
    console.log(`  JCS bytes: ${tc.jcs_byte_length} | fingerprint: ${tc.fingerprint_hex}`);
    console.log();
  }

  // TC5: MUST fail (tamper detection)
  const tc5 = all.test_cases['tc5'];
  const tc1 = all.test_cases['tc1'];
  const r5 = verifyTC5Tamper(tc5, tc1, ecdsaPubkey, mldsaPubkey);
  const tamperPass = (r5.ecdsaOk === false && r5.mldsaOk === false);
  if (tamperPass) passed++;
  else failed++;
  console.log(`TC5-TAMPER-DETECTION  | ECDSA: ${r5.ecdsaOk ? 'PASS (UNEXPECTED!)' : 'FAIL (expected)'} | ML-DSA-65: ${r5.mldsaOk ? 'PASS (UNEXPECTED!)' : 'FAIL (expected)'} | ${tamperPass ? 'OK' : 'FAILED'}`);
  if (r5.error) console.log(`  Error: ${r5.error}`);
  console.log(`  ${tc5.description}`);
  console.log(`  Both sigs must reject +1 cent tampered mandate.`);
  console.log();

  console.log('================================');
  console.log(`Results: ${passed} passed, ${failed} failed`);

  if (failed > 0) {
    process.exit(1);
  }
}

main();
