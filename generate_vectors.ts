/**
 * AP2 PQ Extension — Deterministic Test Vector Generator
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { p256 } from '@noble/curves/p256';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
// @ts-ignore
import canonicalize from 'canonicalize';

interface MandateEnvelope { [key: string]: unknown; }

interface TcResult {
  id: string; description: string; mandate_input: MandateEnvelope;
  jcs_hex: string; jcs_base64url: string; jcs_byte_length: number;
  fingerprint_hex: string;
  ecdsa_sig_der_hex: string; ecdsa_sig_der_base64url: string;
  ecdsa_sig_byte_length: number; ecdsa_verify: boolean;
  mldsa_sig_base64url: string; mldsa_sig_first32_hex: string; mldsa_verify: boolean;
  dual_signed_envelope: MandateEnvelope;
}

interface TamperedResult {
  id: string; description: string;
  original_fingerprint_hex: string;
  tampered_mandate_input: MandateEnvelope;
  tampered_jcs_hex: string; tampered_fingerprint_hex: string;
  fingerprints_match: boolean;
  ecdsa_verify_with_original_sig: boolean;
  mldsa_verify_with_original_sig: boolean;
}

function toHex(b: Uint8Array): string { return Buffer.from(b).toString('hex'); }
function toBase64url(b: Uint8Array): string { return Buffer.from(b).toString('base64url'); }
function sha256(data: Uint8Array | string): Uint8Array {
  const input = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return new Uint8Array(createHash('sha256').update(input).digest());
}
function jcsBytes(obj: MandateEnvelope): Uint8Array {
  const canonical: string = canonicalize(obj);
  return new TextEncoder().encode(canonical);
}
function fingerprint(m: MandateEnvelope): Uint8Array { return sha256(jcsBytes(m)); }

function ecdsaKeyFromSeed(seedInput: string): { sk: Uint8Array; pk: Uint8Array } {
  const skBytes = sha256(seedInput);
  const pkCompressed = p256.getPublicKey(skBytes, true);
  return { sk: skBytes, pk: pkCompressed };
}

function ecdsaSign(sk: Uint8Array, msgHash: Uint8Array): Uint8Array {
  const sig = p256.sign(msgHash, sk, { lowS: true });
  // @noble/curves Signature has toDERRawBytes() in some versions, toBytes('der') in others
  // @ts-ignore
  if (typeof sig.toDERRawBytes === 'function') return sig.toDERRawBytes();
  // @ts-ignore
  return sig.toBytes('der');
}

function ecdsaVerify(pk: Uint8Array, msgHash: Uint8Array, derSig: Uint8Array): boolean {
  try {
    // @ts-ignore
    const sig = p256.Signature.fromDER ? p256.Signature.fromDER(derSig) : p256.Signature.fromBytes(derSig, 'der');
    return p256.verify(sig, msgHash, pk, { lowS: true });
  } catch { return false; }
}

function mldsaSign(sk: Uint8Array, msgHash: Uint8Array): Uint8Array {
  // noble-post-quantum v0.6.0: sign(msg, secretKey, opts)
  const zeroRnd = new Uint8Array(32);
  try {
    // @ts-ignore
    return ml_dsa65.sign(msgHash, sk, { seed: zeroRnd });
  } catch {
    const orig = globalThis.crypto?.getRandomValues?.bind(globalThis.crypto);
    if (globalThis.crypto) {
      let n = 0;
      globalThis.crypto.getRandomValues = <T extends ArrayBufferView>(arr: T): T => {
        if (n === 0 && arr.byteLength === 32) {
          n++;
          new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength).fill(0);
          return arr;
        }
        return orig ? orig(arr) : arr;
      };
    }
    const sig = ml_dsa65.sign(msgHash, sk);
    if (orig && globalThis.crypto) globalThis.crypto.getRandomValues = orig;
    return sig;
  }
}

function mldsaVerify(pk: Uint8Array, msgHash: Uint8Array, sig: Uint8Array): boolean {
  // noble-post-quantum v0.6.0: verify(signature, msg, publicKey)
  try { return ml_dsa65.verify(sig, msgHash, pk); } catch { return false; }
}

function buildTc(id: string, description: string, mandate: MandateEnvelope,
                 ecdsaSk: Uint8Array, ecdsaPk: Uint8Array,
                 mldsaSk: Uint8Array, mldsaPk: Uint8Array, mldsaPkFp16: string): TcResult {
  const jcs = jcsBytes(mandate);
  const fp = fingerprint(mandate);
  const ecdsaDer = ecdsaSign(ecdsaSk, fp);
  const ecdsaOk = ecdsaVerify(ecdsaPk, fp, ecdsaDer);
  const mldsaSig = mldsaSign(mldsaSk, fp);
  const mldsaOk = mldsaVerify(mldsaPk, fp, mldsaSig);
  if (!ecdsaOk) throw new Error(`ECDSA verify FAIL ${id}`);
  if (!mldsaOk) throw new Error(`ML-DSA verify FAIL ${id}`);
  const dualEnvelope: MandateEnvelope = {
    ...mandate,
    signature: {
      alg: 'ap2-ecdsa-p256+ap2-mldsa65',
      ecdsa: toBase64url(ecdsaDer),
      mldsa: toBase64url(mldsaSig),
      pubkey_fingerprint: mldsaPkFp16,
    },
  };
  return {
    id, description, mandate_input: mandate,
    jcs_hex: toHex(jcs), jcs_base64url: toBase64url(jcs), jcs_byte_length: jcs.length,
    fingerprint_hex: toHex(fp),
    ecdsa_sig_der_hex: toHex(ecdsaDer), ecdsa_sig_der_base64url: toBase64url(ecdsaDer),
    ecdsa_sig_byte_length: ecdsaDer.length, ecdsa_verify: ecdsaOk,
    mldsa_sig_base64url: toBase64url(mldsaSig),
    mldsa_sig_first32_hex: toHex(mldsaSig.slice(0, 32)),
    mldsa_verify: mldsaOk,
    dual_signed_envelope: dualEnvelope,
  };
}

async function main(): Promise<void> {
  console.log('AP2 PQ Extension — Test Vector Generator\n');
  const { sk: ecdsaSk, pk: ecdsaPkCompressed } = ecdsaKeyFromSeed('pqsafe-ap2-tc-ecdsa');
  const ecdsaPkUncompressed = p256.getPublicKey(ecdsaSk, false);
  const mldsaSeed = sha256('pqsafe-ap2-tc-mldsa');
  const { publicKey: mldsaPk, secretKey: mldsaSk } = ml_dsa65.keygen(mldsaSeed);
  const mldsaPkSha256 = sha256(mldsaPk);
  const mldsaPkFp16 = toHex(mldsaPkSha256).slice(0, 16);

  console.log(`ECDSA private key: ${toHex(ecdsaSk)}`);
  console.log(`ECDSA pubkey compressed: ${toHex(ecdsaPkCompressed)}`);
  console.log(`ML-DSA-65 seed: ${toHex(mldsaSeed)}`);
  console.log(`ML-DSA-65 pubkey length: ${mldsaPk.length} bytes`);
  console.log(`ML-DSA-65 pubkey fp16: ${mldsaPkFp16}\n`);

  const tc1 = buildTc('tc1-minimal', 'Minimal 5-field mandate', {
    agent_id: 'did:web:agents.example.com:agent-tc1',
    amount: '125.00', currency: 'HKD',
    nonce: '6b86b273ff34fce19d6b804eff5a3f57',
    recipient: 'did:web:seniordeli.com:payee:main',
  }, ecdsaSk, ecdsaPkCompressed, mldsaSk, mldsaPk, mldsaPkFp16);

  const tc2 = buildTc('tc2-array-ordering', 'Array ordering preserved', {
    agent_id: 'did:web:agents.example.com:agent-tc2',
    currency: 'HKD',
    nonce: 'd4735e3a265e16eee03f59718b9b5d03',
    payee_constraints: [
      { payee_id: 'did:web:airwallex.com:merchant:aw_zzzlast' },
      { payee_id: 'did:web:stripe.com:merchant:acct_aaafirst' },
      { payee_id: 'did:web:wise.com:account:P999middle' },
    ],
    spend_cap: 50000,
  }, ecdsaSk, ecdsaPkCompressed, mldsaSk, mldsaPk, mldsaPkFp16);

  const tc3 = buildTc('tc3-decimal', 'Decimal 1.10 -> 1.1', {
    agent_id: 'did:web:agents.example.com:agent-tc3',
    currency: 'USD',
    nonce: '4b227777d4dd1fc61c6f884f48641d02',
    recipient: 'did:web:payee.example.com:acct-001',
    spend_cap: 1.10,
  }, ecdsaSk, ecdsaPkCompressed, mldsaSk, mldsaPk, mldsaPkFp16);

  const tc4 = buildTc('tc4-retention', '7-year retention HKMA Cap615', {
    agent_id: 'did:web:agents.example.com:agent-tc4',
    amount: '88000.00', currency: 'HKD',
    issued_at: '2026-05-01T00:00:00.000Z',
    nonce: 'ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d',
    pq_algorithm: 'ML-DSA-65',
    pq_canonicalization: 'JCS',
    pq_pubkey_ref: 'did:web:keys.pqsafe.io#mldsa65-2026',
    recipient: 'did:web:seniordeli.com:payee:main',
    retention_metadata: { policy: 'HKMA-Cap615-7yr', retention_until: '2033-05-01T00:00:00.000Z' },
  }, ecdsaSk, ecdsaPkCompressed, mldsaSk, mldsaPk, mldsaPkFp16);

  // TC5: Tamper detection
  const tc5Tampered: MandateEnvelope = {
    agent_id: 'did:web:agents.example.com:agent-tc1',
    amount: '125.01', currency: 'HKD',
    nonce: '6b86b273ff34fce19d6b804eff5a3f57',
    recipient: 'did:web:seniordeli.com:payee:main',
  };
  const tc5TamperedJcs = jcsBytes(tc5Tampered);
  const tc5TamperedFp = fingerprint(tc5Tampered);
  const tc1EcdsaDer = Buffer.from(tc1.ecdsa_sig_der_hex, 'hex');
  const tc1MldsaSig = Buffer.from(tc1.mldsa_sig_base64url, 'base64url');
  const tc5: TamperedResult = {
    id: 'tc5-tamper-detection',
    description: 'TC1 sigs vs +1 cent tampered mandate — MUST fail',
    original_fingerprint_hex: tc1.fingerprint_hex,
    tampered_mandate_input: tc5Tampered,
    tampered_jcs_hex: toHex(tc5TamperedJcs),
    tampered_fingerprint_hex: toHex(tc5TamperedFp),
    fingerprints_match: tc1.fingerprint_hex === toHex(tc5TamperedFp),
    ecdsa_verify_with_original_sig: ecdsaVerify(ecdsaPkCompressed, tc5TamperedFp, tc1EcdsaDer),
    mldsa_verify_with_original_sig: mldsaVerify(mldsaPk, tc5TamperedFp, new Uint8Array(tc1MldsaSig)),
  };

  if (tc5.fingerprints_match) throw new Error('TC5 FAIL: fingerprints should not match');
  if (tc5.ecdsa_verify_with_original_sig) throw new Error('TC5 FAIL: ECDSA accepted tampered');
  if (tc5.mldsa_verify_with_original_sig) throw new Error('TC5 FAIL: ML-DSA accepted tampered');

  const vectors = {
    generated_at: new Date().toISOString(),
    spec_version: '03_pqsafe_ap2_test_vectors_spec.md@2026-05-01',
    noble_pq_version: '0.6.0',
    noble_curves_version: '1.4.0',
    canonicalize_version: '2.0.0',
    ecdsa_private_key_hex: toHex(ecdsaSk),
    ecdsa_public_key_compressed_hex: toHex(ecdsaPkCompressed),
    ecdsa_public_key_uncompressed_hex: toHex(ecdsaPkUncompressed),
    mldsa_seed_hex: toHex(mldsaSeed),
    mldsa_public_key_base64url: toBase64url(mldsaPk),
    mldsa_public_key_sha256_hex: toHex(mldsaPkSha256),
    mldsa_pubkey_fingerprint_16: mldsaPkFp16,
    tc1, tc2, tc3, tc4, tc5,
  };

  writeFileSync('vectors.json', JSON.stringify(vectors, null, 2));
  console.log('\n✓ vectors.json written');
  console.log(`TC1 ECDSA=${tc1.ecdsa_verify} ML-DSA=${tc1.mldsa_verify}`);
  console.log(`TC2 ECDSA=${tc2.ecdsa_verify} ML-DSA=${tc2.mldsa_verify}`);
  console.log(`TC3 ECDSA=${tc3.ecdsa_verify} ML-DSA=${tc3.mldsa_verify}`);
  console.log(`TC4 ECDSA=${tc4.ecdsa_verify} ML-DSA=${tc4.mldsa_verify}`);
  console.log(`TC5 tamper rejected: ECDSA=${!tc5.ecdsa_verify_with_original_sig} ML-DSA=${!tc5.mldsa_verify_with_original_sig}`);
}

main().catch((e) => { console.error(e); process.exit(1); });
