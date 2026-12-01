#!/usr/bin/env python3
"""
AP2 PQ Test Vectors — Python Verifier

Verifies the TC1 ECDSA P-256 and ML-DSA-65 signatures using the SHA-256
fingerprint of the canonical (RFC 8785) ap2-minimal-mandate payload.

Usage:
    python3 -m pip install -r requirements.txt
    python3 verify.py

Expected output:
    ECDSA: ✓ | ML-DSA-65: ✓

Dependencies: pqcrypto==1.0.0 (0.4.0 also supported), cryptography>=41.0.0,
jcs>=0.2.1. To test the historical API after installing the requirements:
    python3 -m pip install --force-reinstall "pqcrypto==0.4.0"
"""

import sys
import hashlib
import base64
from pathlib import Path

# ---------------------------------------------------------------------------
# Dependency imports
# ---------------------------------------------------------------------------

try:
    import jcs as _jcs
    def canonicalize(obj) -> str:
        return _jcs.canonicalize(obj).decode("utf-8")
except ImportError:
    sys.exit("Missing: pip install jcs")

try:
    from cryptography.hazmat.primitives.asymmetric.ec import (
        EllipticCurvePublicKey, SECP256R1
    )
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    sys.exit("Missing: pip install cryptography")

from mldsa_verify import verify_mldsa65

# ---------------------------------------------------------------------------
# Test vector constants (TC1 — tc1-minimal)
# ---------------------------------------------------------------------------

MANDATE = {
    "agent_id": "did:web:agents.example.com:agent-tc1",
    "amount": "125.00",
    "currency": "HKD",
    "nonce": "6b86b273ff34fce19d6b804eff5a3f57",
    "recipient": "did:web:seniordeli.com:payee:main",
}

EXPECTED_FINGERPRINT_HEX = (
    "8617d93f851c2a1fb72f49c90a27e874666fd0c98b4992809d55eec6ef1da539"
)

ECDSA_PK_HEX = (
    "036b8ed0d5120ce381bf170dacc649b382c432d849fa5d848d5503719c231ce5e1"
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

DIR = Path(__file__).parent


def b64url_decode(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (4 - len(s) % 4) % 4
    return base64.b64decode(s + "=" * pad)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def load_file(name: str) -> str:
    return (DIR / name).read_text().strip()


# ---------------------------------------------------------------------------
# ECDSA P-256 verification
# ---------------------------------------------------------------------------

def verify_ecdsa() -> bool:
    """Verify the signature over SHA-256 of the canonical payload exactly once."""
    try:
        canonical_str = canonicalize(MANDATE)
        jcs_bytes = canonical_str.encode("utf-8")
        fingerprint = sha256(jcs_bytes)

        if fingerprint.hex() != EXPECTED_FINGERPRINT_HEX:
            print(f"  Fingerprint mismatch: {fingerprint.hex()}", file=sys.stderr)
            return False

        pk_bytes = bytes.fromhex(ECDSA_PK_HEX)
        pk = ec.EllipticCurvePublicKey.from_encoded_point(SECP256R1(), pk_bytes)

        sig_b64url = load_file("ecdsa-p256.sig")
        der_sig = b64url_decode(sig_b64url)

        # The generator signs the 32-byte fingerprint directly. Passing the
        # canonical payload to cryptography performs that same single hash;
        # passing the fingerprint with SHA256 would hash it a second time.
        pk.verify(der_sig, jcs_bytes, ec.ECDSA(SHA256()))
        return True
    except InvalidSignature:
        return False
    except Exception as e:
        print(f"  ECDSA error: {e}", file=sys.stderr)
        return False


# ---------------------------------------------------------------------------
# ML-DSA-65 verification
# ---------------------------------------------------------------------------

def verify_mldsa() -> bool:
    try:
        canonical_str = canonicalize(MANDATE)
        jcs_bytes = canonical_str.encode("utf-8")
        fingerprint = sha256(jcs_bytes)

        pk_b64url = load_file("mldsa-public-key.b64url")
        pk = b64url_decode(pk_b64url)

        sig_b64url = load_file("ml-dsa-65.sig")
        sig = b64url_decode(sig_b64url)

        if len(sig) != 3309:
            print(
                f"  ML-DSA-65 sig length error: expected 3309, got {len(sig)}",
                file=sys.stderr,
            )
            return False

        # The shared helper admits only the documented 0.4.0 and 1.0.0 APIs.
        return verify_mldsa65(pk, fingerprint, sig)
    except Exception as e:
        print(f"  ML-DSA-65 error: {e}", file=sys.stderr)
        return False


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    ecdsa_ok = verify_ecdsa()
    mldsa_ok = verify_mldsa()

    ecdsa_label = "✓" if ecdsa_ok else "✗"
    mldsa_label = "✓" if mldsa_ok else "✗"

    print(f"ECDSA: {ecdsa_label} | ML-DSA-65: {mldsa_label}")

    if not ecdsa_ok or not mldsa_ok:
        sys.exit(1)
