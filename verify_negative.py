#!/usr/bin/env python3
"""Check the signed TC1 control and altered AP2-PQ fixtures offline.

Install pqcrypto and cryptography, then run python3 verify_negative.py.
"""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256

from mldsa_verify import verify_mldsa65

VECTORS = Path(__file__).parent / "vectors"


def decode(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def run() -> None:
    metadata = json.loads((VECTORS / "metadata.json").read_text())
    ecdsa_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), bytes.fromhex(metadata["ecdsa_public_key_compressed_hex"])
    )
    mldsa_key = decode(metadata["mldsa_public_key_base64url"])
    negatives = sorted(VECTORS.glob("*-neg/vector.json"))
    if not negatives:
        raise SystemExit("No negative fixtures found")

    for path in [VECTORS / "tc1/vector.json", *negatives]:
        vector = json.loads(path.read_text())
        payload = bytes.fromhex(vector["jcs_hex"])
        digest = hashlib.sha256(payload).digest()
        if digest.hex() != vector["fingerprint_hex"]:
            raise SystemExit(f"{path}: inconsistent fingerprint")
        try:
            ecdsa_key.verify(decode(vector["ecdsa_sig_der_base64url"]), payload, ec.ECDSA(SHA256()))
            ecdsa_valid = True
        except InvalidSignature:
            ecdsa_valid = False
        mldsa_valid = verify_mldsa65(
            mldsa_key, digest, decode(vector["mldsa_sig_base64url"])
        )
        expected = (vector["ecdsa_verify"], vector["mldsa_verify"])
        if path in negatives and expected == (True, True):
            raise SystemExit(f"{path}: expected at least one rejected signature")
        if path not in negatives and expected != (True, True):
            raise SystemExit(f"{path}: invalid positive control")
        if ecdsa_valid is not expected[0] or mldsa_valid is not expected[1]:
            raise SystemExit(f"{path}: unexpected signature result")
        print(f"{vector['id']}: ECDSA={ecdsa_valid}, ML-DSA-65={mldsa_valid}")


if __name__ == "__main__":
    run()
