"""Strict ML-DSA-65 verification across the supported pqcrypto APIs."""

from importlib import metadata

try:
    from pqcrypto.sign.ml_dsa_65 import verify as _verify
except Exception:
    _verify = None

PUBLIC_KEY_SIZE = 1952
MESSAGE_SIZE = 32
SIGNATURE_SIZE = 3309
SUPPORTED_VERSIONS = frozenset({"0.4.0", "1.0.0"})


def verify_mldsa65(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return whether an ML-DSA-65 signature is valid under a supported API.

    pqcrypto 0.4.0 returns True or False. pqcrypto 1.0.0 returns None for a
    valid signature and raises InvalidSignatureError for an invalid one.
    Unsupported versions, unexpected return values, exceptions, and malformed
    inputs are all rejected.
    """
    if not all(isinstance(value, bytes) for value in (public_key, message, signature)):
        return False
    if (
        len(public_key) != PUBLIC_KEY_SIZE
        or len(message) != MESSAGE_SIZE
        or len(signature) != SIGNATURE_SIZE
    ):
        return False
    if _verify is None:
        return False

    try:
        installed_version = metadata.version("pqcrypto")
        if installed_version not in SUPPORTED_VERSIONS:
            return False
        result = _verify(public_key, message, signature)
    except Exception:
        return False

    if installed_version == "1.0.0":
        return result is None
    return result is True
