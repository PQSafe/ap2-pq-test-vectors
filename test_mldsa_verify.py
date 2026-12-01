"""Unit tests for strict pqcrypto version and return-value handling."""

import unittest
from unittest.mock import patch

import mldsa_verify


class MldsaVerifyTests(unittest.TestCase):
    """Exercise the helper independently of the installed pqcrypto release."""

    def setUp(self) -> None:
        self.public_key = bytes(mldsa_verify.PUBLIC_KEY_SIZE)
        self.message = bytes(mldsa_verify.MESSAGE_SIZE)
        self.signature = bytes(mldsa_verify.SIGNATURE_SIZE)

    def check_result(self, version: str, result: object) -> bool:
        """Run the helper with a controlled installed version and raw result."""
        with patch.object(
            mldsa_verify.metadata, "version", return_value=version
        ), patch.object(mldsa_verify, "_verify", return_value=result):
            return mldsa_verify.verify_mldsa65(
                self.public_key, self.message, self.signature
            )

    def test_100_accepts_only_none(self) -> None:
        self.assertTrue(self.check_result("1.0.0", None))
        for result in (True, False, 1, 0, "valid", b""):
            with self.subTest(result=result):
                self.assertFalse(self.check_result("1.0.0", result))

    def test_040_accepts_only_true(self) -> None:
        self.assertTrue(self.check_result("0.4.0", True))
        for result in (False, None, 1, 0, "valid", b""):
            with self.subTest(result=result):
                self.assertFalse(self.check_result("0.4.0", result))

    def test_unknown_version_is_rejected_without_verification(self) -> None:
        with patch.object(
            mldsa_verify.metadata, "version", return_value="1.0.1"
        ), patch.object(mldsa_verify, "_verify") as raw_verify:
            self.assertFalse(
                mldsa_verify.verify_mldsa65(
                    self.public_key, self.message, self.signature
                )
            )
        raw_verify.assert_not_called()

    def test_exceptions_are_rejected(self) -> None:
        for version in mldsa_verify.SUPPORTED_VERSIONS:
            with self.subTest(version=version), patch.object(
                mldsa_verify.metadata, "version", return_value=version
            ), patch.object(
                mldsa_verify, "_verify", side_effect=RuntimeError("failure")
            ):
                self.assertFalse(
                    mldsa_verify.verify_mldsa65(
                        self.public_key, self.message, self.signature
                    )
                )

    def test_invalid_inputs_are_rejected_without_verification(self) -> None:
        invalid_inputs = (
            (bytes(1951), self.message, self.signature),
            (self.public_key, bytes(31), self.signature),
            (self.public_key, self.message, bytes(3308)),
            (None, self.message, self.signature),
            (self.public_key, "message", self.signature),
            (self.public_key, self.message, bytearray(3309)),
        )
        with patch.object(mldsa_verify, "_verify") as raw_verify:
            for inputs in invalid_inputs:
                with self.subTest(inputs=inputs):
                    self.assertFalse(mldsa_verify.verify_mldsa65(*inputs))
        raw_verify.assert_not_called()

    def test_missing_library_and_version_metadata_are_rejected(self) -> None:
        with patch.object(mldsa_verify, "_verify", None):
            self.assertFalse(
                mldsa_verify.verify_mldsa65(
                    self.public_key, self.message, self.signature
                )
            )
        with patch.object(
            mldsa_verify.metadata,
            "version",
            side_effect=mldsa_verify.metadata.PackageNotFoundError,
        ):
            self.assertFalse(
                mldsa_verify.verify_mldsa65(
                    self.public_key, self.message, self.signature
                )
            )


if __name__ == "__main__":
    unittest.main()
