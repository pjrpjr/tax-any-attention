"""Unit tests for canonical crypto (RFC 8032 Ed25519), exponential congestion curve, and Hashcash PoW."""

from __future__ import annotations

import base64
import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tax_anyattention.canonical import (
    Ed25519Keypair,
    canonical_json_bytes,
    canonical_sha256,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    verify_ed25519_object,
)
from tax_anyattention.congestion import (
    CongestionPolicy,
    compute_dynamic_postage,
    critical_spam_deterrence_depth,
    cumulative_burst_postage_micro_usd,
    micro_usd_to_decimal_str,
    usd_to_micro_usd,
)
from tax_anyattention.hashcash import (
    count_leading_zero_bits,
    mint_hashcash_stamp,
    verify_hashcash_stamp,
)


class TestRFC8032Ed25519AndCanonical(unittest.TestCase):
    """Verify pure-Python Ed25519 against official IETF RFC 8032 Section 7.1 test vectors."""

    def test_rfc8032_vector_1_empty_message(self) -> None:
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        pk = ed25519_public_key_from_seed(sk)
        sig = ed25519_sign(sk, b"")
        self.assertEqual(pk, expected_pk)
        self.assertEqual(sig, expected_sig)
        self.assertTrue(ed25519_verify(pk, b"", sig))
        self.assertFalse(ed25519_verify(pk, b"\x00", sig))

    def test_rfc8032_vector_2_one_byte_message(self) -> None:
        sk = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        expected_pk = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        expected_sig = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        msg = bytes.fromhex("72")
        self.assertEqual(ed25519_public_key_from_seed(sk), expected_pk)
        sig = ed25519_sign(sk, msg)
        self.assertEqual(sig, expected_sig)
        self.assertTrue(ed25519_verify(expected_pk, msg, sig))

    def test_rfc8032_vector_3_two_byte_message(self) -> None:
        sk = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
        expected_pk = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
        expected_sig = bytes.fromhex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        )
        msg = bytes.fromhex("af82")
        self.assertEqual(ed25519_public_key_from_seed(sk), expected_pk)
        sig = ed25519_sign(sk, msg)
        self.assertEqual(sig, expected_sig)
        self.assertTrue(ed25519_verify(expected_pk, msg, sig))

    def test_ed25519_rejects_malleable_s_ge_l(self) -> None:
        kp = Ed25519Keypair.from_seed(bytes.fromhex("55" * 32))
        sig = bytearray(ed25519_sign(kp.seed, b"attention-postage"))
        l_order = (1 << 252) + 27742317777372353535851937790883648493
        s_val = int.from_bytes(sig[32:], "little")
        malleated_s = s_val + l_order
        if malleated_s < (1 << 256):
            sig[32:] = malleated_s.to_bytes(32, "little")
            self.assertFalse(ed25519_verify(kp.public_key, b"attention-postage", bytes(sig)))

    def test_canonical_json_and_domain_separation(self) -> None:
        kp = Ed25519Keypair.from_seed(bytes.fromhex("aa" * 32))
        obj_a = {"b": 2, "a": [1, {"z": True, "y": "ok"}]}
        obj_b = {"a": [1, {"y": "ok", "z": True}], "b": 2}
        self.assertEqual(canonical_json_bytes(obj_a), canonical_json_bytes(obj_b))
        self.assertEqual(canonical_sha256(obj_a), canonical_sha256(obj_b))

        sig = kp.sign_object(obj_a, "tax-anyattention:v1:quote")
        self.assertTrue(verify_ed25519_object(kp.public_key_hex, obj_b, "tax-anyattention:v1:quote", sig))
        # Cross-domain replay MUST fail
        self.assertFalse(verify_ed25519_object(kp.public_key_hex, obj_b, "tax-anyattention:v1:adjudication", sig))

        with self.assertRaises(ValueError):
            canonical_json_bytes({"bad": float("nan")})
        with self.assertRaises(ValueError):
            canonical_json_bytes({"bad": float("inf")})

    def test_ed25519_cross_verified_by_independent_openssl(self) -> None:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            self.skipTest("openssl binary not installed")
        kp = Ed25519Keypair.from_seed(bytes.fromhex("77" * 32), key_id="openssl-interop")
        msg = b"WISH-V3-10 Tax-AnyAttention Ed25519 interoperability check"
        sig = ed25519_sign(kp.seed, msg)
        # RFC 8410 SubjectPublicKeyInfo DER prefix for 32-byte Ed25519 public key
        spki_der = bytes.fromhex("302a300506032b6570032100") + kp.public_key
        pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(spki_der).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pub_path = tmp / "pub.pem"
            msg_path = tmp / "msg.bin"
            sig_path = tmp / "sig.bin"
            pub_path.write_text(pem, encoding="utf-8")
            msg_path.write_bytes(msg)
            sig_path.write_bytes(sig)
            proc = subprocess.run(
                [
                    openssl_bin,
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub_path),
                    "-rawin",
                    "-in",
                    str(msg_path),
                    "-sigfile",
                    str(sig_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"OpenSSL verify failed: {proc.stderr}")


class TestExponentialCongestionKernel(unittest.TestCase):
    """Verify exact micro-USD exponential pricing curve, monotonicity, capacity buffer, and overflow cap."""

    def test_exact_exponential_curve_and_monotonicity(self) -> None:
        policy = CongestionPolicy(recipient_id="r@example.com", base_usd=2.0, congestion_lambda=0.25)
        prev = 0
        for q in range(0, 35):
            comp = compute_dynamic_postage(policy, q)
            expected_float = 2.0 * math.exp(0.25 * q)
            self.assertGreaterEqual(comp.postage_usd, round(expected_float, 6) - 1e-6)
            self.assertLessEqual(comp.postage_usd, expected_float + 2e-6)
            self.assertGreater(comp.postage_micro_usd, prev)
            prev = comp.postage_micro_usd

        self.assertEqual(compute_dynamic_postage(policy, 0).postage_micro_usd, 2_000_000)
        self.assertEqual(micro_usd_to_decimal_str(2_000_000), "2.000000")

    def test_idle_capacity_buffer_fusion(self) -> None:
        policy = CongestionPolicy(
            recipient_id="r@example.com",
            base_usd=2.0,
            congestion_lambda=0.30,
            idle_capacity_buffer=5,
        )
        for q in range(0, 6):
            comp = compute_dynamic_postage(policy, q)
            self.assertEqual(comp.effective_depth, 0)
            self.assertEqual(comp.postage_micro_usd, 2_000_000)
        comp6 = compute_dynamic_postage(policy, 6)
        self.assertEqual(comp6.effective_depth, 1)
        self.assertGreater(comp6.postage_micro_usd, 2_000_000)

    def test_extreme_queue_overflow_safety_and_cap(self) -> None:
        policy = CongestionPolicy(
            recipient_id="r@example.com",
            base_usd=2.0,
            congestion_lambda=0.5,
            max_postage_usd=5_000.0,
        )
        huge = compute_dynamic_postage(policy, 100_000)
        self.assertTrue(huge.is_capped)
        self.assertEqual(huge.postage_micro_usd, usd_to_micro_usd(5_000.0))

    def test_allowlist_zero_multiplier_and_strike_escalation(self) -> None:
        policy = CongestionPolicy(recipient_id="r@example.com", base_usd=2.0, congestion_lambda=0.25)
        allow = compute_dynamic_postage(policy, 10, reputation_multiplier=0.0)
        self.assertEqual(allow.postage_micro_usd, 0)
        self.assertEqual(allow.required_hashcash_bits, 0)

        normal = compute_dynamic_postage(policy, 4, reputation_multiplier=1.0)
        struck = compute_dynamic_postage(policy, 4, reputation_multiplier=4.0)
        self.assertAlmostEqual(struck.postage_usd / normal.postage_usd, 4.0, places=4)

    def test_cumulative_burst_and_critical_depth_closed_form(self) -> None:
        policy = CongestionPolicy(recipient_id="r@example.com", base_usd=2.0, congestion_lambda=0.25)
        burst = cumulative_burst_postage_micro_usd(policy, 0, 10)
        self.assertGreater(burst, 10 * 2_000_000)
        # Low-EV spam ($0.50 gross, 2% valuable) is deterred immediately at q=0
        self.assertEqual(critical_spam_deterrence_depth(policy, 0.50, 0.02), 0.0)
        # High-EV targeted spam ($6.00 gross, 2% valuable -> floor $6.1224 -> q* = ln(3.0612)/0.25 ~ 4.475)
        q_star = critical_spam_deterrence_depth(policy, 6.0, 0.02)
        self.assertGreater(q_star, 4.0)
        self.assertLess(q_star, 5.0)
        p_above = compute_dynamic_postage(policy, math.ceil(q_star)).postage_usd
        self.assertLess(6.0 - 0.98 * p_above, 0.0)


class TestHashcashPoW(unittest.TestCase):
    """Verify SHA-256 Hashcash minting, leading-zero bit count, and anti-tamper checks."""

    def test_leading_zero_bit_counter(self) -> None:
        self.assertEqual(count_leading_zero_bits(b"\x00\x00\x80" + b"\xff" * 29), 16)
        self.assertEqual(count_leading_zero_bits(b"\x00\x00\x0f" + b"\xff" * 29), 20)
        self.assertEqual(count_leading_zero_bits(b"\x80" + b"\x00" * 31), 0)

    def test_mint_verify_and_reject_tampering(self) -> None:
        payload_hash = canonical_sha256({"msg": "hello"})
        stamp = mint_hashcash_stamp(
            recipient_id="founder@example.com",
            sender_id="alice@github.com",
            payload_sha256=payload_hash,
            bits=10,
            timestamp_unix=1_800_000_000,
        )
        ok, _ = verify_hashcash_stamp(
            stamp,
            expected_recipient_id="founder@example.com",
            expected_sender_id="alice@github.com",
            expected_payload_sha256=payload_hash,
            min_bits=10,
            now_unix=1_800_000_010,
        )
        self.assertTrue(ok)

        # Reject payload mismatch
        bad_payload, reason = verify_hashcash_stamp(
            stamp,
            expected_recipient_id="founder@example.com",
            expected_sender_id="alice@github.com",
            expected_payload_sha256=canonical_sha256({"msg": "tampered"}),
            min_bits=10,
            now_unix=1_800_000_010,
        )
        self.assertFalse(bad_payload)
        self.assertIn("payload", reason)

        # Reject expired stamp
        expired, reason2 = verify_hashcash_stamp(
            stamp,
            expected_recipient_id="founder@example.com",
            expected_sender_id="alice@github.com",
            expected_payload_sha256=payload_hash,
            min_bits=10,
            now_unix=1_800_002_000,
        )
        self.assertFalse(expired)
        self.assertIn("expired", reason2)

        # Reject higher difficulty demand
        harder, _ = verify_hashcash_stamp(
            stamp,
            expected_recipient_id="founder@example.com",
            expected_sender_id="alice@github.com",
            expected_payload_sha256=payload_hash,
            min_bits=stamp.bits + 8,
            now_unix=1_800_000_010,
        )
        self.assertFalse(harder)


if __name__ == "__main__":
    unittest.main()
