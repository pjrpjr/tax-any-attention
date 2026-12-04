"""Unit tests for cryptographic postage proof verification, SQLite hash-chain ledger, and reputation."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path
import unittest

from tax_anyattention.canonical import Ed25519Keypair, canonical_sha256
from tax_anyattention.congestion import CongestionPolicy, compute_dynamic_postage
from tax_anyattention.ledger import (
    AttentionLedger,
    InsufficientCreditError,
    InvalidTransitionError,
    ReplayProofError,
    verify_receipt_offline,
)
from tax_anyattention.proofs import (
    create_creem_pass_proof,
    create_reusable_credit_proof,
    create_x402_postage_proof,
    issue_signed_quote,
    verify_postage_proof,
    verify_signed_quote,
)
from tax_anyattention.reputation import DomainAuthPosture, evaluate_sender_reputation


class TestPostageProofsAndLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.gate_kp = Ed25519Keypair.from_seed(bytes.fromhex("10" * 32), key_id="gate-test")
        self.fac_kp = Ed25519Keypair.from_seed(bytes.fromhex("20" * 32), key_id="fac-test")
        self.rogue_kp = Ed25519Keypair.from_seed(bytes.fromhex("99" * 32), key_id="rogue")
        self.sender_kp = Ed25519Keypair.from_seed(bytes.fromhex("30" * 32), key_id="sender-test")
        self.creem_secret = "unit-hmac-verifier-secret-0123"
        self.policy = CongestionPolicy(
            recipient_id="ceo@acme.example",
            base_usd=2.0,
            congestion_lambda=0.25,
            sla_auto_refund_seconds=3600,
            allowlist_domains=("trusted.org",),
        )
        self.now = 1_800_000_000
        self.payload_hash = canonical_sha256({"sender_id": "alice@github.com", "body": "Hi"})

    def test_quote_signing_and_tamper_detection(self) -> None:
        pricing = compute_dynamic_postage(self.policy, 3)
        quote = issue_signed_quote(
            policy=self.policy,
            pricing=pricing,
            sender_id="alice@github.com",
            payload_sha256=self.payload_hash,
            gate_keypair=self.gate_kp,
            now_unix=self.now,
        )
        qd = quote.to_dict()
        ok, _ = verify_signed_quote(qd, self.gate_kp.public_key_hex)
        self.assertTrue(ok)

        tampered = dict(qd)
        tampered["required_postage_micro_usd"] = 1
        ok_bad, _ = verify_signed_quote(tampered, self.gate_kp.public_key_hex)
        self.assertFalse(ok_bad)

    def test_x402_proof_verification_and_defenses(self) -> None:
        valid_proof = create_x402_postage_proof(
            quote_id="qt_1",
            recipient_id=self.policy.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=self.payload_hash,
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xabc123",
            amount_micro_usd=2_000_000,
            tx_or_auth_nonce="0x1234567890abcdef",
            valid_before_unix=self.now + 300,
            facilitator_keypair=self.fac_kp,
        )
        ok, verified, _ = verify_postage_proof(
            valid_proof,
            policy=self.policy,
            expected_sender_id="alice@github.com",
            expected_payload_sha256=self.payload_hash,
            required_postage_micro_usd=2_000_000,
            trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
            creem_webhook_secret=self.creem_secret,
            now_unix=self.now,
        )
        self.assertTrue(ok)
        self.assertIsNotNone(verified)

        # Underpayment by even 1 micro-USD MUST fail
        ok_under, _, reason = verify_postage_proof(
            valid_proof,
            policy=self.policy,
            expected_sender_id="alice@github.com",
            expected_payload_sha256=self.payload_hash,
            required_postage_micro_usd=2_000_001,
            trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
            creem_webhook_secret=self.creem_secret,
            now_unix=self.now,
        )
        self.assertFalse(ok_under)
        self.assertIn("insufficient_postage", reason)

        # Untrusted facilitator key MUST fail
        rogue_proof = create_x402_postage_proof(
            quote_id="qt_1",
            recipient_id=self.policy.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=self.payload_hash,
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xabc123",
            amount_micro_usd=2_000_000,
            tx_or_auth_nonce="0x1234567890abcdef",
            valid_before_unix=self.now + 300,
            facilitator_keypair=self.rogue_kp,
        )
        ok_rogue, _, r_rogue = verify_postage_proof(
            rogue_proof,
            policy=self.policy,
            expected_sender_id="alice@github.com",
            expected_payload_sha256=self.payload_hash,
            required_postage_micro_usd=2_000_000,
            trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
            creem_webhook_secret=self.creem_secret,
            now_unix=self.now,
        )
        self.assertFalse(ok_rogue)
        self.assertIn("untrusted", r_rogue)

        # Expired x402 proof MUST fail
        ok_exp, _, r_exp = verify_postage_proof(
            valid_proof,
            policy=self.policy,
            expected_sender_id="alice@github.com",
            expected_payload_sha256=self.payload_hash,
            required_postage_micro_usd=2_000_000,
            trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
            creem_webhook_secret=self.creem_secret,
            now_unix=self.now + 301,
        )
        self.assertFalse(ok_exp)
        self.assertIn("expired", r_exp)

    def test_creem_pass_proof_verification(self) -> None:
        proof = create_creem_pass_proof(
            quote_id="qt_creem",
            recipient_id=self.policy.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=self.payload_hash,
            product_id=self.policy.creem_product_id,
            order_id="ord_987654321",
            amount_cents=257,
            currency="USD",
            expires_at_unix=self.now + 300,
            creem_webhook_secret=self.creem_secret,
        )
        ok, verified, _ = verify_postage_proof(
            proof,
            policy=self.policy,
            expected_sender_id="alice@github.com",
            expected_payload_sha256=self.payload_hash,
            required_postage_micro_usd=2_568_051,
            trusted_x402_facilitator_pubkeys=set(),
            creem_webhook_secret=self.creem_secret,
            now_unix=self.now,
        )
        self.assertTrue(ok)
        self.assertIsNotNone(verified)
        assert verified is not None
        self.assertEqual(verified.amount_micro_usd, 2_570_000)

        # Wrong HMAC secret MUST fail
        ok_bad, _, r_bad = verify_postage_proof(
            proof,
            policy=self.policy,
            expected_sender_id="alice@github.com",
            expected_payload_sha256=self.payload_hash,
            required_postage_micro_usd=2_568_051,
            trusted_x402_facilitator_pubkeys=set(),
            creem_webhook_secret="wrong_secret",
            now_unix=self.now,
        )
        self.assertFalse(ok_bad)
        self.assertIn("hmac", r_bad)

    def test_ledger_conservation_replay_double_settle_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ledger.sqlite3"
            ledger = AttentionLedger(db_path=db_path, gate_keypair=self.gate_kp)

            # Admit 3 messages across rails
            proofs = []
            for idx in range(3):
                p = create_x402_postage_proof(
                    quote_id=f"qt_{idx}",
                    recipient_id=self.policy.recipient_id,
                    sender_id=f"s{idx}@example.com",
                    payload_sha256=canonical_sha256({"i": idx}),
                    network=self.policy.x402_network,
                    asset=self.policy.x402_asset,
                    pay_to=self.policy.pay_to_evm_address,
                    payer_address=f"0xpayer{idx}",
                    amount_micro_usd=2_000_000 + idx * 500_000,
                    tx_or_auth_nonce=f"0xnonce0000000000{idx}",
                    valid_before_unix=self.now + 600,
                    facilitator_keypair=self.fac_kp,
                )
                ok, vp, _ = verify_postage_proof(
                    p,
                    policy=self.policy,
                    expected_sender_id=f"s{idx}@example.com",
                    expected_payload_sha256=canonical_sha256({"i": idx}),
                    required_postage_micro_usd=2_000_000,
                    trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
                    creem_webhook_secret=None,
                    now_unix=self.now,
                )
                self.assertTrue(ok and vp is not None)
                assert vp is not None
                proofs.append(vp)

            pid0, r0 = ledger.admit_postage(
                recipient_id=self.policy.recipient_id,
                sender_id="s0@example.com",
                sender_domain="example.com",
                verified_proof=proofs[0],
                payload_sha256=canonical_sha256({"i": 0}),
                queue_depth_at_admission=0,
                sla_auto_refund_seconds=3600,
                now_unix=self.now,
            )
            # Replay MUST raise ReplayProofError
            with self.assertRaises(ReplayProofError):
                ledger.admit_postage(
                    recipient_id=self.policy.recipient_id,
                    sender_id="s0@example.com",
                    sender_domain="example.com",
                    verified_proof=proofs[0],
                    payload_sha256=canonical_sha256({"i": 0}),
                    queue_depth_at_admission=1,
                    sla_auto_refund_seconds=3600,
                    now_unix=self.now + 1,
                )

            pid1, _ = ledger.admit_postage(
                recipient_id=self.policy.recipient_id,
                sender_id="s1@example.com",
                sender_domain="example.com",
                verified_proof=proofs[1],
                payload_sha256=canonical_sha256({"i": 1}),
                queue_depth_at_admission=1,
                sla_auto_refund_seconds=3600,
                now_unix=self.now + 2,
            )
            pid2, _ = ledger.admit_postage(
                recipient_id=self.policy.recipient_id,
                sender_id="s2@example.com",
                sender_domain="example.com",
                verified_proof=proofs[2],
                payload_sha256=canonical_sha256({"i": 2}),
                queue_depth_at_admission=2,
                sla_auto_refund_seconds=3600,
                now_unix=self.now + 3,
            )

            self.assertEqual(ledger.active_queue_depth(self.policy.recipient_id), 3)

            # Settle pid0 -> VALUABLE (credit), pid1 -> NOISE_SPAM (forfeit), pid2 -> SLA timeout
            rec_cred = ledger.settle_postage(
                postage_id=pid0,
                recipient_id=self.policy.recipient_id,
                verdict="VALUABLE",
                refund_mode="credit",
                reason="good",
                now_unix=self.now + 10,
            )
            rec_forf = ledger.settle_postage(
                postage_id=pid1,
                recipient_id=self.policy.recipient_id,
                verdict="NOISE_SPAM",
                reason="spam",
                now_unix=self.now + 11,
            )
            # Double-settlement MUST fail
            with self.assertRaises(InvalidTransitionError):
                ledger.settle_postage(
                    postage_id=pid0,
                    recipient_id=self.policy.recipient_id,
                    verdict="NOISE_SPAM",
                    now_unix=self.now + 12,
                )

            # Bind s0's sender pubkey, then verify insufficient credit debit MUST fail
            ledger.bind_sender_pubkey(self.policy.recipient_id, "s0@example.com", self.sender_kp.public_key_hex, now_unix=self.now)
            bad_cred = create_reusable_credit_proof(
                quote_id="qt_over",
                recipient_id=self.policy.recipient_id,
                sender_id="s0@example.com",
                payload_sha256=self.payload_hash,
                amount_micro_usd=9_000_000,
                debit_nonce="deb_overdraw_01",
                expires_at_unix=self.now + 600,
                sender_keypair=self.sender_kp,
            )
            ok_c, vp_c, _ = verify_postage_proof(
                bad_cred,
                policy=self.policy,
                expected_sender_id="s0@example.com",
                expected_payload_sha256=self.payload_hash,
                required_postage_micro_usd=2_000_000,
                trusted_x402_facilitator_pubkeys=set(),
                creem_webhook_secret=None,
                now_unix=self.now + 15,
            )
            self.assertTrue(ok_c and vp_c is not None)
            assert vp_c is not None
            with self.assertRaises(InsufficientCreditError):
                ledger.admit_postage(
                    recipient_id=self.policy.recipient_id,
                    sender_id="s0@example.com",
                    sender_domain="example.com",
                    verified_proof=vp_c,
                    payload_sha256=self.payload_hash,
                    queue_depth_at_admission=1,
                    sla_auto_refund_seconds=3600,
                    now_unix=self.now + 15,
                )

            # Sweep SLA timeout for pid2
            swept = ledger.sweep_expired_sla(self.policy.recipient_id, now_unix=self.now + 5000)
            self.assertEqual(len(swept), 1)
            self.assertEqual(swept[0]["postage_id"], pid2)
            self.assertEqual(ledger.active_queue_depth(self.policy.recipient_id), 0)

            # Full cryptographic & conservation audit MUST pass
            audit = ledger.audit_integrity()
            self.assertTrue(audit.ok)
            self.assertEqual(audit.events_checked, 6)
            self.assertEqual(audit.conservation_delta_micro_usd, 0)
            self.assertEqual(audit.total_staked_micro_usd, 2_000_000 + 2_500_000 + 3_000_000)

            # Verify receipts offline
            for rec in (r0, rec_cred, rec_forf, swept[0]):
                ok_off, _ = verify_receipt_offline(rec, self.gate_kp.public_key_hex)
                self.assertTrue(ok_off)

            # Tamper 1 byte in SQLite receipt_chain -> audit MUST detect tampering!
            ledger.close()
            raw_conn = sqlite3.connect(db_path)
            raw_conn.execute(
                "UPDATE receipt_chain SET receipt_json = replace(receipt_json, '2.000000', '9.999999') WHERE seq = 1"
            )
            raw_conn.commit()
            raw_conn.close()

            ledger2 = AttentionLedger(db_path=db_path, gate_keypair=self.gate_kp)
            tampered_audit = ledger2.audit_integrity()
            self.assertFalse(tampered_audit.ok)
            self.assertGreater(len(tampered_audit.errors), 0)
            ledger2.close()

    def test_reputation_allowlist_and_strike_escalation(self) -> None:
        allow = evaluate_sender_reputation(policy=self.policy, sender_id="partner@trusted.org")
        self.assertTrue(allow.is_allowlisted)
        self.assertEqual(allow.reputation_multiplier, 0.0)

        strict_posture = DomainAuthPosture(
            domain="github.com",
            has_mx=True,
            has_spf=True,
            dmarc_policy="reject",
            posture_tier="strict_auth",
            mx_records=("1 aspmx.l.google.com.",),
            spf_record="v=spf1 include:_netblocks.github.com ~all",
            dmarc_record="v=DMARC1; p=reject",
            probed_at_utc="2026-12-04T00:00:00Z",
            attestation_sha256="a" * 64,
        )
        cold_ok = evaluate_sender_reputation(
            policy=self.policy,
            sender_id="dev@github.com",
            forfeit_strikes=0,
            domain_posture=strict_posture,
        )
        self.assertEqual(cold_ok.reputation_multiplier, 1.0)

        repeat_spam = evaluate_sender_reputation(
            policy=self.policy,
            sender_id="bot@spam.invalid",
            forfeit_strikes=3,
        )
        self.assertEqual(repeat_spam.reputation_multiplier, 8.0)


if __name__ == "__main__":
    unittest.main()
