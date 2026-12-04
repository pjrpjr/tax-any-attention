"""Hostile Red-Team Adversarial Falsification Suite for WISH-V3-10 (Tax-AnyAttention).

Explicitly attacks every high-severity protocol, cryptographic, economic, and HTTP boundary:
  1. Quote-locking congestion bypass (pre-fetching cheap quotes at q=0 to evade exp(lambda*q))
  2. Caller recipient_policy downgrade & allowlist injection
  3. Reusable credit account takeover via spoofed sender Ed25519 key
  4. Untrusted client HTTP clock-spoofing to force premature SLA auto-refunds
  5. Subdomain allowlist spoofing (evil-trusted.org / trusted.org.evil.com)
  6. Python bool-as-int type confusion and NaN/Inf/negative parameter injection
  7. Allowlist VIP queue-pollution isolation check
  8. Omniscient adaptive-stopping spammer optimality theorem
"""

from __future__ import annotations

import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib import error as urllib_error
from urllib import request as urllib_request

from tax_anyattention.canonical import Ed25519Keypair, utc_now_unix
from tax_anyattention.congestion import CongestionPolicy, compute_dynamic_postage
from tax_anyattention.game_theory import SpammerProfile, optimal_spammer_stopping_analysis
from tax_anyattention.gate import AttentionGate, sign_adjudication_command
from tax_anyattention.hashcash import mint_hashcash_stamp
from tax_anyattention.proofs import create_reusable_credit_proof, create_x402_postage_proof
from tax_anyattention.server import create_http_server


def _post_json(url: str, body: dict) -> tuple[int, dict]:
    req = urllib_request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib_request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as err:
        try:
            return int(err.code), json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


class TestAdversarialRedTeamDefenses(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "redteam.sqlite3"
        self.gate_kp = Ed25519Keypair.from_seed(bytes.fromhex("a1" * 32), key_id="rt-gate")
        self.fac_kp = Ed25519Keypair.from_seed(bytes.fromhex("b2" * 32), key_id="rt-fac")
        self.rec_kp = Ed25519Keypair.from_seed(bytes.fromhex("c3" * 32), key_id="rt-rec")
        self.alice_kp = Ed25519Keypair.from_seed(bytes.fromhex("d4" * 32), key_id="rt-alice")
        self.eve_kp = Ed25519Keypair.from_seed(bytes.fromhex("e5" * 32), key_id="rt-eve")
        self.recipient_id = "sovereign@founder.example"
        self.policy = CongestionPolicy(
            recipient_id=self.recipient_id,
            base_usd=2.0,
            congestion_lambda=0.25,
            hashcash_base_bits=8,
            hashcash_alpha_per_depth=0.5,
            hashcash_max_bits=18,
            sla_auto_refund_seconds=3600,
            allowlist_domains=("trusted.org",),
        )
        self.gate = AttentionGate(
            db_path=self.db_path,
            gate_keypair=self.gate_kp,
            trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
            recipient_adjudicator_pubkeys={self.recipient_id: self.rec_kp.public_key_hex},
            registered_policies={self.recipient_id: self.policy},
            strict_registered_policies_only=True,
        )
        self.clock = {"now": utc_now_unix()}
        self.server = create_http_server(self.gate, host="127.0.0.1", port=0, clock_fn=lambda: self.clock["now"])
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.gate.close()
        self._tmpdir.cleanup()

    def test_attack_1_quote_locking_congestion_bypass_blocked(self) -> None:
        """Pre-fetching 3 quotes at q=0 ($2.00) MUST NOT let messages 2..3 bypass exp(lambda*q)."""
        quotes = []
        payloads = []
        for idx in range(3):
            p = {"sender_id": f"sybil{idx}@spam.invalid", "body": f"burst {idx}"}
            st, body = _post_json(
                f"{self.base_url}/v3/attention/gate",
                {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p},
            )
            self.assertEqual(st, 402)
            self.assertEqual(body["dynamic_postage_usd"], 2.0)
            quotes.append(body["quote"])
            payloads.append(p)

        # Quote 0 succeeds at q=0 ($2.00) -> queue_depth becomes 1
        q0, p0 = quotes[0], payloads[0]
        hc0 = mint_hashcash_stamp(self.recipient_id, p0["sender_id"], q0["payload_sha256"], q0["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        pr0 = create_x402_postage_proof(
            quote_id=q0["quote_id"],
            recipient_id=self.recipient_id,
            sender_id=p0["sender_id"],
            payload_sha256=q0["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xSybil0",
            amount_micro_usd=2_000_000,
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=self.clock["now"] + 300,
            facilitator_keypair=self.fac_kp,
        )
        st0, b0 = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p0, "postage_receipt_proof": pr0, "hashcash_stamp": hc0.to_dict()},
        )
        self.assertEqual(st0, 200)
        self.assertEqual(b0["new_queue_depth"], 1)

        # Quote 1 (locked at $2.00 when q=0) MUST NOW FAIL with 402 REJECTED_CONGESTION_SURGED because live q=1 requires $2.568051!
        q1, p1 = quotes[1], payloads[1]
        hc1 = mint_hashcash_stamp(self.recipient_id, p1["sender_id"], q1["payload_sha256"], q1["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        pr1 = create_x402_postage_proof(
            quote_id=q1["quote_id"],
            recipient_id=self.recipient_id,
            sender_id=p1["sender_id"],
            payload_sha256=q1["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xSybil1",
            amount_micro_usd=2_000_000,
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=self.clock["now"] + 300,
            facilitator_keypair=self.fac_kp,
        )
        st1, b1 = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p1, "postage_receipt_proof": pr1, "hashcash_stamp": hc1.to_dict()},
        )
        self.assertEqual(st1, 402)
        self.assertEqual(b1["admission_verdict"], "REJECTED_CONGESTION_SURGED")
        self.assertAlmostEqual(b1["dynamic_postage_usd"], 2.568051, places=5)

    def test_attack_2_policy_downgrade_and_allowlist_injection_blocked(self) -> None:
        downgraded = self.policy.to_canonical_dict()
        downgraded["base_usd"] = 0.0001
        st_down, b_down = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": downgraded, "sender_payload": {"sender_id": "attacker@evil.invalid", "body": "cheap"}},
        )
        self.assertEqual(st_down, 403)
        self.assertEqual(b_down["admission_verdict"], "REJECTED_POLICY_TAMPERED")

        injected = self.policy.to_canonical_dict()
        injected["allowlist_senders"] = ["attacker@evil.invalid"]
        st_inj, b_inj = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": injected, "sender_payload": {"sender_id": "attacker@evil.invalid", "body": "free"}},
        )
        self.assertEqual(st_inj, 403)
        self.assertEqual(b_inj["admission_verdict"], "REJECTED_POLICY_TAMPERED")

    def test_attack_3_reusable_credit_pubkey_spoofing_blocked(self) -> None:
        # Alice submits first paid message declaring her Ed25519 pubkey (immutable TOFU binding)
        alice_p = {
            "sender_id": "alice@github.com",
            "sender_public_key_hex": self.alice_kp.public_key_hex,
            "body": "High value insight",
        }
        st_q, b_q = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": alice_p},
        )
        self.assertEqual(st_q, 402)
        q = b_q["quote"]
        hc = mint_hashcash_stamp(self.recipient_id, "alice@github.com", q["payload_sha256"], q["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        pr = create_x402_postage_proof(
            quote_id=q["quote_id"],
            recipient_id=self.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xAlice",
            amount_micro_usd=q["required_postage_micro_usd"],
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=self.clock["now"] + 300,
            facilitator_keypair=self.fac_kp,
        )
        st_adm, b_adm = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": alice_p, "postage_receipt_proof": pr, "hashcash_stamp": hc.to_dict()},
        )
        self.assertEqual(st_adm, 200)

        # Recipient marks VALUABLE -> credit $2.00 to alice@github.com
        adj = sign_adjudication_command(
            postage_id=b_adm["postage_id"],
            recipient_id=self.recipient_id,
            verdict="VALUABLE",
            refund_mode="credit",
            reason="valuable",
            timestamp_unix=self.clock["now"],
            recipient_keypair=self.rec_kp,
        )
        st_adj, _ = _post_json(f"{self.base_url}/v3/attention/adjudicate", adj)
        self.assertEqual(st_adj, 200)

        # Attacker Eve tries to steal Alice's $2.00 credit using Eve's own Ed25519 key!
        eve_p = {"sender_id": "alice@github.com", "body": "Stolen credit spam"}
        _, b_eq = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": eve_p},
        )
        eq = b_eq["quote"]
        hc_e = mint_hashcash_stamp(self.recipient_id, "alice@github.com", eq["payload_sha256"], eq["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        spoofed_credit = create_reusable_credit_proof(
            quote_id=eq["quote_id"],
            recipient_id=self.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=eq["payload_sha256"],
            amount_micro_usd=eq["required_postage_micro_usd"],
            debit_nonce="deb_steal_001",
            expires_at_unix=self.clock["now"] + 300,
            sender_keypair=self.eve_kp,  # WRONG KEY!
        )
        st_steal, b_steal = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": eve_p, "postage_receipt_proof": spoofed_credit, "hashcash_stamp": hc_e.to_dict()},
        )
        self.assertEqual(st_steal, 403)
        self.assertEqual(b_steal["admission_verdict"], "REJECTED_SENDER_KEY_MISMATCH")
        # Alice's $2.00 credit remains 100% intact
        acct = self.gate.ledger.get_sender_account(self.recipient_id, "alice@github.com")
        self.assertEqual(acct["credit_balance_micro_usd"], 2_000_000)

    def test_attack_4_client_clock_spoofing_sla_theft_blocked(self) -> None:
        # Admit 1 pending message
        p = {"sender_id": "spam@clock.invalid", "body": "trying to steal SLA refund"}
        _, bq = _post_json(f"{self.base_url}/v3/attention/gate", {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p})
        q = bq["quote"]
        hc = mint_hashcash_stamp(self.recipient_id, p["sender_id"], q["payload_sha256"], q["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        pr = create_x402_postage_proof(
            quote_id=q["quote_id"],
            recipient_id=self.recipient_id,
            sender_id=p["sender_id"],
            payload_sha256=q["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xClockAttacker",
            amount_micro_usd=q["required_postage_micro_usd"],
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=self.clock["now"] + 300,
            facilitator_keypair=self.fac_kp,
        )
        st_adm, _ = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p, "postage_receipt_proof": pr, "hashcash_stamp": hc.to_dict()},
        )
        self.assertEqual(st_adm, 200)

        # Attacker sends huge client `now_unix` trying to trigger premature SLA auto-refund -> MUST BE IGNORED!
        st_sw, b_sw = _post_json(
            f"{self.base_url}/v3/attention/sla-sweep",
            {"recipient_id": self.recipient_id, "now_unix": 9_999_999_999},
        )
        self.assertEqual(st_sw, 200)
        self.assertEqual(b_sw["swept_count"], 0)
        self.assertEqual(self.gate.ledger.active_queue_depth(self.recipient_id), 1)

    def test_attack_5_subdomain_allowlist_spoofing_blocked(self) -> None:
        for fake_sender in ("vip@trusted.org.evil.com", "vip@evil-trusted.org", "trusted.org@evil.com"):
            st, body = _post_json(
                f"{self.base_url}/v3/attention/gate",
                {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": {"sender_id": fake_sender, "body": "spoof"}},
            )
            self.assertEqual(st, 402, f"Spoofed sender {fake_sender} bypassed allowlist!")
            self.assertEqual(body["admission_verdict"], "PAYMENT_REQUIRED")

    def test_attack_6_bool_as_int_and_non_finite_type_confusion_blocked(self) -> None:
        with self.assertRaises(ValueError):
            CongestionPolicy(recipient_id="r@x.com", base_usd=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CongestionPolicy(recipient_id="r@x.com", idle_capacity_buffer=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            compute_dynamic_postage(self.policy, True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            compute_dynamic_postage(self.policy, 0, reputation_multiplier=float("nan"))

    def test_attack_7_allowlist_vip_never_pollutes_paid_queue_depth(self) -> None:
        for i in range(5):
            st, b = _post_json(
                f"{self.base_url}/v3/attention/gate",
                {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": {"sender_id": f"vip{i}@trusted.org", "body": f"note {i}"}},
            )
            self.assertEqual(st, 200)
            self.assertEqual(b["admission_verdict"], "ADMITTED_ALLOWLIST")
        self.assertEqual(self.gate.ledger.active_queue_depth(self.recipient_id), 0)
        # Cold stranger still quoted at q=0 base price $2.00
        st_c, b_c = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": {"sender_id": "cold@github.com", "body": "hello"}},
        )
        self.assertEqual(st_c, 402)
        self.assertEqual(b_c["dynamic_postage_usd"], 2.0)

    def test_attack_8_omniscient_adaptive_stopping_spammer_deterred(self) -> None:
        # Standard zero-cost LLM spammer -> optimal burst k* == 0 (never profitable to send even 1 message!)
        bot = SpammerProfile(
            name="omniscient_zero_cost_bot",
            llm_generation_cost_usd=0.0,
            l2_settlement_gas_usd=0.0,
            conversion_rate=0.01,
            payout_per_conversion_usd=100.0,  # $1.00 gross < $2.00 base
            false_valuable_click_rate=0.02,
        )
        res = optimal_spammer_stopping_analysis(self.policy, bot)
        self.assertEqual(res["optimal_burst_size_k_star"], 0)
        self.assertEqual(res["max_achievable_ev_usd"], 0.0)
        self.assertTrue(res["strictly_deterred_at_k0"])

        # High-ticket targeted attacker ($3.00 gross > $2.00 base) -> k* strictly finite (<= 2), horizon EV -> -inf!
        whale = SpammerProfile(
            name="omniscient_spear_attacker",
            llm_generation_cost_usd=0.0,
            l2_settlement_gas_usd=0.0,
            conversion_rate=0.025,
            payout_per_conversion_usd=120.0,
            false_valuable_click_rate=0.03,
        )
        res_w = optimal_spammer_stopping_analysis(self.policy, whale, max_horizon=30)
        self.assertLessEqual(res_w["optimal_burst_size_k_star"], 2)
        self.assertLess(res_w["horizon_final_cumulative_ev_usd"], -10_000.0)

    def test_attack_9_x402_upto_scheme_settles_exact_surged_price_without_overcharge(self) -> None:
        """Legitimate sender using x402 v2 `upto` ceiling ($5) during q:0->1 surge settles exact $2.568051."""
        p1 = {"sender_id": "first@github.com", "body": "msg 1"}
        p2 = {"sender_id": "second@github.com", "body": "msg 2"}
        _, bq1 = _post_json(f"{self.base_url}/v3/attention/gate", {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p1})
        _, bq2 = _post_json(f"{self.base_url}/v3/attention/gate", {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p2})
        q1, q2 = bq1["quote"], bq2["quote"]

        # First message admits at q=0 ($2.00) -> queue becomes q=1
        hc1 = mint_hashcash_stamp(self.recipient_id, p1["sender_id"], q1["payload_sha256"], q1["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        pr1 = create_x402_postage_proof(
            quote_id=q1["quote_id"],
            recipient_id=self.recipient_id,
            sender_id=p1["sender_id"],
            payload_sha256=q1["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xFirst",
            amount_micro_usd=2_000_000,
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=self.clock["now"] + 300,
            facilitator_keypair=self.fac_kp,
        )
        st1, _ = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p1, "postage_receipt_proof": pr1, "hashcash_stamp": hc1.to_dict()},
        )
        self.assertEqual(st1, 200)

        # Second sender used x402 `upto` with $5.00 ceiling -> succeeds despite q=0->1 surge AND settles exact $2.568051!
        hc2 = mint_hashcash_stamp(self.recipient_id, p2["sender_id"], q2["payload_sha256"], q2["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        pr2 = create_x402_postage_proof(
            quote_id=q2["quote_id"],
            recipient_id=self.recipient_id,
            sender_id=p2["sender_id"],
            payload_sha256=q2["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xSecond",
            amount_micro_usd=5_000_000,
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=self.clock["now"] + 300,
            facilitator_keypair=self.fac_kp,
            scheme="upto",
        )
        st2, b2 = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p2, "postage_receipt_proof": pr2, "hashcash_stamp": hc2.to_dict()},
        )
        self.assertEqual(st2, 200)
        self.assertEqual(b2["dynamic_postage_micro_usd"], 2_568_051)
        self.assertAlmostEqual(b2["dynamic_postage_usd"], 2.568051, places=6)

    def test_attack_10_bool_in_payment_proof_rejected(self) -> None:
        p = {"sender_id": "bool@evil.invalid", "body": "bool attack"}
        _, bq = _post_json(f"{self.base_url}/v3/attention/gate", {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p})
        q = bq["quote"]
        hc = mint_hashcash_stamp(self.recipient_id, p["sender_id"], q["payload_sha256"], q["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        bad_proof = {
            "rail": "x402_base_usdc",
            "x402_version": 2,
            "scheme": "exact",
            "quote_id": q["quote_id"],
            "recipient_id": self.recipient_id,
            "sender_id": p["sender_id"],
            "payload_sha256": q["payload_sha256"],
            "network": self.policy.x402_network,
            "asset": self.policy.x402_asset,
            "pay_to": self.policy.pay_to_evm_address,
            "payer_address": "0xBool",
            "amount_micro_usd": True,
            "tx_or_auth_nonce": "0x" + "ab" * 16,
            "valid_before_unix": self.clock["now"] + 300,
            "facilitator_key_id": "k",
            "facilitator_public_key_hex": self.fac_kp.public_key_hex,
            "facilitator_signature_hex": "00" * 64,
        }
        st, body = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.recipient_id}, "sender_payload": p, "postage_receipt_proof": bad_proof, "hashcash_stamp": hc.to_dict()},
        )
        self.assertEqual(st, 402)
        self.assertIn("invalid_int_field", body["reason"])

    def test_attack_11_standalone_zero_import_verifier_passes_valid_and_catches_tampering(self) -> None:
        root = Path(__file__).resolve().parent.parent
        script = root / "verify_receipt_standalone.py"
        bundle = root / "proof_artifacts" / "gen1_e2e_receipts.json"
        proc_ok = subprocess.run([sys.executable, str(script), str(bundle)], capture_output=True, text=True, check=False)
        self.assertEqual(proc_ok.returncode, 0, f"Standalone verifier failed: {proc_ok.stderr} {proc_ok.stdout}")
        rep = json.loads(proc_ok.stdout)
        self.assertTrue(rep["verified"])
        self.assertEqual(rep["conservation_delta_micro_usd"], 0)

        # Mutate 1 digit in bundle -> standalone verifier MUST exit non-zero and report error
        tampered_path = Path(self._tmpdir.name) / "tampered_bundle.json"
        raw = json.loads(bundle.read_text(encoding="utf-8"))
        raw["receipt_chain"][0]["amount_micro_usd"] += 1
        tampered_path.write_text(json.dumps(raw), encoding="utf-8")
        proc_bad = subprocess.run([sys.executable, str(script), str(tampered_path)], capture_output=True, text=True, check=False)
        self.assertNotEqual(proc_bad.returncode, 0)
        rep_bad = json.loads(proc_bad.stdout)
        self.assertFalse(rep_bad["verified"])
        self.assertGreater(len(rep_bad["errors"]), 0)

    def test_attack_12_malformed_adjudication_timestamp_returns_400_not_500(self) -> None:
        for bad_ts in (True, "not_an_int", None):
            st, body = _post_json(
                f"{self.base_url}/v3/attention/adjudicate",
                {
                    "postage_id": "pst_fake",
                    "recipient_id": self.recipient_id,
                    "verdict": "VALUABLE",
                    "refund_mode": "refund",
                    "reason": "fuzz",
                    "timestamp_unix": bad_ts,
                    "recipient_public_key_hex": self.rec_kp.public_key_hex,
                    "recipient_signature_hex": "00" * 64,
                },
            )
            self.assertEqual(st, 400)
            self.assertEqual(body["error"], "invalid_adjudication_timestamp")

    def test_attack_13_malformed_non_object_proof_hashcash_and_receipt_rejected_cleanly(self) -> None:
        # Non-object postage_receipt_proof -> clean HTTP 400 (never AttributeError 500)
        for bad_proof in (["list"], 12345, "raw-string", True):
            st, body = _post_json(
                f"{self.base_url}/v3/attention/gate",
                {
                    "recipient_policy": {"recipient_id": self.recipient_id},
                    "sender_payload": {"sender_id": "fuzz@evil.invalid", "body": "x"},
                    "postage_receipt_proof": bad_proof,
                },
            )
            self.assertEqual(st, 400)
            self.assertEqual(body["admission_verdict"], "REJECTED_MALFORMED_PROOF")

        # Non-object hashcash_stamp -> clean HTTP 400
        st_hc, b_hc = _post_json(
            f"{self.base_url}/v3/attention/gate",
            {
                "recipient_policy": {"recipient_id": self.recipient_id},
                "sender_payload": {"sender_id": "fuzz@evil.invalid", "body": "x"},
                "postage_receipt_proof": {"rail": "x402_base_usdc"},
                "hashcash_stamp": ["not", "an", "object"],
            },
        )
        self.assertEqual(st_hc, 400)
        self.assertEqual(b_hc["admission_verdict"], "REJECTED_MALFORMED_HASHCASH")

        # Non-object receipt on verify-receipt -> clean HTTP 422 (never AttributeError 500)
        st_vr, b_vr = _post_json(
            f"{self.base_url}/v3/attention/verify-receipt",
            {"receipt": ["bad-receipt"]},
        )
        self.assertEqual(st_vr, 422)
        self.assertFalse(b_vr["valid"])
        self.assertEqual(b_vr["detail"], "receipt_must_be_mapping")


if __name__ == "__main__":
    unittest.main()
