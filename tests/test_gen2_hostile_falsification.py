"""Gen-2 Hostile Red-Team Falsification & Invariant Destruction Suite (WISH-V3-10).

Ruthlessly attacks cryptography, Hashcash injectivity, RFC 7505/7489 DNS parsing,
noisy external feeds, +tag/Unicode strike evasion, case-insensitive replay keys,
Sybil drip-rate economics, HTTP JSON/header DoS bombs, numerical extremes, and
cross-recipient isolation.
"""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest
from unittest import mock
from urllib import error as urllib_error
from urllib import request as urllib_request

from tax_anyattention.canonical import Ed25519Keypair, canonical_sha256, ed25519_verify, utc_now_unix
from tax_anyattention.congestion import CongestionPolicy, compute_dynamic_postage
from tax_anyattention.game_theory import (
    SpammerProfile,
    min_unconditional_deterrence_base_usd,
    optimal_spammer_stopping_analysis,
    simulate_sybil_drip_attack,
)
from tax_anyattention.gate import AttentionGate, sign_adjudication_command
from tax_anyattention.hashcash import format_hashcash_preimage, mint_hashcash_stamp, verify_hashcash_stamp
from tax_anyattention.proofs import create_creem_pass_proof, create_x402_postage_proof, verify_postage_proof
from tax_anyattention.reputation import (
    classify_dns_auth_records,
    evaluate_sender_reputation,
    probe_domain_auth_live,
)
from tax_anyattention.server import create_http_server
import verify_receipt_standalone as standalone_verifier


def _post(url: str, body: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib_request.Request(url, data=json.dumps(body).encode("utf-8"), headers=hdrs, method="POST")
    try:
        with urllib_request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as err:
        try:
            return int(err.code), json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


class TestGen2HostileCryptoAndDataFalsification(unittest.TestCase):
    def test_ed25519_rejects_neutral_and_small_order_torsion_forgeries(self) -> None:
        """Zero-secret neutral/order-2 torsion points (R=(0,1), S=0) MUST NEVER verify!"""
        p = (1 << 255) - 19
        neutral_bytes = (1).to_bytes(32, "little")  # (0, 1) order 1
        order2_bytes = (p - 1).to_bytes(32, "little")  # (0, -1) order 2
        zero_s = (0).to_bytes(32, "little")

        # Forged signature with A=neutral, R=neutral, S=0 (satisfies 0*B == R + k*A algebraically!)
        forged_sig = neutral_bytes + zero_s
        for pub in (neutral_bytes, order2_bytes):
            self.assertFalse(ed25519_verify(pub, b"forged-receipt", forged_sig))
            self.assertFalse(standalone_verifier._ed25519_verify(pub, b"forged-receipt", forged_sig))

        # Valid public key paired with small-order R=neutral and S=0 MUST also be rejected
        kp = Ed25519Keypair.from_seed(bytes.fromhex("42" * 32))
        self.assertFalse(ed25519_verify(kp.public_key, b"msg", neutral_bytes + zero_s))
        self.assertFalse(ed25519_verify(kp.public_key, b"msg", order2_bytes + zero_s))
        self.assertFalse(standalone_verifier._ed25519_verify(kp.public_key, b"msg", neutral_bytes + zero_s))

    def test_hashcash_delimiter_collision_prevented_by_length_prefixing(self) -> None:
        """('a:b', 'c') vs ('a', 'b:c') MUST produce distinct preimages and cross-fail verification."""
        ph = canonical_sha256({"x": 1})
        p1 = format_hashcash_preimage("a:b", "c", ph, 1_800_000_000, 8, 7)
        p2 = format_hashcash_preimage("a", "b:c", ph, 1_800_000_000, 8, 7)
        self.assertNotEqual(p1, p2)

        stamp = mint_hashcash_stamp("a:b", "c", ph, bits=8, timestamp_unix=1_800_000_000)
        ok_same, _ = verify_hashcash_stamp(
            stamp,
            expected_recipient_id="a:b",
            expected_sender_id="c",
            expected_payload_sha256=ph,
            min_bits=8,
            now_unix=1_800_000_005,
        )
        self.assertTrue(ok_same)

        ok_cross, _ = verify_hashcash_stamp(
            stamp,
            expected_recipient_id="a",
            expected_sender_id="b:c",
            expected_payload_sha256=ph,
            min_bits=8,
            now_unix=1_800_000_005,
        )
        self.assertFalse(ok_cross)

    def test_rfc7505_null_mx_reject_only_spf_and_dmarc_pct_zero_caught(self) -> None:
        """example.com (`0 .` Null MX + `v=spf1 -all`) MUST NOT pass as strict_auth; pct=0 MUST downgrade."""
        policy = CongestionPolicy(recipient_id="founder@example.net")

        # RFC 7505 Null MX + v=spf1 -all (exact live records from example.com)
        null_mx = classify_dns_auth_records(
            domain="example.com",
            mx_records=["0 ."],
            txt_records=['"v=spf1 -all"'],
            dmarc_records=['"v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s"'],
        )
        self.assertTrue(null_mx.is_null_mx)
        self.assertFalse(null_mx.has_mx)
        self.assertFalse(null_mx.has_spf)
        self.assertEqual(null_mx.posture_tier, "non_sending_null_mx")
        rep_null = evaluate_sender_reputation(policy=policy, sender_id="spoof@example.com", domain_posture=null_mx)
        self.assertEqual(rep_null.reputation_multiplier, 2.0)

        # DMARC p=reject with pct=0 (0% enforcement!) MUST downgrade to partial_auth
        pct0 = classify_dns_auth_records(
            domain="weak.example",
            mx_records=["10 mail.weak.example."],
            txt_records=['"v=spf1 " "include:_spf.google.com ~all"'],
            dmarc_records=['"v=DMARC1; " "p=reject; pct=0"'],
        )
        self.assertEqual(pct0.dmarc_pct, 0)
        self.assertEqual(pct0.posture_tier, "partial_auth")

        # Multi-segment split TXT with pct=100 + real MX + real SPF -> strict_auth
        strict_split = classify_dns_auth_records(
            domain="strong.example",
            mx_records=["10 mail.strong.example."],
            txt_records=['"v=spf1 " "include:_spf.google.com -all"'],
            dmarc_records=['"v=DMARC1; " "p=reject; pct=100"'],
        )
        self.assertEqual(strict_split.posture_tier, "strict_auth")
        self.assertEqual(strict_split.dmarc_pct, 100)

    def test_noisy_doh_network_failure_and_servfail_degrade_gracefully(self) -> None:
        """Noisy/failing external DoH feeds MUST degrade to unverified_offline with SHA-256, never crash."""
        with mock.patch("tax_anyattention.reputation.urllib_request.urlopen", side_effect=urllib_error.URLError("dns down")):
            p1 = probe_domain_auth_live("github.com")
            self.assertEqual(p1.posture_tier, "unverified_offline")
            self.assertIn("URLError", p1.probe_error)
            self.assertEqual(len(p1.attestation_sha256), 64)

        class _FakeResp:
            def __init__(self, raw: bytes) -> None:
                self._raw = raw

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return self._raw

        with mock.patch("tax_anyattention.reputation.urllib_request.urlopen", return_value=_FakeResp(b'{"Status":2}')):
            p2 = probe_domain_auth_live("github.com")
            self.assertEqual(p2.posture_tier, "unverified_offline")
            self.assertIn("RCODE=2", p2.probe_error)

        with mock.patch("tax_anyattention.reputation.urllib_request.urlopen", return_value=_FakeResp(b"<html>502 Bad Gateway</html>")):
            p3 = probe_domain_auth_live("github.com")
            self.assertEqual(p3.posture_tier, "unverified_offline")
            self.assertIn("JSONDecodeError", p3.probe_error)

    def test_external_probe_http_recovers_from_transient_remote_disconnected(self) -> None:
        from tax_anyattention.external_probe import _http_get_bytes

        class _OkResp:
            status = 200

            def __enter__(self) -> "_OkResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return b'{"ok":true}'

        calls = {"n": 0}

        def _flaky_open(*args: object, **kwargs: object) -> _OkResp:
            calls["n"] += 1
            if calls["n"] == 1:
                raise http.client.RemoteDisconnected("transient reset")
            return _OkResp()

        with mock.patch("tax_anyattention.external_probe.urllib_request.urlopen", side_effect=_flaky_open):
            with mock.patch("tax_anyattention.external_probe.time.sleep", return_value=None):
                status, raw = _http_get_bytes("https://example.invalid/test", max_attempts=3)
                self.assertEqual(status, 200)
                self.assertEqual(raw, b'{"ok":true}')
                self.assertEqual(calls["n"], 2)

    def test_case_insensitive_replay_keys_and_whitespace_nonce_rejected(self) -> None:
        policy = CongestionPolicy(recipient_id="r@example.com")
        fac = Ed25519Keypair.from_seed(bytes.fromhex("71" * 32))
        ph = canonical_sha256({"m": 1})
        now = 1_800_000_000

        p_lower = create_x402_postage_proof(
            quote_id="qt_1",
            recipient_id="r@example.com",
            sender_id="s@example.com",
            payload_sha256=ph,
            network=policy.x402_network,
            asset=policy.x402_asset,
            pay_to=policy.pay_to_evm_address,
            payer_address="0x1",
            amount_micro_usd=2_000_000,
            tx_or_auth_nonce="0xabcdef1234567890",
            valid_before_unix=now + 600,
            facilitator_keypair=fac,
        )
        p_upper = create_x402_postage_proof(
            quote_id="qt_1",
            recipient_id="r@example.com",
            sender_id="s@example.com",
            payload_sha256=ph,
            network=policy.x402_network,
            asset=policy.x402_asset,
            pay_to=policy.pay_to_evm_address,
            payer_address="0x1",
            amount_micro_usd=2_000_000,
            tx_or_auth_nonce="0xABCDEF1234567890",
            valid_before_unix=now + 600,
            facilitator_keypair=fac,
        )
        ok1, v1, _ = verify_postage_proof(
            p_lower,
            policy=policy,
            expected_sender_id="s@example.com",
            expected_payload_sha256=ph,
            required_postage_micro_usd=2_000_000,
            trusted_x402_facilitator_pubkeys={fac.public_key_hex},
            creem_webhook_secret=None,
            now_unix=now,
        )
        ok2, v2, _ = verify_postage_proof(
            p_upper,
            policy=policy,
            expected_sender_id="s@example.com",
            expected_payload_sha256=ph,
            required_postage_micro_usd=2_000_000,
            trusted_x402_facilitator_pubkeys={fac.public_key_hex},
            creem_webhook_secret=None,
            now_unix=now,
        )
        self.assertTrue(ok1 and ok2 and v1 is not None and v2 is not None)
        assert v1 is not None and v2 is not None
        self.assertEqual(v1.replay_key, v2.replay_key)

        # Whitespace inside Creem order_id MUST be rejected
        bad_creem = create_creem_pass_proof(
            quote_id="qt_1",
            recipient_id="r@example.com",
            sender_id="s@example.com",
            payload_sha256=ph,
            product_id=policy.creem_product_id,
            order_id="ord_1234 5678",
            amount_cents=200,
            currency="USD",
            expires_at_unix=now + 600,
            creem_webhook_secret="sec",
        )
        ok_bad, _, reason = verify_postage_proof(
            bad_creem,
            policy=policy,
            expected_sender_id="s@example.com",
            expected_payload_sha256=ph,
            required_postage_micro_usd=2_000_000,
            trusted_x402_facilitator_pubkeys=set(),
            creem_webhook_secret="sec",
            now_unix=now,
        )
        self.assertFalse(ok_bad)
        self.assertIn("invalid", reason)

    def test_numerical_stability_stress_matrix_across_extreme_parameters(self) -> None:
        """Sweep 400+ extreme parameter combinations: zero NaN/Inf/Overflow, strict monotonicity & cap."""
        for base in (0.000001, 0.01, 2.0, 500.0):
            for lam in (0.0, 0.01, 0.25, 2.5, 10.0):
                for buf in (0, 5, 50):
                    pol = CongestionPolicy(
                        recipient_id="stress@example.com",
                        base_usd=base,
                        congestion_lambda=lam,
                        max_postage_usd=max(base, 10_000.0),
                        idle_capacity_buffer=buf,
                    )
                    prev = 0
                    for q in (0, 1, 5, 10, 50, 500, 100_000, 1_000_000):
                        res = compute_dynamic_postage(pol, q, reputation_multiplier=1.0)
                        self.assertGreaterEqual(res.postage_micro_usd, prev)
                        self.assertGreaterEqual(res.postage_micro_usd, 1)
                        self.assertLessEqual(res.postage_micro_usd, pol.max_postage_micro_usd)
                        prev = res.postage_micro_usd


class TestGen2HostileLiveProtocolAndEconomics(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "gen2_hostile.sqlite3"
        self.gate_kp = Ed25519Keypair.from_seed(bytes.fromhex("f1" * 32), key_id="g2-gate")
        self.fac_kp = Ed25519Keypair.from_seed(bytes.fromhex("f2" * 32), key_id="g2-fac")
        self.rec_a_kp = Ed25519Keypair.from_seed(bytes.fromhex("f3" * 32), key_id="g2-rec-a")
        self.rec_b_kp = Ed25519Keypair.from_seed(bytes.fromhex("f4" * 32), key_id="g2-rec-b")
        self.rec_a = "alice-rec@sovereign.example"
        self.rec_b = "bob-rec@sovereign.example"
        self.policy_a = CongestionPolicy(
            recipient_id=self.rec_a,
            base_usd=2.0,
            congestion_lambda=0.25,
            spam_pressure_window_seconds=3600,
            hashcash_base_bits=8,
            allowlist_domains=("vip.org",),
        )
        self.policy_b = CongestionPolicy(
            recipient_id=self.rec_b,
            base_usd=5.0,
            congestion_lambda=0.30,
            spam_pressure_window_seconds=0,
            hashcash_base_bits=8,
        )
        self.gate = AttentionGate(
            db_path=self.db_path,
            gate_keypair=self.gate_kp,
            trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
            recipient_adjudicator_pubkeys={
                self.rec_a: self.rec_a_kp.public_key_hex,
                self.rec_b: self.rec_b_kp.public_key_hex,
            },
            registered_policies={self.rec_a: self.policy_a, self.rec_b: self.policy_b},
            strict_registered_policies_only=True,
        )
        self.clock = {"now": utc_now_unix()}
        self.server = create_http_server(self.gate, host="127.0.0.1", port=0, clock_fn=lambda: self.clock["now"])
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.gate.close()
        self._tmpdir.cleanup()

    def _admit_paid(self, recipient_id: str, policy: CongestionPolicy, sender_id: str, body_text: str) -> dict:
        payload = {"sender_id": sender_id, "body": body_text}
        st_q, bq = _post(f"{self.base_url}/v3/attention/gate", {"recipient_policy": {"recipient_id": recipient_id}, "sender_payload": payload})
        self.assertEqual(st_q, 402)
        q = bq["quote"]
        hc = mint_hashcash_stamp(recipient_id, sender_id, q["payload_sha256"], q["required_hashcash_bits"], timestamp_unix=self.clock["now"])
        pr = create_x402_postage_proof(
            quote_id=q["quote_id"],
            recipient_id=recipient_id,
            sender_id=sender_id,
            payload_sha256=q["payload_sha256"],
            network=policy.x402_network,
            asset=policy.x402_asset,
            pay_to=policy.pay_to_evm_address,
            payer_address="0xPayer",
            amount_micro_usd=q["required_postage_micro_usd"],
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=self.clock["now"] + 300,
            facilitator_keypair=self.fac_kp,
        )
        st_ok, bok = _post(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": recipient_id}, "sender_payload": payload, "postage_receipt_proof": pr, "hashcash_stamp": hc.to_dict()},
        )
        self.assertEqual(st_ok, 200)
        return bok

    def test_plus_alias_strike_evasion_and_unicode_zero_width_blocked(self) -> None:
        # 1. Zero-width Unicode, control chars, internal spaces, and >254-char sender_ids -> HTTP 400
        for evil_sender in (
            "bot\u200b@spam.invalid",
            "bot\ufeff@spam.invalid",
            "bot\r\n@spam.invalid",
            "bot\x00@spam.invalid",
            "bot evil@spam.invalid",
            ("a" * 245) + "@spam.invalid",
        ):
            st, body = _post(
                f"{self.base_url}/v3/attention/gate",
                {"recipient_policy": {"recipient_id": self.rec_b}, "sender_payload": {"sender_id": evil_sender, "body": "x"}},
            )
            self.assertEqual(st, 400, f"Evil sender {evil_sender!r} was not rejected with 400!")
            self.assertEqual(body["admission_verdict"], "REJECTED_INVALID_SENDER_ID")

        # 2. Catch bot@spam.invalid on rec_b ($5.00 base, spam_pressure_window=0) -> strike=1
        adm = self._admit_paid(self.rec_b, self.policy_b, "bot@spam.invalid", "cold spam 1")
        adj = sign_adjudication_command(
            postage_id=adm["postage_id"],
            recipient_id=self.rec_b,
            verdict="NOISE_SPAM",
            refund_mode="refund",
            reason="spam",
            timestamp_unix=self.clock["now"],
            recipient_keypair=self.rec_b_kp,
        )
        st_adj, _ = _post(f"{self.base_url}/v3/attention/adjudicate", adj)
        self.assertEqual(st_adj, 200)

        # 3. Spammer rotates to bot+fresh999@spam.invalid -> MUST inherit 2x strike penalty ($10.00, NOT $5.00)!
        st_plus, b_plus = _post(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.rec_b}, "sender_payload": {"sender_id": "bot+fresh999@spam.invalid", "body": "evade"}},
        )
        self.assertEqual(st_plus, 402)
        self.assertEqual(b_plus["dynamic_postage_usd"], 10.0)
        self.assertEqual(b_plus["reputation"]["forfeit_strikes"], 1)

    def test_allowlist_same_second_burst_never_crashes(self) -> None:
        """5 identical allowlisted payloads within the exact same second MUST all return HTTP 200."""
        for _ in range(5):
            st, body = _post(
                f"{self.base_url}/v3/attention/gate",
                {"recipient_policy": {"recipient_id": self.rec_a}, "sender_payload": {"sender_id": "cto@vip.org", "body": "same"}},
            )
            self.assertEqual(st, 200)
            self.assertEqual(body["admission_verdict"], "ADMITTED_ALLOWLIST")
        self.assertEqual(self.gate.ledger.active_queue_depth(self.rec_a), 0)
        self.assertTrue(self.gate.ledger.audit_integrity().ok)

    def test_sybil_drip_rate_attack_live_ratchet_and_monte_carlo_falsification(self) -> None:
        """Fast NOISE_SPAM triage under spam_pressure_window ratchets exp(lambda*q) against Sybil drippers."""
        # Sybil #1 arrives at rec_a ($2.00) -> immediately forfeited -> active_queue_depth returns to 0!
        adm1 = self._admit_paid(self.rec_a, self.policy_a, "sybil1@drip.invalid", "drip 1")
        adj1 = sign_adjudication_command(
            postage_id=adm1["postage_id"],
            recipient_id=self.rec_a,
            verdict="NOISE_SPAM",
            refund_mode="refund",
            reason="sybil drip",
            timestamp_unix=self.clock["now"],
            recipient_keypair=self.rec_a_kp,
        )
        self.assertEqual(_post(f"{self.base_url}/v3/attention/adjudicate", adj1)[0], 200)
        self.assertEqual(self.gate.ledger.active_queue_depth(self.rec_a), 0)

        # Fresh Sybil #2 arrives immediately -> rolling spam_pressure=1 ratchets price to $2.00*exp(0.25) = $2.568051!
        st_s2, b_s2 = _post(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.rec_a}, "sender_payload": {"sender_id": "sybil2@other.invalid", "body": "drip 2"}},
        )
        self.assertEqual(st_s2, 402)
        self.assertAlmostEqual(b_s2["dynamic_postage_usd"], 2.568051, places=5)

        # Meanwhile Recipient B is completely isolated (still at base $5.00, 0 spam pressure!)
        st_b, b_b = _post(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.rec_b}, "sender_payload": {"sender_id": "clean@github.com", "body": "hi"}},
        )
        self.assertEqual(st_b, 402)
        self.assertEqual(b_b["dynamic_postage_usd"], 5.0)

        # After spam_pressure_window expires (3601s later), rec_a cleanly decays back to base $2.00!
        self.clock["now"] += 3601
        st_dec, b_dec = _post(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": {"recipient_id": self.rec_a}, "sender_payload": {"sender_id": "genuine@github.com", "body": "after calm"}},
        )
        self.assertEqual(st_dec, 402)
        self.assertEqual(b_dec["dynamic_postage_usd"], 2.0)

        # Quantitative Monte Carlo falsification of Sybil drip attack:
        whale_drip = SpammerProfile(
            name="high_ticket_sybil_dripper",
            llm_generation_cost_usd=0.0001,
            l2_settlement_gas_usd=0.000693,
            conversion_rate=0.025,
            payout_per_conversion_usd=120.0,  # $3.00 gross > $2.00 base!
            false_valuable_click_rate=0.03,
        )
        # Without spam_pressure_window, fast triage lets high-ticket Sybil dripper profit (>0)
        vuln = simulate_sybil_drip_attack(self.policy_a, whale_drip, use_spam_pressure_window=False, episodes=400)
        self.assertGreater(vuln["mean_profit_per_msg_usd"], 0.0)
        self.assertFalse(vuln["sybil_drip_crushed"])

        # With spam_pressure_window enabled, rolling forfeit ratchet crushes Sybil dripper strictly < 0!
        hardened = simulate_sybil_drip_attack(self.policy_a, whale_drip, use_spam_pressure_window=True, episodes=400)
        self.assertTrue(hardened["sybil_drip_crushed"])
        self.assertLess(hardened["ci99_upper_usd"], -10.0)

        # And setting base_usd >= min_unconditional_deterrence_base_usd deters even k*=0 without surge!
        safe_base = min_unconditional_deterrence_base_usd(whale_drip.expected_gross_per_msg_usd, whale_drip.false_valuable_click_rate)
        safe_pol = CongestionPolicy(recipient_id="safe@x.com", base_usd=safe_base, congestion_lambda=0.25)
        opt = optimal_spammer_stopping_analysis(safe_pol, whale_drip)
        self.assertTrue(opt["strictly_deterred_at_k0"])
        self.assertEqual(opt["optimal_burst_size_k_star"], 0)

    def test_http_json_bombs_invalid_utf8_and_oversized_x_payment_handled_cleanly(self) -> None:
        """Deep JSON nesting bomb, 5000-digit int bomb, bad UTF-8, and 70KB X-PAYMENT MUST return 400 & keep server alive."""
        def _raw_post(raw_bytes: bytes, extra_headers: dict[str, str] | None = None) -> int:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5.0)
            try:
                hdrs = {"Content-Type": "application/json", "Content-Length": str(len(raw_bytes))}
                if extra_headers:
                    hdrs.update(extra_headers)
                conn.request("POST", "/v3/attention/gate", body=raw_bytes, headers=hdrs)
                resp = conn.getresponse()
                resp.read()
                return int(resp.status)
            finally:
                conn.close()

        # 1. Deep JSON nesting bomb (RecursionError)
        nesting_bomb = (b'{"a":' + b"[" * 2500 + b"1" + b"]" * 2500 + b"}")
        self.assertEqual(_raw_post(nesting_bomb), 400)

        # 2. 5000-digit integer JSON bomb (ValueError: int str conversion limit)
        int_bomb = b'{"x":' + (b"9" * 5000) + b"}"
        self.assertEqual(_raw_post(int_bomb), 400)

        # 3. Invalid raw binary UTF-8
        self.assertEqual(_raw_post(b"\xff\xfe\x80\x81"), 400)

        # 4. Oversized 70 KB X-PAYMENT header (RFC 6585 HTTP 431 or 400) + malformed 40 KB X-PAYMENT (HTTP 400)
        self.assertIn(_raw_post(b"{}", {"X-PAYMENT": "A" * 70_000}), (400, 431))
        self.assertEqual(_raw_post(b"{}", {"X-PAYMENT": "not!valid!base64!" * 2000}), 400)

        # 5. Server MUST remain 100% healthy after all 4 DoS probes
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5.0)
        try:
            conn.request("GET", "/health")
            r = conn.getresponse()
            body = json.loads(r.read().decode("utf-8"))
            self.assertEqual(r.status, 200)
            self.assertEqual(body["status"], "ok")
        finally:
            conn.close()

    def test_adjudication_timestamp_window_and_cross_recipient_isolation(self) -> None:
        adm = self._admit_paid(self.rec_a, self.policy_a, "x@github.com", "cross-rec test")

        # Expired adjudication timestamp (-301s) -> 403
        expired_cmd = sign_adjudication_command(
            postage_id=adm["postage_id"],
            recipient_id=self.rec_a,
            verdict="VALUABLE",
            refund_mode="refund",
            reason="late",
            timestamp_unix=self.clock["now"] - 301,
            recipient_keypair=self.rec_a_kp,
        )
        self.assertEqual(_post(f"{self.base_url}/v3/attention/adjudicate", expired_cmd)[0], 403)

        # Future adjudication timestamp (+301s) -> 403
        future_cmd = sign_adjudication_command(
            postage_id=adm["postage_id"],
            recipient_id=self.rec_a,
            verdict="VALUABLE",
            refund_mode="refund",
            reason="future",
            timestamp_unix=self.clock["now"] + 301,
            recipient_keypair=self.rec_a_kp,
        )
        self.assertEqual(_post(f"{self.base_url}/v3/attention/adjudicate", future_cmd)[0], 403)

        # Recipient B attempting to adjudicate Recipient A's postage -> 409 Recipient mismatch
        cross_cmd = sign_adjudication_command(
            postage_id=adm["postage_id"],
            recipient_id=self.rec_b,
            verdict="NOISE_SPAM",
            refund_mode="refund",
            reason="steal",
            timestamp_unix=self.clock["now"],
            recipient_keypair=self.rec_b_kp,
        )
        self.assertEqual(_post(f"{self.base_url}/v3/attention/adjudicate", cross_cmd)[0], 409)


if __name__ == "__main__":
    unittest.main()
