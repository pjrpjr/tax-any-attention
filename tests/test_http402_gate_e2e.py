"""Live TCP/HTTP 402 Attention Gate end-to-end integration tests."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest
from urllib import error as urllib_error
from urllib import request as urllib_request

from tax_anyattention.canonical import Ed25519Keypair, canonical_json_bytes, utc_now_unix
from tax_anyattention.congestion import CongestionPolicy
from tax_anyattention.gate import AttentionGate, sign_adjudication_command
from tax_anyattention.hashcash import mint_hashcash_stamp
from tax_anyattention.ledger import verify_receipt_offline
from tax_anyattention.proofs import (
    create_creem_pass_proof,
    create_reusable_credit_proof,
    create_x402_postage_proof,
    verify_signed_quote,
)
from tax_anyattention.server import create_http_server


def _http_req(
    url: str,
    payload: dict | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    headers = {"Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib_request.Request(
        url,
        data=data,
        headers=headers,
        method="POST" if payload is not None else "GET",
    )
    try:
        with urllib_request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as err:
        try:
            return int(err.code), {k.lower(): v for k, v in err.headers.items()}, json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


class TestLiveHTTP402AttentionGateE2E(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "gate_e2e.sqlite3"
        self.gate_kp = Ed25519Keypair.from_seed(bytes.fromhex("12" * 32), key_id="gate-e2e")
        self.fac_kp = Ed25519Keypair.from_seed(bytes.fromhex("34" * 32), key_id="fac-e2e")
        self.recipient_kp = Ed25519Keypair.from_seed(bytes.fromhex("56" * 32), key_id="rec-e2e")
        self.attacker_kp = Ed25519Keypair.from_seed(bytes.fromhex("78" * 32), key_id="atk-e2e")
        self.alice_kp = Ed25519Keypair.from_seed(bytes.fromhex("9a" * 32), key_id="alice-e2e")
        self.creem_secret = "unit-hmac-e2e-verifier-secret"
        self.recipient_id = "founder@sovereign.example"
        self.policy = CongestionPolicy(
            recipient_id=self.recipient_id,
            base_usd=2.0,
            congestion_lambda=0.25,
            hashcash_base_bits=10,
            hashcash_alpha_per_depth=0.5,
            hashcash_max_bits=18,
            sla_auto_refund_seconds=3600,
            allowlist_domains=("vip-partner.org",),
        )
        self.gate = AttentionGate(
            db_path=self.db_path,
            gate_keypair=self.gate_kp,
            trusted_x402_facilitator_pubkeys={self.fac_kp.public_key_hex},
            creem_webhook_secret=self.creem_secret,
            recipient_adjudicator_pubkeys={self.recipient_id: self.recipient_kp.public_key_hex},
            registered_policies={self.recipient_id: self.policy},
        )
        self.gate.register_sender_pubkey(self.recipient_id, "alice@github.com", self.alice_kp.public_key_hex)
        self.clock = {"now": utc_now_unix()}
        self.server = create_http_server(
            self.gate,
            host="127.0.0.1",
            port=0,
            clock_fn=lambda: self.clock["now"],
        )
        port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.gate.close()
        self._tmpdir.cleanup()

    def test_full_http402_x402_header_creem_adjudication_credit_sla_and_defenses(self) -> None:
        # 1. Health endpoint
        st, _, health = _http_req(f"{self.base_url}/health")
        self.assertEqual(st, 200)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["gate_public_key_hex"], self.gate_kp.public_key_hex)

        # 2. Allowlisted partner passes with $0 postage AND does not pollute paid active queue depth!
        st_vip, _, vip_body = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {
                "recipient_policy": self.policy.to_canonical_dict(),
                "sender_payload": {"sender_id": "cto@vip-partner.org", "body": "Board deck ready"},
            },
        )
        self.assertEqual(st_vip, 200)
        self.assertEqual(vip_body["admission_verdict"], "ADMITTED_ALLOWLIST")
        self.assertEqual(vip_body["dynamic_postage_usd"], 0.0)
        self.assertEqual(self.gate.ledger.active_queue_depth(self.recipient_id), 0)

        # 3. Unpaid cold sender Alice -> HTTP 402 + PAYMENT-REQUIRED header + Ed25519 quote
        alice_payload = {"sender_id": "alice@github.com", "subject": "Bug report", "body": "Critical issue"}
        st402, hdrs402, body402 = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": self.policy.to_canonical_dict(), "sender_payload": alice_payload},
        )
        self.assertEqual(st402, 402)
        self.assertEqual(body402["admission_verdict"], "PAYMENT_REQUIRED")
        self.assertEqual(body402["dynamic_postage_usd"], 2.0)
        self.assertIn("payment-required", hdrs402)
        decoded_hdr = json.loads(base64.b64decode(hdrs402["payment-required"]).decode("utf-8"))
        self.assertEqual(decoded_hdr["x402Version"], 2)
        q1 = body402["quote"]
        q_ok, _ = verify_signed_quote(q1, self.gate_kp.public_key_hex)
        self.assertTrue(q_ok)

        # 4. Bait-and-switch tampered payload with valid quote -> HTTP 402 REJECTED_PAYLOAD_TAMPERED
        hc_alice = mint_hashcash_stamp(
            recipient_id=self.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q1["payload_sha256"],
            bits=q1["required_hashcash_bits"],
        )
        x402_proof = create_x402_postage_proof(
            quote_id=q1["quote_id"],
            recipient_id=self.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q1["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xAliceWallet",
            amount_micro_usd=q1["required_postage_micro_usd"],
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=utc_now_unix() + 300,
            facilitator_keypair=self.fac_kp,
        )
        st_tamper, _, b_tamper = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {
                "recipient_policy": self.policy.to_canonical_dict(),
                "sender_payload": {"sender_id": "alice@github.com", "subject": "SPAM BUY NOW", "body": "swapped"},
                "postage_receipt_proof": x402_proof,
                "hashcash_stamp": hc_alice.to_dict(),
            },
        )
        self.assertEqual(st_tamper, 402)
        self.assertEqual(b_tamper["admission_verdict"], "REJECTED_PAYLOAD_TAMPERED")

        # 5. Submit valid x402 proof via standard HTTP X-PAYMENT base64 header -> HTTP 200 ADMITTED
        x_payment_b64 = base64.b64encode(canonical_json_bytes(x402_proof)).decode("ascii")
        st_ok, _, b_ok = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {
                "recipient_policy": self.policy.to_canonical_dict(),
                "sender_payload": alice_payload,
                "hashcash_stamp": hc_alice.to_dict(),
            },
            extra_headers={"X-PAYMENT": x_payment_b64},
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(b_ok["admission_verdict"], "ADMITTED_PENDING_TRIAGE")
        self.assertEqual(b_ok["new_queue_depth"], 1)
        alice_postage_id = b_ok["postage_id"]

        # 6. Replay spent proof -> HTTP 409 REJECTED_REPLAY
        st_rep, _, b_rep = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {
                "recipient_policy": self.policy.to_canonical_dict(),
                "sender_payload": alice_payload,
                "postage_receipt_proof": x402_proof,
                "hashcash_stamp": hc_alice.to_dict(),
            },
        )
        self.assertEqual(st_rep, 409)
        self.assertEqual(b_rep["admission_verdict"], "REJECTED_REPLAY")

        # 7. Spammer Bob arrives at queue_depth=1 -> surged quote ($2.00 * exp(0.25) = $2.568051)
        bob_payload = {"sender_id": "spammer@spray.invalid", "body": "Buy leads"}
        st_bob402, _, b_bob402 = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": self.policy.to_canonical_dict(), "sender_payload": bob_payload},
        )
        self.assertEqual(st_bob402, 402)
        self.assertEqual(b_bob402["queue_depth"], 1)
        self.assertAlmostEqual(b_bob402["dynamic_postage_usd"], 2.568051, places=5)
        q_bob = b_bob402["quote"]
        hc_bob = mint_hashcash_stamp(
            recipient_id=self.recipient_id,
            sender_id="spammer@spray.invalid",
            payload_sha256=q_bob["payload_sha256"],
            bits=q_bob["required_hashcash_bits"],
        )
        creem_proof = create_creem_pass_proof(
            quote_id=q_bob["quote_id"],
            recipient_id=self.recipient_id,
            sender_id="spammer@spray.invalid",
            payload_sha256=q_bob["payload_sha256"],
            product_id=self.policy.creem_product_id,
            order_id="ord_" + secrets.token_hex(8),
            amount_cents=q_bob["accepted_rails"]["creem_pass"]["min_amount_cents"],
            currency="USD",
            expires_at_unix=utc_now_unix() + 300,
            creem_webhook_secret=self.creem_secret,
        )
        st_bob200, _, b_bob200 = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {
                "recipient_policy": self.policy.to_canonical_dict(),
                "sender_payload": bob_payload,
                "postage_receipt_proof": creem_proof,
                "hashcash_stamp": hc_bob.to_dict(),
            },
        )
        self.assertEqual(st_bob200, 200)
        self.assertEqual(b_bob200["rail"], "creem_pass")
        bob_postage_id = b_bob200["postage_id"]

        # 8. Attacker attempts unauthorized adjudication -> HTTP 403 Forbidden
        forged_adj = sign_adjudication_command(
            postage_id=bob_postage_id,
            recipient_id=self.recipient_id,
            verdict="VALUABLE",
            refund_mode="refund",
            reason="forged",
            timestamp_unix=utc_now_unix(),
            recipient_keypair=self.attacker_kp,
        )
        st_403, _, _ = _http_req(f"{self.base_url}/v3/attention/adjudicate", forged_adj)
        self.assertEqual(st_403, 403)

        # 9. Legitimate recipient marks Alice VALUABLE (credit) and Bob NOISE_SPAM (forfeit)
        adj_alice = sign_adjudication_command(
            postage_id=alice_postage_id,
            recipient_id=self.recipient_id,
            verdict="VALUABLE",
            refund_mode="credit",
            reason="great report",
            timestamp_unix=utc_now_unix(),
            recipient_keypair=self.recipient_kp,
        )
        st_aa, _, b_aa = _http_req(f"{self.base_url}/v3/attention/adjudicate", adj_alice)
        self.assertEqual(st_aa, 200)
        self.assertEqual(b_aa["admission_verdict"], "CREDITED")
        self.assertIsNotNone(b_aa["refund_or_forfeit_settlement_hash"])

        adj_bob = sign_adjudication_command(
            postage_id=bob_postage_id,
            recipient_id=self.recipient_id,
            verdict="NOISE_SPAM",
            refund_mode="refund",
            reason="spam",
            timestamp_unix=utc_now_unix(),
            recipient_keypair=self.recipient_kp,
        )
        st_ab, _, b_ab = _http_req(f"{self.base_url}/v3/attention/adjudicate", adj_bob)
        self.assertEqual(st_ab, 200)
        self.assertEqual(b_ab["admission_verdict"], "FORFEITED")

        # 10. Bob retries after strike -> strike multiplier = 2.0x -> quote doubles to $4.00!
        st_bob_retry, _, b_bob_retry = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": self.policy.to_canonical_dict(), "sender_payload": {"sender_id": "spammer@spray.invalid", "body": "Retry"}},
        )
        self.assertEqual(st_bob_retry, 402)
        self.assertEqual(b_bob_retry["dynamic_postage_usd"], 4.0)

        # 11. Alice reuses her $2.00 credit seamlessly -> admitted -> SLA sweep auto-refunds
        alice2 = {"sender_id": "alice@github.com", "body": "Follow-up patch"}
        _, _, q_a2_body = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": self.policy.to_canonical_dict(), "sender_payload": alice2},
        )
        q_a2 = q_a2_body["quote"]
        hc_a2 = mint_hashcash_stamp(
            recipient_id=self.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q_a2["payload_sha256"],
            bits=q_a2["required_hashcash_bits"],
        )
        cred_proof = create_reusable_credit_proof(
            quote_id=q_a2["quote_id"],
            recipient_id=self.recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q_a2["payload_sha256"],
            amount_micro_usd=q_a2["required_postage_micro_usd"],
            debit_nonce="deb_" + secrets.token_hex(8),
            expires_at_unix=utc_now_unix() + 300,
            sender_keypair=self.alice_kp,
        )
        st_a2, _, b_a2 = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {
                "recipient_policy": self.policy.to_canonical_dict(),
                "sender_payload": alice2,
                "postage_receipt_proof": cred_proof,
                "hashcash_stamp": hc_a2.to_dict(),
            },
        )
        self.assertEqual(st_a2, 200)
        self.assertEqual(b_a2["rail"], "reusable_credit")

        self.clock["now"] += 7200
        st_sla, _, b_sla = _http_req(
            f"{self.base_url}/v3/attention/sla-sweep",
            {"recipient_id": self.recipient_id},
        )
        self.assertEqual(st_sla, 200)
        self.assertEqual(b_sla["swept_count"], 1)

        # 12. Verify receipt endpoint (valid=200, tampered=422) & full ledger audit
        rec = b_ab["settlement_receipt"]
        st_vr, _, b_vr = _http_req(f"{self.base_url}/v3/attention/verify-receipt", {"receipt": rec})
        self.assertEqual(st_vr, 200)
        self.assertTrue(b_vr["valid"])

        tampered_rec = dict(rec)
        tampered_rec["amount_micro_usd"] = 1
        st_vr_bad, _, b_vr_bad = _http_req(f"{self.base_url}/v3/attention/verify-receipt", {"receipt": tampered_rec})
        self.assertEqual(st_vr_bad, 422)
        self.assertFalse(b_vr_bad["valid"])

        st_aud, _, b_aud = _http_req(
            f"{self.base_url}/v3/attention/ledger/audit?recipient_id={self.recipient_id}"
        )
        self.assertEqual(st_aud, 200)
        self.assertTrue(b_aud["audit"]["ok"])
        self.assertEqual(b_aud["audit"]["conservation_delta_micro_usd"], 0)
        for r in self.gate.ledger.list_receipts():
            ok_off, _ = verify_receipt_offline(r, self.gate_kp.public_key_hex)
            self.assertTrue(ok_off)

    def test_concurrent_replay_race_allows_exactly_one_admission(self) -> None:
        payload = {"sender_id": "racer@example.com", "body": "Double-spend race attempt"}
        st402, _, body402 = _http_req(
            f"{self.base_url}/v3/attention/gate",
            {"recipient_policy": self.policy.to_canonical_dict(), "sender_payload": payload},
        )
        self.assertEqual(st402, 402)
        q = body402["quote"]
        hc = mint_hashcash_stamp(
            recipient_id=self.recipient_id,
            sender_id="racer@example.com",
            payload_sha256=q["payload_sha256"],
            bits=q["required_hashcash_bits"],
        )
        proof = create_x402_postage_proof(
            quote_id=q["quote_id"],
            recipient_id=self.recipient_id,
            sender_id="racer@example.com",
            payload_sha256=q["payload_sha256"],
            network=self.policy.x402_network,
            asset=self.policy.x402_asset,
            pay_to=self.policy.pay_to_evm_address,
            payer_address="0xRacer",
            amount_micro_usd=q["required_postage_micro_usd"],
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=utc_now_unix() + 300,
            facilitator_keypair=self.fac_kp,
        )
        req_body = {
            "recipient_policy": self.policy.to_canonical_dict(),
            "sender_payload": payload,
            "postage_receipt_proof": proof,
            "hashcash_stamp": hc.to_dict(),
        }
        barrier = threading.Barrier(8)
        statuses: list[int] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            st, _, _ = _http_req(f"{self.base_url}/v3/attention/gate", req_body)
            with lock:
                statuses.append(st)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(statuses.count(200), 1, f"Expected exactly 1 admission, got {statuses}")
        self.assertEqual(statuses.count(409), 7, f"Expected 7 replay rejections, got {statuses}")
        audit = self.gate.ledger.audit_integrity()
        self.assertTrue(audit.ok)
        self.assertEqual(audit.conservation_delta_micro_usd, 0)


if __name__ == "__main__":
    unittest.main()
