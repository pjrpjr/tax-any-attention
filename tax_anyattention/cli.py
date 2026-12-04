"""Deterministic CLI for WISH-V3-10 (Tax-AnyAttention).

Commands:
  - probe           Fetch live external public substrates & seal SHA-256 provenance
  - simulate        Run closed-form + Monte Carlo game-theoretic proof suite
  - e2e-proof       Spin up live HTTP 402 server, run full x402 + Creem + credit
                    refund/forfeit/SLA-timeout receipt cycle & verify offline
  - serve           Start live HTTP 402 Attention Gate server
  - verify-receipt  Verify a JSON receipt file offline against a gate public key
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import secrets
import sys
import threading
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from .benchmarks import run_full_gen3_benchmark_suite
from .canonical import Ed25519Keypair, canonical_sha256, utc_now_iso, utc_now_unix
from .congestion import CongestionPolicy
from .external_probe import run_full_external_provenance_probe
from .game_theory import run_standard_monte_carlo_suite
from .gate import AttentionGate, sign_adjudication_command
from .hashcash import mint_hashcash_stamp
from .ledger import verify_receipt_offline
from .proofs import (
    create_creem_pass_proof,
    create_reusable_credit_proof,
    create_x402_postage_proof,
)
from .protocol import audit_workspace_guardrails
from .server import create_http_server


def _http_call(url: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, str], dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib_request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST" if payload is not None else "GET",
    )
    try:
        with urllib_request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as err:
        try:
            return int(err.code), dict(err.headers.items()), json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


def run_live_e2e_http402_proof(
    *,
    db_path: Path,
    output_path: Path,
) -> dict[str, Any]:
    """Execute end-to-end live HTTP 402 gate -> signed postage -> refund/credit/forfeit/SLA receipts."""
    if db_path.exists():
        db_path.unlink()

    gate_kp = Ed25519Keypair.from_seed(bytes.fromhex("11" * 32), key_id="tax-gate-gen1-ed25519")
    fac_kp = Ed25519Keypair.from_seed(bytes.fromhex("22" * 32), key_id="x402-base-facilitator-v1")
    recipient_kp = Ed25519Keypair.from_seed(bytes.fromhex("33" * 32), key_id="recipient-founder-ed25519")
    alice_kp = Ed25519Keypair.from_seed(bytes.fromhex("44" * 32), key_id="sender-alice-ed25519")
    creem_secret = "creem_whsec_gen1_ephemeral_test_secret"

    recipient_id = "founder@sovereign.example"
    policy = CongestionPolicy(
        recipient_id=recipient_id,
        base_usd=2.00,
        congestion_lambda=0.25,
        hashcash_base_bits=12,  # fast deterministic minting for live demo (<50ms)
        hashcash_alpha_per_depth=0.5,
        hashcash_max_bits=20,
        sla_auto_refund_seconds=3600,
        allowlist_domains=("trusted-partner.org",),
    )

    gate = AttentionGate(
        db_path=db_path,
        gate_keypair=gate_kp,
        trusted_x402_facilitator_pubkeys={fac_kp.public_key_hex},
        creem_webhook_secret=creem_secret,
        recipient_adjudicator_pubkeys={recipient_id: recipient_kp.public_key_hex},
        registered_policies={recipient_id: policy},
    )
    gate.register_sender_pubkey(recipient_id, "alice@github.com", alice_kp.public_key_hex)
    clock_state = {"now": utc_now_unix()}
    server = create_http_server(gate, host="127.0.0.1", port=0, clock_fn=lambda: clock_state["now"])
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    transcript: list[dict[str, Any]] = []
    try:
        # Step 1: Genuine sender Alice hits gate unpaid -> HTTP 402 + signed quote at q=0 ($2.00)
        alice_payload = {
            "sender_id": "alice@github.com",
            "subject": "Security disclosure: reproducible PoC attached",
            "body": "Found an auth bypass in release v2.4; hash of advisory attached.",
        }
        s1, h1, b1 = _http_call(
            f"{base_url}/v3/attention/gate",
            {"recipient_policy": policy.to_canonical_dict(), "sender_payload": alice_payload},
        )
        assert s1 == 402, f"Expected HTTP 402, got {s1}"
        assert "PAYMENT-REQUIRED" in {k.upper() for k in h1}, "Missing PAYMENT-REQUIRED header"
        q1 = b1["quote"]
        transcript.append({"step": "1_alice_unpaid_http402", "http_status": s1, "dynamic_postage_usd": b1["dynamic_postage_usd"], "quote_id": q1["quote_id"]})

        # Step 2: Alice mints Hashcash + Base USDC x402 proof -> HTTP 200 ADMITTED (q becomes 1)
        hc1 = mint_hashcash_stamp(
            recipient_id=recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q1["payload_sha256"],
            bits=q1["required_hashcash_bits"],
        )
        proof1 = create_x402_postage_proof(
            quote_id=q1["quote_id"],
            recipient_id=recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q1["payload_sha256"],
            network=policy.x402_network,
            asset=policy.x402_asset,
            pay_to=policy.pay_to_evm_address,
            payer_address="0x1111111111111111111111111111111111111111",
            amount_micro_usd=q1["required_postage_micro_usd"],
            tx_or_auth_nonce="0x" + secrets.token_hex(16),
            valid_before_unix=utc_now_unix() + 600,
            facilitator_keypair=fac_kp,
        )
        s2, _, b2 = _http_call(
            f"{base_url}/v3/attention/gate",
            {
                "recipient_policy": policy.to_canonical_dict(),
                "sender_payload": alice_payload,
                "postage_receipt_proof": proof1,
                "hashcash_stamp": hc1.to_dict(),
            },
        )
        assert s2 == 200 and b2["admission_verdict"] == "ADMITTED_PENDING_TRIAGE"
        transcript.append({"step": "2_alice_x402_admitted", "http_status": s2, "postage_id": b2["postage_id"], "dynamic_postage_usd": b2["dynamic_postage_usd"], "admission_receipt_hash": b2["admission_receipt_hash"]})

        # Step 3: Spammer Bob arrives while q=1 -> HTTP 402 dynamically surged ($2.00 * exp(0.25) = $2.568051)
        bob_payload = {
            "sender_id": "spraybot@cold-outreach.invalid",
            "subject": "Quick synergy chat about offshore dev staffing?",
            "body": "Bumping this to the top of your inbox! Are you free for 15 mins?",
        }
        s3, _, b3 = _http_call(
            f"{base_url}/v3/attention/gate",
            {"recipient_policy": policy.to_canonical_dict(), "sender_payload": bob_payload},
        )
        assert s3 == 402 and b3["dynamic_postage_usd"] > 2.56
        q3 = b3["quote"]
        transcript.append({"step": "3_spammer_bob_congestion_http402", "http_status": s3, "queue_depth": b3["queue_depth"], "dynamic_postage_usd": b3["dynamic_postage_usd"], "quote_id": q3["quote_id"]})

        # Step 4: Spammer Bob pays via Creem Merchant-of-Record pass -> HTTP 200 ADMITTED (q becomes 2)
        hc3 = mint_hashcash_stamp(
            recipient_id=recipient_id,
            sender_id="spraybot@cold-outreach.invalid",
            payload_sha256=q3["payload_sha256"],
            bits=q3["required_hashcash_bits"],
        )
        proof3 = create_creem_pass_proof(
            quote_id=q3["quote_id"],
            recipient_id=recipient_id,
            sender_id="spraybot@cold-outreach.invalid",
            payload_sha256=q3["payload_sha256"],
            product_id=policy.creem_product_id,
            order_id="ord_creem_" + secrets.token_hex(8),
            amount_cents=q3["accepted_rails"]["creem_pass"]["min_amount_cents"],
            currency="USD",
            expires_at_unix=utc_now_unix() + 600,
            creem_webhook_secret=creem_secret,
        )
        s4, _, b4 = _http_call(
            f"{base_url}/v3/attention/gate",
            {
                "recipient_policy": policy.to_canonical_dict(),
                "sender_payload": bob_payload,
                "postage_receipt_proof": proof3,
                "hashcash_stamp": hc3.to_dict(),
            },
        )
        assert s4 == 200 and b4["admission_verdict"] == "ADMITTED_PENDING_TRIAGE"
        transcript.append({"step": "4_spammer_bob_creem_admitted", "http_status": s4, "postage_id": b4["postage_id"], "dynamic_postage_usd": b4["dynamic_postage_usd"], "admission_receipt_hash": b4["admission_receipt_hash"]})

        # Step 5: Recipient 1-click VALUABLE on Alice -> Full Credit Refund + SHA-256 receipt
        adj_alice = sign_adjudication_command(
            postage_id=b2["postage_id"],
            recipient_id=recipient_id,
            verdict="VALUABLE",
            refund_mode="credit",
            reason="Verified critical vulnerability report",
            timestamp_unix=utc_now_unix(),
            recipient_keypair=recipient_kp,
        )
        s5, _, b5 = _http_call(f"{base_url}/v3/attention/adjudicate", adj_alice)
        assert s5 == 200 and b5["admission_verdict"] == "CREDITED"
        transcript.append({"step": "5_alice_valuable_credit_refund", "http_status": s5, "verdict": b5["admission_verdict"], "refund_or_forfeit_settlement_hash": b5["refund_or_forfeit_settlement_hash"]})

        # Step 6: Recipient 1-click NOISE_SPAM on Bob -> Full Stake Forfeit to Treasury + strike=1
        adj_bob = sign_adjudication_command(
            postage_id=b4["postage_id"],
            recipient_id=recipient_id,
            verdict="NOISE_SPAM",
            refund_mode="refund",
            reason="Unsolicited mass cold outreach",
            timestamp_unix=utc_now_unix(),
            recipient_keypair=recipient_kp,
        )
        s6, _, b6 = _http_call(f"{base_url}/v3/attention/adjudicate", adj_bob)
        assert s6 == 200 and b6["admission_verdict"] == "FORFEITED"
        transcript.append({"step": "6_bob_noise_forfeited", "http_status": s6, "verdict": b6["admission_verdict"], "refund_or_forfeit_settlement_hash": b6["refund_or_forfeit_settlement_hash"]})

        # Step 7: Alice reuses her refunded credit for a follow-up (ZERO fresh payment friction!)
        alice_followup = {
            "sender_id": "alice@github.com",
            "subject": "Patch diff for v2.4.1",
            "body": "Attached minimal patch and regression test.",
        }
        s7q, _, b7q = _http_call(
            f"{base_url}/v3/attention/gate",
            {"recipient_policy": policy.to_canonical_dict(), "sender_payload": alice_followup},
        )
        q7 = b7q["quote"]
        hc7 = mint_hashcash_stamp(
            recipient_id=recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q7["payload_sha256"],
            bits=q7["required_hashcash_bits"],
        )
        proof7 = create_reusable_credit_proof(
            quote_id=q7["quote_id"],
            recipient_id=recipient_id,
            sender_id="alice@github.com",
            payload_sha256=q7["payload_sha256"],
            amount_micro_usd=q7["required_postage_micro_usd"],
            debit_nonce="deb_" + secrets.token_hex(8),
            expires_at_unix=utc_now_unix() + 600,
            sender_keypair=alice_kp,
        )
        s7, _, b7 = _http_call(
            f"{base_url}/v3/attention/gate",
            {
                "recipient_policy": policy.to_canonical_dict(),
                "sender_payload": alice_followup,
                "postage_receipt_proof": proof7,
                "hashcash_stamp": hc7.to_dict(),
            },
        )
        assert s7 == 200 and b7["rail"] == "reusable_credit"
        transcript.append({"step": "7_alice_reuses_refunded_credit", "http_status": s7, "postage_id": b7["postage_id"], "admission_receipt_hash": b7["admission_receipt_hash"]})

        # Step 8: Advance server clock past SLA deadline (3600s) -> automatic 100% SLA refund protecting Alice
        clock_state["now"] += 7200
        s8, _, b8 = _http_call(
            f"{base_url}/v3/attention/sla-sweep",
            {"recipient_id": recipient_id},
        )
        assert s8 == 200 and b8["swept_count"] == 1
        transcript.append({"step": "8_sla_timeout_auto_refund", "http_status": s8, "swept_count": b8["swept_count"], "settlement_hash": b8["auto_refund_receipts"][0]["event_hash"]})

        # Step 9: Audit entire hash chain + offline verify every single receipt
        s9, _, b9 = _http_call(f"{base_url}/v3/attention/ledger/audit?recipient_id={recipient_id}")
        assert s9 == 200 and b9["audit"]["ok"] is True
        all_receipts = gate.ledger.list_receipts()
        offline_checks = [verify_receipt_offline(r, gate_kp.public_key_hex) for r in all_receipts]
        assert all(ok for ok, _ in offline_checks), "Offline receipt verification failed!"

        bundle = {
            "schema_version": "tax-anyattention.e2e-proof.v1",
            "executed_at_utc": utc_now_iso(),
            "gate_public_key_hex": gate_kp.public_key_hex,
            "steps_executed": len(transcript),
            "transcript": transcript,
            "ledger_audit": b9["audit"],
            "recipient_attestation": b9["recipient_attestation"],
            "receipts_count": len(all_receipts),
            "all_receipts_verified_offline": all(ok for ok, _ in offline_checks),
            "receipt_chain": all_receipts,
        }
        bundle["bundle_sha256"] = canonical_sha256(bundle)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return bundle
    finally:
        server.shutdown()
        server.server_close()
        gate.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tax-anyattention", description="WISH-V3-10 Tax-AnyAttention Kernel CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_probe = sub.add_parser("probe", help="Fetch live public substrates & seal SHA-256 provenance")
    p_probe.add_argument("--out-dir", default="data/external_provenance")

    p_sim = sub.add_parser("simulate", help="Run closed-form + Monte Carlo game-theoretic proof suite")
    p_sim.add_argument("--episodes", type=int, default=1000)
    p_sim.add_argument("--live-llm-cost", type=float, default=0.0001)
    p_sim.add_argument("--live-l2-gas", type=float, default=0.0002)
    p_sim.add_argument("--out", default="proof_artifacts/gen1_monte_carlo_proof.json")

    p_e2e = sub.add_parser("e2e-proof", help="Run live HTTP 402 + signed postage E2E receipt chain proof")
    p_e2e.add_argument("--db", default="proof_artifacts/gen1_e2e_ledger.sqlite3")
    p_e2e.add_argument("--out", default="proof_artifacts/gen1_e2e_receipts.json")

    p_serve = sub.add_parser("serve", help="Run live HTTP 402 Attention Gate server (+ OpenAPI + x402 discovery + MCP)")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8402)
    p_serve.add_argument("--db", default="data/attention_gate.sqlite3")
    p_serve.add_argument("--policy-json", default=None, help="Optional JSON file containing registered recipient policies")

    p_bench = sub.add_parser("benchmark", help="Run public UCI corpus + kernel latency/throughput benchmark")
    p_bench.add_argument("--corpus", default="data/external_provenance/uci_sms_spam_collection.tsv")
    p_bench.add_argument("--provenance", default="data/external_provenance/PROVENANCE_MANIFEST.json")
    p_bench.add_argument("--out", default="proof_artifacts/gen3_benchmark_proof.json")

    p_guard = sub.add_parser("audit-guardrails", help="Run zero-secret-leak & lawful-guardrail workspace compliance audit")
    p_guard.add_argument("--workspace", default=".")
    p_guard.add_argument("--out", default="proof_artifacts/gen3_guardrail_audit.json")

    p_ver = sub.add_parser("verify-receipt", help="Verify a SHA-256 + Ed25519 receipt JSON offline")
    p_ver.add_argument("--file", required=True)
    p_ver.add_argument("--pubkey", required=True)

    args = parser.parse_args(argv)

    if args.command == "probe":
        manifest = run_full_external_provenance_probe(args.out_dir)
        print(json.dumps(manifest, indent=2, sort_keys=True))
        return 0

    if args.command == "simulate":
        result = run_standard_monte_carlo_suite(
            live_llm_cost_usd=args.live_llm_cost,
            live_l2_gas_usd=args.live_l2_gas,
            episodes_per_regime=args.episodes,
        )
        result["proof_sha256"] = canonical_sha256(result)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["all_regimes_proved"] else 1

    if args.command == "e2e-proof":
        bundle = run_live_e2e_http402_proof(db_path=Path(args.db), output_path=Path(args.out))
        print(
            json.dumps(
                {
                    "steps_executed": bundle["steps_executed"],
                    "receipts_count": bundle["receipts_count"],
                    "all_receipts_verified_offline": bundle["all_receipts_verified_offline"],
                    "ledger_audit": bundle["ledger_audit"],
                    "bundle_sha256": bundle["bundle_sha256"],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "serve":
        registered: dict[str, CongestionPolicy] = {}
        if args.policy_json:
            raw_pols = json.loads(Path(args.policy_json).read_text(encoding="utf-8"))
            items = raw_pols if isinstance(raw_pols, list) else [raw_pols]
            for item in items:
                pol = CongestionPolicy.from_dict(item)
                registered[pol.recipient_id] = pol
        gate = AttentionGate(db_path=args.db, registered_policies=registered)
        server = create_http_server(gate, host=args.host, port=args.port)
        print(
            json.dumps(
                {
                    "listening": f"http://{args.host}:{args.port}",
                    "gate_public_key_hex": gate.gate_keypair.public_key_hex,
                    "discovery_url": f"http://{args.host}:{args.port}/.well-known/x402.json",
                    "openapi_url": f"http://{args.host}:{args.port}/openapi.json",
                    "mcp_url": f"http://{args.host}:{args.port}/mcp",
                }
            ),
            flush=True,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            gate.close()
        return 0

    if args.command == "benchmark":
        bundle = run_full_gen3_benchmark_suite(
            corpus_path=args.corpus,
            provenance_manifest_path=args.provenance,
            output_path=args.out,
        )
        print(json.dumps(bundle, indent=2, sort_keys=True))
        return 0 if bundle["benchmark_passed"] else 1

    if args.command == "audit-guardrails":
        report = audit_workspace_guardrails(args.workspace)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["passed"] else 1

    if args.command == "verify-receipt":
        data = json.loads(Path(args.file).read_text(encoding="utf-8"))
        ok, detail = verify_receipt_offline(data, args.pubkey)
        print(json.dumps({"valid": ok, "detail": detail}, indent=2))
        return 0 if ok else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
