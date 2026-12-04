"""Gen-3 Production Protocol (OpenAPI 3.1, x402 Discovery, Quote Preview, MCP JSON-RPC),
External Public UCI Corpus Benchmark, and Zero-Secret / Guardrail Compliance Tests.
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib import error as urllib_error
from urllib import request as urllib_request

from tax_anyattention.canonical import Ed25519Keypair, canonical_sha256, sha256_hex, utc_now_unix
from tax_anyattention.congestion import CongestionPolicy
from tax_anyattention.gate import AttentionGate
from tax_anyattention.protocol import audit_workspace_guardrails
from tax_anyattention.server import create_http_server

ROOT = Path(__file__).resolve().parent.parent
PROOF_DIR = ROOT / "proof_artifacts"
PROV_DIR = ROOT / "data" / "external_provenance"


def _http(url: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = urllib_request.Request(url, data=data, headers=headers, method="POST" if payload is not None else "GET")
    try:
        with urllib_request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as err:
        try:
            return int(err.code), json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


class TestGen3ProductionProtocolInterfaces(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "gen3_proto.sqlite3"
        self.gate_kp = Ed25519Keypair.from_seed(bytes.fromhex("c1" * 32), key_id="g3-gate")
        self.rec_id = "founder@sovereign.example"
        self.policy = CongestionPolicy(
            recipient_id=self.rec_id,
            base_usd=2.0,
            congestion_lambda=0.25,
            spam_pressure_window_seconds=3600,
            allowlist_domains=("vip-partner.org",),
        )
        self.gate = AttentionGate(
            db_path=self.db_path,
            gate_keypair=self.gate_kp,
            registered_policies={self.rec_id: self.policy},
            strict_registered_policies_only=True,
        )
        self.now = utc_now_unix()
        self.server = create_http_server(self.gate, host="127.0.0.1", port=0, clock_fn=lambda: self.now)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.gate.close()
        self._tmpdir.cleanup()

    def test_well_known_x402_discovery_and_openapi_3_1_contracts(self) -> None:
        st_x, doc = _http(f"{self.base_url}/.well-known/x402.json")
        self.assertEqual(st_x, 200)
        self.assertEqual(doc["x402Version"], 2)
        self.assertEqual(doc["hashcash_version"], "hc2")
        self.assertEqual(doc["x402_schemes"], ["exact", "upto"])
        self.assertEqual(doc["gate_public_key_hex"], self.gate_kp.public_key_hex)
        self.assertEqual(len(doc["registered_recipients"]), 1)
        body_no_hash = {k: v for k, v in doc.items() if k != "discovery_sha256"}
        self.assertEqual(canonical_sha256(body_no_hash), doc["discovery_sha256"])

        st_o, spec = _http(f"{self.base_url}/openapi.json")
        self.assertEqual(st_o, 200)
        self.assertEqual(spec["openapi"], "3.1.0")
        expected_paths = {
            "/v3/attention/gate",
            "/v3/attention/quote",
            "/v3/attention/adjudicate",
            "/v3/attention/sla-sweep",
            "/v3/attention/verify-receipt",
            "/v3/attention/ledger/audit",
            "/.well-known/x402.json",
            "/mcp",
            "/health",
        }
        self.assertTrue(expected_paths.issubset(spec["paths"].keys()))

    def test_read_only_quote_preview_endpoint(self) -> None:
        st_ok, body = _http(f"{self.base_url}/v3/attention/quote?recipient_id={self.rec_id}&sender_id=cold@github.com")
        self.assertEqual(st_ok, 200)
        self.assertEqual(body["dynamic_postage_usd"], 2.0)
        self.assertEqual(body["active_queue_depth"], 0)
        self.assertEqual(body["reputation_multiplier"], 1.0)

        st_vip, b_vip = _http(f"{self.base_url}/v3/attention/quote?recipient_id={self.rec_id}&sender_id=ceo@vip-partner.org")
        self.assertEqual(st_vip, 200)
        self.assertEqual(b_vip["dynamic_postage_usd"], 0.0)

        st_404, _ = _http(f"{self.base_url}/v3/attention/quote?recipient_id=unknown@example.com")
        self.assertEqual(st_404, 404)

        st_400, _ = _http(f"{self.base_url}/v3/attention/quote")
        self.assertEqual(st_400, 400)

    def test_mcp_jsonrpc_2_0_tools_lifecycle(self) -> None:
        # 1. initialize
        st_init, r_init = _http(f"{self.base_url}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st_init, 200)
        self.assertEqual(r_init["result"]["serverInfo"]["name"], "tax-anyattention")

        # 2. tools/list
        st_list, r_list = _http(f"{self.base_url}/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.assertEqual(st_list, 200)
        names = {t["name"] for t in r_list["result"]["tools"]}
        self.assertEqual(names, {"attention_quote", "attention_gate", "attention_verify_receipt", "attention_equilibrium_check"})

        # 3. tools/call -> attention_quote
        st_q, r_q = _http(
            f"{self.base_url}/mcp",
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "attention_quote", "arguments": {"recipient_id": self.rec_id, "sender_id": "agent@openai.com"}},
            },
        )
        self.assertEqual(st_q, 200)
        self.assertFalse(r_q["result"]["isError"])
        self.assertEqual(r_q["result"]["structuredContent"]["dynamic_postage_usd"], 2.0)

        # 4. tools/call -> attention_gate (returns signed HTTP 402 quote)
        st_g, r_g = _http(
            f"{self.base_url}/mcp",
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "attention_gate",
                    "arguments": {
                        "recipient_policy": {"recipient_id": self.rec_id},
                        "sender_payload": {"sender_id": "agent@openai.com", "body": "Proposal"},
                    },
                },
            },
        )
        self.assertEqual(st_g, 200)
        self.assertFalse(r_g["result"]["isError"])
        self.assertEqual(r_g["result"]["structuredContent"]["http_status"], 402)
        self.assertIn("quote", r_g["result"]["structuredContent"])

        # 5. tools/call -> attention_equilibrium_check
        st_eq, r_eq = _http(
            f"{self.base_url}/mcp",
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "attention_equilibrium_check",
                    "arguments": {
                        "base_usd": 2.0,
                        "congestion_lambda": 0.25,
                        "spam_conversion_rate": 0.005,
                        "spam_payout_usd": 40.0,
                        "llm_cost_usd": 0.0001,
                    },
                },
            },
        )
        self.assertEqual(st_eq, 200)
        self.assertTrue(r_eq["result"]["structuredContent"]["equilibrium"]["separating_equilibrium_holds"])
        self.assertTrue(r_eq["result"]["structuredContent"]["optimal_stopping"]["strictly_deterred_at_k0"])

        # 6. Unknown method / unknown tool return proper JSON-RPC -32601 errors
        _, r_bad_m = _http(f"{self.base_url}/mcp", {"jsonrpc": "2.0", "id": 6, "method": "nonexistent", "params": {}})
        self.assertEqual(r_bad_m["error"]["code"], -32601)
        _, r_bad_t = _http(f"{self.base_url}/mcp", {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
        self.assertEqual(r_bad_t["error"]["code"], -32601)


class TestGen3BenchmarksAndGuardrailCompliance(unittest.TestCase):
    def test_gen3_public_uci_benchmark_proof_sealed_and_verified(self) -> None:
        bench_path = PROOF_DIR / "gen3_benchmark_proof.json"
        self.assertTrue(bench_path.exists(), "gen3_benchmark_proof.json missing")
        bench = json.loads(bench_path.read_text(encoding="utf-8"))

        # Verify self-hash
        body = {k: v for k, v in bench.items() if k != "benchmark_sha256"}
        self.assertEqual(canonical_sha256(body), bench["benchmark_sha256"])
        self.assertTrue(bench["benchmark_passed"])

        # Verify real UCI SMS corpus SHA-256 on disk
        corpus_file = PROV_DIR / "uci_sms_spam_collection.tsv"
        self.assertTrue(corpus_file.exists(), "uci_sms_spam_collection.tsv missing")
        self.assertEqual(
            sha256_hex(corpus_file.read_bytes()),
            bench["external_corpus_provenance"]["raw_sha256"],
        )
        self.assertGreaterEqual(bench["external_corpus_provenance"]["total_messages"], 5500)
        self.assertGreaterEqual(bench["external_corpus_provenance"]["spam_count"], 700)
        self.assertGreaterEqual(bench["external_corpus_provenance"]["ham_count"], 4800)

        # Verify comparative mechanism invariants on all 5,572 real messages
        mechs = bench["corpus_mechanism_benchmark"]["mechanisms"]
        self.assertFalse(mechs["unpriced_legacy_inbox"]["spammer_deterred"])
        self.assertTrue(mechs["tax_anyattention_1mm_kernel"]["spammer_deterred"])
        self.assertLess(mechs["tax_anyattention_1mm_kernel"]["spammer_mean_profit_per_msg_usd"], -10.0)
        self.assertGreater(mechs["tax_anyattention_1mm_kernel"]["ham_effective_refund_rate"], 0.95)
        self.assertGreater(bench["corpus_mechanism_benchmark"]["kernel_vs_static_paywall_ham_friction_reduction_x"], 15.0)

        # Verify SQLite WAL hash-chain stress test conservation
        stress = bench["kernel_performance_benchmark"]["sqlite_wal_hashchain_stress"]
        self.assertTrue(stress["audit_ok"])
        self.assertEqual(stress["conservation_delta_micro_usd"], 0)
        self.assertGreaterEqual(stress["signed_receipts_sealed"], 200)

    def test_workspace_guardrail_audit_passes_zero_leaks_and_detects_injected_violations(self) -> None:
        # 1. Verify live workspace has ZERO secret leaks, ZERO PANs, ZERO guardrail violations
        live_report = audit_workspace_guardrails(ROOT)
        self.assertTrue(live_report["passed"], f"Guardrail violations found: {live_report['violations']}")
        self.assertEqual(live_report["violations_count"], 0)
        self.assertGreater(live_report["files_scanned"], 15)

        # Verify sealed artifact matches schema & self-hash
        audit_path = PROOF_DIR / "gen3_guardrail_audit.json"
        self.assertTrue(audit_path.exists(), "gen3_guardrail_audit.json missing")
        sealed = json.loads(audit_path.read_text(encoding="utf-8"))
        self.assertTrue(sealed["passed"])
        sealed_body = {k: v for k, v in sealed.items() if k != "audit_sha256"}
        self.assertEqual(canonical_sha256(sealed_body), sealed["audit_sha256"])

        # 2. Prove the scanner is NOT a no-op: inject synthetic violations into an isolated tmpdir!
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # Construct synthetic secret & forbidden patterns dynamically so this test file itself stays clean
            fake_key = "sk-ant-" + ("A1b2C3d4E5f6G7h8I9j0K1l2")
            fake_pan = "4111" + "1111" + "1111" + "1111"  # Luhn-valid test PAN
            fake_host = "206." + "189." + "67.53"
            (tmp / "bad_code.py").write_text(
                f'KEY = "{fake_key}"\nCARD = "{fake_pan}"\nHOST = "{fake_host}"\nimport smtplib\n',
                encoding="utf-8",
            )
            bad_report = audit_workspace_guardrails(tmp)
            self.assertFalse(bad_report["passed"])
            rules_triggered = {v["rule"] for v in bad_report["violations"]}
            self.assertIn("anthropic_api_key", rules_triggered)
            self.assertIn("luhn_valid_pan_detected", rules_triggered)
            self.assertIn("forbidden_legacy_host_206_189_67_53", rules_triggered)
            self.assertIn("cold_spam_smtp_forbidden", rules_triggered)


if __name__ == "__main__":
    unittest.main()
