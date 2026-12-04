"""Verification tests for sealed real-world external public data provenance & Gen-1 proof bundles."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from tax_anyattention.canonical import canonical_sha256, sha256_hex
from tax_anyattention.ledger import verify_receipt_offline

ROOT = Path(__file__).resolve().parent.parent
PROV_DIR = ROOT / "data" / "external_provenance"
PROOF_DIR = ROOT / "proof_artifacts"


class TestExternalProvenanceAndGen1Proofs(unittest.TestCase):
    def test_external_provenance_manifest_and_all_sha256_digests_verified(self) -> None:
        manifest_path = PROV_DIR / "PROVENANCE_MANIFEST.json"
        self.assertTrue(manifest_path.exists(), "PROVENANCE_MANIFEST.json missing")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        # Verify manifest self-hash
        expected_hash = manifest["manifest_sha256"]
        body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
        self.assertEqual(canonical_sha256(body), expected_hash)

        # Verify every sealed external artifact byte-for-byte SHA-256
        artifact_hashes = manifest["artifact_sha256"]
        self.assertGreaterEqual(len(artifact_hashes), 5)
        for filename, expected_sha in artifact_hashes.items():
            fpath = PROV_DIR / filename
            self.assertTrue(fpath.exists(), f"Missing provenance file: {filename}")
            actual_sha = sha256_hex(fpath.read_bytes())
            self.assertEqual(actual_sha, expected_sha, f"SHA-256 mismatch for {filename}")

        # Validate live empirical facts from each substrate
        openrouter = json.loads((PROV_DIR / "openrouter_llm_pricing.json").read_text(encoding="utf-8"))
        self.assertEqual(openrouter["http_status"], 200)
        self.assertGreater(openrouter["paid_models_count"], 100)
        self.assertGreater(openrouter["paid_models_at_or_below_0_0001_usd"], 10)
        self.assertLessEqual(openrouter["cost_per_spam_msg_usd"]["p10_paid"], 0.0001)

        base_usdc = json.loads((PROV_DIR / "base_mainnet_usdc_substrate.json").read_text(encoding="utf-8"))
        self.assertEqual(base_usdc["rpc_http_status"], 200)
        self.assertEqual(base_usdc["usdc_decimals"], 6)
        self.assertEqual(base_usdc["usdc_symbol"], "USDC")
        self.assertGreater(base_usdc["block_number"], 1_000_000)
        self.assertLess(base_usdc["estimated_l2_exec_fee_usd"], 0.05)

        x402_fac = json.loads((PROV_DIR / "x402_facilitator_supported.json").read_text(encoding="utf-8"))
        self.assertEqual(x402_fac["http_status"], 200)
        self.assertGreater(x402_fac["supported_kinds_count"], 0)

        doh = json.loads((PROV_DIR / "cloudflare_doh_domain_reputation.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(doh["domains_probed"], 5)
        self.assertGreaterEqual(doh["strict_auth_count"], 4)
        by_domain = {r["domain"]: r for r in doh["records"]}
        if "example.com" in by_domain:
            self.assertEqual(by_domain["example.com"]["posture_tier"], "non_sending_null_mx")
            self.assertTrue(by_domain["example.com"]["is_null_mx"])

    def test_gen1_monte_carlo_and_e2e_receipt_bundles_verified(self) -> None:
        mc_path = PROOF_DIR / "gen1_monte_carlo_proof.json"
        self.assertTrue(mc_path.exists(), "gen1_monte_carlo_proof.json missing")
        mc = json.loads(mc_path.read_text(encoding="utf-8"))
        self.assertTrue(mc["all_regimes_proved"])
        self.assertLess(mc["worst_case_spammer_ci99_upper_usd"], 0.0)
        self.assertGreater(mc["min_genuine_effective_refund_rate"], 0.95)
        self.assertGreaterEqual(mc["total_spam_messages_simulated"], 50_000)

        e2e_path = PROOF_DIR / "gen1_e2e_receipts.json"
        self.assertTrue(e2e_path.exists(), "gen1_e2e_receipts.json missing")
        e2e = json.loads(e2e_path.read_text(encoding="utf-8"))
        self.assertTrue(e2e["all_receipts_verified_offline"])
        self.assertTrue(e2e["ledger_audit"]["ok"])
        self.assertEqual(e2e["ledger_audit"]["conservation_delta_micro_usd"], 0)
        pubkey = e2e["gate_public_key_hex"]
        self.assertGreaterEqual(len(e2e["receipt_chain"]), 6)
        for rec in e2e["receipt_chain"]:
            ok, detail = verify_receipt_offline(rec, pubkey)
            self.assertTrue(ok, f"Receipt verification failed: {detail}")

        g2_path = PROOF_DIR / "gen2_redteam_falsification_proof.json"
        self.assertTrue(g2_path.exists(), "gen2_redteam_falsification_proof.json missing")
        g2 = json.loads(g2_path.read_text(encoding="utf-8"))
        g2_body = {k: v for k, v in g2.items() if k != "report_sha256"}
        self.assertEqual(canonical_sha256(g2_body), g2["report_sha256"])
        self.assertFalse(g2["sybil_drip_without_spam_pressure_window"]["sybil_drip_crushed"])
        self.assertTrue(g2["sybil_drip_with_spam_pressure_window"]["sybil_drip_crushed"])
        self.assertLess(g2["sybil_drip_with_spam_pressure_window"]["ci99_upper_usd"], -10.0)


if __name__ == "__main__":
    unittest.main()
