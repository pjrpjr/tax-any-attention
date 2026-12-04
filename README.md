# WISH-V3-10: `Tax-AnyAttention`

**Cryptographic Refundable Attention-Postage & Dynamic Exponential Congestion-Pricing HTTP 402 Gate**  
*(Zero-dependency Python 3.11+ Sovereign 1mm Diamond Kernel)*

## The Civilization Constant Attacked
Asymmetric zero-cost attention destruction: as verified live against OpenRouter's public model catalog (`2026-12-04`), **72 paid LLMs** (plus 15 free models) already generate a 250-token cold-spam message for **`<= $0.0001`** (p10 = `$0.000065/msg`), allowing spammers and noisy AI bots to impose massive cognitive damage at near-zero marginal cost.

## The 1mm Diamond Kernel Invariant
1. **Exponential Congestion-Pricing & Capacity-Metering Curve** (`tax_anyattention/congestion.py`):
   $$\text{fee}(q) = \min\!\left(P_{\max},\; \left\lceil p_0 \cdot e^{\lambda \cdot \max(0,\, q - B_{\text{idle}})} \cdot m_{\text{rep}} \right\rceil_{\mu\text{USD}}\right)$$
   Computed in exact 50-digit `Decimal` arithmetic and quantized upward to integer `micro_usd` (`1 USD = 1,000,000 micro_usd == Base USDC 6-decimal atomic unit`).
2. **Dual Cryptographic Admission Barrier** (`hashcash.py` + `proofs.py`):
   - Dynamic SHA-256 Hashcash Proof-of-Work (`bits = base_bits + floor(alpha * q_eff)`) bound to exact `(recipient_id, sender_id, payload_sha256, timestamp_unix)`.
   - HTTP 402 Ed25519-signed quotes (`PAYMENT-REQUIRED` / `X-PAYMENT-REQUIRED` v2 headers) accepting `x402_base_usdc` (Base USDC facilitator attestation + `X-PAYMENT` header), `creem_pass` (Creem Merchant-of-Record HMAC-SHA256 pass), or `reusable_credit` (sender-signed reuse of prior `VALUABLE` refunds).
3. **Asymmetric Refund/Forfeit Hash-Chained Ledger** (`ledger.py`):
   - Ed25519-authenticated 1-click adjudication: `VALUABLE` triggers 100% refund/reusable credit; `NOISE_SPAM` forfeits 100% to recipient treasury and doubles repeat strike multiplier (`2^strikes`); unread messages past SLA deadline trigger `AUTO_REFUND_SLA` (anti-griefing guarantee).
   - Enforces exact double-entry conservation (`total_staked == pending + refunded + credited + forfeited + sla_refunded`) and SHA-256 + pure-Python RFC 8032 Ed25519 receipts verifiable completely offline.
4. **Bayesian Separating Equilibrium & Monte Carlo Proof** (`game_theory.py`):
   - Proves $\mathbb{E}[\Pi_{\text{spammer}}] < 0$ (worst-case 99% upper CI = `-$7.08/msg` across 130,000 simulated spam messages, including `$0.0001` and `$0.0000` LLM cost limits) while genuine high-signal senders retain **`97.39%`–`97.58%` effective refund rate** (`20.39x` lower friction than static paywalls).

## Emperor Shell & Production Protocol Endpoints
```
POST /v3/attention/gate          {recipient_policy, sender_payload, postage_receipt_proof}
                                 -> HTTP 402 (signed quote + PAYMENT-REQUIRED)
                                 -> HTTP 200 {dynamic_postage_usd, admission_verdict, admission_receipt_hash, ...}
GET  /v3/attention/quote         Read-only live congestion price & recipient refund-rate attestation preview
POST /v3/attention/adjudicate    {Ed25519-signed VALUABLE | NOISE_SPAM command}
                                 -> {admission_verdict, refund_or_forfeit_settlement_hash, settlement_receipt}
POST /v3/attention/sla-sweep     Auto-refund expired unread messages
POST /v3/attention/verify-receipt Offline-equivalent SHA-256 + Ed25519 receipt verification
GET  /v3/attention/ledger/audit  Full hash-chain + double-entry conservation audit
GET  /.well-known/x402.json      Machine-readable x402 v2 payment-gate discovery manifest
GET  /openapi.json               OpenAPI 3.1.0 machine-readable API contract
POST /mcp                        Zero-dependency MCP JSON-RPC 2.0 agent tool endpoint
GET  /health                     Liveness, gate public key & chain tip
```

## Quickstart & Verification

### Python API

```python
from tax_anyattention import CongestionPolicy, compute_dynamic_postage

policy = CongestionPolicy(recipient_id="alice@example.com")
quote = compute_dynamic_postage(policy=policy, queue_depth=5)
print(quote.postage_usd, quote.postage_micro_usd, quote.required_hashcash_bits)
```

### CLI & Tests

```bash
# 1. Run full automated test suite (55 tests, zero third-party deps)
python3 -W error::ResourceWarning -m unittest discover -s tests -v

# 1b. Independently verify the sealed E2E receipt chain offline (zero package imports)
python3 verify_receipt_standalone.py proof_artifacts/gen1_e2e_receipts.json

# 2. Refresh live external public data provenance (OpenRouter, Base Mainnet RPC, x402, Multi-DoH, GitHub)
python3 -m tax_anyattention.cli probe --out-dir data/external_provenance

# 3. Run real external UCI SMS Spam (5,574 messages) + live kernel latency/throughput benchmark
python3 -m tax_anyattention.cli benchmark

# 4. Run zero-secret-leak & lawful-guardrail workspace compliance audit
python3 -m tax_anyattention.cli audit-guardrails

# 5. Run 5-regime Monte Carlo & analytical proof calibrated on live market costs
python3 -m tax_anyattention.cli simulate --episodes 2000 --live-llm-cost 0.000065 --live-l2-gas 0.00060214

# 6. Run live HTTP 402 end-to-end receipt proof & offline audit
python3 -m tax_anyattention.cli e2e-proof

# 7. Start live HTTP 402 + OpenAPI + x402 Discovery + MCP server
python3 -m tax_anyattention.cli serve --host 127.0.0.1 --port 8402
```

## License

[MIT](LICENSE)
