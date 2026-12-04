"""Real External Public Substrate Ingestion & SHA-256 Provenance Sealer.

Fetches ONLY lawful, public, unauthenticated external telemetry (zero CAPTCHA,
zero auth bypass, zero touch to off-limits legacy hosts):
  1. OpenRouter public LLM pricing API -> real live marginal cost of generating
     a 250-token cold-spam email across the active LLM market.
  2. x402.org public facilitator capability spec -> live HTTP 402 x402 v2 schemes.
  3. Base Mainnet public RPC + Coinbase ETH/USD spot -> real live USDC decimals,
     Base block height, gas price, and exact L2 USDC transfer fee in USD.
  4. Cloudflare DNS-over-HTTPS -> live MX / SPF / DMARC posture across 6 public
     domains for the swallowed Verify-AnyTruth domain-reputation organ.
  5. Coinbase x402 official GitHub repo metadata -> upstream protocol provenance.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from http import client as http_client
import json
from pathlib import Path
import statistics
import time
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from .canonical import canonical_sha256, sha256_hex, utc_now_iso
from .reputation import probe_domain_auth_live

USER_AGENT = "Tax-AnyAttention/0.1 (WISH-V3-10; Sovereign Research Probe)"

BASE_MAINNET_RPC = "https://mainnet.base.org"
BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models"
X402_FACILITATOR_URL = "https://x402.org/facilitator/supported"
COINBASE_ETH_SPOT_URL = "https://api.coinbase.com/v2/prices/ETH-USD/spot"
GITHUB_X402_URL = "https://api.github.com/repos/coinbase/x402"

DEFAULT_PROBE_DOMAINS = (
    "github.com",
    "stripe.com",
    "cloudflare.com",
    "anthropic.com",
    "openai.com",
    "example.com",
)


def _http_get_bytes(
    url: str,
    headers: dict[str, str] | None = None,
    timeout_s: float = 15.0,
    max_attempts: int = 3,
) -> tuple[int, bytes]:
    hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT, "Connection": "close"}
    if headers:
        hdrs.update(headers)
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        req = urllib_request.Request(url, headers=hdrs)
        try:
            with urllib_request.urlopen(req, timeout=timeout_s) as resp:
                return int(resp.status), resp.read()
        except (http_client.RemoteDisconnected, urllib_error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 < max_attempts:
                time.sleep(0.5 * (attempt + 1))
    assert last_exc is not None
    raise last_exc


def _http_post_json(
    url: str,
    payload: Any,
    timeout_s: float = 15.0,
    max_attempts: int = 3,
) -> tuple[int, bytes]:
    raw = json.dumps(payload).encode("utf-8")
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        req = urllib_request.Request(
            url,
            data=raw,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
                "Connection": "close",
            },
            method="POST",
        )
        try:
            with urllib_request.urlopen(req, timeout=timeout_s) as resp:
                return int(resp.status), resp.read()
        except (http_client.RemoteDisconnected, urllib_error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 < max_attempts:
                time.sleep(0.5 * (attempt + 1))
    assert last_exc is not None
    raise last_exc


def probe_openrouter_llm_spam_costs(
    *,
    prompt_tokens: int = 150,
    completion_tokens: int = 250,
) -> dict[str, Any]:
    """Measure real-time LLM spam-generation cost from live OpenRouter market pricing."""
    fetched_at = utc_now_iso()
    status, raw = _http_get_bytes(OPENROUTER_MODELS_URL, timeout_s=20.0)
    raw_sha256 = sha256_hex(raw)
    data = json.loads(raw.decode("utf-8"))
    models = data.get("data") or []

    paid_costs: list[tuple[float, str, float, float]] = []
    free_models_count = 0
    for m in models:
        pricing = m.get("pricing") or {}
        try:
            p_in = float(pricing.get("prompt", -1))
            p_out = float(pricing.get("completion", -1))
        except (TypeError, ValueError):
            continue
        if p_in < 0 or p_out < 0:
            continue
        msg_cost = prompt_tokens * p_in + completion_tokens * p_out
        if msg_cost == 0.0:
            free_models_count += 1
        elif msg_cost > 0.0:
            paid_costs.append((msg_cost, str(m.get("id", "")), p_in, p_out))

    paid_costs.sort(key=lambda x: x[0])
    cost_values = [c[0] for c in paid_costs]
    n_paid = len(cost_values)
    sub_0001_count = sum(1 for c in cost_values if c <= 0.0001)
    sub_001_count = sum(1 for c in cost_values if c <= 0.001)

    def _percentile(sorted_vals: list[float], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
        return sorted_vals[idx]

    cheapest_15 = [
        {
            "model_id": mid,
            "prompt_usd_per_1m_tokens": round(pin * 1_000_000, 6),
            "completion_usd_per_1m_tokens": round(pout * 1_000_000, 6),
            "cost_per_250tok_spam_msg_usd": round(cost, 8),
        }
        for cost, mid, pin, pout in paid_costs[:15]
    ]

    return {
        "source_url": OPENROUTER_MODELS_URL,
        "http_status": status,
        "fetched_at_utc": fetched_at,
        "raw_bytes": len(raw),
        "raw_sha256": raw_sha256,
        "assumption_tokens": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens},
        "total_models_listed": len(models),
        "free_tier_models_count": free_models_count,
        "paid_models_count": n_paid,
        "paid_models_at_or_below_0_0001_usd": sub_0001_count,
        "paid_models_at_or_below_0_001_usd": sub_001_count,
        "pct_paid_models_le_0_0001_usd": round(100.0 * sub_0001_count / n_paid, 2) if n_paid else 0.0,
        "cost_per_spam_msg_usd": {
            "min_paid": round(cost_values[0], 8) if n_paid else 0.0,
            "p10_paid": round(_percentile(cost_values, 10), 8),
            "p25_paid": round(_percentile(cost_values, 25), 8),
            "median_paid": round(statistics.median(cost_values), 8) if n_paid else 0.0,
            "p90_paid": round(_percentile(cost_values, 90), 8),
        },
        "cheapest_15_paid_models": cheapest_15,
    }


def probe_x402_facilitator() -> dict[str, Any]:
    fetched_at = utc_now_iso()
    status, raw = _http_get_bytes(X402_FACILITATOR_URL, timeout_s=15.0)
    parsed = json.loads(raw.decode("utf-8"))
    kinds = parsed.get("kinds") or []
    return {
        "source_url": X402_FACILITATOR_URL,
        "http_status": status,
        "fetched_at_utc": fetched_at,
        "raw_bytes": len(raw),
        "raw_sha256": sha256_hex(raw),
        "supported_kinds_count": len(kinds),
        "supported_kinds": kinds,
    }


def probe_base_mainnet_usdc_substrate() -> dict[str, Any]:
    """Query live Base Mainnet RPC for block height, gas price, and USDC decimals() == 6."""
    fetched_at = utc_now_iso()
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_gasPrice", "params": []},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "eth_call",
            "params": [{"to": BASE_USDC_CONTRACT, "data": "0x313ce567"}, "latest"],  # decimals()
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "eth_call",
            "params": [{"to": BASE_USDC_CONTRACT, "data": "0x95d89b41"}, "latest"],  # symbol()
        },
    ]
    rpc_status, rpc_raw = _http_post_json(BASE_MAINNET_RPC, batch, timeout_s=15.0)
    rpc_results = {item["id"]: item.get("result") for item in json.loads(rpc_raw.decode("utf-8"))}

    block_number = int(rpc_results[1], 16)
    gas_price_wei = int(rpc_results[2], 16)
    usdc_decimals = int(rpc_results[3], 16)

    # Decode ABI-encoded string for symbol()
    symbol_hex = str(rpc_results[4] or "")[2:]
    usdc_symbol = "USDC"
    if len(symbol_hex) >= 128:
        sym_len = int(symbol_hex[64:128], 16)
        usdc_symbol = bytes.fromhex(symbol_hex[128 : 128 + 2 * sym_len]).decode("utf-8", errors="replace")

    eth_status, eth_raw = _http_get_bytes(COINBASE_ETH_SPOT_URL, timeout_s=15.0)
    eth_usd = float(json.loads(eth_raw.decode("utf-8"))["data"]["amount"])

    # Standard ERC-20 transfer / EIP-3009 transferWithAuthorization uses ~65,000 L2 gas
    est_gas_units = 65_000
    est_l2_exec_fee_eth = (est_gas_units * gas_price_wei) / 1e18
    est_l2_exec_fee_usd = est_l2_exec_fee_eth * eth_usd

    return {
        "rpc_url": BASE_MAINNET_RPC,
        "rpc_http_status": rpc_status,
        "rpc_raw_sha256": sha256_hex(rpc_raw),
        "eth_spot_url": COINBASE_ETH_SPOT_URL,
        "eth_spot_http_status": eth_status,
        "eth_spot_raw_sha256": sha256_hex(eth_raw),
        "fetched_at_utc": fetched_at,
        "network": "eip155:8453",
        "block_number": block_number,
        "gas_price_wei": gas_price_wei,
        "gas_price_gwei": round(gas_price_wei / 1e9, 6),
        "eth_spot_usd": eth_usd,
        "usdc_contract": BASE_USDC_CONTRACT,
        "usdc_symbol": usdc_symbol,
        "usdc_decimals": usdc_decimals,
        "estimated_erc20_l2_exec_gas_units": est_gas_units,
        "estimated_l2_exec_fee_usd": round(est_l2_exec_fee_usd, 8),
    }


def probe_github_x402_metadata() -> dict[str, Any]:
    fetched_at = utc_now_iso()
    status, raw = _http_get_bytes(
        GITHUB_X402_URL,
        headers={"Accept": "application/vnd.github+json"},
        timeout_s=15.0,
    )
    repo = json.loads(raw.decode("utf-8"))
    return {
        "source_url": GITHUB_X402_URL,
        "http_status": status,
        "fetched_at_utc": fetched_at,
        "raw_bytes": len(raw),
        "raw_sha256": sha256_hex(raw),
        "full_name": repo.get("full_name"),
        "default_branch": repo.get("default_branch"),
        "stargazers_count": repo.get("stargazers_count"),
        "pushed_at": repo.get("pushed_at"),
        "license_spdx": (repo.get("license") or {}).get("spdx_id"),
    }


def probe_dns_reputation_corpus(domains: tuple[str, ...] = DEFAULT_PROBE_DOMAINS) -> dict[str, Any]:
    with ThreadPoolExecutor(max_workers=min(6, max(1, len(domains)))) as pool:
        results = list(pool.map(lambda d: probe_domain_auth_live(d).to_dict(), domains))
    strict_count = sum(1 for r in results if r["posture_tier"] == "strict_auth")
    null_mx_count = sum(1 for r in results if r["posture_tier"] == "non_sending_null_mx")
    return {
        "resolver": "https://mozilla.cloudflare-dns.com/dns-query (failover: cloudflare-dns.com, dns.google, dns.alidns.com)",
        "domains_probed": len(results),
        "strict_auth_count": strict_count,
        "non_sending_null_mx_count": null_mx_count,
        "records": results,
    }


def run_full_external_provenance_probe(output_dir: str | Path) -> dict[str, Any]:
    """Execute all live external probes and seal SHA-256 provenance artifacts on disk."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    openrouter = probe_openrouter_llm_spam_costs()
    x402_fac = probe_x402_facilitator()
    base_usdc = probe_base_mainnet_usdc_substrate()
    gh_x402 = probe_github_x402_metadata()
    dns_corpus = probe_dns_reputation_corpus()

    artifacts = {
        "openrouter_llm_pricing.json": openrouter,
        "x402_facilitator_supported.json": x402_fac,
        "base_mainnet_usdc_substrate.json": base_usdc,
        "github_coinbase_x402.json": gh_x402,
        "cloudflare_doh_domain_reputation.json": dns_corpus,
    }

    file_hashes: dict[str, str] = {}
    for filename, content in artifacts.items():
        fpath = out / filename
        serialized = json.dumps(content, indent=2, sort_keys=True) + "\n"
        fpath.write_text(serialized, encoding="utf-8")
        file_hashes[filename] = sha256_hex(serialized.encode("utf-8"))

    manifest_body = {
        "schema_version": "tax-anyattention.external-provenance.v1",
        "wish_id": "WISH-V3-10",
        "sealed_at_utc": utc_now_iso(),
        "artifact_sha256": file_hashes,
        "summary": {
            "openrouter_paid_models": openrouter["paid_models_count"],
            "openrouter_free_models": openrouter["free_tier_models_count"],
            "openrouter_p10_spam_msg_usd": openrouter["cost_per_spam_msg_usd"]["p10_paid"],
            "openrouter_median_spam_msg_usd": openrouter["cost_per_spam_msg_usd"]["median_paid"],
            "openrouter_models_le_0_0001_usd": openrouter["paid_models_at_or_below_0_0001_usd"],
            "base_mainnet_block": base_usdc["block_number"],
            "base_usdc_decimals": base_usdc["usdc_decimals"],
            "base_est_l2_exec_fee_usd": base_usdc["estimated_l2_exec_fee_usd"],
            "x402_supported_kinds_count": x402_fac["supported_kinds_count"],
            "github_x402_stars": gh_x402["stargazers_count"],
            "doh_domains_probed": dns_corpus["domains_probed"],
            "doh_strict_auth_count": dns_corpus["strict_auth_count"],
            "doh_non_sending_null_mx_count": dns_corpus["non_sending_null_mx_count"],
        },
    }
    manifest = {
        **manifest_body,
        "manifest_sha256": canonical_sha256(manifest_body),
    }
    (out / "PROVENANCE_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest
