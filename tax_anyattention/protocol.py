"""Machine-Readable Production Protocol Interfaces (OpenAPI 3.1, x402 Discovery, MCP JSON-RPC 2.0)
and Deterministic Zero-Secret / Lawful-Guardrail Compliance Auditor.

Zero third-party dependencies. Exposes only the single 1mm Diamond Kernel surface.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Mapping

from .canonical import canonical_sha256, utc_now_iso
from .congestion import CongestionPolicy, compute_dynamic_postage, micro_usd_to_usd
from .game_theory import (
    GenuineSenderProfile,
    SpammerProfile,
    analyze_separating_equilibrium,
    optimal_spammer_stopping_analysis,
)
from .gate import AttentionGate
from .hashcash import HASHCASH_VERSION
from .reputation import evaluate_sender_reputation, validate_and_normalize_sender_id

PROTOCOL_VERSION = "0.3.0"
MCP_PROTOCOL_VERSION = "2025-03-26"


def build_x402_discovery_document(gate: AttentionGate) -> dict[str, Any]:
    """Build `/.well-known/x402.json` machine-readable HTTP 402 discovery manifest."""
    recipients: list[dict[str, Any]] = []
    for rid, pol in sorted(gate.registered_policies.items()):
        att = gate.ledger.get_recipient_attestation(rid)
        recipients.append(
            {
                "recipient_id": rid,
                "base_usd": pol.base_usd,
                "congestion_lambda": pol.congestion_lambda,
                "max_postage_usd": pol.max_postage_usd,
                "idle_capacity_buffer": pol.idle_capacity_buffer,
                "spam_pressure_window_seconds": pol.spam_pressure_window_seconds,
                "sla_auto_refund_seconds": pol.sla_auto_refund_seconds,
                "hashcash_base_bits": pol.hashcash_base_bits,
                "x402_network": pol.x402_network,
                "x402_asset": pol.x402_asset,
                "pay_to_evm_address": pol.pay_to_evm_address,
                "creem_product_id": pol.creem_product_id,
                "active_queue_depth": att["active_queue_depth"],
                "historical_valuable_refund_rate": att["historical_valuable_refund_rate"],
            }
        )

    doc = {
        "schema_version": "tax-anyattention.x402-discovery.v1",
        "x402Version": 2,
        "wish_id": "WISH-V3-10",
        "codename": "Tax-AnyAttention",
        "protocol_version": PROTOCOL_VERSION,
        "gate_key_id": gate.gate_keypair.key_id,
        "gate_public_key_hex": gate.gate_keypair.public_key_hex,
        "pricing_formula": "fee_usd(q) = min(max_postage_usd, ceil_micro(base_usd * exp(lambda * max(0, q_load - idle_capacity_buffer)) * reputation_multiplier))",
        "hashcash_version": HASHCASH_VERSION,
        "supported_rails": ["x402_base_usdc", "creem_pass", "reusable_credit"],
        "x402_schemes": ["exact", "upto"],
        "settlement_semantics": {
            "valuable_verdict": "100pct_refund_or_reusable_credit",
            "noise_spam_verdict": "100pct_forfeit_to_recipient_treasury_plus_2x_strike",
            "unread_sla_timeout": "100pct_automatic_sla_refund",
            "custody_model": "non_custodial_mor_or_direct_x402",
        },
        "endpoints": {
            "gate": "POST /v3/attention/gate",
            "quote_preview": "GET /v3/attention/quote",
            "adjudicate": "POST /v3/attention/adjudicate",
            "sla_sweep": "POST /v3/attention/sla-sweep",
            "verify_receipt": "POST /v3/attention/verify-receipt",
            "ledger_audit": "GET /v3/attention/ledger/audit",
            "mcp_jsonrpc": "POST /mcp",
            "openapi": "GET /openapi.json",
            "health": "GET /health",
        },
        "registered_recipients": recipients,
    }
    doc["discovery_sha256"] = canonical_sha256(doc)
    return doc


def build_openapi_spec(gate: AttentionGate) -> dict[str, Any]:
    """Build deterministic OpenAPI 3.1.0 contract for the Emperor Shell Attention Gate."""
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Tax-AnyAttention (WISH-V3-10) Sovereign HTTP 402 Attention Gate",
            "version": PROTOCOL_VERSION,
            "description": (
                "Cryptographic Refundable Attention-Postage & Exponential Congestion-Pricing Gate "
                "(Torsion-Safe RFC 8032 Ed25519 + hc2 SHA-256 Hashcash + Base USDC x402 exact/upto "
                "& Creem MoR Pass + Asymmetric Refund/Forfeit Hash-Chained Ledger)."
            ),
        },
        "x-gate-public-key-hex": gate.gate_keypair.public_key_hex,
        "paths": {
            "/v3/attention/gate": {
                "post": {
                    "operationId": "evaluateAttentionGate",
                    "summary": "Emperor Shell: price, challenge (HTTP 402), or admit an inbound interruption",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["recipient_policy", "sender_payload"],
                                    "properties": {
                                        "recipient_policy": {"type": "object"},
                                        "sender_payload": {"type": "object"},
                                        "postage_receipt_proof": {"type": ["object", "null"]},
                                        "hashcash_stamp": {"type": ["object", "null"]},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Admitted (ADMITTED_PENDING_TRIAGE or ADMITTED_ALLOWLIST) with SHA-256 receipt"},
                        "402": {"description": "Payment Required with Ed25519-signed PostageQuote and PAYMENT-REQUIRED header"},
                        "403": {"description": "Policy tampered or sender key mismatch"},
                        "409": {"description": "Payment proof or quote replay detected"},
                    },
                }
            },
            "/v3/attention/quote": {
                "get": {
                    "operationId": "previewDynamicQuote",
                    "summary": "Read-only live dynamic congestion price and recipient honesty attestation",
                    "parameters": [
                        {"name": "recipient_id", "in": "query", "required": True, "schema": {"type": "string"}},
                        {"name": "sender_id", "in": "query", "required": False, "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {"description": "Live dynamic postage quote preview"},
                        "404": {"description": "Recipient policy not registered"},
                    },
                }
            },
            "/v3/attention/adjudicate": {
                "post": {
                    "operationId": "adjudicatePostage",
                    "summary": "Ed25519-authenticated 1-click recipient verdict (VALUABLE -> Refund/Credit, NOISE_SPAM -> Forfeit)",
                    "responses": {
                        "200": {"description": "Settled with verifiable SHA-256 + Ed25519 settlement receipt"},
                        "403": {"description": "Invalid recipient signature or timestamp window"},
                        "409": {"description": "Already settled or invalid state transition"},
                    },
                }
            },
            "/v3/attention/sla-sweep": {
                "post": {
                    "operationId": "sweepExpiredSla",
                    "summary": "Auto-refund unread messages past recipient SLA deadline",
                    "responses": {"200": {"description": "SLA auto-refund sweep results"}},
                }
            },
            "/v3/attention/verify-receipt": {
                "post": {
                    "operationId": "verifyReceipt",
                    "summary": "Verify SHA-256 hash and RFC 8032 Ed25519 signature of any receipt",
                    "responses": {
                        "200": {"description": "Cryptographically valid receipt"},
                        "422": {"description": "Tampered or invalid receipt"},
                    },
                }
            },
            "/v3/attention/ledger/audit": {
                "get": {
                    "operationId": "auditLedgerIntegrity",
                    "summary": "Replay entire SHA-256 hash chain, Ed25519 signatures, and double-entry conservation law",
                    "responses": {"200": {"description": "Full ledger integrity audit report"}},
                }
            },
            "/.well-known/x402.json": {
                "get": {
                    "operationId": "getX402Discovery",
                    "summary": "Machine-readable x402 v2 payment-gate capability discovery",
                    "responses": {"200": {"description": "x402 discovery manifest"}},
                }
            },
            "/mcp": {
                "post": {
                    "operationId": "mcpJsonRpc",
                    "summary": "Model Context Protocol JSON-RPC 2.0 tool endpoint for autonomous agents",
                    "responses": {"200": {"description": "JSON-RPC 2.0 response"}},
                }
            },
            "/health": {
                "get": {
                    "operationId": "healthCheck",
                    "summary": "Liveness, gate public key, and ledger chain tip",
                    "responses": {"200": {"description": "Healthy"}},
                }
            },
        },
    }


def preview_registered_quote(
    gate: AttentionGate,
    *,
    recipient_id: str,
    sender_id: str | None = None,
    now_unix: int,
) -> tuple[int, dict[str, Any]]:
    """Compute a read-only live congestion quote preview for a registered recipient."""
    policy = gate.registered_policies.get(recipient_id)
    if policy is None:
        return 404, {"error": f"recipient_not_registered: {recipient_id}"}

    norm_sender = "anonymous@preview.invalid"
    if sender_id:
        try:
            norm_sender = validate_and_normalize_sender_id(sender_id)
        except ValueError as exc:
            return 400, {"error": f"invalid_sender_id: {exc}"}

    gate.ledger.sweep_expired_sla(recipient_id=recipient_id, now_unix=now_unix)
    q_depth = gate.ledger.active_queue_depth(recipient_id)
    spam_pressure = gate.ledger.recent_forfeit_count(recipient_id, policy.spam_pressure_window_seconds, now_unix)
    effective_load = q_depth + spam_pressure
    strikes = gate.ledger.get_effective_forfeit_strikes(recipient_id, norm_sender) if sender_id else 0
    acct = gate.ledger.get_sender_account(recipient_id, norm_sender) if sender_id else {"valuable_count": 0, "credit_balance_micro_usd": 0}
    rep = evaluate_sender_reputation(
        policy=policy,
        sender_id=norm_sender,
        forfeit_strikes=strikes,
        valuable_history=acct["valuable_count"],
    )
    comp = compute_dynamic_postage(policy, effective_load, rep.reputation_multiplier)
    return 200, {
        "recipient_id": recipient_id,
        "sender_id": norm_sender if sender_id else None,
        "active_queue_depth": q_depth,
        "spam_pressure_in_window": spam_pressure,
        "effective_queue_load": effective_load,
        "dynamic_postage_usd": comp.postage_usd,
        "dynamic_postage_micro_usd": comp.postage_micro_usd,
        "required_hashcash_bits": comp.required_hashcash_bits,
        "reputation_multiplier": rep.reputation_multiplier,
        "reputation_reason": rep.reason,
        "sender_credit_balance_usd": micro_usd_to_usd(acct["credit_balance_micro_usd"]),
        "recipient_attestation": gate.ledger.get_recipient_attestation(recipient_id),
    }


_MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "attention_quote",
        "description": "Preview live dynamic exponential attention-postage price and recipient refund-rate attestation.",
        "inputSchema": {
            "type": "object",
            "required": ["recipient_id"],
            "properties": {
                "recipient_id": {"type": "string"},
                "sender_id": {"type": "string"},
            },
        },
    },
    {
        "name": "attention_gate",
        "description": "Invoke POST /v3/attention/gate to obtain an Ed25519-signed HTTP 402 quote or submit a signed postage proof.",
        "inputSchema": {
            "type": "object",
            "required": ["recipient_policy", "sender_payload"],
            "properties": {
                "recipient_policy": {"type": "object"},
                "sender_payload": {"type": "object"},
                "postage_receipt_proof": {"type": ["object", "null"]},
                "hashcash_stamp": {"type": ["object", "null"]},
            },
        },
    },
    {
        "name": "attention_verify_receipt",
        "description": "Verify the canonical SHA-256 digest and RFC 8032 Ed25519 signature of a Tax-AnyAttention receipt.",
        "inputSchema": {
            "type": "object",
            "required": ["receipt"],
            "properties": {"receipt": {"type": "object"}},
        },
    },
    {
        "name": "attention_equilibrium_check",
        "description": "Compute closed-form separating equilibrium and omniscient adaptive-stopping spammer deterrence k*.",
        "inputSchema": {
            "type": "object",
            "required": ["base_usd", "congestion_lambda", "spam_conversion_rate", "spam_payout_usd"],
            "properties": {
                "base_usd": {"type": "number"},
                "congestion_lambda": {"type": "number"},
                "spam_conversion_rate": {"type": "number"},
                "spam_payout_usd": {"type": "number"},
                "llm_cost_usd": {"type": "number", "default": 0.0001},
                "false_valuable_click_rate": {"type": "number", "default": 0.02},
                "burst_size": {"type": "integer", "default": 10},
            },
        },
    },
]


def handle_mcp_jsonrpc(
    gate: AttentionGate,
    payload: Mapping[str, Any],
    *,
    now_unix: int,
) -> dict[str, Any]:
    """Process an MCP JSON-RPC 2.0 request cleanly with zero third-party dependencies."""
    req_id = payload.get("id")
    if payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
        }

    method = payload["method"]
    params = payload.get("params") or {}
    if not isinstance(params, Mapping):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "params must be an object"},
        }

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "tax-anyattention", "version": PROTOCOL_VERSION},
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": _MCP_TOOLS},
        }

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(arguments, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "tools/call requires string name and object arguments"},
            }

        is_error = False
        result_obj: dict[str, Any]
        if tool_name == "attention_quote":
            rid = str(arguments.get("recipient_id", ""))
            sid = arguments.get("sender_id")
            status, result_obj = preview_registered_quote(
                gate,
                recipient_id=rid,
                sender_id=str(sid) if sid is not None else None,
                now_unix=now_unix,
            )
            is_error = status >= 400
        elif tool_name == "attention_gate":
            resp = gate.evaluate_gate(
                recipient_policy=arguments.get("recipient_policy", {}),
                sender_payload=arguments.get("sender_payload", {}),
                postage_receipt_proof=arguments.get("postage_receipt_proof"),
                hashcash_stamp=arguments.get("hashcash_stamp"),
                now_unix=now_unix,
            )
            result_obj = {"http_status": resp.http_status, **resp.body}
            is_error = resp.http_status >= 400 and resp.http_status != 402
        elif tool_name == "attention_verify_receipt":
            resp = gate.verify_receipt(arguments.get("receipt", {}))
            result_obj = resp.body
            is_error = not bool(resp.body.get("valid"))
        elif tool_name == "attention_equilibrium_check":
            try:
                pol = CongestionPolicy(
                    recipient_id="mcp-sim@sovereign.example",
                    base_usd=float(arguments["base_usd"]),
                    congestion_lambda=float(arguments["congestion_lambda"]),
                )
                spam = SpammerProfile(
                    name="mcp_adversary",
                    llm_generation_cost_usd=float(arguments.get("llm_cost_usd", 0.0001)),
                    conversion_rate=float(arguments["spam_conversion_rate"]),
                    payout_per_conversion_usd=float(arguments["spam_payout_usd"]),
                    false_valuable_click_rate=float(arguments.get("false_valuable_click_rate", 0.02)),
                    burst_size=int(arguments.get("burst_size", 10)),
                )
                eq = analyze_separating_equilibrium(pol, spam, GenuineSenderProfile())
                opt = optimal_spammer_stopping_analysis(pol, spam)
                result_obj = {"equilibrium": eq.to_dict(), "optimal_stopping": opt}
            except (KeyError, TypeError, ValueError) as exc:
                result_obj = {"error": str(exc)}
                is_error = True
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result_obj, sort_keys=True)}],
                "structuredContent": result_obj,
                "isError": is_error,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


# --- Zero-Secret-Leak & Lawful-Guardrail Compliance Scanner ---
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_or_stripe_live_key", re.compile(r"\bsk-(?:live|proj)-[A-Za-z0-9_-]{20,}\b")),
    ("mor_creem_live_key", re.compile(r"\b" + "creem_" + r"live_[A-Za-z0-9_-]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{25,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private_key_pem_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
)

_CODE_GUARDRAIL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("forbidden_legacy_host_206_189_67_53", re.compile(r"206\.189\.67\.53")),
    ("captcha_solver_forbidden", re.compile(r"\b(?:2captcha|anticaptcha|capsolver|turnstile_bypass|cf_clearance)\b", re.IGNORECASE)),
    ("cold_spam_smtp_forbidden", re.compile(r"\bimport\s+smtplib\b|\bfrom\s+smtplib\b|\bimport\s+imaplib\b")),
    ("banned_payment_platform", re.compile(r"\b(?:lemon\s*squeezy|gumroad|polar\.sh)\b", re.IGNORECASE)),
)

_PAN_CANDIDATE_RE = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")


def _luhn_valid(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def audit_workspace_guardrails(workspace_dir: str | Path) -> dict[str, Any]:
    """Deterministically scan the entire expedition workspace for secret leaks, PANs, and guardrail violations."""
    root = Path(workspace_dir).resolve()
    violations: list[dict[str, Any]] = []
    files_scanned = 0
    code_files_scanned = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if "__pycache__" in rel or path.suffix in {".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".pyc"}:
            continue
        if path.suffix not in {".py", ".json", ".md", ".toml", ".txt", ".yml", ".yaml"}:
            continue

        files_scanned += 1
        text = path.read_text(encoding="utf-8", errors="replace")

        # 1. Secret leak scan across ALL text files (skip the scanner's own regex definitions line-by-line)
        is_scanner_self = rel == "tax_anyattention/protocol.py"
        for label, pat in _SECRET_PATTERNS:
            if is_scanner_self:
                continue
            if pat.search(text):
                violations.append({"file": rel, "rule": label, "severity": "CRITICAL"})

        # 2. Luhn-validated credit card PAN scan across ALL text files
        if not is_scanner_self:
            for match in _PAN_CANDIDATE_RE.finditer(text):
                candidate = match.group(0)
                if _luhn_valid(candidate):
                    # Ensure it's not part of a 64-hex SHA-256 hash or JSON numeric timestamp/float
                    start = max(0, match.start() - 1)
                    end = min(len(text), match.end() + 1)
                    ctx = text[start:end]
                    if not re.search(r"[a-fA-F0-9]{" + str(len(candidate) + 1) + r"}", ctx):
                        violations.append({"file": rel, "rule": "luhn_valid_pan_detected", "severity": "CRITICAL"})

        # 3. Executable code guardrail scan (.py files only — docs like WAR_ORDER.md mention forbidden items as rules)
        if path.suffix == ".py" and not is_scanner_self and not rel.startswith("tests/"):
            code_files_scanned += 1
            for label, pat in _CODE_GUARDRAIL_PATTERNS:
                if pat.search(text):
                    violations.append({"file": rel, "rule": label, "severity": "CRITICAL"})

    report_body = {
        "schema_version": "tax-anyattention.guardrail-audit.v1",
        "wish_id": "WISH-V3-10",
        "audited_at_utc": utc_now_iso(),
        "workspace_dir": str(root),
        "files_scanned": files_scanned,
        "executable_code_files_scanned": code_files_scanned,
        "violations_count": len(violations),
        "violations": violations,
        "passed": len(violations) == 0,
    }
    return {
        **report_body,
        "audit_sha256": canonical_sha256(report_body),
    }
