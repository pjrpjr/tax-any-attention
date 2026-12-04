#!/usr/bin/env python3
"""Standalone Zero-Dependency Offline Receipt & Hash-Chain Verifier for WISH-V3-10 (Tax-AnyAttention).

Requires ONLY Python 3.11+ standard library (zero imports from `tax_anyattention`!).
Independently verifies:
  1. Single emitted SHA-256 + RFC 8032 Ed25519 receipt JSON, OR
  2. Full E2E receipt bundle JSON (`proof_artifacts/gen1_e2e_receipts.json`):
     - `bundle_sha256` canonical digest
     - Contiguous sequence numbers `1..N` and unbroken `prev_hash -> event_hash` SHA-256 chain
     - Strict RFC 8032 Ed25519 signature verification (`S < L`, canonical points) on every receipt
     - Exact double-entry monetary conservation (`total_staked == pending + refunded + credited + forfeited + sla_refunded`)

Usage:
  python3 verify_receipt_standalone.py proof_artifacts/gen1_e2e_receipts.json
  python3 verify_receipt_standalone.py receipt.json --pubkey <64-hex-ed25519-pubkey>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import sys
from typing import Any, Mapping

GENESIS_PREV_HASH = "0" * 64
DOMAIN_LEDGER_RECEIPT = "tax-anyattention:v1:ledger-receipt"

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_NEUTRAL = (0, 1, 1, 0)


def _mod_sqrt_div(u: int, v: int) -> int | None:
    u %= _P
    v %= _P
    if v == 0:
        return None
    v3 = pow(v, 3, _P)
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    check = (v * x * x) % _P
    if check == u:
        return x
    if check == (-u) % _P:
        return (x * _I) % _P
    return None


def _base_point() -> tuple[int, int, int, int]:
    by = (4 * pow(5, _P - 2, _P)) % _P
    bx = _mod_sqrt_div((by * by - 1) % _P, (_D * by * by + 1) % _P)
    assert bx is not None
    if bx & 1:
        bx = (_P - bx) % _P
    return (bx, by, 1, (bx * by) % _P)


_B = _base_point()


def _pt_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _NEUTRAL
    addend = pt
    while s > 0:
        if s & 1:
            acc = _pt_add(acc, addend)
        addend = _pt_add(addend, addend)
        s >>= 1
    return acc


def _decode_pt(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    sign = (raw[31] >> 7) & 1
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    x = _mod_sqrt_div((y * y - 1) % _P, (_D * y * y + 1) % _P)
    if x is None or (x == 0 and sign == 1):
        return None
    if (x & 1) != sign:
        x = (_P - x) % _P
    return (x, y, 1, (x * y) % _P)


def _pts_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % _P == 0) and ((p1[1] * p2[2] - p2[1] * p1[2]) % _P == 0)


def _is_small_order(pt: tuple[int, int, int, int]) -> bool:
    p2 = _pt_add(pt, pt)
    p4 = _pt_add(p2, p2)
    p8 = _pt_add(p4, p4)
    return _pts_eq(p8, _NEUTRAL)


def _ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt = _decode_pt(pub)
    r_pt = _decode_pt(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    if _is_small_order(a_pt) or _is_small_order(r_pt):
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    lhs = _scalar_mult(s, _B)
    rhs = _pt_add(r_pt, _scalar_mult(k, a_pt))
    return _pts_eq(lhs, rhs)


def _canonical_bytes(obj: Any) -> bytes:
    def _chk(v: Any) -> None:
        if isinstance(v, float) and not math.isfinite(v):
            raise ValueError("Non-finite float")
        elif isinstance(v, dict):
            for k, val in v.items():
                if not isinstance(k, str):
                    raise TypeError("Non-string key")
                _chk(val)
        elif isinstance(v, (list, tuple)):
            for item in v:
                _chk(item)

    _chk(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical_bytes(obj)).hexdigest()


def verify_single_receipt(receipt: Mapping[str, Any], expected_pubkey_hex: str) -> tuple[bool, str]:
    required = {
        "schema_version", "seq", "event_type", "postage_id", "recipient_id", "sender_id",
        "rail", "amount_micro_usd", "amount_usd_exact", "payload_sha256", "proof_sha256",
        "prev_hash", "created_at_unix", "metadata", "gate_key_id", "gate_public_key_hex",
        "event_hash", "gate_signature_hex",
    }
    if not required.issubset(receipt.keys()):
        return False, "missing_receipt_fields"
    if str(receipt["gate_public_key_hex"]).lower() != expected_pubkey_hex.lower():
        return False, "public_key_mismatch"
    body = {k: receipt[k] for k in required - {"event_hash", "gate_signature_hex"}}
    recomputed = _canonical_sha256(body)
    if recomputed != str(receipt["event_hash"]).lower():
        return False, f"event_hash_mismatch: {recomputed}"
    msg = DOMAIN_LEDGER_RECEIPT.encode("utf-8") + b"\x00" + _canonical_bytes({**body, "event_hash": recomputed})
    try:
        pub = bytes.fromhex(expected_pubkey_hex)
        sig = bytes.fromhex(str(receipt["gate_signature_hex"]))
    except ValueError:
        return False, "invalid_hex_encoding"
    if not _ed25519_verify(pub, msg, sig):
        return False, "invalid_ed25519_signature"
    return True, "valid"


def verify_bundle(bundle: Mapping[str, Any], override_pubkey: str | None = None) -> dict[str, Any]:
    errors: list[str] = []
    pubkey = (override_pubkey or str(bundle.get("gate_public_key_hex", ""))).lower()
    if len(pubkey) != 64:
        errors.append("missing_or_invalid_gate_public_key_hex")

    if "bundle_sha256" in bundle:
        body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
        recomputed_bundle = _canonical_sha256(body)
        if recomputed_bundle != str(bundle["bundle_sha256"]).lower():
            errors.append("bundle_sha256_mismatch")

    chain = bundle.get("receipt_chain") or []
    prev_hash = GENESIS_PREV_HASH
    staked_by_postage: dict[str, int] = {}
    settled_status: dict[str, str] = {}

    for idx, rec in enumerate(chain, start=1):
        if int(rec.get("seq", -1)) != idx:
            errors.append(f"seq_mismatch_at_{idx}")
        if str(rec.get("prev_hash", "")) != prev_hash:
            errors.append(f"broken_prev_hash_at_seq_{idx}")
        ok, detail = verify_single_receipt(rec, pubkey)
        if not ok:
            errors.append(f"receipt_seq_{idx}_invalid: {detail}")
        prev_hash = str(rec.get("event_hash", ""))

        etype = str(rec.get("event_type", ""))
        pid = str(rec.get("postage_id", ""))
        amt = int(rec.get("amount_micro_usd", 0))
        if etype == "ADMISSION":
            staked_by_postage[pid] = amt
            init_st = str((rec.get("metadata") or {}).get("initial_status", "ADMITTED_PENDING_TRIAGE"))
            settled_status[pid] = init_st
        elif etype in {"REFUND", "CREDIT_REFUND", "FORFEIT", "AUTO_REFUND_SLA"}:
            if pid not in staked_by_postage:
                errors.append(f"settlement_without_admission:{pid}")
            elif settled_status.get(pid) != "ADMITTED_PENDING_TRIAGE":
                errors.append(f"double_settlement:{pid}")
            elif amt != staked_by_postage[pid]:
                errors.append(f"settlement_amount_mismatch:{pid}")
            else:
                settled_status[pid] = etype

    total_staked = sum(staked_by_postage.values())
    totals = {"ADMITTED_PENDING_TRIAGE": 0, "REFUND": 0, "CREDIT_REFUND": 0, "FORFEIT": 0, "AUTO_REFUND_SLA": 0}
    for pid, amt in staked_by_postage.items():
        st = settled_status[pid]
        if st in totals:
            totals[st] += amt
    conservation_delta = total_staked - sum(totals.values())
    if conservation_delta != 0:
        errors.append(f"conservation_violation_delta_{conservation_delta}")

    return {
        "verified": len(errors) == 0,
        "receipts_checked": len(chain),
        "chain_tip_hash": prev_hash,
        "total_staked_micro_usd": total_staked,
        "conservation_delta_micro_usd": conservation_delta,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone offline verifier for Tax-AnyAttention receipts")
    parser.add_argument("path", help="Path to receipt JSON or E2E receipt bundle JSON")
    parser.add_argument("--pubkey", default=None, help="Expected 64-hex Ed25519 gate public key")
    args = parser.parse_args(argv)

    data = json.loads(Path(args.path).read_text(encoding="utf-8"))
    if "receipt_chain" in data:
        report = verify_bundle(data, override_pubkey=args.pubkey)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["verified"] else 1

    pubkey = args.pubkey or str(data.get("gate_public_key_hex", ""))
    ok, detail = verify_single_receipt(data, pubkey)
    print(json.dumps({"verified": ok, "detail": detail}, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
