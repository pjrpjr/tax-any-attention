"""Cryptographic Payment-Postage Proof & Signed HTTP 402 Quote Verification.

Supports three lawful, non-custodial payment-postage rails:
  1. `x402_base_usdc`  — HTTP 402 x402 v2 Base USDC exact-amount payment proof
                         verified via Ed25519 facilitator settlement attestation.
  2. `creem_pass`      — Creem.io Merchant-of-Record refundable/creditable attention
                         pass verified via HMAC-SHA256 receipt signature.
  3. `reusable_credit` — Sender-signed debit from previously refunded VALUABLE
                         postage credits held on the recipient's gate ledger.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import math
import secrets
from typing import Any, Mapping

from .canonical import (
    Ed25519Keypair,
    canonical_json_bytes,
    canonical_sha256,
    domain_separated_bytes,
    hmac_sha256_hex,
    utc_now_unix,
    verify_ed25519_object,
    verify_hmac_sha256,
)
from .congestion import (
    CongestionPolicy,
    CongestionQuoteComputation,
    micro_usd_to_decimal_str,
    micro_usd_to_usd,
)

DOMAIN_QUOTE = "tax-anyattention:v1:quote"
DOMAIN_X402_RECEIPT = "tax-anyattention:v1:x402-receipt"
DOMAIN_CREEM_PASS = "tax-anyattention:v1:creem-pass"
DOMAIN_CREDIT_DEBIT = "tax-anyattention:v1:credit-debit"


@dataclass(frozen=True)
class PostageQuote:
    """Ed25519-signed HTTP 402 attention-postage quote bound to exact payload & queue state."""

    quote_id: str
    recipient_id: str
    sender_id: str
    payload_sha256: str
    queue_depth: int
    effective_depth: int
    reputation_multiplier: float
    required_postage_micro_usd: int
    required_postage_usd: float
    required_postage_usd_exact: str
    required_hashcash_bits: int
    issued_at_unix: int
    expires_at_unix: int
    accepted_rails: dict[str, Any]
    gate_key_id: str
    gate_public_key_hex: str
    quote_signature_hex: str
    quote_sha256: str

    def unsigned_body(self) -> dict[str, Any]:
        return {
            "quote_id": self.quote_id,
            "recipient_id": self.recipient_id,
            "sender_id": self.sender_id,
            "payload_sha256": self.payload_sha256,
            "queue_depth": self.queue_depth,
            "effective_depth": self.effective_depth,
            "reputation_multiplier": self.reputation_multiplier,
            "required_postage_micro_usd": self.required_postage_micro_usd,
            "required_postage_usd": self.required_postage_usd,
            "required_postage_usd_exact": self.required_postage_usd_exact,
            "required_hashcash_bits": self.required_hashcash_bits,
            "issued_at_unix": self.issued_at_unix,
            "expires_at_unix": self.expires_at_unix,
            "accepted_rails": self.accepted_rails,
            "gate_key_id": self.gate_key_id,
            "gate_public_key_hex": self.gate_public_key_hex,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.unsigned_body()
        d["quote_signature_hex"] = self.quote_signature_hex
        d["quote_sha256"] = self.quote_sha256
        return d

    def to_x402_header_b64(self) -> str:
        """Encode x402 v2 PAYMENT-REQUIRED header payload as standard base64 JSON."""
        header_obj = {
            "x402Version": 2,
            "quoteId": self.quote_id,
            "expiresAt": self.expires_at_unix,
            "accepts": [self.accepted_rails["x402_base_usdc"]],
        }
        return base64.b64encode(canonical_json_bytes(header_obj)).decode("ascii")


def issue_signed_quote(
    *,
    policy: CongestionPolicy,
    pricing: CongestionQuoteComputation,
    sender_id: str,
    payload_sha256: str,
    gate_keypair: Ed25519Keypair,
    now_unix: int | None = None,
    quote_id: str | None = None,
) -> PostageQuote:
    """Create and Ed25519-sign a deterministic HTTP 402 attention-postage quote."""
    now = utc_now_unix() if now_unix is None else int(now_unix)
    expires = now + policy.quote_ttl_seconds
    qid = quote_id or f"qt_{secrets.token_hex(12)}"
    min_cents = int(math.ceil(pricing.postage_micro_usd / 10_000)) if pricing.postage_micro_usd > 0 else 0

    accepted_rails: dict[str, Any] = {
        "x402_base_usdc": {
            "x402Version": 2,
            "scheme": "exact",
            "network": policy.x402_network,
            "asset": policy.x402_asset,
            "payTo": policy.pay_to_evm_address,
            "maxAmountRequired": str(pricing.postage_micro_usd),
            "resource": "/v3/attention/gate",
            "description": (
                f"Refundable attention postage for {policy.recipient_id} "
                f"(100% refunded if marked Valuable or auto-refunded after SLA)."
            ),
            "maxTimeoutSeconds": policy.quote_ttl_seconds,
            "extra": {
                "quote_id": qid,
                "payload_sha256": payload_sha256.lower(),
                "asset_decimals": 6,
                "settlement_semantics": "refundable_attention_postage",
                "sla_auto_refund_seconds": policy.sla_auto_refund_seconds,
            },
        },
        "creem_pass": {
            "merchant_of_record": "creem.io",
            "product_id": policy.creem_product_id,
            "currency": "USD",
            "min_amount_cents": min_cents,
            "min_amount_micro_usd": pricing.postage_micro_usd,
            "quote_id": qid,
            "payload_sha256": payload_sha256.lower(),
            "settlement_semantics": "mor_refundable_or_creditable_pass",
        },
        "reusable_credit": {
            "required_credit_micro_usd": pricing.postage_micro_usd,
            "quote_id": qid,
            "payload_sha256": payload_sha256.lower(),
        },
    }

    unsigned = {
        "quote_id": qid,
        "recipient_id": policy.recipient_id,
        "sender_id": sender_id,
        "payload_sha256": payload_sha256.lower(),
        "queue_depth": pricing.queue_depth,
        "effective_depth": pricing.effective_depth,
        "reputation_multiplier": pricing.reputation_multiplier,
        "required_postage_micro_usd": pricing.postage_micro_usd,
        "required_postage_usd": pricing.postage_usd,
        "required_postage_usd_exact": pricing.postage_usd_exact,
        "required_hashcash_bits": pricing.required_hashcash_bits,
        "issued_at_unix": now,
        "expires_at_unix": expires,
        "accepted_rails": accepted_rails,
        "gate_key_id": gate_keypair.key_id,
        "gate_public_key_hex": gate_keypair.public_key_hex,
    }
    sig_hex = gate_keypair.sign_object(unsigned, DOMAIN_QUOTE)
    quote_sha256 = canonical_sha256({**unsigned, "quote_signature_hex": sig_hex})

    return PostageQuote(
        quote_id=qid,
        recipient_id=policy.recipient_id,
        sender_id=sender_id,
        payload_sha256=payload_sha256.lower(),
        queue_depth=pricing.queue_depth,
        effective_depth=pricing.effective_depth,
        reputation_multiplier=pricing.reputation_multiplier,
        required_postage_micro_usd=pricing.postage_micro_usd,
        required_postage_usd=pricing.postage_usd,
        required_postage_usd_exact=pricing.postage_usd_exact,
        required_hashcash_bits=pricing.required_hashcash_bits,
        issued_at_unix=now,
        expires_at_unix=expires,
        accepted_rails=accepted_rails,
        gate_key_id=gate_keypair.key_id,
        gate_public_key_hex=gate_keypair.public_key_hex,
        quote_signature_hex=sig_hex,
        quote_sha256=quote_sha256,
    )


def verify_signed_quote(quote_dict: Mapping[str, Any], expected_public_key_hex: str) -> tuple[bool, str]:
    """Verify Ed25519 signature and canonical SHA-256 digest of a PostageQuote."""
    required_keys = {
        "quote_id",
        "recipient_id",
        "sender_id",
        "payload_sha256",
        "queue_depth",
        "effective_depth",
        "reputation_multiplier",
        "required_postage_micro_usd",
        "required_postage_usd",
        "required_postage_usd_exact",
        "required_hashcash_bits",
        "issued_at_unix",
        "expires_at_unix",
        "accepted_rails",
        "gate_key_id",
        "gate_public_key_hex",
        "quote_signature_hex",
        "quote_sha256",
    }
    if not required_keys.issubset(quote_dict.keys()):
        return False, "missing_quote_fields"
    if str(quote_dict["gate_public_key_hex"]).lower() != expected_public_key_hex.lower():
        return False, "quote_public_key_mismatch"
    unsigned = {k: quote_dict[k] for k in required_keys - {"quote_signature_hex", "quote_sha256"}}
    sig_hex = str(quote_dict["quote_signature_hex"])
    if not verify_ed25519_object(expected_public_key_hex, unsigned, DOMAIN_QUOTE, sig_hex):
        return False, "invalid_quote_ed25519_signature"
    expected_digest = canonical_sha256({**unsigned, "quote_signature_hex": sig_hex})
    if expected_digest != str(quote_dict["quote_sha256"]).lower():
        return False, "quote_sha256_mismatch"
    return True, "quote_signature_valid"


def _strict_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be a non-bool integer")
    return value


def create_x402_postage_proof(
    *,
    quote_id: str,
    recipient_id: str,
    sender_id: str,
    payload_sha256: str,
    network: str,
    asset: str,
    pay_to: str,
    payer_address: str,
    amount_micro_usd: int,
    tx_or_auth_nonce: str,
    valid_before_unix: int,
    facilitator_keypair: Ed25519Keypair,
    scheme: str = "exact",
) -> dict[str, Any]:
    """Mint a cryptographically signed HTTP 402 x402 Base USDC postage receipt proof (`exact` or `upto`)."""
    if scheme not in {"exact", "upto"}:
        raise ValueError(f"Unsupported x402 scheme: {scheme}")
    amt = _strict_int(amount_micro_usd, "amount_micro_usd")
    vbefore = _strict_int(valid_before_unix, "valid_before_unix")
    body = {
        "rail": "x402_base_usdc",
        "x402_version": 2,
        "scheme": scheme,
        "quote_id": quote_id,
        "recipient_id": recipient_id,
        "sender_id": sender_id,
        "payload_sha256": payload_sha256.lower(),
        "network": network,
        "asset": asset,
        "pay_to": pay_to,
        "payer_address": payer_address,
        "amount_micro_usd": amt,
        "tx_or_auth_nonce": tx_or_auth_nonce,
        "valid_before_unix": vbefore,
        "facilitator_key_id": facilitator_keypair.key_id,
        "facilitator_public_key_hex": facilitator_keypair.public_key_hex,
    }
    sig_hex = facilitator_keypair.sign_object(body, DOMAIN_X402_RECEIPT)
    proof = {**body, "facilitator_signature_hex": sig_hex}
    proof["proof_sha256"] = canonical_sha256(proof)
    return proof


def create_creem_pass_proof(
    *,
    quote_id: str,
    recipient_id: str,
    sender_id: str,
    payload_sha256: str,
    product_id: str,
    order_id: str,
    amount_cents: int,
    currency: str,
    expires_at_unix: int,
    creem_webhook_secret: str,
) -> dict[str, Any]:
    """Mint a Creem Merchant-of-Record HMAC-SHA256 signed refundable postage pass proof."""
    cents = _strict_int(amount_cents, "amount_cents")
    if cents <= 0:
        raise ValueError("amount_cents must be strictly positive")
    exp = _strict_int(expires_at_unix, "expires_at_unix")
    body = {
        "rail": "creem_pass",
        "quote_id": quote_id,
        "recipient_id": recipient_id,
        "sender_id": sender_id,
        "payload_sha256": payload_sha256.lower(),
        "product_id": product_id,
        "order_id": order_id,
        "amount_cents": cents,
        "currency": currency.upper(),
        "expires_at_unix": exp,
    }
    sig_hex = hmac_sha256_hex(creem_webhook_secret, domain_separated_bytes(DOMAIN_CREEM_PASS, body))
    proof = {**body, "creem_signature_hex": sig_hex}
    proof["proof_sha256"] = canonical_sha256(proof)
    return proof


def create_reusable_credit_proof(
    *,
    quote_id: str,
    recipient_id: str,
    sender_id: str,
    payload_sha256: str,
    amount_micro_usd: int,
    debit_nonce: str,
    expires_at_unix: int,
    sender_keypair: Ed25519Keypair,
) -> dict[str, Any]:
    """Mint a sender-signed authorization to stake previously refunded VALUABLE credit."""
    amt = _strict_int(amount_micro_usd, "amount_micro_usd")
    if amt <= 0:
        raise ValueError("amount_micro_usd must be strictly positive")
    exp = _strict_int(expires_at_unix, "expires_at_unix")
    body = {
        "rail": "reusable_credit",
        "quote_id": quote_id,
        "recipient_id": recipient_id,
        "sender_id": sender_id,
        "payload_sha256": payload_sha256.lower(),
        "amount_micro_usd": amt,
        "debit_nonce": debit_nonce,
        "expires_at_unix": exp,
        "sender_public_key_hex": sender_keypair.public_key_hex,
    }
    sig_hex = sender_keypair.sign_object(body, DOMAIN_CREDIT_DEBIT)
    proof = {**body, "sender_signature_hex": sig_hex}
    proof["proof_sha256"] = canonical_sha256(proof)
    return proof


MAX_X_PAYMENT_HEADER_BYTES = 65_536


def decode_x_payment_header(header_value: str) -> dict[str, Any]:
    """Decode a base64-encoded HTTP X-PAYMENT / PAYMENT-SIGNATURE JSON header with DoS bounds."""
    if not isinstance(header_value, str) or len(header_value) > MAX_X_PAYMENT_HEADER_BYTES:
        raise ValueError(f"X-PAYMENT header exceeds max length {MAX_X_PAYMENT_HEADER_BYTES}")
    try:
        raw = base64.b64decode(header_value.encode("ascii"), validate=True)
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeEncodeError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed X-PAYMENT header: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Decoded X-PAYMENT payload must be a JSON object")
    return parsed


@dataclass(frozen=True)
class VerifiedPostageProof:
    """Verified, replay-keyed cryptographic proof ready for atomic ledger admission."""

    rail: str
    quote_id: str
    amount_micro_usd: int
    replay_key: str
    proof_sha256: str
    payer_identity: str
    verification_detail: str
    sender_pubkey_hex: str | None = None


def verify_postage_proof(
    proof: Mapping[str, Any],
    *,
    policy: CongestionPolicy,
    expected_sender_id: str,
    expected_payload_sha256: str,
    required_postage_micro_usd: int,
    trusted_x402_facilitator_pubkeys: set[str],
    creem_webhook_secret: str | None,
    now_unix: int | None = None,
    expected_quote_id: str | None = None,
) -> tuple[bool, VerifiedPostageProof | None, str]:
    """Verify cryptographic integrity, amount, expiry, and exact payload binding of a postage proof."""
    if not isinstance(proof, Mapping):
        return False, None, "proof_not_mapping"

    now = utc_now_unix() if now_unix is None else int(now_unix)
    rail = str(proof.get("rail", "")).strip()
    quote_id = str(proof.get("quote_id", "")).strip()

    if expected_quote_id and quote_id != expected_quote_id:
        return False, None, f"quote_id_mismatch: {quote_id} != {expected_quote_id}"
    if str(proof.get("recipient_id", "")) != policy.recipient_id:
        return False, None, "proof_recipient_mismatch"
    if str(proof.get("sender_id", "")) != expected_sender_id:
        return False, None, "proof_sender_mismatch"
    if str(proof.get("payload_sha256", "")).lower() != expected_payload_sha256.lower():
        return False, None, "proof_payload_hash_mismatch"

    if rail == "x402_base_usdc":
        req_fields = {
            "rail",
            "x402_version",
            "scheme",
            "quote_id",
            "recipient_id",
            "sender_id",
            "payload_sha256",
            "network",
            "asset",
            "pay_to",
            "payer_address",
            "amount_micro_usd",
            "tx_or_auth_nonce",
            "valid_before_unix",
            "facilitator_key_id",
            "facilitator_public_key_hex",
            "facilitator_signature_hex",
        }
        if not req_fields.issubset(proof.keys()):
            return False, None, "x402_missing_fields"
        try:
            x402_ver = _strict_int(proof["x402_version"], "x402_version")
            valid_before = _strict_int(proof["valid_before_unix"], "valid_before_unix")
            amount_micro = _strict_int(proof["amount_micro_usd"], "amount_micro_usd")
        except ValueError as exc:
            return False, None, f"x402_invalid_int_field: {exc}"
        scheme = str(proof["scheme"])
        if x402_ver != 2 or scheme not in {"exact", "upto"}:
            return False, None, "x402_unsupported_version_or_scheme"
        if str(proof["network"]) != policy.x402_network:
            return False, None, f"x402_network_mismatch: {proof['network']} != {policy.x402_network}"
        if str(proof["asset"]).lower() != policy.x402_asset.lower():
            return False, None, "x402_asset_mismatch"
        if str(proof["pay_to"]).lower() != policy.pay_to_evm_address.lower():
            return False, None, "x402_pay_to_mismatch"

        if valid_before <= now:
            return False, None, f"x402_proof_expired: valid_before={valid_before} <= now={now}"

        if amount_micro < required_postage_micro_usd:
            return (
                False,
                None,
                f"insufficient_postage: paid={micro_usd_to_decimal_str(amount_micro)} "
                f"< required={micro_usd_to_decimal_str(required_postage_micro_usd)}",
            )

        nonce = str(proof["tx_or_auth_nonce"]).strip()
        if len(nonce) < 12 or any(ch.isspace() or ord(ch) < 32 for ch in nonce):
            return False, None, "x402_nonce_invalid"

        fac_pub = str(proof["facilitator_public_key_hex"]).lower()
        if fac_pub not in {k.lower() for k in trusted_x402_facilitator_pubkeys}:
            return False, None, "untrusted_x402_facilitator_key"

        unsigned = {k: proof[k] for k in req_fields - {"facilitator_signature_hex"}}
        sig_hex = str(proof["facilitator_signature_hex"])
        if not verify_ed25519_object(fac_pub, unsigned, DOMAIN_X402_RECEIPT, sig_hex):
            return False, None, "invalid_x402_facilitator_signature"

        canonical_proof_digest = canonical_sha256({**unsigned, "facilitator_signature_hex": sig_hex})
        if "proof_sha256" in proof and str(proof["proof_sha256"]).lower() != canonical_proof_digest:
            return False, None, "x402_proof_sha256_mismatch"

        # For x402 `upto` scheme, settle ONLY the exact live required_postage_micro_usd (never overcharge!)
        settled_micro = required_postage_micro_usd if scheme == "upto" else amount_micro

        return (
            True,
            VerifiedPostageProof(
                rail="x402_base_usdc",
                quote_id=quote_id,
                amount_micro_usd=settled_micro,
                replay_key=f"x402:{policy.x402_network.lower()}:{nonce.lower()}",
                proof_sha256=canonical_proof_digest,
                payer_identity=str(proof["payer_address"]),
                verification_detail=f"x402_v2_{scheme}_ed25519_verified:{micro_usd_to_usd(settled_micro):.6f}usd",
            ),
            "verified",
        )

    if rail == "creem_pass":
        if not creem_webhook_secret:
            return False, None, "creem_rail_unconfigured"
        req_fields = {
            "rail",
            "quote_id",
            "recipient_id",
            "sender_id",
            "payload_sha256",
            "product_id",
            "order_id",
            "amount_cents",
            "currency",
            "expires_at_unix",
            "creem_signature_hex",
        }
        if not req_fields.issubset(proof.keys()):
            return False, None, "creem_missing_fields"
        if str(proof["product_id"]) != policy.creem_product_id:
            return False, None, "creem_product_id_mismatch"
        if str(proof["currency"]).upper() != "USD":
            return False, None, "creem_unsupported_currency"

        try:
            expires_at = _strict_int(proof["expires_at_unix"], "expires_at_unix")
            amount_cents = _strict_int(proof["amount_cents"], "amount_cents")
        except ValueError as exc:
            return False, None, f"creem_invalid_int_field: {exc}"
        if expires_at <= now:
            return False, None, f"creem_pass_expired: expires_at={expires_at} <= now={now}"

        amount_micro = amount_cents * 10_000
        if amount_micro < required_postage_micro_usd:
            return (
                False,
                None,
                f"insufficient_creem_postage: paid={micro_usd_to_decimal_str(amount_micro)} "
                f"< required={micro_usd_to_decimal_str(required_postage_micro_usd)}",
            )

        order_id = str(proof["order_id"]).strip()
        if len(order_id) < 8 or any(ch.isspace() or ord(ch) < 32 for ch in order_id):
            return False, None, "creem_order_id_invalid"

        unsigned = {k: proof[k] for k in req_fields - {"creem_signature_hex"}}
        sig_hex = str(proof["creem_signature_hex"])
        if not verify_hmac_sha256(creem_webhook_secret, domain_separated_bytes(DOMAIN_CREEM_PASS, unsigned), sig_hex):
            return False, None, "invalid_creem_hmac_signature"

        canonical_proof_digest = canonical_sha256({**unsigned, "creem_signature_hex": sig_hex})
        if "proof_sha256" in proof and str(proof["proof_sha256"]).lower() != canonical_proof_digest:
            return False, None, "creem_proof_sha256_mismatch"

        return (
            True,
            VerifiedPostageProof(
                rail="creem_pass",
                quote_id=quote_id,
                amount_micro_usd=amount_micro,
                replay_key=f"creem:{order_id.lower()}",
                proof_sha256=canonical_proof_digest,
                payer_identity=expected_sender_id,
                verification_detail=f"creem_mor_hmac_verified:{amount_cents}cents",
            ),
            "verified",
        )

    if rail == "reusable_credit":
        req_fields = {
            "rail",
            "quote_id",
            "recipient_id",
            "sender_id",
            "payload_sha256",
            "amount_micro_usd",
            "debit_nonce",
            "expires_at_unix",
            "sender_public_key_hex",
            "sender_signature_hex",
        }
        if not req_fields.issubset(proof.keys()):
            return False, None, "credit_missing_fields"
        try:
            expires_at = _strict_int(proof["expires_at_unix"], "expires_at_unix")
            amount_micro = _strict_int(proof["amount_micro_usd"], "amount_micro_usd")
        except ValueError as exc:
            return False, None, f"credit_invalid_int_field: {exc}"
        if expires_at <= now:
            return False, None, "credit_authorization_expired"
        if amount_micro < required_postage_micro_usd:
            return False, None, "insufficient_credit_debit_amount"
        nonce = str(proof["debit_nonce"]).strip()
        if len(nonce) < 8 or any(ch.isspace() or ord(ch) < 32 for ch in nonce):
            return False, None, "credit_debit_nonce_invalid"

        sender_pub = str(proof["sender_public_key_hex"]).lower()
        unsigned = {k: proof[k] for k in req_fields - {"sender_signature_hex"}}
        sig_hex = str(proof["sender_signature_hex"])
        if not verify_ed25519_object(sender_pub, unsigned, DOMAIN_CREDIT_DEBIT, sig_hex):
            return False, None, "invalid_credit_sender_signature"

        canonical_proof_digest = canonical_sha256({**unsigned, "sender_signature_hex": sig_hex})
        if "proof_sha256" in proof and str(proof["proof_sha256"]).lower() != canonical_proof_digest:
            return False, None, "credit_proof_sha256_mismatch"

        return (
            True,
            VerifiedPostageProof(
                rail="reusable_credit",
                quote_id=quote_id,
                amount_micro_usd=amount_micro,
                replay_key=f"credit:{expected_sender_id.lower()}:{nonce.lower()}",
                proof_sha256=canonical_proof_digest,
                payer_identity=f"ed25519:{sender_pub[:16]}",
                verification_detail=f"reusable_credit_verified:{micro_usd_to_usd(amount_micro):.6f}usd",
                sender_pubkey_hex=sender_pub,
            ),
            "verified",
        )

    return False, None, f"unsupported_payment_rail: {rail}"
