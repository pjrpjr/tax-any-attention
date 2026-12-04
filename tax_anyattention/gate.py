"""Emperor Shell Attention Gate Engine (`POST /v3/attention/gate`).

Orchestrates the 1mm diamond kernel:
  1. Computes exact dynamic congestion price along fee = base_usd * exp(lambda * q_eff)
     using live active queue depth + sender reputation / forfeit-strike multiplier.
  2. Issues HTTP 402 Ed25519-signed PostageQuotes (x402 Base USDC + Creem MoR pass +
     reusable credit) when payment proof is absent, underpaid, or expired.
  3. Verifies Hashcash PoW + cryptographic payment-postage receipt proof + anti-replay,
     atomically admitting into the SHA-256 hash-chained SQLite ledger.
  4. Executes Ed25519-authenticated 1-click recipient adjudication (VALUABLE -> full
     refund/credit; NOISE_SPAM -> forfeit to treasury) and SLA-timeout auto-refunds.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import secrets
from typing import Any, Mapping

from .canonical import (
    Ed25519Keypair,
    canonical_sha256,
    utc_now_unix,
    verify_ed25519_object,
)
from .congestion import CongestionPolicy, compute_dynamic_postage, micro_usd_to_usd
from .hashcash import verify_hashcash_stamp
from .ledger import (
    AttentionLedger,
    InsufficientCreditError,
    InvalidTransitionError,
    LedgerError,
    ReplayProofError,
    verify_receipt_offline,
)
from .proofs import (
    VerifiedPostageProof,
    issue_signed_quote,
    verify_postage_proof,
)
from .reputation import (
    DomainAuthPosture,
    evaluate_sender_reputation,
    extract_sender_domain,
    validate_and_normalize_sender_id,
)

DOMAIN_ADJUDICATION = "tax-anyattention:v1:adjudication"


@dataclass(frozen=True)
class GateResponse:
    """Structured HTTP-ready response from the AttentionGate engine."""

    http_status: int
    body: dict[str, Any]
    headers: dict[str, str]


def sign_adjudication_command(
    *,
    postage_id: str,
    recipient_id: str,
    verdict: str,
    refund_mode: str,
    reason: str,
    timestamp_unix: int,
    recipient_keypair: Ed25519Keypair,
) -> dict[str, Any]:
    """Create an Ed25519-signed 1-click recipient adjudication command."""
    cmd = {
        "postage_id": postage_id,
        "recipient_id": recipient_id,
        "verdict": verdict.upper().strip(),
        "refund_mode": refund_mode,
        "reason": reason,
        "timestamp_unix": int(timestamp_unix),
        "recipient_public_key_hex": recipient_keypair.public_key_hex,
    }
    sig = recipient_keypair.sign_object(cmd, DOMAIN_ADJUDICATION)
    return {**cmd, "recipient_signature_hex": sig}


class AttentionGate:
    """Sovereign HTTP 402 Refundable Attention-Postage Gate."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        gate_keypair: Ed25519Keypair | None = None,
        trusted_x402_facilitator_pubkeys: set[str] | None = None,
        creem_webhook_secret: str | None = None,
        recipient_adjudicator_pubkeys: dict[str, str] | None = None,
        registered_policies: dict[str, CongestionPolicy] | None = None,
        strict_registered_policies_only: bool = False,
    ) -> None:
        self.gate_keypair = gate_keypair or Ed25519Keypair.generate(key_id="tax-gate-ed25519-v1")
        self.ledger = AttentionLedger(db_path=db_path, gate_keypair=self.gate_keypair)
        self.trusted_x402_facilitator_pubkeys: set[str] = {
            k.lower() for k in (trusted_x402_facilitator_pubkeys or set())
        }
        self.creem_webhook_secret = creem_webhook_secret
        self.recipient_adjudicator_pubkeys: dict[str, str] = {
            rid: pk.lower() for rid, pk in (recipient_adjudicator_pubkeys or {}).items()
        }
        self.registered_policies: dict[str, CongestionPolicy] = dict(registered_policies or {})
        self.strict_registered_policies_only = strict_registered_policies_only

    def close(self) -> None:
        self.ledger.close()

    def register_recipient_policy(self, policy: CongestionPolicy) -> None:
        """Pin an authoritative recipient policy server-side to block caller policy downgrades."""
        self.registered_policies[policy.recipient_id] = policy

    def register_sender_pubkey(self, recipient_id: str, sender_id: str, public_key_hex: str) -> None:
        """Bind an immutable Ed25519 public key to (recipient_id, sender_id) for reusable credit debits."""
        self.ledger.bind_sender_pubkey(recipient_id, sender_id.strip().lower(), public_key_hex)

    def register_recipient_adjudicator(self, recipient_id: str, public_key_hex: str) -> None:
        self.recipient_adjudicator_pubkeys[recipient_id] = public_key_hex.lower()

    def register_x402_facilitator(self, public_key_hex: str) -> None:
        self.trusted_x402_facilitator_pubkeys.add(public_key_hex.lower())

    def evaluate_gate(
        self,
        *,
        recipient_policy: CongestionPolicy | Mapping[str, Any],
        sender_payload: Mapping[str, Any],
        postage_receipt_proof: Mapping[str, Any] | None = None,
        hashcash_stamp: Mapping[str, Any] | None = None,
        domain_posture: DomainAuthPosture | None = None,
        now_unix: int | None = None,
    ) -> GateResponse:
        """Execute `POST /v3/attention/gate` invariant logic."""
        now = utc_now_unix() if now_unix is None else int(now_unix)
        try:
            if isinstance(recipient_policy, CongestionPolicy):
                submitted_policy = recipient_policy
                is_id_only_lookup = False
            else:
                if not isinstance(recipient_policy, Mapping) or not recipient_policy.get("recipient_id"):
                    raise ValueError("recipient_policy must contain non-empty recipient_id")
                rid_lookup = str(recipient_policy["recipient_id"])
                is_id_only_lookup = set(recipient_policy.keys()) == {"recipient_id"}
                if is_id_only_lookup and rid_lookup in self.registered_policies:
                    submitted_policy = self.registered_policies[rid_lookup]
                else:
                    submitted_policy = CongestionPolicy.from_dict(dict(recipient_policy))
        except (KeyError, TypeError, ValueError) as exc:
            return GateResponse(
                http_status=400,
                body={
                    "error": f"invalid_recipient_policy: {exc}",
                    "dynamic_postage_usd": None,
                    "admission_verdict": "REJECTED_INVALID_POLICY",
                    "refund_or_forfeit_settlement_hash": None,
                },
                headers={},
            )

        # Enforce server-pinned sovereign policy integrity (blocks caller policy downgrade / allowlist injection)
        registered = self.registered_policies.get(submitted_policy.recipient_id)
        if registered is not None:
            if not is_id_only_lookup:
                if canonical_sha256(submitted_policy.to_canonical_dict()) != canonical_sha256(
                    registered.to_canonical_dict()
                ):
                    return GateResponse(
                        http_status=403,
                        body={
                            "error": "caller_recipient_policy_does_not_match_registered_sovereign_policy",
                            "dynamic_postage_usd": None,
                            "admission_verdict": "REJECTED_POLICY_TAMPERED",
                            "refund_or_forfeit_settlement_hash": None,
                        },
                        headers={},
                    )
            policy = registered
        else:
            if self.strict_registered_policies_only:
                return GateResponse(
                    http_status=403,
                    body={
                        "error": f"unregistered_recipient_policy: {submitted_policy.recipient_id}",
                        "dynamic_postage_usd": None,
                        "admission_verdict": "REJECTED_UNREGISTERED_RECIPIENT",
                        "refund_or_forfeit_settlement_hash": None,
                    },
                    headers={},
                )
            policy = submitted_policy

        if not isinstance(sender_payload, Mapping) or "sender_id" not in sender_payload:
            return GateResponse(
                http_status=400,
                body={
                    "error": "sender_payload must be an object containing non-empty sender_id",
                    "dynamic_postage_usd": None,
                    "admission_verdict": "REJECTED_INVALID_PAYLOAD",
                    "refund_or_forfeit_settlement_hash": None,
                },
                headers={},
            )

        try:
            sender_id = validate_and_normalize_sender_id(sender_payload["sender_id"])
        except ValueError as exc:
            return GateResponse(
                http_status=400,
                body={
                    "error": f"invalid_sender_id: {exc}",
                    "dynamic_postage_usd": None,
                    "admission_verdict": "REJECTED_INVALID_SENDER_ID",
                    "refund_or_forfeit_settlement_hash": None,
                },
                headers={},
            )
        sender_domain = extract_sender_domain(sender_id)
        try:
            payload_sha256 = canonical_sha256(dict(sender_payload))
        except (TypeError, ValueError) as exc:
            return GateResponse(
                http_status=400,
                body={
                    "error": f"non_canonical_sender_payload: {exc}",
                    "dynamic_postage_usd": None,
                    "admission_verdict": "REJECTED_INVALID_PAYLOAD",
                    "refund_or_forfeit_settlement_hash": None,
                },
                headers={},
            )

        # Auto-expire any overdue unread messages before measuring queue depth
        self.ledger.sweep_expired_sla(recipient_id=policy.recipient_id, now_unix=now)

        queue_depth = self.ledger.active_queue_depth(policy.recipient_id)
        spam_pressure = self.ledger.recent_forfeit_count(
            policy.recipient_id,
            policy.spam_pressure_window_seconds,
            now,
        )
        effective_queue_load = queue_depth + spam_pressure
        acct = self.ledger.get_sender_account(policy.recipient_id, sender_id)
        effective_strikes = self.ledger.get_effective_forfeit_strikes(policy.recipient_id, sender_id)
        reputation = evaluate_sender_reputation(
            policy=policy,
            sender_id=sender_id,
            forfeit_strikes=effective_strikes,
            valuable_history=acct["valuable_count"],
            domain_posture=domain_posture,
        )
        pricing = compute_dynamic_postage(policy, effective_queue_load, reputation.reputation_multiplier)

        # 1. Sovereign Allowlist Fast-Path (0 postage, still recorded in hash-chained audit log)
        if reputation.is_allowlisted:
            allow_proof = VerifiedPostageProof(
                rail="allowlist_bypass",
                quote_id="",
                amount_micro_usd=0,
                replay_key=f"allowlist:{policy.recipient_id}:{sender_id}:{payload_sha256}:{now}:{secrets.token_hex(8)}",
                proof_sha256=canonical_sha256({"rail": "allowlist_bypass", "sender_id": sender_id, "payload_sha256": payload_sha256}),
                payer_identity=sender_id,
                verification_detail="sovereign_allowlist_bypass",
            )
            postage_id, receipt = self.ledger.admit_postage(
                recipient_id=policy.recipient_id,
                sender_id=sender_id,
                sender_domain=sender_domain,
                verified_proof=allow_proof,
                payload_sha256=payload_sha256,
                queue_depth_at_admission=queue_depth,
                sla_auto_refund_seconds=policy.sla_auto_refund_seconds,
                now_unix=now,
                metadata={"reputation": reputation.to_dict()},
            )
            return GateResponse(
                http_status=200,
                body={
                    "dynamic_postage_usd": 0.0,
                    "dynamic_postage_micro_usd": 0,
                    "queue_depth": queue_depth,
                    "admission_verdict": "ADMITTED_ALLOWLIST",
                    "postage_id": postage_id,
                    "payload_sha256": payload_sha256,
                    "admission_receipt_hash": receipt["event_hash"],
                    "refund_or_forfeit_settlement_hash": None,
                    "admission_receipt": receipt,
                    "reputation": reputation.to_dict(),
                },
                headers={},
            )

        # 2. No payment proof provided -> Issue HTTP 402 Payment Required with Ed25519-signed quote
        if postage_receipt_proof is None:
            quote = issue_signed_quote(
                policy=policy,
                pricing=pricing,
                sender_id=sender_id,
                payload_sha256=payload_sha256,
                gate_keypair=self.gate_keypair,
                now_unix=now,
            )
            self.ledger.record_quote(quote)
            x402_hdr = quote.to_x402_header_b64()
            return GateResponse(
                http_status=402,
                body={
                    "dynamic_postage_usd": pricing.postage_usd,
                    "dynamic_postage_micro_usd": pricing.postage_micro_usd,
                    "queue_depth": queue_depth,
                    "effective_depth": pricing.effective_depth,
                    "required_hashcash_bits": pricing.required_hashcash_bits,
                    "admission_verdict": "PAYMENT_REQUIRED",
                    "payload_sha256": payload_sha256,
                    "refund_or_forfeit_settlement_hash": None,
                    "quote": quote.to_dict(),
                    "reputation": reputation.to_dict(),
                    "sender_credit_balance_usd": micro_usd_to_usd(acct["credit_balance_micro_usd"]),
                    "recipient_attestation": self.ledger.get_recipient_attestation(policy.recipient_id),
                },
                headers={
                    "PAYMENT-REQUIRED": x402_hdr,
                    "X-PAYMENT-REQUIRED": x402_hdr,
                    "X-Tax-AnyAttention-Quote-ID": quote.quote_id,
                },
            )

        # 3. Payment proof provided -> Validate Mapping type & determine bound quote requirements
        if not isinstance(postage_receipt_proof, Mapping):
            return GateResponse(
                http_status=400,
                body={
                    "error": "postage_receipt_proof must be a JSON object",
                    "dynamic_postage_usd": pricing.postage_usd,
                    "admission_verdict": "REJECTED_MALFORMED_PROOF",
                    "refund_or_forfeit_settlement_hash": None,
                },
                headers={},
            )

        required_micro = pricing.postage_micro_usd
        required_bits = pricing.required_hashcash_bits
        bound_quote_id: str | None = None

        submitted_qid = str(postage_receipt_proof.get("quote_id", "")).strip()
        if submitted_qid:
            stored_quote = self.ledger.get_quote(submitted_qid)
            if stored_quote is None:
                return self._reject_402(
                    policy=policy,
                    pricing=pricing,
                    sender_id=sender_id,
                    payload_sha256=payload_sha256,
                    verdict="REJECTED_UNKNOWN_QUOTE",
                    reason=f"unknown_quote_id: {submitted_qid}",
                    now=now,
                )
            if stored_quote.get("consumed_by_postage_id") is not None:
                return GateResponse(
                    http_status=409,
                    body={
                        "dynamic_postage_usd": pricing.postage_usd,
                        "admission_verdict": "REJECTED_REPLAY",
                        "reason": f"quote_already_consumed: {submitted_qid}",
                        "refund_or_forfeit_settlement_hash": None,
                    },
                    headers={},
                )
            if int(stored_quote["expires_at_unix"]) <= now:
                return self._reject_402(
                    policy=policy,
                    pricing=pricing,
                    sender_id=sender_id,
                    payload_sha256=payload_sha256,
                    verdict="REJECTED_QUOTE_EXPIRED",
                    reason=f"quote_expired_at_{stored_quote['expires_at_unix']}",
                    now=now,
                )
            if str(stored_quote["recipient_id"]) != policy.recipient_id:
                return self._reject_402(
                    policy=policy,
                    pricing=pricing,
                    sender_id=sender_id,
                    payload_sha256=payload_sha256,
                    verdict="REJECTED_INVALID_PROOF",
                    reason="quote_recipient_mismatch",
                    now=now,
                )
            if str(stored_quote["sender_id"]) != sender_id:
                return self._reject_402(
                    policy=policy,
                    pricing=pricing,
                    sender_id=sender_id,
                    payload_sha256=payload_sha256,
                    verdict="REJECTED_INVALID_PROOF",
                    reason="quote_sender_mismatch",
                    now=now,
                )
            if str(stored_quote["payload_sha256"]).lower() != payload_sha256.lower():
                return self._reject_402(
                    policy=policy,
                    pricing=pricing,
                    sender_id=sender_id,
                    payload_sha256=payload_sha256,
                    verdict="REJECTED_PAYLOAD_TAMPERED",
                    reason="quote_payload_sha256_mismatch",
                    now=now,
                )
            # Anti-quote-locking defense: NEVER allow stale cheap quotes to bypass live exponential congestion!
            quoted_micro = int(stored_quote["required_postage_micro_usd"])
            quoted_bits = int(stored_quote["required_hashcash_bits"])
            required_micro = max(quoted_micro, pricing.postage_micro_usd)
            required_bits = max(quoted_bits, pricing.required_hashcash_bits)
            bound_quote_id = submitted_qid

        # 4. Verify Hashcash Proof-of-Work stamp
        if required_bits > 0:
            if hashcash_stamp is None:
                return self._reject_402(
                    policy=policy,
                    pricing=pricing,
                    sender_id=sender_id,
                    payload_sha256=payload_sha256,
                    verdict="REJECTED_HASHCASH_MISSING",
                    reason=f"hashcash_stamp_required_bits_{required_bits}",
                    now=now,
                )
            if not isinstance(hashcash_stamp, Mapping):
                return GateResponse(
                    http_status=400,
                    body={
                        "error": "hashcash_stamp must be a JSON object",
                        "dynamic_postage_usd": pricing.postage_usd,
                        "admission_verdict": "REJECTED_MALFORMED_HASHCASH",
                        "refund_or_forfeit_settlement_hash": None,
                    },
                    headers={},
                )
            hc_ok, hc_reason = verify_hashcash_stamp(
                hashcash_stamp,
                expected_recipient_id=policy.recipient_id,
                expected_sender_id=sender_id,
                expected_payload_sha256=payload_sha256,
                min_bits=required_bits,
                now_unix=now,
            )
            if not hc_ok:
                return self._reject_402(
                    policy=policy,
                    pricing=pricing,
                    sender_id=sender_id,
                    payload_sha256=payload_sha256,
                    verdict="REJECTED_HASHCASH_INVALID",
                    reason=hc_reason,
                    now=now,
                )

        # 5. Cryptographically verify payment-postage proof (x402 Base USDC / Creem pass / reusable credit)
        ok, verified_proof, reason = verify_postage_proof(
            postage_receipt_proof,
            policy=policy,
            expected_sender_id=sender_id,
            expected_payload_sha256=payload_sha256,
            required_postage_micro_usd=required_micro,
            trusted_x402_facilitator_pubkeys=self.trusted_x402_facilitator_pubkeys,
            creem_webhook_secret=self.creem_webhook_secret,
            now_unix=now,
            expected_quote_id=bound_quote_id,
        )
        if not ok or verified_proof is None:
            verdict_code = (
                "REJECTED_CONGESTION_SURGED"
                if (bound_quote_id and pricing.postage_micro_usd > int(stored_quote["required_postage_micro_usd"]) and "insufficient" in reason)
                else "REJECTED_INVALID_PROOF"
            )
            return self._reject_402(
                policy=policy,
                pricing=pricing,
                sender_id=sender_id,
                payload_sha256=payload_sha256,
                verdict=verdict_code,
                reason=reason,
                now=now,
            )

        # 6. Atomically admit into SHA-256 hash-chained SQLite ledger (prevents replay & double-spend)
        #    If sender_payload includes an Ed25519 sender_public_key_hex on a non-credit rail, bind it (TOFU).
        declared_sender_pub = sender_payload.get("sender_public_key_hex")
        if declared_sender_pub and verified_proof.rail != "reusable_credit":
            try:
                self.ledger.bind_sender_pubkey(policy.recipient_id, sender_id, str(declared_sender_pub), now_unix=now)
            except (ValueError, LedgerError) as exc:
                return GateResponse(
                    http_status=403,
                    body={
                        "dynamic_postage_usd": micro_usd_to_usd(required_micro),
                        "admission_verdict": "REJECTED_SENDER_KEY_MISMATCH",
                        "reason": str(exc),
                        "refund_or_forfeit_settlement_hash": None,
                    },
                    headers={},
                )

        try:
            postage_id, receipt = self.ledger.admit_postage(
                recipient_id=policy.recipient_id,
                sender_id=sender_id,
                sender_domain=sender_domain,
                verified_proof=verified_proof,
                payload_sha256=payload_sha256,
                queue_depth_at_admission=queue_depth,
                sla_auto_refund_seconds=policy.sla_auto_refund_seconds,
                now_unix=now,
                metadata={
                    "reputation": reputation.to_dict(),
                    "required_postage_micro_usd": required_micro,
                    "required_hashcash_bits": required_bits,
                },
            )
        except ReplayProofError as exc:
            return GateResponse(
                http_status=409,
                body={
                    "dynamic_postage_usd": micro_usd_to_usd(required_micro),
                    "admission_verdict": "REJECTED_REPLAY",
                    "reason": str(exc),
                    "refund_or_forfeit_settlement_hash": None,
                },
                headers={},
            )
        except InsufficientCreditError as exc:
            return self._reject_402(
                policy=policy,
                pricing=pricing,
                sender_id=sender_id,
                payload_sha256=payload_sha256,
                verdict="REJECTED_INSUFFICIENT_CREDIT",
                reason=str(exc),
                now=now,
            )
        except LedgerError as exc:
            return GateResponse(
                http_status=403,
                body={
                    "dynamic_postage_usd": micro_usd_to_usd(required_micro),
                    "admission_verdict": "REJECTED_SENDER_KEY_MISMATCH",
                    "reason": str(exc),
                    "refund_or_forfeit_settlement_hash": None,
                },
                headers={},
            )

        return GateResponse(
            http_status=200,
            body={
                "dynamic_postage_usd": micro_usd_to_usd(verified_proof.amount_micro_usd),
                "dynamic_postage_micro_usd": verified_proof.amount_micro_usd,
                "queue_depth_at_admission": queue_depth,
                "new_queue_depth": self.ledger.active_queue_depth(policy.recipient_id),
                "admission_verdict": "ADMITTED_PENDING_TRIAGE",
                "postage_id": postage_id,
                "rail": verified_proof.rail,
                "payload_sha256": payload_sha256,
                "admission_receipt_hash": receipt["event_hash"],
                "refund_or_forfeit_settlement_hash": None,
                "admission_receipt": receipt,
                "reputation": reputation.to_dict(),
            },
            headers={},
        )

    def _reject_402(
        self,
        *,
        policy: CongestionPolicy,
        pricing: Any,
        sender_id: str,
        payload_sha256: str,
        verdict: str,
        reason: str,
        now: int,
    ) -> GateResponse:
        fresh_quote = issue_signed_quote(
            policy=policy,
            pricing=pricing,
            sender_id=sender_id,
            payload_sha256=payload_sha256,
            gate_keypair=self.gate_keypair,
            now_unix=now,
        )
        self.ledger.record_quote(fresh_quote)
        x402_hdr = fresh_quote.to_x402_header_b64()
        return GateResponse(
            http_status=402,
            body={
                "dynamic_postage_usd": pricing.postage_usd,
                "dynamic_postage_micro_usd": pricing.postage_micro_usd,
                "admission_verdict": verdict,
                "reason": reason,
                "payload_sha256": payload_sha256,
                "refund_or_forfeit_settlement_hash": None,
                "fresh_quote": fresh_quote.to_dict(),
            },
            headers={
                "PAYMENT-REQUIRED": x402_hdr,
                "X-PAYMENT-REQUIRED": x402_hdr,
                "X-Tax-AnyAttention-Quote-ID": fresh_quote.quote_id,
            },
        )

    def adjudicate(
        self,
        command: Mapping[str, Any],
        *,
        now_unix: int | None = None,
    ) -> GateResponse:
        """Execute Ed25519-authenticated 1-click recipient adjudication (VALUABLE or NOISE_SPAM)."""
        if not isinstance(command, Mapping):
            return GateResponse(
                http_status=400,
                body={"error": "adjudication_command_must_be_object", "refund_or_forfeit_settlement_hash": None},
                headers={},
            )
        now = utc_now_unix() if now_unix is None else int(now_unix)
        req_fields = {
            "postage_id",
            "recipient_id",
            "verdict",
            "refund_mode",
            "reason",
            "timestamp_unix",
            "recipient_public_key_hex",
            "recipient_signature_hex",
        }
        if not req_fields.issubset(command.keys()):
            return GateResponse(
                http_status=400,
                body={"error": "missing_adjudication_fields", "refund_or_forfeit_settlement_hash": None},
                headers={},
            )

        recipient_id = str(command["recipient_id"])
        expected_pub = self.recipient_adjudicator_pubkeys.get(recipient_id)
        if expected_pub is None:
            return GateResponse(
                http_status=403,
                body={"error": "unregistered_recipient_adjudicator", "refund_or_forfeit_settlement_hash": None},
                headers={},
            )

        provided_pub = str(command["recipient_public_key_hex"]).lower()
        if provided_pub != expected_pub:
            return GateResponse(
                http_status=403,
                body={"error": "recipient_public_key_mismatch", "refund_or_forfeit_settlement_hash": None},
                headers={},
            )

        raw_ts = command["timestamp_unix"]
        if isinstance(raw_ts, bool) or not isinstance(raw_ts, int):
            return GateResponse(
                http_status=400,
                body={"error": "invalid_adjudication_timestamp", "refund_or_forfeit_settlement_hash": None},
                headers={},
            )
        ts = int(raw_ts)
        if abs(now - ts) > 300:
            return GateResponse(
                http_status=403,
                body={"error": "adjudication_timestamp_out_of_window", "refund_or_forfeit_settlement_hash": None},
                headers={},
            )

        unsigned = {k: command[k] for k in req_fields - {"recipient_signature_hex"}}
        if not verify_ed25519_object(expected_pub, unsigned, DOMAIN_ADJUDICATION, str(command["recipient_signature_hex"])):
            return GateResponse(
                http_status=403,
                body={"error": "invalid_recipient_ed25519_signature", "refund_or_forfeit_settlement_hash": None},
                headers={},
            )

        try:
            receipt = self.ledger.settle_postage(
                postage_id=str(command["postage_id"]),
                recipient_id=recipient_id,
                verdict=str(command["verdict"]),
                refund_mode=str(command["refund_mode"]),
                reason=str(command["reason"]),
                now_unix=now,
            )
        except InvalidTransitionError as exc:
            return GateResponse(
                http_status=409,
                body={"error": str(exc), "refund_or_forfeit_settlement_hash": None},
                headers={},
            )

        return GateResponse(
            http_status=200,
            body={
                "postage_id": receipt["postage_id"],
                "recipient_id": receipt["recipient_id"],
                "sender_id": receipt["sender_id"],
                "dynamic_postage_usd": micro_usd_to_usd(receipt["amount_micro_usd"]),
                "admission_verdict": receipt["metadata"]["settlement_status"],
                "refund_or_forfeit_settlement_hash": receipt["event_hash"],
                "settlement_receipt": receipt,
                "new_queue_depth": self.ledger.active_queue_depth(recipient_id),
            },
            headers={},
        )

    def verify_receipt(self, receipt: Mapping[str, Any]) -> GateResponse:
        ok, detail = verify_receipt_offline(receipt, self.gate_keypair.public_key_hex)
        return GateResponse(
            http_status=200 if ok else 422,
            body={
                "valid": ok,
                "detail": detail,
                "gate_public_key_hex": self.gate_keypair.public_key_hex,
            },
            headers={},
        )
