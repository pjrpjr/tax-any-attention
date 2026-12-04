"""Append-Only SHA-256 Hash-Chained Asymmetric Refund/Forfeit Settlement Ledger.

SQLite WAL-backed atomic ledger enforcing three unbreakable mathematical invariants:
  1. Single-Settlement State Machine: every admitted postage transitions at most
     once from ADMITTED_PENDING_TRIAGE -> {REFUNDED | CREDITED | FORFEITED | AUTO_REFUNDED_SLA}.
  2. Double-Entry Monetary Conservation Law:
       total_staked_micro_usd == pending + refunded + credited + forfeited + auto_refunded_sla
     verified across the entire ledger with zero floating-point drift (exact integer micro-USD).
  3. Tamper-Evident Cryptographic Hash Chain + Ed25519 Receipts:
     every admission and settlement event chains `prev_hash -> event_hash` and is
     signed by the gate's Ed25519 sovereign key, enabling standalone offline verification.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any, Mapping

from .canonical import (
    Ed25519Keypair,
    canonical_sha256,
    utc_now_unix,
    verify_ed25519_object,
)
from .congestion import micro_usd_to_decimal_str, micro_usd_to_usd
from .proofs import PostageQuote, VerifiedPostageProof
from .reputation import canonical_strike_identity

GENESIS_PREV_HASH = "0" * 64
DOMAIN_LEDGER_RECEIPT = "tax-anyattention:v1:ledger-receipt"

STATUS_PENDING = "ADMITTED_PENDING_TRIAGE"
STATUS_ALLOWLIST = "ADMITTED_ALLOWLIST"
STATUS_REFUNDED = "REFUNDED"
STATUS_CREDITED = "CREDITED"
STATUS_FORFEITED = "FORFEITED"
STATUS_AUTO_REFUNDED_SLA = "AUTO_REFUNDED_SLA"

TERMINAL_STATUSES = frozenset({
    STATUS_ALLOWLIST,
    STATUS_REFUNDED,
    STATUS_CREDITED,
    STATUS_FORFEITED,
    STATUS_AUTO_REFUNDED_SLA,
})


class LedgerError(RuntimeError):
    """Base error for attention-postage ledger violations."""


class ReplayProofError(LedgerError):
    """Raised when a payment proof nonce/order_id is replayed."""


class InsufficientCreditError(LedgerError):
    """Raised when a sender tries to debit more reusable credit than held."""


class InvalidTransitionError(LedgerError):
    """Raised on illegal double-settlement or unknown postage_id."""


@dataclass(frozen=True)
class LedgerAuditReport:
    """Result of full cryptographic chain + monetary conservation audit."""

    ok: bool
    events_checked: int
    chain_tip_hash: str
    total_staked_micro_usd: int
    total_pending_micro_usd: int
    total_refunded_micro_usd: int
    total_credited_micro_usd: int
    total_forfeited_micro_usd: int
    total_sla_refunded_micro_usd: int
    conservation_delta_micro_usd: int
    active_queue_depth: int
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "events_checked": self.events_checked,
            "chain_tip_hash": self.chain_tip_hash,
            "total_staked_micro_usd": self.total_staked_micro_usd,
            "total_pending_micro_usd": self.total_pending_micro_usd,
            "total_refunded_micro_usd": self.total_refunded_micro_usd,
            "total_credited_micro_usd": self.total_credited_micro_usd,
            "total_forfeited_micro_usd": self.total_forfeited_micro_usd,
            "total_sla_refunded_micro_usd": self.total_sla_refunded_micro_usd,
            "conservation_delta_micro_usd": self.conservation_delta_micro_usd,
            "active_queue_depth": self.active_queue_depth,
            "errors": list(self.errors),
        }


def verify_receipt_offline(
    receipt: Mapping[str, Any],
    expected_gate_public_key_hex: str,
) -> tuple[bool, str]:
    """Standalone zero-trust verification of any emitted SHA-256 + Ed25519 receipt."""
    if not isinstance(receipt, Mapping):
        return False, "receipt_must_be_mapping"
    required = {
        "schema_version",
        "seq",
        "event_type",
        "postage_id",
        "recipient_id",
        "sender_id",
        "rail",
        "amount_micro_usd",
        "amount_usd_exact",
        "payload_sha256",
        "proof_sha256",
        "prev_hash",
        "created_at_unix",
        "metadata",
        "gate_key_id",
        "gate_public_key_hex",
        "event_hash",
        "gate_signature_hex",
    }
    if not required.issubset(receipt.keys()):
        return False, "missing_receipt_fields"

    if str(receipt["gate_public_key_hex"]).lower() != expected_gate_public_key_hex.lower():
        return False, "receipt_public_key_mismatch"

    body = {k: receipt[k] for k in required - {"event_hash", "gate_signature_hex"}}
    recomputed_hash = canonical_sha256(body)
    if recomputed_hash != str(receipt["event_hash"]).lower():
        return False, f"receipt_event_hash_mismatch: {recomputed_hash} != {receipt['event_hash']}"

    sig_payload = {**body, "event_hash": recomputed_hash}
    if not verify_ed25519_object(
        expected_gate_public_key_hex,
        sig_payload,
        DOMAIN_LEDGER_RECEIPT,
        str(receipt["gate_signature_hex"]),
    ):
        return False, "invalid_receipt_ed25519_signature"

    return True, "receipt_cryptographically_valid"


class AttentionLedger:
    """Thread-safe, WAL-mode SQLite ledger for refundable attention postage."""

    def __init__(self, db_path: str | Path, gate_keypair: Ed25519Keypair) -> None:
        self.db_path = str(db_path)
        self.gate_keypair = gate_keypair
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS quotes (
                    quote_id TEXT PRIMARY KEY,
                    recipient_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    queue_depth INTEGER NOT NULL,
                    required_postage_micro_usd INTEGER NOT NULL,
                    required_hashcash_bits INTEGER NOT NULL,
                    issued_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    quote_sha256 TEXT NOT NULL,
                    quote_json TEXT NOT NULL,
                    consumed_by_postage_id TEXT
                );

                CREATE TABLE IF NOT EXISTS postages (
                    postage_id TEXT PRIMARY KEY,
                    recipient_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    sender_domain TEXT NOT NULL,
                    rail TEXT NOT NULL,
                    proof_replay_key TEXT NOT NULL UNIQUE,
                    proof_sha256 TEXT NOT NULL,
                    quote_id TEXT,
                    payload_sha256 TEXT NOT NULL,
                    staked_micro_usd INTEGER NOT NULL CHECK (staked_micro_usd >= 0),
                    queue_depth_at_admission INTEGER NOT NULL CHECK (queue_depth_at_admission >= 0),
                    admitted_at_unix INTEGER NOT NULL,
                    sla_deadline_unix INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    settled_at_unix INTEGER,
                    adjudication_reason TEXT,
                    admission_receipt_hash TEXT NOT NULL,
                    settlement_receipt_hash TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_postages_recipient_status
                    ON postages(recipient_id, status);
                CREATE INDEX IF NOT EXISTS idx_postages_sla
                    ON postages(status, sla_deadline_unix);

                CREATE TABLE IF NOT EXISTS receipt_chain (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    postage_id TEXT NOT NULL,
                    recipient_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    amount_micro_usd INTEGER NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE,
                    gate_key_id TEXT NOT NULL,
                    gate_signature_hex TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at_unix INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sender_accounts (
                    recipient_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    bound_sender_pubkey_hex TEXT,
                    credit_balance_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (credit_balance_micro_usd >= 0),
                    valuable_count INTEGER NOT NULL DEFAULT 0,
                    forfeit_strikes INTEGER NOT NULL DEFAULT 0,
                    sla_auto_refund_count INTEGER NOT NULL DEFAULT 0,
                    updated_at_unix INTEGER NOT NULL,
                    PRIMARY KEY (recipient_id, sender_id)
                );

                CREATE TABLE IF NOT EXISTS canonical_strikes (
                    recipient_id TEXT NOT NULL,
                    canonical_sender_id TEXT NOT NULL,
                    forfeit_strikes INTEGER NOT NULL DEFAULT 0,
                    updated_at_unix INTEGER NOT NULL,
                    PRIMARY KEY (recipient_id, canonical_sender_id)
                );
                """
            )

    def _latest_chain_state(self) -> tuple[int, str]:
        row = self._conn.execute(
            "SELECT seq, event_hash FROM receipt_chain ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return 0, GENESIS_PREV_HASH
        return int(row["seq"]), str(row["event_hash"])

    def _append_receipt_unlocked(
        self,
        *,
        event_type: str,
        postage_id: str,
        recipient_id: str,
        sender_id: str,
        rail: str,
        amount_micro_usd: int,
        payload_sha256: str,
        proof_sha256: str,
        created_at_unix: int,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        last_seq, prev_hash = self._latest_chain_state()
        next_seq = last_seq + 1
        body = {
            "schema_version": "tax-anyattention.receipt.v1",
            "seq": next_seq,
            "event_type": event_type,
            "postage_id": postage_id,
            "recipient_id": recipient_id,
            "sender_id": sender_id,
            "rail": rail,
            "amount_micro_usd": int(amount_micro_usd),
            "amount_usd_exact": micro_usd_to_decimal_str(int(amount_micro_usd)),
            "payload_sha256": payload_sha256.lower(),
            "proof_sha256": proof_sha256.lower(),
            "prev_hash": prev_hash,
            "created_at_unix": int(created_at_unix),
            "metadata": metadata,
            "gate_key_id": self.gate_keypair.key_id,
            "gate_public_key_hex": self.gate_keypair.public_key_hex,
        }
        event_hash = canonical_sha256(body)
        sig_hex = self.gate_keypair.sign_object({**body, "event_hash": event_hash}, DOMAIN_LEDGER_RECEIPT)
        receipt = {
            **body,
            "event_hash": event_hash,
            "gate_signature_hex": sig_hex,
        }
        self._conn.execute(
            """
            INSERT INTO receipt_chain (
                seq, event_type, postage_id, recipient_id, sender_id,
                amount_micro_usd, prev_hash, event_hash, gate_key_id,
                gate_signature_hex, receipt_json, created_at_unix
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                event_type,
                postage_id,
                recipient_id,
                sender_id,
                int(amount_micro_usd),
                prev_hash,
                event_hash,
                self.gate_keypair.key_id,
                sig_hex,
                json.dumps(receipt, sort_keys=True, separators=(",", ":")),
                int(created_at_unix),
            ),
        )
        return receipt

    def record_quote(self, quote: PostageQuote) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO quotes (
                        quote_id, recipient_id, sender_id, payload_sha256,
                        queue_depth, required_postage_micro_usd, required_hashcash_bits,
                        issued_at_unix, expires_at_unix, quote_sha256, quote_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        quote.quote_id,
                        quote.recipient_id,
                        quote.sender_id,
                        quote.payload_sha256,
                        quote.queue_depth,
                        quote.required_postage_micro_usd,
                        quote.required_hashcash_bits,
                        quote.issued_at_unix,
                        quote.expires_at_unix,
                        quote.quote_sha256,
                        json.dumps(quote.to_dict(), sort_keys=True, separators=(",", ":")),
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_quote(self, quote_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT quote_json, consumed_by_postage_id FROM quotes WHERE quote_id = ?",
                (quote_id,),
            ).fetchone()
            if row is None:
                return None
            data = json.loads(row["quote_json"])
            data["consumed_by_postage_id"] = row["consumed_by_postage_id"]
            return data

    def active_queue_depth(self, recipient_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM postages WHERE recipient_id = ? AND status = ?",
                (recipient_id, STATUS_PENDING),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def recent_forfeit_count(self, recipient_id: str, window_seconds: int, now_unix: int) -> int:
        """Count FORFEITED spam events within rolling window (defends against Sybil drip-rate attacks)."""
        if window_seconds <= 0:
            return 0
        cutoff = int(now_unix) - int(window_seconds)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM postages
                WHERE recipient_id = ? AND status = ? AND settled_at_unix >= ?
                """,
                (recipient_id, STATUS_FORFEITED, cutoff),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_effective_forfeit_strikes(self, recipient_id: str, sender_id: str) -> int:
        """Return max(exact_sender_strikes, canonical_+tag_alias_strikes) to block `+tag` strike evasion."""
        norm = sender_id.strip().lower()
        canon = canonical_strike_identity(norm)
        with self._lock:
            exact_row = self._conn.execute(
                "SELECT forfeit_strikes FROM sender_accounts WHERE recipient_id = ? AND sender_id = ?",
                (recipient_id, norm),
            ).fetchone()
            canon_row = self._conn.execute(
                "SELECT forfeit_strikes FROM canonical_strikes WHERE recipient_id = ? AND canonical_sender_id = ?",
                (recipient_id, canon),
            ).fetchone()
            s1 = int(exact_row["forfeit_strikes"]) if exact_row else 0
            s2 = int(canon_row["forfeit_strikes"]) if canon_row else 0
            return max(s1, s2)

    def bind_sender_pubkey(
        self,
        recipient_id: str,
        sender_id: str,
        sender_pubkey_hex: str,
        now_unix: int | None = None,
    ) -> None:
        """Bind a sender's Ed25519 public key for reusable-credit debit authentication.

        Once bound, a different public key CANNOT overwrite it (prevents account takeover).
        """
        norm_pub = sender_pubkey_hex.strip().lower()
        if len(norm_pub) != 64:
            raise ValueError("sender_pubkey_hex must be 64 hex chars (32-byte Ed25519 public key)")
        bytes.fromhex(norm_pub)
        now = utc_now_unix() if now_unix is None else int(now_unix)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """
                    SELECT bound_sender_pubkey_hex FROM sender_accounts
                    WHERE recipient_id = ? AND sender_id = ?
                    """,
                    (recipient_id, sender_id),
                ).fetchone()
                if row is not None and row["bound_sender_pubkey_hex"]:
                    if str(row["bound_sender_pubkey_hex"]).lower() != norm_pub:
                        raise LedgerError(f"Sender {sender_id} already bound to a different Ed25519 public key")
                else:
                    self._conn.execute(
                        """
                        INSERT INTO sender_accounts (
                            recipient_id, sender_id, bound_sender_pubkey_hex,
                            credit_balance_micro_usd, valuable_count, forfeit_strikes,
                            sla_auto_refund_count, updated_at_unix
                        ) VALUES (?, ?, ?, 0, 0, 0, 0, ?)
                        ON CONFLICT(recipient_id, sender_id) DO UPDATE SET
                            bound_sender_pubkey_hex = COALESCE(sender_accounts.bound_sender_pubkey_hex, excluded.bound_sender_pubkey_hex),
                            updated_at_unix = excluded.updated_at_unix
                        """,
                        (recipient_id, sender_id, norm_pub, now),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_sender_account(self, recipient_id: str, sender_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT bound_sender_pubkey_hex, credit_balance_micro_usd,
                       valuable_count, forfeit_strikes, sla_auto_refund_count
                FROM sender_accounts
                WHERE recipient_id = ? AND sender_id = ?
                """,
                (recipient_id, sender_id),
            ).fetchone()
            if row is None:
                return {
                    "bound_sender_pubkey_hex": None,
                    "credit_balance_micro_usd": 0,
                    "valuable_count": 0,
                    "forfeit_strikes": 0,
                    "sla_auto_refund_count": 0,
                }
            return {
                "bound_sender_pubkey_hex": row["bound_sender_pubkey_hex"],
                "credit_balance_micro_usd": int(row["credit_balance_micro_usd"]),
                "valuable_count": int(row["valuable_count"]),
                "forfeit_strikes": int(row["forfeit_strikes"]),
                "sla_auto_refund_count": int(row["sla_auto_refund_count"]),
            }

    def admit_postage(
        self,
        *,
        recipient_id: str,
        sender_id: str,
        sender_domain: str,
        verified_proof: VerifiedPostageProof,
        payload_sha256: str,
        queue_depth_at_admission: int,
        sla_auto_refund_seconds: int,
        now_unix: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Atomically admit a verified postage proof, preventing replay and recording hash-chained receipt."""
        now = utc_now_unix() if now_unix is None else int(now_unix)
        postage_id = f"pst_{secrets.token_hex(12)}"
        sla_deadline = now + int(sla_auto_refund_seconds)
        is_allowlist = verified_proof.rail == "allowlist_bypass" and verified_proof.amount_micro_usd == 0
        initial_status = STATUS_ALLOWLIST if is_allowlist else STATUS_PENDING
        meta = dict(metadata or {})
        meta.update(
            {
                "quote_id": verified_proof.quote_id,
                "payer_identity": verified_proof.payer_identity,
                "verification_detail": verified_proof.verification_detail,
                "queue_depth_at_admission": queue_depth_at_admission,
                "sla_deadline_unix": sla_deadline,
                "initial_status": initial_status,
            }
        )

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT postage_id FROM postages WHERE proof_replay_key = ?",
                    (verified_proof.replay_key,),
                ).fetchone()
                if existing is not None:
                    raise ReplayProofError(
                        f"Payment proof replay detected: key={verified_proof.replay_key} "
                        f"already consumed by {existing['postage_id']}"
                    )

                if verified_proof.quote_id:
                    qrow = self._conn.execute(
                        "SELECT consumed_by_postage_id FROM quotes WHERE quote_id = ?",
                        (verified_proof.quote_id,),
                    ).fetchone()
                    if qrow is not None and qrow["consumed_by_postage_id"] is not None:
                        raise ReplayProofError(
                            f"Quote {verified_proof.quote_id} already consumed by {qrow['consumed_by_postage_id']}"
                        )

                if verified_proof.rail == "reusable_credit":
                    acct = self._conn.execute(
                        """
                        SELECT bound_sender_pubkey_hex, credit_balance_micro_usd FROM sender_accounts
                        WHERE recipient_id = ? AND sender_id = ?
                        """,
                        (recipient_id, sender_id),
                    ).fetchone()
                    bound_pub = str(acct["bound_sender_pubkey_hex"]).lower() if (acct and acct["bound_sender_pubkey_hex"]) else None
                    proof_pub = (verified_proof.sender_pubkey_hex or "").lower()
                    if not bound_pub or bound_pub != proof_pub:
                        raise LedgerError(
                            f"Reusable credit debit rejected: sender key not bound or mismatched for {sender_id}"
                        )
                    bal = int(acct["credit_balance_micro_usd"]) if acct else 0
                    if bal < verified_proof.amount_micro_usd:
                        raise InsufficientCreditError(
                            f"Sender credit balance {bal} < required {verified_proof.amount_micro_usd}"
                        )
                    self._conn.execute(
                        """
                        UPDATE sender_accounts
                        SET credit_balance_micro_usd = credit_balance_micro_usd - ?, updated_at_unix = ?
                        WHERE recipient_id = ? AND sender_id = ?
                        """,
                        (verified_proof.amount_micro_usd, now, recipient_id, sender_id),
                    )

                receipt = self._append_receipt_unlocked(
                    event_type="ADMISSION",
                    postage_id=postage_id,
                    recipient_id=recipient_id,
                    sender_id=sender_id,
                    rail=verified_proof.rail,
                    amount_micro_usd=verified_proof.amount_micro_usd,
                    payload_sha256=payload_sha256,
                    proof_sha256=verified_proof.proof_sha256,
                    created_at_unix=now,
                    metadata=meta,
                )

                self._conn.execute(
                    """
                    INSERT INTO postages (
                        postage_id, recipient_id, sender_id, sender_domain, rail,
                        proof_replay_key, proof_sha256, quote_id, payload_sha256,
                        staked_micro_usd, queue_depth_at_admission, admitted_at_unix,
                        sla_deadline_unix, status, admission_receipt_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        postage_id,
                        recipient_id,
                        sender_id,
                        sender_domain,
                        verified_proof.rail,
                        verified_proof.replay_key,
                        verified_proof.proof_sha256,
                        verified_proof.quote_id or None,
                        payload_sha256.lower(),
                        verified_proof.amount_micro_usd,
                        queue_depth_at_admission,
                        now,
                        sla_deadline,
                        initial_status,
                        receipt["event_hash"],
                    ),
                )

                if verified_proof.quote_id:
                    self._conn.execute(
                        "UPDATE quotes SET consumed_by_postage_id = ? WHERE quote_id = ?",
                        (postage_id, verified_proof.quote_id),
                    )

                self._conn.execute("COMMIT")
                return postage_id, receipt
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def settle_postage(
        self,
        *,
        postage_id: str,
        recipient_id: str,
        verdict: str,
        refund_mode: str = "refund",
        reason: str = "",
        now_unix: int | None = None,
    ) -> dict[str, Any]:
        """Execute asymmetric 1-click adjudication: VALUABLE -> REFUND/CREDIT, NOISE_SPAM -> FORFEIT."""
        verdict_norm = verdict.upper().strip()
        if verdict_norm not in {"VALUABLE", "NOISE_SPAM", "EXPIRED_UNREAD"}:
            raise InvalidTransitionError(f"Unsupported verdict: {verdict}")
        if refund_mode not in {"refund", "credit"}:
            raise InvalidTransitionError(f"Unsupported refund_mode: {refund_mode}")

        now = utc_now_unix() if now_unix is None else int(now_unix)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM postages WHERE postage_id = ?",
                    (postage_id,),
                ).fetchone()
                if row is None:
                    raise InvalidTransitionError(f"Unknown postage_id: {postage_id}")
                if str(row["recipient_id"]) != recipient_id:
                    raise InvalidTransitionError("Recipient mismatch for adjudication")

                current_status = str(row["status"])
                if current_status in TERMINAL_STATUSES:
                    raise InvalidTransitionError(
                        f"Postage {postage_id} already settled as {current_status} "
                        f"(hash={row['settlement_receipt_hash']})"
                    )

                staked = int(row["staked_micro_usd"])
                sender_id = str(row["sender_id"])
                rail = str(row["rail"])
                payload_sha256 = str(row["payload_sha256"])
                proof_sha256 = str(row["proof_sha256"])

                if verdict_norm == "VALUABLE":
                    if refund_mode == "credit":
                        new_status = STATUS_CREDITED
                        event_type = "CREDIT_REFUND"
                        credit_delta = staked
                    else:
                        new_status = STATUS_REFUNDED
                        event_type = "REFUND"
                        credit_delta = 0
                    val_delta, strike_delta, sla_delta = 1, 0, 0
                elif verdict_norm == "NOISE_SPAM":
                    new_status = STATUS_FORFEITED
                    event_type = "FORFEIT"
                    credit_delta = 0
                    val_delta, strike_delta, sla_delta = 0, 1, 0
                else:
                    new_status = STATUS_AUTO_REFUNDED_SLA
                    event_type = "AUTO_REFUND_SLA"
                    credit_delta = 0
                    val_delta, strike_delta, sla_delta = 0, 0, 1

                self._conn.execute(
                    """
                    INSERT INTO sender_accounts (
                        recipient_id, sender_id, credit_balance_micro_usd,
                        valuable_count, forfeit_strikes, sla_auto_refund_count, updated_at_unix
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(recipient_id, sender_id) DO UPDATE SET
                        credit_balance_micro_usd = credit_balance_micro_usd + excluded.credit_balance_micro_usd,
                        valuable_count = valuable_count + excluded.valuable_count,
                        forfeit_strikes = forfeit_strikes + excluded.forfeit_strikes,
                        sla_auto_refund_count = sla_auto_refund_count + excluded.sla_auto_refund_count,
                        updated_at_unix = excluded.updated_at_unix
                    """,
                    (recipient_id, sender_id, credit_delta, val_delta, strike_delta, sla_delta, now),
                )

                if strike_delta > 0:
                    canon_sender = canonical_strike_identity(sender_id)
                    self._conn.execute(
                        """
                        INSERT INTO canonical_strikes (
                            recipient_id, canonical_sender_id, forfeit_strikes, updated_at_unix
                        ) VALUES (?, ?, ?, ?)
                        ON CONFLICT(recipient_id, canonical_sender_id) DO UPDATE SET
                            forfeit_strikes = forfeit_strikes + excluded.forfeit_strikes,
                            updated_at_unix = excluded.updated_at_unix
                        """,
                        (recipient_id, canon_sender, strike_delta, now),
                    )

                receipt = self._append_receipt_unlocked(
                    event_type=event_type,
                    postage_id=postage_id,
                    recipient_id=recipient_id,
                    sender_id=sender_id,
                    rail=rail,
                    amount_micro_usd=staked,
                    payload_sha256=payload_sha256,
                    proof_sha256=proof_sha256,
                    created_at_unix=now,
                    metadata={
                        "verdict": verdict_norm,
                        "settlement_status": new_status,
                        "refund_mode": refund_mode if verdict_norm == "VALUABLE" else "n/a",
                        "reason": reason,
                        "admission_receipt_hash": str(row["admission_receipt_hash"]),
                    },
                )

                self._conn.execute(
                    """
                    UPDATE postages
                    SET status = ?, settled_at_unix = ?, adjudication_reason = ?, settlement_receipt_hash = ?
                    WHERE postage_id = ?
                    """,
                    (new_status, now, reason, receipt["event_hash"], postage_id),
                )
                self._conn.execute("COMMIT")
                return receipt
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def sweep_expired_sla(
        self,
        recipient_id: str | None = None,
        now_unix: int | None = None,
    ) -> list[dict[str, Any]]:
        """Auto-refund all unread messages past recipient SLA deadline (anti-griefing guarantee)."""
        now = utc_now_unix() if now_unix is None else int(now_unix)
        with self._lock:
            if recipient_id is None:
                rows = self._conn.execute(
                    "SELECT postage_id, recipient_id FROM postages WHERE status = ? AND sla_deadline_unix <= ?",
                    (STATUS_PENDING, now),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT postage_id, recipient_id FROM postages
                    WHERE recipient_id = ? AND status = ? AND sla_deadline_unix <= ?
                    """,
                    (recipient_id, STATUS_PENDING, now),
                ).fetchall()

        receipts: list[dict[str, Any]] = []
        for r in rows:
            receipt = self.settle_postage(
                postage_id=str(r["postage_id"]),
                recipient_id=str(r["recipient_id"]),
                verdict="EXPIRED_UNREAD",
                reason="sla_deadline_exceeded_auto_refund",
                now_unix=now,
            )
            receipts.append(receipt)
        return receipts

    def get_postage(self, postage_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM postages WHERE postage_id = ?",
                (postage_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_receipts(self, recipient_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if recipient_id is None:
                rows = self._conn.execute(
                    "SELECT receipt_json FROM receipt_chain ORDER BY seq ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT receipt_json FROM receipt_chain WHERE recipient_id = ? ORDER BY seq ASC",
                    (recipient_id,),
                ).fetchall()
            return [json.loads(r["receipt_json"]) for r in rows]

    def get_recipient_attestation(self, recipient_id: str) -> dict[str, Any]:
        """Compute cryptographically auditable refund-rate & treasury attestation for a recipient."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT status, COUNT(*) AS cnt, COALESCE(SUM(staked_micro_usd), 0) AS amt
                FROM postages
                WHERE recipient_id = ?
                GROUP BY status
                """,
                (recipient_id,),
            ).fetchall()
            counts: dict[str, int] = {}
            amounts: dict[str, int] = {}
            for r in rows:
                counts[str(r["status"])] = int(r["cnt"])
                amounts[str(r["status"])] = int(r["amt"])

            pending = counts.get(STATUS_PENDING, 0)
            refunded = counts.get(STATUS_REFUNDED, 0) + counts.get(STATUS_CREDITED, 0)
            forfeited = counts.get(STATUS_FORFEITED, 0)
            sla_refunded = counts.get(STATUS_AUTO_REFUNDED_SLA, 0)
            adjudicated = refunded + forfeited
            total_settled = adjudicated + sla_refunded
            _, tip = self._latest_chain_state()

            return {
                "recipient_id": recipient_id,
                "active_queue_depth": pending,
                "total_admitted": pending + total_settled,
                "valuable_refunded_count": refunded,
                "noise_forfeited_count": forfeited,
                "sla_auto_refunded_count": sla_refunded,
                "historical_valuable_refund_rate": round(refunded / adjudicated, 6) if adjudicated > 0 else None,
                "total_forfeited_treasury_usd": micro_usd_to_usd(amounts.get(STATUS_FORFEITED, 0)),
                "total_refunded_or_credited_usd": micro_usd_to_usd(
                    amounts.get(STATUS_REFUNDED, 0) + amounts.get(STATUS_CREDITED, 0) + amounts.get(STATUS_AUTO_REFUNDED_SLA, 0)
                ),
                "total_pending_stake_usd": micro_usd_to_usd(amounts.get(STATUS_PENDING, 0)),
                "chain_tip_hash": tip,
                "gate_public_key_hex": self.gate_keypair.public_key_hex,
            }

    def audit_integrity(self) -> LedgerAuditReport:
        """Verify every SHA-256 chain link, Ed25519 signature, and exact double-entry conservation."""
        errors: list[str] = []
        with self._lock:
            chain_rows = self._conn.execute(
                "SELECT seq, prev_hash, event_hash, receipt_json FROM receipt_chain ORDER BY seq ASC"
            ).fetchall()

            expected_prev = GENESIS_PREV_HASH
            expected_seq = 1
            for r in chain_rows:
                seq = int(r["seq"])
                if seq != expected_seq:
                    errors.append(f"seq_gap: expected={expected_seq}, got={seq}")
                expected_seq = seq + 1

                if str(r["prev_hash"]) != expected_prev:
                    errors.append(f"broken_prev_hash_at_seq_{seq}")

                receipt = json.loads(r["receipt_json"])
                ok, msg = verify_receipt_offline(receipt, self.gate_keypair.public_key_hex)
                if not ok:
                    errors.append(f"invalid_receipt_at_seq_{seq}: {msg}")
                if str(receipt.get("event_hash")) != str(r["event_hash"]):
                    errors.append(f"db_hash_mismatch_at_seq_{seq}")
                expected_prev = str(r["event_hash"])

            post_rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt, COALESCE(SUM(staked_micro_usd), 0) AS amt FROM postages GROUP BY status"
            ).fetchall()
            amt_by_status: dict[str, int] = {str(r["status"]): int(r["amt"]) for r in post_rows}
            cnt_by_status: dict[str, int] = {str(r["status"]): int(r["cnt"]) for r in post_rows}

            total_staked_row = self._conn.execute(
                "SELECT COALESCE(SUM(staked_micro_usd), 0) AS total FROM postages"
            ).fetchone()
            total_staked = int(total_staked_row["total"]) if total_staked_row else 0

            pending = amt_by_status.get(STATUS_PENDING, 0)
            refunded = amt_by_status.get(STATUS_REFUNDED, 0)
            credited = amt_by_status.get(STATUS_CREDITED, 0)
            forfeited = amt_by_status.get(STATUS_FORFEITED, 0)
            sla_ref = amt_by_status.get(STATUS_AUTO_REFUNDED_SLA, 0)

            conservation_delta = total_staked - (pending + refunded + credited + forfeited + sla_ref)
            if conservation_delta != 0:
                errors.append(f"conservation_violation: delta={conservation_delta}")

            return LedgerAuditReport(
                ok=(len(errors) == 0),
                events_checked=len(chain_rows),
                chain_tip_hash=expected_prev,
                total_staked_micro_usd=total_staked,
                total_pending_micro_usd=pending,
                total_refunded_micro_usd=refunded,
                total_credited_micro_usd=credited,
                total_forfeited_micro_usd=forfeited,
                total_sla_refunded_micro_usd=sla_ref,
                conservation_delta_micro_usd=conservation_delta,
                active_queue_depth=cnt_by_status.get(STATUS_PENDING, 0),
                errors=tuple(errors),
            )
