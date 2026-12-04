"""SHA-256 Hashcash Proof-of-Work Stamp (Anti-DoS Pre-Payment Barrier).

Binds a verifiable CPU work proof to (recipient_id, sender_id, payload_sha256,
timestamp_unix, required_bits, nonce), scaling monotonically with queue depth
to neutralize unauthenticated gate-flooding even before HTTP 402 payment verification.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any

from .canonical import utc_now_unix


HASHCASH_VERSION = "hc2"


def count_leading_zero_bits(digest: bytes) -> int:
    """Count exact leading zero bits of a SHA-256 digest (0..256)."""
    total = 0
    for byte in digest:
        if byte == 0:
            total += 8
        else:
            total += 8 - byte.bit_length()
            break
    return total


def format_hashcash_preimage(
    recipient_id: str,
    sender_id: str,
    payload_sha256: str,
    timestamp_unix: int,
    bits: int,
    nonce: int,
) -> bytes:
    """Injective length-prefixed canonical preimage for Hashcash SHA-256 verification.

    Length-prefixing recipient_id and sender_id in UTF-8 byte lengths makes preimage
    serialization 100% injective (eliminating colon-delimiter boundary collisions such
    as ('a:b', 'c') vs ('a', 'b:c')).
    """
    r_bytes = recipient_id.encode("utf-8")
    s_bytes = sender_id.encode("utf-8")
    p_bytes = payload_sha256.lower().encode("ascii")
    return (
        f"{HASHCASH_VERSION}:{bits}:{timestamp_unix}:{len(r_bytes)}:".encode("ascii")
        + r_bytes
        + f":{len(s_bytes)}:".encode("ascii")
        + s_bytes
        + b":"
        + p_bytes
        + f":{nonce}".encode("ascii")
    )


@dataclass(frozen=True)
class HashcashStamp:
    """Cryptographic Hashcash proof-of-work stamp."""

    version: str
    bits: int
    timestamp_unix: int
    recipient_id: str
    sender_id: str
    payload_sha256: str
    nonce: int
    digest_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "bits": self.bits,
            "timestamp_unix": self.timestamp_unix,
            "recipient_id": self.recipient_id,
            "sender_id": self.sender_id,
            "payload_sha256": self.payload_sha256,
            "nonce": self.nonce,
            "digest_hex": self.digest_hex,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HashcashStamp":
        for int_key in ("bits", "timestamp_unix", "nonce"):
            if isinstance(data[int_key], bool) or not isinstance(data[int_key], int):
                raise ValueError(f"{int_key} must be a non-bool integer")
        return cls(
            version=str(data["version"]),
            bits=int(data["bits"]),
            timestamp_unix=int(data["timestamp_unix"]),
            recipient_id=str(data["recipient_id"]),
            sender_id=str(data["sender_id"]),
            payload_sha256=str(data["payload_sha256"]).lower(),
            nonce=int(data["nonce"]),
            digest_hex=str(data["digest_hex"]).lower(),
        )


def mint_hashcash_stamp(
    recipient_id: str,
    sender_id: str,
    payload_sha256: str,
    bits: int,
    timestamp_unix: int | None = None,
    max_attempts: int = 50_000_000,
) -> HashcashStamp:
    """Mint a valid SHA-256 Hashcash stamp with >= `bits` leading zero bits."""
    if isinstance(bits, bool) or not isinstance(bits, int) or not (0 <= bits <= 32):
        raise ValueError("Hashcash bits must be a non-bool integer in [0, 32]")
    ts = utc_now_unix() if timestamp_unix is None else int(timestamp_unix)
    r_bytes = recipient_id.encode("utf-8")
    s_bytes = sender_id.encode("utf-8")
    p_bytes = payload_sha256.lower().encode("ascii")
    prefix = (
        f"{HASHCASH_VERSION}:{bits}:{ts}:{len(r_bytes)}:".encode("ascii")
        + r_bytes
        + f":{len(s_bytes)}:".encode("ascii")
        + s_bytes
        + b":"
        + p_bytes
        + b":"
    )
    for nonce in range(max_attempts):
        digest = hashlib.sha256(prefix + str(nonce).encode("ascii")).digest()
        if count_leading_zero_bits(digest) >= bits:
            return HashcashStamp(
                version=HASHCASH_VERSION,
                bits=bits,
                timestamp_unix=ts,
                recipient_id=recipient_id,
                sender_id=sender_id,
                payload_sha256=payload_sha256.lower(),
                nonce=nonce,
                digest_hex=digest.hex(),
            )
    raise RuntimeError(f"Failed to mint {bits}-bit Hashcash stamp within {max_attempts} attempts")


def verify_hashcash_stamp(
    stamp: HashcashStamp | dict[str, Any],
    *,
    expected_recipient_id: str,
    expected_sender_id: str,
    expected_payload_sha256: str,
    min_bits: int,
    now_unix: int | None = None,
    max_age_seconds: int = 600,
    max_future_skew_seconds: int = 60,
) -> tuple[bool, str]:
    """Strictly verify a Hashcash stamp against recipient, sender, payload, difficulty, and freshness."""
    if min_bits == 0:
        return True, "hashcash_not_required"

    try:
        parsed = stamp if isinstance(stamp, HashcashStamp) else HashcashStamp.from_dict(stamp)
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"malformed_hashcash_stamp: {exc}"

    if parsed.version != HASHCASH_VERSION:
        return False, f"unsupported_hashcash_version: {parsed.version}"
    if parsed.bits < min_bits:
        return False, f"insufficient_declared_bits: {parsed.bits} < {min_bits}"
    if parsed.recipient_id != expected_recipient_id:
        return False, "hashcash_recipient_mismatch"
    if parsed.sender_id != expected_sender_id:
        return False, "hashcash_sender_mismatch"
    if parsed.payload_sha256.lower() != expected_payload_sha256.lower():
        return False, "hashcash_payload_hash_mismatch"
    if parsed.nonce < 0:
        return False, "negative_hashcash_nonce"

    now = utc_now_unix() if now_unix is None else int(now_unix)
    age = now - parsed.timestamp_unix
    if age > max_age_seconds:
        return False, f"hashcash_expired: age={age}s > {max_age_seconds}s"
    if age < -max_future_skew_seconds:
        return False, f"hashcash_future_timestamp: skew={-age}s > {max_future_skew_seconds}s"

    preimage = format_hashcash_preimage(
        parsed.recipient_id,
        parsed.sender_id,
        parsed.payload_sha256,
        parsed.timestamp_unix,
        parsed.bits,
        parsed.nonce,
    )
    digest = hashlib.sha256(preimage).digest()
    if digest.hex() != parsed.digest_hex.lower():
        return False, "hashcash_digest_mismatch"

    leading = count_leading_zero_bits(digest)
    if leading < min_bits or leading < parsed.bits:
        return False, f"insufficient_leading_zero_bits: got={leading}, required={max(min_bits, parsed.bits)}"

    return True, f"hashcash_valid_bits_{leading}"
