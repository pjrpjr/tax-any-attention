"""Canonical JSON serialization, SHA-256 hashing, HMAC-SHA256, and pure-Python RFC 8032 Ed25519.

Zero third-party dependencies. All cryptographic primitives are deterministic and
suitable for standalone offline verification of HTTP 402 quotes and settlement receipts.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import secrets
from typing import Any, Mapping


# --- RFC 8032 Ed25519 Curve Parameters ---
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)  # sqrt(-1) mod P


def _mod_sqrt_div(u: int, v: int) -> int | None:
    """Compute x = sqrt(u / v) mod P for P == 5 (mod 8), or None if no root."""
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


def _compute_base_point() -> tuple[int, int, int, int]:
    by = (4 * pow(5, _P - 2, _P)) % _P
    u = (by * by - 1) % _P
    v = (_D * by * by + 1) % _P
    bx = _mod_sqrt_div(u, v)
    assert bx is not None
    if bx & 1:
        bx = (_P - bx) % _P
    return (bx, by, 1, (bx * by) % _P)


_NEUTRAL = (0, 1, 1, 0)
_BASE_POINT = _compute_base_point()


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (
        (e * f) % _P,
        (g * h) % _P,
        (f * g) % _P,
        (e * h) % _P,
    )


def _scalar_mult(s: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    if s < 0:
        raise ValueError("Scalar must be non-negative")
    acc = _NEUTRAL
    addend = point
    while s > 0:
        if s & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        s >>= 1
    return acc


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _P - 2, _P)
    x_aff = (x * z_inv) % _P
    y_aff = (y * z_inv) % _P
    encoded = bytearray(y_aff.to_bytes(32, "little"))
    if x_aff & 1:
        encoded[31] |= 0x80
    return bytes(encoded)


def _decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    sign = (raw[31] >> 7) & 1
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = _mod_sqrt_div(u, v)
    if x is None:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = (_P - x) % _P
    return (x, y, 1, (x * y) % _P)


def _points_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    clamped = bytearray(h[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    scalar = int.from_bytes(clamped, "little")
    return scalar, h[32:]


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    scalar, _ = _expand_seed(seed)
    return _encode_point(_scalar_mult(scalar, _BASE_POINT))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Produce a 64-byte deterministic RFC 8032 Ed25519 signature."""
    scalar, prefix = _expand_seed(seed)
    pub = _encode_point(_scalar_mult(scalar, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _encode_point(_scalar_mult(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_encoded + pub + message).digest(), "little") % _L
    s = (r + k * scalar) % _L
    return r_encoded + s.to_bytes(32, "little")


def _is_small_order(point: tuple[int, int, int, int]) -> bool:
    """Return True iff point has order dividing cofactor 8 (rejects neutral & 8 torsion points)."""
    p2 = _point_add(point, point)
    p4 = _point_add(p2, p2)
    p8 = _point_add(p4, p4)
    return _points_equal(p8, _NEUTRAL)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strictly verify a 64-byte RFC 8032 Ed25519 signature.

    Rejects:
      - Non-canonical encodings (y >= P, x == 0 with sign == 1)
      - Malleable scalars (S >= L)
      - Small-order / neutral torsion points for A or R (prevents zero-secret forgery!)
    """
    if len(public_key) != 32 or len(signature) != 64:
        return False
    pub_pt = _decode_point(public_key)
    r_pt = _decode_point(signature[:32])
    if pub_pt is None or r_pt is None:
        return False
    if _is_small_order(pub_pt) or _is_small_order(r_pt):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    lhs = _scalar_mult(s, _BASE_POINT)
    rhs = _point_add(r_pt, _scalar_mult(k, pub_pt))
    return _points_equal(lhs, rhs)


@dataclass(frozen=True)
class Ed25519Keypair:
    """Immutable Ed25519 sovereign keypair for signing quotes and settlement receipts."""

    key_id: str
    seed: bytes
    public_key: bytes

    @classmethod
    def generate(cls, key_id: str = "gate-key-v1") -> "Ed25519Keypair":
        seed = secrets.token_bytes(32)
        return cls.from_seed(seed, key_id=key_id)

    @classmethod
    def from_seed(cls, seed: bytes, key_id: str = "gate-key-v1") -> "Ed25519Keypair":
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        pub = ed25519_public_key_from_seed(seed)
        return cls(key_id=key_id, seed=seed, public_key=pub)

    @classmethod
    def from_seed_hex(cls, seed_hex: str, key_id: str = "gate-key-v1") -> "Ed25519Keypair":
        return cls.from_seed(bytes.fromhex(seed_hex), key_id=key_id)

    @property
    def public_key_hex(self) -> str:
        return self.public_key.hex()

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self.public_key).decode("ascii")

    def sign_bytes(self, payload: bytes) -> str:
        return ed25519_sign(self.seed, payload).hex()

    def sign_object(self, obj: Mapping[str, Any], domain: str) -> str:
        msg = domain_separated_bytes(domain, obj)
        return ed25519_sign(self.seed, msg).hex()


def _validate_json_value(value: Any) -> None:
    """Reject NaN/Infinity floats to keep canonical JSON strictly RFC-8785 deterministic."""
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float not permitted in canonical JSON: {value!r}")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON object keys must be strings, got {type(k).__name__}")
            _validate_json_value(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _validate_json_value(item)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj into deterministic UTF-8 canonical JSON bytes (sorted keys, no whitespace)."""
    _validate_json_value(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(obj: Any) -> str:
    return sha256_hex(canonical_json_bytes(obj))


def domain_separated_bytes(domain: str, obj: Mapping[str, Any]) -> bytes:
    """Bind a cryptographic domain separator to canonical JSON bytes to prevent cross-protocol replay."""
    if not domain or ":" not in domain:
        raise ValueError("Domain separator must be a non-empty namespaced string like 'tax-anyattention:v1:quote'")
    return domain.encode("utf-8") + b"\x00" + canonical_json_bytes(obj)


def verify_ed25519_object(
    public_key_hex: str,
    obj: Mapping[str, Any],
    domain: str,
    signature_hex: str,
) -> bool:
    try:
        pub = bytes.fromhex(public_key_hex)
        sig = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    try:
        msg = domain_separated_bytes(domain, obj)
    except (TypeError, ValueError):
        return False
    return ed25519_verify(pub, msg, sig)


def hmac_sha256_hex(secret: str | bytes, data: bytes) -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def verify_hmac_sha256(secret: str | bytes, data: bytes, expected_hex: str) -> bool:
    computed = hmac_sha256_hex(secret, data)
    return hmac.compare_digest(computed, expected_hex.lower())


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_unix() -> int:
    return int(datetime.now(timezone.utc).timestamp())
