"""Exponential Congestion-Pricing & Capacity-Metering Kernel (1mm Diamond Core).

Implements the exact attention-postage curve:
    fee_usd(q) = base_usd * exp(lambda * q_eff) * reputation_multiplier
where q_eff = max(0, queue_depth - idle_capacity_buffer), computed in exact
50-digit Decimal arithmetic and quantized upward to integer micro-USD
(1 USD == 1,000,000 micro_usd == 1,000,000 Base USDC atomic units).

Fuses WISH-V3-18 (Monetize-AnyIdle) capacity-metering semantics via
`idle_capacity_buffer` and `capacity_window_seconds`.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, ROUND_CEILING, localcontext
import math
from typing import Any

MICRO_USD_PER_USD = 1_000_000
DEFAULT_MAX_POSTAGE_MICRO_USD = 10_000 * MICRO_USD_PER_USD  # $10,000 cap avoids IEEE/Decimal overflow
_MAX_SAFE_EXPONENT = Decimal("50")  # exp(50) > 5.18e21 > any reasonable postage cap


def _require_non_bool_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite real number, not {type(value).__name__}")
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite")
    return val


def _require_non_bool_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, not {type(value).__name__}")
    return int(value)


def usd_to_micro_usd(amount_usd: float | Decimal | int) -> int:
    """Convert USD amount to exact integer micro-USD using ceiling quantization."""
    if isinstance(amount_usd, bool):
        raise ValueError("amount_usd must not be bool")
    if isinstance(amount_usd, float) and not math.isfinite(amount_usd):
        raise ValueError("amount_usd must be finite")
    dec = Decimal(str(amount_usd))
    if dec < 0:
        raise ValueError("amount_usd must be non-negative")
    with localcontext() as ctx:
        ctx.prec = 50
        return int((dec * Decimal(MICRO_USD_PER_USD)).to_integral_value(rounding=ROUND_CEILING))


def micro_usd_to_usd(micro_usd: int) -> float:
    """Convert integer micro-USD to exact 6-decimal float USD representation."""
    return round(micro_usd / MICRO_USD_PER_USD, 6)


def micro_usd_to_decimal_str(micro_usd: int) -> str:
    """Render integer micro-USD as exact decimal string (e.g., '2.000000')."""
    sign = "-" if micro_usd < 0 else ""
    abs_val = abs(micro_usd)
    whole, frac = divmod(abs_val, MICRO_USD_PER_USD)
    return f"{sign}{whole}.{frac:06d}"


@dataclass(frozen=True)
class CongestionPolicy:
    """Sovereign recipient attention-pricing and anti-spam congestion parameters."""

    recipient_id: str
    base_usd: float = 2.00
    congestion_lambda: float = 0.25
    max_postage_usd: float = 10_000.0
    idle_capacity_buffer: int = 0
    capacity_window_seconds: int = 86_400
    spam_pressure_window_seconds: int = 0
    sla_auto_refund_seconds: int = 7 * 86_400
    quote_ttl_seconds: int = 300
    hashcash_base_bits: int = 16
    hashcash_alpha_per_depth: float = 0.25
    hashcash_max_bits: int = 24
    pay_to_evm_address: str = "0x000000000000000000000000000000000000dEaD"
    x402_network: str = "eip155:8453"
    x402_asset: str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"  # Base Mainnet USDC
    creem_product_id: str = "prod_tax_anyattention_postage_v1"
    allowlist_domains: tuple[str, ...] = ()
    allowlist_senders: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.recipient_id, str) or not self.recipient_id.strip():
            raise ValueError("recipient_id must be non-empty")
        base_v = _require_non_bool_number(self.base_usd, "base_usd")
        if base_v <= 0:
            raise ValueError("base_usd must be finite and strictly positive")
        lam_v = _require_non_bool_number(self.congestion_lambda, "congestion_lambda")
        if lam_v < 0:
            raise ValueError("congestion_lambda must be finite and >= 0")
        max_v = _require_non_bool_number(self.max_postage_usd, "max_postage_usd")
        if max_v < base_v:
            raise ValueError("max_postage_usd must be finite and >= base_usd")
        if _require_non_bool_int(self.idle_capacity_buffer, "idle_capacity_buffer") < 0:
            raise ValueError("idle_capacity_buffer must be >= 0")
        if _require_non_bool_int(self.capacity_window_seconds, "capacity_window_seconds") <= 0:
            raise ValueError("capacity_window_seconds must be > 0")
        if _require_non_bool_int(self.spam_pressure_window_seconds, "spam_pressure_window_seconds") < 0:
            raise ValueError("spam_pressure_window_seconds must be >= 0")
        if _require_non_bool_int(self.sla_auto_refund_seconds, "sla_auto_refund_seconds") <= 0:
            raise ValueError("sla_auto_refund_seconds must be > 0")
        if _require_non_bool_int(self.quote_ttl_seconds, "quote_ttl_seconds") <= 0:
            raise ValueError("quote_ttl_seconds must be > 0")
        hb = _require_non_bool_int(self.hashcash_base_bits, "hashcash_base_bits")
        hm = _require_non_bool_int(self.hashcash_max_bits, "hashcash_max_bits")
        if not (0 <= hb <= hm <= 32):
            raise ValueError("hashcash bits must satisfy 0 <= base <= max <= 32")
        alpha_v = _require_non_bool_number(self.hashcash_alpha_per_depth, "hashcash_alpha_per_depth")
        if alpha_v < 0:
            raise ValueError("hashcash_alpha_per_depth must be finite and >= 0")

    @property
    def base_micro_usd(self) -> int:
        return usd_to_micro_usd(self.base_usd)

    @property
    def max_postage_micro_usd(self) -> int:
        return usd_to_micro_usd(self.max_postage_usd)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CongestionPolicy":
        return cls(
            recipient_id=str(data["recipient_id"]),
            base_usd=_require_non_bool_number(data.get("base_usd", 2.00), "base_usd"),
            congestion_lambda=_require_non_bool_number(data.get("congestion_lambda", 0.25), "congestion_lambda"),
            max_postage_usd=_require_non_bool_number(data.get("max_postage_usd", 10_000.0), "max_postage_usd"),
            idle_capacity_buffer=_require_non_bool_int(data.get("idle_capacity_buffer", 0), "idle_capacity_buffer"),
            capacity_window_seconds=_require_non_bool_int(data.get("capacity_window_seconds", 86_400), "capacity_window_seconds"),
            spam_pressure_window_seconds=_require_non_bool_int(data.get("spam_pressure_window_seconds", 0), "spam_pressure_window_seconds"),
            sla_auto_refund_seconds=_require_non_bool_int(data.get("sla_auto_refund_seconds", 7 * 86_400), "sla_auto_refund_seconds"),
            quote_ttl_seconds=_require_non_bool_int(data.get("quote_ttl_seconds", 300), "quote_ttl_seconds"),
            hashcash_base_bits=_require_non_bool_int(data.get("hashcash_base_bits", 16), "hashcash_base_bits"),
            hashcash_alpha_per_depth=_require_non_bool_number(data.get("hashcash_alpha_per_depth", 0.25), "hashcash_alpha_per_depth"),
            hashcash_max_bits=_require_non_bool_int(data.get("hashcash_max_bits", 24), "hashcash_max_bits"),
            pay_to_evm_address=str(data.get("pay_to_evm_address", "0x000000000000000000000000000000000000dEaD")),
            x402_network=str(data.get("x402_network", "eip155:8453")),
            x402_asset=str(data.get("x402_asset", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")),
            creem_product_id=str(data.get("creem_product_id", "prod_tax_anyattention_postage_v1")),
            allowlist_domains=tuple(str(d).lower().strip() for d in data.get("allowlist_domains", ())),
            allowlist_senders=tuple(str(s).lower().strip() for s in data.get("allowlist_senders", ())),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "recipient_id": self.recipient_id,
            "base_usd": self.base_usd,
            "base_micro_usd": self.base_micro_usd,
            "congestion_lambda": self.congestion_lambda,
            "max_postage_usd": self.max_postage_usd,
            "idle_capacity_buffer": self.idle_capacity_buffer,
            "capacity_window_seconds": self.capacity_window_seconds,
            "spam_pressure_window_seconds": self.spam_pressure_window_seconds,
            "sla_auto_refund_seconds": self.sla_auto_refund_seconds,
            "quote_ttl_seconds": self.quote_ttl_seconds,
            "hashcash_base_bits": self.hashcash_base_bits,
            "hashcash_alpha_per_depth": self.hashcash_alpha_per_depth,
            "hashcash_max_bits": self.hashcash_max_bits,
            "pay_to_evm_address": self.pay_to_evm_address,
            "x402_network": self.x402_network,
            "x402_asset": self.x402_asset,
            "creem_product_id": self.creem_product_id,
            "allowlist_domains": list(self.allowlist_domains),
            "allowlist_senders": list(self.allowlist_senders),
        }


@dataclass(frozen=True)
class CongestionQuoteComputation:
    """Deterministic pricing computation output for a single queue state."""

    queue_depth: int
    effective_depth: int
    reputation_multiplier: float
    postage_micro_usd: int
    postage_usd: float
    postage_usd_exact: str
    required_hashcash_bits: int
    congestion_multiplier: float
    is_capped: bool


def compute_dynamic_postage(
    policy: CongestionPolicy,
    queue_depth: int,
    reputation_multiplier: float = 1.0,
) -> CongestionQuoteComputation:
    """Compute exact dynamic postage in integer micro-USD along fee = base_usd * exp(lambda * q_eff).

    Invariants enforced:
      1. Monotonic non-decreasing in queue_depth and congestion_lambda.
      2. Overflow-safe for arbitrarily large queue_depth (clamps cleanly to max_postage_micro_usd).
      3. Zero postage iff explicit sovereign allowlist bypass (reputation_multiplier == 0.0).
      4. Deterministic 50-digit Decimal arithmetic rounded upward (ROUND_CEILING) to micro-USD.
    """
    if isinstance(queue_depth, bool) or not isinstance(queue_depth, int) or queue_depth < 0:
        raise ValueError("queue_depth must be a non-negative integer")
    rep_mult = _require_non_bool_number(reputation_multiplier, "reputation_multiplier")
    if rep_mult < 0:
        raise ValueError("reputation_multiplier must be finite and >= 0")

    effective_depth = max(0, queue_depth - policy.idle_capacity_buffer)
    required_bits = min(
        policy.hashcash_max_bits,
        policy.hashcash_base_bits + int(math.floor(policy.hashcash_alpha_per_depth * effective_depth)),
    )

    if reputation_multiplier == 0.0:
        return CongestionQuoteComputation(
            queue_depth=queue_depth,
            effective_depth=effective_depth,
            reputation_multiplier=0.0,
            postage_micro_usd=0,
            postage_usd=0.0,
            postage_usd_exact="0.000000",
            required_hashcash_bits=0,
            congestion_multiplier=1.0,
            is_capped=False,
        )

    cap_micro = policy.max_postage_micro_usd
    base_micro = policy.base_micro_usd

    with localcontext() as ctx:
        ctx.prec = 50
        lam = Decimal(str(policy.congestion_lambda))
        exponent = lam * Decimal(effective_depth)
        rep = Decimal(str(reputation_multiplier))

        if exponent > _MAX_SAFE_EXPONENT:
            micro = cap_micro
            is_capped = True
            cong_mult = float(Decimal(cap_micro) / Decimal(base_micro))
        else:
            exp_val = exponent.exp()
            raw_micro = Decimal(base_micro) * exp_val * rep
            ceil_micro = int(raw_micro.to_integral_value(rounding=ROUND_CEILING))
            if ceil_micro >= cap_micro:
                micro = cap_micro
                is_capped = True
            else:
                micro = max(1, ceil_micro)
                is_capped = False
            cong_mult = float(round(exp_val, 8))

    return CongestionQuoteComputation(
        queue_depth=queue_depth,
        effective_depth=effective_depth,
        reputation_multiplier=reputation_multiplier,
        postage_micro_usd=micro,
        postage_usd=micro_usd_to_usd(micro),
        postage_usd_exact=micro_usd_to_decimal_str(micro),
        required_hashcash_bits=required_bits,
        congestion_multiplier=cong_mult,
        is_capped=is_capped,
    )


def cumulative_burst_postage_micro_usd(
    policy: CongestionPolicy,
    start_queue_depth: int,
    burst_count: int,
    reputation_multiplier: float = 1.0,
) -> int:
    """Exact total postage required to flood `burst_count` consecutive messages into the queue."""
    if start_queue_depth < 0 or burst_count < 0:
        raise ValueError("start_queue_depth and burst_count must be >= 0")
    total = 0
    for offset in range(burst_count):
        q = compute_dynamic_postage(policy, start_queue_depth + offset, reputation_multiplier)
        total += q.postage_micro_usd
    return total


def critical_spam_deterrence_depth(
    policy: CongestionPolicy,
    expected_spam_gross_usd: float,
    spam_valuable_prob: float,
    generation_cost_usd: float = 0.0,
) -> float:
    """Closed-form critical queue depth q* beyond which spammer E[Profit] < 0 strictly.

    Spammer expected profit at effective queue depth q_eff:
        E[Pi_S(q)] = expected_spam_gross_usd - generation_cost_usd - (1 - spam_valuable_prob) * base_usd * exp(lambda * q_eff)

    Returns 0.0 if spammer E[Profit] is already strictly negative at q = 0 (unconditional deterrence).
    Returns math.inf if lambda == 0 and base_usd fails single-message deterrence, or spam_valuable_prob >= 1.
    """
    if not (0.0 <= spam_valuable_prob < 1.0):
        return math.inf
    net_gross = expected_spam_gross_usd - generation_cost_usd
    if net_gross <= 0.0:
        return 0.0
    required_postage = net_gross / (1.0 - spam_valuable_prob)
    if policy.base_usd > required_postage:
        return 0.0
    if policy.congestion_lambda == 0.0:
        return math.inf
    ratio = required_postage / policy.base_usd
    q_eff_star = math.log(ratio) / policy.congestion_lambda
    return float(policy.idle_capacity_buffer) + max(0.0, q_eff_star)
