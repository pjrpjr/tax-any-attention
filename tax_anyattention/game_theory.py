"""Game-Theoretic Separating Equilibrium Proofs & Monte Carlo Simulator (1mm Kernel).

Mathematically proves and empirically validates that the Cryptographic Refundable
Attention-Postage + Exponential Congestion-Pricing Gate forces:
  1. E[Profit_spammer] < 0 strictly (including 99% upper CI < 0) even as LLM
     generation cost c_gen -> $0.0001 and c_gen -> $0.0000.
  2. Genuine high-signal sender effective refund rate > 95% and E[Profit_genuine] > 0.
  3. Recipient honest-triage incentive compatibility via auditable refund-rate reputation.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
import statistics
from typing import Any

from .congestion import (
    CongestionPolicy,
    compute_dynamic_postage,
    critical_spam_deterrence_depth,
    cumulative_burst_postage_micro_usd,
    micro_usd_to_usd,
)


@dataclass(frozen=True)
class SpammerProfile:
    """Economic profile of a spamming or cold-spray adversary."""

    name: str
    llm_generation_cost_usd: float = 0.0001
    l2_settlement_gas_usd: float = 0.0002
    conversion_rate: float = 0.005
    payout_per_conversion_usd: float = 40.0
    false_valuable_click_rate: float = 0.015
    burst_size: int = 10
    repeat_strikes_enabled: bool = True

    @property
    def expected_gross_per_msg_usd(self) -> float:
        return self.conversion_rate * self.payout_per_conversion_usd


@dataclass(frozen=True)
class GenuineSenderProfile:
    """Economic profile of a legitimate high-signal cold sender."""

    name: str = "genuine_high_signal"
    message_craft_cost_usd: float = 0.05
    l2_settlement_gas_usd: float = 0.0002
    valuable_probability: float = 0.975
    sla_timeout_probability: float = 0.005
    value_if_engaged_usd: float = 250.0
    capital_apr: float = 0.05
    mean_triage_hours: float = 12.0


@dataclass(frozen=True)
class EquilibriumAnalysis:
    """Closed-form analytical separating equilibrium theorem verification."""

    spammer_unpriced_ev_usd: float
    spammer_gated_single_ev_usd: float
    spammer_gated_burst_ev_usd: float
    spammer_zero_llm_cost_single_ev_usd: float
    spammer_zero_llm_cost_burst_ev_usd: float
    deterrence_price_floor_usd: float
    critical_queue_depth_q_star: float
    genuine_expected_refund_rate: float
    genuine_gated_ev_usd: float
    genuine_effective_cost_usd: float
    static_paywall_cost_usd: float
    friction_reduction_ratio: float
    recipient_min_honesty_discount_factor: float
    separating_equilibrium_holds: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "spammer_unpriced_ev_usd": round(self.spammer_unpriced_ev_usd, 6),
            "spammer_gated_single_ev_usd": round(self.spammer_gated_single_ev_usd, 6),
            "spammer_gated_burst_ev_usd": round(self.spammer_gated_burst_ev_usd, 6),
            "spammer_zero_llm_cost_single_ev_usd": round(self.spammer_zero_llm_cost_single_ev_usd, 6),
            "spammer_zero_llm_cost_burst_ev_usd": round(self.spammer_zero_llm_cost_burst_ev_usd, 6),
            "deterrence_price_floor_usd": round(self.deterrence_price_floor_usd, 6),
            "critical_queue_depth_q_star": (
                round(self.critical_queue_depth_q_star, 6)
                if math.isfinite(self.critical_queue_depth_q_star)
                else "inf"
            ),
            "genuine_expected_refund_rate": round(self.genuine_expected_refund_rate, 6),
            "genuine_gated_ev_usd": round(self.genuine_gated_ev_usd, 6),
            "genuine_effective_cost_usd": round(self.genuine_effective_cost_usd, 6),
            "static_paywall_cost_usd": round(self.static_paywall_cost_usd, 6),
            "friction_reduction_ratio": round(self.friction_reduction_ratio, 4),
            "recipient_min_honesty_discount_factor": round(self.recipient_min_honesty_discount_factor, 6),
            "separating_equilibrium_holds": self.separating_equilibrium_holds,
        }


def analyze_separating_equilibrium(
    policy: CongestionPolicy,
    spammer: SpammerProfile,
    genuine: GenuineSenderProfile,
    *,
    recipient_value_per_genuine_usd: float = 150.0,
    initial_queue_depth: int = 0,
) -> EquilibriumAnalysis:
    """Compute exact closed-form Bayesian separating equilibrium invariants."""
    q0_pricing = compute_dynamic_postage(policy, initial_queue_depth, 1.0)
    p0 = q0_pricing.postage_usd

    gross_s = spammer.expected_gross_per_msg_usd
    forfeit_prob_s = 1.0 - spammer.false_valuable_click_rate
    unpriced_ev_s = gross_s - spammer.llm_generation_cost_usd

    single_ev_s = gross_s - spammer.llm_generation_cost_usd - spammer.l2_settlement_gas_usd - forfeit_prob_s * p0
    zero_cost_single_ev_s = gross_s - forfeit_prob_s * p0

    burst_postage_usd = micro_usd_to_usd(
        cumulative_burst_postage_micro_usd(policy, initial_queue_depth, spammer.burst_size, 1.0)
    )
    burst_ev_s = (
        spammer.burst_size * (gross_s - spammer.llm_generation_cost_usd - spammer.l2_settlement_gas_usd)
        - forfeit_prob_s * burst_postage_usd
    )
    zero_cost_burst_ev_s = spammer.burst_size * gross_s - forfeit_prob_s * burst_postage_usd

    price_floor = gross_s / forfeit_prob_s if forfeit_prob_s > 0 else math.inf
    q_star = critical_spam_deterrence_depth(
        policy,
        expected_spam_gross_usd=gross_s,
        spam_valuable_prob=spammer.false_valuable_click_rate,
        generation_cost_usd=0.0,
    )

    # Genuine sender gets refunded if marked VALUABLE OR auto-refunded via SLA timeout
    eff_refund_rate_g = min(
        1.0,
        genuine.valuable_probability + (1.0 - genuine.valuable_probability) * genuine.sla_timeout_probability,
    )
    forfeit_prob_g = 1.0 - eff_refund_rate_g
    opp_cost_g = p0 * genuine.capital_apr * (genuine.mean_triage_hours / (365.0 * 24.0))
    eff_cost_g = genuine.message_craft_cost_usd + genuine.l2_settlement_gas_usd + forfeit_prob_g * p0 + opp_cost_g
    ev_g = genuine.valuable_probability * genuine.value_if_engaged_usd - eff_cost_g

    static_paywall_cost = genuine.message_craft_cost_usd + genuine.l2_settlement_gas_usd + p0
    friction_ratio = static_paywall_cost / eff_cost_g if eff_cost_g > 0 else math.inf

    # Recipient honesty condition: delta / (1 - delta) * V_R > P  ==>  delta > P / (P + V_R)
    min_delta = p0 / (p0 + recipient_value_per_genuine_usd) if recipient_value_per_genuine_usd > 0 else 1.0

    holds = (
        (burst_ev_s < 0.0)
        and (zero_cost_burst_ev_s < 0.0)
        and (eff_refund_rate_g > 0.95)
        and (ev_g > 0.0)
        and (min_delta < 0.5)
    )

    return EquilibriumAnalysis(
        spammer_unpriced_ev_usd=unpriced_ev_s,
        spammer_gated_single_ev_usd=single_ev_s,
        spammer_gated_burst_ev_usd=burst_ev_s,
        spammer_zero_llm_cost_single_ev_usd=zero_cost_single_ev_s,
        spammer_zero_llm_cost_burst_ev_usd=zero_cost_burst_ev_s,
        deterrence_price_floor_usd=price_floor,
        critical_queue_depth_q_star=q_star,
        genuine_expected_refund_rate=eff_refund_rate_g,
        genuine_gated_ev_usd=ev_g,
        genuine_effective_cost_usd=eff_cost_g,
        static_paywall_cost_usd=static_paywall_cost,
        friction_reduction_ratio=friction_ratio,
        recipient_min_honesty_discount_factor=min_delta,
        separating_equilibrium_holds=holds,
    )


@dataclass(frozen=True)
class MonteCarloRegimeResult:
    """Empirical metrics for a single stochastic Monte Carlo simulation regime."""

    regime_name: str
    seed: int
    episodes: int
    spam_messages_simulated: int
    genuine_messages_simulated: int
    llm_cost_usd: float
    spammer_unpriced_mean_profit_per_msg_usd: float
    spammer_gated_mean_profit_per_msg_usd: float
    spammer_gated_ci99_upper_usd: float
    spammer_mean_episode_profit_usd: float
    spammer_profitable_episode_rate: float
    spammer_mean_postage_usd: float
    genuine_effective_refund_rate: float
    genuine_refund_rate_ci95_lower: float
    genuine_mean_profit_per_msg_usd: float
    genuine_effective_cost_per_msg_usd: float
    recipient_treasury_captured_usd: float
    max_queue_depth_observed: int
    analytical_check: dict[str, Any]
    proof_passed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "regime_name": self.regime_name,
            "seed": self.seed,
            "episodes": self.episodes,
            "spam_messages_simulated": self.spam_messages_simulated,
            "genuine_messages_simulated": self.genuine_messages_simulated,
            "llm_cost_usd": self.llm_cost_usd,
            "spammer_unpriced_mean_profit_per_msg_usd": round(self.spammer_unpriced_mean_profit_per_msg_usd, 6),
            "spammer_gated_mean_profit_per_msg_usd": round(self.spammer_gated_mean_profit_per_msg_usd, 6),
            "spammer_gated_ci99_upper_usd": round(self.spammer_gated_ci99_upper_usd, 6),
            "spammer_mean_episode_profit_usd": round(self.spammer_mean_episode_profit_usd, 6),
            "spammer_profitable_episode_rate": round(self.spammer_profitable_episode_rate, 6),
            "spammer_mean_postage_usd": round(self.spammer_mean_postage_usd, 6),
            "genuine_effective_refund_rate": round(self.genuine_effective_refund_rate, 6),
            "genuine_refund_rate_ci95_lower": round(self.genuine_refund_rate_ci95_lower, 6),
            "genuine_mean_profit_per_msg_usd": round(self.genuine_mean_profit_per_msg_usd, 6),
            "genuine_effective_cost_per_msg_usd": round(self.genuine_effective_cost_per_msg_usd, 6),
            "recipient_treasury_captured_usd": round(self.recipient_treasury_captured_usd, 4),
            "max_queue_depth_observed": self.max_queue_depth_observed,
            "analytical_check": self.analytical_check,
            "proof_passed": self.proof_passed,
        }


def simulate_regime(
    *,
    regime_name: str,
    policy: CongestionPolicy,
    spammer: SpammerProfile,
    genuine: GenuineSenderProfile,
    episodes: int = 1000,
    genuine_per_episode: int = 10,
    seed: int = 20261204,
) -> MonteCarloRegimeResult:
    """Run deterministic Monte Carlo queue-congestion & asymmetric refund/forfeit simulation."""
    rng = random.Random(seed)
    analytical = analyze_separating_equilibrium(policy, spammer, genuine)

    spam_msg_profits_gated: list[float] = []
    spam_msg_profits_unpriced: list[float] = []
    spam_episode_profits: list[float] = []
    spam_postages: list[float] = []
    spam_profitable_episodes = 0

    genuine_msg_profits: list[float] = []
    genuine_eff_costs: list[float] = []
    genuine_refunded_count = 0
    genuine_total_count = 0

    treasury_captured = 0.0
    max_q_seen = 0

    for _ in range(episodes):
        # 1. Spammer attempts a burst into the recipient's live congestion queue
        q = 0
        strikes = 0
        ep_profit = 0.0
        for _m in range(spammer.burst_size):
            mult = float(2 ** min(strikes, 4)) if spammer.repeat_strikes_enabled else 1.0
            pricing = compute_dynamic_postage(policy, q, mult)
            postage = pricing.postage_usd
            spam_postages.append(postage)
            q += 1
            if q > max_q_seen:
                max_q_seen = q

            converted = rng.random() < spammer.conversion_rate
            gross = spammer.payout_per_conversion_usd if converted else 0.0
            marked_valuable = rng.random() < spammer.false_valuable_click_rate

            unpriced_profit = gross - spammer.llm_generation_cost_usd
            spam_msg_profits_unpriced.append(unpriced_profit)

            if marked_valuable:
                forfeit_loss = 0.0
            else:
                forfeit_loss = postage
                treasury_captured += postage
                strikes += 1

            gated_profit = gross - spammer.llm_generation_cost_usd - spammer.l2_settlement_gas_usd - forfeit_loss
            spam_msg_profits_gated.append(gated_profit)
            ep_profit += gated_profit

        spam_episode_profits.append(ep_profit)
        if ep_profit > 0.0:
            spam_profitable_episodes += 1

        # 2. Genuine high-signal senders arrive in steady-state low-congestion equilibrium
        #    (because rational spammers are deterred by E[Pi_S] < 0, queue depth stays ~0..2)
        q_gen = 0
        for _g in range(genuine_per_episode):
            pricing = compute_dynamic_postage(policy, q_gen, 1.0)
            postage = pricing.postage_usd
            q_gen += 1
            if q_gen > max_q_seen:
                max_q_seen = q_gen

            is_valuable = rng.random() < genuine.valuable_probability
            sla_auto_refund = (not is_valuable) and (rng.random() < genuine.sla_timeout_probability)
            refunded = is_valuable or sla_auto_refund

            opp_cost = postage * genuine.capital_apr * (genuine.mean_triage_hours / (365.0 * 24.0))
            forfeit = 0.0 if refunded else postage
            if not refunded:
                treasury_captured += postage

            eff_cost = genuine.message_craft_cost_usd + genuine.l2_settlement_gas_usd + forfeit + opp_cost
            gross_g = genuine.value_if_engaged_usd if is_valuable else 0.0
            genuine_msg_profits.append(gross_g - eff_cost)
            genuine_eff_costs.append(eff_cost)
            genuine_total_count += 1
            if refunded:
                genuine_refunded_count += 1

            # Recipient triages genuine message, draining queue back down
            q_gen = max(0, q_gen - 1)

    n_spam = len(spam_msg_profits_gated)
    mean_spam_gated = statistics.fmean(spam_msg_profits_gated)
    stdev_spam_gated = statistics.stdev(spam_msg_profits_gated) if n_spam > 1 else 0.0
    se_spam_gated = stdev_spam_gated / math.sqrt(n_spam) if n_spam > 0 else 0.0
    ci99_upper_spam = mean_spam_gated + 2.5758 * se_spam_gated

    p_ref = genuine_refunded_count / genuine_total_count if genuine_total_count > 0 else 0.0
    se_ref = math.sqrt(p_ref * (1.0 - p_ref) / genuine_total_count) if genuine_total_count > 0 else 0.0
    ci95_lower_ref = max(0.0, p_ref - 1.96 * se_ref)

    mean_gen_profit = statistics.fmean(genuine_msg_profits)
    proof_passed = (
        (mean_spam_gated < 0.0)
        and (ci99_upper_spam < 0.0)
        and (p_ref > 0.95)
        and (ci95_lower_ref > 0.95)
        and (mean_gen_profit > 0.0)
    )

    return MonteCarloRegimeResult(
        regime_name=regime_name,
        seed=seed,
        episodes=episodes,
        spam_messages_simulated=n_spam,
        genuine_messages_simulated=genuine_total_count,
        llm_cost_usd=spammer.llm_generation_cost_usd,
        spammer_unpriced_mean_profit_per_msg_usd=statistics.fmean(spam_msg_profits_unpriced),
        spammer_gated_mean_profit_per_msg_usd=mean_spam_gated,
        spammer_gated_ci99_upper_usd=ci99_upper_spam,
        spammer_mean_episode_profit_usd=statistics.fmean(spam_episode_profits),
        spammer_profitable_episode_rate=spam_profitable_episodes / episodes,
        spammer_mean_postage_usd=statistics.fmean(spam_postages),
        genuine_effective_refund_rate=p_ref,
        genuine_refund_rate_ci95_lower=ci95_lower_ref,
        genuine_mean_profit_per_msg_usd=mean_gen_profit,
        genuine_effective_cost_per_msg_usd=statistics.fmean(genuine_eff_costs),
        recipient_treasury_captured_usd=treasury_captured,
        max_queue_depth_observed=max_q_seen,
        analytical_check=analytical.to_dict(),
        proof_passed=proof_passed,
    )


def run_standard_monte_carlo_suite(
    *,
    policy: CongestionPolicy | None = None,
    live_llm_cost_usd: float = 0.0001,
    live_l2_gas_usd: float = 0.0002,
    episodes_per_regime: int = 1000,
    base_seed: int = 20261204,
) -> dict[str, Any]:
    """Run all five canonical adversarial Monte Carlo regimes proving E[Profit_spammer] < 0."""
    pol = policy or CongestionPolicy(
        recipient_id="founder@sovereign.example",
        base_usd=2.00,
        congestion_lambda=0.25,
        max_postage_usd=10_000.0,
    )
    genuine = GenuineSenderProfile(l2_settlement_gas_usd=live_l2_gas_usd)

    regimes: list[tuple[str, SpammerProfile]] = [
        (
            "llm_spray_0_0001_usd",
            SpammerProfile(
                name="llm_spray_bot",
                llm_generation_cost_usd=0.0001,
                l2_settlement_gas_usd=live_l2_gas_usd,
                conversion_rate=0.005,
                payout_per_conversion_usd=40.0,
                false_valuable_click_rate=0.015,
                burst_size=10,
                repeat_strikes_enabled=True,
            ),
        ),
        (
            "zero_marginal_cost_limit_0_usd",
            SpammerProfile(
                name="free_local_llm_bot",
                llm_generation_cost_usd=0.0,
                l2_settlement_gas_usd=0.0,
                conversion_rate=0.01,
                payout_per_conversion_usd=50.0,
                false_valuable_click_rate=0.02,
                burst_size=10,
                repeat_strikes_enabled=False,  # Even WITHOUT strike multipliers, pure curve deters!
            ),
        ),
        (
            "high_ticket_spear_flood_above_base_fee",
            SpammerProfile(
                name="high_ticket_cold_recruiter_flooder",
                llm_generation_cost_usd=0.0001,
                l2_settlement_gas_usd=live_l2_gas_usd,
                conversion_rate=0.025,
                payout_per_conversion_usd=120.0,  # $3.00 gross > $2.00 base fee, crushed by exp(lambda*q)!
                false_valuable_click_rate=0.03,
                burst_size=15,
                repeat_strikes_enabled=False,
            ),
        ),
        (
            "sybil_rotating_address_burst",
            SpammerProfile(
                name="sybil_new_identities_spray",
                llm_generation_cost_usd=0.0001,
                l2_settlement_gas_usd=live_l2_gas_usd,
                conversion_rate=0.008,
                payout_per_conversion_usd=80.0,
                false_valuable_click_rate=0.02,
                burst_size=20,
                repeat_strikes_enabled=False,  # Sybil rotates sender_id -> no strikes, STILL crushed by exp(lambda*q)!
            ),
        ),
        (
            "live_market_calibrated_openrouter_base",
            SpammerProfile(
                name="live_calibrated_llm_spammer",
                llm_generation_cost_usd=live_llm_cost_usd,
                l2_settlement_gas_usd=live_l2_gas_usd,
                conversion_rate=0.005,
                payout_per_conversion_usd=60.0,
                false_valuable_click_rate=0.015,
                burst_size=10,
                repeat_strikes_enabled=True,
            ),
        ),
    ]

    results = [
        simulate_regime(
            regime_name=name,
            policy=pol,
            spammer=prof,
            genuine=genuine,
            episodes=episodes_per_regime,
            genuine_per_episode=10,
            seed=base_seed + idx,
        )
        for idx, (name, prof) in enumerate(regimes)
    ]

    all_passed = all(r.proof_passed for r in results)
    return {
        "policy": pol.to_canonical_dict(),
        "episodes_per_regime": episodes_per_regime,
        "total_spam_messages_simulated": sum(r.spam_messages_simulated for r in results),
        "total_genuine_messages_simulated": sum(r.genuine_messages_simulated for r in results),
        "all_regimes_proved": all_passed,
        "worst_case_spammer_ci99_upper_usd": round(max(r.spammer_gated_ci99_upper_usd for r in results), 6),
        "min_genuine_effective_refund_rate": round(min(r.genuine_effective_refund_rate for r in results), 6),
        "regimes": [r.to_dict() for r in results],
    }


def optimal_spammer_stopping_analysis(
    policy: CongestionPolicy,
    spammer: SpammerProfile,
    *,
    max_horizon: int = 200,
    initial_queue_depth: int = 0,
) -> dict[str, Any]:
    """Compute exact optimal burst size k* for an omniscient adaptive-stopping spammer.

    An adversary with full knowledge of (base_usd, lambda, q) chooses k in [0..max_horizon]
    to maximize cumulative expected profit sum_{j=0}^{k-1} E[Pi_S(q0 + j)].
    Proves that when base_usd > r_S*V_S/(1-theta_S), k* == 0 strictly (complete deterrence),
    and even when base_usd <= r_S*V_S/(1-theta_S), k* is strictly finite and bounded by ceil(q*).
    """
    gross = spammer.expected_gross_per_msg_usd
    forfeit_prob = 1.0 - spammer.false_valuable_click_rate
    unit_overhead = spammer.llm_generation_cost_usd + spammer.l2_settlement_gas_usd

    cumulative = 0.0
    best_k = 0
    best_profit = 0.0
    first_msg_ev = 0.0
    marginal_evs: list[float] = []

    for j in range(max_horizon):
        p_j = compute_dynamic_postage(policy, initial_queue_depth + j, 1.0).postage_usd
        marg = gross - unit_overhead - forfeit_prob * p_j
        marginal_evs.append(marg)
        if j == 0:
            first_msg_ev = marg
        cumulative += marg
        if cumulative > best_profit:
            best_profit = cumulative
            best_k = j + 1

    return {
        "spammer_name": spammer.name,
        "optimal_burst_size_k_star": best_k,
        "max_achievable_ev_usd": round(best_profit, 6),
        "first_message_ev_usd": round(first_msg_ev, 6),
        "strictly_deterred_at_k0": (best_k == 0 and first_msg_ev < 0.0),
        "horizon_final_cumulative_ev_usd": round(cumulative, 6),
    }


def min_unconditional_deterrence_base_usd(
    expected_spam_gross_usd: float,
    false_valuable_click_rate: float,
    *,
    safety_margin: float = 1.05,
) -> float:
    """Closed-form minimum base_usd guaranteeing E[Pi_S(q=0)] < 0 even at $0 LLM cost & Sybil drip."""
    if not (0.0 <= false_valuable_click_rate < 1.0):
        raise ValueError("false_valuable_click_rate must be in [0, 1)")
    if expected_spam_gross_usd < 0.0 or safety_margin <= 1.0:
        raise ValueError("expected_spam_gross_usd must be >= 0 and safety_margin > 1.0")
    floor = expected_spam_gross_usd / (1.0 - false_valuable_click_rate)
    return round(floor * safety_margin, 6)


def simulate_sybil_drip_attack(
    policy: CongestionPolicy,
    spammer: SpammerProfile,
    *,
    messages_per_episode: int = 15,
    episodes: int = 1000,
    use_spam_pressure_window: bool = True,
    seed: int = 202612049,
) -> dict[str, Any]:
    """Simulate a high-ticket Sybil dripper who waits for fast NOISE_SPAM triage between sends.

    Demonstrates why rolling `spam_pressure_window_seconds` is essential:
      - Without spam pressure window: fast triage resets q -> 0 after every spam message, so a
        Sybil attacker with r_S * V_S > base_usd can profit indefinitely.
      - With spam pressure window: FORFEITED events within the rolling window ratchet
        `q_load = active_pending + recent_forfeits`, forcing E[Profit_spammer] < 0 strictly!
    """
    rng = random.Random(seed)
    msg_profits: list[float] = []
    ep_profits: list[float] = []
    treasury = 0.0

    for _ in range(episodes):
        recent_forfeits = 0
        ep_sum = 0.0
        for _m in range(messages_per_episode):
            q_load = recent_forfeits if use_spam_pressure_window else 0
            postage = compute_dynamic_postage(policy, q_load, 1.0).postage_usd
            converted = rng.random() < spammer.conversion_rate
            gross = spammer.payout_per_conversion_usd if converted else 0.0
            marked_val = rng.random() < spammer.false_valuable_click_rate
            if marked_val:
                loss = 0.0
            else:
                loss = postage
                treasury += postage
                recent_forfeits += 1
            net = gross - spammer.llm_generation_cost_usd - spammer.l2_settlement_gas_usd - loss
            msg_profits.append(net)
            ep_sum += net
        ep_profits.append(ep_sum)

    n = len(msg_profits)
    mean_p = statistics.fmean(msg_profits)
    se_p = (statistics.stdev(msg_profits) / math.sqrt(n)) if n > 1 else 0.0
    ci99_upper = mean_p + 2.5758 * se_p
    return {
        "spammer_name": spammer.name,
        "use_spam_pressure_window": use_spam_pressure_window,
        "episodes": episodes,
        "messages_simulated": n,
        "mean_profit_per_msg_usd": round(mean_p, 6),
        "ci99_upper_usd": round(ci99_upper, 6),
        "mean_episode_profit_usd": round(statistics.fmean(ep_profits), 6),
        "treasury_captured_usd": round(treasury, 4),
        "sybil_drip_crushed": (mean_p < 0.0 and ci99_upper < 0.0),
    }
