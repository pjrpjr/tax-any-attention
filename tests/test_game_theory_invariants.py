"""Game-theoretic separating equilibrium & Monte Carlo proof invariant tests."""

from __future__ import annotations

import unittest

from tax_anyattention.congestion import CongestionPolicy
from tax_anyattention.game_theory import (
    GenuineSenderProfile,
    SpammerProfile,
    analyze_separating_equilibrium,
    run_standard_monte_carlo_suite,
)


class TestGameTheoryInvariants(unittest.TestCase):
    def test_closed_form_separating_equilibrium_even_at_zero_llm_cost(self) -> None:
        policy = CongestionPolicy(
            recipient_id="founder@example.com",
            base_usd=2.0,
            congestion_lambda=0.25,
        )
        spammer = SpammerProfile(
            name="ultra_cheap_llm_spammer",
            llm_generation_cost_usd=0.0001,
            l2_settlement_gas_usd=0.0002,
            conversion_rate=0.005,
            payout_per_conversion_usd=40.0,
            false_valuable_click_rate=0.015,
            burst_size=10,
        )
        genuine = GenuineSenderProfile(valuable_probability=0.975, sla_timeout_probability=0.005)
        eq = analyze_separating_equilibrium(policy, spammer, genuine)

        # Without our gate, spammer profit is strictly positive (asymmetric attention destruction)
        self.assertGreater(eq.spammer_unpriced_ev_usd, 0.0)
        # With Tax-AnyAttention, spammer EV is strictly negative at $0.0001 AND at $0.0000 limit!
        self.assertLess(eq.spammer_gated_single_ev_usd, 0.0)
        self.assertLess(eq.spammer_gated_burst_ev_usd, 0.0)
        self.assertLess(eq.spammer_zero_llm_cost_single_ev_usd, 0.0)
        self.assertLess(eq.spammer_zero_llm_cost_burst_ev_usd, 0.0)
        # Genuine sender retains >95% effective refund rate and >>10x lower friction than static paywall
        self.assertGreater(eq.genuine_expected_refund_rate, 0.95)
        self.assertGreater(eq.genuine_gated_ev_usd, 0.0)
        self.assertGreater(eq.friction_reduction_ratio, 10.0)
        # Recipient honesty discount factor threshold is tiny (< 5%)
        self.assertLess(eq.recipient_min_honesty_discount_factor, 0.05)
        self.assertTrue(eq.separating_equilibrium_holds)

    def test_high_ticket_flooder_above_base_fee_still_crushed_by_exponential_curve(self) -> None:
        policy = CongestionPolicy(recipient_id="vc@example.com", base_usd=2.0, congestion_lambda=0.25)
        spear = SpammerProfile(
            name="spear_flood",
            llm_generation_cost_usd=0.0,
            l2_settlement_gas_usd=0.0,
            conversion_rate=0.025,
            payout_per_conversion_usd=120.0,  # $3.00 gross > $2.00 base fee!
            false_valuable_click_rate=0.03,
            burst_size=15,
            repeat_strikes_enabled=False,
        )
        genuine = GenuineSenderProfile()
        eq = analyze_separating_equilibrium(policy, spear, genuine)
        self.assertGreater(eq.critical_queue_depth_q_star, 0.0)
        self.assertLess(eq.spammer_zero_llm_cost_burst_ev_usd, -100.0)
        self.assertTrue(eq.separating_equilibrium_holds)

    def test_five_regime_monte_carlo_suite_deterministic_and_strictly_proved(self) -> None:
        res1 = run_standard_monte_carlo_suite(episodes_per_regime=400, base_seed=424242)
        res2 = run_standard_monte_carlo_suite(episodes_per_regime=400, base_seed=424242)
        self.assertEqual(res1, res2)  # 100% deterministic reproducibility
        self.assertTrue(res1["all_regimes_proved"])
        self.assertLess(res1["worst_case_spammer_ci99_upper_usd"], 0.0)
        self.assertGreater(res1["min_genuine_effective_refund_rate"], 0.95)
        for reg in res1["regimes"]:
            self.assertTrue(reg["proof_passed"], f"Regime failed: {reg['regime_name']}")
            self.assertGreater(reg["spammer_unpriced_mean_profit_per_msg_usd"], 0.0)
            self.assertLess(reg["spammer_gated_mean_profit_per_msg_usd"], 0.0)
            self.assertLess(reg["spammer_gated_ci99_upper_usd"], 0.0)
            self.assertGreater(reg["genuine_effective_refund_rate"], 0.95)
            self.assertGreater(reg["genuine_refund_rate_ci95_lower"], 0.95)


if __name__ == "__main__":
    unittest.main()
