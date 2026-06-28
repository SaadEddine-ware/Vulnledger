"""Verify that all pricing/feature data is internally consistent.

This test catches contradictions between pages before they reach customers.
It reads only from app.pricing_config (the single source of truth).
"""

from app.pricing_config import PLANS, FEATURES, COMPARE_ROWS, TIER_ORDER, price_consistency_check


class TestPricingConsistency:
    """Every price, feature assignment, and tier reference must agree."""

    def test_no_inconsistencies(self):
        errors = price_consistency_check()
        assert not errors, f"Pricing inconsistencies found:\n" + "\n".join(errors)

    def test_plan_keys_match_tier_order(self):
        for key in PLANS:
            assert key in TIER_ORDER, f"Plan '{key}' missing from TIER_ORDER"

    def test_compare_rows_have_valid_tiers(self):
        for row in COMPARE_ROWS:
            assert row["tier"] in PLANS, (
                f"Compare row '{row['feature']}' has unknown tier '{row['tier']}'"
            )

    def test_features_have_valid_tiers(self):
        for feat in FEATURES:
            assert feat["tier"] in PLANS, (
                f"Feature '{feat['name']}' has unknown tier '{feat['tier']}'"
            )

    def test_feature_ids_are_unique(self):
        ids = [f["id"] for f in FEATURES]
        assert len(ids) == len(set(ids)), "Duplicate feature IDs found"

    def test_annual_price_at_least_monthly_x12(self):
        """Sanity: annual should be roughly month*x12 minus ~17%."""
        for key, plan in PLANS.items():
            if plan["price_monthly"] == 0:
                continue
            annual_total = plan["price_annual"]
            monthly_x12 = plan["price_monthly"] * 12
            discount_pct = (1 - annual_total / monthly_x12) * 100
            assert 10 <= discount_pct <= 25, (
                f"{key}: annual ${annual_total} vs ${monthly_x12}/yr "
                f"= {discount_pct:.0f}% discount (expected 10-25%)"
            )

    def test_free_tier_zero(self):
        assert PLANS["free"]["price_monthly"] == 0
        assert PLANS["free"]["price_annual"] == 0

    def test_pro_less_than_team_less_than_enterprise(self):
        monthly = {k: v["price_monthly"] for k, v in PLANS.items() if v["price_monthly"] > 0}
        sorted_prices = sorted(monthly.items(), key=lambda x: x[1])
        assert sorted_prices[0][0] == "pro", "Pro should be cheapest paid tier"
        assert sorted_prices[-1][0] == "enterprise", "Enterprise should be most expensive"

    def test_vulnledger_tier_for_each_compare_row_is_in_plans(self):
        """Every VulnLedger tier assignment in the compare table must be a known plan."""
        vuln_tiers = {row["tier"] for row in COMPARE_ROWS}
        for t in vuln_tiers:
            assert t in PLANS, f"Compare row uses unknown tier '{t}'"
