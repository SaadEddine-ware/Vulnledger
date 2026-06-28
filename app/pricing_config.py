PLANS = {
    "free": {
        "name": "Free",
        "price_monthly": 0,
        "price_annual": 0,
        "label_monthly": "Forever free",
        "label_annual": "Forever free",
        "monthly_per_month": 0,
        "annual_per_month": 0,
        "limits": {"projects": 3, "scans_per_day": 5, "team_members": 0},
        "features": [
            "Open source CLI",
            "3 projects",
            "5 scans/day",
            "SBOM generation",
            "Vulnerability scanning",
            "Community support",
        ],
        "cta": "Get Started",
        "cta_link": "/register",
        "highlight": False,
    },
    "pro": {
        "name": "Pro",
        "price_monthly": 19,
        "price_annual": 190,
        "label_monthly": "/month",
        "label_annual": "/year",
        "monthly_per_month": 19,
        "annual_per_month": 15.83,
        "limits": {"projects": None, "scans_per_day": None, "team_members": 0},
        "features": [
            "Everything in Free",
            "Unlimited projects",
            "Unlimited scans",
            "Continuous monitoring",
            "Dashboard & analytics",
            "Email alerts",
            "CI/CD integration",
            "Policy engine",
            "SBOM download",
            "CSV export",
            "Priority support",
        ],
        "cta": "Upgrade Monthly",
        "cta_link_pro": "/api/create-checkout/pro?billing=monthly",
        "cta_link_annual": "/api/create-checkout/pro?billing=annual",
        "cta_link_anon": "/register",
        "highlight": True,
    },
    "team": {
        "name": "Team",
        "price_monthly": 29,
        "price_annual": 290,
        "label_monthly": "/month",
        "label_annual": "/year",
        "monthly_per_month": 29,
        "annual_per_month": 24.17,
        "limits": {"projects": None, "scans_per_day": None, "team_members": 20},
        "features": [
            "Everything in Pro",
            "20 team members",
            "Shared dashboards",
            "Slack alerts",
            "Full audit log",
            "Role-based access",
        ],
        "cta": "Upgrade Monthly",
        "cta_link_pro": "/api/create-checkout/team?billing=monthly",
        "cta_link_annual": "/api/create-checkout/team?billing=annual",
        "cta_link_anon": "/register",
        "highlight": False,
    },
    "enterprise": {
        "name": "Enterprise",
        "price_monthly": 99,
        "price_annual": 990,
        "label_monthly": "/month",
        "label_annual": "/year",
        "monthly_per_month": 99,
        "annual_per_month": 82.50,
        "limits": {"projects": None, "scans_per_day": None, "team_members": None},
        "features": [
            "Everything in Team",
            "Unlimited members",
            "Compliance reports",
            "Custom RBAC roles",
            "API keys",
            "Data retention policies",
        ],
        "cta": "Upgrade Monthly",
        "cta_link_pro": "/api/create-checkout/enterprise?billing=monthly",
        "cta_link_annual": "/api/create-checkout/enterprise?billing=annual",
        "cta_link_anon": "/register",
        "highlight": False,
    },
}

FEATURES = [
    {
        "id": "continuous-monitoring",
        "name": "Continuous Monitoring",
        "description": "24/7 vulnerability monitoring. Automatic re-scans when new CVEs are published.",
        "tier": "pro",
        "icon": "M1 4v6h6 M3.51 15a9 9 0 1 0 2.13-9.36L1 10",
    },
    {
        "id": "dashboard-analytics",
        "name": "Dashboard & Analytics",
        "description": "Visual dashboards with vulnerability trends, project health, and team-wide metrics.",
        "tier": "pro",
        "icon": "M18 20V10 M12 20V4 M6 20v-6",
    },
    {
        "id": "alerts-notifications",
        "name": "Alerts & Notifications",
        "description": "Real-time email and Slack alerts when critical vulnerabilities are discovered.",
        "tier": "pro",
        "icon": "M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9 M13.73 21a2 2 0 0 1-3.46 0",
    },
    {
        "id": "team-collaboration",
        "name": "Team Collaboration",
        "description": "Shared dashboards, team invites, and role-based access for your entire org.",
        "tier": "team",
        "icon": "M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2 M9 7m-4 0a4 4 0 1 0 8 0a4 4 0 1 0-8 0 M23 21v-2a4 4 0 0 0-3-3.87 M16 3.13a4 4 0 0 1 0 7.75",
    },
    {
        "id": "vex-management",
        "name": "VEX Management",
        "description": "Triage false positives, add remediation notes, and generate VEX documents for auditors.",
        "tier": "team",
        "icon": "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M9 15l2 2 4-4",
    },
    {
        "id": "policy-engine",
        "name": "Policy Engine",
        "description": "Define custom rules: fail builds, block deployments, enforce compliance gates.",
        "tier": "pro",
        "icon": "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
    },
    {
        "id": "ci-cd-integration",
        "name": "CI/CD Integration",
        "description": "Native GitHub Actions, GitLab CI, and Jenkins plugins. One-click setup.",
        "tier": "pro",
        "icon": "M5 3l14 9L5 21 5 3z",
    },
    {
        "id": "api-integrations",
        "name": "API & Integrations",
        "description": "REST API, webhooks, Jira, Slack, PagerDuty \u2014 connect your toolchain.",
        "tier": "pro",
        "icon": "M2 2h20v8H2z M2 14h20v8H2z M6 6h.01 M6 18h.01",
    },
    {
        "id": "enterprise-security",
        "name": "Enterprise Security",
        "description": "SSO/SAML, RBAC, audit logs, and on-prem deployment for regulated industries.",
        "tier": "enterprise",
        "icon": "M3 11h18v11H3z M7 11V7a5 5 0 0 1 10 0v4",
    },
    {
        "id": "compliance-reports",
        "name": "Compliance Reports",
        "description": "Auditor-ready reports for EU CRA, US EO 14028, FDA, and NIST SSDF.",
        "tier": "enterprise",
        "icon": "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M16 13H8 M16 17H8",
    },
]

COMPARE_ROWS = [
    {"feature": "Open source CLI", "tier": "free", "snyk": True, "anchore": True, "dtrack": True},
    {"feature": "Free tier with web dashboard", "tier": "free", "snyk": False, "anchore": False, "dtrack": True, "dtrack_note": "self-host"},
    {"feature": "Compliance reports (EU CRA, FDA)", "tier": "enterprise", "snyk": True, "snyk_note": "Enterprise", "anchore": False, "dtrack": False},
    {"feature": "Continuous monitoring", "tier": "pro", "snyk": True, "snyk_note": "Paid", "anchore": False, "anchore_note": "CLI only", "dtrack": True, "dtrack_note": "Self-host"},
    {"feature": "Policy engine", "tier": "pro", "snyk": True, "snyk_note": "Enterprise", "anchore": False, "dtrack": True, "dtrack_note": "Limited"},
    {"feature": "VEX management", "tier": "team", "snyk": True, "snyk_note": "Paid", "anchore": False, "dtrack": True},
    {"feature": "Slack alerts", "tier": "team", "snyk": True, "snyk_note": "Paid", "anchore": False, "dtrack": True, "dtrack_note": "Webhooks"},
    {"feature": "SSO / SAML", "tier": "enterprise", "snyk": True, "snyk_note": "Enterprise", "anchore": False, "dtrack": True, "dtrack_note": "OIDC"},
    {"feature": "On-prem deployment", "tier": "enterprise", "snyk": True, "snyk_note": "Add-on", "anchore": True, "dtrack": True},
]

COMPETITOR_PRICES = {
    "snyk_team": 228,
    "anchore_ent": 500,
    "dep_track": 25,
}

TIER_ORDER = ["free", "pro", "team", "enterprise"]

def get_pricing_context():
    return {
        "plans": PLANS,
        "features": FEATURES,
        "compare_rows": COMPARE_ROWS,
        "competitor_prices": COMPETITOR_PRICES,
        "tier_order": TIER_ORDER,
    }

def price_consistency_check():
    """Return list of any inconsistencies found across pricing data."""
    errors = []
    for key, plan in PLANS.items():
        for row in COMPARE_ROWS:
            min_tier = row["tier"]
            if TIER_ORDER.index(key) >= TIER_ORDER.index(min_tier):
                pass
        if plan["price_annual"] > 0:
            implied_monthly = round(plan["price_annual"] / 12, 2)
            if abs(implied_monthly - plan["annual_per_month"]) > 0.02:
                errors.append(
                    f"{key}: annual ${plan['price_annual']}/12 = ${implied_monthly}, "
                    f"but annual_per_month = ${plan['annual_per_month']}"
                )
    for feat in FEATURES:
        if feat["tier"] not in PLANS:
            errors.append(f"Feature '{feat['id']}' references unknown tier '{feat['tier']}'")
    for row in COMPARE_ROWS:
        if row["tier"] not in PLANS:
            errors.append(f"Compare row '{row['feature']}' references unknown tier '{row['tier']}'")
    return errors
