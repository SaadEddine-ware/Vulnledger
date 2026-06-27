import os
from typing import Optional

try:
    import posthog
    _has_posthog = True
except ImportError:
    _has_posthog = False

POSTHOG_API_KEY = os.environ.get("POSTHOG_API_KEY", "")

if _has_posthog and POSTHOG_API_KEY:
    posthog.project_api_key = POSTHOG_API_KEY
    posthog.host = os.environ.get("POSTHOG_HOST", "https://app.posthog.com")


def identify(user_id: str, email: str, tier: str = "free"):
    if not _has_posthog or not POSTHOG_API_KEY:
        return
    posthog.identify(user_id, {"email": email, "tier": tier, "source": "vulnledger"})


def capture(user_id: str, event: str, properties: Optional[dict] = None):
    if not _has_posthog or not POSTHOG_API_KEY:
        return
    posthog.capture(user_id, event, properties or {})


def track_signup(user_id: str, email: str):
    identify(user_id, email)
    capture(user_id, "user.signup", {"email": email})


def track_login(user_id: str):
    capture(user_id, "user.login")


def track_scan(user_id: str, project_id: int, status: str, vuln_count: int):
    capture(user_id, "scan.completed", {
        "project_id": project_id,
        "status": status,
        "vuln_count": vuln_count,
    })


def track_upgrade(user_id: str, tier: str, billing: str):
    capture(user_id, "user.upgraded", {"tier": tier, "billing": billing})


def track_onboarding_complete(user_id: str):
    capture(user_id, "onboarding.completed")


def track_first_project(user_id: str, project_id: int):
    capture(user_id, "project.created", {"project_id": project_id, "is_first": True})
