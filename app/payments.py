import stripe
import os
from typing import Optional
from sqlalchemy.orm import Session
from .database import User

stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_PUBLISHABLE_KEY = os.environ.get("STRIPE_PUBLISHABLE_KEY", "")

PRICE_PRO = os.environ.get("STRIPE_PRICE_PRO", "")
PRICE_TEAM = os.environ.get("STRIPE_PRICE_TEAM", "")
PRICE_ENTERPRISE = os.environ.get("STRIPE_PRICE_ENTERPRISE", "")

PRICE_PRO_ANNUAL = os.environ.get("STRIPE_PRICE_PRO_ANNUAL", "")
PRICE_TEAM_ANNUAL = os.environ.get("STRIPE_PRICE_TEAM_ANNUAL", "")
PRICE_ENTERPRISE_ANNUAL = os.environ.get("STRIPE_PRICE_ENTERPRISE_ANNUAL", "")

BASE_URL = os.environ.get("VULNLEDGER_BASE_URL", "http://localhost:8000")


def create_checkout_session(user: User, price_id: str, tier: str, billing: str = "monthly") -> Optional[str]:
    if not stripe.api_key:
        return None

    try:
        session = stripe.checkout.Session.create(
            customer_email=user.email,
            client_reference_id=str(user.id),
            line_items=[{"price": price_id, "quantity": 1}],
            mode="subscription",
            success_url=f"{BASE_URL}/payment/success?session_id={{CHECKOUT_SESSION_ID}}",
            cancel_url=f"{BASE_URL}/pricing",
            metadata={"user_id": str(user.id), "tier": tier, "billing": billing},
        )
        return session.url
    except stripe.error.StripeError as e:
        print(f"Stripe error: {e}")
        return None


def cancel_subscription(user: User) -> bool:
    if not user.stripe_customer_id:
        return False

    try:
        subscriptions = stripe.Subscription.list(
            customer=user.stripe_customer_id,
            status="active",
            limit=1,
        )
        for sub in subscriptions:
            stripe.Subscription.modify(sub.id, cancel_at_period_end=True)
        return True
    except stripe.error.StripeError as e:
        print(f"Stripe error: {e}")
        return False


def handle_webhook(payload: bytes, sig_header: str) -> Optional[dict]:
    endpoint_secret = os.environ.get("STRIPE_WEBHOOK_SECRET")
    if not endpoint_secret:
        print("Stripe webhook secret not configured — rejecting webhook")
        return None

    try:
        event = stripe.Webhook.construct_event(payload, sig_header, endpoint_secret)
        return event
    except stripe.error.SignatureVerificationError:
        print("Invalid webhook signature")
        return None
    except ValueError:
        print("Invalid webhook payload")
        return None
