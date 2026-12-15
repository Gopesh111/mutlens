"""Realistic e-commerce billing module used as MutLens Phase 5 validation target."""

from __future__ import annotations

import json
import urllib.request


def calculate_shipping_cost(order_total: float, is_express: bool) -> float:
    """Scenario 1: Correctly tested function."""
    if order_total <= 0:
        raise ValueError("order_total must be positive")
    if order_total >= 100.0 and not is_express:
        return 0.0
    base = 15.0 if is_express else 7.5
    return round(base, 2)


def format_invoice_summary(customer_id: str, amount: float) -> dict[str, object]:
    """Scenario 2: Function tested only with weak existence/type assertions."""
    tax = round(amount * 0.18, 2)
    return {
        "customer_id": customer_id.strip(),
        "subtotal": amount,
        "tax": tax,
        "total": round(amount + tax, 2),
    }


def normalize_coupon_code(code: str) -> str:
    """Scenario 3: Function tested with tautological/echo assertions."""
    cleaned = code.strip().upper().replace(" ", "-")
    return cleaned


def _compute_tier_rate(points: int) -> float:
    if points >= 1000:
        return 0.20
    if points >= 500:
        return 0.10
    return 0.0


def apply_loyalty_discount(price: float, points: int) -> float:
    """Scenario 4: Function mocked at the wrong internal boundary."""
    rate = _compute_tier_rate(points)
    return round(price * (1.0 - rate), 2)


def dispatch_receipt(notifier, recipient: str, total: float) -> bool:
    """Scenario 5: Function tested only with mock-call verification."""
    if total <= 0:
        return False
    notifier.send(to=recipient, amount=total)
    return True


def validate_refund_window(days_since_purchase: int) -> bool:
    """Scenario 6: Function tested with broad exception swallowing."""
    if days_since_purchase < 0:
        raise ValueError("days_since_purchase cannot be negative")
    return days_since_purchase <= 30


def classify_risk_tier(score: int) -> str:
    """Scenario 7: Cleanly written test that misses the exact boundary `>= 80`."""
    if score >= 80:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def fetch_exchange_rate(currency: str) -> float:
    """Control case: Legitimate external HTTP boundary."""
    with urllib.request.urlopen(f"https://rates.example.invalid/{currency}") as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return float(payload["rate"])
