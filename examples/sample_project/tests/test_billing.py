"""Mixed test suite demonstrating 7 real scenarios plus a clean external boundary control."""

from unittest.mock import MagicMock, patch
import pytest

from commerce.billing import (
    apply_loyalty_discount,
    calculate_shipping_cost,
    classify_risk_tier,
    dispatch_receipt,
    fetch_exchange_rate,
    format_invoice_summary,
    normalize_coupon_code,
    validate_refund_window,
)


# Scenario 1: Correctly tested function (strong value + boundary + exception checks)
def test_calculate_shipping_cost_valid_and_boundaries():
    assert calculate_shipping_cost(100.0, False) == 0.0
    assert calculate_shipping_cost(99.99, False) == 7.5
    assert calculate_shipping_cost(150.0, True) == 15.0
    with pytest.raises(ValueError):
        calculate_shipping_cost(0.0, False)


# Scenario 2: Weak existence/type-only assertions (TS003)
def test_format_invoice_summary():
    summary = format_invoice_summary(" cust_1 ", 100.0)
    assert summary is not None
    assert isinstance(summary, dict)


# Scenario 3: Tautological echo assertion (TS005)
def test_normalize_coupon_code():
    expected = normalize_coupon_code(" save 20 ")
    assert normalize_coupon_code(" save 20 ") == expected


# Scenario 4: Wrong internal boundary mocking (TS007)
@patch("commerce.billing._compute_tier_rate", return_value=0.20)
def test_apply_loyalty_discount(mock_rate):
    assert apply_loyalty_discount(100.0, 1200) == 80.0


# Scenario 5: Mock-only verification without asserting return/state (TS006)
def test_dispatch_receipt():
    notifier = MagicMock()
    dispatch_receipt(notifier, "alice@example.com", 49.0)
    notifier.send.assert_called_once_with(to="alice@example.com", amount=49.0)


# Scenario 6: Swallowed exception in test body (TS008)
def test_validate_refund_window():
    assert validate_refund_window(10) is True
    try:
        validate_refund_window(-5)
    except Exception:
        pass


# Scenario 7: Clean test missing exact `score == 80` boundary (genuine surviving mutant)
def test_classify_risk_tier():
    assert classify_risk_tier(95) == "high"
    assert classify_risk_tier(50) == "medium"
    assert classify_risk_tier(40) == "medium"
    assert classify_risk_tier(10) == "low"


# Control: Legitimate external HTTP boundary mock (should NOT trigger TS007)
@patch("urllib.request.urlopen")
def test_fetch_exchange_rate_external_boundary(mock_urlopen):
    mock_urlopen.return_value.__enter__.return_value.read.return_value = b'{"rate": 1.25}'
    assert fetch_exchange_rate("EUR") == 1.25
