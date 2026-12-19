"""Demonstrates HTTP 200 status-only checks, excessive internal mocking, and strict billing policies."""

from unittest.mock import patch

from api.checkout import adjudicate_claim_endpoint


def test_adjudicate_status_only():
    resp = adjudicate_claim_endpoint(200.0, 80.0)
    assert resp.status_code == 200


@patch("billing.claims.is_eligible_for_claim", return_value=True)
@patch("billing.claims.calculate_patient_copay", return_value=40.0)
def test_adjudicate_overmocked_chain(mock_copay, mock_elig):
    resp = adjudicate_claim_endpoint(200.0, 80.0)
    assert resp.status_code == 200
    assert resp.json()["copay"] == 40.0
