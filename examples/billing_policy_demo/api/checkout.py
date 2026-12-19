"""Thin API endpoint orchestrating billing policy and copay calculation."""

from billing.claims import calculate_patient_copay, is_eligible_for_claim


class ApiResponse:
    def __init__(self, status_code: int, payload: dict[str, object]) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, object]:
        return self._payload


def adjudicate_claim_endpoint(billed_amount: float, coverage_pct: float) -> ApiResponse:
    if not is_eligible_for_claim(billed_amount):
        return ApiResponse(422, {"error": "invalid billed_amount"})
    copay = calculate_patient_copay(billed_amount, coverage_pct)
    return ApiResponse(200, {"copay": copay})
