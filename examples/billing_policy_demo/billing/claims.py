"""Critical billing domain helpers."""


def calculate_patient_copay(billed_amount: float, coverage_pct: float) -> float:
    """Compute patient out-of-pocket responsibility after insurance coverage."""
    if billed_amount < 0:
        raise ValueError("billed_amount cannot be negative")
    if coverage_pct < 0 or coverage_pct > 100:
        raise ValueError("coverage_pct must be within [0, 100]")
    patient_share = 1.0 - (coverage_pct / 100.0)
    return round(billed_amount * patient_share, 2)


def is_eligible_for_claim(billed_amount: float) -> bool:
    """Reject zero or non-positive claims before adjudication."""
    return billed_amount > 0
