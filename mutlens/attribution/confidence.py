"""Attribution confidence scoring and semantic compatibility rules."""

from __future__ import annotations

from mutlens.models import Confidence, StaticFinding


# Semantic compatibility map: which mutation operators can logically survive
# undetected under each static test-theater finding.
_COMPATIBLE_OPERATORS: dict[str, frozenset[str]] = {
    "TS001": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR", "ESR"}),  # no assertions at all
    "TS002": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR", "ESR"}),  # always-true assertion
    "TS003": frozenset({"ROR", "BCR", "AOR", "CBR"}),  # `is not None` kills RVR, not value/boundary mutants
    "TS004": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR", "ESR"}),  # uncalled mock assert
    "TS005": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR"}),  # tautology passes mutated computation
    "TS006": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR"}),  # mock-only verification ignores return/logic
    "TS007": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR", "ESR"}),  # self-mock bypasses real function
    "TS008": frozenset({"ESR", "RVR", "ROR", "BCR", "AOR", "CBR"}),  # swallowed exception hides failures
    "TS009": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR"}),  # status-only check misses response payload values
    "TS010": frozenset({"ROR", "BCR", "AOR", "CBR", "RVR", "ESR"}),  # excessive internal mocking hides business logic
}

_CATEGORY_BY_RULE: dict[str, str] = {
    "TS007": "self_target_or_internal_mocking",
    "TS010": "excessive_internal_mocking",
    "TS008": "swallowed_exception_hiding_failure",
    "TS001": "assertion_free_test",
    "TS002": "always_true_assertion",
    "TS005": "tautological_assertion",
    "TS006": "mock_only_verification",
    "TS009": "status_only_assertion",
    "TS003": "weak_existence_assertion",
    "TS004": "uncalled_mock_assertion",
}

_RULE_PRIORITY: dict[str, int] = {
    "TS007": 0,
    "TS010": 1,
    "TS008": 2,
    "TS001": 3,
    "TS002": 4,
    "TS005": 5,
    "TS006": 6,
    "TS009": 7,
    "TS003": 8,
    "TS004": 9,
}


def is_semantically_compatible(rule_id: str, operator: str) -> bool:
    """Return True if `rule_id` plausibly allows a mutant from `operator` to survive."""
    return operator in _COMPATIBLE_OPERATORS.get(rule_id, frozenset())


def category_for_rule(rule_id: str) -> str:
    return _CATEGORY_BY_RULE.get(rule_id, "suspected_test_weakness")


def rule_priority(rule_id: str) -> int:
    return _RULE_PRIORITY.get(rule_id, 99)


def score_confidence(
    finding: StaticFinding,
    operator: str,
    link_kind: str,
    total_tests_for_target: int,
    tests_with_findings_count: int,
    mutant_module: str,
    mutant_func: str,
) -> Confidence:
    """
    Assign High / Medium / Low confidence for a suspected cause.

    Conservative by design: never reports High confidence unless there is direct
    linkage + semantic compatibility + strong isolation (or direct target mocking).
    """
    if not is_semantically_compatible(finding.rule_id, operator):
        return Confidence.LOW

    has_clean_covering_test = total_tests_for_target > 1 and tests_with_findings_count < total_tests_for_target

    # Direct self-target or excessive internal mocking (`TS007` / `TS010`)
    if finding.rule_id in {"TS007", "TS010"}:
        if has_clean_covering_test:
            # At least one unflagged, unmocked test executed this target and still missed the mutant.
            return Confidence.MEDIUM
        full_sym = f"{mutant_module}.{mutant_func}"
        for target in finding.mock_targets:
            if target == full_sym or target == mutant_module:
                return Confidence.HIGH
        if link_kind in {"direct_call", "transitive_call"} and total_tests_for_target <= 1:
            return Confidence.HIGH
        return Confidence.MEDIUM

    # Swallowed exception (`TS008`): HIGH confidence for ESR (`raise` removal),
    # MEDIUM at most for condition/branch mutants unless an unflagged test also ran.
    if finding.rule_id == "TS008":
        if has_clean_covering_test:
            return Confidence.MEDIUM if link_kind in {"direct_call", "transitive_call"} else Confidence.LOW
        if operator == "ESR" and link_kind in {"direct_call", "transitive_call"}:
            return Confidence.HIGH
        return Confidence.MEDIUM if link_kind in {"direct_call", "transitive_call"} else Confidence.LOW

    # Sole test covering the mutated function (or all covering tests are flawed)
    all_covering_flawed = total_tests_for_target > 0 and tests_with_findings_count >= total_tests_for_target
    if link_kind == "direct_call" and (total_tests_for_target == 1 or all_covering_flawed):
        if finding.rule_id in {"TS001", "TS002", "TS005", "TS006", "TS008"}:
            return Confidence.HIGH
        return Confidence.MEDIUM

    if link_kind in {"direct_call", "transitive_call", "module_import"}:
        return Confidence.MEDIUM

    return Confidence.LOW
