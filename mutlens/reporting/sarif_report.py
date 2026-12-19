"""SARIF v2.1.0 report formatter for GitHub Code Scanning and CI tools."""

from __future__ import annotations

import json
from typing import Any

from mutlens import __version__
from mutlens.models import AnalysisReport, Confidence, Severity


_RULE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "id": "TS001",
        "name": "AssertionFreeTest",
        "shortDescription": {"text": "Test contains no assertions, exception checks, or mock verifications."},
    },
    {
        "id": "TS002",
        "name": "AlwaysTrueAssertion",
        "shortDescription": {"text": "Assertion is unconditionally truthy (constant literal or tuple)."},
    },
    {
        "id": "TS003",
        "name": "WeakExistenceAssertion",
        "shortDescription": {"text": "Test only asserts existence or type without verifying values or behavior."},
    },
    {
        "id": "TS004",
        "name": "UncalledMockAssertion",
        "shortDescription": {"text": "Mock assertion attribute is referenced without calling `()`."},
    },
    {
        "id": "TS005",
        "name": "TautologicalAssertion",
        "shortDescription": {"text": "Assertion compares an expression against itself or an echo of itself."},
    },
    {
        "id": "TS006",
        "name": "MockOnlyVerification",
        "shortDescription": {"text": "Test verifies only mock calls without asserting output or state changes."},
    },
    {
        "id": "TS007",
        "name": "SelfTargetMocking",
        "shortDescription": {"text": "Test patches the unit under test or an internal helper instead of an external boundary."},
    },
    {
        "id": "TS008",
        "name": "SwallowedException",
        "shortDescription": {"text": "Broad except block swallows exceptions without failing or re-raising."},
    },
    {
        "id": "TS009",
        "name": "StatusOnlyAssertion",
        "shortDescription": {"text": "Test asserts only HTTP success status without checking payload or state."},
    },
    {
        "id": "TS010",
        "name": "ExcessiveInternalMocking",
        "shortDescription": {"text": "Test mocks multiple internal project collaborators or pairs internal mocks with weak assertions."},
    },
    {
        "id": "MUT-SURVIVED",
        "name": "SurvivingMutant",
        "shortDescription": {"text": "Targeted source mutation survived the mapped test suite."},
    },
    {
        "id": "MUT-POLICY-FAILED",
        "name": "PolicyCheckFailed",
        "shortDescription": {"text": "Configured MutLens CI policy gate failed or was inconclusive."},
    },
]


def _sarif_level(severity: Severity) -> str:
    if severity == Severity.HIGH:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _sarif_level_from_confidence(conf: Confidence) -> str:
    if conf == Confidence.HIGH:
        return "error"
    if conf == Confidence.MEDIUM:
        return "warning"
    return "note"


def format_sarif(report: AnalysisReport) -> str:
    """Serialize AnalysisReport to valid SARIF 2.1.0 JSON."""
    results: list[dict[str, Any]] = []

    for f in report.static_findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"[{f.test_name}] {f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {
                                "startLine": max(1, f.line),
                                "endLine": max(1, f.end_line),
                            },
                        }
                    }
                ],
                "properties": {
                    "test_name": f.test_name,
                    "rule_name": f.rule_name,
                    "evidence": f.evidence,
                    "evidence_kind": f.evidence_kind,
                },
            }
        )

    for attr in report.attributions:
        next_clause = f" Next: {attr.next_step}" if attr.next_step else ""
        msg_text = (
            f"Surviving {attr.operator} mutant in `{attr.func_name}` "
            f"({attr.confidence.value} confidence, {attr.evidence_kind} -> {attr.suspected_category}): "
            f"{attr.mutation_description}. {attr.summary}{next_clause}"
        )
        results.append(
            {
                "ruleId": "MUT-SURVIVED",
                "level": _sarif_level_from_confidence(attr.confidence),
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": attr.source_file},
                            "region": {"startLine": max(1, attr.line)},
                        }
                    }
                ],
                "properties": {
                    "mutant_id": attr.mutant_id,
                    "operator": attr.operator,
                    "confidence": attr.confidence.value,
                    "evidence_kind": attr.evidence_kind,
                    "suspected_category": attr.suspected_category,
                    "next_step": attr.next_step,
                    "evidence": list(attr.evidence),
                    "related_tests": list(attr.related_tests),
                },
            }
        )

    for chk in report.policy_checks:
        if chk.status in {"failed", "inconclusive"}:
            results.append(
                {
                    "ruleId": "MUT-POLICY-FAILED",
                    "level": "error" if chk.status == "failed" else "warning",
                    "message": {"text": f"[{chk.name}] ({chk.scope}) {chk.reason}"},
                    "properties": chk.to_dict(),
                }
            )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MutLens",
                        "version": __version__,
                        "informationUri": "https://github.com/Gopesh111/mutlens",
                        "rules": _RULE_DEFINITIONS,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
