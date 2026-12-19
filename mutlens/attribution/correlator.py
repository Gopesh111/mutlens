"""Evidence-based correlator attributing surviving mutants to suspected root causes."""

from __future__ import annotations

from mutlens.attribution.confidence import (
    category_for_rule,
    is_semantically_compatible,
    rule_priority,
    score_confidence,
)
from mutlens.models import (
    Attribution,
    Confidence,
    MutantResult,
    MutantStatus,
    SourceTestLink,
    StaticFinding,
    to_pytest_node_id,
)


def attribute_survivors(
    mutant_results: list[MutantResult],
    static_findings: list[StaticFinding],
    links: list[SourceTestLink],
) -> list[Attribution]:
    """
    Correlate SURVIVED mutants with test links and static test-theater findings.

    Produces evidence-backed suspected causes with confidence tiers (`high`,
    `medium`, `low`) rather than claiming deterministic proof where multiple
    tests overlap.
    """
    findings_by_test: dict[tuple[str, str], list[StaticFinding]] = {}
    for f in static_findings:
        findings_by_test.setdefault((f.file, f.test_name), []).append(f)

    attributions: list[Attribution] = []

    for res in mutant_results:
        if res.status != MutantStatus.SURVIVED:
            continue

        mut = res.mutant
        executed_set = set(res.tests_run)

        # Gather tests linked to this source file/function
        all_relevant = [
            lnk
            for lnk in links
            if lnk.source_file == mut.file
            and (lnk.symbol_name == mut.func_name or lnk.symbol_name is None)
        ]

        # Also include any test that directly patches this exact mutated symbol/module via TS007/TS010
        full_mut_sym = f"{mut.module}.{mut.func_name}"
        for f in static_findings:
            if f.rule_id in {"TS007", "TS010"} and any(
                t == full_mut_sym or t == mut.module
                for t in f.mock_targets
            ):
                all_relevant.append(
                    SourceTestLink(
                        test_file=f.file,
                        test_name=f.test_name,
                        source_file=mut.file,
                        source_module=mut.module,
                        symbol_name=mut.func_name,
                        link_kind="direct_call",
                    )
                )

        # Filter to tests that actually executed when runner recorded tests_run
        if executed_set:
            has_node_ids = any("::" in target for target in executed_set)
            executed_relevant = [
                lnk
                for lnk in all_relevant
                if (
                    to_pytest_node_id(lnk.test_file, lnk.test_name) in executed_set
                    if has_node_ids
                    else lnk.test_file in executed_set
                )
            ]
        else:
            executed_relevant = all_relevant

        # Prefer symbol-specific execution links over broad file-level `module_import` links
        symbol_links = [lnk for lnk in executed_relevant if lnk.symbol_name == mut.func_name]
        relevant_links = symbol_links if symbol_links else executed_relevant

        # Rank direct symbol links ahead of transitive-call, module-import, or name-matched links
        link_rank = {"direct_call": 0, "transitive_call": 1, "module_import": 2, "name_match": 3}
        best_link_by_test: dict[tuple[str, str], SourceTestLink] = {}
        for lnk in relevant_links:
            key = (lnk.test_file, lnk.test_name)
            prev = best_link_by_test.get(key)
            if prev is None or link_rank.get(lnk.link_kind, 9) < link_rank.get(prev.link_kind, 9):
                best_link_by_test[key] = lnk

        linked_tests = list(best_link_by_test.values())
        total_tests = len(linked_tests)

        # Collect semantically compatible findings across linked tests
        candidate_pairs: list[tuple[StaticFinding, SourceTestLink, Confidence]] = []
        flawed_tests: set[tuple[str, str]] = set()

        for lnk in linked_tests:
            t_key = (lnk.test_file, lnk.test_name)
            t_findings = findings_by_test.get(t_key, [])
            compatible = [f for f in t_findings if is_semantically_compatible(f.rule_id, mut.operator)]
            if compatible:
                flawed_tests.add(t_key)

        for lnk in linked_tests:
            t_key = (lnk.test_file, lnk.test_name)
            for f in findings_by_test.get(t_key, []):
                if not is_semantically_compatible(f.rule_id, mut.operator):
                    continue
                conf = score_confidence(
                    finding=f,
                    operator=mut.operator,
                    link_kind=lnk.link_kind,
                    total_tests_for_target=total_tests,
                    tests_with_findings_count=len(flawed_tests),
                    mutant_module=mut.module,
                    mutant_func=mut.func_name,
                )
                candidate_pairs.append((f, lnk, conf))

        if candidate_pairs:
            conf_rank = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}
            candidate_pairs.sort(
                key=lambda item: (
                    conf_rank[item[2]],
                    rule_priority(item[0].rule_id),
                    link_rank.get(item[1].link_kind, 9),
                )
            )
            top_finding, top_link, top_conf = candidate_pairs[0]
            related_findings = tuple(
                dict.fromkeys(item[0] for item in candidate_pairs[:4])
            )
            related_tests = tuple(
                dict.fromkeys(f"{item[1].test_file}::{item[1].test_name}" for item in candidate_pairs)
            )
            evidence = [
                f"Test `{top_link.test_file}::{top_link.test_name}` links to `{mut.file}:{mut.func_name}` via `{top_link.link_kind}`.",
                f"Static finding `{top_finding.rule_id}` ({top_finding.rule_name}) at line {top_finding.line}: {top_finding.message}",
                f"Operator `{mut.operator}` can remain undetected under `{top_finding.rule_id}`.",
            ]
            if executed_set:
                evidence.append(f"Executed pytest target(s): {', '.join(sorted(executed_set)[:3])}.")
            if total_tests > len(flawed_tests):
                clean_count = total_tests - len(flawed_tests)
                evidence.append(
                    f"{clean_count} other linked test(s) without detected static smells also executed this target (downgrading confidence)."
                )

            category = category_for_rule(top_finding.rule_id)
            summary = (
                f"Suspected {category.replace('_', ' ')} in "
                f"`{top_link.test_name}` ({top_finding.rule_id}) correlates with `{mut.operator}` mutant survival "
                "(evidence-based suspect, not formal causal proof)."
            )
            attributions.append(
                Attribution(
                    mutant_id=mut.mutant_id,
                    source_file=mut.file,
                    func_name=mut.func_name,
                    line=mut.line,
                    operator=mut.operator,
                    mutation_description=mut.description,
                    suspected_category=category,
                    confidence=top_conf,
                    evidence_kind="heuristic_inference",
                    summary=summary,
                    next_step=_next_step_for(category, mut.func_name, mut.operator),
                    evidence=tuple(evidence),
                    related_findings=related_findings,
                    related_tests=related_tests,
                )
            )
        else:
            # No test-theater findings matched -> honest Low-confidence gap classification
            if linked_tests:
                test_labels = tuple(f"{lnk.test_file}::{lnk.test_name}" for lnk in linked_tests)
                category = "missing_edge_case_or_equivalent_mutant"
                evidence_kind = "heuristic_inference"
                summary = (
                    f"Mapped test(s) ({', '.join(lnk.test_name for lnk in linked_tests[:3])}) "
                    "had no matching static test-theater smells; surviving mutant suggests an "
                    "untested boundary/branch case or an equivalent mutant."
                )
                evidence = (
                    f"Mutant `{mut.operator}` in `{mut.func_name}` survived against {len(linked_tests)} mapped test(s).",
                    "No compatible TS001-TS010 findings detected in those mapped test(s).",
                )
            else:
                test_labels = ()
                category = "uncovered_function_or_indirect_call"
                evidence_kind = "uncertain"
                summary = (
                    f"No direct or static transitive test link found for `{mut.file}:{mut.func_name}`; "
                    "static analysis cannot determine whether dynamic dispatch or fixtures exercised it."
                )
                evidence = (
                    f"Source symbol `{mut.func_name}` had 0 direct/transitive/module test mappings.",
                    f"Executed fallback targets: {', '.join(sorted(executed_set)[:3]) or 'none'}.",
                )

            attributions.append(
                Attribution(
                    mutant_id=mut.mutant_id,
                    source_file=mut.file,
                    func_name=mut.func_name,
                    line=mut.line,
                    operator=mut.operator,
                    mutation_description=mut.description,
                    suspected_category=category,
                    confidence=Confidence.LOW,
                    evidence_kind=evidence_kind,
                    summary=summary,
                    next_step=_next_step_for(category, mut.func_name, mut.operator),
                    evidence=evidence,
                    related_findings=(),
                    related_tests=test_labels,
                )
            )

    return attributions


_NEXT_STEP_TEMPLATES: dict[str, str] = {
    "self_target_or_internal_mocking": (
        "Remove the internal patch targeting `{func}` (or its collaborator) and test the real function while mocking only external I/O boundaries."
    ),
    "excessive_internal_mocking": (
        "Reduce internal mocks so real business logic in `{func}` executes end-to-end; limit patches to external network, DB, clock, or filesystem calls."
    ),
    "swallowed_exception_hiding_failure": (
        "Replace broad `except` blocks with `pytest.raises(...)` for expected errors so `{func}` exception changes fail the test."
    ),
    "status_only_assertion": (
        "Assert concrete payload values or state changes produced by `{func}` rather than checking only the HTTP 2xx status code."
    ),
    "weak_existence_assertion": (
        "Add assertions checking concrete computed values or fields returned by `{func}` instead of only `is not None` or `isinstance`."
    ),
    "tautological_assertion": (
        "Replace the self-referential comparison on `{func}` with an independently computed expected constant."
    ),
    "mock_only_verification": (
        "Assert return values or state mutations produced by `{func}` in addition to mock call counts."
    ),
    "assertion_free_test": (
        "Add value, state, or exception assertions verifying `{func}` behavior."
    ),
    "always_true_assertion": (
        "Fix the unconditionally truthy assertion so it validates `{func}` behavior."
    ),
    "uncalled_mock_assertion": (
        "Add trailing `()` to invoke the mock assertion method."
    ),
    "missing_edge_case_or_equivalent_mutant": (
        "Inspect `{func}` for an untested `{op}` branch/boundary case, or verify whether the mutation is semantically equivalent."
    ),
    "uncovered_function_or_indirect_call": (
        "Check if `{func}` lacks direct unit tests or is only reached via dynamic fixtures/callbacks."
    ),
}


def _next_step_for(category: str, func_name: str, operator: str) -> str:
    template = _NEXT_STEP_TEMPLATES.get(
        category,
        "Review mapped tests for `{func}` to confirm whether `{op}` survival reflects a missing assertion or equivalent mutant.",
    )
    return template.format(func=func_name, op=operator)
