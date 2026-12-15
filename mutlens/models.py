"""Shared domain models for MutLens static analysis, mutation testing, and attribution."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity level for a static finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Confidence(str, Enum):
    """Confidence level for an evidence-based survivor attribution."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class MutantStatus(str, Enum):
    """Outcome of executing a single mutant against mapped tests."""

    KILLED = "killed"
    SURVIVED = "survived"
    TIMEOUT = "timeout"
    ERROR = "error"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class StaticFinding:
    """A single static test-theater finding inside a test file."""

    rule_id: str
    rule_name: str
    severity: Severity
    file: str
    line: int
    end_line: int
    test_name: str
    message: str
    evidence: str
    remediation: str
    mock_targets: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into JSON-compatible dict."""
        data = asdict(self)
        data["severity"] = self.severity.value
        data["mock_targets"] = list(self.mock_targets)
        return data


@dataclass(frozen=True)
class ParseIssue:
    """Non-fatal issue parsing or reading a Python file."""

    file: str
    error_type: str
    message: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SourceSymbol:
    """A function or method defined in a non-test Python source module."""

    file: str
    module: str
    name: str
    qualname: str
    start_line: int
    end_line: int
    is_method: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SourceTestLink:
    """Observed static relationship between a test function and a source symbol/module."""

    test_file: str
    test_name: str
    source_file: str
    source_module: str
    symbol_name: str | None
    link_kind: str  # "direct_call" | "module_import" | "name_match"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MutantSpec:
    """Description of a single conservative AST mutation candidate."""

    mutant_id: str
    operator: str  # ROR | BCR | AOR | CBR | RVR | ESR
    file: str
    module: str
    func_name: str
    line: int
    end_line: int
    original_snippet: str
    mutated_snippet: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MutantResult:
    """Execution result for a single mutant."""

    mutant: MutantSpec
    status: MutantStatus
    duration_sec: float
    tests_run: tuple[str, ...] = ()
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "mutant": self.mutant.to_dict(),
            "status": self.status.value,
            "duration_sec": round(self.duration_sec, 4),
            "tests_run": list(self.tests_run),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Attribution:
    """Evidence-based suspected cause for a surviving mutant."""

    mutant_id: str
    source_file: str
    func_name: str
    line: int
    operator: str
    mutation_description: str
    suspected_category: str
    confidence: Confidence
    summary: str
    evidence: tuple[str, ...]
    related_findings: tuple[StaticFinding, ...] = ()
    related_tests: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "mutant_id": self.mutant_id,
            "source_file": self.source_file,
            "func_name": self.func_name,
            "line": self.line,
            "operator": self.operator,
            "mutation_description": self.mutation_description,
            "suspected_category": self.suspected_category,
            "confidence": self.confidence.value,
            "summary": self.summary,
            "evidence": list(self.evidence),
            "related_tests": list(self.related_tests),
            "related_findings": [f.to_dict() for f in self.related_findings],
        }


@dataclass
class AnalysisReport:
    """Top-level report combining static analysis, mutations, and attributions."""

    root_path: str
    mode: str  # "full" | "static-only"
    test_files_scanned: int = 0
    test_functions_scanned: int = 0
    source_files_indexed: int = 0
    static_findings: list[StaticFinding] = field(default_factory=list)
    parse_issues: list[ParseIssue] = field(default_factory=list)
    links: list[SourceTestLink] = field(default_factory=list)
    mutant_results: list[MutantResult] = field(default_factory=list)
    attributions: list[Attribution] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    baseline_passed: bool | None = None
    diff_ref: str | None = None

    @property
    def kill_rate(self) -> float | None:
        """Percentage of executed (non-skipped, non-error) mutants that were killed."""
        evaluated = [
            m for m in self.mutant_results if m.status in (MutantStatus.KILLED, MutantStatus.SURVIVED, MutantStatus.TIMEOUT)
        ]
        if not evaluated:
            return None
        killed = sum(1 for m in evaluated if m.status in (MutantStatus.KILLED, MutantStatus.TIMEOUT))
        return round((killed / len(evaluated)) * 100.0, 2)

    def summary_dict(self) -> dict[str, Any]:
        """Compute aggregate summary metrics."""
        by_sev = {s.value: 0 for s in Severity}
        by_rule: dict[str, int] = {}
        for f in self.static_findings:
            by_sev[f.severity.value] += 1
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

        mut_counts = {s.value: 0 for s in MutantStatus}
        for m in self.mutant_results:
            mut_counts[m.status.value] += 1

        attr_conf = {c.value: 0 for c in Confidence}
        for a in self.attributions:
            attr_conf[a.confidence.value] += 1

        return {
            "test_files_scanned": self.test_files_scanned,
            "test_functions_scanned": self.test_functions_scanned,
            "source_files_indexed": self.source_files_indexed,
            "static_findings_total": len(self.static_findings),
            "static_findings_by_severity": by_sev,
            "static_findings_by_rule": by_rule,
            "parse_issues_total": len(self.parse_issues),
            "mutants_total": len(self.mutant_results),
            "mutants_by_status": mut_counts,
            "mutation_kill_rate_pct": self.kill_rate,
            "attributions_total": len(self.attributions),
            "attributions_by_confidence": attr_conf,
            "baseline_passed": self.baseline_passed,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize complete report into JSON-compatible dict."""
        return {
            "tool": "mutlens",
            "version": "0.1.0",
            "root_path": self.root_path,
            "mode": self.mode,
            "diff_ref": self.diff_ref,
            "summary": self.summary_dict(),
            "static_findings": [f.to_dict() for f in self.static_findings],
            "mutant_results": [m.to_dict() for m in self.mutant_results],
            "attributions": [a.to_dict() for a in self.attributions],
            "parse_issues": [p.to_dict() for p in self.parse_issues],
            "notes": list(self.notes),
        }
