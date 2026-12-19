# Changelog

All notable changes to this project will be documented in this file.

## [0.2.0] - 2026-12-19

### Added
- **Status-Only Assertion Detection (`TS009`):** Framework-independent rule flagging tests that assert only HTTP 2xx status (`resp.status_code == 200`, `resp.ok`, `unittest` `assertEqual(resp.status_code, 200)`) without verifying payload or state, while exempting health/probe tests and `4xx`/`5xx` error contract checks.
- **Cross-Module Collaborator & Excessive Mocking (`TS007` upgrade + `TS010`):**
  - `SourceIndex` now resolves imported re-exports (`shop.api.compute_total` -> `shop.billing.compute_total`) and static AST call chains up to 3 hops (`transitive_call` links).
  - `TS010` (`excessive-internal-mocking`) detects tests patching `>= 2` project-internal collaborators or pairing internal mocks with zero strong value assertions, while preserving external boundary mocks and surfacing dynamic-dispatch uncertainty honestly.
- **Responsible CI Quality Policies (`mutlens/policy.py`):**
  - Module-specific critical thresholds via `[[tool.mutlens.policies]]` in `pyproject.toml`.
  - Baseline comparison via `--baseline <report.json>` and `--max-kill-rate-drop`.
  - Explicit inconclusive-mutant gate via `--max-inconclusive` and structured `policy_checks` across Terminal, JSON, Markdown, and SARIF 2.1.0.
- **Attribution & Reporting Clarity:**
  - Added epistemic `evidence_kind` (`structural_pattern`, `heuristic_inference`, `uncertain`) and actionable `next_step` suggestions to survivor attributions.
  - Added reproducible `examples/billing_policy_demo/` showing `TS009`, `TS010`, and critical billing policy enforcement.

### Changed (Migration Note)
- **Honest `mutation_kill_rate_pct` calculation:** `MutantStatus.TIMEOUT` mutants are **no longer counted as `KILLED`** in `AnalysisReport.kill_rate` or scoped policies. Once at least one mutant executes, `TIMEOUT`, `ERROR`, and `SKIPPED` all remain non-killed in the denominator so errors and uncollected skips cannot inflate kill rates.

### Improved
- **Lazy AST mutant materialization (`mutlens/mutation/operators.py`):** Deferred `copy.deepcopy` and `ast.unparse` until after round-robin `max_mutants` selection, using a once-per-module AST node index map.
- **Calibrated multi-test attribution (`mutlens/attribution/`):** Downgrades `TS007`/`TS010`/`TS008` attribution confidence from `high` to `medium` when unflagged covering tests also execute the mutated target.

### Fixed
- **Segment-safe external boundary matching:** Fixed `_is_external_boundary()` so bare prefixes (such as `"open"`, `"logging"`, `"random"`, `"requests"`, `"socket"`) match dotted module boundaries only and no longer suppress `TS007`/`TS010` on internal modules like `open_billing`.
- **Strict baseline & policy gating:** Missing, corrupt, or schema-malformed `--baseline` reports now emit `inconclusive` `PolicyCheck` results (`exit 1`) instead of silently passing or raising `TypeError`; `v0.1.0` baselines are normalized via `mutants_by_status` or rejected as `inconclusive` when un-normalizable; `--static-only` and zero-mutant module scopes no longer pass configured mutation gates.
- **Executed-test attribution & module-policy scoping:** Filtered survivor attribution by `MutantResult.tests_run` (preventing unexecuted `module_import` tests from being blamed) and stopped shared test-file imports from leaking unrelated `module_import` links into `[[tool.mutlens.policies]]`.

### Security
- Hardened `_copy_project_for_isolation()` to exclude `.env` / `.env.*` (except example templates), private key/credential files (`*.pem`, `*.key`, `id_rsa*`, `.aws`, `.ssh`, `.npmrc`, etc.), and symlinks resolving outside the repository root.
- Expanded `_SENSITIVE_ENV_MARKERS` / `_SENSITIVE_ENV_PREFIXES` scrubbing (`STRIPE_*`, `SLACK_*`, `*WEBHOOK*`, `*COOKIE*`, `*SESSION*`, etc.) and added OS process-tree cleanup on timeout/exit (`TerminateJobObject` on Windows, `os.killpg` on POSIX). Temp-directory isolation remains process/workspace isolation, not an OS security sandbox.

## [0.1.0] - 2026-12-14

### Added
- **Static AST Test-Theater Analyzer (`TS001`–`TS008`):**
  - `TS001`: Assertion-free tests (with `pytest.skip` and `raise AssertionError` guards).
  - `TS002`: Always-true literal and tuple `(cond, "msg")` assertions.
  - `TS003`: Existence/type-only assertions (`is not None`, `isinstance`, `len >= 0`, `unittest.TestCase` `assertIsNotNone`/`assertIsInstance`) when no concrete value checks exist.
  - `TS004`: Uncalled mock assertion attributes (e.g., `mock.assert_called_once` without `()`).
  - `TS005`: Tautological and call-echo assertions (`expected = fn(x); assert fn(x) == expected`), ignoring non-call state-retention checks (`rv = []; assert rv == []`).
  - `TS006`: Mock-only verification with zero value/state/exception assertions (scoped to identifiable mock objects).
  - `TS007`: Self-target and internal-unit mocking (distinguishing project units from external I/O boundaries and stdlib import-site mocks).
  - `TS008`: Broad `except:` / `except Exception:` swallowing in test bodies.
- **Conservative AST Mutation Engine (`ROR`, `BCR`, `AOR`, `CBR`, `RVR`, `ESR`):**
  - Isolated execution in temporary directory copies (`symlinks=True`, path-containment checks, secret-named host env-var scrubbing by default with `--inherit-env` opt-in).
  - Baseline green-suite verification gate and per-mutant test-execution timeouts (separating Python/pytest startup and collection overhead from test execution).
  - Excludes test-support files (`tests/__init__.py`, `tests/conftest.py`) from production source mutation.
- **Evidence-Based Attribution Engine:**
  - Correlates surviving mutants with test mappings and static findings using `high` / `medium` / `low` confidence levels and operator-semantic compatibility.
- **Developer Experience & CI:**
  - Terminal, JSON, Markdown, and SARIF v2.1.0 report formats.
  - Git diff scoping (`--diff <ref>`), `[tool.mutlens]` `pyproject.toml` configuration, inline `# mutlens: ignore=...` suppressions, and CI exit gates (`--fail-on`, `--min-kill-rate`).
