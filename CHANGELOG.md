# Changelog

All notable changes to this project will be documented in this file.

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
