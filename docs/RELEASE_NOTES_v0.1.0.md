# MutLens v0.1.0 (Public Beta)

**Release Summary:** Initial public beta of **MutLens**, an AST test-theater detector and diff-scoped mutation auditor for Python `pytest` suites.

## Highlights

- **Static AST Test-Theater Rules (`TS001`–`TS008`):**
  - `TS001`: Assertion-free tests (respects `pytest.skip` and `raise AssertionError`).
  - `TS002`: Always-true literal and tuple `(expr, "msg")` assertions.
  - `TS003`: Existence/type-only assertions (`is not None`, `isinstance`, `len(...) >= 0`, `unittest.TestCase` `assertIsNotNone`/`assertIsInstance`).
  - `TS004`: Uncalled mock assertions (`mock.assert_called_once` missing `()`).
  - `TS005`: Tautological and call-echo assertions (`expected = fn(x); assert fn(x) == expected`), without flagging non-call state-retention checks (`rv = []; assert rv == []`).
  - `TS006`: Mock-only verification without value/state/exception assertions.
  - `TS007`: Self-target and internal-unit mocking (excluding stdlib and external I/O boundary prefixes, including import-site stdlib mocks).
  - `TS008`: Broad `except:` / `except Exception:` swallowing inside test bodies.
- **Conservative, Isolated AST Mutation Engine (`ROR`, `BCR`, `AOR`, `CBR`, `RVR`, `ESR`):**
  - Executes inside a temporary directory copy (`symlinks=True`, path-containment checks, secret-named host env-var scrubbing by default with `--inherit-env` opt-in).
  - Baseline green-suite gate and per-mutant test-execution timeouts (separating interpreter startup and test collection overhead from mutant execution).
- **Evidence-Based Attribution (`high` / `medium` / `low` confidence):**
  - Correlates surviving mutants with test mappings and semantically compatible static findings to report suspected root causes.
- **Developer Experience & CI:**
  - Terminal, JSON, Markdown, and SARIF v2.1.0 reports.
  - `--diff <git-ref>` line-scoped analysis, `[tool.mutlens]` `pyproject.toml` config, `# mutlens: ignore=...` inline suppressions, `--fail-on`, and `--min-kill-rate`.

## Installation

```bash
pip install -e .
```

Requires Python 3.11+ and `pytest>=7.4`.

## Known Beta Limitations

- Temporary-directory isolation is **not** an OS security sandbox; audit untrusted repositories inside a container or VM.
- Per-mutant `pytest` subprocess execution trades throughput for cross-platform safety (~1.3–2.5s+ per subprocess depending on installed plugins and OS I/O); use `--diff` and `--max-mutants` on larger projects.
- Direct-call test scoping can miss transitive callers or fixture-wrapped invocations.
