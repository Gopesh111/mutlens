# MutLens Architecture & Technical Validation

> **Project:** `mutlens` (AI Test Mock-Theater & Diff-Scoped Mutation Auditor)  
> **Target Runtime:** Python 3.11+ (stdlib-first core, zero paid APIs, cross-platform Windows/Linux/macOS)

---

## 1. Competitor Revalidation Summary

Before designing `mutlens`, existing tools in the Python testing ecosystem were independently revalidated:

| Tool | What It Actually Does | Verified Gap |
|---|---|---|
| [`az-pz/pytest-tidy`](https://github.com/az-pz/pytest-tidy) | Pure-stdlib AST linter for pytest syntax smells (`PTD002` always-true tuple asserts, `PTD003` empty tests, `PTD501` missing `()` on `mock.assert_called_once`). | Does not resolve mock targets against source units under test, does not detect mock-only tests or echo tautologies, and performs no mutation execution. |
| [`markng/pytest-leela`](https://github.com/markng/pytest-leela) | Type-aware AST mutation plugin inside `pytest` using import hooks and `--diff`. | Reports mutant kill/survival counts only; no test-theater static analysis or survivor-to-test-smell attribution. |
| [`nwyin/irradiate`](https://github.com/nwyin/irradiate) | Rust-backed high-speed mutation runner with pre-warmed pytest workers, fork-per-mutant, and `--diff`. | POSIX `fork()`-centric model; no AST mock-shadowing or assertion-strength diagnostics explaining *why* mutants survived. |
| [`martincjespersen/pytestmut`](https://github.com/martincjespersen/pytestmut) & `mutmut` | Mutation testing runners verifying code changes against `pytest`. | Focus purely on mutation score; do not distinguish missing edge cases from AI-generated mock-theater tests. |

**Core Architectural Thesis:** Combining **AST-based test-theater forensics** with **targeted mutation execution** enables evidence-based attribution—identifying *which* surviving mutants correlate with self-mocked targets, mock-only verification, weak assertions, or swallowed exceptions.

---

## 2. System Architecture & Data Flow

```
                       +-------------------------------+
                       |         CLI / Config          |
                       | mutlens analyze [--diff ...]  |
                       +---------------+---------------+
                                       |
         +-----------------------------+-----------------------------+
         |                                                           |
         v                                                           v
+-------------------------+                               +-----------------------+
|   Source Indexer (AST)  |                               |  Git Diff Scope (Opt) |
| - modules, functions,   |                               | - changed src lines   |
|   classes, line spans   |                               | - changed test files  |
+------------+------------+                               +-----------+-----------+
             |                                                        |
             +------------------------+-------------------------------+
                                      |
                                      v
             +------------------------------------------------+
             |       Phase A: Static Test-Theater Engine      |
             | - TS001 Empty / no-assertion test              |
             | - TS002 Always-true / literal / tuple assert   |
             | - TS003 Existence/type-only weak assertion     |
             | - TS004 Uncalled mock.assert_* attribute       |
             | - TS005 Tautological / echo assertion          |
             | - TS006 Mock-only verification (no state check)|
             | - TS007 Self-target / internal-unit mocking    |
             | - TS008 Swallowed exceptions in test body      |
             +------------------------+-----------------------+
                                      |
                                      v
             +------------------------------------------------+
             |     Phase B: Source-to-Test Relationship Map   |
             | - Import & alias resolution                    |
             | - Direct call-site matching                    |
             | - Naming convention fallback                   |
             +------------------------+-----------------------+
                                      |
                                      v
             +------------------------------------------------+
             |    Phase C: Targeted Mutation Runner           |
             | - Conservative AST mutant generation           |
             | - Isolated temp workspace copy (never edits    |
             |   original files)                              |
             | - Baseline pytest gate -> per-mutant pytest    |
             |   with timeout & targeted node/file selection  |
             +------------------------+-----------------------+
                                      |
                                      v
             +------------------------------------------------+
             |    Phase D: Evidence-Based Attribution Engine  |
             | - Links surviving mutants + test map + static  |
             |   findings using operator-semantic matching    |
             | - Assigns High / Medium / Low confidence       |
             | - Never claims certainty from pure correlation |
             +------------------------+-----------------------+
                                      |
                                      v
             +------------------------------------------------+
             |    Phase E: Multi-Format Reporting             |
             | - Terminal (ASCII-safe)  - JSON                |
             | - Markdown               - SARIF v2.1.0        |
             +------------------------------------------------+
```

---

## 3. Strict Layer Boundaries

1. **Static Analysis Layer (`mutlens/analyzer/`)**
   - Reads `.py` files read-only; parses AST safely (`SyntaxError` / encoding errors become non-fatal diagnostics, never crashes).
   - Produces `StaticFinding` objects + `SourceTestLink` mappings.
   - Has zero dependency on `subprocess` or `pytest` execution.
2. **Mutation Execution Layer (`mutlens/mutation/`)**
   - Generates `MutantSpec` objects from source ASTs using conservative operators (`ROR`, `BCR`, `AOR`, `CBR`, `RVR`, `ESR`).
   - Copies target project into an isolated `TemporaryDirectory` (skipping `.git`, `.venv`, caches, etc.), runs a green-baseline check first, then executes each mutant one by one inside the temp copy with `PYTHONPATH` prepending the temp root and a strict per-mutant timeout.
   - Guarantees user workspace immutability.
3. **Attribution Layer (`mutlens/attribution/`)**
   - Pure function over `(StaticFinding[], SourceTestLink[], MutantResult[]) -> Attribution[]`.
   - Uses **confidence tiers** (`high`, `medium`, `low`) and **suspected causes**—never claiming absolute causal proof when multiple tests overlap or linkage is indirect.
4. **Reporting Layer (`mutlens/reporting/`)**
   - Pure serializers converting `AnalysisReport` into Terminal, JSON, Markdown, and SARIF 2.1.0.

---

## 4. Detection Rules (`TS001`–`TS010`)

| Rule ID | Name | Severity | Core Heuristic |
|---|---|---|---|
| `TS001` | Assertion-free test | High | Test function has 0 `assert`, 0 `pytest.raises`/`assertRaises`, 0 `mock.assert_*` calls, and 0 known assertion helpers (`assert_*`, `pytest.fail`). |
| `TS002` | Always-true / tuple assertion | High | `assert True`, `assert 1`, `assert "str"`, or `assert (cond, "msg")` tuple literal that is unconditionally truthy. |
| `TS003` | Existence/type-only assertion | Medium | Test assertions consist exclusively of `is not None`, `bool(x)`, `isinstance(...)`, or `len(x) >= 0` on function outputs without verifying concrete values or properties. |
| `TS004` | Uncalled mock assertion | High | Attribute access like `mock.assert_called_once` as a standalone expression statement without `()`. |
| `TS005` | Tautological / echo assertion | High | `assert x == x`, `assert fn(a) == fn(a)`, or `expected = fn(a); assert fn(a) == expected` where both sides invoke the same pure-looking call with identical arguments. |
| `TS006` | Mock-only verification | Medium | Test performs `mock.assert_called*` / `.call_count` / `.called` checks without any assertion on returned values, mutated state, or raised exceptions. |
| `TS007` | Self-target / internal-unit mocking | High | Test patches (`@patch`, `with patch`, `mocker.patch`, `monkeypatch.setattr`) a project function/method that it directly exercises or that lives in the same module under test, bypassing known external I/O boundaries (`requests`, `httpx`, `sqlite3`, `subprocess`, `open`, `datetime`, `os`, etc.). |
| `TS008` | Swallowed exception in test | High | `try ... except:` / `except Exception:` / `except BaseException:` whose handler contains only `pass`, `...`, `continue`, `return`, or logging without re-raising or failing. |
| `TS009` | Status-only API assertion | Low | Asserts only HTTP 2xx status (`resp.status_code == 200`, `resp.ok`) with zero payload/state assertions (exempts health probes and `4xx`/`5xx` checks). |
| `TS010` | Excessive internal mocking | High / Medium | Patches `>= 2` internal project collaborators in one test or combines an internal patch with zero strong value assertions (external I/O mocks excluded). |

**Rule Suppression:** Supports inline `# mutlens: ignore=TS003,TS007` on the test `def`/decorator line or offending statement line, as well as `--ignore TS003` CLI / `[tool.mutlens]` config in `pyproject.toml`.

---

## 5. Conservative Mutation Operators

| Code | Operator | Example Transformation | Why Included |
|---|---|---|---|
| `ROR` | Relational boundary flip | `>=` → `>`, `<=` → `<`, `==` → `!=`, `is` → `is not` | Catches off-by-one and existence-only assertions (`TS003`). |
| `BCR` | Boolean logic inversion | `and` ↔ `or`, `not expr` → `expr` | Catches missing branch/condition tests. |
| `AOR` | Arithmetic operator swap | `+` ↔ `-`, `*` ↔ `/`, `//` ↔ `/` | Catches weak return checks (`is not None`). |
| `CBR` | Constant boundary tweak | Numeric compare literal `n` → `n + 1` (or `0` → `1`), `True` ↔ `False` in `return` | Catches hardcoded happy-path tests. |
| `RVR` | Return value nullification | `return expr` → `return None` (when `expr` is not `None`) | Catches assertion-free (`TS001`), mock-only (`TS006`), and self-mocked (`TS007`) tests. |
| `ESR` | Exception raise removal | `raise Err(...)` → `pass` | Catches swallowed exceptions (`TS008`) and untested error branches. |

---

## 6. Evidence-Based Attribution & Confidence Model

Rather than pretending static analysis *proves* causality, `mutlens` assigns **suspected root causes** with explicit confidence levels based on three orthogonal checks:

1. **Linkage Strength:** Did test `T` directly call `M.func_name` (`direct_call`), reach it via static AST call edges up to 3 hops (`transitive_call`), import `M.module` (`module_import`), or match by naming (`name_match`)? Static call chains are treated strictly as structural heuristics, not proof of runtime execution.
2. **Semantic Compatibility:** Could finding `F` logically hide mutant operator `M.operator`?
   - Example: `RVR` (`return None`) *would* be caught by `assert res is not None` (`TS003`), so `TS003` is **not** a plausible cause for `RVR` surviving. Conversely, `ROR`, `AOR`, `BCR`, and `CBR` *do* pass `assert res is not None`, making `TS003` a strong semantic match!
   - `TS007` / `TS010` (self-target or excessive internal mocking) prevent the real function body or collaborators from executing, so they are semantically compatible with *all* operators inside the mocked targets.
   - `TS009` (status-only HTTP assertions) passes arithmetic/branch mutations inside endpoints unless status handling breaks.
   - `TS008` (swallowed exception) specifically hides `ESR` (`raise` removal) and any error-triggering mutant.
3. **Test Isolation & Policy Layer (`mutlens/policy.py`):** Evaluates global, module-scoped (`[[tool.mutlens.policies]]`), `--max-inconclusive`, and `--baseline` delta gates without counting `TIMEOUT` mutants as killed.

**Confidence Tiers:**
* **`high`:** Direct target overlap (`TS007` patching `M`'s exact symbol/module, or `ESR` + `TS008`), OR sole mapped test has `TS001`/`TS002`/`TS006` and semantically matches `M`.
* **`medium`:** Direct/module link with semantically matching `TS003`/`TS005`, OR multiple tests cover `M` and a majority exhibit theater findings.
* **`low`:** Indirect/name-matched link only, OR no static theater finding exists (classified as `missing_edge_case` / `uncovered_branch` rather than test theater).

---

## 7. CLI Design

```bash
# Full static + targeted mutation audit
mutlens analyze [PATH]

# Fast static-only test-theater scan (no pytest execution)
mutlens analyze [PATH] --static-only

# Diff-scoped PR gate (only changed source/test files vs git ref)
mutlens analyze . --diff origin/main

# Output formats & CI gating
mutlens analyze . --format sarif --output mutlens.sarif --fail-on high --min-kill-rate 80
```

---

## 8. Performance, Security & Known Limitations

* **Performance:** Static analysis runs in milliseconds via `ast`. Mutation execution bounds cost via `--diff`, `--max-mutants`, targeted `pytest` node/file selection (running only mapped tests for each mutant), `--rootdir=.` scoping, and per-mutant execution timeouts (`--timeout 20`) enforced during `pytest_runtestloop` so interpreter startup and test collection latency do not consume mutant execution budget.
* **Security & Threat Model:** Never executes `eval()` on user code directly inside the `mutlens` process; all test runs happen in an isolated temporary directory copy excluding `.env.*` (except example templates), private key/credential files (`*.pem`, `*.key`, `id_rsa*`, `.ssh`, `.aws`, etc.), and symlinks resolving outside the repository root, with path-containment checks on target writes, expanded host secret env-var scrubbing (unless `--inherit-env`), and process-tree termination on timeout/exit (`TerminateJobObject` on Windows / `os.killpg` on POSIX) via `subprocess.Popen` (`shell=False`). Remaining threat model: repository code and `pytest` plugins still execute with local OS user privileges, network access, and host filesystem access—untrusted third-party repositories must be audited inside a container or VM.
* **Known Limitations (Documented Upfront):**
  1. Dynamic/metaprogrammed dispatch (`getattr`, dynamic `importlib`, complex pytest fixture factories returning wrapped callables) may produce incomplete static source-to-test links (falling back to module-level or file-level mapping).
  2. External boundary mocks configured via custom project-specific wrappers require allowlisting if they live inside project packages.
  3. Equivalent mutants (e.g., `x >= 0` vs `x > 0` when `x` is guaranteed non-zero by upstream invariants) cannot always be eliminated statically and may appear as `low`-confidence uncovered-branch survivors.
  4. On Windows, very large repositories (>10k files) should exclude build/data folders or use `--diff` to keep temp-copy setup fast.
