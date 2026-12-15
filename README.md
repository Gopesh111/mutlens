# MutLens

**AST test-theater detector and diff-scoped mutation auditor for Python `pytest` suites.**

MutLens catches tests that pass without actually verifying behavior—such as self-mocked units, mock-only assertions, echo tautologies, existence-only checks, and swallowed exceptions—and correlates surviving AST mutants back to those test weaknesses with explicit **High / Medium / Low** confidence.

---

## Why MutLens?

AI coding assistants and rushed PRs often produce **all-green test suites with high line coverage** that fail to catch real bugs:

1. **Test-smell linters** (like `pytest-tidy`) catch syntax bugs (`assert (a == b, "msg")`, missing `()` on `mock.assert_called_once`), but do not execute mutations or resolve mock targets against the source unit under test.
2. **Mutation testers** (`mutmut`, `pytest-leela`, `irradiate`, `pytestmut`) report *which* mutants survived, but leave engineers to hunt down whether a survivor came from a missing boundary case or from mock theater.

**MutLens bridges both layers** in one deterministic, zero-API-key Python tool:
- Runs **static AST test-theater analysis** (`TS001`–`TS008`).
- Maps test functions to source modules/symbols and executes **conservative, targeted AST mutations** (`ROR`, `BCR`, `AOR`, `CBR`, `RVR`, `ESR`) in an isolated temporary directory copy.
- Attributes each **surviving mutant** to suspected root causes with an evidence trail and calibrated confidence (`high`, `medium`, `low`).

---

## Architecture

```
  Target Repo / --diff <ref>
             |
   +---------+---------+
   |                   |
   v                   v
Source Indexer    Static Test-Theater Engine (TS001-TS008)
(AST modules &    (assertions, mocks, swallowed exceptions)
 symbol spans)         |
   |                   |
   +---------+---------+
             |
             v
  Source-to-Test Linker (imports, calls, mock targets, naming)
             |
             v
  Isolated Temp-Dir Mutation Runner (ROR, BCR, AOR, CBR, RVR, ESR)
   - Never modifies user files
   - Baseline green gate + per-mutant pytest + timeout
             |
             v
  Evidence-Based Attribution Engine (High / Medium / Low confidence)
             |
             v
  Terminal | JSON | Markdown | SARIF 2.1.0
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for rule definitions, mutation operators, and confidence-scoring logic.

---

## Installation

Requires **Python 3.11+** and `pytest>=7.4` (no paid API keys or external services).

```bash
git clone https://github.com/Gopesh111/mutlens.git
cd mutlens
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
.venv\Scripts\Activate.ps1

pip install -e .
```

You can also invoke it directly from a checkout via `python -m mutlens`.

---

## Quick Start (Under 5 Minutes)

### 1. Run the reproducible sample audit

The repository includes a realistic billing module and test suite at `examples/sample_project/` covering 7 common testing patterns (plus a valid external HTTP mock control):

```bash
# Fast static-only scan (< 1 second)
python -m mutlens analyze examples/sample_project --static-only --verbose

# Full static + isolated mutation + attribution audit
python -m mutlens analyze examples/sample_project --verbose --max-mutants 50
```

### 2. Example Observed Output (`examples/sample_project`)

```text
========================================================================
MutLens v0.1.0 | mode=full | target=./examples/sample_project
========================================================================
Scanned: 1 test file(s), 8 test function(s), 2 source file(s)
Static test-theater findings: 5 (high=2, medium=3, low=0)
Mutations: 40 total | killed=18, survived=22, timeout=0, error=0 | kill rate=45.0%

[Static Test-Theater Findings]
  [HIGH  ] TS005 (tautological-assertion) tests/test_billing.py:37 in test_normalize_coupon_code
           Tautological assertion (both sides resolve to the same expression `normalize_coupon_code(' save 20 ')`); this passes regardless of implementation correctness.
  [HIGH  ] TS008 (swallowed-exception) tests/test_billing.py:58 in test_validate_refund_window
           Broad `except Exception:` block swallows exceptions without failing, re-raising, or asserting.
  [MEDIUM] TS003 (weak-existence-assertion) tests/test_billing.py:30 in test_format_invoice_summary
           Test `test_format_invoice_summary` only checks non-None existence (`is not None`) without verifying concrete output values or state.
  [MEDIUM] TS007 (internal-unit-mocking) tests/test_billing.py:41 in test_apply_loyalty_discount
           Test `test_apply_loyalty_discount` patches internal symbol `commerce.billing._compute_tier_rate` inside module `commerce.billing` under test.
  [MEDIUM] TS006 (mock-only-verification) tests/test_billing.py:47 in test_dispatch_receipt
           Test `test_dispatch_receipt` only verifies mock call expectations without asserting any return value, state change, or exception.

[Surviving Mutant Attribution (Suspected Root Causes)]
  [HIGH   CONFIDENCE] commerce/billing.py:41 (_compute_tier_rate) [RVR] -> self_target_or_internal_mocking
           Mutation: Replaced `return 0.0` with `return None`
           Diagnosis: Suspected self target or internal mocking in `test_apply_loyalty_discount` (TS007) allowed `RVR` mutant to survive.
  [HIGH   CONFIDENCE] commerce/billing.py:61 (validate_refund_window) [ESR] -> swallowed_exception_hiding_failure
           Mutation: Removed exception `raise ValueError('days_since_purchase cannot be negative')` (replaced with `pass`)
           Diagnosis: Suspected swallowed exception hiding failure in `test_validate_refund_window` (TS008) allowed `ESR` mutant to survive.
  [MEDIUM CONFIDENCE] commerce/billing.py:21 (format_invoice_summary) [AOR] -> weak_existence_assertion
           Mutation: Swapped arithmetic operator `amount * 0.18` to `amount / 0.18`
           Diagnosis: Suspected weak existence assertion in `test_format_invoice_summary` (TS003) allowed `AOR` mutant to survive.
  [LOW    CONFIDENCE] commerce/billing.py:67 (classify_risk_tier) [ROR] -> missing_edge_case_or_equivalent_mutant
           Mutation: Replaced `score >= 80` with `score > 80`
           Diagnosis: Mapped test(s) (test_classify_risk_tier) had no matching static test-theater smells; surviving mutant suggests an untested boundary/branch case or an equivalent mutant.
```

Notice that `test_fetch_exchange_rate_external_boundary` (which mocks `urllib.request.urlopen`) is **not** flagged by `TS007`, and `test_calculate_shipping_cost_valid_and_boundaries` kills its primary mutants cleanly.

---

## CLI Usage & CI Integration

```bash
# Scan only tests & changed source lines vs. origin/main
mutlens analyze . --diff origin/main

# Output JSON, Markdown, or SARIF 2.1.0 for GitHub Code Scanning
mutlens analyze . --format sarif --output mutlens.sarif
mutlens analyze . --format markdown --output mutlens-report.md
mutlens analyze . --format json --output mutlens-report.json

# Fail CI on high-severity findings or low mutation kill rate
mutlens analyze . --fail-on high --min-kill-rate 75

# Forward sensitive host environment variables only when explicitly needed
mutlens analyze . --inherit-env
```

### Configuration & Suppressions

Configure defaults in `pyproject.toml`:

```toml
[tool.mutlens]
ignore_rules = ["TS003"]
max_mutants = 60
timeout_sec = 20.0
boundary_mock_prefixes = ["my_org.external_sdk"]
```

Suppress a specific line or test inline:

```python
def test_pure_void_callback():  # mutlens: ignore=TS006
    cb = MagicMock()
    run_callback(cb)
    cb.assert_called_once()
```

---

## Detection Rules

| Rule | Name | Severity | What It Catches |
|---|---|---|---|
| `TS001` | `assertion-free-test` | High | Tests with no `assert`, `pytest.raises`, or mock assertions (ignores `pytest.skip`). |
| `TS002` | `always-true-assertion` | High | `assert True`, non-empty literal assertions, and `assert (cond, "msg")` tuple bugs. |
| `TS003` | `weak-existence-assertion` | Medium | Tests whose assertions only verify `is not None`, `isinstance(...)`, or `len(...) >= 0`. |
| `TS004` | `uncalled-mock-assertion` | High | `mock.assert_called_once` missing trailing `()`. |
| `TS005` | `tautological-assertion` | High | `assert x == x` or local echo `expected = fn(a); assert fn(a) == expected`. |
| `TS006` | `mock-only-verification` | Medium | Tests verifying only mock calls with zero state/return/exception assertions. |
| `TS007` | `self-target-mocking` | High / Medium | Patching the exercised project unit or an internal helper rather than an external boundary. |
| `TS008` | `swallowed-exception` | High | `except:` or `except Exception:` blocks that swallow errors without failing or re-raising. |

---

## How Mutation Testing & Attribution Confidence Work

### Targeted Mutation Operators
Rather than mutating an entire repository indiscriminately, MutLens scopes mutations to tested/diff-touched functions (`--diff` or `--source`) and applies six conservative AST operators (`mutlens/mutation/operators.py`):

| Operator | Transformation | Target Blind Spot |
|---|---|---|
| `ROR` | `>=` ↔ `>`, `<=` ↔ `<`, `==` ↔ `!=`, `is` ↔ `is not` | Off-by-one boundary checks |
| `BCR` | `and` ↔ `or`, `not x` → `x` | Missing boolean branch coverage |
| `AOR` | `+` ↔ `-`, `*` ↔ `/`, `//` ↔ `/`, `%` ↔ `*` | Existence-only checks (`is not None`) |
| `CBR` | Comparison literal `n` → `n + 1` (`0` → `1`), `True` ↔ `False` return | Hardcoded single-path assertions |
| `RVR` | `return expr` → `return None` | Assertion-free (`TS001`) & mock-only (`TS006`) tests |
| `ESR` | `raise Exc(...)` → `pass` | Swallowed exceptions (`TS008`) |

Each mutant executes inside an isolated temporary copy of your repository (`tempfile.TemporaryDirectory`) with a baseline green-suite gate and per-mutant subprocess timeout. Your working tree is never edited.

### Attribution Confidence Levels
When a mutant survives, MutLens checks mapped tests for semantically compatible static findings and assigns **evidence-based suspected causes**—never claiming formal causal proof:

- **`high` confidence:** Direct symbol/module self-mocking (`TS007`) shadowing the mutated function or helper; `TS008` swallowing exceptions on an `ESR` (`raise` removal) mutant; or the sole mapped test has `TS001`, `TS002`, `TS005`, or `TS006`.
- **`medium` confidence:** Direct or module-level link with semantically compatible `TS003` (`is not None` allows `ROR`/`AOR`/`BCR`/`CBR` to survive, though not `RVR`) or `TS008` on non-`ESR` branches, or overlapping tests where smells appear.
- **`low` confidence:** No compatible test-theater findings in mapped tests (suggesting a missing boundary case or an equivalent mutant) or no direct test mapping (`uncovered_function_or_indirect_call`).

---

## Comparison with Existing Tools

| Capability | `pytest-tidy` | `mutmut` | `pytest-leela` | `irradiate` | **MutLens** |
|---|---|---|---|---|---|
| Static AST test-smell linting | Yes (`PTD*` syntax/mock smells) | No | No | No | Yes (`TS001`–`TS008`) |
| Self-target mock resolution (`TS007`) | No | No | No | No | **Yes** |
| Call-echo tautology & mock-only rules (`TS005`, `TS006`) | No | No | No | No | **Yes** |
| Mutation testing | No | Yes | Yes (import hooks, `--diff`) | Yes (Rust + `fork`, `--diff`) | Yes (isolated temp copy, `--diff`) |
| Surviving-mutant root-cause attribution | No | No | No | No | **Yes** (calibrated confidence) |
| Cross-platform (Windows + POSIX) | Yes | Historically POSIX-oriented | Yes | POSIX `fork()`-centric | **Yes** |
| Execution speed (mutation phase) | N/A | Moderate | Fast (in-process) | Fastest (pre-warmed Rust workers) | Slower (cold subprocess per mutant) |

> **Honest trade-off:** `irradiate` and `pytest-leela` are faster for large-scale mutation runs and support more mutation operators; `pytest-tidy` offers `--fix` autofixes. MutLens focuses specifically on bridging test-theater static analysis with targeted mutation attribution.

---

## Running Tests

```bash
python -m pytest tests/ -v
```

---

## Known Limitations & Security Boundary

- **Temp-directory isolation is not a security sandbox:** MutLens copies the target repository to a temporary directory, preserves symlinks (`symlinks=True`) without dereferencing external files, and scrubs common secret-shaped environment variables (`*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `AWS_*`, etc.) unless `--inherit-env` is passed. However, `pytest` still executes repository test/source code as the current OS user—run MutLens inside a container or VM if auditing untrusted third-party repositories.
- **Correlation vs. causality:** MutLens reports *suspected root causes* with confidence levels (`high`, `medium`, `low`). When multiple tests exercise the same function, static smells represent evidence-backed suspects rather than formal proof.
- **Direct-call test scoping & fixtures:** When tests call a function directly, MutLens scopes mutant execution to those mapped test node IDs for speed. Functions also exercised indirectly via `pytest` fixtures or wrapper classes (e.g., `HelpFormatter` calling `wrap_text`) may show surviving mutants under direct scoping.
- **Intentional smoke & reflexivity tests:** Assertion-free "does-not-raise" smoke tests (`TS001`) and `__eq__` / `__hash__` / cache-identity tests (`TS005`, e.g. `assert obj == MyClass(x)`) can be suppressed with `# mutlens: ignore=TS001` or `# mutlens: ignore=TS005`.
- **Equivalent mutants:** Conservative operators reduce equivalent mutants, but upstream invariants (for example, `order_total` already guaranteed non-zero) can still produce `low`-confidence survivors.
- **Subprocess mutation overhead:** Isolated `pytest` subprocess execution runs safely across Windows, Linux, and macOS without modifying source files, at the cost of per-mutant process startup time; use `--diff` and `--max-mutants` on large repositories.
- **Supported Python versions:** Tested on Python 3.11 (configured for 3.11–3.13; uses stdlib `tomllib` and `ast.unparse`).

---

## Roadmap

- Optional pytest plugin / in-process worker pool for faster POSIX execution while keeping Windows subprocess safety.
- Expanded external boundary presets (FastAPI `TestClient`, SQLAlchemy session fixtures, Celery).
- Transitive intra-module callee discovery for deeper helper-to-test mapping.
- `pre-commit` hook definition for fast `--static-only` checks on staged test edits.

---

## Contributing & License

Contributions are welcome—see [CONTRIBUTING.md](CONTRIBUTING.md). Released under the [MIT License](LICENSE).
