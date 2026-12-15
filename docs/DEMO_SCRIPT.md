# MutLens Demo Script & Visual Capture Plan

## 60–90 Second Terminal Demo Script

**Goal:** Show an all-green `pytest` suite failing to catch bugs, then show MutLens uncovering the test theater and attributing surviving mutants.

1. **[0:00–0:15] Setup & False Green Baseline**
   - Open `examples/sample_project/tests/test_billing.py`.
   - Run `pytest examples/sample_project/tests -v`.
   - Narration: *"All 8 tests pass in under a second. Looking at the coverage and green checkmarks, this PR looks ready to merge. But look closer: one test patches the internal helper it's supposed to test, another asserts `summary is not None`, another compares `normalize_coupon_code(...)` against itself, and another swallows `Exception`."*

2. **[0:15–0:35] Instant Static Test-Theater Scan**
   - Run `python -m mutlens analyze examples/sample_project --static-only --verbose`.
   - Point out the 5 findings (`TS005`, `TS008`, `TS003`, `TS007`, `TS006`), while `test_fetch_exchange_rate_external_boundary` (`urllib.request.urlopen`) and `test_calculate_shipping_cost_valid_and_boundaries` are cleanly ignored.

3. **[0:35–1:05] Isolated Mutation & Root-Cause Attribution**
   - Run `python -m mutlens analyze examples/sample_project --max-mutants 20`.
   - Highlight the mutation kill rate and the `[Surviving Mutant Attribution]` section showing **High Confidence** causes for self-mocked helpers (`TS007`) and swallowed exceptions (`TS008` + `ESR`), **Medium Confidence** for existence-only assertions (`TS003`), and **Low Confidence** for genuine missing boundaries (`score >= 80`).

4. **[1:05–1:25] CI / PR Gate Close**
   - Show `mutlens analyze . --diff origin/main --format sarif --output mutlens.sarif`.
   - Narration: *"Zero paid LLM APIs, never edits your original files, and drops straight into GitHub Actions."*

---

## Screenshot / Terminal Capture Plan (for README & Launch Posts)

1. **Capture 1 (`static-scan.png` / terminal cast):** Side-by-side split showing `pytest` green output (`8 passed`) vs. `mutlens analyze examples/sample_project --static-only` catching 5 theater findings.
2. **Capture 2 (`attribution.png`):** Cropped terminal view of `[Surviving Mutant Attribution]` showing `[HIGH CONFIDENCE]` (`TS007` / `TS008`), `[MEDIUM CONFIDENCE]` (`TS003`), and `[LOW CONFIDENCE]` (`missing_edge_case_or_equivalent_mutant`) together—highlighting calibrated confidence rather than noisy mutant dumps.
3. **Capture 3 (`sarif-ci.png`):** Example GitHub Actions `.github/workflows/ci.yml` check + `--diff origin/main` command.
