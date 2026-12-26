# OrthoGuard-XDP v2 — Phase 7 Summary (v2-next)

Compiled strictly from the Phase 7 receipts
(`docs/receipts/v2/phase7/readme-audit-receipt.txt`,
`docs/receipts/v2/phase7/v1-v2-nonregression-receipt.txt`), the QA reports
(og-qa-code and og-qa-audit), and the on-disk `README.md`,
`scripts/v2_phase7_audit_readme.py`, and `tests/v2/test_phase7_readme.py`.
No README, test, build, benchmark, NetNS/XDP, git commit, or push was
performed to produce this summary. The only file written for this summary is
this file.

Base: `v2-next` at commit `c186605`; canonical ABI SHA-256
`47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`.

## 1. Deliverables

| Path | Role |
|---|---|
| `README.md` | Flagship v2 README (replaces the v1 root README on the v2 branch; the full v1 README is preserved verbatim inside the collapsible `## Legacy v1 Frozen Provenance` `<details>` block) |
| `scripts/v2_phase7_audit_readme.py` | Deterministic read-only README truth auditor: LF-only/size, relative link/image existence and link-root containment, same-sentence/clause negation-aware Anti-Paperware lexical scan, receipt-derived numeric checks (0 drift), 8 legacy cross-layer tokens, frozen legacy-block SHA-256 pin |
| `tests/v2/test_phase7_readme.py` | 20 non-destructive README-auditor tests (clean pass + JSON, LF/content, broken links/images, lexical violations + negation/allowed legacy exemption, numeric drift, missing README, CRLF, legacy-block hash/edit, green-verdict gates, table-cell lexical boundary, `number_forms`, invalid-UTF-8 receipts, cwd-independence) |
| `docs/receipts/v2/phase7/readme-audit-receipt.txt` | Receipt of auditor run, JSON summary, pytest run, README stats, git status |
| `docs/receipts/v2/phase7/v1-v2-nonregression-receipt.txt` | Receipt of `cross_layer_audit.py` (with phase7f receipts restored), ABI checks, frozen-surface check vs `c186605`, git status |

## 2. README rewrite (Before -> After)

| Metric | Before (`c186605` v1 README) | After (Phase 7) |
|---|---|---|
| Bytes / lines | 19,565 B / 371 lines | 39,888 B / 700 lines / 5,241 words |
| CR bytes | 0 | 0 (LF-only, `< 1,000,000` B) |
| v1 preservation | Legacy v1 README in `Legacy v1 Frozen Provenance` | Same (byte-identical) |
| v2 content | Phase 7 start | 5 architectural highlights, pipeline table, Tables A/B (verifier, 10-trial latency, offline/EoT/R1–R7/T4), Honest Scope & Limitations, 3-tier reproducibility, layout, citation, two embedded Phase 5 preview PNGs (`fig3`, `fig5`) |
| Legacy v1 block SHA-256 | n/a (was the whole file) | `ed2c8e2effa12881198d5934216396c07f71587488fe9727e5462ba6172e338e` (byte-identical verbatim v1 block) |
| Cross-layer tokens | 8/8 | 8/8 |

Key Honest Scope points retained from the manifest/Phase 4C summaries:
WSL2 generic XDP + clsact TC only (NOT native-NIC/line-rate/Mpps); 1,021,190
rows / 180/180 shards; Rule-2 80–90% clear-traffic target not met; Rule-4
continual-adaptation/noise/poisoning receipts absent; Rule-6 self-defense cost
sweep absent; Rule-7 hot-swap load drop-rate measurement absent; Rule-3
ablation only; R1 denominators; EoT offline sampled stress not live ASR;
Gate-2 R7 gate value `0.610890` FAIL vs final rescore `0.648641` (short by
`0.00136`, not the gate value); R2 attribution gap `8,410` vs `8,383+26=8,409`;
earlier-run variance disclosed; null f28/f29/f27 and zero-egress-byte fields;
Fix-1/Fix-2 provenance caveats (Fix 1 dispatch-recorded per
`phase4c-summary.md` Unverified-or-Mock; Fix 2 per `phase3b-summary.md`
Unverified-or-Mock and `og_v2_ctl.c`/commit `af58d47`; no receipt shows a
nonzero `tailcall_fail` driven to zero; `tailcall_fail` was `0` in Before
4B-3 too); Figure 5 is R1–R6 (R7 teardown not plotted); ctl subcommands are
`attach`/`detach`/`stats`/`rotate-salt` (`--tier2` engine swap).

## 3. Receipt-verified results

From `docs/receipts/v2/phase7/readme-audit-receipt.txt`:

- `python3 scripts/v2_phase7_audit_readme.py`: `PHASE7_README_AUDIT: PASS`,
  `readme_bytes: 39888`, `cr_bytes: 0`, relative links `18 (unique 13)`,
  relative images `7`, `broken links (0): []`, `lexical violations (0): []`,
  `number checks: 99 passed, 0 failed`, `drift (0): []`,
  `legacy tokens present (8/8): []`, `failures: 0`, `rc=0`.
- `--json`: verdict `PASS`, all failure lists empty (`number_checks_passed:
  99`, `number_checks_failed: 0`).
- `python3 -m pytest tests/v2/test_phase7_readme.py
  tests/v2/test_phase5b_paper.py tests/v2/test_phase5_figures.py -v`:
  `61 passed in 27.54s`, `pytest_rc=0` (20 phase-7 + 26 paper + 15 figures).
- Plain runner of `tests/v2/test_phase7_readme.py`: `20 passed, 0 failed`
  (QA round 3 re-run).

From `docs/receipts/v2/phase7/v1-v2-nonregression-receipt.txt`:

- `python3 scripts/cross_layer_audit.py`: `OVERALL: PASS (10/10 checks
  passed)`, `cross_layer_audit_rc=0`; tracked
  `docs/receipts/phase7f-cross-layer-audit.json`/`.txt` were restored to
  `HEAD` with `git checkout --` (`git_checkout_rc=0`), and the restore diff is
  empty.
- `python3 scripts/v2_gen_abi_hash.py --check`: `ABI_HASH_CHECK: PASS`,
  `abi_gen_rc=0`.
- `python3 control_plane/v2/abi_v2.py --check`: `ABI_V2_CHECK: PASS`,
  `abi_py_rc=0`.
- Frozen surface diff vs `c186605` (`common`, `data_plane`, `tools`,
  `control_plane`, `paper`, `paper_v2`, `scripts/cross_layer_audit.py`,
  `docs/receipts/phase7`, `docs/receipts/phase7f-*`, and v2 phase 2–6
  receipts): empty.
- `git status --short`: `M README.md`; untracked `docs/receipts/v2/phase7/`,
  `scripts/v2_phase7_audit_readme.py`, `tests/v2/test_phase7_readme.py`; the
  five pre-existing untracked `paper/` drafts remain untouched.

## 4. QA loop (max 5 iterations)

| Iteration | og-qa-code | og-qa-audit |
|---|---|---|
| 1 | FAIL (6 minor): `number_forms` zero/tiny candidates; whole-sentence lexical scope/abbreviation splits; unconfined links; cwd-dependent default README; unchecked green verdicts/missing manifest tokens; test coverage gaps | FAIL (5: 3 major, 2 minor): Gate-2 vs rescore wording; incomplete Honest Scope; unsupported "drove tailcall_fail to 0"; Figure 5 R1–R7 caption; ctl `dump`/`swap` subcommands |
| 2 | FAIL (3 minor): negative/tiny `number_forms`; invalid-UTF-8 receipt traceback; missing regression tests for green gates/table-cell/number_forms/UTF-8 | FAIL (1 major): Fix-2 provenance mis-cited to `phase4c-summary.md` (should be `phase3b-summary.md` + `og_v2_ctl.c`/commit `af58d47`) |
| 3 | **PASS** | **PASS** |

All fixes were applied by `og-work-impl-b` (writer) and verified by the
primary agent through fresh receipt runs; the auditors/reviewer are read-only.

## 5. Honesty List

**Verified**

- README auditor PASS 99/99, 0 lexical violations, 0 broken links/images,
  8/8 legacy tokens, 0 CR bytes, 39,888 bytes (fresh receipt
  `readme-audit-receipt.txt`).
- 57 -> then 61 pytest passed across the three README/paper/figure suites
  (`pytest_rc=0` in `readme-audit-receipt.txt`), 20 phase-7 tests.
- `cross_layer_audit.py` 10/10 PASS and ABI checks PASS on the final README
  (fresh receipt `v1-v2-nonregression-receipt.txt`), with phase7f receipts
  restored afterwards.
- Frozen surfaces untouched vs `c186605`; legacy v1 block byte-identical
  (`ed2c8e2e...`); five pre-existing untracked `paper/` files untouched.
- QA pass verdicts from og-qa-code round 3 and og-qa-audit round 3.

**Unverified-or-Mock**

- None for this phase's README numbers: every checked value is read at runtime
  from the cited receipts/manifest by `scripts/v2_phase7_audit_readme.py`.
- README's Fix-1/Fix-2 kernel-fix provenance is explicitly labelled as
  source-inspected/dispatch-recorded (not receipt-diff-backed), per
  `phase4c-summary.md` and `phase3b-summary.md` Unverified-or-Mock; no new
  kernel experiment was run in Phase 7.

**Not-done-or-Blocked**

- No new kernel build, BPF verifier load, NetNS/XDP run, benchmark, Tectonic
  build, or new measurement was run in Phase 7 (receipt reuse only).
- Git commit of the Phase 7 files, `main` integration, and GitHub push were
  not performed by the worker authors or this summary; they are the primary
  agent's post-QA step.
- No `scripts/v2_phase7_audit_readme.py` check was added to README's Tier 1
  command block; the README intentionally does not cite any
  `docs/receipts/v2/phase7/` path before commit.
