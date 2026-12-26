# OrthoGuard-XDP v2 — Phase 6 Summary (v2-next)

Compiled strictly from the Phase 6 receipts
(`docs/receipts/v2/phase6/latex-build-receipt.txt`,
`docs/receipts/v2/phase6/tex-audit-receipt.txt`,
`docs/receipts/v2/phase6/nonregression-receipt.txt`,
`docs/receipts/v2/phase6/tectonic-main.log`,
`docs/receipts/v2/phase6/tectonic-stdout.log`), the Phase 5B receipts for the
Before side
(`docs/receipts/v2/phase5b/latex-build-receipt.txt`,
`docs/receipts/v2/phase5b/tex-audit-receipt.txt`,
`docs/receipts/v2/phase5b/nonregression-receipt.txt`), and the on-disk
`paper_v2/main.tex` for the table inventory, the current
`scripts/v2_phase5b_audit_tex.py` / `tests/v2/test_phase5b_paper.py` for the
code-QA round-1 fix notes, and current `paper_v2/main.tex` /
`paper_v2/REPRODUCIBILITY.md` for the audit round-1 text fixes and the audit
round-2 provenance wording fix. No LaTeX
build, pytest run, benchmark, figure build, NetNS/XDP action, git operation or
receipt write was performed to produce this summary; the only file edited for
this refresh is this summary file.

The current Phase 6 receipts are dated `2026-12-26T04:22:28Z` (LaTeX build),
`2026-12-26T04:22:37Z` (TeX audit) and `2026-12-26T04:22:37Z` (non-regression).
The LaTeX build, TeX-audit and non-regression receipts were refreshed after
the audit round-2 provenance wording fix to
`paper_v2/REPRODUCIBILITY.md` (and the earlier audit round-1 text fixes to
`paper_v2/main.tex` and `paper_v2/REPRODUCIBILITY.md`: ROC-AUC attribution,
rescore identity wording and the `cross_layer_audit` non-read-only warning; see
Section 6); the earlier
code-QA round-1 fixes to `scripts/v2_phase5b_audit_tex.py` and
`tests/v2/test_phase5b_paper.py` remain in place, and the refreshed TeX audit
re-checks the saved Phase 6 Tectonic log.
The Phase 5B receipts are the refreshed post-round-3 set dated
`2026-12-26T02:29:05Z` (TeX audit) and `2026-12-26T02:29:15Z` (build and
non-regression).

Provenance (audit round-2 wording fix, `paper_v2/REPRODUCIBILITY.md` Section 2,
lines 73–83): branch `v2-next` at base commit `a5c2dc3` (the Phase 5B commit
that added the manuscript, bibliography, guide, static TeX auditor and its
tests). The Phase 5A receipts (R10–R16) were generated at `ad7eeb4`, the parent
of base `a5c2dc3`; the Phase 4C, 4A-2 and 4B-3 receipts (R1–R9) are earlier
committed artefacts. The Phase 6 revision of `paper_v2/main.tex` and the
matching updates to `paper_v2/REPRODUCIBILITY.md`,
`scripts/v2_phase5b_audit_tex.py` and `tests/v2/test_phase5b_paper.py` are
working-tree changes on top of `a5c2dc3`, not part of that commit; the Phase 6
manuscript audit/build receipts are written under `docs/receipts/v2/phase6/`
by the primary-agent verification step, and the R1–R16 data receipts are
unchanged. The Phase 6 non-regression receipt records tracked changes against
`a5c2dc3`; the Phase 5B receipt records its frozen-surface baseline as
`ad7eeb4`.

## 1. Before (a5c2dc3; Phase 5B receipts) versus After (Phase 6)

| Metric | Before (Phase 5B receipts) | After (Phase 6 receipts) |
|---|---|---|
| Tectonic build | Tectonic 0.17.0, `rc: 0`; `IEEEtran.cls` conference, `IEEEtran.bst` 1.14; output temp dir `og_v2_p5b_build` | Tectonic 0.17.0, `rc: 0`; `IEEEtran.cls` conference, `IEEEtran.bst` 1.14; output temp dir `og_v2_p6_build` |
| PDF pages | 18 | 16 |
| `main.pdf` bytes | 346,185 | 334,082 |
| `main.pdf` SHA-256 | `3bcc945bd7f5fd8a6f7f5d303dbe145e8c86cc5c236b68a3b7bf8786df9c7300` | `f6174ead78d40c9a45b9b74ff30b5137d388b3775b51e60b78a1386fb9e685c5` |
| References start page | p17 (dispatch-supplied; not present in the Phase 5B receipts; see Honesty Lists) | p11 (`PHASE6_REFERENCES_START_PAGE: 11`; limit `<= 14`; main-body pages before references = 10) |
| LaTeX errors | 0 | 0 |
| Undefined refs/cites | 0 (`undefined_ref_or_cite=0`) | 0 (`undefined_ref_or_cite=0`; audit `undefined_refs_cites=0`) |
| Overfull `\hbox` | 3 Tectonic stdout mentions (Phase 5B `main.log` scan does not record an overfull count) | 0 (`main.log` `overfull_hbox=0`; stdout `overfull_mentions=0`) |
| Font-shape undefined | 58 `main.log` lines (`font_shape_undefined_lines=58`) | 0 (`main.log` `font_shape_undefined=0`; stdout `fontshape_mentions=0`) |
| Underfull `\hbox` | 242 Tectonic stdout mentions (Phase 5B `main.log` underfull count not recorded) | 21 Tectonic stdout mentions; 5 lines in `main.log` (audit limit `<= 30`) |
| Labels | 60 (unique 60) | 64 (unique 64); 0 duplicate |
| Refs | 73 (unique 39); 0 dangling | 75 (unique 44); 0 dangling |
| Cite keys | 40 occurrences, 32 unique; 32 bib entries; 0 missing/uncited/duplicate | 56 occurrences, 32 unique; 32 bib entries; 0 missing/uncited/duplicate |
| Figures | 6 `\includegraphics`; 6/6 stems present; 0 missing | 6 `\includegraphics`; 6/6 stems present; 0 missing |
| Lexical violations / forbidden markers | 0 / 0 | 0 / 0 |
| Main-body internal jargon | Not checked in the Phase 5B receipt | 0 occurrences (`main_body_cutoff: \bibliographystyle{`) |
| Required receipts readable | 6/6 | 6/6 |
| Numeric token checks | 93 passed, 0 failed | 93 passed, 0 failed |
| Static TeX audit verdict | `PHASE5B_TEX_AUDIT: PASS`, `rc=0`, failures 0 | `PHASE5B_TEX_AUDIT: PASS`, `rc=0`, failures 0 |
| Tables | Not counted in the Phase 5B receipts | 19 on disk in `paper_v2/main.tex`: 8 main body + 11 appendix, including the Related-Work matrix `tab:related` |
| pytest (paper + figures suites) | 34 passed in 8.55 s (`pytest_rc=0`) | 41 passed (26 paper + 15 figures) in 18.60 s (`pytest_rc=0`) |
| Plain runner `test_phase5b_paper.py` | 19 passed, 0 skipped, 0 failed | 26 passed, 0 skipped, 0 failed |
| ABI hash check | `ABI_HASH_CHECK: PASS` (`abi_gen_rc=0`); `ABI_V2_CHECK: PASS` (`abi_py_rc=0`) | Same, `ABI_HASH_CHECK: PASS`; `ABI_V2_CHECK: PASS`; canonical SHA-256 `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c` |
| `cross_layer_audit` | `OVERALL: PASS (10/10 checks passed)`, `audit_rc=0` | `OVERALL: PASS (10/10 checks passed)`, `audit_rc=0` |
| Frozen surface | `git diff --name-only ad7eeb4` empty; frozen surface untouched | Frozen-surface check empty; phase7f restore list empty; tracked diff vs `a5c2dc3` lists only 4 Phase 6 files |
| `paper_v2/` contents | Source only: `REPRODUCIBILITY.md` 20,464 B, `main.tex` 104,603 B, `references.bib` 7,616 B; generated-clutter check empty | Source only: `REPRODUCIBILITY.md` 27,181 B, `main.tex` 84,617 B, `references.bib` 7,616 B; generated-clutter check empty |

## 2. Tectonic build and log hygiene

### After (Phase 6)

Receipts: `docs/receipts/v2/phase6/latex-build-receipt.txt`,
`docs/receipts/v2/phase6/tectonic-main.log`,
`docs/receipts/v2/phase6/tectonic-stdout.log`.

- Command: `tectonic --keep-logs -o C:\Users\USER\AppData\Local\Temp\opencode\og_v2_p6_build main.tex`,
  working directory `C:\OrthoGuard-XDP\paper_v2`; `rc: 0`.
- `main.pdf`: 334,082 bytes, 16 pages, SHA-256
  `f6174ead78d40c9a45b9b74ff30b5137d388b3775b51e60b78a1386fb9e685c5`.
- `PHASE6_REFERENCES_START_PAGE: 11` appears in `tectonic-main.log` (line 428),
  matching the receipt's `references_start_page: 11` (`<= 14` target;
  `main_body_pages_before_references=10`).
- `main.log` scan: `errors=0`, `undefined_ref_or_cite=0`, `overfull_hbox=0`,
  `font_shape_undefined=0`, `underfull_hbox_lines=5`.
- Tectonic stdout scan: `overfull_mentions=0`, `fontshape_mentions=0`,
  `underfull_mentions=21`.
- Bibliography: `main.blg present=True`; `IEEEtran.bst` `Done`.
- The receipt notes 0 LaTeX errors, 0 undefined references/citations, 0 Overfull
  hbox and 0 font-shape warnings; build output stayed in the temp directory
  outside git and `paper_v2` contains source only. The non-regression receipt
  records an empty generated-clutter check under `paper_v2/`.

### Before (Phase 5B)

Receipt: `docs/receipts/v2/phase5b/latex-build-receipt.txt`.

- Command targeted temp dir `og_v2_p5b_build`; `rc: 0`; 346,185 bytes, 18 pages,
  SHA-256 `3bcc945bd7f5fd8a6f7f5d303dbe145e8c86cc5c236b68a3b7bf8786df9c7300`.
- `main.log` scan: `errors=0`, `undefined_ref_or_cite=0`,
  `font_shape_undefined_lines=58`.
- Tectonic stdout scan: `underfull_hbox_mentions=242`,
  `overfull_hbox_mentions=3`, `undefined_ref_or_cite_lines=0`.
- `main.blg` present; `IEEEtran.bst` `Done`.
- The Phase 5B build receipt did not record a references-start marker or a
  `main.log` underfull/overfull count.

## 3. Static TeX traceability and main-body audit

### After (Phase 6)

Receipt: `docs/receipts/v2/phase6/tex-audit-receipt.txt`.

Command: `python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib --log docs/receipts/v2/phase6/tectonic-main.log`

- Labels: 64 (unique 64), 0 duplicate labels; refs: 75 (unique 44), 0 dangling.
- Citations: 56 cite-key occurrences (unique 32); 32 bib entries; 0 missing cite
  keys, 0 uncited bib entries, 0 duplicate bib keys.
- Figures: 6 `\includegraphics`; 0 missing files; required figure stems 6/6.
- Lexical violations: 0; forbidden markers: 0.
- Main-body internal jargon: 0 occurrences (`main_body_jargon_occurrences (0): []`;
  cutoff `\bibliographystyle{`).
- Required receipts readable: 6/6.
- Numerical token checks: 93 passed, 0 failed.
- Log hygiene (`--log`): `latex_errors=0`, `undefined_refs_cites=0`,
  `overfull_hbox=0`, `font_shape_undefined=0`, `underfull_hbox=5` (limit
  `<=30`), `total_pages=16`, `references_start_page=11` (limit `<=14`),
  `main_body_pages=10`.
- Failures: 0; verdict `PHASE5B_TEX_AUDIT: PASS`; `rc=0`.
- This receipt is the refreshed `2026-12-26T04:22:37Z` receipt after the
  round-1 code/text fixes and the round-2 provenance wording fix; see
  Section 6 for the fix notes.

### Before (Phase 5B)

Receipt: `docs/receipts/v2/phase5b/tex-audit-receipt.txt`.

Command: `python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib` (no `--log`).

- Labels: 60 (unique 60), 0 duplicate labels; refs: 73 (unique 39), 0 dangling.
- Citations: 40 cite-key occurrences (unique 32); 32 bib entries; 0 missing cite
  keys, 0 uncited bib entries, 0 duplicate bib keys.
- Figures: 6 `\includegraphics`; 0 missing files; required figure stems 6/6.
- Lexical violations: 0; forbidden markers: 0.
- Required receipts readable: 6/6; numerical token checks: 93 passed, 0 failed.
- Failures: 0; verdict `PHASE5B_TEX_AUDIT: PASS`; `rc=0`.
- This receipt has no main-body-jargon or log-hygiene fields.

## 4. Tables and Related-Work matrix (After source)

Read directly from `paper_v2/main.tex`: 19 table environments in total.

- **8 main-body tables** (before `\appendices` at line 1212):
  `tab:arch` (line 245), `tab:bakeoff_cascade` (478), `tab:eot` (670),
  `tab:verifier` (751), `tab:latency` (801), `tab:live` (836),
  `tab:t4summary` (947), and `tab:related` (1119).
- **11 appendix tables**:
  - Appendix A: `tab:receipts` (1230).
  - Appendix B: `tab:maps` (1283), `tab:features` (1303).
  - Appendix C: `tab:corpus` (1356), `tab:curve` (1388), `tab:lodo` (1416),
    `tab:scorecard` (1439), `tab:criteria` (1475), `tab:tier1cohorts` (1495).
  - Appendix D: `tab:live_counters` (1524), `tab:t4trials` (1547).
- The **Related-Work comparison matrix** is the main-body `table*`
  `tab:related` at lines 1119–1141 under `\section{Related Work}` (line 1111;
  `\label{sec:related}`, line 1112). It compares five qualitative design axes
  (`Early short-flow tier`, `Multi-tier fast-pass offload`,
  `In-kernel zero-reload MTD`, `Egress visibility via TC`,
  `Bit-exact C/BPF integer parity`) using `Yes`, `---` and `N/A` cells only;
  its caption states it claims/invents no prior-work metric. It cites
  representative works from `paper_v2/references.bib`.
- The Phase 5B audit receipt records 60 labels versus 64 now but does not
  enumerate tables; the current-source count and Related-Work matrix are
  verified from `paper_v2/main.tex` (see Honesty Lists for the Before/null
  caveat).

## 5. Non-regression, ABI, cross-layer audit and frozen surface

Receipts: `docs/receipts/v2/phase6/nonregression-receipt.txt` and
`docs/receipts/v2/phase5b/nonregression-receipt.txt`.

### After (Phase 6)

- `pytest tests/v2/test_phase5b_paper.py tests/v2/test_phase5_figures.py -v`:
  41 items collected, 41 passed (26 `test_phase5b_paper.py` + 15
  `test_phase5_figures.py`) in 18.60 s, `pytest_rc=0` under WSL2/Linux Python
  3.12.3, pytest 9.2.0.
- Plain runner `tests/v2/test_phase5b_paper.py`: 26 passed, 0 skipped, 0 failed,
  `plain_5b_rc=0`. The seven Phase 6 cases recorded in the refreshed receipt are
  `test_phase6_main_body_jargon_clean`,
  `test_phase6_main_body_jargon_detection_and_scope`,
  `test_phase6_log_hygiene_clean_and_boundaries`,
  `test_phase6_log_hygiene_defects_missing_marker_and_missing_file`,
  `test_phase6_jargon_tex_spacing_variants`,
  `test_phase6_main_body_bounds_ignore_preamble`, and
  `test_phase6_log_hygiene_page_count_requirements`.
- ABI: canonical SHA-256
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c` matches
  `og_abi_v2_hash.h` and `abi_v2.py` (`ABI_HASH_CHECK: PASS`, `abi_gen_rc=0`);
  `ABI_SHA256` and header hash both OK, `FEATURE_NAMES = 30 OK`,
  `TIER05_INDICES = OK`, `ABI_V2_CHECK: PASS`, `abi_py_rc=0`.
- `cross_layer_audit`: `OVERALL: PASS (10/10 checks passed)`, `audit_rc=0`.
  Printed PASS lines are `figure_provenance` (`figures_dir=paper/figures`,
  `manifest_path_used=docs/receipts/phase7f-figures-manifest.txt`) and
  `workspace_cleanliness` (`cr_violation_count=0`, `git_command=git ls-files`,
  `git_error=None`, `scanned_text_files=380`, `size_limit_bytes_exclusive=1000000`,
  `tracked_count=554`).
- Frozen surface: phase7f audit side-effect restore list is empty
  (`unchanged vs HEAD`); `git diff --name-only a5c2dc3` lists only
  `paper_v2/REPRODUCIBILITY.md`, `paper_v2/main.tex`,
  `scripts/v2_phase5b_audit_tex.py`, `tests/v2/test_phase5b_paper.py`; the
  frozen-surface check is empty (`none: frozen surfaces and historical receipts
  untouched; phase6 is untracked/new`).
- `git status --short` records the four modified paths above, untracked
  `docs/receipts/v2/phase6/`, and the pre-existing untracked `paper/` entries.
- `paper_v2/` contains source only: `REPRODUCIBILITY.md` 27,181 bytes,
  `main.tex` 84,617 bytes, `references.bib` 7,616 bytes; generated-clutter
  check under `paper_v2/` is empty.

### Before (Phase 5B)

- `pytest tests/v2/test_phase5b_paper.py tests/v2/test_phase5_figures.py -v`:
  34 passed in 8.55 s, `pytest_rc=0`; plain runner 19 passed, 0 skipped, 0
  failed, `plain_5b_rc=0`.
- ABI checks PASS on the same canonical SHA-256; `FEATURE_NAMES = 30 OK`;
  `TIER05_INDICES = OK`.
- `cross_layer_audit`: `OVERALL: PASS (10/10 checks passed)`, `audit_rc=0`;
  `workspace_cleanliness` records `scanned_text_files=372`, `tracked_count=545`.
- Frozen surface: `git diff --name-only ad7eeb4` empty; frozen surface
  untouched; phase7f restore list empty; `paper_v2/` source only
  (`REPRODUCIBILITY.md` 20,464 bytes, `main.tex` 104,603 bytes,
  `references.bib` 7,616 bytes); generated-clutter check empty.

## 6. QA round fixes (auditor, tests, manuscript and provenance wording)

### Code-QA round-1 fixes (auditor and tests)

The refreshed receipts (`docs/receipts/v2/phase6/tex-audit-receipt.txt` dated
`2026-12-26T04:22:37Z`, `docs/receipts/v2/phase6/nonregression-receipt.txt`
dated `2026-12-26T04:22:37Z`), current `scripts/v2_phase5b_audit_tex.py` and
current `tests/v2/test_phase5b_paper.py` record the following code-QA round-1
fixes:

- **Main-body cutoff after `\begin{document}` only**: `main_body_bounds()`
  starts the body at `\begin{document}` and considers only cutoff commands at
  or after that offset. Preamble `\bibliographystyle` or macro definitions
  expanding to `\appendices` therefore do not truncate the body. In current
  `paper_v2/main.tex`, `\begin{document}` is line 49 and the earliest in-body
  cutoff is `\bibliographystyle{IEEEtran}` at line 1209, so the audit receipt's
  `main_body_cutoff: \bibliographystyle{` comes from the body and the main-body
  jargon result is 0 occurrences. Test:
  `test_phase6_main_body_bounds_ignore_preamble` (PASS in the refreshed
  non-regression receipt).
- **TeX-spacing-tolerant jargon matching**: `Phase` jargon patterns accept
  whitespace, `~`, backslash-space and explicit TeX spacing commands (e.g.
  `Phase~4A`, `Phase\ 4B`, `Phase\,4C`, `Phase~5A`) between `Phase` and the
  label. Test: `test_phase6_jargon_tex_spacing_variants` (PASS).
- **Stricter log-hygiene page requirements**: the audit requires an
  `Output written on ... (N pages` line with `total_pages >= 1`, a
  `PHASE6_REFERENCES_START_PAGE` marker with
  `1 <= marker <= min(14, total_pages)` and `main_body_pages >= 0`. The current
  `docs/receipts/v2/phase6/tectonic-main.log` yields `total_pages=16`,
  `references_start_page=11`, `main_body_pages=10`, and the refreshed TeX-audit
  receipt reports `rc=0`, 93 numeric checks passed, 0 jargon occurrences and
  failures 0. Test: `test_phase6_log_hygiene_page_count_requirements` (PASS).
- **Test count growth**: `tests/v2/test_phase5b_paper.py` now has 26 tests (19
  earlier + 7 Phase 6 cases), including the three round-1 cases above; with the
  15 `tests/v2/test_phase5_figures.py` tests the refreshed non-regression
  receipt reports pytest 41 passed in 18.60 s (`pytest_rc=0`) and plain runner
  26 passed, 0 skipped, 0 failed (`plain_5b_rc=0`). `ABI_HASH_CHECK: PASS`,
  `ABI_V2_CHECK: PASS`, `cross_layer_audit` `OVERALL: PASS (10/10 checks
  passed)` (`audit_rc=0`).

### Audit round-1 text fixes (manuscript and reproducibility guide)

Current `paper_v2/main.tex` and `paper_v2/REPRODUCIBILITY.md` record the
following audit round-1 text fixes:

- **ROC-AUC attribution**: the Measurement definitions subsection
  (`\label{sec:defs}`, lines 445–450) defines macro ROC-AUC as averaging over
  two-class datasets and balanced diagnostic ROC-AUC as a separate metric on
  the 198,267-row cohort (179,084 positive), never combined; the
  `tab:bakeoff_cascade` caption (lines 479–485) states that panel A reports
  macro ROC-AUC and balanced diagnostic ROC-AUC separately. The abstract (line
  76) attributes 0.996316 to PR-AUC, and the headline paragraph (lines 561–564)
  reports PR-AUC 0.996316.
- **Rescore identity wording**: lines 1081–1085 state that the earlier
  candidate rescore is identical to the final rescore in every
  model-evaluation result field; only command path, timestamp, run wall time
  and RSS differ, so no before-to-after delta is claimed; where narrative and
  JSON disagree, the JSON is followed. The evidence-map appendix (line 1248)
  labels the earlier entry "Before rescore, numerically identical to the final
  rescore".
- **`cross_layer_audit` warning in `REPRODUCIBILITY.md`**: lines 257–262 state
  that `python3 scripts/cross_layer_audit.py` is not read-only and overwrites
  the tracked receipts `docs/receipts/phase7f-cross-layer-audit.json` and
  `docs/receipts/phase7f-cross-layer-audit.txt`, with instructions to restore
  them with `git checkout -- docs/receipts/phase7f-cross-layer-audit.json
  docs/receipts/phase7f-cross-layer-audit.txt` unless the regenerated output
  is intended to be kept.

### Audit round-2 provenance wording fix (`REPRODUCIBILITY.md`)

Current `paper_v2/REPRODUCIBILITY.md` Section 2 ("Commit, provenance and ABI
SHA-256", lines 73–83) states: branch `v2-next` at `a5c2dc3` (the Phase 5B
commit); the Phase 5A receipts (R10–R16) were generated at `ad7eeb4`; the Phase
4C, 4A-2 and 4B-3 receipts (R1–R9) are earlier committed artefacts; the Phase 6
revision of `paper_v2/main.tex` and the matching updates to
`paper_v2/REPRODUCIBILITY.md`, `scripts/v2_phase5b_audit_tex.py` and
`tests/v2/test_phase5b_paper.py` are working-tree changes on top of `a5c2dc3`,
not part of that commit; the Phase 6 manuscript audit/build receipts are
written under `docs/receipts/v2/phase6/` by the primary-agent verification
step, and R1–R16 are unchanged. The Phase 6 receipts were regenerated after this
wording fix (dated `2026-12-26T04:22:28Z` build, `2026-12-26T04:22:37Z` audit
and `2026-12-26T04:22:37Z` non-regression); the current `paper_v2/main.tex` is
84,617 bytes and the refreshed Phase 6 build `main.pdf` is 334,082 bytes.

## 7. Honesty Lists

### Verified (backed by named receipts/files)

- Phase 6 Tectonic build: Tectonic 0.17.0, `rc: 0`, 16 pages, `main.pdf`
  334,082 bytes, SHA-256 `f6174ead78d40c9a45b9b74ff30b5137d388b3775b51e60b78a1386fb9e685c5`,
  references start page 11 (`<=14`), main-body pages before references 10,
  0 errors, 0 undefined refs/cites, 0 overfull, 0 font-shape undefined, 5
  `main.log` underfull-hbox lines, 21 Tectonic stdout underfull mentions,
  `main.blg` present with `IEEEtran.bst` `Done`, temp-dir-only output —
  `docs/receipts/v2/phase6/latex-build-receipt.txt`,
  `docs/receipts/v2/phase6/tectonic-main.log`,
  `docs/receipts/v2/phase6/tectonic-stdout.log`.
- Phase 5B build baseline: `rc: 0`, 18 pages, 346,185 bytes, SHA-256
  `3bcc945bd7f5fd8a6f7f5d303dbe145e8c86cc5c236b68a3b7bf8786df9c7300`,
  0 errors, 0 undefined refs/cites, 58 font-shape-undefined lines, 3 overfull
  Tectonic stdout mentions, 242 underfull Tectonic stdout mentions, `main.blg`
  present with `IEEEtran.bst` `Done` —
  `docs/receipts/v2/phase5b/latex-build-receipt.txt`.
- Phase 6 static TeX audit (refreshed `2026-12-26T04:22:37Z` after round-1
  code/text fixes and the round-2 provenance wording fix): 64 unique labels, 75 refs (44 unique), 0 duplicate
  labels/dangling refs, 56 cite-key occurrences (32 unique), 32 bib entries,
  0 missing cite keys/uncited entries/duplicate bib keys, 6 `\includegraphics`
  and 6/6 required stems, 0 lexical violations/forbidden markers, 0 main-body
  jargon occurrences (`main_body_cutoff: \bibliographystyle{`), 6/6 required
  receipts readable, 93 numeric checks passed / 0 failed, log hygiene
  (`latex_errors=0`, `undefined_refs_cites=0`, `overfull_hbox=0`,
  `font_shape_undefined=0`, `underfull_hbox=5`, `total_pages=16`,
  `references_start_page=11`, `main_body_pages=10`), failures 0,
  `PHASE5B_TEX_AUDIT: PASS`, `rc=0` —
  `docs/receipts/v2/phase6/tex-audit-receipt.txt`.
- Phase 5B static TeX audit: 60 unique labels, 73 refs (39 unique), 0
  duplicate labels/dangling refs, 40 cite-key occurrences (32 unique), 32 bib
  entries, 0 missing cite keys/uncited entries/duplicate bib keys, 6
  `\includegraphics` and 6/6 required stems, 0 lexical
  violations/forbidden markers, 6/6 required receipts readable, 93 numeric
  checks passed / 0 failed, failures 0, `PHASE5B_TEX_AUDIT: PASS`, `rc=0` —
  `docs/receipts/v2/phase5b/tex-audit-receipt.txt`.
- Phase 6 non-regression (refreshed `2026-12-26T04:22:37Z` after round-1
  code/text fixes and the round-2 provenance wording fix): pytest 41 passed in 18.60 s (`pytest_rc=0`; 26
  `test_phase5b_paper.py` + 15 `test_phase5_figures.py`), plain runner 26
  passed / 0 skipped / 0 failed (`plain_5b_rc=0`), ABI hash checks PASS on
  canonical `47c3eec2...df93390c`, `FEATURE_NAMES = 30 OK`,
  `TIER05_INDICES = OK`, `cross_layer_audit` `OVERALL: PASS (10/10 checks
  passed)` (`audit_rc=0`), phase7f restore list empty, tracked diff vs
  `a5c2dc3` limited to the four named files, frozen-surface check empty,
  `paper_v2/` source-only listing and empty generated-clutter check —
  `docs/receipts/v2/phase6/nonregression-receipt.txt`.
- Code-QA round-1 auditor/test behavior: current
  `scripts/v2_phase5b_audit_tex.py` places the main-body cutoff only after
  `\begin{document}`, tolerates TeX spacing between `Phase` and the jargon
  label, and requires `total_pages >= 1`, a marker with
  `1 <= marker <= min(14, total_pages)` and `main_body_pages >= 0`; current
  `tests/v2/test_phase5b_paper.py` names the seven Phase 6 pytest cases
  reported PASS in `docs/receipts/v2/phase6/nonregression-receipt.txt`
  (including `test_phase6_main_body_bounds_ignore_preamble`,
  `test_phase6_jargon_tex_spacing_variants` and
  `test_phase6_log_hygiene_page_count_requirements`), and current
  `paper_v2/main.tex` has `\begin{document}` at line 49 with
  `\bibliographystyle{IEEEtran}` at line 1209.
- Phase 5B non-regression: pytest 34 passed in 8.55 s (`pytest_rc=0`), plain
  runner 19 passed / 0 skipped / 0 failed (`plain_5b_rc=0`), ABI checks PASS,
  `cross_layer_audit` `OVERALL: PASS (10/10 checks passed)` (`audit_rc=0`),
  `git diff --name-only ad7eeb4` empty, frozen surface untouched, `paper_v2/`
  source-only listing and empty generated-clutter check —
  `docs/receipts/v2/phase5b/nonregression-receipt.txt`.
- Current-source table inventory read directly from `paper_v2/main.tex`: 19
  table environments (8 main body, 11 appendix), including the qualitative
  Related-Work matrix `tab:related` at lines 1119–1141 under
  `\section{Related Work}` (line 1111; `sec:related`, line 1112);
  `\typeout{PHASE6_REFERENCES_START_PAGE: \thepage}` at line 1208;
  `\appendices` at line 1212.
- Audit round-1 manuscript text read directly from current files: ROC-AUC
  attribution in the Measurement definitions (`sec:defs`, lines 445–450) and
  the `tab:bakeoff_cascade` caption (lines 479–485), with the abstract's
  0.996316 attributed to PR-AUC (line 76); rescore identity wording at lines
  1081–1085 and the evidence-map entry at line 1248; and the
  `cross_layer_audit.py` non-read-only warning with `git checkout` restore
  instruction in `paper_v2/REPRODUCIBILITY.md` (lines 257–262).
- Audit round-2 provenance wording read directly from current
  `paper_v2/REPRODUCIBILITY.md` (Section 2, lines 73–83): branch `v2-next` at
  `a5c2dc3`; Phase 5A receipts (R10–R16) generated at `ad7eeb4`, the parent of
  base `a5c2dc3`; Phase 4C/4A-2/4B-3 receipts (R1–R9) earlier committed
  artefacts; Phase 6 revisions are working-tree changes on top of `a5c2dc3`
  with receipts under `docs/receipts/v2/phase6/`; data receipts R1–R16
  unchanged. The Phase 6 non-regression receipt records `git diff --name-only
  a5c2dc3` as the four Phase 6 working-tree files and the frozen-surface check
  empty; the Phase 5B non-regression receipt records `git diff --name-only
  ad7eeb4` empty.
- Presence of the five Phase 6 receipt/log files named in this summary and the
  three Phase 5B receipt files named in this summary was confirmed by direct
  read; `paper_v2/main.tex` and the six included figure PDFs are referenced
  by paths in `paper_v2/main.tex` (figure files confirmed present by the
  Phase 6 audit receipt: 6/6 required stems, 0 missing).

### Unverified-or-Mock

- **Round-1 / round-2 QA review history**: the "code-QA round-1 fixes",
  "audit round-1 text fixes" and "audit round-2 provenance wording fix"
  framings are dispatch-supplied; no QA report or failure transcript is saved
  under `docs/receipts/`. The fix behaviour and current provenance wording are
  verified from the current auditor, tests, manuscript, reproducibility guide
  and refreshed receipts, but the review rounds that prompted them are not
  independently receipt-backed here.
- **Before references start page p17**: the Phase 5B receipts do not contain a
  `PHASE6_REFERENCES_START_PAGE` marker, a references-start-page field or a
  saved Phase 5B Tectonic log/main.log; p17 is the dispatch-supplied value
  and is not independently re-derived from the Phase 5B receipts. Likewise,
  the Phase 5B main-body page count, `main.log` underfull count, `main.log`
  overfull count, main-body-jargon result and table count are not recorded in
  the Phase 5B receipt set.
- **Before/After table provenance and "new" Related-Work matrix**: the 19-table
  count and `tab:related` existence are verified from the current on-disk
  `paper_v2/main.tex` and its labels, but the Phase 5B receipts do not include
  the Before table inventory or old source; the claim that `tab:related` is
  newly added relative to `a5c2dc3` is supported only by the dispatch/current
  label-count difference (60→64), not by a table-level receipt.
- **Built PDFs**: both `main.pdf` artifacts were written to temporary
  directories outside the repository (`og_v2_p6_build`, `og_v2_p5b_build`);
  their SHA-256 values, byte sizes and page counts are receipt-recorded rather
  than re-verifiable from repository contents. Visual inspection of the
  rendered PDFs is not recorded in either receipt set.
- **Warnings**: the remaining 21 Tectonic stdout underfull mentions (5
  `main.log` underfull-hbox lines) were not individually triaged or removed;
  `tectonic-stdout.log` also shows a Windows Fontconfig config-file notice.
  The audit's underfull limit is `<=30`, so the build passes with those
  warnings present.
- **Scientific/manuscript evidence**: the paper's offline rescore, bake-off,
  LODO, scorecard, EoT, C-parity, verifier/harness, latency and live R1–R7/T4
  numbers are inherited from earlier Phase 4C/4A-2/5A receipts and were not
  re-measured in Phase 6. Offline tables are frozen-model evidence on a capped
  local corpus (1,021,190 rows; not the full 13,440,481-flow raw corpus);
  latency is generic-path `BPF_PROG_TEST_RUN` under WSL2; live numbers are
  WSL2 NetNS veth generic-XDP plus clsact-TC functional counters, not
  native-NIC, line-rate or Mpps measurements.
- **Cross-layer audit figure paths**: the `cross_layer_audit` receipt lines
  print `figures_dir=paper/figures` and
  `manifest_path_used=docs/receipts/phase7f-figures-manifest.txt`, whereas the
  Phase 6 manuscript includes its six figure PDFs from
  `../docs/receipts/v2/phase5/figures/`. The 10/10 PASS is reported as
  recorded; the Phase 6 TeX audit separately confirms 6/6 required figure stems
  and 0 missing files for `paper_v2/main.tex`.

### Not-done-or-Blocked

- No LaTeX build, pytest/plain-runner execution, benchmark, figure build,
  NetNS/veth/TC/XDP operation, git mutation, receipt regeneration or QA review
  was run by the writer of this summary; the only edit made for this refresh is
  this summary file.
- The Phase 6 receipt directory `docs/receipts/v2/phase6/` is untracked/new per
  the non-regression receipt; no commit or push was made. Committing is the
  primary agent's action.
- No Phase 5B Tectonic log or raw build output was preserved under
  `docs/receipts/v2/phase5b/`, so the Before references-start page and Before
  `main.log` warning counts cannot be independently re-derived from the
  available Phase 5B receipts.
- The current provenance chain is stated as recorded/receipt-backed: Phase 5A
  receipts at `ad7eeb4`, the parent of base `a5c2dc3`, and Phase 6 working-tree
  changes on `a5c2dc3`; commit history itself was not re-inspected by the
  writer of this summary (no git history commands run).
- No separate Phase 6 cleanup receipt exists beyond the recorded
  `workspace_cleanliness` PASS and the empty generated-clutter check in
  `docs/receipts/v2/phase6/nonregression-receipt.txt`.
- No native-NIC, bare-metal or hardware-XDP line-rate/Mpps measurement exists
  in the Phase 6 receipt set, and no label-noise, poisoning or
  continual-adaptation evaluation, exhaustive adversarial search or full
  raw-corpus run exists in or is claimed by this summary.
- No visual inspection of the rendered PDF or figures and no per-warning
  triage/removal was performed in Phase 6; the underfull warnings recorded
  above remain, within the audit limit.
