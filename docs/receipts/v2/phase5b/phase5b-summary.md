# OrthoGuard-XDP v2 — Phase 5B Stage 4 Summary (v2-next)

Compiled strictly from the files listed below; no build, test, benchmark,
NetNS/XDP action, git operation or receipt write was run to write this
summary. This revision is the Phase 5B summary audit refresh after the round-2
audit fixes (exact `pierazzi2020problem` title, `paxson1999bro`
proceedings/pages/year, the corpus-reconciliation text, and the `tab:corpus`
caption reconciliation footnote moved inline after the first Tectonic attempt
failed on a footnote inside a caption) and the round-3 audit fixes (corpus
wording "eight public datasets plus modern C-I-A hard-negatives" and the
6,613 reconciliation stated as loaded rows belonging to immutable
`golden_benign` flows held out by `dataset_hygiene.assign_splits`). The
current receipt set was regenerated after the round-3 edits and describes the
post-round-3 on-disk sources: `tex-audit-receipt.txt` (`date_utc:
2026-12-26T02:29:05Z`), `nonregression-receipt.txt` (`date_utc:
2026-12-26T02:29:15Z`) and `latex-build-receipt.txt` (`date_utc:
2026-12-26T02:29:15Z`). These supersede the post-round-2 receipts
(`2026-12-26T02:18:48Z` audit, `2026-12-26T02:18:54Z` non-regression,
`2026-12-26T02:18:55Z` build) and the original receipt set
(`2026-12-26T02:04:16Z` audit, `2026-12-26T02:04:27Z` non-regression,
`2026-12-26T02:04:29Z` build).

## 1. Files created / present

Phase 5B working-tree additions on top of base commit `ad7eeb4` (as recorded in
`nonregression-receipt.txt`):

| Path | Notes (as read/recorded) |
|---|---|
| `paper_v2/main.tex` | IEEEtran conference manuscript, 104,603 bytes in the current nonregression receipt listing; 6 `\includegraphics` figure inclusions by relative path into `docs/receipts/v2/phase5/figures/` |
| `paper_v2/references.bib` | 7,616 bytes; 32 BibTeX entries (`bib entries: 32` in the TeX audit receipt) |
| `paper_v2/REPRODUCIBILITY.md` | 20,464 bytes in the current nonregression receipt listing; artifact-evaluation and reproducibility guide (receipt-to-claim map, SHA-256 provenance table, verification commands, honesty boundaries) |
| `scripts/v2_phase5b_audit_tex.py` | stdlib-only static TeX auditor CLI (`--tex`, `--bib`, optional `--json`); exits 0 only when every check passes and prints `PHASE5B_TEX_AUDIT: PASS` |
| `tests/v2/test_phase5b_paper.py` | 19 pytest-compatible tests plus a plain-script runner |
| `docs/receipts/v2/phase5b/tex-audit-receipt.txt` | static TeX audit receipt (`date_utc: 2026-12-26T02:29:05Z`, post-round-3 refresh) |
| `docs/receipts/v2/phase5b/latex-build-receipt.txt` | Tectonic build receipt (`date_utc: 2026-12-26T02:29:15Z`, post-round-3 refresh) |
| `docs/receipts/v2/phase5b/nonregression-receipt.txt` | non-regression / ABI / cross-layer / frozen-surface receipt (`date_utc: 2026-12-26T02:29:15Z`, post-round-3 refresh) |
| `docs/receipts/v2/phase5b/phase5b-summary.md` | this summary |

`paper_v2/` contains source files only (the three files above); the receipt
records an empty generated-clutter check and no `.aux`/`.log`/`.bbl`/`.pdf`
written under `paper_v2/`.

## 2. Static TeX audit

Receipt: `docs/receipts/v2/phase5b/tex-audit-receipt.txt`
(`date_utc: 2026-12-26T02:29:05Z`, post-round-3 refresh; supersedes the
post-round-2 receipt at `2026-12-26T02:18:48Z` and the original round-0
receipt)

- Command: `python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib`
- Labels: 60 (unique 60); refs: 73 (unique 39); duplicate labels: 0; dangling refs: 0.
- Cite keys: 40 occurrences (unique 32); bib entries: 32; missing cite keys: 0; uncited bib entries: 0; duplicate bib keys: 0.
- Figures: `includegraphics: 6`; missing figure files: 0; required figure stems present: 6/6.
- Lexical violations: 0; forbidden markers: 0.
- Required receipts readable: 6/6 (rescore, live, bpf, cparity, latency, t4).
- Numerical token checks: 93 passed, 0 failed (including receipt-backed latency, T4 5+5, live R2/R3, rescore, verifier/harness and C-parity values).
- Explicit zero-value checks remain present and PASS in the current receipt: `harness failures == 0` (`[PASS] harness failures == 0: receipt reports 0 failures`, literal token `0 failures` found) and `C parity mismatches == 0` (`[PASS] C parity mismatches == 0: receipt reports 0 mismatches`, literal token `0 mismatches` found).
- Structured-failure hardening remains in place and the current receipt records `numeric token checks: 93 passed, 0 failed`, `failures: 0`, `PHASE5B_TEX_AUDIT: PASS`, `rc=0` at `date_utc: 2026-12-26T02:29:05Z`. The hardening is in the structured failure paths of `scripts/v2_phase5b_audit_tex.py` (read for this summary): latency `stats` non-dict (`latency stats object` check), latency `stats.<path>` non-dict, T4 `trials` non-list, T4 `trials[i]` non-dict (`T4 trials[i] entry` check), T4 `trials[i].summary` non-dict (`T4 trials[i].summary` check, plus `T4 trial 5 bytes_sent` failing when trial 5's summary is not an object), and T4 `stats` non-dict (`T4 receipt stats` check); each records a `receipt_errors` entry, a `failures` entry and a failed `numeric_checks` entry so the auditor prints `PHASE5B_TEX_AUDIT: FAIL` rather than raising a Python traceback.
- Failures: 0; verdict line `PHASE5B_TEX_AUDIT: PASS`; `rc=0`.

`tests/v2/test_phase5b_paper.py` additionally runs the auditor on the real
manuscript in both text and JSON modes and asserts it rejects an injected
broken manuscript (dangling ref, missing cite key, missing figure, unnegated
`line-rate`, `TODO` marker) in a temporary directory; both branches are
recorded as PASS in the non-regression receipt. The 19 tests recorded there
comprise: files-present/compile (`test_phase5b_files_present_and_compile`),
real-manuscript audit pass (`test_phase5b_tex_audit_passes`), defect rejection
(`test_phase5b_auditor_catches_defects`), headline-number receipt match
(`test_phase5b_headline_numbers_match_receipts`), frozen `paper/`
(`test_phase5b_frozen_paper_untouched`), sentence splitter / negation scope
(`test_phase5b_sentence_splitter_and_negation_scope`,
`test_phase5b_same_sentence_negation`,
`test_phase5b_caption_and_next_sentence_regression`), token trailing
punctuation (`test_phase5b_tex_has_token_trailing_punctuation`), non-dict
receipt JSON (`test_phase5b_non_dict_receipt_json_fails`), duplicate label and
bib keys (`test_phase5b_duplicate_label_and_bib_keys_fail`), comment stripping
/ escaped percent (`test_phase5b_comment_stripping_and_escaped_percent`),
latency ratio string median (`test_phase5b_latency_ratio_string_median`),
explicit zero-failure checks
(`test_phase5b_zero_failure_checks_are_explicit`), missing TeX/receipts loud
failure (`test_phase5b_missing_tex_and_receipts_fail_loud`), temp copy without
receipts (`test_phase5b_temp_copy_without_receipts_fails_loud`), and the three
structured-failure tests:
`test_phase5b_latency_null_stats_fails_structured` (latency receipt `stats`
set to `null`: JSON mode reports `verdict: FAIL`, the
`latency receipt field stats is not a JSON object (got NoneType)` error, the
failed `latency stats object` numeric check, `numeric_checks_failed > 0`, and
no `Traceback` in stdout/stderr; text mode also exits non-zero with
`PHASE5B_TEX_AUDIT: FAIL (` and no `Traceback`),
`test_phase5b_t4_non_dict_trial_entry_fails_structured` (a string appended to
`trials`: `t4 receipt trials[N] is not a JSON object (got str)`, failed
`T4 trials[N] entry` check, no `Traceback`), and
`test_phase5b_t4_non_dict_summary_fails_structured` (trial 5 `summary` set to
`null`: `t4 receipt trials[N].summary is not a JSON object (got NoneType)`,
failed `T4 trials[N].summary` and `T4 trial 5 bytes_sent` checks, no
`Traceback`). `ValueError` handling in the auditor covers invalid JSON
receipts (`load_receipt_json` catches `ValueError`, which includes
`JSONDecodeError`), malformed numeric formatting in `number_forms`, and
receipt value parsing (`scripts/v2_phase5b_audit_tex.py`). The current receipt
records PASS for all 19 tests in `tests/v2/test_phase5b_paper.py` (34 pytest
items total with `tests/v2/test_phase5_figures.py`).

## 3. Tectonic LaTeX build

Receipt: `docs/receipts/v2/phase5b/latex-build-receipt.txt`
(`date_utc: 2026-12-26T02:29:15Z`, post-round-3 refresh)

- Compiler: Tectonic 0.17.0 (present on Windows host PATH; receipt notes no
  TeX Live/pdflatex/bibtex/latexmk on WSL2 Ubuntu-24.04).
- Class/style: `IEEEtran.cls` (conference option), `IEEEtran.bst` 1.14
  (resolved by Tectonic bundle); `main.blg` present=True, tail
  `-- See the "IEEEtran_bst_HOWTO.pdf" manual for usage information. |  | Done.`
- Command: `tectonic --keep-logs -o C:\Users\USER\AppData\Local\Temp\opencode\og_v2_p5b_build main.tex`
  in working directory `C:\OrthoGuard-XDP\paper_v2`.
- `rc: 0`; `main.pdf`: 346,185 bytes,
  sha256 `3bcc945bd7f5fd8a6f7f5d303dbe145e8c86cc5c236b68a3b7bf8786df9c7300`;
  18 pages.
- Log scan (`main.log`): `errors=0`, `undefined_ref_or_cite=0`,
  `font_shape_undefined_lines=58`.
- Tectonic stdout scan: `underfull_hbox_mentions=242`,
  `overfull_hbox_mentions=3`, `undefined_ref_or_cite_lines=0`.
- Notes recorded in the receipt: 0 LaTeX errors; 0 undefined
  references/citations; warnings are font-shape substitution (TU/ptm
  unavailable shapes defaulted) and underfull hbox warnings in the wide
  appendix table; build output was written to the temporary directory only and
  no `.aux`/`.log`/`.bbl`/`.pdf` was written into the repository.

## 4. Non-regression, ABI, cross-layer audit, frozen surface

Receipt: `docs/receipts/v2/phase5b/nonregression-receipt.txt`
(`date_utc: 2026-12-26T02:29:15Z`, post-round-3 refresh; supersedes the
post-round-2 receipt at `2026-12-26T02:18:54Z` and the earlier receipt at
`2026-12-26T02:04:27Z`).

- pytest: `pytest tests/v2/test_phase5b_paper.py tests/v2/test_phase5_figures.py -v`
  under WSL2/Linux, Python 3.12.3, pytest 9.2.0: 34 items collected, 34 passed
  in 8.55 s (`pytest_rc=0`); 19 tests from `test_phase5b_paper.py` and 15
  from `test_phase5_figures.py`.
- Plain runner `tests/v2/test_phase5b_paper.py`: 19 passed, 0 skipped, 0 failed
  (`plain_5b_rc=0`).
- ABI check: canonical SHA-256
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c` matches
  `og_abi_v2_hash.h` and `abi_v2.py`; `ABI_HASH_CHECK: PASS` (`abi_gen_rc=0`);
  `ABI_V2_CHECK: PASS` (`abi_py_rc=0`); `FEATURE_NAMES = 30 OK`;
  `TIER05_INDICES = OK`.
- `cross_layer_audit`: `OVERALL: PASS (10/10 checks passed)`, `audit_rc=0`.
  The two named lines printed in the receipt are `figure_provenance` PASS
  (`figures_dir=paper/figures`,
  `manifest_path_used=docs/receipts/phase7f-figures-manifest.txt`) and
  `workspace_cleanliness` PASS (`cr_violation_count=0`,
  `tracked_count=545`, `scanned_text_files=372`).
- Frozen surface: `git diff --name-only ad7eeb4` (tracked changes) is empty;
  the frozen-surface check is empty (`none: frozen surface untouched`); the
  phase7f audit side-effect restore list is empty (`unchanged vs HEAD`).
- `git status --short` in the receipt lists untracked (`??`) entries only:
  `docs/receipts/v2/phase5b/`, `paper/` untracked entries, `paper_v2/`,
  `scripts/v2_phase5b_audit_tex.py`, `tests/v2/test_phase5b_paper.py`; there
  are no tracked modifications.
- `paper_v2/` listing recorded by the receipt: `REPRODUCIBILITY.md` (20,464
  bytes), `main.tex` (104,603 bytes), `references.bib` (7,616 bytes) only; the
  generated-clutter check under `paper_v2/` is empty.

## 5. `main.tex` footnote and appendices

On-disk state of the `paper_v2/main.tex` footnote + appendices fix (as read;
consistent with 0 dangling refs in the TeX audit):

- Introduction footnote (lines 70–78) records the environment and evidence
  note: live and kernel-timing results obtained under WSL2 Linux
  `6.18.58.1-microsoft-standard-WSL2` (`x86_64`) with NetNS veth generic (SKB)
  XDP ingress plus clsact TC egress or `BPF_PROG_TEST_RUN` on the same generic
  path; no native-NIC XDP, line-rate or Mpps claim; every metric/threshold/
  instruction count/latency/table cell copied from a named receipt under
  `docs/receipts/v2/`; footnote points to Appendix `\ref{app:receipts}`.
- Appendices: `\appendices` (line 1694) followed by
  `\section{Receipt-to-Claim Evidence Map}` (line 1695) with `\label{app:receipts}`
  (line 1696) and Table `tab:receipts` (lines 1704–1738) mapping receipt
  paths under `docs/receipts/v2/` and the six figure PDFs to their roles;
  bibliography closes with `\bibliographystyle{IEEEtran}` and
  `\bibliography{references}` (lines 1740–1741) before `\end{document}`
  (line 1743).

## 6. Audit round-1, round-2 and round-3 bibliography, caption and corpus-reconciliation corrections

Read directly from the current on-disk sources; the TeX audit, non-regression
and Tectonic build receipts above were generated after the round-3 edits and
record 32 bib entries, 40 cite-key occurrences (32 unique), 0 missing cite
keys, 0 uncited entries, 0 duplicate bib keys, 0 errors and 0 undefined
citations.

Round-1 corrections:

- `paper_v2/references.bib` metadata corrections:
  - `hoiland2018xdp`: author list has 7 authors (Høiland-Jørgensen, Toke;
    Brouer, Jesper Dangaard; Borkmann, Daniel; Fastabend, John; Herbert, Tom;
    Ahern, David; Miller, David), title "The eXpress Data Path: Fast
    Programmable Packet Processing in the Operating System Kernel", CoNEXT
    2018.
  - `pierazzi2020problem`: authors Pierazzi, Fabio; Pendlebury, Feargus;
    Cortellazzi, Jacopo; Cavallaro, Lorenzo; title corrected in round 2
    (below); IEEE Symposium on Security and Privacy 2020.
  - `garcia2014ctu`: third author recorded as Stiborek, Jan (Garcia, Sebastian;
    Grill, Martin; Stiborek, Jan; Zunino, Alejandro), Computers & Security
    2014.
  - `wagner2002mimicry`: authors Wagner, David and Soto, Paolo; title "Mimicry
    Attacks on Host-Based Intrusion Detection Systems"; booktitle Proceedings
    of the 9th ACM Conference on Computer and Communications Security (CCS
    2002), pages 255–264.
  - `dietterich2002ensembles`: author Dietterich, Thomas G.; title "Ensemble
    Methods in Machine Learning"; booktitle Multiple Classifier Systems
    (MCS 2000), series Lecture Notes in Computer Science, volume 1857,
    pages 1–15, Springer, year 2000.
  - `rfc1624checksum`: author Rijsinghani, A. (Ed.); title "Computation of the
    Internet Checksum via Incremental Update"; institution RFC Editor,
    number 1624, month May, year 1994.
- `paper_v2/main.tex` `tab:corpus` caption (line 475) now attributes rows,
  shards, caps and split sizes to the Phase 4C rescore
  (`docs/receipts/v2/phase4c/phase2-errata-rescore.json`, `inputs` and
  `splits`) and modern hard-negative upweight / held-out rows / balanced
  diagnostic cohort to the Phase 4A-2 full-run evaluation
  (`docs/receipts/v2/phase4a2/phase2-full-run-eval.json`,
  `modern_hard_negative_upweight` and
  `pillar1_within_dataset_temporal_holdout.balanced_diagnostic_cal_golden_benign_vs_test_attack`);
  caption and table body span lines 474–499. This matches the section text at
  lines 448–472 and the `tab:corpus` reference at line 456.

Round-2 corrections:

- `paper_v2/references.bib`:
  - `pierazzi2020problem` title corrected to the exact title "Intriguing
    Properties of Adversarial ML Attacks in the Problem Space" (line 31).
  - `paxson1999bro` corrected to `@inproceedings`, booktitle "Proceedings of
    the 7th USENIX Security Symposium", year 1998, pages "31--52" (lines
    57–63).
- Corpus reconciliation: 1,021,190 loaded rows minus the three reported split
  sizes (706,659 + 102,310 + 205,608 = 1,014,577) leaves 6,613 loaded rows
  belonging to immutable `golden_benign` flows held out by
  `dataset_hygiene.assign_splits` (`control_plane/v2/dataset_hygiene.py`,
  lines 111–128 read directly: benign flows with
  `_stable_int(uid) % golden_mod == 0` are removed from the remainder before
  the temporal train/cal/test split) and therefore assigned to no
  train/cal/test split. This reconciliation is stated in the abstract, in
  §4.1, and inline in the `tab:corpus` caption.
- Caption footnote moved inline: the `tab:corpus` caption reconciliation was
  originally a `\footnote` inside the `\caption`; per the primary agent's
  dispatch, the first Tectonic attempt failed on that footnote-in-caption and
  the text was moved inline into the caption. The on-disk `paper_v2/main.tex`
  caption contains the inline sentence "Split reconciliation:
  $706{,}659+102{,}310+205{,}608=1{,}014{,}577$ train/calibration/test rows;
  the remaining 6,613 of the 1,021,190 loaded rows belonging to immutable
  `golden_benign` flows are held out by `dataset_hygiene.assign_splits` before
  the train/cal/test split and absent from all three splits." with no
  `\footnote` in the caption; the refreshed Tectonic receipt records `rc: 0` at
  `2026-12-26T02:29:15Z`. The failed first
  attempt was not saved as a receipt (see Honesty Lists).

Round-3 corrections:

- Corpus wording aligned to "eight public datasets plus modern C-I-A
  hard-negatives" (six capped public sources plus CTU-13 and MAWI benign, plus
  the modern C-I-A hard-negative dataset `og_modern_cia`) in `paper_v2/main.tex`
  abstract, §4.1, here, and in `paper_v2/REPRODUCIBILITY.md` section 1.
- The 6,613 discrepancy is stated as "6,613 loaded rows belonging to immutable
  `golden_benign` flows held out by `dataset_hygiene.assign_splits`" (never
  equated to flows) in `paper_v2/main.tex` abstract, §4.1 and `tab:corpus`
  caption, and in the held-out reconciliation note in
  `paper_v2/REPRODUCIBILITY.md` section 1.
- These round-3 edits are covered by the regenerated post-round-3 receipts
  (`tex-audit-receipt.txt` at `2026-12-26T02:29:05Z`,
  `nonregression-receipt.txt` at `2026-12-26T02:29:15Z`,
  `latex-build-receipt.txt` at `2026-12-26T02:29:15Z`), which record the
  post-round-3 `paper_v2/` byte sizes (104,603 bytes `main.tex`, 20,464 bytes
  `REPRODUCIBILITY.md`, 7,616 bytes `references.bib`), IEEEtran build `rc=0`
  (18 pages, sha256
  `3bcc945bd7f5fd8a6f7f5d303dbe145e8c86cc5c236b68a3b7bf8786df9c7300`,
  242 underfull-hbox mentions), 93 passing / 0 failing numeric token checks
  (`PHASE5B_TEX_AUDIT: PASS`, `rc=0`), and pytest 34 passed in 8.55 s, plain
  runner 19 passed, ABI and cross-layer audit PASS.

## 7. Recorded verification commands

From `paper_v2/REPRODUCIBILITY.md` section 4 (read-only unless marked):

```
python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib
python3 -m pytest tests/v2/test_phase5b_paper.py -v
python3 -B tests/v2/test_phase5b_paper.py
python3 -B tests/v2/test_phase5_figures.py
python3 scripts/v2_gen_abi_hash.py --check
python3 control_plane/v2/abi_v2.py --check
python3 scripts/cross_layer_audit.py
# Tectonic build (Windows host, from paper_v2/):
tectonic --keep-logs -o <temp-dir> main.tex
```

## 8. Honesty Lists

### Verified (backed by named receipts/files)

- TeX audit counts and verdict (`date_utc: 2026-12-26T02:29:05Z`: 60 labels,
  73 refs, 40 cite-key occurrences / 32 unique, 32 bib entries, 6 figures /
  6-of-6 required stems, 0 duplicate labels, 0 dangling refs, 0 missing cite
  keys, 0 uncited bib entries, 0 duplicate bib keys, 0 missing figure files, 0
  lexical violations, 0 forbidden markers, 6/6 receipts readable, 93 numeric
  checks passed / 0 failed, 0 failures, `PHASE5B_TEX_AUDIT: PASS`, `rc=0`) —
  `docs/receipts/v2/phase5b/tex-audit-receipt.txt`.
- Tectonic 0.17.0 Windows build `rc=0` (`date_utc: 2026-12-26T02:29:15Z`), 18
  pages, `main.pdf` 346,185 bytes, sha256
  `3bcc945bd7f5fd8a6f7f5d303dbe145e8c86cc5c236b68a3b7bf8786df9c7300`, 0 errors,
  0 undefined refs/cites, 58 font-shape-undefined lines, 242 underfull-hbox
  mentions, 3 overfull-hbox mentions, `main.blg` present ending `Done.`,
  temp-dir-only output — `docs/receipts/v2/phase5b/latex-build-receipt.txt`.
- pytest 34 passed in 8.55 s (`pytest_rc=0`: 19 in
  `test_phase5b_paper.py` + 15 in `test_phase5_figures.py`), plain runner 19
  passed / 0 skipped / 0 failed (`plain_5b_rc=0`), ABI hash `47c3eec2...df93390c`
  PASS on header and Python module, `FEATURE_NAMES = 30 OK`,
  `TIER05_INDICES = OK`, `cross_layer_audit` `OVERALL: PASS (10/10)`, frozen
  `paper/` tracked diff empty vs `ad7eeb4`, empty generated-clutter check under
  `paper_v2/` — `docs/receipts/v2/phase5b/nonregression-receipt.txt`
  (`date_utc: 2026-12-26T02:29:15Z`).
- Presence of the Phase 5B files (`paper_v2/main.tex`,
  `paper_v2/references.bib`, `paper_v2/REPRODUCIBILITY.md`,
  `scripts/v2_phase5b_audit_tex.py`, `tests/v2/test_phase5b_paper.py`, and the
  three receipt files under `docs/receipts/v2/phase5b/`) and the six figure
  PDFs under `docs/receipts/v2/phase5/figures/`, confirmed by direct read and
  directory listing and by the receipts/tests above.
- `main.tex` footnote (lines 70–78) and `\appendices` evidence map
  (`\label{app:receipts}`, Table `tab:receipts`, lines 1694–1743) present with
  0 dangling refs per the TeX audit receipt.
- Audit round-1 bibliography metadata corrections (`hoiland2018xdp` 7 authors,
  `pierazzi2020problem` authors, `garcia2014ctu` Stiborek, Jan,
  `wagner2002mimicry` CCS 2002 pages 255–264, `dietterich2002ensembles` MCS
  2000 LNCS 1857 pages 1–15, `rfc1624checksum` Rijsinghani, A. (Ed.)) and the
  `tab:corpus` caption attribution (lines 474–499), confirmed by direct reads
  of `paper_v2/references.bib` and `paper_v2/main.tex`. These metadata
  corrections were applied to the BibTeX sources per QA review; no external
  bibliographic database or publisher metadata fetch was performed or claimed
  by this summary. The post-round-3 TeX audit and Tectonic build receipts above
  record 32 bib entries, 0 missing cite keys, 0 undefined citations and
  `rc=0`.
- Audit round-2 corrections, confirmed by direct reads of
  `paper_v2/references.bib`, `paper_v2/main.tex` and
  `control_plane/v2/dataset_hygiene.py` (again applied per QA review; no
  external metadata fetch performed or claimed), and compiled from the
  post-round-3 refreshed receipts which post-date these edits:
  - `pierazzi2020problem` title is the exact "Intriguing Properties of
    Adversarial ML Attacks in the Problem Space" (line 31).
  - `paxson1999bro` is `@inproceedings` with booktitle "Proceedings of the 7th
    USENIX Security Symposium", year 1998, pages "31--52" (lines 57–63).
  - Corpus reconciliation: 1,021,190 loaded rows minus 706,659 train, 102,310
    calibration and 205,608 test rows (= 1,014,577) leaves 6,613 loaded rows
    belonging to immutable `golden_benign` flows held out by
    `dataset_hygiene.assign_splits` (`control_plane/v2/dataset_hygiene.py`,
    lines 111–128: benign flows with `_stable_int(uid) % golden_mod == 0` are
    removed before the temporal train/cal/test split) and thus belong to no
    train/cal/test split. This is stated in the abstract, §4.1 and inline in
    the `tab:corpus` caption.
  - The `tab:corpus` caption reconciliation text is inline with no
    `\footnote` in the caption, and the post-round-3 refreshed Tectonic receipt
    (`date_utc: 2026-12-26T02:29:15Z`) records `rc: 0` and 18 pages.
- Audit round-3 corrections, confirmed by direct reads of `paper_v2/main.tex`
  and `paper_v2/REPRODUCIBILITY.md` (no build, test or audit run by this
  writer) and covered by the regenerated post-round-3 receipts
  (`tex-audit-receipt.txt` at `2026-12-26T02:29:05Z`,
  `nonregression-receipt.txt` at `2026-12-26T02:29:15Z`,
  `latex-build-receipt.txt` at `2026-12-26T02:29:15Z`):
  "eight public datasets plus modern C-I-A hard-negatives" corpus wording in
  the abstract and §4.1 (and `REPRODUCIBILITY.md` section 1), and "6,613
  loaded rows belonging to immutable `golden_benign` flows held out by
  `dataset_hygiene.assign_splits`" in the abstract, §4.1, `tab:corpus` caption
  and `REPRODUCIBILITY.md` section 1. The post-round-3 receipts record the
  post-edit `paper_v2/` byte sizes (104,603 bytes `main.tex`, 20,464 bytes
  `REPRODUCIBILITY.md`, 7,616 bytes `references.bib`), 93 passing / 0 failing
  numeric token checks (`PHASE5B_TEX_AUDIT: PASS`, `rc=0`), the Tectonic build
  `rc=0` (18 pages, sha256
  `3bcc945bd7f5fd8a6f7f5d303dbe145e8c86cc5c236b68a3b7bf8786df9c7300`,
  242 underfull-hbox mentions), pytest 34 passed in 8.55 s, plain runner 19
  passed, ABI PASS and `cross_layer_audit` PASS (10/10).
- Structured-failure hardening (read in `scripts/v2_phase5b_audit_tex.py` and
  `tests/v2/test_phase5b_paper.py`, recorded PASS in the current
  `tex-audit-receipt.txt` and `nonregression-receipt.txt`): latency `stats`
  null, latency `stats.<path>` non-dict, T4 `trials` non-list, T4 `trials[i]`
  non-dict trial entry, T4 `trials[i].summary` non-dict and T4 `stats` non-dict
  all produce a structured `FAIL` verdict (receipt error + failure + failed
  numeric check) with no Python `Traceback`; covered by
  `test_phase5b_latency_null_stats_fails_structured`,
  `test_phase5b_t4_non_dict_trial_entry_fails_structured` and
  `test_phase5b_t4_non_dict_summary_fails_structured`, all PASS in
  `docs/receipts/v2/phase5b/nonregression-receipt.txt`.

### Unverified-or-Mock

- The scientific content of `paper_v2/main.tex` is offline frozen-model
  evidence and inherited Phase 4C/4A-2/5A results; it was not re-measured in
  Phase 5B. Per `paper_v2/REPRODUCIBILITY.md` section 5, offline rescore,
  bake-off, LODO, scorecard and EoT tables are offline / sampled results on a
  capped local corpus, not live traffic; latency is generic-path
  `BPF_PROG_TEST_RUN` ns/pkt under WSL2; live numbers are WSL2 NetNS veth
  functional counters.
- The built PDF exists only in the temporary output directory
  (`C:\Users\USER\AppData\Local\Temp\opencode\og_v2_p5b_build`); it is not
  stored in the repository, so its SHA-256 and page count are receipt-recorded
  rather than re-verifiable from repo contents.
- Visual inspection of the rendered 18-page PDF was not recorded in the
  receipts (only compile `rc=0`, page count, file size, SHA-256 and log/stdout
  scans).
- Tectonic warnings were not individually triaged or removed: 58
  font-shape-undefined log lines (TU/ptm shape substitution), 242
  underfull-hbox mentions and 3 overfull-hbox mentions are recorded as warnings
  only.
- The first Tectonic attempt that failed on a footnote inside the `tab:corpus`
  caption (reported by the primary agent's dispatch) has no saved receipt or
  log in `docs/receipts/v2/phase5b/`; only the post-fix build receipt
  (`date_utc: 2026-12-26T02:29:15Z`, `rc=0`) exists on disk, so the failure
  mode itself is unverified from receipts and the inline move is verified only
  by the on-disk caption text and the successful refresh build.
- `cross_layer_audit`'s printed `figure_provenance` line references
  `paper/figures` and `docs/receipts/phase7f-figures-manifest.txt`; the receipt
  reports it PASS as part of the 10/10 result, and the Phase 5B figure
  existence/type checks are separately recorded by the TeX audit and pytest
  receipts.
- The bibliography metadata corrections and `tab:corpus` caption text were
  checked against the on-disk sources only for internal consistency, receipt
  counts and build success; no external bibliographic database lookup or
  publisher metadata check was performed in this refresh.

### Not-done-or-Blocked

- No LaTeX build, pytest run, benchmark, figure build, NetNS/XDP action, git
  operation or receipt write was run by the writer of this summary revision;
  the writer of this summary revision edited only this summary file, and the
  round-3 fixes edited `paper_v2/main.tex` and `paper_v2/REPRODUCIBILITY.md`.
  All three current
  receipts (`tex-audit-receipt.txt` at `2026-12-26T02:29:05Z`,
  `nonregression-receipt.txt` at `2026-12-26T02:29:15Z`,
  `latex-build-receipt.txt` at `2026-12-26T02:29:15Z`) were produced by the
  primary agent after the round-3 edits and read back for this summary; they
  cover the post-round-3 manuscript and guide, and were not regenerated by
  this writer.
- The non-dict `stats.<path>` and non-list `trials` branches in the auditor are
  described from code reading; the receipted test cases exercise null `stats`,
  non-dict trial entry and non-dict trial summary (the non-list `trials` and
  `stats.<path>` branches were not separately receipted test cases in this
  receipt set).
- No native-NIC, bare-metal or hardware-XDP line-rate/Mpps measurement exists
  in this receipt set; such a claim would require a hardware receipt (Rules
  7/9).
- Phase 5B files remain uncommitted working-tree additions on top of `ad7eeb4`
  (untracked per the nonregression receipt); committing is the primary agent's
  action and no commit was made.
- No Phase 5B re-measurement of the corpus rescore, latency, T4 5+5 or live
  R1–R7 suites was performed; those numbers stand only on their pre-existing
  Phase 4C/4A-2/5A receipts.
- Per `paper_v2/REPRODUCIBILITY.md` section 5 and the manuscript's own honesty
  lists, the evidence set has no full 13,440,481-flow raw-corpus run (capped
  corpus 1,021,190 rows only), no exhaustive adversarial search (EoT is a
  sampled white-box stress at n=1,200 and n=3,000 draws), no label-noise or
  poisoning sweep, no per-flow FPR for R1, and no T4 defense-benefit or
  mode-superiority conclusion (5+5 ablation is timing-dependent with one
  stalled bidirectional trial).
- No independent cleanup receipt is present under
  `docs/receipts/v2/phase5b/`; cleanup-related evidence is limited to the
  `workspace_cleanliness` PASS and the empty generated-clutter check in
  `docs/receipts/v2/phase5b/nonregression-receipt.txt`.
