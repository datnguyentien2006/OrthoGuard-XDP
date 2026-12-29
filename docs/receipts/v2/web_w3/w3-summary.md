# OrthoGuard-XDP v2 — Phase W3 web summary

- Branch recorded in the source receipts: `web-v2`
- Head recorded in the source receipts: `a08695769b8e2e4b9d5f4b365a1609f8d1966c54` (short: `a0869576`)
- Main recorded in `nonregression-receipt.txt`: `c3f0c943d9348fdf2022ec2baabc024be01916ba`
- Sources used for this summary, and only these:
  - `docs/receipts/v2/web_w3/w3-build-test-receipt.txt`
  - `docs/receipts/v2/web_w3/web-audit-receipt.txt`
  - `docs/receipts/v2/web_w3/nonregression-receipt.txt`
  - `web/src/` (source present on disk at the time of writing)
- This summary reports only values recorded in those receipts and source
  features inspected in `web/src/`. It makes no QA verdict claim and no
  commit claim. Where a receipt records a verdict word, that word is
  attributed to the receipt, not asserted as a new run by this document.

## What W3 adds in `web/src/`

### ReceiptsDashboard (Module 5)

`web/src/components/ReceiptsDashboard.tsx` implements the Receipts
Dashboard as an accessible four-tab evidence hub. Tabs 1-3 delegate to the
three live panels below, passing the `receipts` prop through; Tab 4
(scope/provenance) reads its provenance/threshold values from props at
render time (`bundle.source.abi_sha256`, `receipts.thresholds`, and the
`receipts.provenance[]` path/SHA-256 pairs). For the manifest caveats on
Tab 4, only the capped-corpus row count and the Gate-2 recall target are
taken from the verified constants in
`web/src/receiptManifestCaveats.ts`; the scope caveat reuses the typed
i18n scope note, and every other caveat figure (Tier-1-eligible
stage-3/4 offload, attack escape, all-stage benign share, headline
recall, and the Gate-2 gap) is derived live from the `receipts` prop.
The component header states that no latency/verifier/test/build figure
is baked into Tab 4.

`web/src/App.tsx` mounts the dashboard inside a `#receipts` wrapper
(`<ReceiptsDashboard lang={lang} receipts={data.receipts} bundle={data.models} />`),
and `web/src/components/HeroHeader.tsx` keeps the `#receipts` primary-nav
jump link with a localised tooltip.

### Three pure-SVG panels (no chart dependencies in `web/src/`)

- `web/src/components/LatencyVerifierPanel.tsx` — header comment:
  "pure responsive SVG (no chart library)". Renders inline `<svg>` charts
  from the `receipts` prop (per-path latency distributions and verifier
  instruction counts; headline ratios computed from prop values). Labelled
  explanatory constants (the 512 B kernel stack limit) are fixed text, not
  receipt metrics, and that explanatory stack note renders only when
  receipts are present; the null-receipts placeholder shows no numeric
  metric literal.
- `web/src/components/RobustnessModernPanel.tsx` — header comment:
  "pure responsive SVG (no chart library)". Renders inline `<svg>` charts
  from the `receipts` prop (salt-aware EoT B2/B4 toggle, LODO folds, and
  the filterable All/Benign/Attacks modern scorecard). Fixed explanatory
  labels (e.g. the `min_of_5` statistic name, rendered min-of-5) are not
  receipt metrics, and that badge renders only when receipts are present;
  with no receipts the panel shows placeholders instead of figures.
- `web/src/components/LiveRedTeamPanel.tsx` — header comment:
  "pure responsive SVG (no chart library)". Renders inline `<svg>` charts
  from the `receipts` prop (live R1-R7 scenarios and paired T4 trials).
  Its R1 explainer shows only the receipt-backed packet-level rate
  (`packets_blocked / packets_seen`, 16 / 73 = 21.9% with the real
  receipts) and request-level rate (`requests_failed / requests`,
  2 / 13 = 15.4%); the receipts carry no per-flow blocked count, so no
  flow-level rate/FPR is derived.

A search of `web/src/components/` for `svg` found the inline `<svg>`
elements in exactly these three panel files; no chart-library import
(recharts/d3/victory/echarts) appears in the searched panel headers.

### EN/VI disclosures

`web/src/i18n/copy.ts` defines a typed `ReceiptsDashboardCopy` interface
with EN and VI entries carrying three mandatory disclosures:

- Scope: WSL2 Generic XDP + TC, not a native NIC, no Mpps claim
  (EN constant `WSL2_SCOPE_NOTE_EN`, with the VI counterpart in the VI
  dictionary).
- R1 packet-vs-request honesty: the receipts carry no per-flow blocked
  count, so no per-flow blocked count and no flow-level false-positive
  rate (FPR) is claimed. The packet-level rate
  (`packets_blocked / packets_seen`, 16 / 73 = 21.9% with the real
  receipts) and the request-level rate
  (`requests_failed / requests`, 2 / 13 = 15.4%) have different
  denominators and answer different questions — a request fails if any
  of its packets alarms — so packet-level harm and request-level harm
  must not be conflated.
- T4 timing honesty: the paired bidir vs rx-only gap is timing-dependent
  and non-deterministic; a single early block is not a stable gap.

`ReceiptsDashboard.tsx` renders four manifest caveats per locale (EN
and VI), explicitly labelled as disclosure text rather than live panel
metrics: (1) the scope caveat reuses the typed i18n scope note (WSL2
generic XDP + TC, no native-NIC/Mpps extrapolation); (2) the capped
corpus caveat uses `MANIFEST_CORPUS_ROWS_FORMATTED` ("1,021,190"),
imported from `web/src/receiptManifestCaveats.ts`
(`MANIFEST_CORPUS_ROWS = 1021190`, documented there as sourced from its
own rescore/manifest receipts on disk); (3) the Tier-1 caveat derives
stage-3/4 offload, attack escape, and the all-stage share live from the
`receipts` prop — with the real receipts it renders 16.67% with escape
6.8e-5 versus the all-stage 0.16% figure (different denominators);
(4) the Gate-2 caveat derives headline recall and the gap live from
`receipts.cascade_headline.recall`, against `GATE2_TARGET_RECALL = 0.65`
imported from `receiptManifestCaveats.ts` — with the real receipts it
renders recall 0.648641 versus the 0.65 gate (gap 0.00136), not to be
read as meeting the gate. The recorded null-receipts dashboard test
confirms that, with no receipts loaded, the derived caveat figures are
not baked in (placeholders render instead) while the two verified
constants above still render.

## Test results recorded in `w3-build-test-receipt.txt`

Toolchain recorded in the receipt: Node `v24.21.0`, npm `11.19.0`,
Vitest `v5.1.2`, Vite `v8.4.6`; `npm run typecheck` recorded with `rc=0`.

Vitest summary recorded: 4 test files passed, 40 tests passed
(10 engine + 10 W2 modules + 8 W2 interactions + 12 W3 dashboard tests),
with recorded `Duration 4.23s (tests 57%, environment 28%, import 12%, transform 2%)`.

| Test file | Tests | Content recorded in the receipt |
| --- | ---: | --- |
| `src/engine/ogEval.test.ts` | 10 | Bit-exact parity vs the C oracle and JSON fixtures, glass-box traces, threshold boundary semantics, hash/selection, strict flow-key and feature-length validation, fail-safe tree walk, slot normalisation, bundle mirror |
| `src/components/W2Modules.test.tsx` | 10 | W2 module rendering (server rendering with real JSON), quick-launch, salt rotation, slot swap, TreeInspector parity strip, EN/VI switch, shape/model validators |
| `src/components/W3Dashboard.test.tsx` | 12 | Typed EN/VI copy and disclosures, `#receipts` nav link (EN + VI), all 4 tabs in EN and VI, exact Tab 1/Tab 2/Tab 3 figures, null-receipts placeholders with no derived caveat figures baked in, tablist Arrow/Home/End keyboard navigation, Tab 4 caveats deriving offload/escape/all-stage/recall/gap from receipts with corpus/target from the verified `receiptManifestCaveats.ts` constants, App mounting inside `#receipts` |
| `src/components/W2Interactions.test.tsx` | 8 | W2 interactions in jsdom with the real App and real JSON: initial DNS Tunnel DROP render, quick-launch verdicts, salt rotation, TinyMLP slot activation, feature edits, EN/VI toggle, MTD keep-alive rows, ErrorBoundary fallback |

Parity comparisons recorded in the receipt output:

- `PARITY_SUMMARY: vectors=500 salts=4 comparisons=61000 mismatches=0`
- `SAMPLE_FLOW_PARITY: snapshots=11 salt_runs=22 comparisons=418 mismatches=0`
- Total: 61,418 comparisons (61,000 + 418), 0 mismatches.

Exact figures named in the recorded W3 test titles include Tab 1 values
202.5, 1,206.0, 5.96, 4,614, 32,361 and Tab 3 values 24 / 24, 8,109,
16,534, 268,990 (rendered with thousands separators in the test titles).

## Build results recorded in `w3-build-test-receipt.txt`

`npm run build` recorded with `rc=0` (2257 modules transformed; Vite
recorded `built in 366ms`).

| Asset | Size recorded by Vite | Gzip recorded by Vite |
| --- | ---: | ---: |
| `dist/assets/index-DG9vQbfV.js` | 463.32 kB | 127.94 kB |
| `dist/assets/index-CxxB5cm8.css` | 41.86 kB | 7.77 kB |
| `dist/index.html` | 0.42 kB | 0.27 kB |

Post-build `web/dist` inventory recorded in the receipt:

| File | Bytes | SHA-256 recorded |
| --- | ---: | --- |
| `dist/assets/index-DG9vQbfV.js` | 463326 | `85165e473ccecc72bd1a95d3d4ea646dfac3929ede1cfc643fb53193a432579a` |
| `dist/assets/index-CxxB5cm8.css` | 41860 | `f8550ab566a4100ba02b3204a0391642397510633a9e78766d198db8095a4625` |
| `dist/data/models_v2_bundle.json` | 268715 | `7271e5af412e55c59b9ceb22f34241ab0020975ce51c7c38ff0530972c89ccbd` |
| `dist/data/receipts_summary.json` | 93626 | `1182010319f02244a86bdb0a061ebb1a015ac67b41c9ee1aee5b1494c15032c3` |
| `dist/data/sample_flows.json` | 35242 | `dc29dfad3277d363c18d796b3adca132d40ecf3ae151decfc82a2181124f4377` |
| `dist/index.html` | 429 | `b2291285646488acc32027212028c788ac7350343547958dd3f6e011f6f3d628` |

- `total_bytes=903198`
- JS gzip: `js_gzip_total_bytes=126245`, `js_gzip_total_kib=123.29`,
  `js_gzip_le_150_kib=true`
  (i.e. the recorded JS gzip size is within the 150 KiB bound).
- Fixture isolation recorded: `parity_vectors_500`, `threshold_exact`,
  `cascade_gbdt_verdict_counts`, and `"coverage"` are each recorded as
  `present_in_dist_js=False`; `dist/data` is recorded as containing
  exactly the 3 runtime JSON files (`models_v2_bundle.json`,
  `receipts_summary.json`, `sample_flows.json`),
  `dist_data_exactly_3_runtime_json=true`.
- Ignore checks recorded: `web/dist` and `web/node_modules` are each
  recorded as ignored via `web/.gitignore` (`rc=0`).

## Audit and non-regression results recorded

### `web-audit-receipt.txt`

The receipt records the command `python3 -B scripts/v2_web_audit.py --dist web/dist`
with `rc=0` and the verdict line `WEB_W3_AUDIT: PASS`, with:

- Numeric checks: 361 passed, 0 failed; numeric drift (0): `[]`
- Scanned files: 24; lexical violations (0): `[]`
- Disclosure failures (0): `[]`
- Dist: 1 JS file, `gzipped_js_bytes: 126245`, the same 3 `dist/data`
  JSONs as above; dist failures (0): `[]`
- `failures: 0`
- The hardened coverage recorded here is the 361 numeric checks over
  24 scanned files, matching the added
  `web/src/receiptManifestCaveats.ts` constants file in the recorded
  status snapshots; the non-regression receipt (below) still lists
  7 `test_web_w3_audit.py` tests, including the lexical-scanner
  negated/unnegated-claim tests, the EN/VI copy-disclosure extraction
  test, the synthetic-tree dist checks, and the temporary-copy
  numeric-drift test.

### `nonregression-receipt.txt`

- Pytest (`tests/v2/test_web_w3_audit.py`, `tests/v2/test_web_w1_export.py`,
  `tests/v2/test_phase7_readme.py`, `tests/v2/test_phase5b_paper.py`,
  `tests/v2/test_phase5_figures.py`): 83 passed in 69.52s (0:01:09),
  recorded with `rc=0` (Python 3.12.3, pytest 9.2.0). The receipt lists 7 W3-audit tests,
  15 W1-export tests, 20 Phase-7 README tests, 26 Phase-5b paper tests,
  and 15 Phase-5 figure tests.
- ABI checks: both recorded ABI check commands end with `rc=0` and a
  `PASS` verdict line in the receipt; the canonical SHA-256 is recorded
  identically in all places as
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`
  (header and `abi_v2.py` both `OK`, `FEATURE_NAMES = 30 OK`).
- README audit: number checks 99 passed, 0 failed (of 99); lexical
  violations (0); broken links (0); recorded verdict `PHASE7_README_AUDIT: PASS`.
- TeX audit: numeric token checks 93 passed, 0 failed (of 93); lexical
  violations (0); recorded verdict `PHASE5B_TEX_AUDIT: PASS`.
- Cross-layer audit: 10/10 checks passed, recorded verdict
  `OVERALL: PASS (10/10 checks passed)`.
- Empty diffs recorded: `frozen_surfaces_diff=EMPTY` (frozen surfaces vs
  main), `w1_engine_data_diff=EMPTY` (W1 engine/data vs the W1 commit
  `83422edc`), and `w2_contracts_diff=EMPTY` (W1/W2 receipt/data/engine
  contracts vs the W2 commit `a0869576`).
- Paper draft SHA-256 values recorded under the receipt heading
  "paper draft sha256 (untouched 5 untracked drafts)":

```text
c28471e9b6b344fdc636fa5ab832adc92eff79d1410052faf9e3d778f57aa997  paper/OrthoGuard_XDP (en).pdf
91ab288d6cadd085ec7f7d5c6e826a54f57fc2db64e5506eaaccf292ba89bd19  paper/orthoguard_xdp (en).md
514b2f5cedcf92e4b88bfb7d426bf9f769c59c820ac2b0ad6032b053613ea39c  paper/orthoguard_xdp (en).tex
b1444a00e6db74ca8069d22cf06f75ad72376ceaf815e7202aae322ba7f887b6  paper/orthoguard_xdp (vi).md
88b29bd2b77d49fba5a68e7fbdad0154b9b8f9e1bfea8c74bbc6f27d6be17154  paper/orthoguard_xdp (vi).tex
```

- Status snapshots recorded in the receipts: the build receipt lists
  modified `web/src/App.tsx`, `web/src/components/HeroHeader.tsx`, and
  `web/src/i18n/copy.ts`, plus untracked panel/dashboard/test files
  under `web/src/components/` and the untracked
  `web/src/receiptManifestCaveats.ts`; the non-regression receipt's
  end-of-run status additionally lists the
  `docs/receipts/v2/web_w3/` directory, the five paper drafts above,
  and the W3 audit script/test (and `receiptManifestCaveats.ts`) as
  untracked. These snapshots are reported here as recorded; no commit
  state beyond the recorded head identifier is asserted.

## Honesty lists

### Verified

- The three source receipts exist at the paths cited above and record
  branch `web-v2`, head `a08695769b8e2e4b9d5f4b365a1609f8d1966c54`;
  every test count, size, hash, and audit figure in this summary was
  read from those receipts, not recomputed.
- `web/src/` on disk contains `ReceiptsDashboard.tsx`, the three
  panel files, and `receiptManifestCaveats.ts`; each panel header
  states pure responsive SVG with no chart library, and inline `<svg>`
  elements are present in the three panel files. Labelled explanatory
  constants/labels in the panels (the 512 B kernel stack limit in
  `LatencyVerifierPanel.tsx`; the `min_of_5` label in
  `RobustnessModernPanel.tsx`) are fixed text, not receipt metrics, and
  render only when receipts are present, so the null-receipts
  placeholders show no such figure. The dashboard imports
  `GATE2_TARGET_RECALL` and `MANIFEST_CORPUS_ROWS_FORMATTED` from
  `receiptManifestCaveats.ts` and derives the remaining Tab 4 caveat
  figures from the `receipts` prop.
- `ReceiptsDashboard.tsx` renders four tabs delegating Tabs 1-3 to the
  three panels and reading Tab 4 values (ABI SHA-256, thresholds,
  provenance) from props; `App.tsx` mounts it inside `#receipts`;
  `HeroHeader.tsx` keeps the `#receipts` nav link.
- EN and VI disclosure strings (scope, R1 packet-vs-request, T4 timing)
  are present in `web/src/i18n/copy.ts`. For R1, no per-flow blocked
  count and no flow-level FPR is claimed: the packet-level rate
  (16 / 73 = 21.9% with the real receipts) and the request-level rate
  (2 / 13 = 15.4%) have different denominators and must not be conflated.
  The four per-locale manifest
  caveats are rendered by `ReceiptsDashboard.tsx`, with the corpus row
  count and Gate-2 target taken from the verified constants in
  `receiptManifestCaveats.ts` and the remaining caveat figures derived
  live from the `receipts` prop.
- Receipt-recorded outcomes: 40 Vitest tests in 4 files (recorded
  duration 4.23s); 61,418 parity
  comparisons with 0 mismatches; JS `index-DG9vQbfV.js` 463326 bytes
  (463.32 kB, gzip 127.94 kB per Vite,
  126245 gzip bytes / 123.29 KiB per inventory; 2257 modules
  transformed, built in 366ms), CSS 41.86 kB (gzip 7.77 kB), total dist
  bytes 903198, JS gzip within 150 KiB; fixture-isolation checks
  recorded false for all four probed strings; the audit receipt's
  recorded verdict line `WEB_W3_AUDIT: PASS` with 361 numeric checks /
  0 drift, 24 scanned files with 0 lexical violations, 0 disclosure
  failures, 0 dist failures, `gzipped_js_bytes: 126245`; pytest 83 passed in 69.52s (0:01:09); ABI canonical hash
  matches in both recorded checks; README 99/99, TeX 93/93,
  cross-layer 10/10; frozen/W1/W2 diffs recorded empty; paper draft
  hashes as listed above.

### Unverified-or-Mock

- No build, test, audit, or git command was re-run to produce this
  summary; all command outcomes above are as recorded in the three
  source receipts. The receipt-recorded test evidence itself uses
  jsdom / server-rendering harnesses with real JSON fixtures, as named
  in the receipt test titles; live browser rendering was not inspected
  by this document.
- Paper draft files and `web/dist` contents were not re-hashed or
  re-inspected here; their hashes, sizes, and the "untouched" note are
  reproduced from the receipts as recorded.
- VI disclosure wording is verified as present in source and covered
  by the recorded EN/VI render tests; its translation quality was not
  independently assessed here.
- Figures displayed by the dashboard come from the shipped
  `receipts_summary.json` / `models_v2_bundle.json` props at render
  time (per the panel source); this summary did not re-derive those
  underlying receipt metrics, and did not re-derive the
  `receiptManifestCaveats.ts` corpus/Gate-2-target constants against
  their backing receipts — it reports them as present in that file and
  as covered by the recorded dashboard tests and audit receipt.

### Not-done-or-Blocked

- No builds, tests, audits, netns/XDP actions, or git operations were
  performed by the author of this summary, per the task constraints;
  re-running any receipt command remains with the primary agent.
- No QA verdict is claimed by this summary, and no commit is claimed:
  the receipts' own status snapshots list the W3 web changes as
  modified/untracked at snapshot time against the recorded head
  `a0869576`, and this document adds no new commit assertion.
- Nothing beyond the three named receipts and `web/src/` was used as a
  source; any fact not present there is not covered here.

OG-WORK-IMPL-B: DONE
