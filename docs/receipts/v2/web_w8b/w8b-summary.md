# Phase W8B — Web UI summary (factual, receipt-backed)

HEAD recorded in all three receipts: `ca25e4932b50d1aef5d274eedcc79657a364eb15`.
Source receipts (on disk in this directory):

- `docs/receipts/v2/web_w8b/w8b-build-test-receipt.txt`
- `docs/receipts/v2/web_w8b/w8b-web-audit-receipt.txt`
- `docs/receipts/v2/web_w8b/w8b-nonregression-receipt.txt`

## What changed in source (inspected, not executed by this summary)

Changed/added web sources present on disk include `web/src/App.tsx`,
`web/src/index.css`, `web/src/i18n/copy.ts`,
`web/src/components/AiProofLab.tsx` (new), `web/src/components/DecisionTreeSvg.tsx` (new),
`web/src/components/Tier2FlowSvg.tsx` (new), and
`web/tests/w8b_ai_proof_ui.test.tsx` (new), plus edits to the PipelineStage,
EngineArena, FeatureControls, MtdSaltSandbox, ReceiptsDashboard, and
TreeInspector components and their existing tests.

### Calm 90/8/2 styling, 4-tab UI

- `web/src/index.css` documents and defines the W8B calm 90/8/2 `og-*` token
  set: light ground (`--color-og-bg: #FAFAFA`), white cards (`#FFF`), hairline
  borders (`#E4E4E7`), ink text (`#18181B` / muted `#52525B`), one dark active
  accent (`#0F172A`), and muted semantic pass/drop/warn triples. Legacy dark
  tokens remain in place during migration (stated in the stylesheet comment).
- `web/src/App.tsx` defines exactly four console tabs in
  `TAB_IDS = ['pipeline', 'proof-lab', 'anatomy', 'receipts']`, labelled
  (EN, `web/src/i18n/copy.ts`): Live Pipeline, AI Proof Lab, Model Anatomy,
  Paper Receipts. The W8B test switches all four tabs and asserts panel
  exclusivity.

### DecisionTreeSvg / Tier2FlowSvg

- `web/src/components/DecisionTreeSvg.tsx` renders the decision tree with the
  active trace path highlighted, `T`/`F` branch labels, leaf class labels
  (`ESCALATE` / `CLEAR_BENIGN` / `CLEAR_ATTACK`) when leaf classes are supplied,
  and — when the stage was not reached on this packet — dashed nodes plus the
  badge text `Offline Reference — Not Reached on This Packet`.
- `web/src/components/Tier2FlowSvg.tsx` renders both Tier-2 paths:
  - GBDT-MTD: three experts (E0/E1/E2) with weights over the divisor, a
    weighted combiner, score vs τ, verdict box, and a threshold bar
    (`data-testid="tier2-gbdt-threshold-bar"`, with `data-threshold`,
    `data-score`, `data-tau-x`, `data-score-x` attributes; τ marker line and
    score fill).
  - TinyMLP INT8: 30 normalized inputs, h1/h2 hidden panels with per-activation
    strips (`data-testid="mlp-activation-strip-h1"` / `data-testid="mlp-activation-strip-h2"`, each activation a
    rect with `data-value` / `data-zero`), output layer, score vs τ, verdict
    box, and a threshold bar (`data-testid="tier2-mlp-threshold-bar"`).
  - When a Tier-2 path was not reached, the same
    `Offline Reference — Not Reached on This Packet` badge is shown for that
    path. The W8B test asserts this badge appears in both GBDT and MLP slots
    on a pkt1 Anatomy view, and is absent when reached with matching
    `evalGbdtMtd` / `evalTinyMlpInt8` scores and verdicts.

### AiProofLab (honest holdout proof lab)

`web/src/components/AiProofLab.tsx` plus EN/VI copy in `web/src/i18n/copy.ts`:

- Provenance line rendered from the dataset: `og_modern_cia/heldout_eval` ·
  `240=12×20` · seed `20261229`. The shipped
  `web/public/data/holdout_replay.json` provenance confirms: dataset
  `og_modern_cia`, split `heldout_eval`, stratified subset of 240 rows
  (12 per subtype × 20 subtypes; `n_benign` 72, `n_attack` 168), selection via
  Python `random.Random(20261229)`, source glob
  `datasets/v2_shards/ingest_v3/shards/og_modern_cia/og_modern_cia__*__heldout_eval__00000.parquet`
  (3,495 held-out rows across 20 shard files). It also states the subset is
  NOT the full corpus and not a uniform random sample.
- Scope banner (EN): "Scope: og_modern_cia zero-shot only — excluded from
  public LODO folds. Gate-2 0.610890 is distinct from R1 rescore 0.648641.
  Live pkt1/2/3 verdicts are deferred, awaiting pkt6+ (window_first)."
  The provenance line likewise keeps `Gate-2 0.610890 vs R1 0.648641` distinct
  (0.610890 is the Gate-2 cascade recall FAIL, distinct from the public LODO gate).
- Deferred vs window subset: of the 240 samples, **202/240 are pkt1/2/3
  deferred** and **38/240 are pkt6+** (verified by counting
  `web/public/data/holdout_replay.json`: pkt_idx 1–3 = 202, pkt_idx ≥ 6 = 38;
  the W8B test asserts `deferred === 202`). The lab shows a separate
  "Window-Evaluated (pkt6+)" panel recomputed on the pkt≥6 subset only
  (`sources.filter(s => s.pkt_idx >= 6)`), and in `live_kernel` mode the
  funnel note states pkt1/2/3 are deferred with "Entry unevaluated PASS".
- Panels: terminal-stage cascade funnel SVG (9 buckets, live mode note for
  deferred entries), score histograms (Tier-0.5 / GBDT-MTD / TinyMLP INT8 with
  thresholds), 2×2 confusion with recall/FPR/precision/accuracy, per-family
  rows (benign, availability_dos, confidentiality_exfil_c2,
  integrity_scan_abuse), and a filterable per-sample table with
  Inspect-in-Model-Anatomy actions.
- 4-salt sweep: `runMtdSaltSweep` over the dataset's four salts —
  `0x00000000`, `0x3c6ef372`, `0xdeadbeef`, `0xffffffff` (as shipped in
  `holdout_replay.json`) — with per-salt TP/FP/TN/FN/recall/FPR/precision and
  ΔRecall/ΔFPR; the test compares every cell against the engine result.
- Perturbation lab (3 levels): mild / moderate / severe, with the rendered
  level descriptors (Mild/Best-Case Jitter ±5–10% · Moderate/Distribution
  Shift ±20–35% · Severe/Boundary & Evasion Stress ±45–75%), hex seed
  lock/apply/random/rerun controls, base-vs-perturbed verdicts and score
  deltas for GBDT-MTD and TinyMLP INT8, GBDT/MLP agreement pill, top-6 feature
  deltas, and the note: "Synthetic invariant-repaired jitter of one frozen
  sample; not real-world evasion evidence." After generation the badge reads
  `Invariants 30/30 PASS` (`data-invariants="pass"`); the W8B test iterates
  all three levels with random seeds, asserting distinct seeds, distinct
  engine vectors, exact top-6 delta rows, and `invariants.ok` with
  `featureCount` 30.
- Disclaimer (EN): "Offline lab + single-packet TS replay from frozen
  bundle/samples; not live traffic; no latency/verifier/Mpps claim."
- Inspect actions hand the selected holdout or perturbed sample (features,
  flow key, pkt/stage, slot, epoch salt, mode, seed/level for perturbations)
  to Model Anatomy in `App.tsx`; Return restores the Pipeline tab.

### W6.1 salt pinning preserved

`web/src/App.tsx` keeps `flowCreationSalt` pinned at 0
(`useState<number>(0)` with the comment "pinned 0; tab/epoch changes never
move it"); flow selection, quick launch, inspection, and return-to-samples
reset it to 0, while only `epochSalt` rotates. The W8B test performs three
deterministic epoch rotations (`0x3c6ef372`, `0xdeadbeef`, `0xffffffff`)
across Pipeline ↔ Anatomy and asserts the creation salt stays `0x00000000`
while the current epoch salt tracks each rotation.

## Exact receipt results

From `docs/receipts/v2/web_w8b/w8b-build-test-receipt.txt`
(node v24.21.0 / npm 11.19.0):

- `npm run typecheck` — `exit_code=0`
- `npm test` — 7 test files passed (7), 98 tests passed (98), `exit_code=0`
- `npm run build` — `exit_code=0` (Vite chunk-size warning only; built in 720 ms)

From `docs/receipts/v2/web_w8b/w8b-web-audit-receipt.txt`:

- `python scripts/v2_web_audit.py --dist web/dist` — `exit_code=0`
- Numeric checks: **375 passed, 0 failed**; numeric drift (0); lexical
  violations (0); disclosure failures (0); dist failures (0)
- `gzipped_js_bytes: 148610` — i.e. **148,610 B, within the ≤153,600 B ceiling
  and within the ≤149,000 B target**
- 4 runtime JSONs in dist/data: `holdout_replay.json`,
  `models_v2_bundle.json`, `receipts_summary.json`, `sample_flows.json`
  (confirmed present on disk under both `web/dist/data/` and
  `web/public/data/`); `WEB_W3_AUDIT: PASS`

From `docs/receipts/v2/web_w8b/w8b-nonregression-receipt.txt` (WSL Ubuntu-24.04):

- `python3 -m pytest -q tests/` — **124 passed, 6 skipped**, `exit_code=0`
- `python3 scripts/v2_gen_abi_hash.py --check` — `ABI_HASH_CHECK: PASS`
  (canonical / `og_abi_v2_hash.h` / `abi_v2.py` all
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`),
  `exit_code=0`
- Frozen-surface checks: `FROZEN_DIFF_EMPTY=true`,
  `HEAD_FROZEN_DIFF_EMPTY=true` — **frozen diff 0 lines** (the untracked
  `paper/` files listed under `FROZEN_STATUS` are pre-existing untracked
  files, not modifications to frozen tracked surfaces)

Note on the gzip figure: the build receipt's Vite reporter prints a rounded
`150.14 kB` display value; the audit script's exact byte count (148,610 B)
is the figure used above for the 153,600 / 149,000 comparisons.

QA-driven fixes reflected in the refreshed receipts: direct-vs-cascade
verdict rows and agreement in the perturbation lab; manual Pipeline-tab
selection clears inspection with salt/mode sync; Tier-2 `data-reached`
reported per view; funnel label spacing fix plus histogram legend and τ
marker; and expanded W8B test coverage (Vitest now 7 files / 98 tests).

QA round-2 fixes reflected in the refreshed receipts:

- Pipeline-tab inspection clear applies only when an inspected sample is
  active (`handleSelectTab` in `web/src/App.tsx` clears inspection on the
  Pipeline tab only `if (tab === 'pipeline' && inspectedSample)`), so manual
  feature edits survive Pipeline → Anatomy → Pipeline tab switches and
  clicking the already-active Pipeline tab when no inspection is active.
- App inspect syncs `epochSalt` / `evalMode` / `activeSlot` from the inspected
  sample in `handleInspectSample` (`web/src/App.tsx`): `activeSlot` and
  `epochSalt` (unsigned) are copied when valid, `offline_cascade` maps to
  `offline_full_cascade` and `live_kernel` maps to `kernel_live`.
- Tests cover feature-edit persistence across tab switches and the
  MLP + `0xdeadbeef` inspect integration in
  `web/tests/w8b_ai_proof_ui.test.tsx` (`W8B QA feature-edit persistence +
  App MLP inspect integration`): feature edit survives Pipeline → Anatomy →
  Pipeline with values/override count preserved and no inspection, and the
  App integration test opens Model Anatomy with the sandbox current salt
  `0xdeadbeef` / creation `0x00000000` and eval mode following the sample via
  `data-eval-mode` for both `offline_full_cascade` and `kernel_live`.

## Honesty List

### Verified

- Typecheck, Vitest (7 files / 98 tests), and production build each ran with
  `exit_code=0` (`w8b-build-test-receipt.txt`).
- Web audit ran with `exit_code=0`: 375/0 numeric checks, 0 lexical/disclosure/
  dist failures, gzip 148,610 B (≤153,600 ceiling, ≤149,000 target), 4 runtime
  JSONs (`w8b-web-audit-receipt.txt`).
- Python non-regression ran in WSL: pytest 124 passed / 6 skipped,
  ABI hash check PASS, frozen diff empty / 0 lines
  (`w8b-nonregression-receipt.txt`).
- Source inspection confirms the 90/8/2 `og-*` tokens, the 4-tab `TAB_IDS`,
  DecisionTreeSvg/Tier2FlowSvg threshold bars, activation strips, and
  unreached badges, the AiProofLab provenance/scope/disclaimer copy, the
  202/240 vs 38/240 pkt split and 4 salts in the shipped
  `holdout_replay.json`, and `flowCreationSalt` pinned at 0 in `App.tsx`.

### Unverified-or-Mock

- No live browser visual pass was performed for W8B: there is no screenshot,
  rendered-DOM visual inspection, or interactive browser session receipt.
  UI behavior evidence is limited to jsdom/Vitest DOM assertions
  (`web/tests/w8b_ai_proof_ui.test.tsx`, with `fetch` stubbed to serve the
  real shipped JSON artifacts) plus the static web audit.
- The AiProofLab `live_kernel` mode is a UI replay-mode label over frozen
  bundle/samples (single-packet TS replay); it is not a live kernel run.
  PASS/Drop outcomes for pkt1/2/3 are shown as deferred/unevaluated, not as
  live verdicts.

### Not-done-or-Blocked

- No live kernel/traffic execution for W8B: no XDP attach, no NetNS/veth/tc
  mutation, no `bpftool prog load`; kernel-side behavior is not claimed.
- No git commit or push was made as part of this summary.
