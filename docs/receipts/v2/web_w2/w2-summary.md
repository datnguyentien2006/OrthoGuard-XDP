# OrthoGuard-XDP v2 — Phase W2 web summary

This summary is strictly a restatement of
`docs/receipts/v2/web_w2/w2-build-test-receipt.txt`,
`docs/receipts/v2/web_w2/nonregression-receipt.txt`, and the sources under
`web/src/` (plus `web/package.json` and `web/vite.config.ts` where the
test environment and dependencies are described). No build, test, git,
or live-kernel command was run to produce this file. Values described
below as receipt-derived are read by the web code from the shipped JSON
artifacts named in the sources (`models_v2_bundle.json`,
`receipts_summary.json`, `sample_flows.json` under the Vite `BASE_URL` +
`data/` prefix, loaded by `web/src/hooks/useOrthoGuardData.ts`); this
summary does not recompute them. The `PASS` strings quoted from the
non-regression receipt are script-output labels, not a QA verdict; no
QA PASS for W2 is recorded in the sources read here and none is claimed.

## Scope and branch

- Branch recorded in both receipts: `web-v2`.
- Head recorded in both receipts:
  `83422edc0b0081cd1de150427f996a34402a0eb0` (short: `83422edc`).
- Toolchain recorded in `w2-build-test-receipt.txt`: `node --version` =
  `v24.21.0`, `npm --version` = `11.19.0`; Vitest `v5.1.2`; Vite
  `v8.4.6` (build output line).
- End-of-receipt working-tree state recorded in the two receipts: the
  W2 sources are not shown as committed. `w2-build-test-receipt.txt`
  records `M web/package-lock.json`, `M web/package.json`,
  `M web/src/main.tsx`, untracked `web/src/App.tsx`,
  `web/src/components/`, `web/src/hooks/`, `web/src/i18n/`,
  `web/src/index.css`, `web/src/receiptCounters.ts`,
  `web/src/vite-env.d.ts`, and ignored `web/dist/` /
  `web/node_modules/` (`!!`). The end of `nonregression-receipt.txt`
  records the same `web/src/` state plus untracked
  `docs/receipts/v2/web_w2/` and the five `paper/` drafts listed in
  the paper-hash section below. No Git commit or push is recorded in
  either receipt.

## Phase W2 six modules

The six modules are `PipelineStage`, `FeatureControls`,
`MtdSaltSandbox`, `EngineArena`, `TreeInspector`, and
`HeroHeader`/`App`. `web/src/App.tsx` owns the page-level state —
locale, selected flow + snapshot, sparse feature overrides, MTD epoch
salt and the salt it replaced, and the active Tier-2 slot — and wires
the six modules to the three frozen JSON artifacts loaded by
`useOrthoGuardData` (`models_v2_bundle.json`, `receipts_summary.json`,
`sample_flows.json`, fetched in parallel with an `AbortController`; a
retry button calls the hook's `refetch`, which re-runs those fetches).
The initial selection mirrors the DNS Tunnel quick launch
(`dns_tunneling_attack` at its last snapshot; every other scenario
starts at its first snapshot), and selecting a flow, a snapshot, or a
quick launch clears feature overrides so the snapshot is pristine.
Default state in `App.tsx`: salt `0`, previous salt `0`, active slot
`gbdt`. `main.tsx` renders `<App />` in `StrictMode`, and `App.tsx`
wraps the whole shell in the `ErrorBoundary` described below.

- **`web/src/components/PipelineStage.tsx` — live cascade pipeline.**
  Renders Ingress → Tier-0.5 → Tier-1 router → Tier-2 slot → clsact TC
  egress. Scores are computed live by `runCascade` from the W1 engine
  (`web/src/engine/ogEval.ts`) on the effective 30-feature vector
  (snapshot base + user overrides), with the active slot, epoch salt,
  flow key, snapshot `eval_stage`, and receipts passed in. It includes
  the scenario selector (all shipped flows), the snapshot stepper,
  override count/reset, the f0–f29 ingress grid with edited cells
  marked, terminal-stage/verdict/kernel-cost panels, and a per-stage
  receipt-cost table. The scenario selector cards count snapshots,
  not packets: each card renders
  `flow.id · snapshotCount(flow.snapshots.length)` (the EN copy
  formats this as "N snapshot(s)" and the VI copy as "N snapshot"
  in `PipelineStage.tsx`); a packet index (`pkt_idx`) is shown
  only separately in the snapshot-stepper line. The inactive
  Tier-2 slot is shown only as a
  labelled preview (`evalGbdtMtd` / `evalTinyMlpInt8`) that never
  influences the terminal verdict. `CLEAR_ATTACK`
  (Tier-1 leaf class 2) carries `kernelReferenceCost: null` by
  construction and is displayed as `kernel cost: null`; the code and
  its EN/VI copy state that the `tier1_clear_benign` cost is never
  reused for an attack terminal. Threshold fallbacks used only when
  the bundle is absent are `tau_05=-2965`, GBDT `558`, MLP `599`
  (labelled in code as bundle-derived when present).
- **`web/src/components/FeatureControls.tsx` — f0–f29 editor.**
  Controlled editor reporting every commit via
  `onFeatureChange(index, value)`; the parent owns the effective
  vector and stores truncated int32 overrides (`value | 0` in
  `App.tsx`). Groups: DNS cleartext (`f23`/`f24`), cross-flow fanout
  (`f26`/`f27`), timing & packet lengths (`f0`–`f17`), TC egress
  lifetime counters (`f28`/`f29`), plus a collapsible all-30 panel
  (closed by default). Slider bounds (`FEATURE_RANGES`) are stated in
  code and EN/VI copy to be a UI convenience only; number fields
  accept any int32 (clamped to the int32 range in the component) and
  feed `runCascade` verbatim — the engine itself never scales or
  clamps. Modified indices are marked and counted, with a reset
  button disabled when nothing is modified.
- **`web/src/components/MtdSaltSandbox.tsx` — MTD epoch-salt sandbox.**
  The parent owns `epochSalt`/`previousEpochSalt`; the component only
  requests changes via `onEpochSaltChange`. Rotation cycles
  `0 -> 0x3c6ef372 -> random u32 -> 0` (the random step uses
  `crypto.getRandomValues` when available), and a custom-salt field
  accepts 1–8 hex digits (invalid input is rejected with the
  `Enter 1–8 hex digits` message and `aria-invalid="true"`; see the
  jsdom interaction test). Every score is recomputed live with
  `evalGbdtMtd` for the effective features: rotating the salt
  rehashes the flow key, so the flow-sticky primary expert
  (`flowHash mod 3`), the expert order, each expert's weight
  (`24:13:13 / 50`), the weighted numerator/score, the 3 experts ×
  6 trees integer votes, and the `activeTreeIds` voting sequence
  (6 primary trees at w24, 12 other trees at w13) all re-vote. It
  also replays every `benign_http_keepalive` snapshot through
  `evalGbdtMtd` at the previous and current salts as a live
  benign-stays-PASS check against the GBDT threshold. When the MLP
  slot is active, the sandbox is labelled preview-only for the
  GBDT-MTD vote and does not change the cascade verdict.
- **`web/src/components/EngineArena.tsx` — GBDT-MTD vs TinyMLP arena.**
  Both Tier-2 engines are evaluated live on the same effective
  features (`evalGbdtMtd` at the current epoch salt / flow key;
  `evalTinyMlpInt8`, salt-independent) and compared against their
  bundle thresholds (fallbacks `558` / `599` when the bundle is
  absent), with score, margin `score − τ`, verdict, and an
  agreement/disagreement badge. The slot buttons only request a
  change via `onActiveSlotChange`. Verifier instruction counts
  (`xdp_og_v2_gbdt` vs `xdp_og_v2_mlp`), Tier-1 → Tier-2 latency
  medians/IQR from `latency_10trial` (`tier1_to_t2_gbdt_mtd`,
  `tier1_to_t2_tinymlp`), the r6 reload/swap counts, and the EoT B4
  salt-known table (`eot_salt_aware.B4`: detection/FPR/AUC at the
  calibrated 1.5% threshold for GBDT salt-known, TinyMLP, and GBDT
  salt-unaware) are all read from `receipts_summary.json` when
  loaded and shown as `—` / labelled fallback otherwise. With
  `flowKey=null` the GBDT card waits (`Waiting for the model bundle`)
  and shows no primary-expert detail, while the slot buttons and the
  0-reloads receipt figure still render (fail-closed waiting, not a
  fabricated vote). Engine errors propagate to the `App`
  `ErrorBoundary` instead of being swallowed into a silent null
  score (source comment in `EngineArena.tsx`).
- **`web/src/components/TreeInspector.tsx` — glass-box inspector.**
  Recomputes every layer live with `evalTier05`, `evalTier1`,
  `evalGbdtMtd`, and `evalTinyMlpInt8` (nothing is copied from the
  oracle except inside the parity strip): model/tree selector,
  selected root-to-leaf predicate list (integer feature, value,
  threshold, left/right direction, edited-feature marker), an
  always-visible Tier-1 path, expandable per-tree Tier-0.5 paths
  (8 trees) and per-expert GBDT-MTD paths (3 × 6 trees), and
  TinyMLP quantized-input / hidden-activation bars with the output
  score vs threshold. The 4-layer parity strip compares live JS
  scores against the snapshot C-oracle scores and is enabled only
  for the pristine snapshot at a shipped salt (`0x00000000` or
  `0x3c6ef372`); active feature overrides or a custom salt disable
  it with an explanatory EN/VI reason (a null oracle shows the
  waiting-for-data text). Its shipped-counter chips now come from
  `RECEIPT_PARITY_COUNTERS` in `web/src/receiptCounters.ts` (next
  section), formatted with en-US grouping — Python-C `0 / 200,000`,
  BPF harness `5,264 / 5,264`, JS-C `0 / 61,418`. Engine errors
  propagate to the `App` `ErrorBoundary` instead of being swallowed
  into a silent null layer (source comment in `TreeInspector.tsx`).
  Fail-closed null handling is tested at SSR level: `flowKey=null`
  disables parity with `flow key is unavailable` and neutral
  `disabled` / `—` cells (no `MATCH`), and `modifiedIndices=null`
  disables parity with `modified-feature state is unknown` and no
  predicate cell marked as edited.
- **`web/src/components/HeroHeader.tsx` + `web/src/App.tsx` — shell.**
  `HeroHeader` is the sticky title bar (brand, ABI v2 badge, section
  nav `#overview`/`#cascade`/`#scenarios`/`#receipts`/`#abi`, EN|VI
  toggle, loading/error spans) plus the hero block: title, subtitle,
  the WSL2 scope note, four receipt-derived KPI cards (next section),
  and the DNS Tunnel / CDN DNS / Fast Portscan quick-launch buttons
  (`dns_tunneling_attack`, `benign_cdn_dns`, `fast_multi_port_scan`).
  A quick-launch click also scrolls to `#cascade` and moves focus
  there (`scrollIntoView({behavior:'smooth'})` then
  `target.focus({preventScroll:true})` in `HeroHeader.tsx`).
  `App.tsx` additionally renders, below the six modules, a Receipts
  section tabulating `receipts.verifier.programs` (program name +
  verified insns), an ABI v2 section (44-byte / 88-hex-char flow
  key, feature count from the loaded bundle, deterministic int32
  scores, bundle schema, bundle thresholds τ), and a footer stating
  `Phase W3 Receipts Dashboard — next` with a link to
  `paper_v2/REPRODUCIBILITY.md` and the scope note.

### Zero-reload live inference

In the browser, salt rotation, slot swap, and feature edits are
React state changes in `App.tsx`; the modules recompute scores with
the TypeScript evaluators (`runCascade`, `evalGbdtMtd`,
`evalTinyMlpInt8`, `evalTier05`, `evalTier1`) via `useMemo`. No BPF
program load and no data refetch occur on those changes (the only
refetch path is the data-loading retry in `useOrthoGuardData`).
The `0 reloads` evidence displayed by the UI is the shipped receipt
value: `MtdSaltSandbox` sums `live_redteam.r5.reloads +
r6.reloads` from `receipts_summary.json` (source comment: shipped
value `0 + 0`), and `EngineArena` reads `live_redteam.r6` reloads and
engine-swap count the same way. The component doc comments state the
same mapping explicitly: salt rotation and the GBDT↔TinyMLP swap
mirror the live red-team r5/r6 operations with 0 program reloads.
`web/src/components/W2Modules.test.tsx` asserts this from the real
JSON at SSR level (r5+r6 reload total is `0`, salt rotation
`0 -> 0x3c6ef372` shifts the primary expert and flow hash, the
GBDT↔TinyMLP swap flips `aria-pressed` on the engine cards — each
rendered sandbox/arena shows `0 reloads`), and
`web/src/components/W2Interactions.test.tsx` asserts the same through
real jsdom clicks on the rendered `App` (rotate button, custom-salt
apply, TinyMLP slot button). This is a browser-side replay against
shipped receipts, not a fresh kernel run (see Honesty Lists).

### EN/VI

English is the default locale (`DEFAULT_LOCALE = 'en'`,
`SUPPORTED_LOCALES = ['en', 'vi']` in `web/src/i18n/copy.ts`). Every
W2 component carries its own `Record<Locale, …>` EN/VI copy;
`App.tsx` has EN/VI `APP_COPY` for the receipts/ABI/footer sections
and EN/VI `ERROR_BOUNDARY_COPY` for the render-error fallback;
shared nav/hero/KPI/quick-launch/data/tier/verdict/tooltip strings
live in `copy.ts` (`en` / `vi` dictionaries, `getCopy` falls back to
EN). `HeroHeader` exposes the EN|VI toggle (`aria-pressed`). Two
tested language behaviours are recorded in the receipt: the SSR
test `EN/VI copy switches` renders HeroHeader, TreeInspector, and
PipelineStage in both locales against the real JSON (including the
VI reloads unit `lần reload`), and the jsdom test `EN/VI toggle
changes visible copy and document.documentElement.lang` clicks the
rendered toggle and asserts the visible copy swaps
(`Cascade pipeline`/`Quick launch` ↔ `Pipeline cascade`/`Khởi chạy
nhanh`, EN-only strings absent after switching to VI) together with
`document.documentElement.lang` moving `en -> vi -> en`. The
`document.documentElement.lang = lang` assignment is the effect in
`App.tsx` (`useEffect` on `lang`).

## Parity counters: `receiptCounters.ts` provenance

The three shipped parity totals are now defined once, in
`web/src/receiptCounters.ts`, and imported by `HeroHeader.tsx`
(`PYTHON_C_PARITY_COUNTER`, `BPF_HARNESS_PARITY_COUNTER`,
`JS_C_PARITY_COUNTER`) and by `TreeInspector.tsx`
(`RECEIPT_PARITY_COUNTERS`, rendered in display order Python-C,
BPF harness, JS-C). The module header states the provenance rule
explicitly: every counter is sourced from its own receipt on disk,
**not** from `web/public/data/receipts_summary.json`; that summary
JSON supplies only the latency medians and program-reload counts
and does not contain these parity totals. Each counter carries its
`sourceReceipts` paths and a `provenance` string with receipt line
references:

- **Python-C `0 / 200,000`** — `docs/receipts/v2/phase2-c-parity-receipt.txt:30-31`
  (`TOTAL comparisons=200000 mismatches=0; C_PARITY: PASS`,
  10 exported models × 20,000 rows).
- **BPF harness `5,264 / 5,264`** —
  `docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt:295-296`
  (`5264 checks, 0 failures`; `HARNESS: PASS`).
- **JS-C `0 / 61,418`** — `docs/receipts/v2/web_w1/js-parity-build-receipt.txt:33,36`
  (`PARITY_SUMMARY comparisons=61000 mismatches=0` plus
  `SAMPLE_FLOW_PARITY comparisons=418 mismatches=0`; total 61,418
  comparisons, 0 mismatches, as also recorded in
  `docs/receipts/v2/web_w1/w1-summary.md:78-79`).

Display rule in the sources: values are gated on the receipts JSON
having loaded — `HeroHeader` shows `—` for all three counters until
`receipts` is present, and `TreeInspector` labels its counters
section with whether the receipts summary is loaded (`copy.ts` and
`TreeInspector.tsx` EN/VI strings state the same provenance and
gating). Gating does not change where the numbers come from.

## Receipt-derived KPIs and scope note

`HeroHeader` renders four KPI cards: Tier-1 → Tier-2 GBDT median
and the TinyMLP ÷ GBDT median ratio from `receipts_summary.json`
`latency_10trial.stats` (`tier1_to_t2_gbdt_mtd.median` and
`tier1_to_t2_tinymlp.median` ÷ GBDT-MTD median, formatted to two
decimals in the browser); the three parity counters from
`receiptCounters.ts` (previous section), shown only once receipts
have loaded; and program reloads from `live_redteam` r5 + r6
`reloads` summed (rotation + engine swap). Latency and reload KPIs
show an em dash until `receipts_summary.json` loads (no hardcoded
metric fallback in `HeroHeader`). The receipt-fallback source
comments are corrected to state this directly: `PipelineStage.tsx`
says kernel costs "render as — until `receipts_summary.json` loads
(no shipped median fallback)", `EngineArena.tsx` says verifier,
latency and EoT values "render as — until `receipts_summary.json`
loads (no hardcoded fallback)", and `HeroHeader.tsx` says latency
medians and reloads "show an em dash until that JSON is loaded (no
hardcoded metric fallback)" (its parity counters likewise until
receipts have loaded). Other receipt-derived displays:
`PipelineStage` per-stage medians, IQRs, and verifier instruction
counts by program name; `EngineArena` verifier/latency/EoT-B4/r6
values; the `App.tsx` verifier-program table; and the
`TreeInspector` parity strip/counters. Fallback threshold constants
in the components (`-2965`, `558`, `599`) are used only when the
model bundle is absent.

Scope note, verbatim from `web/src/i18n/copy.ts`
(`WSL2_SCOPE_NOTE_EN`, and its VI counterpart): `WSL2 Generic XDP +
TC (Linux 6.18.58.1) — not native NIC / no Mpps claim` (VI:
`WSL2 Generic XDP + TC (Linux 6.18.58.1) — không phải native NIC /
không tuyên bố Mpps`). It is shown in the hero block, the `App.tsx`
footer, the `PipelineStage` per-stage table footer, and
`EngineArena`. No native-NIC, line-rate, or Mpps claim is made in
the sources read for this summary.

## JSON shape validators and ErrorBoundary (fail-closed)

**JSON validators** live in `web/src/hooks/useOrthoGuardData.ts`.
After the three fetches resolve, the hook runs
`validateModelsV2Bundle`, `validateReceiptsSummary`, and
`validateSampleFlowsBundle` before calling `setData`; a malformed
payload throws `Invalid <file> (<url>): <detail>`, the `catch` sets
`data` to `null` and surfaces the message in the hook's `error`
state (rendered as the retry panel in `App.tsx`) instead of letting
the payload flow into the engines. Coverage in the sources:

- Models bundle: `schema` string; exactly 30 `features` each with
  finite `index` and string `name`/`key`; finite `thresholds`
  (`tau_05`, `tau_2_gbdt`, `tau_2_mlp`); every tree (Tier-0.5,
  Tier-1, each GBDT expert) has a finite `root` and nodes whose
  `feature`/`threshold`/`left`/`right`/`leaf_score` are all finite
  numbers; Tier-1 `leaf_class` finite array; GBDT `weights` length
  equal to the expert count, non-zero `divisor`, finite
  `n_experts`/`n_trees_per_expert`; TinyMLP `n_in` exactly 30,
  `mean_q4`/`inv_std_q8` finite arrays of length 30, and each layer
  checked for positive-integer `in_dim`/`out_dim`, finite `shift`,
  `weights` of shape `out_dim × in_dim` (all finite), and finite
  `bias` of length `out_dim`.
- Receipts summary: `verifier.programs` entries with string `name`
  and finite `verified_insns`/`index`; non-empty
  `latency_10trial.stats` with finite `median`/`iqr` per entry; and
  string `scope.latency.honesty`.
- Sample flows: `schema` and `oracle.sha256` strings; non-empty
  `salts`; each flow has string `id`, a `flow_key_hex` of exactly
  88 lowercase hex chars, a `flow_key` record, and snapshots with
  exactly 30 finite features plus an oracle whose inner fields are
  enum- and finite-checked (`tier05` verdict `DROP|PASS_TO_NEXT`;
  Tier-1 `leaf_class_name`
  `ESCALATE|CLEAR_BENIGN|CLEAR_ATTACK`; TinyMLP verdict
  `DROP|PASS` with optional finite `quantized_input` /
  `hidden_activations`; per-salt `gbdt_mtd_by_salt` entries with
  finite score/numerator/hash/primary-expert and verdict
  `DROP|PASS`; per-salt `cascade_by_salt` `gbdt`/`mlp` entries with
  verdict `XDP_DROP|XDP_PASS` and terminal stage
  `tier05|tier1|tier2_gbdt|tier2_mlp`).

Four of the ten SSR/module tests exercise these validators against
the real artifacts and against mutated payloads: shape acceptance /
rejection, malformed tree-node and MLP fields, malformed oracle
inner fields and `flow_key_hex` forms, and the null-input
fail-closed renders (see the Vitest section).

**ErrorBoundary** is a class component in `web/src/App.tsx` that
wraps the entire shell (`<ErrorBoundary lang={lang}>` around the
page div in `App`). `getDerivedStateFromError` stores the error and
`componentDidCatch` logs it with the component stack; the fallback
renders `role="alert"` with the localized title/body
(`ERROR_BOUNDARY_COPY`, EN `Something went wrong` / VI `Đã xảy ra
lỗi`), the error message under an `Error details` / `Chi tiết lỗi`
label, and a `Reload page` / `Tải lại trang` button calling
`window.location.reload()`. The component doc comment states the
fail-closed intent: engine/evaluator errors propagate here
(components no longer swallow them) and the fallback says so
honestly in the active locale instead of showing stale or
fabricated scores. The jsdom test renders a component that throws
`simulated engine failure` inside `<ErrorBoundary lang="vi">` and
asserts the alert contains `Đã xảy ra lỗi` and the error message.

## Focus, contrast, and language fixes (source state)

Described here as current source state only; no accessibility audit
tool, browser session, or WCAG measurement is recorded in the two
W2 receipts, and none is claimed.

- **Focus:** `web/src/index.css` sets a global `:focus-visible`
  outline (`2px solid var(--color-ok)`, `outline-offset: 2px`) in
  the base layer. `HeroHeader` KPI cards are focusable
  (`tabIndex={0}`) with `outline-none` replaced by
  `focus-visible:ring-2 focus-visible:ring-emerald-400/60`;
  tooltip/scope panels across the components likewise use
  `tabIndex={0}` with a `title`. Quick-launch moves focus to the
  cascade section after scrolling to it (see shell bullet above).
  The jsdom test stubs the unimplemented
  `Element.prototype.scrollIntoView` in `beforeAll` (comment in
  `W2Interactions.test.tsx`) so the quick-launch focus/scroll path
  can run under jsdom.
- **Contrast-related classes:** on the `#0B0F19` canvas /
  `#111827` panels, headings use `text-slate-300`, secondary and
  hint text `text-slate-400`, values `text-slate-200`/`text-slate-100`,
  and active/hover states `text-emerald-300` (e.g. `HeroHeader.tsx`,
  `App.tsx` receipts/ABI sections). These are recorded as the
  classes present in the sources, not as a measured contrast pass.
- **VI / language attribute:** `App.tsx` keeps
  `document.documentElement.lang` in sync with the selected locale
  (effect on `lang`), the EN|VI toggle is exercised in jsdom
  (copy swap + `lang` assertion, EN/VI section above), the
  ErrorBoundary fallback is localized including its VI form, and
  the null-input SSR test asserts VI arena labelling
  (`aria-label="Đối đầu trực tiếp …`, `lần reload`, and no EN
  `reloads` unit) in `W2Modules.test.tsx`.
- **Fail-closed:** malformed JSON throws in the validators before
  any `setData` (above); `TreeInspector` parity disables with
  neutral cells for unknown flow key / unknown override state and
  for overrides or custom salt; `EngineArena` with `flowKey=null`
  waits without inventing a vote; evaluator errors propagate to
  the `ErrorBoundary` rather than rendering a silent stale score.

## Build, typecheck, and fixture isolation (from `w2-build-test-receipt.txt`)

- `npm run typecheck` (in `web/`): `rc=0` (`tsc --noEmit`, no errors
  printed).
- `npm run build` (in `web/`): `rc=0` (`tsc --noEmit && vite build`),
  Vite `v8.4.6`, 2252 modules transformed, built in 344ms. Exact
  Vite output sizes: `dist/index.html` 0.42 kB (gzip 0.27 kB),
  `dist/assets/index-Do2iiQYK.css` 35.85 kB (gzip 7.01 kB),
  `dist/assets/index-P7josgBs.js` 376.23 kB (gzip 107.99 kB).
- Post-build `web/dist` inventory recorded in the receipt (SHA-256,
  bytes; `total_bytes=810100`):

  | SHA-256 | Bytes | Path |
  | --- | ---: | --- |
  | `5ec7bdc4055efdc6d7aee4f294922ed00c26228d4fe70003e8a0a59cb4686e05` | 376233 | `dist/assets/index-P7josgBs.js` |
  | `f8ab8fa3f50768622e0eeb0b54887fabeabfcfaa88e3189fc2f42fddd75375f9` | 35855 | `dist/assets/index-Do2iiQYK.css` |
  | `7271e5af412e55c59b9ceb22f34241ab0020975ce51c7c38ff0530972c89ccbd` | 268715 | `dist/data/models_v2_bundle.json` |
  | `1182010319f02244a86bdb0a061ebb1a015ac67b41c9ee1aee5b1494c15032c3` | 93626 | `dist/data/receipts_summary.json` |
  | `dc29dfad3277d363c18d796b3adca132d40ecf3ae151decfc82a2181124f4377` | 35242 | `dist/data/sample_flows.json` |
  | `89c36a837777e373ea68edd0954a8e9218f7358250ad42711b8c7e7f119e1f0b` | 429 | `dist/index.html` |

- Fixture isolation check recorded for
  `web/tests/fixtures/parity_vectors_500.json` against the built JS:
  `parity_vectors_500 present_in_dist_js=False`,
  `threshold_exact present_in_dist_js=False`,
  `cascade_gbdt_verdict_counts present_in_dist_js=False`,
  `"coverage" present_in_dist_js=False`, and
  `dist_data_files=models_v2_bundle.json,receipts_summary.json,sample_flows.json`
  — i.e. the 500-vector parity fixture is not bundled into the
  production JS; only the three data JSONs ship in `dist/data/`.
- Ignore checks recorded: `check-ignore web/dist` `rc=0`
  (`web/.gitignore:2:dist/`), `check-ignore web/node_modules`
  `rc=0` (`web/.gitignore:1:node_modules/`).

## Vitest: 28 passed in 3 files (from `w2-build-test-receipt.txt`)

`npm test -- --reporter=verbose` (in `web/`, Vitest `v5.1.2`):
`Test Files 3 passed (3)`, `Tests 28 passed (28)`, `rc=0`, duration
3.14s. Parity stdout lines recorded verbatim:

- `PARITY_SUMMARY: vectors=500 salts=4 comparisons=61000 mismatches=0`
- `SAMPLE_FLOW_PARITY: snapshots=11 salt_runs=22 comparisons=418 mismatches=0`

Total: 61,000 + 418 = 61,418 comparisons, 0 mismatches.

Test dependencies for the jsdom file are recorded in
`web/package.json` devDependencies: `jsdom` `^31.3.0` and
`@testing-library/react` `^16.3.3` (both show as modified
`web/package.json` / `web/package-lock.json` in the receipt git
status). `web/vite.config.ts` keeps the default Vitest environment
`node` with include `src/**/*.{test,spec}.{ts,tsx}`;
`W2Interactions.test.tsx` opts into jsdom per-file with
`// @vitest-environment jsdom` and imports
`render`/`fireEvent`/`screen`/`waitFor`/`within`/`cleanup` from
`@testing-library/react`, rendering the real `App` with the real
shipped JSON imported from `web/public/data/`.

- 10 W1 engine tests (`src/engine/ogEval.test.ts`): parity 500
  vectors × 4 salts; sample flows vs oracle; glass-box traces +
  kernel reference-cost mapping from receipts JSON; threshold
  boundary semantics (strict `>`); hash/selection; strict flow-key
  validation; 30-feature length validation; C fail-safe tree walk
  (feature>=32 / out-of-bounds child / cycle → Tier-1 ESCALATE
  sentinel); active-slot normalization (bogus slot → GBDT-MTD);
  bundle `gbdt_mtd` field mirror.
- 10 W2 module tests (`src/components/W2Modules.test.tsx`,
  `react-dom/server` + real shipped JSON): the original six — all
  six modules render with the DNS Tunnel last snapshot and App
  shows its loading state under SSR; DNS Tunnel quick-launch lands
  on the last snapshot and drops (`tier2_gbdt` / `XDP_DROP`) while
  CDN DNS passes (`XDP_PASS`); salt rotation `0 -> 0x3c6ef372`
  shifts the primary expert with 0 reloads; GBDT <-> TinyMLP slot
  swap flips the active engine with 0 reloads; TreeInspector
  parity strip enabled only for the pristine shipped-salt snapshot
  with counters verbatim (`0 / 200,000`, `5,264 / 5,264`,
  `0 / 61,418`); EN/VI copy switches — plus four additions: JSON
  shape validators accept the real artifacts and reject malformed
  payloads; model validators reject malformed tree-node and MLP
  fields; sample-flows validator rejects malformed oracle inner
  fields and `flow_key_hex`; TreeInspector `flowKey=null` /
  `modifiedIndices=null` and EngineArena `flowKey=null` SSR-disable
  parity and GBDT detail (fail-closed, see above).
- 8 jsdom interaction tests (`src/components/W2Interactions.test.tsx`,
  real `App` + real JSON under jsdom): initial render lands on the
  DNS Tunnel last snapshot with `XDP_DROP`; quick-launch CDN DNS →
  `XDP_PASS`, Fast Portscan → `XDP_PASS` (honest shipped oracle —
  that flow's only snapshot passes under the GBDT slot at salt 0),
  DNS Tunnel → `XDP_DROP`; Rotate Epoch Salt `0 -> 0x3c6ef372`
  (primary expert shifts, 0 reloads) → random u32, plus custom
  valid hex (`0xdeadbeef` applies) and invalid hex (rejected,
  `aria-invalid`, current salt unchanged); TinyMLP slot click
  activates the MLP engine, pipeline terminates at `tier2_mlp`
  with `XDP_PASS`, 0 reloads; feature edit (`dns f23 value`)
  increments the override/modified counts (`1 modified` /
  `1 override`) and Reset clears them and becomes disabled;
  EN/VI toggle changes visible copy and
  `document.documentElement.lang`; MTD sandbox keep-alive rows are
  present for every `benign_http_keepalive` snapshot with the
  oracle verdict per row; ErrorBoundary shows the honest localized
  (VI) fallback on a simulated render error.

## Non-regression (from `nonregression-receipt.txt`)

- pytest: `python3 -m pytest tests/v2/test_web_w1_export.py
  tests/v2/test_phase7_readme.py tests/v2/test_phase5b_paper.py
  tests/v2/test_phase5_figures.py -v` — `rc=0`, platform linux,
  Python 3.12.3 / pytest-9.2.0, collected 76 items, `76 passed in
  26.62s` (15 in `test_web_w1_export.py`, 20 in
  `test_phase7_readme.py`, 26 in `test_phase5b_paper.py`, 15 in
  `test_phase5_figures.py`, counted from the recorded PASSED lines).
- ABI hash check: `python3 scripts/v2_gen_abi_hash.py --check` —
  `rc=0`, canonical SHA-256
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`
  matching `og_abi_v2_hash.h` and `abi_v2.py`; recorded script
  output `ABI_HASH_CHECK: PASS`.
- ABI v2 check: `python3 control_plane/v2/abi_v2.py --check` —
  `rc=0`, same canonical hash for `ABI_SHA256` and the header hash,
  `FEATURE_NAMES = 30 OK`; recorded script output
  `ABI_V2_CHECK: PASS`.
- README audit: `python3 scripts/v2_phase7_audit_readme.py` —
  `rc=0`, `readme_bytes: 39888`, `cr_bytes: 0`, relative links 18
  (unique 13), relative images 7, broken links 0, lexical
  violations 0, `number checks: 99 passed, 0 failed` (99/99),
  legacy tokens present 8/8, failures 0; recorded script output
  `PHASE7_README_AUDIT: PASS`.
- TeX audit: `python3 scripts/v2_phase5b_audit_tex.py --tex
  paper_v2/main.tex --bib paper_v2/references.bib` — `rc=0`, labels
  64 (unique 64), refs 75 (unique 44), cite keys 56 (unique 32),
  bib entries 32, includegraphics 6, missing figures 0, required
  receipts readable 6/6, lexical violations 0, `log_checks:
  skipped`, `numeric token checks: 93 passed, 0 failed` (93/93),
  failures 0; recorded script output `PHASE5B_TEX_AUDIT: PASS`.
  The recorded tokens include the latency medians the web KPI cards
  derive from (e.g. `tier1_to_t2_gbdt_mtd` median 202.5 and
  `tier1_to_t2_tinymlp` median 1206.0 matched in the TeX), the
  rescore thresholds (`-2965`, `558`, `599`), and the parity
  literals `200,000` / `0 mismatches`.
- Cross-layer audit: `python3 scripts/cross_layer_audit.py` —
  `rc=0`, all ten named checks recorded `[PASS]`
  (physics_offload_hygiene, single_host_teardown,
  seed_split_hygiene, feature_disjoint_mtd_parity,
  pcap_full_denominator, no_hardcoded_port_oracle,
  circuit_breaker_live, manuscript_receipt_consistency,
  figure_provenance, workspace_cleanliness), recorded script output
  `OVERALL: PASS (10/10 checks passed)` (10/10). The receipt then
  records restoring the phase7f audit side effect
  (`M docs/receipts/phase7f-cross-layer-audit.json`,
  `M docs/receipts/phase7f-cross-layer-audit.txt`).
- Frozen-surface diff: `git diff --name-only main -- common/
  data_plane/ tools/ control_plane/ README.md paper/ paper_v2/
  scripts/cross_layer_audit.py docs/receipts/phase7*
  docs/receipts/v2/phase*` — `rc=0`, recorded
  `frozen_surfaces_diff=EMPTY`.
- W1 contract integrity vs the W1 commit `83422edc` (receipt
  heading): `rc=0`, recorded `w1_contracts_diff=EMPTY` — the W1
  engine/data contracts are unchanged.
- Paper draft SHA-256 values recorded as untouched (5 untracked
  drafts):
  - `c28471e9b6b344fdc636fa5ab832adc92eff79d1410052faf9e3d778f57aa997`
    `paper/OrthoGuard_XDP (en).pdf`
  - `91ab288d6cadd085ec7f7d5c6e826a54f57fc2db64e5506eaaccf292ba89bd19`
    `paper/orthoguard_xdp (en).md`
  - `514b2f5cedcf92e4b88bfb7d426bf9f769c59c820ac2b0ad6032b053613ea39c`
    `paper/orthoguard_xdp (en).tex`
  - `b1444a00e6db74ca8069d22cf06f75ad72376ceaf815e7202aae322ba7f887b6`
    `paper/orthoguard_xdp (vi).md`
  - `88b29bd2b77d49fba5a68e7fbdad0154b9b8f9e1bfea8c74bbc6f27d6be17154`
    `paper/orthoguard_xdp (vi).tex`

The `PASS` strings quoted above are script-output labels recorded
in `nonregression-receipt.txt`; they are not a QA verdict for W2.

## Honesty Lists

### Verified

- Branch `web-v2` and head
  `83422edc0b0081cd1de150427f996a34402a0eb0` in both receipts;
  `node --version` `v24.21.0` / `npm --version` `11.19.0`;
  typecheck `rc=0`; Vitest 28 passed in 3 files (10 W1 engine +
  10 W2 SSR/module + 8 jsdom interactions) with
  61,000 + 418 = 61,418 comparisons and 0 mismatches, duration
  3.14s; build `rc=0` (2252 modules transformed, built in 344ms)
  with JS `index-P7josgBs.js` 376.23 kB (gzip 107.99 kB), CSS
  `index-Do2iiQYK.css` 35.85 kB (gzip 7.01 kB), the exact SHA-256
  hashes, and `total_bytes=810100` inventoried above; the
  `parity_vectors_500` isolation check (all four probes
  `present_in_dist_js=False`, only the three data JSONs in
  `dist/data/`) — exactly as recorded in
  `docs/receipts/v2/web_w2/w2-build-test-receipt.txt`.
- The six W2 modules exist under `web/src/` as described above
  (`App.tsx`, `components/PipelineStage.tsx`,
  `components/FeatureControls.tsx`, `components/MtdSaltSandbox.tsx`,
  `components/EngineArena.tsx`, `components/TreeInspector.tsx`,
  `components/HeroHeader.tsx`, plus `hooks/useOrthoGuardData.ts`,
  `i18n/copy.ts`, `main.tsx`, `index.css`, `receiptCounters.ts`,
  `vite-env.d.ts`), wired in `App.tsx` to the three frozen JSON
  artifacts; live inference is the TypeScript evaluators
  recomputing on React state changes (features, epoch salt, active
  slot), EN/VI copy is present in every component with English as
  default, KPIs render from `receipts_summary.json` fields (em dash
  until loaded), and the WSL2 scope note is shown verbatim in EN
  and VI.
- Parity counters are defined once in
  `web/src/receiptCounters.ts` with per-counter `sourceReceipts`
  and line-referenced `provenance` (Python-C phase2 receipt, BPF
  harness phase4c receipt, JS-C W1 receipts), explicitly not from
  `receipts_summary.json`; `HeroHeader` and `TreeInspector` import
  them and gate display on receipts having loaded.
- JSON validators (`validateModelsV2Bundle`,
  `validateReceiptsSummary`, `validateSampleFlowsBundle`) run in
  `useOrthoGuardData` before `setData` and throw descriptive
  `Invalid <file> …` errors on malformed payloads; four SSR tests
  cover acceptance, malformed tree/MLP/oracle fields, malformed
  `flow_key_hex`, and null-input fail-closed renders. The
  `ErrorBoundary` in `App.tsx` wraps the shell, renders the
  localized EN/VI `role="alert"` fallback with error details and a
  reload button, and is exercised by the jsdom VI test with a
  simulated throwing component.
- Focus/contrast/language source state as described above: global
  `:focus-visible` outline in `index.css`, focusable KPI cards with
  `focus-visible:ring-2`, quick-launch scroll+focus to `#cascade`,
  slate-300/400/200 text classes on the dark canvas/panels (plain
  source classes, no measured contrast claim),
  `document.documentElement.lang` sync asserted in jsdom, and
  fail-closed parity/engine-error handling in `TreeInspector`,
  `EngineArena`, and the validators.
- jsdom interaction dependencies are recorded in `web/package.json`
  (`jsdom ^31.3.0`, `@testing-library/react ^16.3.3`); the default
  Vitest environment stays `node` in `web/vite.config.ts` and the
  interaction file opts into jsdom per-file.
- pytest 76 passed in 26.62s; both ABI checks at canonical hash
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`;
  README audit 99/99; TeX audit 93/93 (`log_checks: skipped`);
  cross-layer audit 10/10; `frozen_surfaces_diff=EMPTY` and
  `w1_contracts_diff=EMPTY` (both `rc=0`); the five paper-draft
  SHA-256 hashes above — exactly as recorded in
  `docs/receipts/v2/web_w2/nonregression-receipt.txt`.

### Unverified-or-Mock

- No live kernel, XDP/veth, NetNS, `bpftool prog load`, or
  hardware run is recorded in the two W2 receipts. The
  `0 reloads` figures are the shipped `live_redteam` r5/r6 values
  carried in `receipts_summary.json` and displayed/asserted by the
  web code and its SSR/jsdom tests; they are not a fresh kernel
  observation in W2. Likewise all latency medians, verifier
  instruction counts, EoT B4 rates, and slot-swap counts shown in
  the UI are read from that shipped JSON; the W2 receipts record
  no fresh bench or verifier run, only the TeX/README/audit token
  matches listed above.
- JS parity is against the recorded C-oracle fixture values in the
  shipped JSON (500 vectors × 4 salts; 11 sample-flow snapshots ×
  2 salts); sample flows are recorded fixture snapshots, not live
  traffic captured during W2.
- The W2 SSR tests render with `react-dom/server` against the real
  shipped JSON (effects do not run under SSR, so `<App />` without
  preloaded data shows its loading state). The jsdom tests render
  the real `App` with the real JSON and drive real DOM events
  (clicks, input changes) through `@testing-library/react`, but
  jsdom is an emulated DOM — `scrollIntoView` is stubbed in the
  test file — so these are automated interaction tests against the
  shipped JSON, not a manual browser session; no browser session,
  deployment, or hosting step is recorded in the receipts.
- No accessibility audit (automated or manual), screen-reader run,
  or measured contrast ratio is recorded in the two receipts; the
  focus/contrast/VI items above describe classes, attributes, and
  behaviours present in the sources and asserted in the recorded
  tests, not a WCAG verdict.
- The `dist/` inventory is evidenced only by the post-build receipt
  snapshot above (`web/dist/` is gitignored); this summary did not
  rebuild the web app or re-inspect the built artifacts.
- `TreeInspector` parity counters are the `receiptCounters.ts`
  values gated at render time; the parity strip itself is enabled
  only for the pristine shipped-salt case described above, and
  disables (neutral `disabled` / `—` cells, no `MATCH`) for custom
  salt, active overrides, `flowKey=null`, or `modifiedIndices=null`.
- Threshold/feature-name fallbacks in the components (e.g. `558` /
  `599` / `-2965`, fallback feature names/units in
  `FeatureControls`) apply only when the bundle is absent and are
  labelled as such in code; with the shipped JSON loaded, values
  come from the bundle/receipts.

### Not-done-or-Blocked

- No Git commit or push is recorded in the two W2 receipts; the
  end-of-receipt status lists the W2 `web/src/` files (including
  `web/src/receiptCounters.ts`), `web/package.json` /
  `web/package-lock.json` as modified, and
  `docs/receipts/v2/web_w2/` as untracked/modified and the five
  paper drafts as untracked. Commits remain with the primary agent.
- No `og-qa-code` / `og-qa-audit` verdict for W2 is contained in
  the sources read for this summary; no QA PASS is claimed here.
  The `PASS` tokens quoted above are the recorded output labels of
  the ABI/README/TeX/cross-layer audit scripts in
  `nonregression-receipt.txt`, not a QA verdict.
- No live NetNS/XDP attach, verifier-imposed load, real-browser /
  manual UI session, accessibility audit, deployment, or hosting
  step is recorded; none is claimed here.
- Phase W3 (Receipts Dashboard) is not done: `App.tsx` footer copy
  in both locales presents it as next (`Phase W3 Receipts
  Dashboard — next`).
- No build, test, or git command was run to produce this summary;
  it restates the two receipts and the `web/src/` sources only.
