# OrthoGuard-XDP v2 — Phase W1 web summary

This summary is strictly a restatement of the three W1 receipts in
`docs/receipts/v2/web_w1/` (`export-receipt.txt`,
`js-parity-build-receipt.txt`, `nonregression-receipt.txt`), the exported
JSON in `web/public/data/*.json`, the fixture
`web/tests/fixtures/parity_vectors_500.json`, and the agent definitions in
`.opencode/agents/og-*.md`. No build, test, git, or live-kernel command was
run to produce this file.

## Scope and branch

- Branch recorded in the export and non-regression receipts: `web-v2`.
- Head recorded in both receipts:
  `c089ee46c565bc63e233fec0e29951badfd9c64e`.
- Tree recorded in `export-receipt.txt`:
  `d0931cbcfc44aaa6f0e009c34491a8ce9f77b0ff`.
- Export command recorded in `export-receipt.txt`:
  `python3 scripts/v2_export_web_bundle.py`, `rc=0`, second run
  `second_run_rc=0 byte_identical=True`.
- End-of-receipt `git status -s` in `nonregression-receipt.txt` lists as
  untracked (`??`): `docs/receipts/v2/web_w1/`, the five `paper/` drafts
  named in the frozen-draft hash list below,
  `scripts/v2_export_web_bundle.py`, `tests/v2/test_web_w1_export.py`, and
  `web/`.
- Agent definitions read for this summary: `.opencode/agents/og-qa-audit.md`,
  `.opencode/agents/og-qa-code.md`, `.opencode/agents/og-work-impl-a.md`,
  `.opencode/agents/og-work-impl-b.md`, and
  `.opencode/agents/og-work-research.md`. Per those files, Track A owns
  `data_plane/` C/eBPF work, Track B owns `control_plane/`, `attack_engine/`,
  `testbed/`, `experiments/`, `docs/`, and `paper/`; writers work on
  strictly disjoint assigned file lists; the primary agent owns sequential
  builds, verifier checks, NetNS/XDP execution, QA dispatch, and Git
  commits; the QA agents are read-only.

## Exported bundle inventory (exact, from `export-receipt.txt`)

| SHA-256 | Bytes | Top-level keys | Path |
| --- | ---: | ---: | --- |
| `7271e5af412e55c59b9ceb22f34241ab0020975ce51c7c38ff0530972c89ccbd` | 268715 | 12 | `web/public/data/models_v2_bundle.json` |
| `1182010319f02244a86bdb0a061ebb1a015ac67b41c9ee1aee5b1494c15032c3` | 93626 | 12 | `web/public/data/receipts_summary.json` |
| `dc29dfad3277d363c18d796b3adca132d40ecf3ae151decfc82a2181124f4377` | 35242 | 4 | `web/public/data/sample_flows.json` |
| `0104f111a969811145a255fc9ca02e6f955e2b242c6f359c347c5a955693fe73` | 2410959 | 6 | `web/tests/fixtures/parity_vectors_500.json` |

Source header hashes recorded in `export-receipt.txt`:

- `3d45a4f7d3ef04a82588d5092947b4abb5673e701c1ffa1a983ee68d75be8fa2`
  `common/og_models_v2_exported.h`
- `b36d4d4d2ec20463be0c47beaf88382bba402cd94579cd6c9847ace90a0a8d2c`
  `common/og_abi_v2.h`
- `a9649ba60e996bd71ea931013f8c576f463338411e2d6ab00f6acd816450d5cc`
  `common/og_abi_v2_hash.h`
- `0f4161cff46443a09f7d7b0856fcbcffdfe37d4481866de72855c91696edcf60`
  `common/og_features_v2.h`

In `web/public/data/models_v2_bundle.json` (schema
`orthoguard-v2-web-models/1`), the `source` block records the same four
header SHA-256 values, `abi_sha256`
`47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`, and the
`thresholds` block records `tau_05=-2965`, `tau_2_gbdt=558`,
`tau_2_mlp=599`.

## JS-vs-C parity and web build (from `js-parity-build-receipt.txt`)

- Toolchain recorded: `node --version` = `v24.21.0`, `npm --version` =
  `11.19.0`.
- `npm install` (in `web/`): `rc=0`, "up to date, audited 65 packages in 2s",
  "found 0 vulnerabilities".
- `npm run typecheck` (in `web/`): `rc=0` (`tsc --noEmit`, no errors
  printed).
- `npm test -- --reporter=verbose` (in `web/`, vitest `v5.1.2`):
  `Test Files 1 passed (1)`, `Tests 10 passed (10)`, `rc=0`, duration
  `360ms`, with the exact stdout lines:
  - `PARITY_SUMMARY: vectors=500 salts=4 comparisons=61000 mismatches=0`
    (500 vectors x 4 salts; Tier-0.5/Tier-1/TinyMLP/GBDT-MTD/cascade).
  - `SAMPLE_FLOW_PARITY: snapshots=11 salt_runs=22 comparisons=418 mismatches=0`
    (6 flows x snapshots x 2 salts vs oracle).
  - Total JS-vs-C comparisons recorded: 61,000 + 418 = 61,418 comparisons,
    0 mismatches.
  - The 10 passed tests are the 5 original tests (parity 500 vectors,
    sample flows, glass-box traces + kernel reference-cost mapping,
    threshold boundary semantics, hash/selection) plus 5 new regression
    tests recorded verbatim in the receipt:
    - `strict flow-key validation: malformed hex and wrong byte lengths throw`
    - `feature-vector length: public entry points throw unless exactly 30 features`
    - `C fail-safe tree walk: feature>=32, out-of-bounds child, and cycle map Tier-1 to ESCALATE sentinel`
    - `active slot normalization: bogus runtime slot defaults to GBDT-MTD`
    - `bundle gbdt_mtd field mirror: frozen constants present, mismatch throws`
- `npm run build` (in `web/`, vite `v8.4.6`): `rc=0`, "14 modules
  transformed", "built in 107ms", exact output sizes:
  - `dist/index.html` — `0.34 kB`, gzip `0.24 kB`.
  - `dist/assets/index-CJRWBpnJ.js` — `218.30 kB`, gzip `68.35 kB`.
- Post-build hygiene recorded: `web/dist removed: true`;
  `git status web` shows `?? web/` and ignored `web/node_modules/`.
- QA findings fixed (regression coverage recorded in the current
  receipts; no QA PASS verdict is recorded in the three receipts, see
  Honesty Lists):
  - strict flow-key validation (malformed hex and wrong byte lengths
    throw) and strict 30-feature validation (public entry points throw
    unless exactly 30 features) — the two new Vitest tests above.
  - C fail-safe tree walk sentinel: `feature>=32`, out-of-bounds child,
    and cycle map Tier-1 to the ESCALATE sentinel — new Vitest test
    above.
  - activeSlot default: bogus runtime slot defaults to GBDT-MTD
    (`active slot normalization` Vitest test above).
  - GBDT-MTD bundle field mirror: frozen constants present, mismatch
    throws (`bundle gbdt_mtd field mirror` Vitest test above).
  - Tier-1 `CLEAR_ATTACK` cost null — covered by the recorded
    `glass-box traces + kernel reference-cost mapping from receipts JSON`
    test; the receipt does not spell the `CLEAR_ATTACK` cost-null case
    verbatim and records no separate QA verdict for it.
  - exporter bounded walk — new pytest tests in
    `tests/v2/test_web_w1_export.py` recorded PASSED in
    `nonregression-receipt.txt`: `test_walk_tree_cyclic_tree_raises`,
    `test_walk_tree_invalid_child_or_feature_raises`, and
    `test_parse_gbdt_blob_invalid_child_or_feature_raises`.
- The parity fixture `web/tests/fixtures/parity_vectors_500.json` records
  `"count": 500`, schema `orthoguard-v2-web-parity-vectors/1`, four salts
  (`0x00000000`=0, `0x3c6ef372`=1013904242, `0x9e3779b9`=2654435769,
  `0xffffffff`=4294967295), and an `oracle` block recording tool
  `tools/og_eval_v2/og_eval_v2.c`, build
  `gcc -O3 -std=c11 -I common tools/og_eval_v2/og_eval_v2.c -o og_eval_v2`,
  and oracle SHA-256
  `ab4037dc1359a09d5bfbfdaf6338923351d80e6b29ecc616998f955c4392d85c`
  (same oracle block in `web/public/data/sample_flows.json`).

## Sample flows: DNS tunnel DROP vs CDN DNS PASS, and salt shift

`web/public/data/sample_flows.json` (schema
`orthoguard-v2-web-sample-flows/1`) records 6 flows (2 benign, 4 attack),
11 snapshots in total, and two salts: `0x00000000` (u32 0) and
`0x3c6ef372` (u32 1013904242). Oracle values below are the recorded
per-salt JSON values for each snapshot.

- Benign CDN DNS (`benign_cdn_dns`, pkt 1 and pkt 2): Tier-0.5 verdict
  `PASS_TO_NEXT` at both salts; GBDT-MTD verdict `PASS` at both salts
  (pkt 1 scores -10018 at salt `0x00000000`, -10383 at salt
  `0x3c6ef372`; pkt 2 scores -11754 and -12025); cascade verdict
  `XDP_PASS` terminal `tier2_gbdt` / `tier2_mlp` at both salts.
- DNS tunneling attack (`dns_tunneling_attack`):
  - pkt 1: Tier-0.5 verdict `DROP` (score -2447); cascade verdict
    `XDP_DROP` terminal `tier05` for both GBDT and MLP heads at both
    salts, even though the standalone GBDT-MTD and TinyMLP scores record
    `PASS` (-4298 / -6295 and -41).
  - pkt 2: Tier-0.5 `PASS_TO_NEXT` (score -10037); GBDT-MTD verdict
    `DROP` at both salts (score 1805 at salt `0x00000000`, 1503 at salt
    `0x3c6ef372`); cascade GBDT `XDP_DROP` terminal `tier2_gbdt` at both
    salts; cascade MLP `XDP_PASS` terminal `tier2_mlp` at both salts
    (TinyMLP score 49, `PASS`).
- Salt shift (same features, salt `0x00000000` -> `0x3c6ef372`): the
  GBDT-MTD `flow_hash_u32`, `expert_order`, `primary_expert`, weighted
  numerator, and combined score all change, while the recorded verdicts
  above stay the same for these two flows. Exact examples: CDN DNS pkt 1
  hash 3593754063 -> 1093164106, primary expert 0 -> 1, order
  [0,1,2] -> [1,0,2]; DNS tunnel pkt 2 hash 319801368 -> 1568725612,
  primary expert 0 -> 1, order [0,1,2] -> [1,0,2], score 1805 -> 1503
  (still `DROP`). The pytest name
  `test_sample_flows_salt_shift_and_key_verdicts` is recorded as PASSED in
  the non-regression receipt.

For context only, `web/public/data/receipts_summary.json` records a
`cascade_headline` block with `flows=200051`, `recall=0.648641`,
`f1=0.784707`, `fpr=0.031073`, `pr_auc=0.996316`, and
`clean_non_mawi_fpr=0.103628`; those values are restated here exactly as
recorded in that JSON and are not recomputed by W1.

## Non-regression (from `nonregression-receipt.txt`)

- pytest:
  `python3 -m pytest tests/v2/test_web_w1_export.py tests/v2/test_phase7_readme.py tests/v2/test_phase5b_paper.py tests/v2/test_phase5_figures.py -v`
  — `rc=0`, Python 3.12.3 / pytest-9.2.0, "collected 76 items",
  "76 passed in 31.35s". Of these, the exporter file
  `tests/v2/test_web_w1_export.py` accounts for 15 passed tests,
  including the 3 bounded-walk tests
  `test_walk_tree_cyclic_tree_raises`,
  `test_walk_tree_invalid_child_or_feature_raises`, and
  `test_parse_gbdt_blob_invalid_child_or_feature_raises`.
- ABI hash check: `python3 scripts/v2_gen_abi_hash.py --check` — `rc=0`,
  canonical / `og_abi_v2_hash.h` / `abi_v2.py` all
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`,
  `ABI_HASH_CHECK: PASS`.
- ABI v2 check: `python3 control_plane/v2/abi_v2.py --check` — `rc=0`,
  `canonical_sha256` / `ABI_SHA256` / header hash all
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`,
  `FEATURE_NAMES = 30 OK`, `ABI_V2_CHECK: PASS`.
- README audit: `python3 scripts/v2_phase7_audit_readme.py` — `rc=0`,
  `readme_bytes: 39888`, `cr_bytes: 0`, relative links 18 (unique 13),
  relative images 7, broken links 0, lexical violations 0,
  "number checks: 99 passed, 0 failed" (99/99), legacy tokens present
  8/8, failures 0, `PHASE7_README_AUDIT: PASS`.
- TeX audit:
  `python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib`
  — `rc=0`, labels 64 (unique 64), refs 75 (unique 44), cite keys 56
  (unique 32), bib entries 32, includegraphics 6, required receipts
  readable 6/6, lexical violations 0, `log_checks: skipped`,
  "numeric token checks: 93 passed, 0 failed" (93/93), failures 0,
  `PHASE5B_TEX_AUDIT: PASS`.
- Cross-layer audit: `python3 scripts/cross_layer_audit.py` — `rc=0`,
  all ten named checks `[PASS]`, `OVERALL: PASS (10/10 checks passed)`.
  The receipt then records restoring the phase7f audit side effect
  (`M docs/receipts/phase7f-cross-layer-audit.json`,
  `M docs/receipts/phase7f-cross-layer-audit.txt`).
- Frozen-surface diff:
  `git diff --name-only main -- common/ data_plane/ tools/ control_plane/ README.md paper/ paper_v2/ scripts/cross_layer_audit.py docs/receipts/phase7* docs/receipts/v2/phase*`
  — `rc=0`, `frozen_surfaces_diff=EMPTY`.
- Paper draft SHA-256 values recorded as untouched (5 untracked drafts):
  `c28471e9b6b344fdc636fa5ab832adc92eff79d1410052faf9e3d778f57aa997`
  `paper/OrthoGuard_XDP (en).pdf`;
  `91ab288d6cadd085ec7f7d5c6e826a54f57fc2db64e5506eaaccf292ba89bd19`
  `paper/orthoguard_xdp (en).md`;
  `514b2f5cedcf92e4b88bfb7d426bf9f769c59c820ac2b0ad6032b053613ea39c`
  `paper/orthoguard_xdp (en).tex`;
  `b1444a00e6db74ca8069d22cf06f75ad72376ceaf815e7202aae322ba7f887b6`
  `paper/orthoguard_xdp (vi).md`;
  `88b29bd2b77d49fba5a68e7fbdad0154b9b8f9e1bfea8c74bbc6f27d6be17154`
  `paper/orthoguard_xdp (vi).tex`.

## Honesty Lists

### Verified

- Bundle export inventory, sizes, SHA-256 values, source-header hashes,
  second-run byte-identity, branch `web-v2`, head, and tree — exactly as
  recorded in `docs/receipts/v2/web_w1/export-receipt.txt` (`rc=0`).
- JS typecheck `rc=0`; vitest 10 passed / 10 (5 original + 5 new
  regression tests: strict flow-key validation, 30-feature validation,
  C fail-safe tree walk sentinel, activeSlot default, GBDT-MTD bundle
  field mirror) with
  `comparisons=61000 mismatches=0` and `comparisons=418 mismatches=0`;
  Vite build `built in 107ms`, 14 modules transformed, production build
  output sizes (218.30 kB JS / 68.35 kB gzip;
  0.34 kB HTML / 0.24 kB gzip) — exactly as recorded in
  `docs/receipts/v2/web_w1/js-parity-build-receipt.txt`. The Tier-1
  `CLEAR_ATTACK` cost-null fix is listed above; the receipt evidences
  the kernel reference-cost mapping test by name only (see
  Unverified-or-Mock).
- Sample-flow oracle verdicts and salt-shift values for CDN DNS (PASS)
  and DNS tunneling (DROP paths) — exactly as recorded in
  `web/public/data/sample_flows.json`.
- pytest 76 passed (15 of them in `tests/v2/test_web_w1_export.py`,
  including the 3 exporter bounded-walk tests named above);
  ABI canonical hash
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`
  with both ABI checks PASS; README audit 99/99; TeX audit 93/93;
  cross-layer audit 10/10; frozen-surface diff EMPTY with `rc=0` —
  exactly as recorded in
  `docs/receipts/v2/web_w1/nonregression-receipt.txt`.

### Unverified-or-Mock

- JS parity is against the recorded C-oracle fixture values (oracle block
  in the JSON files naming `tools/og_eval_v2/og_eval_v2.c`); the three W1
  receipts record no live kernel, XDP/veth, NetNS, or hardware run, so no
  live-data-plane claim is made here.
- The Vite `dist/` output was removed after the build per the receipt
  (`web/dist removed: true`); the built bundle itself is therefore
  evidenced only by the build receipt sizes above, not by a retained
  artifact inspected for this summary.
- Sample flows are recorded fixture snapshots (11 snapshots, 2 salts),
  not live traffic captured during W1.
- The TeX audit receipt records `log_checks: skipped`; no log-hygiene
  result is claimed here.
- The three receipts do not spell the Tier-1 `CLEAR_ATTACK` cost-null
  case verbatim (only the `kernel reference-cost mapping` test name is
  recorded) and contain no `og-qa-code` / `og-qa-audit` PASS verdict for
  W1; no QA PASS is claimed here. The other QA fixes listed above are
  evidenced only by the named passing Vitest/pytest regression tests in
  the receipts.
- Latency and live-redteam figures inside
  `web/public/data/receipts_summary.json` are restated only where the
  JSON itself records them; the JSON's own latency `honesty` field limits
  them to BPF_PROG_TEST_RUN durations on the generic XDP/TC path under
  WSL2 ("NOT native-XDP hardware, line-rate, or Mpps"). No Mpps,
  line-rate, or native-XDP performance claim is made in this summary.

### Not-done-or-Blocked

- No Git commit or push is recorded in the three W1 receipts; the
  end-of-receipt status lists `web/`, the exporter script, the W1 test,
  and the receipts directory as untracked. Commits remain with the
  primary agent per `.opencode/agents/og-*.md`.
- No live NetNS/XDP attach, `bpftool prog load`, verifier-imposed load,
  browser/manual UI session, deployment, or hosting step is recorded in
  the three W1 receipts; none is claimed here.
- No `og-qa-code` / `og-qa-audit` verdict for W1 is contained in the
  three receipts or JSON sources read for this summary; the QA loop
  verdict is therefore not reported here.
