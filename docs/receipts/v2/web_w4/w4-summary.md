# OrthoGuard-XDP v2 — Phase W4 web summary

This summary is written strictly from these receipts and the inspected source files:

- `docs/receipts/v2/web_w4/w4-build-test-receipt.txt`
- `docs/receipts/v2/web_w4/preview-smoke-receipt.txt`
- `docs/receipts/v2/web_w4/web-audit-receipt.txt`
- `docs/receipts/v2/web_w4/nonregression-receipt.txt`
- Source: `web/index.html`, `web/public/favicon.svg`, `web/src/index.css`,
  `web/src/components/HeroHeader.tsx`, `.github/workflows/deploy-web.yml`,
  `scripts/v2_web_audit.py`, `tests/v2/test_web_w4_deploy.py`

Branch and head recorded in all four receipts:

- branch: `web-v2`
- head: `a3ec6e9bb7b4cfd7090e38da5b039a99d37e1ffa`
- `main` recorded in the non-regression receipt:
  `c3f0c943d9348fdf2022ec2baabc024be01916ba`

## W4 source scope

The build-test receipt's end-of-run `git status web` lists modified
`web/index.html`, `web/src/components/HeroHeader.tsx`, `web/src/index.css`
and untracked `web/public/favicon.svg` (with `web/dist/` and
`web/node_modules/` ignored). The non-regression receipt's end-of-run status
additionally lists modified `scripts/v2_web_audit.py` and untracked
`.github/`, `tests/v2/test_web_w4_deploy.py` and
`docs/receipts/v2/web_w4/`.

### Favicon

- Source: `web/public/favicon.svg` — an SVG shield/check mark on the
  `#0B0F19` canvas (`viewBox="0 0 64 64"`, `role="img"`).
- Shipped in the build inventory as `dist/favicon.svg`, 478 bytes,
  SHA-256 `d5a6915b79573f374de1575a75780a990cd52f51c4835f5272bd5baa796f47cd`.
- `web/index.html` links it with a relative href so it resolves under the
  `/OrthoGuard-XDP/` base and any other mount path:
  `<link rel="icon" type="image/svg+xml" href="favicon.svg" sizes="any" />`.

### Meta and pre-paint background (`web/index.html`)

- `<meta charset="UTF-8" />` and a viewport meta
  (`width=device-width, initial-scale=1.0`).
- Title: `OrthoGuard-XDP — XDP/TC Kernel Telemetry Console`.
- `description` meta describing replay of frozen sample flows through the
  Tier-0.5, Tier-1 and Tier-2 GBDT-MTD / TinyMLP engines, with the
  WSL2 Generic XDP + TC scope stated.
- `theme-color` `#0B0F19` and `color-scheme` `dark`.
- Open Graph tags: `og:type=website`, `og:site_name`, `og:title`,
  `og:description`.
- Inline pre-paint style setting the dark `#0b0f19` background and
  `color-scheme: dark` on `html` before CSS loads.

### Responsive CSS and header (`web/src/index.css`, `web/src/components/HeroHeader.tsx`)

Source-described containment for narrow screens:

- `body` uses `overflow-x: hidden` then `overflow-x: clip`, `max-width: 100%`
  and inherited `overflow-wrap: break-word`, so the sticky header keeps
  working without page-level horizontal scroll.
- All elements get `min-width: 0`; media elements get `max-width: 100%` with
  `height: auto`; `table`, `pre` and direct `div:has(> table)` wrappers are
  capped at `max-width: 100%` and scroll horizontally inside their card.
- `code`, `pre`, `kbd`, `samp`, `.og-mono` and `.font-mono` use
  `overflow-wrap: anywhere` so hashes, ids and paths wrap instead of widening
  the page.
- At `max-width: 640px`, `.whitespace-nowrap` is forced to wrap onto a second
  line inside its pill instead of forcing page width.
- Anchor offset: `scroll-padding-top` / `scroll-margin-top` of `8.75rem`
  for the two-row wrapped mobile header, reduced to `5.5rem` at
  `min-width: 1024px`.
- `prefers-reduced-motion: reduce` disables smooth scrolling and collapses
  animation/transition durations.
- `HeroHeader.tsx` uses wrapping flex layouts, `min-w-0` / `max-w-full` /
  `break-words` on brand, badge, nav and KPI text, a nav that is full-width
  on small screens and inline from `lg`, and KPI cards in a
  `sm:grid-cols-2 xl:grid-cols-4` grid.

### Deploy workflow (`.github/workflows/deploy-web.yml`, source only)

- Triggers: `push` to `main` filtered to `web/**`,
  `scripts/v2_export_web_bundle.py`, `scripts/v2_web_audit.py` and the
  workflow file itself, plus manual `workflow_dispatch`.
- Permissions are least-privilege for Pages: `contents: read`,
  `pages: write`, `id-token: write`.
- Concurrency group `pages` with `cancel-in-progress: false` (deploys are
  serialized, never cancelled in flight).
- Job `build-and-verify` (`ubuntu-latest`): `actions/checkout@v4`, Node 20
  via `actions/setup-node@v4` with npm cache keyed on
  `web/package-lock.json`, Python 3.11 via `actions/setup-python@v5`, then in
  order `npm ci`, `npm run typecheck`, `npm test`, `npm run build` (all with
  `working-directory: web`), `python3 scripts/v2_web_audit.py --dist web/dist`,
  `actions/configure-pages@v5`, and `actions/upload-pages-artifact@v3` with
  `path: web/dist`.
- Job `deploy` needs `build-and-verify`, runs in the `github-pages`
  environment and deploys with `actions/deploy-pages@v4`.
- No GitHub Actions run receipt is among the four W4 receipts; the workflow
  is covered only as source plus the static tests below.

### Audit favicon compatibility (`scripts/v2_web_audit.py`)

- `check_dist` records `dist_has_favicon` (`DIST_FAVICON_NAME = "favicon.svg"`)
  as informational only: Vite copies `web/public/favicon.svg` to the dist
  root, its presence is explicitly allowed, and its absence is tolerated
  (synthetic test trees omit it); it never affects the strict rule that
  `dist/data` contains exactly the three runtime JSONs
  (`models_v2_bundle.json`, `receipts_summary.json`, `sample_flows.json`).
- Index-link integrity for the favicon is covered by
  `tests/v2/test_web_w4_deploy.py`, not by the auditor.

### W4 tests (`tests/v2/test_web_w4_deploy.py`)

Six static, read-only tests: workflow triggers/permissions/concurrency;
workflow build-and-deploy jobs and step order; `web/package-lock.json`
matching `web/package.json` (lockfileVersion 3, identical name, version,
dependencies and devDependencies); favicon source exists and is SVG;
index.html links and meta (single relative `favicon.svg` icon link, charset,
viewport, description, theme-color, `og:title`); and audit favicon
compatibility against a synthetic temporary dist tree (favicon allowed at
the dist root, strict three-JSON rule still enforced). All six appear as
PASSED in the non-regression receipt (see below).

## Build and Vitest receipt (local, `web/`)

Environment and install:

- `node --version` → `v24.21.0`; `npm --version` → `11.19.0`; rc=0.
- `npm ci` rc=0: "added 102 packages, and audited 109 packages",
  "found 0 vulnerabilities". `web/package-lock.json` is tracked.
- `npm run typecheck` (`tsc --noEmit`) rc=0.

Vitest (`npm test -- --reporter=verbose`, Vitest v5.1.2):

- Test Files 4 passed (4); Tests 40 passed (40); duration 6.35s; rc=0.
  Files: `src/engine/ogEval.test.ts`, `src/components/W2Modules.test.tsx`,
  `src/components/W2Interactions.test.tsx`, `src/components/W3Dashboard.test.tsx`.
- Parity lines: `PARITY_SUMMARY: vectors=500 salts=4 comparisons=61000
  mismatches=0` and `SAMPLE_FLOW_PARITY: snapshots=11 salt_runs=22
  comparisons=418 mismatches=0` — 61,418 comparisons in total, 0 mismatches.

Production build (`npm run build` = `tsc --noEmit && vite build`, Vite
v8.4.6, 2258 modules transformed, built in 637ms, rc=0):

| Asset | Size (Vite report) | Gzip (Vite report) | Bytes on disk |
| --- | --- | --- | --- |
| `dist/assets/index-DwXAcnxK.js` | 463.52 kB | 128.00 kB | 463524 |
| `dist/assets/index-sDt_eqcX.css` | 42.54 kB | 7.93 kB | 42541 |
| `dist/index.html` | 1.76 kB | 0.78 kB | 1764 |

- JS gzip measured in the inventory: 126294 bytes (123.33 KiB), with
  `js_gzip_le_150_kib=true`; total dist inventory 905890 bytes.
- SHA-256: JS `f02305aed9399135f8b13b5a2a7ee40cfc1a16c35366f314b87aaaefe97616a5`;
  CSS `22a390585b830fd55fedb179295e913783b6d26d15b5c19c6f8be755668b406b`;
  `dist/index.html` `7fb6dc8a391b88225e367583bd5e9354d722250f76abac14fd5f6bc7880c9acb`;
  `dist/favicon.svg` `d5a6915b79573f374de1575a75780a990cd52f51c4835f5272bd5baa796f47cd`.
- `dist/data/` holds exactly the three runtime JSONs
  (`models_v2_bundle.json` 268715 bytes, `receipts_summary.json` 93626 bytes,
  `sample_flows.json` 35242 bytes): `dist_data_exactly_3_runtime_json=true`.
- Fixture isolation: the markers `parity_vectors_500`, `threshold_exact`,
  `cascade_gbdt_verdict_counts` and `"coverage"` are all absent from the dist
  JS (`present_in_dist_js=False` for each).

## Preview smoke receipt

Command: `npm run preview -- --port 4173 --strictPort` (in `web/`), base
`http://localhost:4173/OrthoGuard-XDP/`, `server_ready: true`. Receipt lines
(`PREVIEW_SMOKE: PASS`):

- `GET /OrthoGuard-XDP/` → HTTP 200, 1764 bytes, `text/html`
- `GET /OrthoGuard-XDP/favicon.svg` → HTTP 200, 478 bytes, `image/svg+xml`
- `GET /OrthoGuard-XDP/data/models_v2_bundle.json` → HTTP 200, 268715 bytes,
  `application/json`
- `GET /OrthoGuard-XDP/data/receipts_summary.json` → HTTP 200, 93626 bytes,
  `application/json`
- `GET /OrthoGuard-XDP/data/sample_flows.json` → HTTP 200, 35242 bytes,
  `application/json`
- `GET /OrthoGuard-XDP/tests/fixtures/parity_vectors_500.json` → HTTP 200,
  1764 bytes, `text/html` (SPA fallback), with
  `fixture_markers_present=false`, `fixture_served=false` and
  `fixture_not_served=true` — the fixture itself was not served.
- After kill: `preview_process_running_after_kill: false`,
  `port_4173_accepting_after_kill: false`.

## Web truth audit receipt

Command: `python3 -B scripts/v2_web_audit.py --dist web/dist`, rc=0,
receipt verdict `WEB_W3_AUDIT: PASS`:

- numeric checks: 361 passed, 0 failed; numeric drift (0): []
- scanned files: 24; lexical violations (0): []; disclosure failures (0): []
- dist JS files: 1; `gzipped_js_bytes: 126294`
- `dist/data` JSONs (3): `models_v2_bundle.json`, `receipts_summary.json`,
  `sample_flows.json`
- `dist favicon.svg present: True`; dist failures (0): []; failures: 0

## Non-regression receipt

Command: `python3 -m pytest tests/v2/test_web_w4_deploy.py
tests/v2/test_web_w3_audit.py tests/v2/test_web_w1_export.py
tests/v2/test_phase7_readme.py tests/v2/test_phase5b_paper.py
tests/v2/test_phase5_figures.py -v`, rc=0 — 89 passed in 79.60s
(Python 3.12.3, pytest 9.2.0, platform linux). This includes the 6 W4 tests
named above plus the W3 audit, W1 export, Phase-7 README, Phase-5b paper and
Phase-5 figures suites.

Further checks in the same receipt, each rc=0:

- ABI: `scripts/v2_gen_abi_hash.py --check` and
  `control_plane/v2/abi_v2.py --check` — canonical SHA-256
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c` matches
  `og_abi_v2_hash.h` and `abi_v2.py` (`ABI_HASH_CHECK: PASS`,
  `ABI_V2_CHECK: PASS`, FEATURE_NAMES = 30 OK).
- README: `scripts/v2_phase7_audit_readme.py` — number checks 99 passed,
  0 failed; 0 broken links, 0 lexical violations, 0 drift
  (`PHASE7_README_AUDIT: PASS`).
- TeX: `scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib
  paper_v2/references.bib` — numeric token checks 93 passed, 0 failed;
  0 duplicate labels, 0 dangling refs, 0 missing cite keys, 0 figure files
  missing (`PHASE5B_TEX_AUDIT: PASS`).
- Cross-layer: `scripts/cross_layer_audit.py` — `OVERALL: PASS (10/10 checks
  passed)`. The receipt records the audit's side effect on
  `docs/receipts/phase7f-cross-layer-audit.json/.txt` being restored; those
  files do not appear in the end-of-run git status.
- Frozen surfaces: `git diff --name-only main -- frozen surfaces` rc=0,
  `frozen_surfaces_diff=EMPTY`.
- W1/W2/W3 contracts vs W3 commit `a3ec6e9b`: rc=0,
  `w1_w2_w3_contracts_diff=EMPTY`.

Paper draft SHA-256 (receipt describes these as untouched, untracked drafts):

- `c28471e9b6b344fdc636fa5ab832adc92eff79d1410052faf9e3d778f57aa997` — `paper/OrthoGuard_XDP (en).pdf`
- `91ab288d6cadd085ec7f7d5c6e826a54f57fc2db64e5506eaaccf292ba89bd19` — `paper/orthoguard_xdp (en).md`
- `514b2f5cedcf92e4b88bfb7d426bf9f769c59c820ac2b0ad6032b053613ea39c` — `paper/orthoguard_xdp (en).tex`
- `b1444a00e6db74ca8069d22cf06f75ad72376ceaf815e7202aae322ba7f887b6` — `paper/orthoguard_xdp (vi).md`
- `88b29bd2b77d49fba5a68e7fbdad0154b9b8f9e1bfea8c74bbc6f27d6be17154` — `paper/orthoguard_xdp (vi).tex`

## Honesty lists

### Verified

- Branch `web-v2`, head `a3ec6e9bb7b4cfd7090e38da5b039a99d37e1ffa`, as recorded
  in all four receipts; `npm ci` rc=0 (102 packages added, 0 vulnerabilities),
  typecheck rc=0, Vitest 40 tests / 4 files passed, build rc=0
  (JS 463.52 kB / gzip 128.00 kB = 126294 bytes; CSS 42.54 kB / gzip 7.93 kB;
  HTML 1.76 kB / gzip 0.78 kB), and 61,418 parity comparisons with
  0 mismatches — all from `w4-build-test-receipt.txt`.
- Preview HTTP 200 for `/`, `/favicon.svg` and all three runtime JSONs, with
  the parity fixture not served, and the preview process/port confirmed down
  after kill — from `preview-smoke-receipt.txt`.
- `WEB_W3_AUDIT: PASS` with 361 numeric checks, 24 scanned files,
  0 violations, 0 drift, `dist favicon.svg present: True` — from
  `web-audit-receipt.txt`.
- 89 pytest passed (including the 6 W4 deploy tests), ABI hash check,
  README 99/99, TeX 93/93, cross-layer 10/10, empty frozen-surface and
  W1/W2/W3 contract diffs, and the five paper-draft hashes — from
  `nonregression-receipt.txt`.
- Favicon, meta, responsive CSS/header and workflow contents as described
  above, read directly from the cited source files; audit favicon
  compatibility read from `scripts/v2_web_audit.py` `check_dist`.

### Unverified-or-Mock

- The deploy workflow was not executed in these receipts: no GitHub Actions
  run, Pages deployment or live URL is evidenced; coverage is the workflow
  source plus the static assertions in `test_web_w4_deploy.py`. The workflow
  pins Node 20 / Python 3.11, whereas the local receipts ran Node v24.21.0 /
  npm 11.19.0.
- No real-browser or device-viewport rendering receipt is among the four:
  component coverage is Vitest under jsdom / `react-dom/server`, and the
  preview check is HTTP-level (status, bytes, content type). Responsive
  behaviour is therefore source-described, not browser-observed.
- The audit/favicon compatibility test and the W3 dist checks run against a
  synthetic temporary dist tree (mock), not a second built dist.

### Not-done-or-Blocked

- No W4 commit, merge, push or Pages deployment is claimed or evidenced in
  these receipts: the end-of-run git statuses show the W4 files as modified
  or untracked on branch `web-v2` at head `a3ec6e9b`.
- No QA (og-qa) verdict is claimed in this summary; only the automated
  receipt verdicts quoted above (`PREVIEW_SMOKE: PASS`, `WEB_W3_AUDIT: PASS`,
  ABI/README/TeX/cross-layer PASS lines) are reported, exactly as recorded.
