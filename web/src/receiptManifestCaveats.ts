/**
 * Verified release-manifest caveat constants for the Receipts Dashboard.
 *
 * Single source of truth for the two manifest numbers that are NOT read
 * from the `receipts` prop at render time:
 *  - the capped-corpus row count, and
 *  - the Gate-2 cascade-recall target.
 *
 * Every other caveat figure (Tier-1-eligible stage-3/4 offload, attack
 * escape, the all-stage benign share, the recorded Gate-2 verdict/gap from
 * quality_gates and the separate final R1 rescore headline from
 * cascade_headline) is derived live from the `receipts` prop in
 * ReceiptsDashboard.tsx and must never be baked in here. The constants below are gated on neither
 * those props nor `receipts_summary.json` — they are sourced from their
 * own rescore / manifest receipts on disk:
 *  - corpus rows: docs/receipts/v2/phase4b3/phase2-errata-rescore.json
 *    `run.rows_loaded` (= 1021190), cross-checked in
 *    docs/receipts/v2/phase5/paper-numbers-manifest.md:66
 *    ("corpus rows / splits | 1,021,190; train 706,659 / cal 102,310 /
 *    test 205,608 | R1 (phase2-errata-rescore.json)").
 *  - Gate-2 target: docs/receipts/v2/phase4a2/phase2-full-run-eval.json
 *    `quality_gates.gates.gate2_cascade_recall.target` (= 0.65),
 *    cross-checked in
 *    docs/receipts/v2/phase5/paper-numbers-manifest.md:162
 *    ("gate2_cascade_recall | FAIL | recall 0.610890 vs target 0.65").
 */

/** Capped-corpus row count from the rescore receipt (`run.rows_loaded`). */
export const MANIFEST_CORPUS_ROWS = 1021190 as const;

/** Alias for call sites that prefer the shorter name. */
export const CORPUS_ROWS = MANIFEST_CORPUS_ROWS;

/** `MANIFEST_CORPUS_ROWS` with en-US grouping, e.g. "1,021,190". */
export const MANIFEST_CORPUS_ROWS_FORMATTED = '1,021,190' as const;

/** Gate-2 cascade-recall target from the full-run gate receipt. */
export const GATE2_TARGET_RECALL = 0.65 as const;

/** Alias for call sites that prefer the shorter name. */
export const GATE2_TARGET = GATE2_TARGET_RECALL;

/** Alias spelling with an explicit underscore. */
export const GATE_2_TARGET_RECALL = GATE2_TARGET_RECALL;

/** Rescore receipt backing the corpus row count (repo-relative, on disk). */
export const RESCORE_SOURCE_PATH =
  'docs/receipts/v2/phase4b3/phase2-errata-rescore.json' as const;

/** Paper-numbers manifest cross-checking both constants (repo-relative). */
export const MANIFEST_SOURCE_PATH =
  'docs/receipts/v2/phase5/paper-numbers-manifest.md' as const;

/** Full-run gate receipt backing the Gate-2 target (repo-relative, on disk). */
export const GATE2_TARGET_SOURCE_PATH =
  'docs/receipts/v2/phase4a2/phase2-full-run-eval.json' as const;

/** Repo-relative receipt paths backing `MANIFEST_CORPUS_ROWS`. */
export const MANIFEST_CORPUS_SOURCE_RECEIPTS: readonly string[] = [
  RESCORE_SOURCE_PATH,
  MANIFEST_SOURCE_PATH,
] as const;

/** Repo-relative receipt paths backing `GATE2_TARGET_RECALL`. */
export const GATE2_TARGET_SOURCE_RECEIPTS: readonly string[] = [
  GATE2_TARGET_SOURCE_PATH,
  MANIFEST_SOURCE_PATH,
] as const;
