/**
 * Central verified parity counters for the web console.
 *
 * Single source of truth — HeroHeader and TreeInspector import these
 * constants instead of duplicating literals. Honest provenance: every
 * counter below is sourced from its own receipt on disk (see
 * `sourceReceipts` / `provenance`), NOT from
 * `web/public/data/receipts_summary.json`. That summary JSON supplies
 * only the latency medians and program-reload counts; it does not
 * contain these parity totals.
 *
 * Display rule: callers may gate these values on their receipts having
 * loaded (until then they show "—"); gating does not change where the
 * numbers come from.
 */

export type ReceiptParityCounterId = 'python-c' | 'bpf-harness' | 'js-c';

export interface ReceiptParityCounter {
  id: ReceiptParityCounterId;
  /** Short label rendered next to the value, e.g. "Python-C". */
  label: string;
  /** Numerator as recorded in the source receipt (0 mismatches / checks passed). */
  numerator: number;
  /** Denominator as recorded in the source receipt (total comparisons / checks). */
  denominator: number;
  /** Formatted "numerator / denominator" with en-US grouping, e.g. "0 / 200,000". */
  value: string;
  /** Repo-relative receipt path(s) on disk backing this counter. */
  sourceReceipts: readonly string[];
  /** How the counter was obtained, with receipt line references. */
  provenance: string;
}

function formatCount(n: number): string {
  return n.toLocaleString('en-US');
}

function counterValue(numerator: number, denominator: number): string {
  return `${formatCount(numerator)} / ${formatCount(denominator)}`;
}

/** Python–C parity: 10 exported models x 20,000 rows, 0 mismatches. */
export const PYTHON_C_PARITY_COUNTER: ReceiptParityCounter = {
  id: 'python-c',
  label: 'Python-C',
  numerator: 0,
  denominator: 200000,
  value: counterValue(0, 200000),
  sourceReceipts: ['docs/receipts/v2/phase2-c-parity-receipt.txt'],
  provenance:
    'docs/receipts/v2/phase2-c-parity-receipt.txt:30-31 — ' +
    'TOTAL comparisons=200000 mismatches=0; C_PARITY: PASS ' +
    '(10 exported models x 20,000 rows). Not from receipts_summary.json.',
};

/** BPF_PROG_TEST_RUN harness: 5,264 checks, 0 failures. */
export const BPF_HARNESS_PARITY_COUNTER: ReceiptParityCounter = {
  id: 'bpf-harness',
  label: 'BPF harness',
  numerator: 5264,
  denominator: 5264,
  value: counterValue(5264, 5264),
  sourceReceipts: ['docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt'],
  provenance:
    'docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt:295-296 — ' +
    '== summary: 5264 checks, 0 failures ==; HARNESS: PASS. Not from receipts_summary.json.',
};

/**
 * Browser JS–C parity: 61,000 vector comparisons + 418 sample-flow
 * comparisons = 61,418 total, 0 mismatches.
 */
export const JS_C_PARITY_COUNTER: ReceiptParityCounter = {
  id: 'js-c',
  label: 'JS-C',
  numerator: 0,
  denominator: 61418,
  value: counterValue(0, 61418),
  sourceReceipts: [
    'docs/receipts/v2/web_w1/js-parity-build-receipt.txt',
    'docs/receipts/v2/web_w1/w1-summary.md',
  ],
  provenance:
    'docs/receipts/v2/web_w1/js-parity-build-receipt.txt:33,36 — ' +
    'PARITY_SUMMARY comparisons=61000 mismatches=0 plus ' +
    'SAMPLE_FLOW_PARITY comparisons=418 mismatches=0; total 61,418 comparisons, ' +
    '0 mismatches recorded in docs/receipts/v2/web_w1/w1-summary.md:78-79. ' +
    'Not from receipts_summary.json.',
};

/** All verified parity counters, in display order: Python-C, BPF harness, JS-C. */
export const RECEIPT_PARITY_COUNTERS: readonly ReceiptParityCounter[] = [
  PYTHON_C_PARITY_COUNTER,
  BPF_HARNESS_PARITY_COUNTER,
  JS_C_PARITY_COUNTER,
];

/** Alias for call sites that prefer the shorter name. */
export const PARITY_COUNTERS = RECEIPT_PARITY_COUNTERS;

/** Formatted "numerator / denominator" string for a counter (precomputed `value`). */
export function formatReceiptParityCounter(counter: ReceiptParityCounter): string {
  return counter.value;
}
