import { describe, expect, it } from 'vitest';

// Vite/Vitest load these JSON artifacts natively at runtime.
import bundleJson from '../public/data/models_v2_bundle.json';
import holdoutJson from '../public/data/holdout_replay.json';

import type {
  ActiveSlot,
  BatchExecutionMode,
  FunnelBucket,
  HoldoutReplayDataset,
  HoldoutSample,
  ModelsV2Bundle,
  PerturbationEvaluation,
  PerturbationLevel,
} from '../src/engine/ogTypes';
import {
  CASCADE_FUNNEL_BUCKETS,
  buildScoreHistogram,
  runHoldoutBatch,
  runMtdSaltSweep,
} from '../src/engine/batchReplay';
import {
  createRandomSeed,
  formatSeedHex,
  generatePerturbationBatch,
  generatePerturbedSample,
  mulberry32,
  validateFeatureInvariants,
} from '../src/engine/perturbationLab';
import type {
  PerturbationBatchOptions,
  PerturbationBatchResult,
} from '../src/engine/ogTypes';
import {
  evalGbdtMtd,
  evalTier05,
  evalTier1,
  evalTinyMlpInt8,
} from '../src/engine/ogEval';

const bundle = bundleJson as unknown as ModelsV2Bundle;
const dataset = holdoutJson as unknown as HoldoutReplayDataset;

const EXPECTED_SALTS = [0x00000000, 0x3c6ef372, 0xdeadbeef, 0xffffffff];
const LEVELS: PerturbationLevel[] = ['mild', 'moderate', 'severe'];
const MODES: BatchExecutionMode[] = ['offline_cascade', 'live_kernel'];
const SLOTS: ActiveSlot[] = ['gbdt', 'mlp'];

/* ---------------------------------------------------------------- */
/* Independent oracle derivation (from sample.oracle + thresholds)  */
/* ---------------------------------------------------------------- */

function parseInts(csv: string): number[] {
  return csv.split(',').map((part) => Number(part.trim()));
}

function parseVerdicts(csv: string): string[] {
  return csv.split(',').map((part) => part.trim());
}

interface ExpectedVerdict {
  drop: boolean;
  terminalStage: string;
}

/** Recompute the kernel dispatch stage exactly as ogEval classifies it. */
function recomputeDispatch(sample: HoldoutSample): string {
  const hasCleartextMeta =
    (sample.features[21] ?? 0) !== 0 ||
    (sample.features[22] ?? 0) !== 0 ||
    (sample.features[23] ?? 0) !== 0;
  if (sample.pkt_idx === 1 && hasCleartextMeta) return 'early_pkt1';
  if (sample.pkt_idx === 3) return 'early_pkt3';
  if (sample.pkt_idx === 6) return 'window_first';
  if (sample.pkt_idx > 6 && (sample.pkt_idx - 6) % 32 === 0) return 'window_periodic';
  return 'none_unevaluated';
}

/**
 * Expected verdict/terminal for one (saltIdx, slot, mode) triple,
 * derived only from the stored oracle scores + dataset thresholds:
 * offline Tier-0.5 drop, then Tier-1 clear, then the active Tier-2
 * score vs its threshold; live adds packet gating (early packets see
 * Tier-0.5 only, window packets enter at Tier-1, unevaluated packets
 * pass at entry).
 */
function expectedVerdict(
  sample: HoldoutSample,
  saltIdx: number,
  activeSlot: ActiveSlot,
  executionMode: BatchExecutionMode,
): ExpectedVerdict {
  const { thresholds } = dataset;
  const oracle = sample.oracle;
  const tier05Drop = oracle.tier05_score > thresholds.tau_05;
  const gbdtScores = parseInts(oracle.gbdt_score_by_salt);
  const tier2For = (): ExpectedVerdict => {
    if (activeSlot === 'gbdt') {
      return {
        drop: (gbdtScores[saltIdx] ?? Number.NaN) > thresholds.tau_2_gbdt,
        terminalStage: 'tier2_gbdt',
      };
    }
    return { drop: oracle.mlp_score > thresholds.tau_2_mlp, terminalStage: 'tier2_mlp' };
  };
  const tier1For = (): ExpectedVerdict => {
    if (oracle.tier1_leaf_class === 2) return { drop: true, terminalStage: 'tier1' };
    if (oracle.tier1_leaf_class === 1) return { drop: false, terminalStage: 'tier1' };
    return tier2For();
  };

  if (executionMode === 'offline_cascade') {
    if (tier05Drop) return { drop: true, terminalStage: 'tier05' };
    return tier1For();
  }
  const dispatch = recomputeDispatch(sample);
  if (dispatch === 'none_unevaluated') {
    return { drop: false, terminalStage: 'entry_unevaluated_pass' };
  }
  if (dispatch === 'early_pkt1' || dispatch === 'early_pkt3') {
    return { drop: tier05Drop, terminalStage: 'tier05' };
  }
  return tier1For();
}

function expectedBucket(
  expected: ExpectedVerdict,
  tier1LeafClass: number,
): FunnelBucket {
  switch (expected.terminalStage) {
    case 'tier05':
      return expected.drop ? 'tier05_drop' : 'tier05_pass';
    case 'tier1':
      return tier1LeafClass === 2 ? 'tier1_clear_attack' : 'tier1_clear_benign';
    case 'tier2_gbdt':
      return expected.drop ? 'tier2_gbdt_drop' : 'tier2_gbdt_pass';
    case 'tier2_mlp':
      return expected.drop ? 'tier2_mlp_drop' : 'tier2_mlp_pass';
    case 'entry_unevaluated_pass':
      return 'entry_unevaluated_pass';
    default:
      throw new Error(`unexpected terminal stage ${expected.terminalStage}`);
  }
}

function ratioOrNull(numerator: number, denominator: number): number | null {
  return denominator === 0 ? null : numerator / denominator;
}

function collectNonFinite(value: unknown, path: string, out: string[]): void {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) out.push(`${path}=${String(value)}`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => collectNonFinite(item, `${path}[${i}]`, out));
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      collectNonFinite(item, `${path}.${key}`, out);
    }
  }
}

function assertEvalMatchesDirect(
  evaluation: PerturbationEvaluation,
  features: readonly number[],
  flowKeyHex: string,
  epochSalt: number,
): void {
  const tier05 = evalTier05(bundle, features);
  const tier1 = evalTier1(bundle, features);
  const gbdt = evalGbdtMtd(bundle, features, epochSalt, flowKeyHex);
  const mlp = evalTinyMlpInt8(bundle, features);
  expect(evaluation.tier05Score).toBe(tier05.score);
  expect(evaluation.tier05Verdict).toBe(tier05.verdict);
  expect(evaluation.tier1LeafClass).toBe(tier1.leafClass);
  expect(evaluation.tier1LeafIndex).toBe(tier1.leafIndex);
  expect(evaluation.tier1Score).toBe(tier1.score);
  expect(evaluation.gbdtScore).toBe(gbdt.score);
  expect(evaluation.gbdtVerdict).toBe(gbdt.verdict);
  expect(evaluation.gbdtPrimaryExpert).toBe(gbdt.primaryExpert);
  expect(evaluation.gbdtFlowHashU32).toBe(gbdt.flowHashU32);
  expect(evaluation.gbdtWeightedNumerator).toBe(gbdt.weightedNumerator);
  expect(evaluation.mlpScore).toBe(mlp.score);
  expect(evaluation.mlpVerdict).toBe(mlp.verdict);
  expect(evaluation.gbdtVerdict).toBe(
    gbdt.score > bundle.thresholds.tau_2_gbdt ? 'DROP' : 'PASS',
  );
  expect(evaluation.mlpVerdict).toBe(
    mlp.score > bundle.thresholds.tau_2_mlp ? 'DROP' : 'PASS',
  );
}

/* ---------------------------------------------------------------- */
/* Dataset sanity                                                   */
/* ---------------------------------------------------------------- */

describe('W8A holdout dataset sanity', () => {
  it('has the expected schema, salts in order, thresholds and label counts', () => {
    expect(dataset.schema).toBe('orthoguard-v2-web-holdout-replay/1');
    expect(dataset.samples.length).toBe(240);
    expect(dataset.salts.map((s) => s.u32)).toEqual(EXPECTED_SALTS);
    expect(dataset.salts.map((s) => s.hex)).toEqual([
      '0x00000000',
      '0x3c6ef372',
      '0xdeadbeef',
      '0xffffffff',
    ]);
    expect(dataset.thresholds).toEqual(bundle.thresholds);
    expect(dataset.summary.n_samples).toBe(240);
    expect(dataset.summary.n_benign).toBe(72);
    expect(dataset.summary.n_attack).toBe(168);

    let benign = 0;
    let attack = 0;
    const dispatchMismatches: string[] = [];
    for (const sample of dataset.samples) {
      if (sample.ground_truth === 0) benign += 1;
      else if (sample.ground_truth === 1) attack += 1;
      const dispatch = recomputeDispatch(sample);
      if (dispatch !== sample.kernel_dispatch_stage) {
        dispatchMismatches.push(
          `${sample.id}: recomputed dispatch ${dispatch} != stored ${sample.kernel_dispatch_stage}`,
        );
      }
      if ((dispatch !== 'none_unevaluated') !== sample.is_live_kernel_eval_point) {
        dispatchMismatches.push(
          `${sample.id}: is_live_kernel_eval_point=${sample.is_live_kernel_eval_point} disagrees with dispatch ${dispatch}`,
        );
      }
      expect(sample.features.length).toBe(30);
      expect(parseInts(sample.oracle.gbdt_score_by_salt).length).toBe(4);
      expect(parseVerdicts(sample.oracle.offline_verdict_gbdt_by_salt).length).toBe(4);
    }
    expect(benign).toBe(72);
    expect(attack).toBe(168);
    expect(dispatchMismatches.slice(0, 20)).toEqual([]);
    expect(dispatchMismatches.length).toBe(0);
  });
});

/* ---------------------------------------------------------------- */
/* Batch replay: oracle parity over all 16 runs                     */
/* ---------------------------------------------------------------- */

describe('W8A batchReplay: holdout oracle parity (4 salts x 2 slots x 2 modes)', () => {
  it('matches oracle-derived outcomes/terminals with 0 mismatches and consistent aggregates', () => {
    const mismatches: string[] = [];
    const check = (label: string, actual: unknown, expected: unknown): void => {
      if (!Object.is(actual, expected)) {
        mismatches.push(`${label}: actual=${JSON.stringify(actual)} expected=${JSON.stringify(expected)}`);
      }
    };

    for (const [saltIdx, saltInfo] of dataset.salts.entries()) {
      const salt = saltInfo.u32;
      // The oracle csv order is the dataset.salts[] order; the salt we
      // pass to the engine is looked up from that same order.
      expect(EXPECTED_SALTS[saltIdx]).toBe(salt);

      for (const activeSlot of SLOTS) {
        for (const executionMode of MODES) {
          const label = `saltIdx=${saltIdx} slot=${activeSlot} mode=${executionMode}`;
          const result = runHoldoutBatch(bundle, dataset, {
            activeSlot,
            epochSalt: salt,
            executionMode,
          });

          expect(result.total).toBe(240);
          expect(result.options).toEqual({
            activeSlot,
            epochSalt: salt,
            executionMode,
            boundaryWindow: 25,
          });
          expect(result.outcomes.length).toBe(240);

          // No NaN/Infinity anywhere: recursive walk + stringify scan.
          const nonFinite: string[] = [];
          collectNonFinite(result, label, nonFinite);
          expect(nonFinite.slice(0, 20)).toEqual([]);
          const json = JSON.stringify(result);
          expect(json).not.toContain('NaN');
          expect(json).not.toContain('Infinity');

          // Per-sample oracle parity.
          const expectedFunnel: Record<FunnelBucket, number> = {
            tier05_drop: 0,
            tier05_pass: 0,
            tier1_clear_benign: 0,
            tier1_clear_attack: 0,
            tier2_gbdt_pass: 0,
            tier2_gbdt_drop: 0,
            tier2_mlp_pass: 0,
            tier2_mlp_drop: 0,
            entry_unevaluated_pass: 0,
          };
          let tp = 0;
          let fp = 0;
          let tn = 0;
          let fn = 0;

          dataset.samples.forEach((sample, i) => {
            const outcome = result.outcomes[i];
            if (!outcome) throw new Error(`missing outcome ${label} index ${i}`);
            const expected = expectedVerdict(sample, saltIdx, activeSlot, executionMode);
            const expectedOutcome =
              sample.ground_truth === 1
                ? expected.drop
                  ? 'TP'
                  : 'FN'
                : expected.drop
                  ? 'FP'
                  : 'TN';
            const at = `${label} ${sample.id}`;
            check(`${at} id`, outcome.id, sample.id);
            check(`${at} outcome`, outcome.outcome, expectedOutcome);
            check(`${at} terminalStage`, outcome.terminalStage, expected.terminalStage);
            check(`${at} tier05 score`, outcome.scores.tier05, sample.oracle.tier05_score);
            check(`${at} tier1LeafClass`, outcome.scores.tier1LeafClass, sample.oracle.tier1_leaf_class);
            check(
              `${at} gbdtMtd score`,
              outcome.scores.gbdtMtd,
              parseInts(sample.oracle.gbdt_score_by_salt)[saltIdx],
            );
            check(`${at} tinyMlp score`, outcome.scores.tinyMlp, sample.oracle.mlp_score);

            // Oracle csv verdict strings must agree with score/threshold.
            const gbdtVerdicts = parseVerdicts(sample.oracle.offline_verdict_gbdt_by_salt);
            const gbdtScoreDrop =
              (parseInts(sample.oracle.gbdt_score_by_salt)[saltIdx] ?? Number.NaN) >
              dataset.thresholds.tau_2_gbdt;
            check(
              `${at} oracle gbdt verdict string`,
              gbdtVerdicts[saltIdx],
              gbdtScoreDrop ? 'DROP' : 'PASS',
            );
            check(
              `${at} oracle mlp verdict string`,
              sample.oracle.offline_verdict_mlp,
              sample.oracle.mlp_score > dataset.thresholds.tau_2_mlp ? 'DROP' : 'PASS',
            );

            // Margin / boundary rule recomputed from the outcome terminal.
            let expectedMargin: number | null = null;
            if (outcome.terminalStage === 'tier05') {
              expectedMargin = outcome.scores.tier05 - dataset.thresholds.tau_05;
            } else if (outcome.terminalStage === 'tier2_gbdt') {
              expectedMargin = outcome.scores.gbdtMtd - dataset.thresholds.tau_2_gbdt;
            } else if (outcome.terminalStage === 'tier2_mlp') {
              expectedMargin = outcome.scores.tinyMlp - dataset.thresholds.tau_2_mlp;
            }
            check(`${at} marginToThreshold`, outcome.marginToThreshold, expectedMargin);
            check(
              `${at} isBoundary`,
              outcome.isBoundary,
              expectedMargin !== null && Math.abs(expectedMargin) <= 25,
            );

            // Directly stored live GBDT oracle at salt 0.
            if (executionMode === 'live_kernel' && activeSlot === 'gbdt' && saltIdx === 0) {
              const predictedDrop = outcome.outcome === 'TP' || outcome.outcome === 'FP';
              check(
                `${at} live_verdict_gbdt_s0`,
                predictedDrop ? 'XDP_DROP' : 'XDP_PASS',
                sample.oracle.live_verdict_gbdt_s0,
              );
              check(
                `${at} live_terminal_gbdt_s0`,
                outcome.terminalStage,
                sample.oracle.live_terminal_gbdt_s0,
              );
            }

            if (expectedOutcome === 'TP') tp += 1;
            else if (expectedOutcome === 'FP') fp += 1;
            else if (expectedOutcome === 'TN') tn += 1;
            else fn += 1;
            expectedFunnel[expectedBucket(expected, sample.oracle.tier1_leaf_class)] += 1;
          });

          // Confusion: exact counts + null-or-finite consistent ratios.
          const confusion = result.confusion;
          expect(confusion.tp).toBe(tp);
          expect(confusion.fp).toBe(fp);
          expect(confusion.tn).toBe(tn);
          expect(confusion.fn).toBe(fn);
          expect(confusion.total).toBe(tp + fp + tn + fn);
          expect(confusion.total).toBe(240);
          expect(confusion.tp + confusion.fp + confusion.tn + confusion.fn).toBe(240);
          expect(confusion.precision).toBe(ratioOrNull(tp, tp + fp));
          expect(confusion.recall).toBe(ratioOrNull(tp, tp + fn));
          expect(confusion.fpr).toBe(ratioOrNull(fp, fp + tn));
          expect(confusion.accuracy).toBe(ratioOrNull(tp + tn, tp + fp + tn + fn));
          for (const ratio of [confusion.precision, confusion.recall, confusion.fpr, confusion.accuracy]) {
            if (ratio !== null) expect(Number.isFinite(ratio)).toBe(true);
          }

          // Funnel: counts sum to total, flat fields mirror counts,
          // percentages are count*100/total (finite, non-null here).
          expect(result.funnel.total).toBe(240);
          let funnelSum = 0;
          for (const bucket of CASCADE_FUNNEL_BUCKETS) {
            expect(result.funnel.counts[bucket]).toBe(expectedFunnel[bucket]);
            expect(result.funnel[bucket]).toBe(expectedFunnel[bucket]);
            expect(result.funnel.percentages[bucket]).toBe(
              (expectedFunnel[bucket] * 100) / 240,
            );
            const pct = result.funnel.percentages[bucket];
            if (pct !== null) expect(Number.isFinite(pct)).toBe(true);
            funnelSum += result.funnel.counts[bucket];
          }
          expect(funnelSum).toBe(240);

          // Histograms: totals, bin sums, recount from outcome scores,
          // and the threshold lying on a bin boundary.
          const histogramCases = [
            { key: 'tier05' as const, threshold: dataset.thresholds.tau_05, pick: (o: (typeof result.outcomes)[number]) => o.scores.tier05 },
            { key: 'gbdt_mtd' as const, threshold: dataset.thresholds.tau_2_gbdt, pick: (o: (typeof result.outcomes)[number]) => o.scores.gbdtMtd },
            { key: 'tiny_mlp_int8' as const, threshold: dataset.thresholds.tau_2_mlp, pick: (o: (typeof result.outcomes)[number]) => o.scores.tinyMlp },
          ];
          for (const { key, threshold, pick } of histogramCases) {
            const histogram = result.histograms[key];
            expect(histogram.model).toBe(key);
            expect(histogram.threshold).toBe(threshold);
            expect(histogram.benignTotal).toBe(72);
            expect(histogram.attackTotal).toBe(168);
            expect(histogram.bins.length).toBe(12);
            expect(histogram.bins[0]?.lower).toBeNull();
            expect(histogram.bins[histogram.bins.length - 1]?.upper).toBeNull();

            let benignSum = 0;
            let attackSum = 0;
            histogram.bins.forEach((bin, bi) => {
              benignSum += bin.benign;
              attackSum += bin.attack;
              // Contiguity: each finite upper is the next bin's lower.
              if (bi + 1 < histogram.bins.length) {
                expect(bin.upper).toBe(histogram.bins[bi + 1]?.lower ?? null);
              }
            });
            expect(benignSum).toBe(72);
            expect(attackSum).toBe(168);

            const thresholdOnBoundary = histogram.bins.some(
              (bin, bi) =>
                bin.upper === threshold &&
                bi + 1 < histogram.bins.length &&
                histogram.bins[bi + 1]?.lower === threshold,
            );
            expect(thresholdOnBoundary).toBe(true);

            // Recount every outcome score into the [lower, upper) bins:
            // each score must land in exactly one bin with matching counts.
            dataset.samples.forEach((sample, i) => {
              const outcome = result.outcomes[i];
              if (!outcome) throw new Error(`missing outcome ${label} index ${i}`);
              const score = pick(outcome);
              let hits = 0;
              for (const bin of histogram.bins) {
                const aboveLower = bin.lower === null || score >= bin.lower;
                const belowUpper = bin.upper === null || score < bin.upper;
                if (aboveLower && belowUpper) hits += 1;
              }
              check(`${label} ${sample.id} histogram ${key} single-bin`, hits, 1);
            });
            histogram.bins.forEach((bin, bi) => {
              let benign = 0;
              let attack = 0;
              dataset.samples.forEach((sample, i) => {
                const outcome = result.outcomes[i];
                if (!outcome) throw new Error(`missing outcome ${label} index ${i}`);
                const score = pick(outcome);
                const inBin =
                  (bin.lower === null || score >= bin.lower) &&
                  (bin.upper === null || score < bin.upper);
                if (!inBin) return;
                if (sample.ground_truth === 0) benign += 1;
                else attack += 1;
              });
              check(`${label} histogram ${key} bin${bi} benign`, bin.benign, benign);
              check(`${label} histogram ${key} bin${bi} attack`, bin.attack, attack);
            });
          }
        }
      }
    }

    expect(mismatches.slice(0, 20)).toEqual([]);
    expect(mismatches.length).toBe(0);
  }, 30000);
});

/* ---------------------------------------------------------------- */
/* MTD salt sweep                                                   */
/* ---------------------------------------------------------------- */

describe('W8A batchReplay: MTD salt sweep', () => {
  it('is deterministic and its per-salt confusions equal runHoldoutBatch', () => {
    for (const executionMode of MODES) {
      const first = runMtdSaltSweep(bundle, dataset, EXPECTED_SALTS, executionMode);
      const second = runMtdSaltSweep(bundle, dataset, EXPECTED_SALTS, executionMode);
      expect(second).toEqual(first);
      expect(JSON.stringify(second)).toBe(JSON.stringify(first));

      expect(first.executionMode).toBe(executionMode);
      expect(first.activeSlot).toBe('gbdt');
      expect(first.salts).toEqual(EXPECTED_SALTS);
      expect(first.totalSamples).toBe(240);
      expect(first.perSalt.length).toBe(4);
      expect(first.entries).toEqual(first.perSalt);

      const recalls: number[] = [];
      const fprs: number[] = [];
      for (const [i, entry] of first.perSalt.entries()) {
        const salt = EXPECTED_SALTS[i] ?? 0;
        expect(entry.salt).toBe(salt);
        expect(entry.epochSalt).toBe(salt);
        expect(entry.saltHex).toBe(`0x${salt.toString(16).padStart(8, '0')}`);

        const batch = runHoldoutBatch(bundle, dataset, {
          activeSlot: 'gbdt',
          epochSalt: salt,
          executionMode,
        });
        expect(entry.confusion).toEqual(batch.confusion);
        expect(entry.tp).toBe(batch.confusion.tp);
        expect(entry.fp).toBe(batch.confusion.fp);
        expect(entry.tn).toBe(batch.confusion.tn);
        expect(entry.fn).toBe(batch.confusion.fn);
        expect(entry.total).toBe(240);
        expect(entry.precision).toBe(batch.confusion.precision);
        expect(entry.recall).toBe(batch.confusion.recall);
        expect(entry.fpr).toBe(batch.confusion.fpr);
        expect(entry.accuracy).toBe(batch.confusion.accuracy);

        if (entry.recall !== null) recalls.push(entry.recall);
        if (entry.fpr !== null) fprs.push(entry.fpr);
      }

      const maxRecall = Math.max(...recalls);
      const minRecall = Math.min(...recalls);
      const maxFpr = Math.max(...fprs);
      const minFpr = Math.min(...fprs);
      expect(first.maxRecall).toBe(maxRecall);
      expect(first.minRecall).toBe(minRecall);
      expect(first.recallDelta).toBe(maxRecall - minRecall);
      expect(first.recallRange).toBe(maxRecall - minRecall);
      expect(first.maxFpr).toBe(maxFpr);
      expect(first.minFpr).toBe(minFpr);
      expect(first.fprDelta).toBe(maxFpr - minFpr);
      expect(first.fprRange).toBe(maxFpr - minFpr);
    }
  }, 30000);
});

/* ---------------------------------------------------------------- */
/* Batch replay: histogram edges + option validation (QA fix B)     */
/* ---------------------------------------------------------------- */

describe('W8A batchReplay: histogram edges + option validation', () => {
  it('buildScoreHistogram handles empty entries with a threshold boundary and zero counts', () => {
    const histogram = buildScoreHistogram('tier05', 100, []);
    expect(histogram.model).toBe('tier05');
    expect(histogram.threshold).toBe(100);
    expect(histogram.benignTotal).toBe(0);
    expect(histogram.attackTotal).toBe(0);
    expect(histogram.bins.length).toBe(12);
    expect(histogram.bins[0]?.lower).toBeNull();
    expect(histogram.bins[histogram.bins.length - 1]?.upper).toBeNull();
    // Threshold is a bin boundary even with no entries (width-1 sides).
    expect(histogram.bins[5]?.upper).toBe(100);
    expect(histogram.bins[6]?.lower).toBe(100);
    for (const bin of histogram.bins) {
      expect(bin.benign).toBe(0);
      expect(bin.attack).toBe(0);
      if (bin.lower !== null) expect(Number.isFinite(bin.lower)).toBe(true);
      if (bin.upper !== null) expect(Number.isFinite(bin.upper)).toBe(true);
    }
  });

  it('buildScoreHistogram places integer, threshold-equal and fractional scores in the containing bin', () => {
    // Integer regression case (width 1 on both sides): 99 -> below bin,
    // 100 (=== threshold, pass side) -> first above bin, 101 -> next above bin.
    const integers = buildScoreHistogram('gbdt_mtd', 100, [
      { score: 99, groundTruth: 0 },
      { score: 100, groundTruth: 1 },
      { score: 101, groundTruth: 1 },
    ]);
    expect(integers.bins[5]).toMatchObject({ benign: 1, attack: 0 });
    expect(integers.bins[6]).toMatchObject({ benign: 0, attack: 1 });
    expect(integers.bins[7]).toMatchObject({ benign: 0, attack: 1 });

    // Fractional below-threshold case: below width is
    // ceil((100 - 89.5) / 6) = 2, so 89.5 belongs to the open-ended
    // first bin and 90 to [90, 92) — the old floor(threshold - 1 - score)
    // indexing misplaced 89.5 one bin up.
    const fractionalEntries = [
      { score: 89.5, groundTruth: 1 },
      { score: 90, groundTruth: 1 },
      { score: 99.5, groundTruth: 0 },
      { score: 100, groundTruth: 0 },
      { score: 100.5, groundTruth: 1 },
      { score: 101, groundTruth: 1 },
    ];
    const fractional = buildScoreHistogram('tiny_mlp_int8', 100, fractionalEntries);
    expect(fractional.benignTotal).toBe(2);
    expect(fractional.attackTotal).toBe(4);
    expect(fractional.bins[0]).toMatchObject({ benign: 0, attack: 1 }); // 89.5
    expect(fractional.bins[1]).toMatchObject({ benign: 0, attack: 1 }); // 90
    expect(fractional.bins[5]).toMatchObject({ benign: 1, attack: 0 }); // 99.5
    // score === threshold lands on the pass/above side, together with 100.5.
    expect(fractional.bins[6]).toMatchObject({ benign: 1, attack: 1 });
    expect(fractional.bins[7]).toMatchObject({ benign: 0, attack: 1 }); // 101

    // Every score lands in exactly one bin; bin sums match the totals.
    for (const entry of fractionalEntries) {
      const hits = fractional.bins.filter(
        (bin) =>
          (bin.lower === null || entry.score >= bin.lower) &&
          (bin.upper === null || entry.score < bin.upper),
      ).length;
      expect(hits).toBe(1);
    }
    expect(fractional.bins.reduce((sum, bin) => sum + bin.benign, 0)).toBe(2);
    expect(fractional.bins.reduce((sum, bin) => sum + bin.attack, 0)).toBe(4);
  });

  it('buildScoreHistogram throws on non-finite inputs and on an out-of-range bin index', () => {
    expect(() => buildScoreHistogram('tier05', Number.NaN, [])).toThrow(/threshold/);
    expect(() =>
      buildScoreHistogram('tier05', 100, [{ score: Number.POSITIVE_INFINITY, groundTruth: 0 }]),
    ).toThrow(/finite/);
    expect(() => buildScoreHistogram('tier05', 100, [{ score: 1, groundTruth: 2 }])).toThrow(
      /groundTruth/,
    );
    // Reachable out-of-range guard: at this magnitude the below-side
    // width computation overflows to a non-finite value, so the computed
    // bin index is not a valid integer and must throw (not clamp).
    expect(() =>
      buildScoreHistogram('tier05', 1e308, [
        { score: -1e308, groundTruth: 0 },
        { score: 1e308, groundTruth: 1 },
      ]),
    ).toThrow(/bin index/);
  });

  it('runHoldoutBatch rejects non-finite epochSalt / boundaryWindow and invalid slot/mode', () => {
    const base: BatchExecutionMode = 'offline_cascade';
    expect(() =>
      runHoldoutBatch(bundle, dataset, { activeSlot: 'gbdt', epochSalt: Number.NaN, executionMode: base }),
    ).toThrow(/epochSalt/);
    expect(() =>
      runHoldoutBatch(bundle, dataset, {
        activeSlot: 'gbdt',
        epochSalt: Number.POSITIVE_INFINITY,
        executionMode: base,
      }),
    ).toThrow(/epochSalt/);
    for (const boundaryWindow of [Number.NaN, Number.POSITIVE_INFINITY, -1]) {
      expect(() =>
        runHoldoutBatch(bundle, dataset, {
          activeSlot: 'gbdt',
          epochSalt: 0,
          executionMode: base,
          boundaryWindow,
        }),
      ).toThrow(/boundaryWindow/);
    }
    expect(() =>
      runHoldoutBatch(bundle, dataset, {
        activeSlot: 'bogus' as unknown as ActiveSlot,
        epochSalt: 0,
        executionMode: base,
      }),
    ).toThrow(/activeSlot/);
    expect(() =>
      runHoldoutBatch(bundle, dataset, {
        activeSlot: 'gbdt',
        epochSalt: 0,
        executionMode: 'bogus' as unknown as BatchExecutionMode,
      }),
    ).toThrow(/executionMode/);
  });

  it('runMtdSaltSweep rejects non-finite salts and invalid mode before normalizing', () => {
    expect(() => runMtdSaltSweep(bundle, dataset, [0, Number.NaN], 'offline_cascade')).toThrow(
      /salts\[1\]/,
    );
    expect(() =>
      runMtdSaltSweep(bundle, dataset, [Number.POSITIVE_INFINITY], 'offline_cascade'),
    ).toThrow(/salts\[0\]/);
    expect(() =>
      runMtdSaltSweep(bundle, dataset, [0], 'bogus' as unknown as BatchExecutionMode),
    ).toThrow(/executionMode/);
  });

  it('custom boundaryWindow only changes isBoundary flags, exactly per |margin| <= window', () => {
    const baseOpts = {
      activeSlot: 'gbdt' as ActiveSlot,
      epochSalt: 0,
      executionMode: 'offline_cascade' as BatchExecutionMode,
    };
    const reference = runHoldoutBatch(bundle, dataset, baseOpts);
    for (const boundaryWindow of [0, 0.5, 25, 1000000]) {
      const result = runHoldoutBatch(bundle, dataset, { ...baseOpts, boundaryWindow });
      expect(result.options.boundaryWindow).toBe(boundaryWindow);
      expect(result.confusion).toEqual(reference.confusion);
      expect(result.outcomes.length).toBe(reference.outcomes.length);
      result.outcomes.forEach((outcome, i) => {
        const ref = reference.outcomes[i];
        if (!ref) throw new Error(`missing reference outcome ${i}`);
        expect(outcome.id).toBe(ref.id);
        expect(outcome.outcome).toBe(ref.outcome);
        expect(outcome.terminalStage).toBe(ref.terminalStage);
        expect(outcome.marginToThreshold).toBe(ref.marginToThreshold);
        expect(outcome.scores).toEqual(ref.scores);
        expect(outcome.isBoundary).toBe(
          outcome.marginToThreshold !== null &&
            Math.abs(outcome.marginToThreshold) <= boundaryWindow,
        );
      });
    }
  });

  it('empty dataset yields zero totals, null ratios and empty histograms (batch and sweep)', () => {
    const emptyDataset: HoldoutReplayDataset = { ...dataset, samples: [] };
    const result = runHoldoutBatch(bundle, emptyDataset, {
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    expect(result.total).toBe(0);
    expect(result.outcomes).toEqual([]);
    expect(result.confusion).toEqual({
      tp: 0,
      fp: 0,
      tn: 0,
      fn: 0,
      total: 0,
      precision: null,
      recall: null,
      fpr: null,
      accuracy: null,
    });
    expect(result.funnel.total).toBe(0);
    for (const bucket of CASCADE_FUNNEL_BUCKETS) {
      expect(result.funnel.counts[bucket]).toBe(0);
      expect(result.funnel[bucket]).toBe(0);
      expect(result.funnel.percentages[bucket]).toBeNull();
    }
    const expectedThresholds = {
      tier05: dataset.thresholds.tau_05,
      gbdt_mtd: dataset.thresholds.tau_2_gbdt,
      tiny_mlp_int8: dataset.thresholds.tau_2_mlp,
    } as const;
    for (const key of Object.keys(expectedThresholds) as (keyof typeof expectedThresholds)[]) {
      const histogram = result.histograms[key];
      expect(histogram.threshold).toBe(expectedThresholds[key]);
      expect(histogram.benignTotal).toBe(0);
      expect(histogram.attackTotal).toBe(0);
      expect(histogram.bins.length).toBe(12);
      expect(histogram.bins.reduce((sum, bin) => sum + bin.benign + bin.attack, 0)).toBe(0);
    }

    const sweep = runMtdSaltSweep(bundle, emptyDataset, [0, 0xdeadbeef], 'offline_cascade');
    expect(sweep.totalSamples).toBe(0);
    expect(sweep.perSalt.length).toBe(2);
    for (const entry of sweep.perSalt) {
      expect(entry.total).toBe(0);
      expect(entry.recall).toBeNull();
      expect(entry.fpr).toBeNull();
      expect(entry.confusion.accuracy).toBeNull();
    }
    expect(sweep.maxRecall).toBeNull();
    expect(sweep.minRecall).toBeNull();
    expect(sweep.recallDelta).toBeNull();
    expect(sweep.maxFpr).toBeNull();
    expect(sweep.minFpr).toBeNull();
    expect(sweep.fprDelta).toBeNull();

    // Finite fractional salts/windows stay accepted (normalized as before).
    const fractionalOpts = runHoldoutBatch(bundle, emptyDataset, {
      activeSlot: 'mlp',
      epochSalt: 1.9,
      executionMode: 'live_kernel',
      boundaryWindow: 0.5,
    });
    expect(fractionalOpts.options.epochSalt).toBe(1);
    expect(fractionalOpts.options.boundaryWindow).toBe(0.5);
  });
});

/* ---------------------------------------------------------------- */
/* Perturbation lab                                                 */
/* ---------------------------------------------------------------- */

describe('W8A perturbationLab: PRNG + seed helpers', () => {
  it('mulberry32 is deterministic, in [0,1), and seed-sensitive; seeds render canonically', () => {
    const a1 = mulberry32(42);
    const a2 = mulberry32(42);
    const b = mulberry32(43);
    const seqA1 = [a1(), a1(), a1(), a1(), a1()];
    const seqA2 = [a2(), a2(), a2(), a2(), a2()];
    const seqB = [b(), b(), b(), b(), b()];
    expect(seqA1).toEqual(seqA2);
    expect(seqA1).not.toEqual(seqB);
    for (const value of [...seqA1, ...seqB]) {
      expect(value).toBeGreaterThanOrEqual(0);
      expect(value).toBeLessThan(1);
    }

    expect(formatSeedHex(0)).toBe('0x00000000');
    expect(formatSeedHex(0x3c6ef372)).toBe('0x3c6ef372');
    expect(formatSeedHex(0xdeadbeef)).toBe('0xdeadbeef');
    expect(formatSeedHex(0xffffffff)).toBe('0xffffffff');
    expect(formatSeedHex(1)).toBe('0x00000001');
  });

  it('createRandomSeed returns nonzero u32 values', () => {
    for (let i = 0; i < 20; i++) {
      const seed = createRandomSeed();
      expect(Number.isInteger(seed)).toBe(true);
      expect(seed).toBeGreaterThan(0);
      expect(seed).toBeLessThan(4294967296);
      expect(formatSeedHex(seed)).toMatch(/^0x[0-9a-f]{8}$/);
    }
  });
});

describe('W8A perturbationLab: feature invariant validator', () => {
  it('accepts a clean real vector and rejects known bad vectors', () => {
    // Find a real base row that already satisfies every invariant.
    // (Some real periodic rows carry an EWMA value outside the
    // window range; repaired perturbed vectors must still pass.)
    const goodIndex = dataset.samples.findIndex(
      (s) => validateFeatureInvariants(s.features).ok,
    );
    expect(goodIndex).toBeGreaterThanOrEqual(0);
    const goodSample = dataset.samples[goodIndex];
    if (!goodSample) throw new Error('missing good sample');
    const good = [...goodSample.features];
    const goodReport = validateFeatureInvariants(good);
    expect(goodReport.ok).toBe(true);
    expect(goodReport.featureCount).toBe(30);
    expect(goodReport.violations).toEqual([]);

    const codesOf = (features: readonly number[]): string[] =>
      validateFeatureInvariants(features).violations.map((v) => v.code);

    // Negative value.
    const negative = [...good];
    negative[12] = -1;
    expect(validateFeatureInvariants(negative).ok).toBe(false);
    expect(codesOf(negative)).toContain('FEATURE_VALUE');

    // Non-finite / non-integer values.
    const nanVector = [...good];
    nanVector[0] = Number.NaN;
    expect(validateFeatureInvariants(nanVector).ok).toBe(false);
    expect(codesOf(nanVector)).toContain('FEATURE_VALUE');
    const fractional = [...good];
    fractional[7] = 1.5;
    expect(validateFeatureInvariants(fractional).ok).toBe(false);
    expect(codesOf(fractional)).toContain('FEATURE_VALUE');

    // Bad packet-length span: f4 !== f3 - f2.
    const badSpan = [...good];
    badSpan[4] = (badSpan[4] ?? 0) + 1;
    expect(validateFeatureInvariants(badSpan).ok).toBe(false);
    expect(codesOf(badSpan)).toContain('WIN_PKT_LEN_SPAN');

    // Bad flags: f13 above f6.
    const badFlags = [...good];
    badFlags[13] = (badFlags[6] ?? 0) + 1;
    expect(validateFeatureInvariants(badFlags).ok).toBe(false);
    expect(codesOf(badFlags)).toContain('WIN_PSH_CNT_RANGE');

    // Bad asymmetry ratio.
    const badRatio = [...good];
    badRatio[17] = (badRatio[17] ?? 0) + 1;
    expect(codesOf(badRatio)).toContain('WIN_ASYM_RATIO');

    // Wrong length.
    const shortReport = validateFeatureInvariants(good.slice(0, 29));
    expect(shortReport.ok).toBe(false);
    expect(shortReport.featureCount).toBe(29);
    expect(shortReport.violations.map((v) => v.code)).toContain('FEATURE_LENGTH');

    // Violation shape: code/message strings, feature index or null.
    for (const violation of validateFeatureInvariants(badSpan).violations) {
      expect(typeof violation.code).toBe('string');
      expect(typeof violation.message).toBe('string');
      expect(violation.feature === null || Number.isInteger(violation.feature)).toBe(true);
    }
  });

  it('repairs periodic base rows into invariant-clean vectors', () => {
    const periodicIndex = dataset.samples.findIndex(
      (s) => s.kernel_dispatch_stage === 'window_periodic',
    );
    expect(periodicIndex).toBeGreaterThanOrEqual(0);
    for (const level of LEVELS) {
      const result = generatePerturbedSample(bundle, dataset, {
        level,
        seed: 99,
        baseSampleIndex: periodicIndex,
      });
      expect(result.invariants.ok).toBe(true);
      expect(result.baseSample.id).toBe(dataset.samples[periodicIndex]?.id);
    }
  });

  it('rejects empty-window, IAT/duration, small-packet, single-packet, flag-order, server, DNS, rate/fanout and cumulative violations', () => {
    const goodIndex = dataset.samples.findIndex(
      (s) => validateFeatureInvariants(s.features).ok,
    );
    expect(goodIndex).toBeGreaterThanOrEqual(0);
    const goodSample = dataset.samples[goodIndex];
    if (!goodSample) throw new Error('missing good sample');
    const good = [...goodSample.features];
    const goodF6 = good[6] ?? 0;
    const goodF15 = good[15] ?? 0;
    const asymFor = (f6: number, f15: number): number => Math.floor((f6 * 100) / (f15 + 1));

    const mutated = (assignments: readonly (readonly [number, number])[]): number[] => {
      const vector = [...good];
      for (const [index, value] of assignments) vector[index] = value;
      return vector;
    };
    const codesOf = (features: readonly number[]): string[] =>
      validateFeatureInvariants(features).violations.map((v) => v.code);
    const expectCode = (
      assignments: readonly (readonly [number, number])[],
      code: string,
    ): void => {
      const report = validateFeatureInvariants(mutated(assignments));
      expect(report.ok).toBe(false);
      expect(report.violations.map((v) => v.code)).toContain(code);
    };

    // Empty window (QA fix B-1): f6 === 0 with nonzero window statistics
    // is impossible; every one of f0..f5 must be flagged.
    const emptyWindow = validateFeatureInvariants(
      mutated([
        [6, 0],
        [0, 9999],
        [1, 60],
        [2, 50],
        [3, 80],
        [4, 30],
        [5, 1],
      ]),
    );
    expect(emptyWindow.ok).toBe(false);
    expect(
      emptyWindow.violations
        .filter((v) => v.code === 'EMPTY_WINDOW_ZERO')
        .map((v) => v.feature)
        .sort((a, b) => (a ?? -1) - (b ?? -1)),
    ).toEqual([0, 1, 2, 3, 4, 5]);

    // The clean empty window (all-zero window group, minimal rates) passes.
    const cleanEmpty: number[] = new Array<number>(30).fill(0);
    cleanEmpty[26] = 1;
    cleanEmpty[27] = 1;
    expect(validateFeatureInvariants(cleanEmpty).ok).toBe(true);

    // IAT family.
    expectCode([[9, (good[10] ?? 0) + 10]], 'WIN_IAT_ORDER');
    expectCode([[8, (good[10] ?? 0) + 5]], 'EWMA_IAT_RANGE');
    expectCode([[11, (good[11] ?? 0) + 1]], 'WIN_IAT_SPAN');
    expectCode(
      [
        [6, 3],
        [9, 10],
        [10, 20],
        [11, 10],
        [8, 15],
        [7, 0],
        [17, asymFor(3, goodF15)],
      ],
      'WIN_DURATION_MIN',
    );
    expectCode(
      [
        [6, 3],
        [9, 10],
        [10, 20],
        [11, 10],
        [8, 15],
        [7, 999999],
        [17, asymFor(3, goodF15)],
      ],
      'WIN_DURATION_MAX',
    );
    expectCode(
      [
        [6, 1],
        [7, 5],
      ],
      'WIN_DURATION_ZERO',
    );

    // Small-packet family (f6 fixed at 2 so the rules are determinate).
    const asym2 = asymFor(2, goodF15);
    expectCode(
      [
        [6, 2],
        [2, 50],
        [3, 80],
        [1, 60],
        [4, 30],
        [0, 120],
        [5, 0],
        [17, asym2],
      ],
      'SMALL_PKT_ALL',
    );
    expectCode(
      [
        [6, 2],
        [2, 150],
        [3, 200],
        [1, 175],
        [4, 50],
        [0, 350],
        [5, 1],
        [17, asym2],
      ],
      'SMALL_PKT_NONE',
    );
    expectCode(
      [
        [6, 2],
        [2, 150],
        [3, 200],
        [1, 175],
        [4, 50],
        [0, 350],
        [5, 1],
        [17, asym2],
      ],
      'SMALL_PKT_MIN_LEN',
    );
    expectCode(
      [
        [6, 2],
        [2, 50],
        [3, 200],
        [1, 100],
        [4, 150],
        [0, 250],
        [5, 2],
        [17, asym2],
      ],
      'SMALL_PKT_MIXED',
    );
    expectCode([[5, goodF6 + 1]], 'WIN_SMALL_PKT_CNT_RANGE');

    // Single-packet family: f6 === 1 breaks every single-packet equality.
    const singleReport = validateFeatureInvariants(
      mutated([
        [6, 1],
        [2, 50],
        [3, 80],
        [1, 60],
        [4, 30],
        [0, 9999],
        [5, 1],
        [17, asymFor(1, goodF15)],
      ]),
    );
    expect(singleReport.ok).toBe(false);
    const singleCodes = singleReport.violations.map((v) => v.code);
    expect(singleCodes).toContain('SINGLE_PKT_MIN_MAX');
    expect(singleCodes).toContain('SINGLE_PKT_BYTES');
    expect(singleCodes).toContain('SINGLE_PKT_SPAN');
    expect(singleCodes).toContain('SINGLE_PKT_SMALL_CNT');

    // Flag order (distinct from flag ranges): f13 within [0, f6] but above f25.
    expectCode(
      [
        [6, 2],
        [13, 2],
        [25, 0],
        [14, 0],
        [17, asym2],
      ],
      'WIN_PSH_CTRL_ORDER',
    );

    // Server-window zero rule.
    expectCode(
      [
        [15, 0],
        [16, 5],
        [17, goodF6 * 100],
      ],
      'WIN_SRV_BYTES_ZERO',
    );

    // DNS entropy-zero rule.
    expectCode(
      [
        [23, 1],
        [24, 50],
      ],
      'DNS_QNAME_ENTROPY_ZERO',
    );

    // Cross-flow rate / fanout bounds.
    expectCode([[26, 0]], 'SRC_FLOW_RATE_MIN');
    expectCode([[27, 0]], 'SRC_DPORT_FANOUT_RANGE');
    expectCode([[27, 65]], 'SRC_DPORT_FANOUT_RANGE');

    // Cumulative up/down ratio family.
    expectCode(
      [
        [28, 0],
        [29, 5],
      ],
      'FLOW_CUM_UP_DOWN_ZERO',
    );
    expectCode(
      [
        [28, 10],
        [29, 1001],
      ],
      'FLOW_CUM_UP_DOWN_BOUND',
    );
    expectCode(
      [
        [28, 1000000],
        [29, 1000001],
      ],
      'FLOW_CUM_UP_DOWN_RANGE',
    );
  });

  it('generator repairs a synthetic f6 === 0 empty-window base into a clean empty window', () => {
    const goodIndex = dataset.samples.findIndex(
      (s) => validateFeatureInvariants(s.features).ok,
    );
    expect(goodIndex).toBeGreaterThanOrEqual(0);
    const goodSample = dataset.samples[goodIndex];
    if (!goodSample) throw new Error('missing good sample');
    const syntheticFeatures = [...goodSample.features];
    syntheticFeatures[0] = 9999;
    syntheticFeatures[1] = 60;
    syntheticFeatures[2] = 50;
    syntheticFeatures[3] = 80;
    syntheticFeatures[4] = 30;
    syntheticFeatures[5] = 1;
    syntheticFeatures[6] = 0;
    // The synthetic base itself is rejected by the new empty-window rule...
    expect(validateFeatureInvariants(syntheticFeatures).ok).toBe(false);
    expect(
      validateFeatureInvariants(syntheticFeatures).violations.map((v) => v.code),
    ).toContain('EMPTY_WINDOW_ZERO');

    // ...but generation repairs it to a clean empty window.
    const syntheticSample: HoldoutSample = {
      ...goodSample,
      id: 'synthetic-empty-window',
      features: syntheticFeatures,
    };
    const syntheticDataset: HoldoutReplayDataset = {
      ...dataset,
      samples: [syntheticSample],
    };
    for (const level of LEVELS) {
      const result = generatePerturbedSample(bundle, syntheticDataset, {
        level,
        seed: 7,
        baseSampleIndex: 0,
      });
      expect(result.baseSample.id).toBe('synthetic-empty-window');
      expect(result.invariants.ok).toBe(true);
      expect(result.perturbedFeatures.slice(0, 7)).toEqual([0, 0, 0, 0, 0, 0, 0]);
      expect(result.perturbedFeatures.slice(7, 12)).toEqual([0, 0, 0, 0, 0]);
    }
  });
});

describe('W8A perturbationLab: generation stress + determinism', () => {
  it(
    '300 seeds x 3 levels: invariants hold 900/900, vectors distinct per level, scores match direct eval',
    () => {
      for (const level of LEVELS) {
        const seen = new Set<string>();
        for (let seed = 1; seed <= 300; seed++) {
          const result = generatePerturbedSample(bundle, dataset, { level, seed });

          expect(result.level).toBe(level);
          expect(result.seed).toBe(seed);
          expect(result.seedHex).toBe(formatSeedHex(seed));
          expect(result.invariants.ok).toBe(true);
          expect(result.invariants.featureCount).toBe(30);
          expect(result.invariants.violations).toEqual([]);

          expect(result.perturbedFeatures.length).toBe(30);
          for (const value of result.perturbedFeatures) {
            expect(Number.isFinite(value)).toBe(true);
            expect(Number.isInteger(value)).toBe(true);
            expect(value).toBeGreaterThanOrEqual(0);
            expect(value).toBeLessThanOrEqual(2147483647);
          }
          seen.add(JSON.stringify(result.perturbedFeatures));

          // Deltas: length, keys, and exact arithmetic vs base features.
          expect(result.featureDeltas.length).toBe(30);
          result.featureDeltas.forEach((delta, i) => {
            expect(delta.index).toBe(i);
            expect(delta.key).toBe(`f${i}`);
            expect(delta.before).toBe(result.baseSample.features[i]);
            expect(delta.after).toBe(result.perturbedFeatures[i]);
            expect(delta.delta).toBe(delta.after - delta.before);
          });

          // Fixed structural choices: f6 and f21..f23 kept, dispatch fixed offline.
          expect(result.perturbedFeatures[6]).toBe(result.baseSample.features[6]);
          expect(result.perturbedFeatures[21]).toBe(result.baseSample.features[21]);
          expect(result.perturbedFeatures[22]).toBe(result.baseSample.features[22]);
          expect(result.perturbedFeatures[23]).toBe(result.baseSample.features[23]);
          expect(result.baseEval.dispatchStage).toBeNull();
          expect(result.perturbedEval.dispatchStage).toBeNull();

          // Verdict flags consistent with the evaluations.
          expect(typeof result.flippedVerdict).toBe('boolean');
          expect(typeof result.tier2Disagreement).toBe('boolean');
          expect(result.flippedVerdict).toBe(
            result.baseEval.activeVerdict !== result.perturbedEval.activeVerdict,
          );
          expect(result.tier2Disagreement).toBe(
            result.perturbedEval.gbdtVerdict !== result.perturbedEval.mlpVerdict,
          );

          // Raw scores equal direct engine evaluations (default salt 0).
          assertEvalMatchesDirect(
            result.baseEval,
            result.baseSample.features,
            result.baseSample.flow_key_hex,
            0,
          );
          assertEvalMatchesDirect(
            result.perturbedEval,
            result.perturbedFeatures,
            result.baseSample.flow_key_hex,
            0,
          );
        }
        expect(seen.size).toBe(300);
      }
    },
    30000,
  );

  it('identical seed + options give JSON-identical results; live/mlp options evaluate consistently', () => {
    const repeatCases: {
      level: PerturbationLevel;
      seed: number;
      activeSlot?: ActiveSlot;
      epochSalt?: number;
      executionMode?: BatchExecutionMode;
    }[] = [
      { level: 'mild', seed: 42 },
      { level: 'severe', seed: 7, activeSlot: 'mlp', epochSalt: 0xdeadbeef, executionMode: 'live_kernel' },
      { level: 'moderate', seed: 123456, activeSlot: 'gbdt', epochSalt: 0x3c6ef372, executionMode: 'live_kernel' },
    ];
    for (const opts of repeatCases) {
      const first = generatePerturbedSample(bundle, dataset, opts);
      const second = generatePerturbedSample(bundle, dataset, opts);
      expect(JSON.stringify(second)).toBe(JSON.stringify(first));
      expect(second).toEqual(first);
    }

    // Live mode + MLP slot: dispatch stage is preserved by the fixed
    // pkt_idx / f21..f23, and scores match direct eval at the salt.
    for (const level of LEVELS) {
      for (const seed of [1, 2, 3, 42, 300]) {
        const result = generatePerturbedSample(bundle, dataset, {
          level,
          seed,
          activeSlot: 'mlp',
          epochSalt: 0xdeadbeef,
          executionMode: 'live_kernel',
        });
        expect(result.invariants.ok).toBe(true);
        expect(result.perturbedEval.executionMode).toBe('live_kernel');
        expect(result.perturbedEval.activeSlot).toBe('mlp');
        expect(result.perturbedEval.epochSalt).toBe(0xdeadbeef);
        expect(result.perturbedEval.dispatchStage).toBe(recomputeDispatch(result.baseSample));
        expect(result.perturbedEval.dispatchStage).toBe(result.baseEval.dispatchStage);
        assertEvalMatchesDirect(
          result.baseEval,
          result.baseSample.features,
          result.baseSample.flow_key_hex,
          0xdeadbeef,
        );
        assertEvalMatchesDirect(
          result.perturbedEval,
          result.perturbedFeatures,
          result.baseSample.flow_key_hex,
          0xdeadbeef,
        );
      }
    }
  });

  it('rejects invalid perturbation options', () => {
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'extreme' as PerturbationLevel, seed: 1 }),
    ).toThrow();
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'mild', seed: 1, baseSampleIndex: -1 }),
    ).toThrow();
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'mild', seed: 1, baseSampleIndex: 240 }),
    ).toThrow();
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'mild', seed: 1, baseSampleIndex: 1.5 }),
    ).toThrow();
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'mild', seed: 1, baseSampleIndex: Number.NaN }),
    ).toThrow(/baseSampleIndex/);

    // Non-finite seed / epochSalt.
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'mild', seed: Number.NaN }),
    ).toThrow(/seed/);
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'mild', seed: Number.POSITIVE_INFINITY }),
    ).toThrow(/seed/);
    expect(() =>
      generatePerturbedSample(bundle, dataset, { level: 'mild', seed: 1, epochSalt: Number.NaN }),
    ).toThrow(/epochSalt/);
    expect(() =>
      generatePerturbedSample(bundle, dataset, {
        level: 'severe',
        seed: 1,
        epochSalt: Number.NEGATIVE_INFINITY,
      }),
    ).toThrow(/epochSalt/);

    // Invalid active slot / execution mode (runtime values outside the unions).
    expect(() =>
      generatePerturbedSample(bundle, dataset, {
        level: 'mild',
        seed: 1,
        activeSlot: 'bogus' as unknown as ActiveSlot,
      }),
    ).toThrow(/activeSlot/);
    expect(() =>
      generatePerturbedSample(bundle, dataset, {
        level: 'mild',
        seed: 1,
        executionMode: 'bogus' as unknown as BatchExecutionMode,
      }),
    ).toThrow(/executionMode/);

    // Empty dataset has no base sample to draw from.
    const emptyDataset: HoldoutReplayDataset = { ...dataset, samples: [] };
    expect(() => generatePerturbedSample(bundle, emptyDataset, { level: 'mild', seed: 1 })).toThrow(
      /non-empty/,
    );
  });
});

/* ---------------------------------------------------------------- */
/* W8D stratified batch generator                                    */
/* ---------------------------------------------------------------- */

describe('W8D perturbationLab: generatePerturbationBatch', () => {
  const batchOpts = (
    level: PerturbationLevel,
    batchSeed: number,
    extra: Partial<PerturbationBatchOptions> = {},
  ): PerturbationBatchOptions => ({
    level,
    batchSeed,
    activeSlot: 'gbdt',
    epochSalt: 0,
    executionMode: 'offline_cascade',
    ...extra,
  });

  const checkSummary = (
    batch: PerturbationBatchResult,
    opts: PerturbationBatchOptions,
  ): void => {
    expect(batch.level).toBe(opts.level);
    expect(batch.batchSeed).toBe(opts.batchSeed >>> 0);
    expect(batch.batchSeedHex).toBe(formatSeedHex(opts.batchSeed));
    expect(batch.count).toBe(10);
    expect(batch.activeSlot).toBe(opts.activeSlot);
    expect(batch.epochSalt).toBe(opts.epochSalt >>> 0);
    expect(batch.executionMode).toBe(opts.executionMode);
    expect(batch.results).toHaveLength(10);
    expect(batch.flows).toEqual(batch.results);
    expect(batch.results).toBe(batch.flows);

    const baseIds = batch.results.map((r) => r.baseSample.id);
    expect(new Set(baseIds).size).toBe(10);
    const seeds = batch.results.map((r) => r.seed);
    expect(new Set(seeds).size).toBe(10);
    let benign = 0;
    let attack = 0;
    const attacksByFamily: Record<string, number> = {};
    for (const r of batch.results) {
      expect(r.invariants.ok).toBe(true);
      expect(r.invariants.featureCount).toBe(30);
      expect(r.invariants.violations).toEqual([]);
      expect(r.baseSample.ground_truth).toBe(
        r.perturbedFeatures === undefined ? NaN : r.baseSample.ground_truth,
      );
      if (r.baseSample.ground_truth === 0) benign += 1;
      else {
        attack += 1;
        attacksByFamily[r.baseSample.family] = (attacksByFamily[r.baseSample.family] ?? 0) + 1;
      }
    }
    expect(benign).toBe(3);
    expect(attack).toBe(7);
    // Attack flows span all three available families in every 10-flow batch.
    expect(Object.keys(attacksByFamily).sort()).toEqual([
      'availability_dos',
      'confidentiality_exfil_c2',
      'integrity_scan_abuse',
    ]);
    expect(Math.max(...Object.values(attacksByFamily))).toBeLessThanOrEqual(3);

    const s = batch.summary;
    expect(s.totalFlows).toBe(10);
    expect(s.totalAttacks).toBe(7);
    expect(s.totalBenign).toBe(3);
    expect(s.allInvariantsOk).toBe(true);
    expect(s.invariantsPassed).toBe(10);
    expect(s.invariantsTotal).toBe(10);

    let blocked = 0;
    let passed = 0;
    let flips = 0;
    let disagree = 0;
    let t05d = 0;
    let t05p = 0;
    let t1b = 0;
    let t1a = 0;
    let t2p = 0;
    let t2d = 0;
    let deferred = 0;
    for (const r of batch.results) {
      const dropped = r.perturbedEval.activeVerdict === 'XDP_DROP';
      if (r.baseSample.ground_truth === 1 && dropped) blocked += 1;
      if (r.baseSample.ground_truth === 0 && !dropped) passed += 1;
      if (r.flippedVerdict) flips += 1;
      if (r.tier2Disagreement) disagree += 1;
      const st = r.perturbedEval.terminalStage;
      if (st === 'tier05') {
        if (dropped) t05d += 1;
        else t05p += 1;
      } else if (st === 'tier1') {
        if (dropped) t1a += 1;
        else t1b += 1;
      } else if (st === 'tier2_gbdt' || st === 'tier2_mlp') {
        if (dropped) t2d += 1;
        else t2p += 1;
      } else if (st === 'entry_unevaluated_pass') {
        deferred += 1;
      }
    }
    expect(s.attacksBlocked).toBe(blocked);
    expect(s.benignPassed).toBe(passed);
    expect(s.flippedCount).toBe(flips);
    expect(s.disagreementCount).toBe(disagree);
    expect(s.tier05Drop).toBe(t05d);
    expect(s.tier05Pass).toBe(t05p);
    expect(s.tier1ClearBenign).toBe(t1b);
    expect(s.tier1ClearAttack).toBe(t1a);
    expect(s.tier2Pass).toBe(t2p);
    expect(s.tier2Drop).toBe(t2d);
    expect(s.deferredPass).toBe(deferred);
    expect(s.earlyExitCount).toBe(t05d + t05p + t1b + t1a);
    expect(s.tier2Count).toBe(t2p + t2d);
    expect(
      t05d + t05p + t1b + t1a + t2p + t2d + deferred,
    ).toBe(10);
  };

  it('50 random batch seeds x 3 levels: 10 flows, 3 Benign + 7 Attack across families, exact summary arithmetic', () => {
    for (const level of LEVELS) {
      for (let k = 0; k < 50; k++) {
        const batchSeed = (0x9e3779b9 + k * 2654435761) >>> 0;
        const opts = batchOpts(level, batchSeed);
        const batch = generatePerturbationBatch(bundle, dataset, opts);
        checkSummary(batch, opts);
        // Each flow equals generatePerturbedSample for its seed/base index.
        for (const r of batch.results) {
          const baseIdx = dataset.samples.findIndex((x) => x.id === r.baseSample.id);
          const one = generatePerturbedSample(bundle, dataset, {
            level,
            seed: r.seed,
            baseSampleIndex: baseIdx,
            activeSlot: opts.activeSlot,
            epochSalt: opts.epochSalt,
            executionMode: opts.executionMode,
          });
          expect(r.perturbedFeatures).toEqual(one.perturbedFeatures);
          expect(r.perturbedEval).toEqual(one.perturbedEval);
        }
      }
    }
  }, 30000);

  it('identical batchSeed is byte-identical; different batchSeeds yield different base mixes/perturbations', () => {
    for (const level of LEVELS) {
      const opts = batchOpts(level, 42);
      const a = generatePerturbationBatch(bundle, dataset, opts);
      const b = generatePerturbationBatch(bundle, dataset, opts);
      expect(JSON.stringify(b)).toBe(JSON.stringify(a));
      expect(b).toEqual(a);
    }
    const a = generatePerturbationBatch(bundle, dataset, batchOpts('mild', 1));
    const b = generatePerturbationBatch(bundle, dataset, batchOpts('mild', 2));
    expect(JSON.stringify(a.flows)).not.toBe(JSON.stringify(b.flows));
    expect(a.flows.map((r) => r.seed)).not.toEqual(b.flows.map((r) => r.seed));
    expect(a.flows.map((r) => JSON.stringify(r.perturbedFeatures))).not.toEqual(
      b.flows.map((r) => JSON.stringify(r.perturbedFeatures)),
    );
  });

  it('respects activeSlot / epochSalt / executionMode and sums routing buckets to 10 in both modes', () => {
    for (const level of LEVELS) {
      for (const executionMode of MODES) {
        for (const activeSlot of SLOTS) {
          const opts = batchOpts(level, 0xdeadbeef, {
            activeSlot,
            epochSalt: 0xdeadbeef,
            executionMode,
          });
          const batch = generatePerturbationBatch(bundle, dataset, opts);
          checkSummary(batch, opts);
          for (const r of batch.results) {
            expect(r.perturbedEval.activeSlot).toBe(activeSlot);
            expect(r.perturbedEval.epochSalt).toBe(0xdeadbeef >>> 0);
            expect(r.perturbedEval.executionMode).toBe(executionMode);
            if (executionMode === 'live_kernel') {
              expect(r.perturbedEval.dispatchStage).not.toBeNull();
            } else {
              expect(r.perturbedEval.dispatchStage).toBeNull();
            }
          }
          if (executionMode === 'live_kernel') {
            expect(batch.summary.deferredPass).toBeGreaterThan(0);
          } else {
            expect(batch.summary.deferredPass).toBe(0);
          }
        }
      }
    }
  }, 30000);

  it('rejects invalid batch options', () => {
    const base = batchOpts('mild', 1);
    expect(() => generatePerturbationBatch(bundle, { ...dataset, samples: [] }, base)).toThrow(/non-empty/);
    expect(() =>
      generatePerturbationBatch(bundle, dataset, { ...base, level: 'bogus' as PerturbationLevel }),
    ).toThrow(/level/);
    expect(() => generatePerturbationBatch(bundle, dataset, { ...base, batchSeed: Number.NaN })).toThrow(
      /batchSeed/,
    );
    expect(() => generatePerturbationBatch(bundle, dataset, { ...base, count: 0 })).toThrow(/count/);
    expect(() => generatePerturbationBatch(bundle, dataset, { ...base, count: 1.5 })).toThrow(/count/);
    expect(() =>
      generatePerturbationBatch(bundle, dataset, { ...base, activeSlot: 'bogus' as ActiveSlot }),
    ).toThrow(/activeSlot/);
    expect(() =>
      generatePerturbationBatch(bundle, dataset, { ...base, epochSalt: Number.POSITIVE_INFINITY }),
    ).toThrow(/epochSalt/);
    expect(() =>
      generatePerturbationBatch(bundle, dataset, {
        ...base,
        executionMode: 'bogus' as BatchExecutionMode,
      }),
    ).toThrow(/executionMode/);
    const onlyBenign: HoldoutReplayDataset = {
      ...dataset,
      samples: dataset.samples.filter((s) => s.ground_truth === 0),
    };
    expect(() => generatePerturbationBatch(bundle, onlyBenign, base)).toThrow(/benign and attack/);
  });
});
