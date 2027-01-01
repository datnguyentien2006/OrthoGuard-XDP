import {
  evalGbdtMtd,
  evalTier05,
  evalTier1,
  evalTinyMlpInt8,
  runCascade,
  runKernelPacket,
} from './ogEval';
import type {
  BatchExecutionMode,
  BatchReplayOptions,
  BatchReplayResult,
  BatchSampleOutcome,
  CascadeFunnel,
  CascadeVerdict,
  ConfusionMatrix,
  FunnelBucket,
  HoldoutReplayDataset,
  ModelsV2Bundle,
  MtdSaltSweepEntry,
  MtdSaltSweepResult,
  ScoreHistogram,
  ScoreHistogramModel,
} from './ogTypes';

/**
 * Pure-TypeScript batch replay over the W8A holdout dataset
 * (web/public/data/holdout_replay.json). Every verdict and score comes
 * from the real frozen-integer engine in ./ogEval; this module only
 * aggregates outcomes, confusion, a terminal-stage funnel, score
 * histograms, and an MTD salt sweep. Zero external dependencies and
 * no randomness: identical inputs always produce identical results.
 */

/** Funnel bucket keys in their canonical (deterministic) order. */
export const CASCADE_FUNNEL_BUCKETS: readonly FunnelBucket[] = [
  'tier05_drop',
  'tier05_pass',
  'tier1_clear_benign',
  'tier1_clear_attack',
  'tier2_gbdt_pass',
  'tier2_gbdt_drop',
  'tier2_mlp_pass',
  'tier2_mlp_drop',
  'entry_unevaluated_pass',
];

/** Score histograms use this many equal-width bins on each side of the threshold. */
export const SCORE_HISTOGRAM_BINS_PER_SIDE = 6;

const DEFAULT_BOUNDARY_WINDOW = 25;

function assertFiniteThreshold(
  bundle: ModelsV2Bundle,
  key: keyof ModelsV2Bundle['thresholds'],
): number {
  const value = bundle?.thresholds?.[key];
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`batchReplay: bundle.thresholds.${key} must be a finite number`);
  }
  return value;
}

function assertFiniteNumber(value: unknown, label: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`${label} must be a finite number, got ${String(value)}`);
  }
  return value;
}

function ratioOrNull(numerator: number, denominator: number): number | null {
  if (denominator === 0) return null;
  const ratio = numerator / denominator;
  return Number.isFinite(ratio) ? ratio : null;
}

function saltToHex(salt: number): string {
  return `0x${(salt >>> 0).toString(16).padStart(8, '0')}`;
}

/**
 * Map one terminal stage to its funnel bucket. Offline terminal stages
 * are tier05/tier1/tier2_*; live terminal stages add
 * entry_unevaluated_pass (and, only under a cached prior-flow verdict
 * that this batch replay never supplies, entry_cached_*). The cached
 * cases are mapped onto the tier05 buckets purely so the bucket counts
 * still sum to the sample total; they are unreachable here because
 * every live packet is replayed with priorFlowVerdict 'NONE'.
 */
function classifyFunnelBucket(
  terminalStage: string,
  verdict: CascadeVerdict,
  tier1LeafClass: number,
): FunnelBucket {
  switch (terminalStage) {
    case 'tier05':
      return verdict === 'XDP_DROP' ? 'tier05_drop' : 'tier05_pass';
    case 'tier1':
      if (tier1LeafClass === 1) return 'tier1_clear_benign';
      if (tier1LeafClass === 2) return 'tier1_clear_attack';
      // Tier-1 ESCALATE never terminates a cascade; fall back to verdict.
      return verdict === 'XDP_DROP' ? 'tier1_clear_attack' : 'tier1_clear_benign';
    case 'tier2_gbdt':
      return verdict === 'XDP_DROP' ? 'tier2_gbdt_drop' : 'tier2_gbdt_pass';
    case 'tier2_mlp':
      return verdict === 'XDP_DROP' ? 'tier2_mlp_drop' : 'tier2_mlp_pass';
    case 'entry_unevaluated_pass':
      return 'entry_unevaluated_pass';
    case 'entry_cached_drop':
      return 'tier05_drop';
    case 'entry_cached_pass':
      return 'tier05_pass';
    default:
      throw new Error(`batchReplay: unknown terminal stage ${JSON.stringify(terminalStage)}`);
  }
}

interface ScoreEntry {
  score: number;
  groundTruth: number;
}

/**
 * Build one score histogram: SCORE_HISTOGRAM_BINS_PER_SIDE half-open
 * bins below the threshold plus the same number at/above it, so the
 * threshold is always a bin boundary (last below-bin upper ===
 * threshold === first above-bin lower). The outermost bins are open
 * ended (lower/upper null), every score is placed exactly once, and a
 * score exactly equal to the threshold falls in the first above-bin,
 * matching strict `score > threshold` drop semantics. Side widths are
 * the smallest integers (>= 1) covering the observed scores on that
 * side, so no finite score can fall outside the layout.
 */
export function buildScoreHistogram(
  model: ScoreHistogramModel,
  threshold: number,
  entries: readonly ScoreEntry[],
): ScoreHistogram {
  if (typeof threshold !== 'number' || !Number.isFinite(threshold)) {
    throw new Error('buildScoreHistogram: threshold must be a finite number');
  }
  const binsPerSide = SCORE_HISTOGRAM_BINS_PER_SIDE;
  let benignTotal = 0;
  let attackTotal = 0;
  let minScore = Number.POSITIVE_INFINITY;
  let maxScore = Number.NEGATIVE_INFINITY;
  for (const entry of entries) {
    if (typeof entry.score !== 'number' || !Number.isFinite(entry.score)) {
      throw new Error('buildScoreHistogram: every score must be finite');
    }
    if (entry.groundTruth === 0) benignTotal += 1;
    else if (entry.groundTruth === 1) attackTotal += 1;
    else throw new Error(`buildScoreHistogram: groundTruth must be 0 or 1, got ${entry.groundTruth}`);
    if (entry.score < minScore) minScore = entry.score;
    if (entry.score > maxScore) maxScore = entry.score;
  }

  const belowWidth =
    entries.length > 0 && minScore < threshold
      ? Math.max(1, Math.ceil((threshold - minScore) / binsPerSide))
      : 1;
  const aboveWidth =
    entries.length > 0 && maxScore >= threshold
      ? Math.max(1, Math.ceil((maxScore - threshold + 1) / binsPerSide))
      : 1;

  const bins: ScoreHistogram['bins'] = [];
  for (let i = 0; i < binsPerSide; i++) {
    bins.push({
      lower: i === 0 ? null : threshold - belowWidth * (binsPerSide - i),
      upper: threshold - belowWidth * (binsPerSide - 1 - i),
      includeUpper: false,
      benign: 0,
      attack: 0,
    });
  }
  for (let j = 0; j < binsPerSide; j++) {
    bins.push({
      lower: threshold + aboveWidth * j,
      upper: j === binsPerSide - 1 ? null : threshold + aboveWidth * (j + 1),
      includeUpper: false,
      benign: 0,
      attack: 0,
    });
  }

  for (const entry of entries) {
    let index: number;
    if (entry.score < threshold) {
      // Ceil form (not floor((threshold - 1 - score) / width)): it is
      // exact for integer scores and also places fractional scores in
      // the half-open bin that actually contains them.
      index = binsPerSide - Math.ceil((threshold - entry.score) / belowWidth);
    } else {
      index = binsPerSide + Math.floor((entry.score - threshold) / aboveWidth);
    }
    if (!Number.isInteger(index) || index < 0 || index > bins.length - 1) {
      throw new Error(
        `buildScoreHistogram: bin index ${index} out of range [0, ${bins.length - 1}] for score ${entry.score} (threshold ${threshold})`,
      );
    }
    const bin = bins[index];
    if (!bin) throw new Error('buildScoreHistogram: internal bin index out of range');
    if (entry.groundTruth === 0) bin.benign += 1;
    else bin.attack += 1;
  }

  return { model, threshold, bins, benignTotal, attackTotal };
}

/**
 * Replay every holdout sample through the real engine.
 *
 * offline_cascade: runCascade with the sample flow key at epochSalt.
 * live_kernel:     runKernelPacket with priorFlowVerdict 'NONE' and
 *                  creationSalt === currentEpochSalt === epochSalt,
 *                  using the sample pkt_idx/eval_stage.
 *
 * Per-sample scores always come from direct evalTier05/evalTier1/
 * evalGbdtMtd/evalTinyMlpInt8 calls at epochSalt, so all three
 * histograms have a score for every sample regardless of which stage
 * terminated the cascade. Margins are measured against the bundle
 * thresholds (which equal the dataset thresholds): tier05 terminal ->
 * tier05Score - tau_05, tier2_gbdt -> gbdtScore - tau_2_gbdt,
 * tier2_mlp -> mlpScore - tau_2_mlp, tier1/entry -> null.
 */
export function runHoldoutBatch(
  bundle: ModelsV2Bundle,
  dataset: HoldoutReplayDataset,
  opts: BatchReplayOptions,
): BatchReplayResult {
  if (!dataset || !Array.isArray(dataset.samples)) {
    throw new Error('runHoldoutBatch: dataset.samples must be an array');
  }
  if (opts.activeSlot !== 'gbdt' && opts.activeSlot !== 'mlp') {
    throw new Error(`runHoldoutBatch: activeSlot must be 'gbdt' or 'mlp', got ${String(opts.activeSlot)}`);
  }
  if (opts.executionMode !== 'offline_cascade' && opts.executionMode !== 'live_kernel') {
    throw new Error(
      `runHoldoutBatch: executionMode must be 'offline_cascade' or 'live_kernel', got ${String(opts.executionMode)}`,
    );
  }
  const epochSalt = assertFiniteNumber(
    opts.epochSalt,
    'runHoldoutBatch: epochSalt',
  ) >>> 0;
  if (
    opts.boundaryWindow !== undefined &&
    (typeof opts.boundaryWindow !== 'number' ||
      !Number.isFinite(opts.boundaryWindow) ||
      opts.boundaryWindow < 0)
  ) {
    throw new Error(
      `runHoldoutBatch: boundaryWindow must be a finite number >= 0, got ${String(opts.boundaryWindow)}`,
    );
  }
  const boundaryWindow = opts.boundaryWindow ?? DEFAULT_BOUNDARY_WINDOW;
  const tau05 = assertFiniteThreshold(bundle, 'tau_05');
  const tauGbdt = assertFiniteThreshold(bundle, 'tau_2_gbdt');
  const tauMlp = assertFiniteThreshold(bundle, 'tau_2_mlp');

  const outcomes: BatchSampleOutcome[] = [];
  const tier05Entries: ScoreEntry[] = [];
  const gbdtEntries: ScoreEntry[] = [];
  const mlpEntries: ScoreEntry[] = [];

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const funnelCounts: Record<FunnelBucket, number> = {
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

  for (const sample of dataset.samples) {
    const features = sample.features;
    const tier05 = evalTier05(bundle, features);
    const tier1 = evalTier1(bundle, features);
    const gbdtMtd = evalGbdtMtd(bundle, features, epochSalt, sample.flow_key_hex);
    const tinyMlp = evalTinyMlpInt8(bundle, features);

    let verdict: CascadeVerdict;
    let terminalStage: BatchSampleOutcome['terminalStage'];
    if (opts.executionMode === 'offline_cascade') {
      const result = runCascade(bundle, features, {
        activeSlot: opts.activeSlot,
        epochSalt,
        flowKey: sample.flow_key_hex,
      });
      verdict = result.verdict;
      terminalStage = result.terminalStage;
    } else {
      const result = runKernelPacket(bundle, features, {
        pktIdx: sample.pkt_idx,
        evalStage: sample.eval_stage,
        priorFlowVerdict: 'NONE',
        creationSalt: epochSalt,
        currentEpochSalt: epochSalt,
        activeSlot: opts.activeSlot,
        flowKey: sample.flow_key_hex,
      });
      verdict = result.verdict;
      terminalStage = result.terminalStage;
    }

    const predictedDrop = verdict === 'XDP_DROP';
    let outcome: BatchSampleOutcome['outcome'];
    if (sample.ground_truth === 1 && predictedDrop) {
      outcome = 'TP';
      tp += 1;
    } else if (sample.ground_truth === 0 && predictedDrop) {
      outcome = 'FP';
      fp += 1;
    } else if (sample.ground_truth === 0) {
      outcome = 'TN';
      tn += 1;
    } else if (sample.ground_truth === 1) {
      outcome = 'FN';
      fn += 1;
    } else {
      throw new Error(
        `runHoldoutBatch: sample ${sample.id} ground_truth must be 0 or 1, got ${String(sample.ground_truth)}`,
      );
    }

    const bucket = classifyFunnelBucket(terminalStage, verdict, tier1.leafClass);
    funnelCounts[bucket] += 1;

    let marginToThreshold: number | null = null;
    if (terminalStage === 'tier05') marginToThreshold = tier05.score - tau05;
    else if (terminalStage === 'tier2_gbdt') marginToThreshold = gbdtMtd.score - tauGbdt;
    else if (terminalStage === 'tier2_mlp') marginToThreshold = tinyMlp.score - tauMlp;

    outcomes.push({
      id: sample.id,
      outcome,
      isBoundary: marginToThreshold !== null && Math.abs(marginToThreshold) <= boundaryWindow,
      marginToThreshold,
      terminalStage,
      scores: {
        tier05: tier05.score,
        tier1LeafClass: tier1.leafClass,
        tier1: tier1.score,
        gbdtMtd: gbdtMtd.score,
        tinyMlp: tinyMlp.score,
      },
    });

    tier05Entries.push({ score: tier05.score, groundTruth: sample.ground_truth });
    gbdtEntries.push({ score: gbdtMtd.score, groundTruth: sample.ground_truth });
    mlpEntries.push({ score: tinyMlp.score, groundTruth: sample.ground_truth });
  }

  const total = tp + fp + tn + fn;
  const confusion: ConfusionMatrix = {
    tp,
    fp,
    tn,
    fn,
    total,
    precision: ratioOrNull(tp, tp + fp),
    recall: ratioOrNull(tp, tp + fn),
    fpr: ratioOrNull(fp, fp + tn),
    accuracy: ratioOrNull(tp + tn, total),
  };

  const percentage = (count: number): number | null =>
    total === 0 ? null : ratioOrNull(count * 100, total);
  const funnel: CascadeFunnel = {
    total,
    tier05_drop: funnelCounts.tier05_drop,
    tier05_pass: funnelCounts.tier05_pass,
    tier1_clear_benign: funnelCounts.tier1_clear_benign,
    tier1_clear_attack: funnelCounts.tier1_clear_attack,
    tier2_gbdt_pass: funnelCounts.tier2_gbdt_pass,
    tier2_gbdt_drop: funnelCounts.tier2_gbdt_drop,
    tier2_mlp_pass: funnelCounts.tier2_mlp_pass,
    tier2_mlp_drop: funnelCounts.tier2_mlp_drop,
    entry_unevaluated_pass: funnelCounts.entry_unevaluated_pass,
    counts: { ...funnelCounts },
    percentages: {
      tier05_drop: percentage(funnelCounts.tier05_drop),
      tier05_pass: percentage(funnelCounts.tier05_pass),
      tier1_clear_benign: percentage(funnelCounts.tier1_clear_benign),
      tier1_clear_attack: percentage(funnelCounts.tier1_clear_attack),
      tier2_gbdt_pass: percentage(funnelCounts.tier2_gbdt_pass),
      tier2_gbdt_drop: percentage(funnelCounts.tier2_gbdt_drop),
      tier2_mlp_pass: percentage(funnelCounts.tier2_mlp_pass),
      tier2_mlp_drop: percentage(funnelCounts.tier2_mlp_drop),
      entry_unevaluated_pass: percentage(funnelCounts.entry_unevaluated_pass),
    },
  };

  return {
    options: {
      activeSlot: opts.activeSlot,
      epochSalt,
      executionMode: opts.executionMode,
      boundaryWindow,
    },
    total,
    confusion,
    funnel,
    histograms: {
      tier05: buildScoreHistogram('tier05', tau05, tier05Entries),
      gbdt_mtd: buildScoreHistogram('gbdt_mtd', tauGbdt, gbdtEntries),
      tiny_mlp_int8: buildScoreHistogram('tiny_mlp_int8', tauMlp, mlpEntries),
    },
    outcomes,
  };
}

function rangeWithDelta(values: readonly (number | null)[]): {
  max: number | null;
  min: number | null;
  delta: number | null;
} {
  let max: number | null = null;
  let min: number | null = null;
  for (const value of values) {
    if (value === null) continue;
    if (max === null || value > max) max = value;
    if (min === null || value < min) min = value;
  }
  return { max, min, delta: max !== null && min !== null ? max - min : null };
}

/**
 * Sweep the GBDT-MTD slot over the given epoch salts (activeSlot
 * 'gbdt', prior flow verdict 'NONE'), reusing runHoldoutBatch so each
 * per-salt confusion is exactly the batch confusion at that salt.
 * Stability deltas are max-min over the non-null per-salt recalls/fprs
 * (null when no salt produced a non-null value; 0 for a single value).
 */
export function runMtdSaltSweep(
  bundle: ModelsV2Bundle,
  dataset: HoldoutReplayDataset,
  salts: readonly number[],
  executionMode: BatchExecutionMode,
): MtdSaltSweepResult {
  if (!Array.isArray(salts)) {
    throw new Error('runMtdSaltSweep: salts must be an array');
  }
  if (executionMode !== 'offline_cascade' && executionMode !== 'live_kernel') {
    throw new Error(
      `runMtdSaltSweep: executionMode must be 'offline_cascade' or 'live_kernel', got ${String(executionMode)}`,
    );
  }
  const normalizedSalts = salts.map((salt, index) => {
    assertFiniteNumber(salt, `runMtdSaltSweep: salts[${index}]`);
    return salt >>> 0;
  });

  const perSalt: MtdSaltSweepEntry[] = normalizedSalts.map((salt) => {
    const run = runHoldoutBatch(bundle, dataset, {
      activeSlot: 'gbdt',
      epochSalt: salt,
      executionMode,
    });
    const confusion = run.confusion;
    return {
      salt,
      saltHex: saltToHex(salt),
      epochSalt: salt,
      tp: confusion.tp,
      fp: confusion.fp,
      tn: confusion.tn,
      fn: confusion.fn,
      total: confusion.total,
      precision: confusion.precision,
      recall: confusion.recall,
      fpr: confusion.fpr,
      accuracy: confusion.accuracy,
      confusion,
    };
  });

  const recallRange = rangeWithDelta(perSalt.map((entry) => entry.recall));
  const fprRange = rangeWithDelta(perSalt.map((entry) => entry.fpr));

  return {
    executionMode,
    activeSlot: 'gbdt',
    salts: normalizedSalts,
    totalSamples: dataset.samples.length,
    perSalt,
    entries: perSalt,
    maxRecall: recallRange.max,
    minRecall: recallRange.min,
    recallDelta: recallRange.delta,
    recallRange: recallRange.delta,
    maxFpr: fprRange.max,
    minFpr: fprRange.min,
    fprDelta: fprRange.delta,
    fprRange: fprRange.delta,
  };
}
