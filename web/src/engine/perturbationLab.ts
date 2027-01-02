import {
  clampInt32,
  evalGbdtMtd,
  evalTier05,
  evalTier1,
  evalTinyMlpInt8,
  runCascade,
  runKernelPacket,
} from './ogEval';
import type {
  BatchExecutionMode,
  CascadeVerdict,
  FeatureInvariantReport,
  FeatureInvariantViolation,
  HoldoutReplayDataset,
  KernelDispatchStage,
  KernelTerminalStage,
  ModelsV2Bundle,
  PerturbationBatchOptions,
  PerturbationBatchResult,
  PerturbationBatchSummary,
  PerturbationEvaluation,
  PerturbationLevel,
  PerturbationOptions,
  PerturbationResult,
  TerminalStage,
} from './ogTypes';

/**
 * Pure-TypeScript perturbation lab for the W8A holdout samples.
 *
 * generatePerturbedSample picks a base sample deterministically from
 * a caller-supplied u32 seed (mulberry32), applies level-scaled
 * jitter to the continuous features, then repairs every derived /
 * structural invariant exactly (see validateFeatureInvariants), so
 * the returned vector always passes the validator. Cleartext metadata
 * f21..f23 and the window packet count f6 are kept fixed (flag counts
 * f13/f14/f25 are kept fixed up to the bounds repair), which also
 * keeps the live kernel dispatch stage of the base sample stable.
 * Both the base and perturbed vectors are scored with the real
 * engine in ./ogEval. Zero external dependencies.
 */

const FEATURE_COUNT = 30;
const INT32_MAX = 2147483647;

/** Saturating nonnegative int32 conversion built on the engine clampInt32. */
function capNonnegInt(value: number): number {
  return Math.max(0, clampInt32(value));
}

function clampIntRange(value: number, min: number, max: number): number {
  const capped = capNonnegInt(value);
  if (capped < min) return min;
  if (capped > max) return max;
  return capped;
}

/* ------------------------------------------------------------------ */
/* Deterministic u32 seeding                                          */
/* ------------------------------------------------------------------ */

/** mulberry32: small deterministic u32 PRNG returning values in [0, 1). */
export function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Fresh nonzero u32 seed: crypto.getRandomValues when available,
 * otherwise a Math.random fallback mapped into the u32 range.
 * A drawn zero is remapped to a fixed nonzero constant.
 */
export function createRandomSeed(): number {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
    const buffer = new Uint32Array(1);
    cryptoObj.getRandomValues(buffer);
    const value = (buffer[0] ?? 0) >>> 0;
    return value === 0 ? 0x9e3779b9 : value;
  }
  const fallback = Math.floor(Math.random() * 4294967296) >>> 0;
  return fallback === 0 ? 1 : fallback;
}

/** Canonical seed rendering: "0x" followed by 8 lowercase hex digits. */
export function formatSeedHex(seed: number): string {
  return `0x${(seed >>> 0).toString(16).padStart(8, '0')}`;
}

/* ------------------------------------------------------------------ */
/* Feature invariant validation (common/og_features_v2.h semantics)   */
/* ------------------------------------------------------------------ */

/**
 * Check every W8A feature invariant and collect all violations (one
 * entry per failed check, never short-circuited except for a wrong
 * vector length, where indices cannot be trusted). Non-finite or
 * non-integer values fail both the global value check and, through
 * the negated comparisons, every structural check that reads them.
 */
export function validateFeatureInvariants(
  features: readonly number[],
): FeatureInvariantReport {
  const violations: FeatureInvariantViolation[] = [];
  const add = (code: string, feature: number | null, message: string): void => {
    violations.push({ code, message, feature });
  };

  const featureCount = features?.length ?? 0;
  if (featureCount !== FEATURE_COUNT) {
    add(
      'FEATURE_LENGTH',
      null,
      `expected ${FEATURE_COUNT} features, got ${featureCount}`,
    );
    return { ok: false, featureCount, violations };
  }

  for (let i = 0; i < FEATURE_COUNT; i++) {
    const value = features[i] ?? Number.NaN;
    if (!Number.isFinite(value) || !Number.isInteger(value) || value < 0 || value > INT32_MAX) {
      add(
        'FEATURE_VALUE',
        i,
        `f${i} must be a finite integer in [0, ${INT32_MAX}], got ${String(value)}`,
      );
    }
  }

  const at = (index: number): number => features[index] ?? Number.NaN;
  const f0 = at(0);
  const f1 = at(1);
  const f2 = at(2);
  const f3 = at(3);
  const f4 = at(4);
  const f5 = at(5);
  const f6 = at(6);
  const f7 = at(7);
  const f8 = at(8);
  const f9 = at(9);
  const f10 = at(10);
  const f11 = at(11);
  const f13 = at(13);
  const f14 = at(14);
  const f15 = at(15);
  const f16 = at(16);
  const f17 = at(17);
  const f18 = at(18);
  const f19 = at(19);
  const f20 = at(20);
  const f21 = at(21);
  const f22 = at(22);
  const f23 = at(23);
  const f24 = at(24);
  const f25 = at(25);
  const f26 = at(26);
  const f27 = at(27);
  const f28 = at(28);
  const f29 = at(29);

  // Window packet-length group.
  if (!(f6 >= 0 && f6 <= 32)) {
    add('WIN_PKTS_RANGE', 6, `f6 (win_pkts) must be in [0, 32], got ${f6}`);
  }
  if (!(f2 <= f3)) {
    add('WIN_PKT_LEN_ORDER', 2, `f2 (win_min_pkt_len) ${f2} must be <= f3 (win_max_pkt_len) ${f3}`);
  }
  if (!(f2 <= f1 && f1 <= f3)) {
    add('EWMA_PKT_LEN_RANGE', 1, `f1 (ewma_pkt_len) ${f1} must lie in [f2, f3] = [${f2}, ${f3}]`);
  }
  if (!(f4 === f3 - f2)) {
    add('WIN_PKT_LEN_SPAN', 4, `f4 (win_pkt_len_span) ${f4} must equal f3 - f2 = ${f3 - f2}`);
  }
  if (!(f5 >= 0 && f5 <= f6)) {
    add('WIN_SMALL_PKT_CNT_RANGE', 5, `f5 (win_small_pkt_cnt) ${f5} must be in [0, f6] = [0, ${f6}]`);
  }
  if (f6 > 0 && !(f6 * f2 <= f0 && f0 <= f6 * f3)) {
    add(
      'WIN_BYTES_RANGE',
      0,
      `f0 (win_bytes) ${f0} must lie in [f6*f2, f6*f3] = [${f6 * f2}, ${f6 * f3}]`,
    );
  }
  if (f6 === 0) {
    // An empty window has no packet-length statistics at all: every
    // length/byte/count field of the window group must be exactly 0
    // (the generator repair zeroes the same fields for f6 === 0).
    const emptyWindowFields: readonly (readonly [number, number, string])[] = [
      [0, f0, 'win_bytes'],
      [1, f1, 'ewma_pkt_len'],
      [2, f2, 'win_min_pkt_len'],
      [3, f3, 'win_max_pkt_len'],
      [4, f4, 'win_pkt_len_span'],
      [5, f5, 'win_small_pkt_cnt'],
    ];
    for (const [index, value, name] of emptyWindowFields) {
      if (!(value === 0)) {
        add(
          'EMPTY_WINDOW_ZERO',
          index,
          `f6 === 0 requires f${index} (${name}) === 0, got ${value}`,
        );
      }
    }
  }

  // Small-packet (<= 100 bytes) consistency.
  if (f5 > 0 && !(f2 <= 100)) {
    add('SMALL_PKT_MIN_LEN', 2, `f5 > 0 requires f2 (win_min_pkt_len) <= 100, got ${f2}`);
  }
  if (f5 < f6 && !(f3 > 100)) {
    add('SMALL_PKT_MAX_LEN', 3, `f5 < f6 requires f3 (win_max_pkt_len) > 100, got ${f3}`);
  }
  if (f3 <= 100 && !(f5 === f6)) {
    add('SMALL_PKT_ALL', 5, `f3 <= 100 requires f5 === f6, got f5=${f5}, f6=${f6}`);
  }
  if (f2 > 100 && !(f5 === 0)) {
    add('SMALL_PKT_NONE', 5, `f2 > 100 requires f5 === 0, got ${f5}`);
  }
  if (f2 <= 100 && f3 > 100 && !(f5 >= 1 && f5 <= f6 - 1)) {
    add(
      'SMALL_PKT_MIXED',
      5,
      `f2 <= 100 < f3 requires 1 <= f5 <= f6 - 1, got f5=${f5}, f6=${f6}`,
    );
  }
  if (f6 === 1) {
    if (!(f2 === f3)) {
      add('SINGLE_PKT_MIN_MAX', 2, `f6 === 1 requires f2 === f3, got f2=${f2}, f3=${f3}`);
    }
    if (!(f3 === f0)) {
      add('SINGLE_PKT_BYTES', 0, `f6 === 1 requires f2 === f3 === f0, got f0=${f0}, f3=${f3}`);
    }
    if (!(f4 === 0)) {
      add('SINGLE_PKT_SPAN', 4, `f6 === 1 requires f4 === 0, got ${f4}`);
    }
    if (!(f5 === (f0 <= 100 ? 1 : 0))) {
      add('SINGLE_PKT_SMALL_CNT', 5, `f6 === 1 requires f5 === (f0 <= 100 ? 1 : 0), got f5=${f5}, f0=${f0}`);
    }
  }

  // IAT / duration group. (f15 >= 0, f16 >= 0 and f28 >= 0 are covered
  // by the global FEATURE_VALUE range check above.)
  if (f6 <= 1) {
    if (!(f7 === 0)) {
      add('WIN_DURATION_ZERO', 7, `f6 <= 1 requires f7 (win_duration_us) === 0, got ${f7}`);
    }
    if (!(f9 === 0)) {
      add('WIN_MIN_IAT_ZERO', 9, `f6 <= 1 requires f9 (win_min_iat_us) === 0, got ${f9}`);
    }
    if (!(f10 === 0)) {
      add('WIN_MAX_IAT_ZERO', 10, `f6 <= 1 requires f10 (win_max_iat_us) === 0, got ${f10}`);
    }
    if (!(f11 === 0)) {
      add('WIN_IAT_SPAN_ZERO', 11, `f6 <= 1 requires f11 (win_iat_span_us) === 0, got ${f11}`);
    }
  }
  if (!(f9 <= f10)) {
    add('WIN_IAT_ORDER', 9, `f9 (win_min_iat_us) ${f9} must be <= f10 (win_max_iat_us) ${f10}`);
  }
  if (!(f9 <= f8 && f8 <= f10)) {
    add('EWMA_IAT_RANGE', 8, `f8 (ewma_iat_us) ${f8} must lie in [f9, f10] = [${f9}, ${f10}]`);
  }
  if (!(f11 === f10 - f9)) {
    add('WIN_IAT_SPAN', 11, `f11 (win_iat_span_us) ${f11} must equal f10 - f9 = ${f10 - f9}`);
  }
  if (f6 >= 2) {
    const k = f6 - 1;
    if (!(k * f9 <= f7)) {
      add('WIN_DURATION_MIN', 7, `f6 >= 2 requires (f6-1)*f9 <= f7, got ${k * f9} <= ${f7} false`);
    }
    if (!(f7 <= k * f10 + (k - 1))) {
      add('WIN_DURATION_MAX', 7, `f6 >= 2 requires f7 <= (f6-1)*f10 + (f6-2), got f7=${f7}, bound=${k * f10 + (k - 1)}`);
    }
    if (!(f10 <= f7)) {
      add('WIN_MAX_IAT_DURATION', 10, `f6 >= 2 requires f10 <= f7, got f10=${f10}, f7=${f7}`);
    }
  }

  // Flag counts.
  if (!(f13 >= 0 && f13 <= f6)) {
    add('WIN_PSH_CNT_RANGE', 13, `f13 (win_psh_cnt) ${f13} must be in [0, f6] = [0, ${f6}]`);
  }
  if (!(f14 >= 0 && f14 <= f6)) {
    add('WIN_ACK_CNT_RANGE', 14, `f14 (win_ack_cnt) ${f14} must be in [0, f6] = [0, ${f6}]`);
  }
  if (!(f25 >= 0 && f25 <= f6)) {
    add('WIN_CTRL_CNT_RANGE', 25, `f25 (win_ctrl_flag_cnt) ${f25} must be in [0, f6] = [0, ${f6}]`);
  }
  if (!(f13 <= f25)) {
    add('WIN_PSH_CTRL_ORDER', 13, `f13 (win_psh_cnt) ${f13} must be <= f25 (win_ctrl_flag_cnt) ${f25}`);
  }

  // Server window + asymmetry ratio.
  if (f15 === 0 && !(f16 === 0)) {
    add('WIN_SRV_BYTES_ZERO', 16, `f15 === 0 requires f16 (win_srv_bytes) === 0, got ${f16}`);
  }
  if (!(f17 === Math.floor((f6 * 100) / (f15 + 1)))) {
    add(
      'WIN_ASYM_RATIO',
      17,
      `f17 ${f17} must equal floor(f6*100/(f15+1)) = ${Math.floor((f6 * 100) / (f15 + 1))}`,
    );
  }

  // Early payloads and cleartext metadata ranges.
  if (!(f18 >= 0 && f18 <= 65535)) {
    add('EARLY_PKT1_PAYLOAD_RANGE', 18, `f18 must be in [0, 65535], got ${f18}`);
  }
  if (!(f19 >= 0 && f19 <= 65535)) {
    add('EARLY_PKT2_PAYLOAD_RANGE', 19, `f19 must be in [0, 65535], got ${f19}`);
  }
  if (!(f20 >= 0 && f20 <= 65535)) {
    add('EARLY_PKT3_PAYLOAD_RANGE', 20, `f20 must be in [0, 65535], got ${f20}`);
  }
  if (!(f21 >= 0 && f21 <= 255)) {
    add('TLS_CH_SNI_LEN_RANGE', 21, `f21 (tls_ch_sni_len) must be in [0, 255], got ${f21}`);
  }
  if (!(f22 >= 0 && f22 <= 255)) {
    add('TLS_CH_CIPHER_CNT_RANGE', 22, `f22 (tls_ch_cipher_cnt) must be in [0, 255], got ${f22}`);
  }
  if (!(f23 >= 0 && f23 <= 64)) {
    add('DNS_QNAME_LEN_RANGE', 23, `f23 (dns_qname_len) must be in [0, 64], got ${f23}`);
  }
  if (!(f24 >= 0 && f24 <= 600)) {
    add('DNS_QNAME_ENTROPY_RANGE', 24, `f24 (dns_qname_entropy_x100) must be in [0, 600], got ${f24}`);
  }
  if (f23 <= 1 && !(f24 === 0)) {
    add('DNS_QNAME_ENTROPY_ZERO', 24, `f23 <= 1 requires f24 === 0, got f23=${f23}, f24=${f24}`);
  }

  // Cross-flow rate/fanout and lifetime-cumulative ratio.
  if (!(f26 >= 1)) {
    add('SRC_FLOW_RATE_MIN', 26, `f26 (src_flow_rate_1s) must be >= 1, got ${f26}`);
  }
  if (!(f27 >= 1 && f27 <= 64)) {
    add('SRC_DPORT_FANOUT_RANGE', 27, `f27 (src_dport_fanout_1s) must be in [1, 64], got ${f27}`);
  }
  if (!(f29 >= 0 && f29 <= 1000000)) {
    add('FLOW_CUM_UP_DOWN_RANGE', 29, `f29 must be in [0, 1000000], got ${f29}`);
  }
  if (f28 === 0 && !(f29 === 0)) {
    add('FLOW_CUM_UP_DOWN_ZERO', 29, `f28 === 0 requires f29 === 0, got ${f29}`);
  }
  if (!(f29 <= 100 * f28)) {
    add('FLOW_CUM_UP_DOWN_BOUND', 29, `f29 ${f29} must be <= 100*f28 = ${100 * f28}`);
  }

  return { ok: violations.length === 0, featureCount, violations };
}

/* ------------------------------------------------------------------ */
/* Perturbation generation                                            */
/* ------------------------------------------------------------------ */

const LEVEL_RANGES: Record<PerturbationLevel, { minPct: number; maxPct: number }> = {
  mild: { minPct: 5, maxPct: 10 },
  moderate: { minPct: 20, maxPct: 35 },
  severe: { minPct: 45, maxPct: 75 },
};

type JitterDirection = 'up' | 'down' | 'symmetric';

/**
 * Recompute the cumulative up/down ratio for a perturbed client-byte
 * total. The server-byte denominator is not itself a feature, so it
 * is derived from the base pair: with base ratio r = floor(100*up /
 * (down+1)), down+1 lies in (100*up/(r+1), 100*up/r], and the closed
 * upper end floor(100*up/r) is a consistent choice (or 100*up+1 when
 * the base ratio is 0). Returns 0 when either client total is 0
 * (a zero base total carries no derivable denominator), caps at
 * 1,000,000, and never exceeds 100*newClientBytes.
 */
function derivedUpDownRatio(
  baseClientBytes: number,
  baseRatio: number,
  newClientBytes: number,
): number {
  if (newClientBytes === 0 || baseClientBytes === 0) return 0;
  const denominatorPlus1 =
    baseRatio > 0
      ? Math.max(1, Math.floor((100 * baseClientBytes) / baseRatio))
      : 100 * baseClientBytes + 1;
  const raw = Math.floor((100 * newClientBytes) / denominatorPlus1);
  return Math.min(1000000, Math.max(0, raw));
}

/**
 * Generate one invariant-preserving perturbed copy of a holdout sample.
 *
 * Protocol (deterministic in (seed, opts); identical inputs give a
 * byte-identical result):
 *  1. rng = mulberry32(seed); base index is opts.baseSampleIndex when
 *     given (validated), else floor(rng() * samples.length).
 *  2. Jitter continuous features from the sanitized base copy:
 *     packet sizes / window bytes / early + cumulative payloads
 *     (f0,f2,f3,f18..f20,f28), server bytes f16, IAT/duration/RTT
 *     timing (f7,f8,f9,f10,f12), rate/fanout (f26,f27), and DNS
 *     entropy f24 only when nonzero. Mild is symmetric (+/-5-10%),
 *     moderate is +/-20-35% with rate/fanout already throttled down,
 *     severe is targeted evasion pressure (+45-75% payload/size
 *     padding up, 45-75% rate/fanout throttling down, symmetric
 *     timing shifts). Zero-valued jitter targets gain a small
 *     level-scaled additive amount when the direction is up.
 *     f6 and f21..f23 stay fixed; f13/f14/f25 stay fixed.
 *  3. Repair every structural invariant exactly: size ordering and
 *     the f6*f2 <= f0 <= f6*f3 window, f1 clamped into [f2,f3],
 *     f4 = f3-f2, f5 from the small-packet rules, IAT ordering with
 *     f8 clamped into [f9,f10] and f11 = f10-f9, duration clamped
 *     into [(f6-1)*f9, (f6-1)*f10 + (f6-2)] and >= f10, single-packet
 *     equalities for f6 === 1, flag bounds with f13 <= f25, f16 = 0
 *     when f15 === 0, f17 recomputed, metadata ranges with
 *     f23 <= 1 => f24 = 0 and f24 <= 600, f26 >= 1, 1 <= f27 <= 64,
 *     and f29 recomputed (see derivedUpDownRatio). Every output is
 *     passed through clampInt32 and kept a finite nonnegative int.
 *  4. Validate; throw listing all violations if repair ever failed.
 *  5. Evaluate base and perturbed vectors with the real engine
 *     (both Tier-2 slots via runCascade, plus runKernelPacket when
 *     executionMode is 'live_kernel').
 */
export function generatePerturbedSample(
  bundle: ModelsV2Bundle,
  dataset: HoldoutReplayDataset,
  opts: PerturbationOptions,
): PerturbationResult {
  if (!dataset || !Array.isArray(dataset.samples) || dataset.samples.length === 0) {
    throw new Error('generatePerturbedSample: dataset.samples must be a non-empty array');
  }
  const level = opts.level;
  if (level !== 'mild' && level !== 'moderate' && level !== 'severe') {
    throw new Error(`generatePerturbedSample: level must be 'mild', 'moderate' or 'severe', got ${String(level)}`);
  }
  if (typeof opts.seed !== 'number' || !Number.isFinite(opts.seed)) {
    throw new Error(`generatePerturbedSample: seed must be a finite number, got ${String(opts.seed)}`);
  }
  const activeSlot = opts.activeSlot ?? 'gbdt';
  if (activeSlot !== 'gbdt' && activeSlot !== 'mlp') {
    throw new Error(`generatePerturbedSample: activeSlot must be 'gbdt' or 'mlp', got ${String(opts.activeSlot)}`);
  }
  const executionMode: BatchExecutionMode = opts.executionMode ?? 'offline_cascade';
  if (executionMode !== 'offline_cascade' && executionMode !== 'live_kernel') {
    throw new Error(
      `generatePerturbedSample: executionMode must be 'offline_cascade' or 'live_kernel', got ${String(opts.executionMode)}`,
    );
  }
  if (opts.epochSalt !== undefined && (typeof opts.epochSalt !== 'number' || !Number.isFinite(opts.epochSalt))) {
    throw new Error(`generatePerturbedSample: epochSalt must be finite, got ${String(opts.epochSalt)}`);
  }
  const epochSalt = (opts.epochSalt ?? 0) >>> 0;
  const seed = opts.seed >>> 0;

  const rng = mulberry32(seed);

  let baseSampleIndex: number;
  if (opts.baseSampleIndex !== undefined) {
    if (!Number.isInteger(opts.baseSampleIndex)) {
      throw new Error(`generatePerturbedSample: baseSampleIndex must be an integer, got ${String(opts.baseSampleIndex)}`);
    }
    if (opts.baseSampleIndex < 0 || opts.baseSampleIndex >= dataset.samples.length) {
      throw new Error(
        `generatePerturbedSample: baseSampleIndex ${opts.baseSampleIndex} out of range [0, ${dataset.samples.length})`,
      );
    }
    baseSampleIndex = opts.baseSampleIndex;
  } else {
    baseSampleIndex = Math.floor(rng() * dataset.samples.length);
  }
  const baseSample = dataset.samples[baseSampleIndex];
  if (!baseSample || !Array.isArray(baseSample.features) || baseSample.features.length !== FEATURE_COUNT) {
    throw new Error(
      `generatePerturbedSample: base sample at index ${baseSampleIndex} must carry exactly ${FEATURE_COUNT} features`,
    );
  }

  const range = LEVEL_RANGES[level];
  const zeroAdd =
    level === 'mild'
      ? { small: 8, payload: 16, timing: 32, cumulative: 64 }
      : level === 'moderate'
        ? { small: 32, payload: 96, timing: 256, cumulative: 512 }
        : { small: 128, payload: 512, timing: 4096, cumulative: 4096 };

  function jitterValue(value: number, direction: JitterDirection, zeroAddMax: number): number {
    const pct = (range.minPct + rng() * (range.maxPct - range.minPct)) / 100;
    let sign = 1;
    if (direction === 'down') sign = -1;
    else if (direction === 'symmetric') sign = rng() < 0.5 ? -1 : 1;
    if (value === 0) {
      if (sign < 0) return 0;
      return 1 + Math.floor(rng() * Math.max(1, zeroAddMax));
    }
    let result = Math.round(value * (1 + sign * pct));
    if (result === value) result = value + sign;
    return capNonnegInt(result);
  }

  const sizeDirection: JitterDirection = level === 'severe' ? 'up' : 'symmetric';
  const payloadDirection: JitterDirection = level === 'severe' ? 'up' : 'symmetric';
  const rateDirection: JitterDirection = level === 'mild' ? 'symmetric' : 'down';

  const b = baseSample.features.map((value) => capNonnegInt(value));
  const p = [...b];

  // Window packet count: fixed (bounds-clamped only for safety).
  p[6] = clampIntRange(b[6] ?? 0, 0, 32);
  const f6 = p[6] ?? 0;

  // --- Packet-size group: f2, f3, f0 (window bytes), f1 (EWMA len). ---
  p[2] = jitterValue(b[2] ?? 0, sizeDirection, zeroAdd.small);
  p[3] = jitterValue(b[3] ?? 0, sizeDirection, zeroAdd.small);
  p[0] = jitterValue(b[0] ?? 0, sizeDirection, zeroAdd.payload);
  p[1] = jitterValue(b[1] ?? 0, 'symmetric', zeroAdd.small);

  if (f6 === 0) {
    p[0] = 0;
    p[1] = 0;
    p[2] = 0;
    p[3] = 0;
    p[4] = 0;
    p[5] = 0;
  } else if (f6 === 1) {
    // Single packet: the jittered window-byte total is the packet size.
    const singleSize = Math.max(1, capNonnegInt(p[0] ?? 0));
    p[2] = singleSize;
    p[3] = singleSize;
    p[0] = singleSize;
    p[1] = singleSize;
    p[4] = 0;
    p[5] = singleSize <= 100 ? 1 : 0;
  } else {
    // Cap sizes so f6 * size stays inside int32 (no effect on real frames).
    const sizeCap = Math.floor(INT32_MAX / f6);
    p[2] = Math.min(Math.max(1, capNonnegInt(p[2] ?? 0)), sizeCap);
    p[3] = Math.min(Math.max(1, capNonnegInt(p[3] ?? 0)), sizeCap);
    if ((p[2] ?? 0) > (p[3] ?? 0)) {
      const tmp = p[2] ?? 0;
      p[2] = p[3] ?? 0;
      p[3] = tmp;
    }
    p[4] = (p[3] ?? 0) - (p[2] ?? 0);
    p[0] = clampIntRange(p[0] ?? 0, f6 * (p[2] ?? 0), f6 * (p[3] ?? 0));
    p[1] = clampIntRange(p[1] ?? 0, p[2] ?? 0, p[3] ?? 0);
    if ((p[3] ?? 0) <= 100) p[5] = f6;
    else if ((p[2] ?? 0) > 100) p[5] = 0;
    else p[5] = clampIntRange(b[5] ?? 0, 1, f6 - 1);
  }

  // --- Timing group: f9, f10, f8, f7, then handshake RTT f12. ---
  if (f6 <= 1) {
    p[7] = 0;
    p[8] = 0;
    p[9] = 0;
    p[10] = 0;
    p[11] = 0;
  } else {
    p[9] = jitterValue(b[9] ?? 0, 'symmetric', zeroAdd.timing);
    p[10] = jitterValue(b[10] ?? 0, 'symmetric', zeroAdd.timing);
    const k = f6 - 1;
    // Cap IATs so (f6-1) * f9 stays inside int32 (guard for pathological bases).
    const iatCap = Math.floor(INT32_MAX / Math.max(1, k));
    p[9] = Math.min(capNonnegInt(p[9] ?? 0), iatCap);
    p[10] = Math.min(capNonnegInt(p[10] ?? 0), iatCap);
    if ((p[9] ?? 0) > (p[10] ?? 0)) {
      const tmp = p[9] ?? 0;
      p[9] = p[10] ?? 0;
      p[10] = tmp;
    }
    p[8] = clampIntRange(
      jitterValue(b[8] ?? 0, 'symmetric', zeroAdd.timing),
      p[9] ?? 0,
      p[10] ?? 0,
    );
    p[11] = (p[10] ?? 0) - (p[9] ?? 0);
    const durationJittered = jitterValue(b[7] ?? 0, 'symmetric', zeroAdd.timing);
    const lowerDuration = Math.max(k * (p[9] ?? 0), p[10] ?? 0);
    const upperDuration = Math.min(k * (p[10] ?? 0) + (k - 1), INT32_MAX);
    p[7] = clampIntRange(durationJittered, lowerDuration, upperDuration);
  }
  p[12] = jitterValue(b[12] ?? 0, 'symmetric', zeroAdd.timing);

  // --- Flag counts: kept fixed, bounds + f13 <= f25 repair only. ---
  p[13] = clampIntRange(b[13] ?? 0, 0, f6);
  p[14] = clampIntRange(b[14] ?? 0, 0, f6);
  p[25] = clampIntRange(b[25] ?? 0, 0, f6);
  if ((p[13] ?? 0) > (p[25] ?? 0)) p[25] = p[13] ?? 0;

  // --- Server window: f15 kept, f16 jittered, f17 recomputed. ---
  p[15] = capNonnegInt(b[15] ?? 0);
  p[16] = (p[15] ?? 0) === 0 ? 0 : jitterValue(b[16] ?? 0, payloadDirection, zeroAdd.payload);
  p[17] = capNonnegInt(Math.floor((f6 * 100) / ((p[15] ?? 0) + 1)));

  // --- Early payloads (payload padding direction, capped at 65535). ---
  p[18] = Math.min(65535, jitterValue(b[18] ?? 0, payloadDirection, zeroAdd.payload));
  p[19] = Math.min(65535, jitterValue(b[19] ?? 0, payloadDirection, zeroAdd.payload));
  p[20] = Math.min(65535, jitterValue(b[20] ?? 0, payloadDirection, zeroAdd.payload));

  // --- Cleartext metadata: f21..f23 kept fixed; f24 jittered only if nonzero. ---
  p[21] = clampIntRange(b[21] ?? 0, 0, 255);
  p[22] = clampIntRange(b[22] ?? 0, 0, 255);
  p[23] = clampIntRange(b[23] ?? 0, 0, 64);
  if ((p[23] ?? 0) <= 1) p[24] = 0;
  else if ((b[24] ?? 0) === 0) p[24] = 0;
  else p[24] = Math.min(600, jitterValue(b[24] ?? 0, 'symmetric', zeroAdd.small));

  // --- Cross-flow rate/fanout (throttled down from moderate up). ---
  p[26] = Math.max(1, jitterValue(b[26] ?? 0, rateDirection, zeroAdd.small));
  p[27] = clampIntRange(jitterValue(b[27] ?? 0, rateDirection, zeroAdd.small), 1, 64);

  // --- Lifetime cumulative client bytes + derived up/down ratio. ---
  p[28] = jitterValue(b[28] ?? 0, payloadDirection, zeroAdd.cumulative);
  p[29] = derivedUpDownRatio(b[28] ?? 0, b[29] ?? 0, p[28] ?? 0);

  // Final nonnegative-int32 pass (derived values are already in range).
  for (let i = 0; i < FEATURE_COUNT; i++) {
    p[i] = capNonnegInt(p[i] ?? 0);
  }

  const invariants = validateFeatureInvariants(p);
  if (!invariants.ok) {
    const listing = invariants.violations
      .map((v) => `${v.code}@f${v.feature === null ? '-' : v.feature}: ${v.message}`)
      .join('; ');
    throw new Error(`generatePerturbedSample: perturbed features violate invariants: ${listing}`);
  }

  function evaluateFeatures(features: readonly number[]): PerturbationEvaluation {
    const tier05 = evalTier05(bundle, features);
    const tier1 = evalTier1(bundle, features);
    const gbdt = evalGbdtMtd(bundle, features, epochSalt, baseSample.flow_key_hex);
    const mlp = evalTinyMlpInt8(bundle, features);
    const gbdtCascade = runCascade(bundle, features, {
      activeSlot: 'gbdt',
      epochSalt,
      flowKey: baseSample.flow_key_hex,
    });
    const mlpCascade = runCascade(bundle, features, {
      activeSlot: 'mlp',
      epochSalt,
      flowKey: baseSample.flow_key_hex,
    });
    const activeCascade = activeSlot === 'gbdt' ? gbdtCascade : mlpCascade;

    let activeVerdict: CascadeVerdict = activeCascade.verdict;
    let terminalStage: TerminalStage | KernelTerminalStage = activeCascade.terminalStage;
    let dispatchStage: KernelDispatchStage | null = null;
    if (executionMode === 'live_kernel') {
      const live = runKernelPacket(bundle, features, {
        pktIdx: baseSample.pkt_idx,
        evalStage: baseSample.eval_stage,
        priorFlowVerdict: 'NONE',
        creationSalt: epochSalt,
        currentEpochSalt: epochSalt,
        activeSlot,
        flowKey: baseSample.flow_key_hex,
      });
      activeVerdict = live.verdict;
      terminalStage = live.terminalStage;
      dispatchStage = live.dispatchStage;
    }

    return {
      tier05Score: tier05.score,
      tier05Verdict: tier05.verdict,
      tier1LeafClass: tier1.leafClass,
      tier1LeafIndex: tier1.leafIndex,
      tier1Score: tier1.score,
      tier1Verdict: tier1.verdict,
      gbdtScore: gbdt.score,
      gbdtVerdict: gbdt.verdict,
      gbdtPrimaryExpert: gbdt.primaryExpert,
      gbdtFlowHashU32: gbdt.flowHashU32,
      gbdtWeightedNumerator: gbdt.weightedNumerator,
      mlpScore: mlp.score,
      mlpVerdict: mlp.verdict,
      gbdtCascadeVerdict: gbdtCascade.verdict,
      mlpCascadeVerdict: mlpCascade.verdict,
      activeVerdict,
      terminalStage,
      dispatchStage,
      activeSlot,
      executionMode,
      epochSalt,
    };
  }

  const baseEval = evaluateFeatures(baseSample.features);
  const perturbedEval = evaluateFeatures(p);

  const featureDeltas = baseSample.features.map((before, index) => {
    const after = p[index] ?? 0;
    return {
      index,
      key: `f${index}`,
      before,
      after,
      delta: after - before,
    };
  });

  return {
    baseSample,
    level,
    seed,
    seedHex: formatSeedHex(seed),
    perturbedFeatures: p,
    featureDeltas,
    baseEval,
    perturbedEval,
    flippedVerdict: baseEval.activeVerdict !== perturbedEval.activeVerdict,
    tier2Disagreement: perturbedEval.gbdtVerdict !== perturbedEval.mlpVerdict,
    invariants,
  };
}

/* ------------------------------------------------------------------ */
/* W8D stratified multi-flow stress batches                           */
/* ------------------------------------------------------------------ */

const ATTACK_FAMILY_ORDER = [
  'availability_dos',
  'confidentiality_exfil_c2',
  'integrity_scan_abuse',
] as const;

function shuffledTake<T>(items: readonly T[], count: number, rng: () => number): T[] {
  const copy = [...items];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = copy[i] as T;
    copy[i] = copy[j] as T;
    copy[j] = tmp;
  }
  return copy.slice(0, count);
}

/**
 * Generate a reproducible stratified stress batch of perturbed holdout flows.
 * Every batch has a realistic Benign + Attack mix (3 Benign / 7 Attack for the
 * default 10-flow batch) across the available attack families, uses distinct
 * base samples and distinct per-flow perturbation seeds derived from
 * batchSeed via mulberry32, and requires every flow's invariants to pass.
 */
export function generatePerturbationBatch(
  bundle: ModelsV2Bundle,
  dataset: HoldoutReplayDataset,
  opts: PerturbationBatchOptions,
): PerturbationBatchResult {
  if (!dataset || !Array.isArray(dataset.samples) || dataset.samples.length === 0) {
    throw new Error('generatePerturbationBatch: dataset.samples must be a non-empty array');
  }
  if (!bundle || !Array.isArray(bundle.features)) {
    throw new Error('generatePerturbationBatch: bundle is required');
  }
  const level = opts?.level;
  if (level !== 'mild' && level !== 'moderate' && level !== 'severe') {
    throw new Error(`generatePerturbationBatch: level must be 'mild', 'moderate' or 'severe', got ${String(level)}`);
  }
  if (typeof opts.batchSeed !== 'number' || !Number.isFinite(opts.batchSeed)) {
    throw new Error(`generatePerturbationBatch: batchSeed must be a finite number, got ${String(opts.batchSeed)}`);
  }
  const count = opts.count ?? 10;
  if (!Number.isInteger(count) || count < 1) {
    throw new Error(`generatePerturbationBatch: count must be a positive integer, got ${String(opts.count)}`);
  }
  const activeSlot = opts.activeSlot;
  if (activeSlot !== 'gbdt' && activeSlot !== 'mlp') {
    throw new Error(`generatePerturbationBatch: activeSlot must be 'gbdt' or 'mlp', got ${String(activeSlot)}`);
  }
  const executionMode = opts.executionMode;
  if (executionMode !== 'offline_cascade' && executionMode !== 'live_kernel') {
    throw new Error(
      `generatePerturbationBatch: executionMode must be 'offline_cascade' or 'live_kernel', got ${String(executionMode)}`,
    );
  }
  if (typeof opts.epochSalt !== 'number' || !Number.isFinite(opts.epochSalt)) {
    throw new Error(`generatePerturbationBatch: epochSalt must be finite, got ${String(opts.epochSalt)}`);
  }

  const batchSeed = opts.batchSeed >>> 0;
  const epochSalt = opts.epochSalt >>> 0;
  const rng = mulberry32(batchSeed);

  const benignIndices: number[] = [];
  const attackByFamily = new Map<string, number[]>();
  dataset.samples.forEach((sample, index) => {
    if (sample.ground_truth === 0) {
      benignIndices.push(index);
    } else {
      const list = attackByFamily.get(sample.family) ?? [];
      list.push(index);
      attackByFamily.set(sample.family, list);
    }
  });
  const attackFamilies = [
    ...ATTACK_FAMILY_ORDER.filter((family) => (attackByFamily.get(family)?.length ?? 0) > 0),
    ...[...attackByFamily.keys()].filter(
      (family) => !(ATTACK_FAMILY_ORDER as readonly string[]).includes(family),
    ).sort(),
  ];
  if (benignIndices.length === 0 || attackFamilies.length === 0) {
    throw new Error('generatePerturbationBatch: dataset needs both benign and attack samples');
  }

  const benignQuota = Math.min(
    benignIndices.length,
    count <= 1 ? 1 : Math.max(1, Math.round((count * 3) / 10)),
  );
  const attackQuota = count - benignQuota;
  if (benignIndices.length < benignQuota) {
    throw new Error(`generatePerturbationBatch: need ${benignQuota} benign samples`);
  }
  const attackCounts = new Map<string, number>();
  const familyOrder = shuffledTake(attackFamilies, attackFamilies.length, rng);
  const baseAttack = Math.floor(attackQuota / familyOrder.length);
  let extra = attackQuota - baseAttack * familyOrder.length;
  let totalCapacity = 0;
  for (const family of familyOrder) {
    const take = baseAttack + (extra > 0 ? 1 : 0);
    if (extra > 0) extra -= 1;
    const pool = attackByFamily.get(family) ?? [];
    attackCounts.set(family, Math.min(take, pool.length));
    totalCapacity += Math.min(take, pool.length);
  }
  if (totalCapacity < attackQuota) {
    throw new Error(`generatePerturbationBatch: dataset lacks ${attackQuota} attack samples`);
  }

  const selected: { index: number; seed: number }[] = [];
  const pickedBenign = shuffledTake(benignIndices, benignQuota, rng);
  const usedSeeds = new Set<number>();
  const nextSeed = (): number => {
    for (let attempt = 0; attempt < 64; attempt++) {
      let value = Math.floor(rng() * 4294967296) >>> 0;
      if (value === 0) value = 0x9e3779b9;
      if (!usedSeeds.has(value)) {
        usedSeeds.add(value);
        return value;
      }
    }
    let fallback = (0x9e3779b9 + usedSeeds.size) >>> 0;
    while (usedSeeds.has(fallback)) fallback = (fallback + 1) >>> 0;
    usedSeeds.add(fallback);
    return fallback;
  };
  for (const index of pickedBenign) selected.push({ index, seed: nextSeed() });
  for (const family of familyOrder) {
    const need = attackCounts.get(family) ?? 0;
    if (need <= 0) continue;
    const pool = attackByFamily.get(family) ?? [];
    // Continue the same deterministic shuffle stream for every family.
    for (const index of shuffledTake(pool, need, rng)) selected.push({ index, seed: nextSeed() });
  }
  if (selected.length !== count) {
    throw new Error(`generatePerturbationBatch: selected ${selected.length} flows, expected ${count}`);
  }

  const results: PerturbationResult[] = selected.map(({ index, seed }) => {
    const result = generatePerturbedSample(bundle, dataset, {
      level,
      seed,
      baseSampleIndex: index,
      activeSlot,
      epochSalt,
      executionMode,
    });
    if (!result.invariants.ok || result.invariants.featureCount !== FEATURE_COUNT) {
      throw new Error(`generatePerturbationBatch: flow ${result.baseSample.id} failed feature invariants`);
    }
    return result;
  });

  let attacksBlocked = 0;
  let totalAttacks = 0;
  let benignPassed = 0;
  let totalBenign = 0;
  let tier05Drop = 0;
  let tier05Pass = 0;
  let tier1ClearBenign = 0;
  let tier1ClearAttack = 0;
  let tier2Pass = 0;
  let tier2Drop = 0;
  let deferredPass = 0;
  let flippedCount = 0;
  let disagreementCount = 0;
  let invariantsPassed = 0;
  for (const result of results) {
    const isAttack = result.baseSample.ground_truth === 1;
    const dropped = result.perturbedEval.activeVerdict === 'XDP_DROP';
    if (isAttack) {
      totalAttacks += 1;
      if (dropped) attacksBlocked += 1;
    } else {
      totalBenign += 1;
      if (!dropped) benignPassed += 1;
    }
    const stage = result.perturbedEval.terminalStage;
    if (stage === 'tier05') {
      if (dropped) tier05Drop += 1;
      else tier05Pass += 1;
    } else if (stage === 'tier1') {
      if (dropped) tier1ClearAttack += 1;
      else tier1ClearBenign += 1;
    } else if (stage === 'tier2_gbdt' || stage === 'tier2_mlp') {
      if (dropped) tier2Drop += 1;
      else tier2Pass += 1;
    } else if (stage === 'entry_unevaluated_pass') {
      deferredPass += 1;
    }
    if (result.flippedVerdict) flippedCount += 1;
    if (result.tier2Disagreement) disagreementCount += 1;
    if (result.invariants.ok) invariantsPassed += 1;
  }
  const summary: PerturbationBatchSummary = {
    totalFlows: results.length,
    totalAttacks,
    attacksBlocked,
    totalBenign,
    benignPassed,
    earlyExitCount: tier05Drop + tier05Pass + tier1ClearBenign + tier1ClearAttack,
    tier2Count: tier2Pass + tier2Drop,
    flippedCount,
    disagreementCount,
    tier05Drop,
    tier05Pass,
    tier1ClearBenign,
    tier1ClearAttack,
    tier2Pass,
    tier2Drop,
    deferredPass,
    allInvariantsOk: invariantsPassed === results.length,
    invariantsPassed,
    invariantsTotal: results.length,
  };
  return {
    level,
    batchSeed,
    batchSeedHex: formatSeedHex(batchSeed),
    count,
    activeSlot,
    epochSalt,
    executionMode,
    results,
    flows: results,
    summary,
  };
}
