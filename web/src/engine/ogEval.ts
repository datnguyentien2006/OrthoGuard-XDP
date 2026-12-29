import type {
  ActiveSlot,
  ActiveTreeId,
  CascadeOptions,
  CascadeResult,
  EvalGbdtMtdResult,
  EvalTier05Result,
  EvalTier1Result,
  EvalTinyMlpResult,
  FlowHashInput,
  FlowKeyInput,
  GbdtExpertResult,
  KernelReferenceCost,
  MlpLayerTrace,
  ModelsV2Bundle,
  MtdSelection,
  ReceiptsSummary,
  TerminalStage,
  Tier1LeafClass,
  Tier1LeafClassName,
  TraceStep,
  Tree,
} from './ogTypes';

/**
 * Bit-exact TypeScript replica of the frozen integer cascade in
 * data_plane/v2/og_maps_v2.h + og_xdp_v2.bpf.c (+ og_model_v2_abi.h).
 * Pure deterministic 32-bit integer arithmetic only (`| 0`, `>>> 0`,
 * `Math.imul`); no unpinned floats ever enter a score.
 */

const EXPERT_PRIMARY_WEIGHT = 24;
const EXPERT_OTHER_WEIGHT = 13;
const EXPERT_WEIGHT_DIVISOR = 50;
const NUM_EXPERTS = 3;
const TREES_PER_EXPERT = 6;
const FLOW_KEY_BYTES = 44;
const EXPECTED_NUM_FEATURES = 30;
// OG_V2_FEAT_PAD (common/og_abi_v2.h): C bounds the feature index by
// this before every scratch read; the TS walker mirrors that bound.
const FEATURE_PAD = 32;

/* ------------------------------------------------------------------ */
/* Flow-key <-> bytes <-> hex                                          */
/* ------------------------------------------------------------------ */

/**
 * Parse a flow-key hex string into its 44 raw bytes. Strict: after an
 * optional `0x` prefix the body must be exactly 88 chars, all
 * `[0-9a-f]` (after the canonical trim/lowercase normalization) --
 * `Number.parseInt` alone would silently accept pairs such as `-1`
 * or `0g`, so the character class is validated explicitly first.
 */
export function flowKeyHexToBytes(hex: string): Uint8Array {
  let h = hex.trim().toLowerCase();
  if (h.startsWith('0x')) h = h.slice(2);
  if (h.length !== FLOW_KEY_BYTES * 2) {
    throw new Error(
      `flowKeyHexToBytes: expected ${FLOW_KEY_BYTES * 2} hex chars, got ${h.length}`,
    );
  }
  if (!/^[0-9a-f]{88}$/.test(h)) {
    throw new Error(
      'flowKeyHexToBytes: malformed hex (expected exactly 88 chars after optional 0x, all [0-9a-f])',
    );
  }
  const bytes = new Uint8Array(FLOW_KEY_BYTES);
  for (let i = 0; i < FLOW_KEY_BYTES; i++) {
    bytes[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/** Lowercase hex encoding of raw flow-key bytes. */
export function flowKeyBytesToHex(bytes: Uint8Array | number[]): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

/** Normalize any accepted flow-key input to its 44 raw bytes. */
export function flowKeyToBytes(flowKey: FlowKeyInput): Uint8Array {
  if (typeof flowKey === 'string') return flowKeyHexToBytes(flowKey);
  // Length 44 is required for BOTH Uint8Array and number[] inputs.
  if (flowKey.length !== FLOW_KEY_BYTES) {
    throw new Error(
      `flowKeyToBytes: expected ${FLOW_KEY_BYTES} bytes, got ${flowKey.length}`,
    );
  }
  if (flowKey instanceof Uint8Array) return flowKey;
  const bytes = new Uint8Array(FLOW_KEY_BYTES);
  for (let i = 0; i < FLOW_KEY_BYTES; i++) bytes[i] = flowKey[i] & 0xff;
  return bytes;
}

/* ------------------------------------------------------------------ */
/* Canonical flow hash (og_v2_hash_key in og_maps_v2.h)                */
/* ------------------------------------------------------------------ */

export function ogV2HashKey(flowKey: FlowKeyInput, epochSalt: number): number {
  const bytes = flowKeyToBytes(flowKey);
  let h = (2166136261 ^ (epochSalt >>> 0)) >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    h = Math.imul(h ^ (bytes[i] & 0xff), 16777619) >>> 0;
  }
  h = (h ^ (h >>> 16)) >>> 0;
  h = Math.imul(h, 0x7feb352d) >>> 0;
  h = (h ^ (h >>> 15)) >>> 0;
  return h >>> 0;
}

/**
 * Resolve a hash input to a u32: a number is taken as the already
 * computed flow hash; a flow key (hex/bytes) is hashed with the salt.
 */
export function resolveFlowHashU32(
  epochSalt: number,
  flowHash: FlowHashInput,
): number {
  if (typeof flowHash === 'number') return flowHash >>> 0;
  return ogV2HashKey(flowHash, epochSalt);
}

/* ------------------------------------------------------------------ */
/* Tree walk with glass-box trace                                      */
/* ------------------------------------------------------------------ */

interface TreeWalkOutcome {
  leafIndex: number;
  leafScore: number;
  path: TraceStep[];
}

/**
 * Public entry points require exactly the 30-feature vector; a short
 * (or long) vector is a caller error and must throw instead of being
 * silently zero-padded up to the C scratch width.
 */
function assertFeatureVector(features: readonly number[]): void {
  if (!features || features.length !== EXPECTED_NUM_FEATURES) {
    throw new Error(
      `expected ${EXPECTED_NUM_FEATURES} features, got ${features?.length ?? 'none'} (no zero-padding)`,
    );
  }
}

/**
 * Mirror of the C bounded walkers (OG_V2_DEFINE_TREE_WALK_LEAF in
 * data_plane/v2/og_maps_v2.h): the node index is bounds-checked
 * BEFORE any nodes[idx] read, a negative feature is the leaf
 * sentinel (`fi < 0` -> leaf_score), and the feature index is
 * bounds-checked (`fi >= OG_V2_FEAT_PAD`, here 32) BEFORE the
 * feature read. The loop runs at most `nodes.length + 1` iterations
 * (the TS analogue of C `max_depth + 1`). On any fail-safe exit --
 * out-of-bounds node index, feature >= 32, or depth/cycle
 * exhaustion -- the walk stops with `leafScore = 0` and the
 * sentinel `leafIndex = -1`; Tier-1 maps that sentinel (or any
 * out-of-range leaf index) to leafClass 0 ESCALATE, exactly as C
 * maps its `max_nodes` sentinel to a default leaf_class of 0.
 */
function walkTree(
  bundle: ModelsV2Bundle,
  tree: Tree,
  features: readonly number[],
): TreeWalkOutcome {
  const path: TraceStep[] = [];
  const failSafe = (): TreeWalkOutcome => ({
    leafIndex: -1,
    leafScore: 0,
    path,
  });
  let idx = tree.root | 0;
  for (let step = 0; step < tree.nodes.length + 1; step++) {
    if (idx < 0 || idx >= tree.nodes.length) return failSafe();
    const node = tree.nodes[idx];
    if (!node) return failSafe();
    const featureIdx = node.feature | 0;
    if (featureIdx < 0) {
      return { leafIndex: idx | 0, leafScore: node.leaf_score | 0, path };
    }
    if (featureIdx >= FEATURE_PAD || featureIdx >= features.length) {
      return failSafe();
    }
    const value = (features[featureIdx] ?? 0) | 0;
    const threshold = node.threshold | 0;
    const direction: 'left' | 'right' =
      value <= threshold ? 'left' : 'right';
    path.push({
      nodeIdx: idx | 0,
      featureIdx,
      featureName: bundle.features[featureIdx]?.name ?? `f${featureIdx}`,
      value,
      threshold,
      direction,
    });
    idx = (direction === 'left' ? node.left : node.right) | 0;
  }
  // Depth/cycle exhaustion: no leaf was reached within the bound.
  return failSafe();
}

/* ------------------------------------------------------------------ */
/* Tier-0.5: 8-tree GBDT, strict `score > tau_05` drops                */
/* ------------------------------------------------------------------ */

export function evalTier05(
  bundle: ModelsV2Bundle,
  features: readonly number[],
): EvalTier05Result {
  assertFeatureVector(features);
  let score = 0;
  const trees = bundle.tier0_5.trees.map((tree, i) => {
    const outcome = walkTree(bundle, tree, features);
    score = (score + outcome.leafScore) | 0;
    return {
      treeIndex: tree.tree_index ?? i,
      root: tree.root | 0,
      leafIndex: outcome.leafIndex,
      leafScore: outcome.leafScore,
      path: outcome.path,
    };
  });
  return {
    stage: 'tier05',
    score: score | 0,
    verdict: score > bundle.thresholds.tau_05 ? 'DROP' : 'PASS_TO_NEXT',
    trees,
  };
}

/* ------------------------------------------------------------------ */
/* Tier-1: single tree, exact per-leaf class routing (no tau_2)        */
/* ------------------------------------------------------------------ */

const LEAF_CLASS_NAMES: Record<Tier1LeafClass, Tier1LeafClassName> = {
  0: 'ESCALATE',
  1: 'CLEAR_BENIGN',
  2: 'CLEAR_ATTACK',
};

export function evalTier1(
  bundle: ModelsV2Bundle,
  features: readonly number[],
): EvalTier1Result {
  assertFeatureVector(features);
  const tree = bundle.tier1.trees[0];
  if (!tree) throw new Error('evalTier1: bundle.tier1 has no tree');
  const outcome = walkTree(bundle, tree, features);
  const raw =
    outcome.leafIndex >= 0 &&
    outcome.leafIndex < bundle.tier1.leaf_class.length
      ? bundle.tier1.leaf_class[outcome.leafIndex] ?? 0
      : 0;
  const leafClass: Tier1LeafClass =
    raw === 2 ? 2 : raw === 1 ? 1 : 0;
  const leafClassName = LEAF_CLASS_NAMES[leafClass];
  return {
    stage: 'tier1',
    leafIndex: outcome.leafIndex,
    leafScore: outcome.leafScore,
    score: outcome.leafScore | 0,
    leafClass,
    leafClassName,
    verdict:
      leafClass === 2 ? 'DROP' : leafClass === 1 ? 'PASS' : 'ESCALATE',
    path: outcome.path,
  };
}

/* ------------------------------------------------------------------ */
/* MTD variant selection (flow-sticky primary expert)                  */
/* ------------------------------------------------------------------ */

/**
 * The frozen MTD constants are read from `bundle.gbdt_mtd` and
 * validated against the ABI values (3 experts, 6 trees per expert,
 * weights [24, 13, 13], divisor 50) instead of silently ignoring
 * whatever the bundle carries; a mismatch is a hard error.
 */
function assertGbdtMtdConstants(bundle: ModelsV2Bundle): void {
  const mtd = bundle.gbdt_mtd;
  if (!mtd) {
    throw new Error('assertGbdtMtdConstants: bundle.gbdt_mtd is missing');
  }
  if (mtd.n_experts !== NUM_EXPERTS) {
    throw new Error(
      `assertGbdtMtdConstants: bundle.gbdt_mtd.n_experts must be ${NUM_EXPERTS}, got ${mtd.n_experts}`,
    );
  }
  if (mtd.n_trees_per_expert !== TREES_PER_EXPERT) {
    throw new Error(
      `assertGbdtMtdConstants: bundle.gbdt_mtd.n_trees_per_expert must be ${TREES_PER_EXPERT}, got ${mtd.n_trees_per_expert}`,
    );
  }
  if (
    !Array.isArray(mtd.weights) ||
    mtd.weights.length !== NUM_EXPERTS ||
    mtd.weights[0] !== EXPERT_PRIMARY_WEIGHT ||
    mtd.weights[1] !== EXPERT_OTHER_WEIGHT ||
    mtd.weights[2] !== EXPERT_OTHER_WEIGHT
  ) {
    throw new Error(
      `assertGbdtMtdConstants: bundle.gbdt_mtd.weights must be [${EXPERT_PRIMARY_WEIGHT}, ${EXPERT_OTHER_WEIGHT}, ${EXPERT_OTHER_WEIGHT}], got ${JSON.stringify(mtd.weights)}`,
    );
  }
  if (mtd.divisor !== EXPERT_WEIGHT_DIVISOR) {
    throw new Error(
      `assertGbdtMtdConstants: bundle.gbdt_mtd.divisor must be ${EXPERT_WEIGHT_DIVISOR}, got ${mtd.divisor}`,
    );
  }
}

export function selectMtdVariantIndices(
  epochSalt: number,
  flowHash: FlowHashInput,
  bundle?: ModelsV2Bundle,
): MtdSelection {
  if (bundle) assertGbdtMtdConstants(bundle);
  const nExperts = bundle?.gbdt_mtd.n_experts ?? NUM_EXPERTS;
  const treesPerExpert =
    bundle?.gbdt_mtd.n_trees_per_expert ?? TREES_PER_EXPERT;
  const weights = bundle?.gbdt_mtd.weights ?? [
    EXPERT_PRIMARY_WEIGHT,
    EXPERT_OTHER_WEIGHT,
    EXPERT_OTHER_WEIGHT,
  ];
  const primaryWeight = weights[0] ?? EXPERT_PRIMARY_WEIGHT;
  const otherWeight = weights[1] ?? EXPERT_OTHER_WEIGHT;
  const saltU32 = epochSalt >>> 0;
  const flowHashU32 = resolveFlowHashU32(saltU32, flowHash);
  const primaryExpert = (flowHashU32 % nExperts) | 0;
  const others: number[] = [];
  for (let e = 0; e < nExperts; e++) {
    if (e !== primaryExpert) others.push(e);
  }
  const expertOrder = [primaryExpert, ...others];
  const expertWeights = expertOrder.map((e) =>
    e === primaryExpert ? primaryWeight : otherWeight,
  );
  const activeTreeIds: ActiveTreeId[] = [];
  for (const expertIndex of expertOrder) {
    for (let treeIndex = 0; treeIndex < treesPerExpert; treeIndex++) {
      const isPrimary = expertIndex === primaryExpert;
      activeTreeIds.push({
        globalTreeId: expertIndex * treesPerExpert + treeIndex,
        expertIndex,
        treeIndex,
        weight: isPrimary ? primaryWeight : otherWeight,
        role: isPrimary ? 'primary' : 'other',
      });
    }
  }
  return {
    epochSalt: saltU32,
    flowHashU32,
    primaryExpert,
    expertOrder,
    expertWeights,
    activeTreeIds,
  };
}

/* ------------------------------------------------------------------ */
/* Tier-2 GBDT-MTD: (24:13:13) floor-divided by 50, strict `> tau`     */
/* ------------------------------------------------------------------ */

export function evalGbdtMtd(
  bundle: ModelsV2Bundle,
  features: readonly number[],
  epochSalt: number,
  flowHash: FlowHashInput,
): EvalGbdtMtdResult {
  assertFeatureVector(features);
  assertGbdtMtdConstants(bundle);
  // Consume the (now validated) bundle constants, not the literals.
  const nExperts = bundle.gbdt_mtd.n_experts;
  const weights = bundle.gbdt_mtd.weights;
  const divisor = bundle.gbdt_mtd.divisor;
  const primaryWeight = weights[0] ?? EXPERT_PRIMARY_WEIGHT;
  const otherWeightA = weights[1] ?? EXPERT_OTHER_WEIGHT;
  const otherWeightB = weights[2] ?? EXPERT_OTHER_WEIGHT;
  const selection = selectMtdVariantIndices(epochSalt, flowHash, bundle);
  const { primaryExpert, expertOrder, expertWeights, activeTreeIds } =
    selection;

  const treesByExpert: GbdtExpertResult[] = [];
  const expertScores: number[] = [0, 0, 0];
  // Evaluate every expert in canonical index order first.
  const evaluated = new Map<number, GbdtExpertResult>();
  for (let expertIndex = 0; expertIndex < nExperts; expertIndex++) {
    const expert =
      bundle.gbdt_mtd.experts.find((e) => e.expert_index === expertIndex) ??
      bundle.gbdt_mtd.experts[expertIndex];
    if (!expert) {
      throw new Error(`evalGbdtMtd: missing expert ${expertIndex}`);
    }
    let score = 0;
    const trees = expert.trees.map((tree, i) => {
      const outcome = walkTree(bundle, tree, features);
      score = (score + outcome.leafScore) | 0;
      return {
        treeIndex: tree.tree_index ?? i,
        leafIndex: outcome.leafIndex,
        leafScore: outcome.leafScore,
        path: outcome.path,
      };
    });
    expertScores[expertIndex] = score | 0;
    evaluated.set(expertIndex, {
      expertIndex,
      weight: expertIndex === primaryExpert ? primaryWeight : otherWeightA,
      score: score | 0,
      trees,
    });
  }
  // Report experts in voting (expertOrder) order, weights aligned.
  for (const expertIndex of expertOrder) {
    const entry = evaluated.get(expertIndex);
    if (entry) treesByExpert.push(entry);
  }

  const others = expertOrder.slice(1);
  let weightedNumerator = Math.imul(
    primaryWeight,
    expertScores[primaryExpert] ?? 0,
  );
  weightedNumerator =
    (weightedNumerator +
      Math.imul(otherWeightA, expertScores[others[0] ?? 0] ?? 0)) |
    0;
  weightedNumerator =
    (weightedNumerator +
      Math.imul(otherWeightB, expertScores[others[1] ?? 0] ?? 0)) |
    0;

  const score =
    weightedNumerator < 0
      ? (-Math.floor(
          (Math.abs(weightedNumerator) + divisor - 1) / divisor,
        ) |
          0)
      : (Math.floor(weightedNumerator / divisor) | 0);

  return {
    stage: 'gbdt_mtd',
    epochSalt: selection.epochSalt,
    flowHashU32: selection.flowHashU32,
    primaryExpert,
    expertOrder,
    expertWeights,
    expertScores,
    weightedNumerator: weightedNumerator | 0,
    score,
    verdict: score > bundle.thresholds.tau_2_gbdt ? 'DROP' : 'PASS',
    experts: treesByExpert,
    activeTreeIds,
  };
}

/* ------------------------------------------------------------------ */
/* Tier-2 TinyMLP int8 (og_v2_ilog2_q4 + quantized dense layers)       */
/* ------------------------------------------------------------------ */

/** Exact port of og_v2_ilog2_q4 (common/og_model_v2_abi.h:64-90). */
export function ilog2Q4(x: number): number {
  const xu = x >>> 0;
  if (xu === 0) return 0;
  let b = 0;
  let y = xu;
  if (y >= 1 << 16) {
    b += 16;
    y >>>= 16;
  }
  if (y >= 1 << 8) {
    b += 8;
    y >>>= 8;
  }
  if (y >= 1 << 4) {
    b += 4;
    y >>>= 4;
  }
  if (y >= 1 << 2) {
    b += 2;
    y >>>= 2;
  }
  if (y >= 1 << 1) b += 1;
  const frac = ((xu << (31 - b)) >>> 0) >>> 27;
  return ((b << 4) | (frac & 0xf)) | 0;
}

export function evalTinyMlpInt8(
  bundle: ModelsV2Bundle,
  features: readonly number[],
): EvalTinyMlpResult {
  assertFeatureVector(features);
  const model = bundle.tiny_mlp_int8;
  const nIn = model.n_in | 0;
  const log2q4Input: number[] = [];
  const quantizedInput: number[] = [];
  for (let i = 0; i < nIn; i++) {
    const u = (features[i] ?? 0) >>> 0;
    const log2q4 = ilog2Q4(u);
    log2q4Input.push(log2q4);
    const q =
      (((log2q4 - (model.mean_q4[i] ?? 0)) * (model.inv_std_q8[i] ?? 0)) >>
        8) |
      0;
    quantizedInput.push(Math.max(-127, Math.min(127, q)));
  }

  const orderedLayers = model.layers
    .map((layer, i) => ({ layer, i }))
    .sort(
      (a, b) =>
        (a.layer.layer_index ?? a.i) - (b.layer.layer_index ?? b.i),
    );

  let act = quantizedInput;
  const layers: MlpLayerTrace[] = [];
  for (const { layer, i } of orderedLayers) {
    const inDim = layer.in_dim | 0;
    const outDim = layer.out_dim | 0;
    const shift = layer.shift | 0;
    const preRelu: number[] = [];
    const activations: number[] = [];
    for (let o = 0; o < outDim; o++) {
      let acc = (layer.bias[o] ?? 0) | 0;
      const row = layer.weights[o] ?? [];
      for (let j = 0; j < inDim; j++) {
        acc = (acc + Math.imul(row[j] ?? 0, act[j] ?? 0)) | 0;
      }
      acc = (acc >> shift) | 0;
      preRelu.push(acc);
      activations.push(layer.relu ? Math.max(acc, 0) : acc);
    }
    layers.push({
      layerIndex: layer.layer_index ?? i,
      inDim,
      outDim,
      shift,
      relu: layer.relu,
      preRelu,
      activations,
    });
    act = activations;
  }

  const score = (act[0] ?? 0) | 0;
  return {
    stage: 'tiny_mlp',
    log2q4Input,
    quantizedInput,
    layers,
    hiddenActivations: [
      layers[0]?.activations ?? [],
      layers[1]?.activations ?? [],
    ],
    score,
    verdict: score > bundle.thresholds.tau_2_mlp ? 'DROP' : 'PASS',
  };
}

/* ------------------------------------------------------------------ */
/* Kernel reference cost mapping (receipts JSON -> terminal stage)     */
/* ------------------------------------------------------------------ */

const COST_PATHS: Record<string, { path: string; program: string }> = {
  tier05: { path: 'tier05', program: 'xdp_og_v2_t05' },
  tier1: { path: 'tier1_clear_benign', program: 'xdp_og_v2_tier1' },
  tier2_gbdt: {
    path: 'tier1_to_t2_gbdt_mtd',
    program: 'xdp_og_v2_gbdt',
  },
  tier2_mlp: {
    path: 'tier1_to_t2_tinymlp',
    program: 'xdp_og_v2_mlp',
  },
};

export function mapKernelReferenceCost(
  receipts: ReceiptsSummary | null | undefined,
  terminalStage: TerminalStage | string,
  activeSlot?: ActiveSlot,
): KernelReferenceCost | null {
  if (!receipts) return null;
  let key = terminalStage;
  if (key === 'tier2') {
    key = activeSlot === 'mlp' ? 'tier2_mlp' : 'tier2_gbdt';
  }
  const mapping = COST_PATHS[key];
  if (!mapping) return null;
  const stats = receipts.latency_10trial?.stats?.[mapping.path];
  const program = receipts.verifier?.programs?.find(
    (p) => p.name === mapping.program,
  );
  return {
    path: mapping.path,
    median_ns_per_pkt: stats ? stats.median : null,
    iqr_ns_per_pkt: stats ? stats.iqr : null,
    verifier_program: program ? program.name : null,
    verifier_insns: program ? program.verified_insns : null,
    scope_honesty: receipts.scope?.latency?.honesty ?? null,
  };
}

/* ------------------------------------------------------------------ */
/* Full cascade                                                        */
/* ------------------------------------------------------------------ */

function deriveFlowKeyHex(opts: CascadeOptions): string | null {
  const source = opts.flowKey ?? opts.flowHash;
  if (source === undefined || typeof source === 'number') return null;
  if (typeof source === 'string') {
    let h = source.trim().toLowerCase();
    if (h.startsWith('0x')) h = h.slice(2);
    return h;
  }
  return flowKeyBytesToHex(source);
}

export function runCascade(
  bundle: ModelsV2Bundle,
  features: readonly number[],
  opts: CascadeOptions = {},
): CascadeResult {
  assertFeatureVector(features);
  // Mirror C og_xdp_v2.bpf.c slot normalization: only the exact
  // TinyMLP slot value selects MLP; any other value defaults GBDT.
  const activeSlot: ActiveSlot = opts.activeSlot === 'mlp' ? 'mlp' : 'gbdt';
  const epochSalt = (opts.epochSalt ?? 0) >>> 0;

  let flowHashU32 = 0;
  if (opts.flowKey !== undefined) {
    flowHashU32 = ogV2HashKey(opts.flowKey, epochSalt);
  } else if (opts.flowHash !== undefined) {
    flowHashU32 = resolveFlowHashU32(epochSalt, opts.flowHash);
  }
  const flowKeyHex = deriveFlowKeyHex(opts);
  const base = {
    activeSlot,
    epochSalt,
    flowHashU32,
    flowKeyHex,
    packetStage: opts.packetStage ?? null,
  };

  const tier05 = evalTier05(bundle, features);
  if (tier05.verdict === 'DROP') {
    return {
      ...base,
      verdict: 'XDP_DROP',
      terminalStage: 'tier05',
      tier05,
      kernelReferenceCost: opts.receipts
        ? mapKernelReferenceCost(opts.receipts, 'tier05', activeSlot)
        : null,
    };
  }

  const tier1 = evalTier1(bundle, features);
  if (tier1.leafClass === 2) {
    return {
      ...base,
      verdict: 'XDP_DROP',
      terminalStage: 'tier1',
      tier05,
      tier1,
      // No receipts latency path exists for CLEAR_ATTACK; never
      // reuse the tier1_clear_benign (class-1) cost for an attack.
      kernelReferenceCost: null,
    };
  }
  if (tier1.leafClass === 1) {
    return {
      ...base,
      verdict: 'XDP_PASS',
      terminalStage: 'tier1',
      tier05,
      tier1,
      kernelReferenceCost: opts.receipts
        ? mapKernelReferenceCost(opts.receipts, 'tier1', activeSlot)
        : null,
    };
  }

  // ESCALATE: hand off to the active tier-2 slot.
  const gbdtInput: FlowHashInput =
    opts.flowKey ?? opts.flowHash ?? flowHashU32;
  if (activeSlot === 'gbdt') {
    const gbdtMtd = evalGbdtMtd(bundle, features, epochSalt, gbdtInput);
    return {
      ...base,
      verdict: gbdtMtd.verdict === 'DROP' ? 'XDP_DROP' : 'XDP_PASS',
      terminalStage: 'tier2_gbdt',
      tier05,
      tier1,
      gbdtMtd,
      kernelReferenceCost: opts.receipts
        ? mapKernelReferenceCost(opts.receipts, 'tier2_gbdt', activeSlot)
        : null,
    };
  }

  const tinyMlp = evalTinyMlpInt8(bundle, features);
  return {
    ...base,
    verdict: tinyMlp.verdict === 'DROP' ? 'XDP_DROP' : 'XDP_PASS',
    terminalStage: 'tier2_mlp',
    tier05,
    tier1,
    tinyMlp,
    kernelReferenceCost: opts.receipts
      ? mapKernelReferenceCost(opts.receipts, 'tier2_mlp', activeSlot)
      : null,
  };
}
