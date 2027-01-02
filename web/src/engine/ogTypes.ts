/**
 * Strict TypeScript types for the OrthoGuard-XDP v2 web engine.
 *
 * Mirrors, field for field, the generated JSON artifacts
 * (web/public/data/models_v2_bundle.json, receipts_summary.json,
 * sample_flows.json and web/tests/fixtures/parity_vectors_500.json)
 * and the frozen integer semantics of common/og_model_v2_abi.h,
 * data_plane/v2/og_maps_v2.h and data_plane/v2/og_xdp_v2.bpf.c.
 * All engine scores are deterministic int32 values.
 */

export interface FeatureMetadata {
  enum: string;
  index: number;
  key: string;
  name: string;
  role: string;
  unit: string;
}

export interface TreeNode {
  feature: number;
  leaf_score: number;
  left: number;
  right: number;
  threshold: number;
}

export interface Tree {
  n_nodes: number;
  nodes: TreeNode[];
  root: number;
  tree_index: number;
}

export interface GbdtModel {
  n_trees: number;
  name: string;
  score_shift: number;
  trees: Tree[];
}

export type Tier1LeafClass = 0 | 1 | 2;
export type Tier1LeafClassName = 'ESCALATE' | 'CLEAR_BENIGN' | 'CLEAR_ATTACK';

export interface Tier1Model extends GbdtModel {
  leaf_class: Tier1LeafClass[];
  leaf_class_names: Record<string, string>;
}

export interface GbdtExpert {
  expert_index: number;
  name: string;
  score_shift: number;
  trees: Tree[];
}

export interface GbdtMtdModel {
  divisor: number;
  experts: GbdtExpert[];
  n_experts: number;
  n_trees_per_expert: number;
  weights: number[];
}

export interface MlpLayer {
  bias: number[];
  in_dim: number;
  layer_index: number;
  out_dim: number;
  relu: boolean;
  shift: number;
  weights: number[][];
}

export interface TinyMlpModel {
  inv_std_q8: number[];
  kind: string;
  layers: MlpLayer[];
  mean_q4: number[];
  n_in: number;
  n_layers: number;
  name: string;
  score_shift: number;
}

export interface Thresholds {
  tau_05: number;
  tau_2_gbdt: number;
  tau_2_mlp: number;
}

export interface ModelArchitecture {
  mlp_layers: number;
  mtd_divisor: number;
  mtd_experts: number;
  mtd_trees_per_expert: number;
  mtd_weights: number[];
  score_shift: number;
  tier05_trees: number;
  tier1_leaf_class_len: number;
  tier1_trees: number;
}

export interface ModelSource {
  abi_hash_header: string;
  abi_hash_header_sha256: string;
  abi_header: string;
  abi_header_sha256: string;
  abi_sha256: string;
  exported_header: string;
  exported_header_sha256: string;
  features_header: string;
  features_header_sha256: string;
}

export interface ModelsV2Bundle {
  features: FeatureMetadata[];
  gbdt_mtd: GbdtMtdModel;
  model_architecture: ModelArchitecture;
  schema: string;
  source: ModelSource;
  thresholds: Thresholds;
  tier05_indices: number[];
  tier0_5: GbdtModel;
  tier1: Tier1Model;
  tiny_mlp_int8: TinyMlpModel;
  t4_ablation?: Record<string, GbdtModel>;
  tier1_alt_eps0?: GbdtModel;
}

/* ------------------------------------------------------------------ */
/* Receipts summary (only the fields the engine consumes are precise)  */
/* ------------------------------------------------------------------ */

export interface LatencyStats {
  iqr: number;
  max: number;
  mean: number;
  median: number;
  min: number;
  n: number;
  p25: number;
  p75: number;
  p95: number;
}

export interface VerifierProgram {
  index: number;
  name: string;
  verified_insns: number;
}

export interface Gate2CascadeRecall {
  recall: number;
  target: number;
  verdict: string;
  gap?: number;
  f1?: number;
  short_flow_recall?: number;
  tiers?: Record<string, number>;
  source?: string;
  [key: string]: unknown;
}

export interface ReceiptsSummary {
  quality_gates?: {
    source?: string;
    gates?: {
      gate2_cascade_recall?: Gate2CascadeRecall;
      [key: string]: unknown;
    };
    [key: string]: unknown;
  };
  latency_10trial: {
    stats: Record<string, LatencyStats>;
    [key: string]: unknown;
  };
  scope: {
    latency: {
      honesty: string;
      [key: string]: unknown;
    };
    netns_redteam?: {
      honesty?: string;
      [key: string]: unknown;
    };
    [key: string]: unknown;
  };
  verifier: {
    programs: VerifierProgram[];
    source?: string;
    total_verified_insns?: number;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/* ------------------------------------------------------------------ */
/* Oracle fixtures: sample flows + 500-vector parity set               */
/* ------------------------------------------------------------------ */

export interface SaltInfo {
  hex: string;
  u32: number;
}

export interface OracleInfo {
  build: string;
  sha256: string;
  tool: string;
}

export type CascadeVerdict = 'XDP_DROP' | 'XDP_PASS';
export type Tier05Verdict = 'DROP' | 'PASS_TO_NEXT';
export type Tier1Verdict = 'DROP' | 'PASS' | 'ESCALATE';
export type Tier2Verdict = 'DROP' | 'PASS';
export type ActiveSlot = 'gbdt' | 'mlp';
export type TerminalStage = 'tier05' | 'tier1' | 'tier2_gbdt' | 'tier2_mlp';
export type EvaluationMode = 'kernel_live' | 'offline_full_cascade';
export type FlowVerdict = 'NONE' | 'BLOCK' | 'CLEAR_BENIGN';
export type KernelTerminalStage =
  | 'entry_cached_drop'
  | 'entry_cached_pass'
  | 'entry_unevaluated_pass'
  | 'tier05'
  | 'tier1'
  | 'tier2_gbdt'
  | 'tier2_mlp';
export type KernelDispatchStage =
  | 'early_pkt1'
  | 'early_pkt3'
  | 'window_first'
  | 'window_periodic'
  | 'none_unevaluated';
export type KernelExecutedStage = 'tier05' | 'tier1' | 'tier2_gbdt' | 'tier2_mlp';
export type KernelReachedStages = Record<KernelExecutedStage, boolean>;

export interface KernelLiveEntry {
  verdict: CascadeVerdict;
  terminal_stage: KernelTerminalStage;
  stages_executed: KernelExecutedStage[];
  reached: KernelReachedStages;
  flow_verdict_before: FlowVerdict;
  flow_verdict_after: FlowVerdict;
  dispatch_stage: KernelDispatchStage;
  pkt_idx: number;
  is_live_kernel_eval_point: boolean;
  offline_short_flow_flush: boolean;
  primary_expert: number | null;
  flow_hash_u32: number | null;
  tier05_score: number | null;
  tier05_verdict: Tier05Verdict | null;
  tier1_leaf_class: number | null;
  tier1_verdict: Tier1Verdict | null;
  tier1_score: number | null;
  tier2_score: number | null;
  tier2_verdict: Tier2Verdict | null;
}

export type KernelLiveBySalt = Record<
  string,
  { gbdt: KernelLiveEntry; mlp: KernelLiveEntry }
>;

export interface Tier05Oracle {
  score: number;
  verdict: Tier05Verdict;
}

export interface Tier1Oracle {
  leaf_class: number;
  leaf_class_name: string;
  leaf_index: number;
  score: number;
}

export interface TinyMlpOracle {
  score: number;
  verdict: Tier2Verdict;
  quantized_input?: number[];
  hidden_activations?: number[][];
}

export interface GbdtMtdOracle {
  expert_order: number[];
  expert_scores: number[];
  flow_hash_u32: number;
  primary_expert: number;
  score: number;
  verdict: Tier2Verdict;
  weighted_numerator: number;
}

export interface CascadeOracleEntry {
  terminal_stage: string;
  verdict: CascadeVerdict;
}

export type CascadeBySalt = Record<
  string,
  { gbdt: CascadeOracleEntry; mlp: CascadeOracleEntry }
>;

export interface FlowEndpoint {
  ip: number[];
  port: number;
}

export interface FlowKeyObject {
  af: number;
  endpoint_a: FlowEndpoint;
  endpoint_b: FlowEndpoint;
  proto: number;
}

export interface SampleOracle {
  cascade_by_salt: CascadeBySalt;
  gbdt_mtd_by_salt: Record<string, GbdtMtdOracle>;
  kernel_live_by_salt: KernelLiveBySalt;
  tier05: Tier05Oracle;
  tier1: Tier1Oracle;
  tiny_mlp_int8: TinyMlpOracle;
}

export interface SampleSnapshot {
  eval_stage: number;
  features: number[];
  is_live_kernel_eval_point: boolean;
  kernel_dispatch_stage: KernelDispatchStage;
  label: string;
  offline_short_flow_flush: boolean;
  oracle: SampleOracle;
  pkt_idx: number;
}

export interface SampleFlow {
  category: string;
  description: string;
  flow_key: FlowKeyObject;
  flow_key_hex: string;
  id: string;
  snapshots: SampleSnapshot[];
  subtype: string;
  title: string;
}

export interface SampleFlowsBundle {
  flows: SampleFlow[];
  oracle: OracleInfo;
  salts: SaltInfo[];
  schema: string;
}

export interface ParityExpected {
  cascade_by_salt: CascadeBySalt;
  gbdt_mtd_by_salt: Record<string, GbdtMtdOracle>;
  tier05: Tier05Oracle;
  tier1: Tier1Oracle;
  tiny_mlp_int8: TinyMlpOracle;
}

export interface ParityVector {
  category: string;
  expected: ParityExpected;
  features: number[];
  flow_key_hex: string;
  id: string;
}

export interface ParityCoverage {
  cascade_gbdt_verdict_counts: Record<string, number>;
  cascade_mlp_verdict_counts: Record<string, number>;
  cascade_terminal_stage_counts_gbdt: Record<string, number>;
  cascade_terminal_stage_counts_mlp: Record<string, number>;
  category_counts: Record<string, number>;
  feature_values: Record<string, number>;
  threshold_exact: Record<string, number>;
  threshold_near: Record<string, number>;
  threshold_near_window: number;
  tier1_leaf_class_counts: Record<string, number>;
  tier1_leaf_class_present: number[];
  [key: string]: unknown;
}

export interface ParityVectorsBundle {
  count: number;
  coverage: ParityCoverage;
  oracle: OracleInfo;
  salts: SaltInfo[];
  schema: string;
  vectors: ParityVector[];
}

/* ------------------------------------------------------------------ */
/* Engine inputs / outputs                                             */
/* ------------------------------------------------------------------ */

/** 88-char hex string (44 bytes) or the raw 44 flow-key bytes. */
export type FlowKeyInput = string | Uint8Array | number[];

/**
 * Hash input accepted by the MTD helpers: either a flow key (whose hash
 * is derived with the epoch salt) or an already-computed flow hash u32.
 */
export type FlowHashInput = FlowKeyInput | number;

export interface TraceStep {
  nodeIdx: number;
  featureIdx: number;
  featureName: string;
  value: number;
  threshold: number;
  direction: 'left' | 'right';
}

export interface Tier05TreeResult {
  treeIndex: number;
  root: number;
  leafIndex: number;
  leafScore: number;
  path: TraceStep[];
}

export interface EvalTier05Result {
  stage: 'tier05';
  score: number;
  verdict: Tier05Verdict;
  trees: Tier05TreeResult[];
}

export interface EvalTier1Result {
  stage: 'tier1';
  leafIndex: number;
  leafScore: number;
  score: number;
  leafClass: Tier1LeafClass;
  leafClassName: Tier1LeafClassName;
  verdict: Tier1Verdict;
  path: TraceStep[];
}

export interface ActiveTreeId {
  globalTreeId: number;
  expertIndex: number;
  treeIndex: number;
  weight: number;
  role: 'primary' | 'other';
}

export interface MtdSelection {
  epochSalt: number;
  flowHashU32: number;
  primaryExpert: number;
  expertOrder: number[];
  expertWeights: number[];
  activeTreeIds: ActiveTreeId[];
}

export interface GbdtExpertTreeTrace {
  treeIndex: number;
  leafIndex: number;
  leafScore: number;
  path: TraceStep[];
}

export interface GbdtExpertResult {
  expertIndex: number;
  weight: number;
  score: number;
  trees: GbdtExpertTreeTrace[];
}

export interface EvalGbdtMtdResult {
  stage: 'gbdt_mtd';
  epochSalt: number;
  flowHashU32: number;
  primaryExpert: number;
  expertOrder: number[];
  expertWeights: number[];
  expertScores: number[];
  weightedNumerator: number;
  score: number;
  verdict: Tier2Verdict;
  experts: GbdtExpertResult[];
  activeTreeIds: ActiveTreeId[];
}

export interface MlpLayerTrace {
  layerIndex: number;
  inDim: number;
  outDim: number;
  shift: number;
  relu: boolean;
  preRelu: number[];
  activations: number[];
}

export interface EvalTinyMlpResult {
  stage: 'tiny_mlp';
  log2q4Input: number[];
  quantizedInput: number[];
  layers: MlpLayerTrace[];
  hiddenActivations: [number[], number[]];
  score: number;
  verdict: Tier2Verdict;
}

export interface KernelReferenceCost {
  path: string;
  median_ns_per_pkt: number | null;
  iqr_ns_per_pkt: number | null;
  verifier_program: string | null;
  verifier_insns: number | null;
  scope_honesty: string | null;
}

export interface CascadeOptions {
  epochSalt?: number;
  flowHash?: FlowHashInput;
  flowKey?: FlowKeyInput;
  activeSlot?: ActiveSlot;
  packetStage?: number | string;
  receipts?: ReceiptsSummary;
}

export interface CascadeResult {
  activeSlot: ActiveSlot;
  epochSalt: number;
  /** Creation/epoch flow hash, or null when neither flowKey nor flowHash was supplied. */
  flowHashU32: number | null;
  hasFlowKey: boolean;
  flowKeyHex: string | null;
  packetStage: number | string | null;
  verdict: CascadeVerdict;
  terminalStage: TerminalStage;
  tier05: EvalTier05Result;
  tier1?: EvalTier1Result;
  gbdtMtd?: EvalGbdtMtdResult;
  tinyMlp?: EvalTinyMlpResult;
  kernelReferenceCost: KernelReferenceCost | null;
}

/* ------------------------------------------------------------------ */
/* Kernel-faithful packet / flow replay                                */
/* ------------------------------------------------------------------ */

export interface KernelPacketOptions {
  pktIdx: number;
  evalStage?: number | null;
  priorFlowVerdict?: FlowVerdict;
  creationSalt?: number;
  currentEpochSalt?: number;
  stickyPrimaryExpert?: number;
  activeSlot?: ActiveSlot;
  flowKey?: FlowKeyInput;
  flowHash?: FlowHashInput;
  receipts?: ReceiptsSummary;
}

export interface KernelReferenceEval<T> {
  reached: boolean;
  reason: string | null;
  result: T | null;
}

export interface KernelReferenceBundle {
  tier05: KernelReferenceEval<EvalTier05Result>;
  tier1: KernelReferenceEval<EvalTier1Result>;
  gbdtMtd: KernelReferenceEval<EvalGbdtMtdResult>;
  tinyMlp: KernelReferenceEval<EvalTinyMlpResult>;
}

export interface KernelPacketResult {
  mode: 'kernel_live';
  pktIdx: number;
  evalStage: number | null;
  activeSlot: ActiveSlot;
  creationSalt: number;
  currentEpochSalt: number;
  priorFlowVerdict: FlowVerdict;
  nextFlowVerdict: FlowVerdict;
  dispatchStage: KernelDispatchStage;
  isLiveKernelEvalPoint: boolean;
  isPeriodic: boolean;
  offlineShortFlowFlush: boolean;
  verdict: CascadeVerdict;
  terminalStage: KernelTerminalStage;
  stagesExecuted: KernelExecutedStage[];
  reached: KernelReachedStages;
  hasFlowKey: boolean;
  flowHashU32: number | null;
  creationFlowHashU32: number | null;
  stickyPrimaryExpert: number | null;
  tier05?: EvalTier05Result;
  tier1?: EvalTier1Result;
  gbdtMtd?: EvalGbdtMtdResult;
  tinyMlp?: EvalTinyMlpResult;
  reference: KernelReferenceBundle;
  kernelReferenceCost: KernelReferenceCost | null;
}

export interface KernelFlowSnapshot {
  pkt_idx: number;
  eval_stage: number;
  features: readonly number[];
}

export interface KernelFlowSimulationOptions {
  creationSalt?: number;
  currentEpochSalt?: number;
  stickyPrimaryExpert?: number;
  activeSlot?: ActiveSlot;
  flowKey?: FlowKeyInput;
  flowHash?: FlowHashInput;
  receipts?: ReceiptsSummary;
  priorFlowVerdict?: FlowVerdict;
}

export interface KernelFlowSimulationResult {
  creationSalt: number;
  currentEpochSalt: number;
  stickyPrimaryExpert: number | null;
  creationFlowHashU32: number | null;
  hasFlowKey: boolean;
  steps: KernelPacketResult[];
  finalFlowVerdict: FlowVerdict;
}

/** A cascade verdict annotated with its kernel reference cost. */
export type TimedVerdict = CascadeResult;

/* ------------------------------------------------------------------ */
/* W8A holdout replay: dataset schema                                 */
/* (web/public/data/holdout_replay.json, schema                      */
/*  "orthoguard-v2-web-holdout-replay/1")                            */
/* ------------------------------------------------------------------ */

export interface HoldoutFamilyCount {
  id?: number;
  n_samples: number;
  n_benign: number;
  n_attack: number;
}

export interface HoldoutProvenanceSourceFile {
  name: string;
  rows_selected: number;
  rows_total: number;
  sha256: string;
}

export interface HoldoutProvenance {
  dataset?: string;
  dispatch_stage_counts?: Record<string, number>;
  eval_stage_counts?: Record<string, number>;
  family_counts?: Record<string, number>;
  field_encoding?: string;
  flow_key_note?: string;
  n_attack?: number;
  n_benign?: number;
  n_samples?: number;
  overlap_with_sample_scenarios?: {
    n_rows?: number;
    note?: string;
    sample_ids?: string[];
    subtypes?: string[];
    [key: string]: unknown;
  };
  pkt_idx_counts?: Record<string, number>;
  scope_note?: string;
  selection_method?: string;
  source_files?: HoldoutProvenanceSourceFile[];
  subtype_counts?: Record<string, number>;
  target_per_subtype?: number;
  [key: string]: unknown;
}

export interface HoldoutOracle {
  tier05_score: number;
  tier1_leaf_class: Tier1LeafClass;
  tier1_leaf_index: number;
  mlp_score: number;
  /** Comma-separated 4 ints in top-level salts[] order. */
  gbdt_score_by_salt: string;
  /** Comma-separated 4 "PASS"/"DROP" values in salts[] order. */
  offline_verdict_gbdt_by_salt: string;
  offline_verdict_mlp: Tier2Verdict;
  live_verdict_gbdt_s0: CascadeVerdict;
  live_terminal_gbdt_s0: KernelTerminalStage;
}

export interface HoldoutSample {
  id: string;
  family: string;
  subtype: string;
  ground_truth: 0 | 1;
  pkt_idx: number;
  eval_stage: number;
  kernel_dispatch_stage: KernelDispatchStage;
  is_live_kernel_eval_point: boolean;
  flow_key_hex: string;
  features: number[];
  overlap_with_sample_scenarios?: boolean;
  oracle: HoldoutOracle;
}

export interface HoldoutReplayDataset {
  schema: string;
  abi_sha256: string;
  provenance: HoldoutProvenance;
  thresholds: Thresholds;
  salts: SaltInfo[];
  families: Record<string, HoldoutFamilyCount>;
  summary: {
    n_samples: number;
    n_benign: number;
    n_attack: number;
    n_live_kernel_eval_points: number;
    n_overlap_with_sample_scenarios: number;
  };
  samples: HoldoutSample[];
}

/* ------------------------------------------------------------------ */
/* W8A batch replay                                                   */
/* ------------------------------------------------------------------ */

export type BatchExecutionMode = 'offline_cascade' | 'live_kernel';

export interface BatchReplayOptions {
  activeSlot: ActiveSlot;
  epochSalt: number;
  executionMode: BatchExecutionMode;
  boundaryWindow?: number;
}

export interface ConfusionMatrix {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  total: number;
  precision: number | null;
  recall: number | null;
  fpr: number | null;
  accuracy: number | null;
}

export type FunnelBucket =
  | 'tier05_drop'
  | 'tier05_pass'
  | 'tier1_clear_benign'
  | 'tier1_clear_attack'
  | 'tier2_gbdt_pass'
  | 'tier2_gbdt_drop'
  | 'tier2_mlp_pass'
  | 'tier2_mlp_drop'
  | 'entry_unevaluated_pass';

/**
 * Terminal-stage funnel. The 9 bucket counts are exposed both as flat
 * fields and as the `counts` record (always in sync); `percentages`
 * holds count*100/total per bucket, or null when total is 0.
 */
export interface CascadeFunnel {
  total: number;
  tier05_drop: number;
  tier05_pass: number;
  tier1_clear_benign: number;
  tier1_clear_attack: number;
  tier2_gbdt_pass: number;
  tier2_gbdt_drop: number;
  tier2_mlp_pass: number;
  tier2_mlp_drop: number;
  entry_unevaluated_pass: number;
  counts: Record<FunnelBucket, number>;
  percentages: Record<FunnelBucket, number | null>;
}

/**
 * One half-open histogram bin `[lower, upper)`: `lower === null` is the
 * open -infinity end, `upper === null` is the open +infinity end, and
 * `includeUpper` is false for every finite upper (the upper end is
 * exclusive). A score exactly equal to the threshold therefore lands
 * in the first bin above the threshold, matching the strict
 * `score > threshold` drop semantics of every tier.
 */
export interface ScoreHistogramBin {
  lower: number | null;
  upper: number | null;
  includeUpper?: boolean;
  benign: number;
  attack: number;
}

export type ScoreHistogramModel = 'tier05' | 'gbdt_mtd' | 'tiny_mlp_int8';

export interface ScoreHistogram {
  model: ScoreHistogramModel;
  threshold: number;
  bins: ScoreHistogramBin[];
  benignTotal: number;
  attackTotal: number;
}

export interface BatchSampleScores {
  tier05: number;
  tier1LeafClass: Tier1LeafClass;
  tier1: number;
  gbdtMtd: number;
  tinyMlp: number;
}

export interface BatchSampleOutcome {
  id: string;
  outcome: 'TP' | 'FP' | 'TN' | 'FN';
  isBoundary: boolean;
  marginToThreshold: number | null;
  terminalStage: TerminalStage | KernelTerminalStage;
  scores: BatchSampleScores;
}

export interface BatchReplayResult {
  options: BatchReplayOptions;
  total: number;
  confusion: ConfusionMatrix;
  funnel: CascadeFunnel;
  histograms: {
    tier05: ScoreHistogram;
    gbdt_mtd: ScoreHistogram;
    tiny_mlp_int8: ScoreHistogram;
  };
  outcomes: BatchSampleOutcome[];
}

export interface MtdSaltSweepEntry {
  salt: number;
  saltHex: string;
  epochSalt: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  total: number;
  precision: number | null;
  recall: number | null;
  fpr: number | null;
  accuracy: number | null;
  confusion: ConfusionMatrix;
}

export interface MtdSaltSweepResult {
  executionMode: BatchExecutionMode;
  activeSlot: ActiveSlot;
  salts: number[];
  totalSamples: number;
  perSalt: MtdSaltSweepEntry[];
  /** Alias of `perSalt` (same array, same order). */
  entries: MtdSaltSweepEntry[];
  maxRecall: number | null;
  minRecall: number | null;
  /** maxRecall - minRecall over non-null recalls, else null. */
  recallDelta: number | null;
  /** Alias of `recallDelta`. */
  recallRange: number | null;
  maxFpr: number | null;
  minFpr: number | null;
  /** maxFpr - minFpr over non-null fprs, else null. */
  fprDelta: number | null;
  /** Alias of `fprDelta`. */
  fprRange: number | null;
}

/* ------------------------------------------------------------------ */
/* W8A perturbation lab                                               */
/* ------------------------------------------------------------------ */

export type PerturbationLevel = 'mild' | 'moderate' | 'severe';

export interface FeatureInvariantViolation {
  code: string;
  message: string;
  /** Feature index the violation concerns, or null for whole-vector issues. */
  feature: number | null;
}

export interface FeatureInvariantReport {
  ok: boolean;
  featureCount: number;
  violations: FeatureInvariantViolation[];
}

export interface PerturbationOptions {
  level: PerturbationLevel;
  seed: number;
  baseSampleIndex?: number;
  activeSlot?: ActiveSlot;
  epochSalt?: number;
  executionMode?: BatchExecutionMode;
}

export interface FeatureDelta {
  index: number;
  key: string;
  before: number;
  after: number;
  delta: number;
}

/**
 * Full evaluation of one feature vector under both Tier-2 slots.
 * `activeVerdict`/`terminalStage`/`dispatchStage` follow the requested
 * active slot and execution mode (dispatchStage is null offline).
 */
export interface PerturbationEvaluation {
  tier05Score: number;
  tier05Verdict: Tier05Verdict;
  tier1LeafClass: Tier1LeafClass;
  tier1LeafIndex: number;
  tier1Score: number;
  tier1Verdict: Tier1Verdict;
  gbdtScore: number;
  gbdtVerdict: Tier2Verdict;
  gbdtPrimaryExpert: number;
  gbdtFlowHashU32: number;
  gbdtWeightedNumerator: number;
  mlpScore: number;
  mlpVerdict: Tier2Verdict;
  gbdtCascadeVerdict: CascadeVerdict;
  mlpCascadeVerdict: CascadeVerdict;
  activeVerdict: CascadeVerdict;
  terminalStage: TerminalStage | KernelTerminalStage;
  dispatchStage: KernelDispatchStage | null;
  activeSlot: ActiveSlot;
  executionMode: BatchExecutionMode;
  epochSalt: number;
}

export interface PerturbationResult {
  baseSample: HoldoutSample;
  level: PerturbationLevel;
  seed: number;
  seedHex: string;
  perturbedFeatures: number[];
  featureDeltas: FeatureDelta[];
  baseEval: PerturbationEvaluation;
  perturbedEval: PerturbationEvaluation;
  flippedVerdict: boolean;
  tier2Disagreement: boolean;
  invariants: FeatureInvariantReport;
}

export interface PerturbationBatchOptions {
  level: PerturbationLevel;
  batchSeed: number;
  count?: number;
  activeSlot: ActiveSlot;
  epochSalt: number;
  executionMode: BatchExecutionMode;
}

export interface PerturbationBatchSummary {
  totalFlows: number;
  totalAttacks: number;
  attacksBlocked: number;
  totalBenign: number;
  benignPassed: number;
  earlyExitCount: number;
  tier2Count: number;
  flippedCount: number;
  disagreementCount: number;
  tier05Drop: number;
  tier05Pass: number;
  tier1ClearBenign: number;
  tier1ClearAttack: number;
  tier2Pass: number;
  tier2Drop: number;
  deferredPass: number;
  allInvariantsOk: boolean;
  invariantsPassed: number;
  invariantsTotal: number;
}

export interface PerturbationBatchResult {
  level: PerturbationLevel;
  batchSeed: number;
  batchSeedHex: string;
  count: number;
  activeSlot: ActiveSlot;
  epochSalt: number;
  executionMode: BatchExecutionMode;
  results: PerturbationResult[];
  flows: PerturbationResult[];
  summary: PerturbationBatchSummary;
}
