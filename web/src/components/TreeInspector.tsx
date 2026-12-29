import { useMemo, useState } from 'react';
import { ChevronDown, Cpu, GitBranch, Layers, ShieldCheck, Zap } from 'lucide-react';
import { evalGbdtMtd, evalTier05, evalTier1, evalTinyMlpInt8 } from '../engine/ogEval';
import { buildKernelReplayForFlow } from '../engine/kernelReplay';
import type {
  ActiveSlot,
  EvaluationMode,
  FlowKeyInput,
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlowsBundle,
  SampleOracle,
  TraceStep,
} from '../engine/ogTypes';
import type { Locale } from '../i18n/copy';
import { RECEIPT_PARITY_COUNTERS } from '../receiptCounters';

/**
 * Glass-box tree inspector (controlled, bilingual EN/VI).
 *
 * The parent owns the effective f0–f29 `features`, the MTD `epochSalt`, the
 * active Tier-2 slot, the snapshot C-oracle expectations and the set of
 * user-modified feature indices. Every score/path shown here is recomputed
 * live with the bit-exact TS evaluators (`evalTier05`, `evalTier1`,
 * `evalGbdtMtd`, `evalTinyMlpInt8`); nothing is copied from the oracle
 * except inside the parity strip, which is enabled only for an unmodified
 * snapshot evaluated at a shipped salt — feature overrides, a custom
 * salt, an unknown modified-index state (null), or a missing flow key fail
 * closed and disable it (the live scores then have no shipped C-oracle twin).
 *
 * Kernel Telemetry theme: canvas #0B0F19 · panels #111827 · borders #1F2937.
 */

export interface TreeInspectorProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  receipts: ReceiptsSummary | null;
  /** Effective f0–f29 vector (snapshot base + any user overrides). */
  features: readonly number[] | null;
  flowKey: FlowKeyInput | null;
  epochSalt: number;
  activeSlot: ActiveSlot;
  /** C-oracle expectations of the pristine snapshot; null disables parity. */
  oracle: SampleOracle | null;
  modifiedIndices: readonly number[] | ReadonlySet<number> | null;
  evalMode?: EvaluationMode;
  sampleFlows?: SampleFlowsBundle | null;
  selectedFlowId?: string | null;
  snapshotIndex?: number;
  creationSalt?: number;
}

type InspectorModel = 'tier05' | 'tier1' | 'gbdt' | 'mlp';

interface InspectorCopy {
  title: string;
  subtitle: string;
  modelLabel: string;
  treeLabel: string;
  activeSlotLabel: string;
  waitingData: string;
  tier05Short: string;
  tier1Short: string;
  gbdtShort: string;
  mlpShort: string;
  tier05Tree: (i: number) => string;
  tier1Tree: string;
  gbdtTree: (expert: number, tree: number) => string;
  mlpInputOption: string;
  mlpLayerOption: (layer: number, dim: number) => string;
  mlpOutputOption: (dim: number) => string;
  outputTitle: (dim: number) => string;
  offlineReferenceBadge: string;
  parityOfflineNote: string;
  parityScore: string;
  parityLeafClass: string;
  parityVerdict: string;
  parityPrimaryExpert: string;
  parityValue: string;
  selectedDetailTitle: string;
  tier1Title: string;
  tier1Hint: string;
  tier05Title: string;
  tier05Hint: string;
  gbdtTitle: string;
  gbdtHint: string;
  mlpTitle: string;
  mlpHint: string;
  expandHint: string;
  treeWord: string;
  leafLabel: string;
  scoreLabel: string;
  nodeLabel: string;
  leftLabel: string;
  rightLabel: string;
  modifiedTag: string;
  primaryExpert: string;
  expertPrimary: string;
  expertOther: string;
  weightedScore: string;
  thresholdLabel: string;
  outputLabel: string;
  quantizedTitle: string;
  hiddenTitle: (layer: number, dim: number) => string;
  parityTitle: string;
  parityHint: string;
  parityJs: string;
  parityOracle: string;
  parityMatch: string;
  parityMismatch: string;
  parityDisabled: string;
  parityDisabledOverrides: string;
  parityDisabledSalt: string;
  parityDisabledUnknownModified: string;
  parityDisabledNoFlowKey: string;
  parityCountersTitle: string;
  receiptsDerived: string;
  receiptsFallback: string;
}

const COPY: Record<Locale, InspectorCopy> = {
  en: {
    title: 'Tree inspector',
    subtitle:
      'Live glass-box replay of every integer decision — root-to-leaf predicates, per-tree votes and TinyMLP activations, recomputed from f0–f29 on every edit.',
    modelLabel: 'Model',
    treeLabel: 'Tree / layer',
    activeSlotLabel: 'active Tier-2 slot',
    waitingData:
      'Waiting for the model bundle and a 30-feature vector — the live tree walk starts as soon as both are available.',
    tier05Short: 'Tier-0.5',
    tier1Short: 'Tier-1',
    gbdtShort: 'GBDT-MTD',
    mlpShort: 'TinyMLP',
    tier05Tree: (i) => `Tier-0.5 tree ${i}`,
    tier1Tree: 'Tier-1 tree 0',
    gbdtTree: (expert, tree) => `Expert ${expert} · tree ${tree}`,
    mlpInputOption: 'Quantized input (30)',
    mlpLayerOption: (layer, dim) => `Layer ${layer} activations (${dim})`,
    mlpOutputOption: (dim) => `Output layer activations (${dim})`,
    outputTitle: (dim) => `Output layer (dim ${dim})`,
    offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
    parityOfflineNote:
      'Offline C-oracle comparison (og_eval_v2 ungated full cascade) verifies score, leaf class, verdict and primary expert; live-kernel packet-stage gating is checked separately and is not part of this comparison.',
    parityScore: 'score',
    parityLeafClass: 'leaf class',
    parityVerdict: 'verdict',
    parityPrimaryExpert: 'primary expert',
    parityValue: 'value',
    selectedDetailTitle: 'Selected tree / layer',
    tier1Title: 'Tier-1 — root-to-leaf predicates',
    tier1Hint: 'single tree · integer feature ≤ threshold goes left, otherwise right',
    tier05Title: 'Tier-0.5 — per-tree paths (expandable)',
    tier05Hint: '8 trees · leaf_score votes sum to the Tier-0.5 score',
    gbdtTitle: 'GBDT-MTD — per-expert paths (expandable)',
    gbdtHint: '3 experts × 6 trees · weights 24:13:13 ÷ 50 · primary expert follows the epoch salt',
    mlpTitle: 'TinyMLP INT8 — quantized input & hidden activations',
    mlpHint: 'ilog2-Q4 front-end → quantized input → dense INT8 layers (ReLU hidden layers)',
    expandHint: 'expand a tree to inspect every predicate on its root-to-leaf path',
    treeWord: 'tree',
    leafLabel: 'leaf',
    scoreLabel: 'score',
    nodeLabel: 'node',
    leftLabel: 'left',
    rightLabel: 'right',
    modifiedTag: 'edited',
    primaryExpert: 'primary expert',
    expertPrimary: 'primary · w24',
    expertOther: 'other · w13',
    weightedScore: 'weighted score',
    thresholdLabel: 'threshold τ',
    outputLabel: 'output score',
    quantizedTitle: 'Quantized input (int8)',
    hiddenTitle: (layer, dim) => `Hidden layer ${layer} (dim ${dim})`,
    parityTitle: '4-layer parity strip — live JS vs C oracle',
    parityHint:
      'Tier-0.5, Tier-1, GBDT-MTD and TinyMLP scores side by side. Shown only for the unmodified snapshot at a shipped salt; overrides or a custom salt disable the comparison.',
    parityJs: 'live JS',
    parityOracle: 'C oracle',
    parityMatch: 'MATCH',
    parityMismatch: 'DIFF',
    parityDisabled: 'disabled',
    parityDisabledOverrides:
      'Disabled — feature overrides are active, so the live vector no longer matches the frozen C-oracle snapshot. Reset the overrides to re-enable.',
    parityDisabledSalt:
      'Disabled — custom epoch salt has no shipped C-oracle twin. Rotate back to a shipped salt (0x00000000 or 0x3c6ef372) to re-enable.',
    parityDisabledUnknownModified:
      'Disabled — modified-feature state is unknown (unavailable), so parity cannot be verified closed. Waiting for the feature-override state to load before comparing live JS to the C oracle.',
    parityDisabledNoFlowKey:
      'Disabled — flow key is unavailable (null), so the GBDT-MTD live score has no valid flow hash to compare. Parity stays off until a flow key is provided.',
    parityCountersTitle: 'Verified parity counters (receiptCounters.ts)',
    receiptsDerived:
      'Parity counters are defined in receiptCounters.ts from their source receipts — not read from the latency/reload summary JSON. Receipts summary is loaded for latency/reload context.',
    receiptsFallback:
      'Parity counters are defined in receiptCounters.ts from their source receipts — not read from the latency/reload summary JSON. Receipts summary is not loaded.',
  },
  vi: {
    title: 'Trình kiểm tra cây',
    subtitle:
      'Phát lại trực tiếp mọi quyết định nguyên — predicate từ gốc đến lá, phiếu từng cây và activations TinyMLP, tính lại từ f0–f29 sau mỗi lần sửa.',
    modelLabel: 'Mô hình',
    treeLabel: 'Cây / lớp',
    activeSlotLabel: 'slot Tier-2 hoạt động',
    waitingData:
      'Đang chờ bundle mô hình và vector 30 feature — duyệt cây trực tiếp bắt đầu ngay khi cả hai sẵn sàng.',
    tier05Short: 'Tier-0.5',
    tier1Short: 'Tier-1',
    gbdtShort: 'GBDT-MTD',
    mlpShort: 'TinyMLP',
    tier05Tree: (i) => `Cây Tier-0.5 ${i}`,
    tier1Tree: 'Cây Tier-1 số 0',
    gbdtTree: (expert, tree) => `Expert ${expert} · cây ${tree}`,
    mlpInputOption: 'Input đã lượng tử hoá (30)',
    mlpLayerOption: (layer, dim) => `Activations lớp ${layer} (${dim})`,
    mlpOutputOption: (dim) => `Activations lớp output (${dim})`,
    outputTitle: (dim) => `Lớp output (dim ${dim})`,
    offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
    parityOfflineNote:
      'So sánh C-oracle offline (og_eval_v2 full cascade không gating) kiểm tra score, lớp lá, phán quyết và expert chính; packet-stage gating của kernel trực tiếp được kiểm tra riêng và không nằm trong so sánh này.',
    parityScore: 'score',
    parityLeafClass: 'lớp lá',
    parityVerdict: 'phán quyết',
    parityPrimaryExpert: 'expert chính',
    parityValue: 'giá trị',
    selectedDetailTitle: 'Cây / lớp đã chọn',
    tier1Title: 'Tier-1 — predicate từ gốc đến lá',
    tier1Hint: 'một cây · feature nguyên ≤ ngưỡng đi trái, ngược lại đi phải',
    tier05Title: 'Tier-0.5 — đường đi từng cây (mở rộng được)',
    tier05Hint: '8 cây · các phiếu leaf_score cộng thành điểm Tier-0.5',
    gbdtTitle: 'GBDT-MTD — đường đi từng expert (mở rộng được)',
    gbdtHint: '3 experts × 6 cây · trọng số 24:13:13 ÷ 50 · expert chính theo epoch salt',
    mlpTitle: 'TinyMLP INT8 — input đã lượng tử hoá & activations ẩn',
    mlpHint: 'front-end ilog2-Q4 → input đã lượng tử hoá → các lớp dense INT8 (lớp ẩn ReLU)',
    expandHint: 'mở rộng một cây để xem mọi predicate trên đường từ gốc đến lá',
    treeWord: 'cây',
    leafLabel: 'lá',
    scoreLabel: 'điểm',
    nodeLabel: 'node',
    leftLabel: 'trái',
    rightLabel: 'phải',
    modifiedTag: 'đã sửa',
    primaryExpert: 'expert chính',
    expertPrimary: 'chính · w24',
    expertOther: 'phụ · w13',
    weightedScore: 'điểm có trọng số',
    thresholdLabel: 'ngưỡng τ',
    outputLabel: 'điểm output',
    quantizedTitle: 'Input đã lượng tử hoá (int8)',
    hiddenTitle: (layer, dim) => `Lớp ẩn ${layer} (dim ${dim})`,
    parityTitle: 'Dải parity 4 lớp — JS trực tiếp vs C oracle',
    parityHint:
      'Điểm Tier-0.5, Tier-1, GBDT-MTD và TinyMLP đặt cạnh nhau. Chỉ hiển thị cho snapshot chưa sửa ở salt đã ship; override hoặc salt tuỳ chỉnh sẽ tắt phép so sánh.',
    parityJs: 'JS trực tiếp',
    parityOracle: 'C oracle',
    parityMatch: 'KHỚP',
    parityMismatch: 'LỆCH',
    parityDisabled: 'đã tắt',
    parityDisabledOverrides:
      'Đã tắt — đang có override feature, nên vector trực tiếp không còn khớp snapshot C-oracle đã đóng băng. Đặt lại overrides để bật lại.',
    parityDisabledSalt:
      'Đã tắt — epoch salt tuỳ chỉnh không có bản C-oracle đã ship tương ứng. Xoay về salt đã ship (0x00000000 hoặc 0x3c6ef372) để bật lại.',
    parityDisabledUnknownModified:
      'Đã tắt — trạng thái feature đã sửa chưa được biết (không sẵn sàng), nên không thể kiểm chứng parity một cách đóng kín. Đang chờ trạng thái override feature được tải trước khi so sánh JS trực tiếp với C oracle.',
    parityDisabledNoFlowKey:
      'Đã tắt — flow key không sẵn sàng (null), nên điểm GBDT-MTD trực tiếp không có flow hash hợp lệ để so sánh. Parity vẫn tắt cho đến khi có flow key.',
    parityCountersTitle: 'Bộ đếm parity đã kiểm chứng (receiptCounters.ts)',
    receiptsDerived:
      'Bộ đếm parity được định nghĩa trong receiptCounters.ts từ receipts nguồn của chúng — không đọc từ JSON tóm tắt latency/reloads. Tóm tắt receipts đã tải cho ngữ cảnh latency/reloads.',
    receiptsFallback:
      'Bộ đếm parity được định nghĩa trong receiptCounters.ts từ receipts nguồn của chúng — không đọc từ JSON tóm tắt latency/reloads. Tóm tắt receipts chưa tải.',
  },
};

function formatInt(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}

function hex32(value: number): string {
  return `0x${(value >>> 0).toString(16).padStart(8, '0')}`;
}

interface PredicateListProps {
  steps: readonly TraceStep[];
  leafLabel: string;
  modifiedSet: ReadonlySet<number>;
  copy: InspectorCopy;
}

function PredicateList({ steps, leafLabel, modifiedSet, copy }: PredicateListProps) {
  if (steps.length === 0) {
    return <p className="font-mono text-xs text-slate-300">{leafLabel}</p>;
  }
  return (
    <ol className="space-y-1 font-mono text-xs">
      {steps.map((step, i) => {
        const modified = modifiedSet.has(step.featureIdx);
        const isLeft = step.direction === 'left';
        return (
          <li
            key={`${step.nodeIdx}-${step.featureIdx}-${i}`}
            className={`flex flex-wrap items-baseline gap-x-2 gap-y-0.5 rounded border px-2 py-1 ${
              modified
                ? 'border-amber-500/50 bg-amber-500/5'
                : 'border-[#1F2937] bg-[#0B0F19]'
            }`}
          >
            <span className="text-slate-400">
              #{i + 1} · {copy.nodeLabel} {step.nodeIdx}
            </span>
            <span className="text-slate-200">
              <span className="text-slate-400">f{step.featureIdx}</span> {step.featureName}
            </span>
            <span className="text-slate-400 tabular-nums">= {formatInt(step.value)}</span>
            <span className="text-slate-300 tabular-nums">
              {isLeft ? '≤' : '>'}
            </span>
            <span className="text-slate-400 tabular-nums">{formatInt(step.threshold)}</span>
            <span aria-hidden="true" className="text-slate-600">
              →
            </span>
            <span className={isLeft ? 'font-semibold text-emerald-300' : 'font-semibold text-amber-300'}>
              {isLeft ? copy.leftLabel : copy.rightLabel}
            </span>
            {modified ? (
              <span className="ml-auto text-[10px] text-amber-300">● {copy.modifiedTag}</span>
            ) : null}
          </li>
        );
      })}
      <li className="rounded border border-violet-500/40 bg-violet-500/10 px-2 py-1 font-semibold text-violet-200">
        {leafLabel}
      </li>
    </ol>
  );
}

interface ActivationBarsProps {
  title: string;
  values: readonly number[];
  prefix: string;
  positiveClass: string;
}

function ActivationBars({ title, values, prefix, positiveClass }: ActivationBarsProps) {
  const maxAbs = values.reduce((m, v) => Math.max(m, Math.abs(v)), 0) || 1;
  return (
    <div>
      <h5 className="font-mono text-[11px] tracking-[0.14em] text-slate-400 uppercase">
        {title} <span className="text-slate-400">({values.length})</span>
      </h5>
      {values.length === 0 ? (
        <p className="mt-1 font-mono text-xs text-slate-400">—</p>
      ) : (
        <div className="mt-1.5 grid gap-1 xl:grid-cols-2">
          {values.map((value, i) => (
            <div
              key={`${prefix}${i}`}
              tabIndex={0}
              title={`${prefix}${i}: ${Math.trunc(value)}`}
              className="flex items-center gap-2 font-mono text-[10px]"
            >
              <span className="w-12 shrink-0 text-slate-400">
                {prefix}
                {i}
              </span>
              <span className="h-2 min-w-0 flex-1 overflow-hidden rounded bg-[#111827]" aria-hidden="true">
                <span
                  className={`block h-full rounded ${value < 0 ? 'bg-red-400' : positiveClass}`}
                  style={{ width: `${Math.min(100, (Math.abs(value) / maxAbs) * 100).toFixed(1)}%` }}
                />
              </span>
              <span className="w-16 shrink-0 text-right text-slate-300 tabular-nums">
                {formatInt(value)}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function TreeInspector({
  lang,
  bundle,
  receipts,
  features,
  flowKey,
  epochSalt,
  activeSlot,
  oracle,
  modifiedIndices,
  evalMode = 'kernel_live',
  sampleFlows = null,
  selectedFlowId = null,
  snapshotIndex = 0,
  creationSalt = 0,
}: TreeInspectorProps) {
  const t = COPY[lang] ?? COPY.en;
  const saltNow = epochSalt >>> 0;
  const saltHex = hex32(saltNow);
  const live = evalMode === 'kernel_live';

  const [model, setModel] = useState<InspectorModel>('tier1');
  const [selectedTree, setSelectedTree] = useState(0);

  const modifiedSet = useMemo<ReadonlySet<number>>(() => {
    if (!modifiedIndices) return new Set<number>();
    return modifiedIndices instanceof Set
      ? modifiedIndices
      : new Set<number>(modifiedIndices as readonly number[]);
  }, [modifiedIndices]);

  const hasFeatures = features !== null && features.length === 30;
  const selectedFlow =
    sampleFlows?.flows.find((flow) => flow.id === selectedFlowId) ??
    sampleFlows?.flows[0] ??
    null;

  const kernelStep = useMemo(() => {
    if (!live || !bundle || !hasFeatures || !selectedFlow) return null;
    return (
      buildKernelReplayForFlow(
        bundle,
        selectedFlow,
        snapshotIndex,
        features as readonly number[],
        {
          creationSalt,
          currentEpochSalt: saltNow,
          activeSlot,
          receipts,
        },
      )?.step ?? null
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, bundle, hasFeatures, selectedFlow, snapshotIndex, features, creationSalt, saltNow, activeSlot, receipts]);

  /* Raw ungated evaluators for the offline C-oracle parity strip, plus the
     display evaluators (live-kernel reference / executed values). */
  const rawTier05 = useMemo(() => {
    if (!bundle || !hasFeatures) return null;
    return evalTier05(bundle, features as readonly number[]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bundle, hasFeatures, features]);

  const rawTier1 = useMemo(() => {
    if (!bundle || !hasFeatures) return null;
    return evalTier1(bundle, features as readonly number[]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bundle, hasFeatures, features]);

  const rawGbdt = useMemo(() => {
    if (!bundle || !hasFeatures || flowKey === null) return null;
    return evalGbdtMtd(bundle, features as readonly number[], saltNow, flowKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bundle, hasFeatures, features, saltNow, flowKey]);

  const rawMlp = useMemo(() => {
    if (!bundle || !hasFeatures) return null;
    return evalTinyMlpInt8(bundle, features as readonly number[]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bundle, hasFeatures, features]);

  const tier05 = live && kernelStep ? (kernelStep.tier05 ?? kernelStep.reference.tier05.result) : rawTier05;
  const tier1 = live && kernelStep ? (kernelStep.tier1 ?? kernelStep.reference.tier1.result) : rawTier1;
  const gbdt = live && kernelStep
    ? (kernelStep.gbdtMtd ?? kernelStep.reference.gbdtMtd.result)
    : rawGbdt;
  const mlp = live && kernelStep ? (kernelStep.tinyMlp ?? kernelStep.reference.tinyMlp.result) : rawMlp;

  const tier05Reached = !live || Boolean(kernelStep?.reached.tier05);
  const tier1Reached = !live || Boolean(kernelStep?.reached.tier1);
  const gbdtReached = !live || Boolean(kernelStep?.reached.tier2_gbdt);
  const mlpReached = !live || Boolean(kernelStep?.reached.tier2_mlp);

  const tau05 = bundle?.thresholds.tau_05;
  const tauGbdt = bundle?.thresholds.tau_2_gbdt;
  const tauMlp = bundle?.thresholds.tau_2_mlp;

  const modelOptions: { id: InspectorModel; label: string }[] = [
    { id: 'tier05', label: t.tier05Short },
    { id: 'tier1', label: t.tier1Short },
    { id: 'gbdt', label: t.gbdtShort },
    { id: 'mlp', label: t.mlpShort },
  ];

  const tier05Count = bundle?.tier0_5.trees.length ?? 0;
  const gbdtExpertCount = bundle?.gbdt_mtd.n_experts ?? 0;
  const gbdtTreesPerExpert = bundle?.gbdt_mtd.n_trees_per_expert ?? 0;
  const gbdtTreeCount = gbdtExpertCount * gbdtTreesPerExpert;
  const mlpLayerCount = bundle?.tiny_mlp_int8.layers.length ?? 0;
  const gbdtExperts = gbdt?.experts ?? [];

  let treeOptions: { value: number; label: string }[];
  if (model === 'tier05') {
    treeOptions = Array.from({ length: tier05Count }, (_, i) => ({
      value: i,
      label: t.tier05Tree(i),
    }));
  } else if (model === 'tier1') {
    treeOptions = [{ value: 0, label: t.tier1Tree }];
  } else if (model === 'gbdt') {
    treeOptions = Array.from({ length: gbdtTreeCount }, (_, i) => {
      const expertPos = Math.floor(i / gbdtTreesPerExpert);
      const expertIndex = gbdtExperts[expertPos]?.expertIndex ?? expertPos;
      return {
        value: i,
        label: t.gbdtTree(expertIndex, i % gbdtTreesPerExpert),
      };
    });
  } else {
    treeOptions = [
      { value: 0, label: t.mlpInputOption },
      ...Array.from({ length: mlpLayerCount }, (_, i) => {
        const outDim = bundle?.tiny_mlp_int8.layers[i]?.out_dim ?? 0;
        const isOutput = i === mlpLayerCount - 1;
        return {
          value: i + 1,
          label: isOutput ? t.mlpOutputOption(outDim) : t.mlpLayerOption(i, outDim),
        };
      }),
    ];
  }

  const clampedTree =
    treeOptions.length > 0
      ? Math.min(Math.max(Math.trunc(selectedTree) || 0, 0), treeOptions.length - 1)
      : 0;
  const selectedLabel =
    treeOptions[clampedTree]?.label ?? treeOptions[0]?.label ?? '';

  const handleModelChange = (next: InspectorModel) => {
    setModel(next);
    setSelectedTree(0);
  };

  /* Selected GBDT tree in voting (expertOrder) sequence. */
  const selExpertPos =
    gbdtExperts.length > 0
      ? Math.min(
          Math.floor(clampedTree / gbdtTreesPerExpert),
          gbdtExperts.length - 1,
        )
      : 0;
  const selTreePos = clampedTree % gbdtTreesPerExpert;
  const selExpert = model === 'gbdt' ? gbdtExperts[selExpertPos] : undefined;
  const selGbdtTree = selExpert?.trees[selTreePos];

  const hasLive = tier05 !== null || tier1 !== null || gbdt !== null || mlp !== null;

  const leafLine = (
    leafIdx: number,
    leafScore: number,
    extra?: string,
  ): string =>
    `${t.leafLabel} #${leafIdx} · ${t.scoreLabel} ${formatInt(leafScore)}${extra ? ` · ${extra}` : ''}`;

  /* ------------------------------------------------------------------ */
  /* Parity strip: live JS vs the frozen C oracle. Enabled only for the */
  /* pristine snapshot at a shipped salt; overrides/custom salt, an     */
  /* unknown modified-index state (null), or a missing flow key fail    */
  /* closed and disable it.                                             */
  /* ------------------------------------------------------------------ */
  const oracleGbdt = oracle ? oracle.gbdt_mtd_by_salt[saltHex] : undefined;
  const shippedSalt = oracleGbdt !== undefined;
  const hasOverrides = modifiedSet.size > 0;
  const modifiedUnknown = modifiedIndices === null;
  const flowKeyUnavailable = flowKey === null;
  const parityEnabled =
    oracle !== null &&
    !modifiedUnknown &&
    !flowKeyUnavailable &&
    !hasOverrides &&
    shippedSalt;
  const parityReason = !oracle
    ? t.waitingData
    : modifiedUnknown
      ? t.parityDisabledUnknownModified
      : flowKeyUnavailable
        ? t.parityDisabledNoFlowKey
        : hasOverrides
          ? t.parityDisabledOverrides
          : !shippedSalt
            ? t.parityDisabledSalt
            : null;

  interface ParityField {
    key: string;
    label: string;
    js: string | number | null;
    oracle: string | number | null;
  }
  const oracleTier1Verdict =
    oracle?.tier1.leaf_class === 2
      ? 'DROP'
      : oracle?.tier1.leaf_class === 1
        ? 'PASS'
        : oracle?.tier1.leaf_class === 0
          ? 'ESCALATE'
          : null;
  const parityRows: { id: string; label: string; fields: ParityField[] }[] = [
    {
      id: 'tier05',
      label: t.tier05Short,
      fields: [
        { key: 'score', label: t.parityScore, js: rawTier05?.score ?? null, oracle: oracle?.tier05.score ?? null },
        { key: 'verdict', label: t.parityVerdict, js: rawTier05?.verdict ?? null, oracle: oracle?.tier05.verdict ?? null },
      ],
    },
    {
      id: 'tier1',
      label: t.tier1Short,
      fields: [
        { key: 'score', label: t.parityScore, js: rawTier1?.score ?? null, oracle: oracle?.tier1.score ?? null },
        { key: 'leaf_class', label: t.parityLeafClass, js: rawTier1?.leafClass ?? null, oracle: oracle?.tier1.leaf_class ?? null },
        { key: 'verdict', label: t.parityVerdict, js: rawTier1?.verdict ?? null, oracle: oracleTier1Verdict },
      ],
    },
    {
      id: 'gbdt_mtd',
      label: t.gbdtShort,
      fields: [
        { key: 'score', label: t.parityScore, js: rawGbdt?.score ?? null, oracle: oracleGbdt?.score ?? null },
        { key: 'primary_expert', label: t.parityPrimaryExpert, js: rawGbdt?.primaryExpert ?? null, oracle: oracleGbdt?.primary_expert ?? null },
        { key: 'verdict', label: t.parityVerdict, js: rawGbdt?.verdict ?? null, oracle: oracleGbdt?.verdict ?? null },
      ],
    },
    {
      id: 'tiny_mlp',
      label: t.mlpShort,
      fields: [
        { key: 'score', label: t.parityScore, js: rawMlp?.score ?? null, oracle: oracle?.tiny_mlp_int8.score ?? null },
        { key: 'verdict', label: t.parityVerdict, js: rawMlp?.verdict ?? null, oracle: oracle?.tiny_mlp_int8.verdict ?? null },
      ],
    },
  ];

  const counterClassById: Record<string, string> = {
    'python-c': 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    'bpf-harness': 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    'js-c': 'border-violet-500/40 bg-violet-500/10 text-violet-200',
  };
  const counters: { id: string; value: string; label: string; className: string }[] =
    RECEIPT_PARITY_COUNTERS.map((counter) => ({
      id: counter.id,
      value: receipts ? counter.value : '—',
      label: counter.label,
      className:
        counterClassById[counter.id] ??
        'border-[#1F2937] bg-[#0B0F19] text-slate-300',
    }));

  return (
    <section
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <GitBranch className="size-5 text-violet-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
        </div>
        <p className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-2.5 py-1.5 font-mono text-[11px] text-slate-400 tabular-nums">
          {t.activeSlotLabel}:{' '}
          <span className="font-semibold text-slate-100">{activeSlot}</span> · {saltHex}
        </p>
      </div>

      {/* Model / tree selector */}
      <div className="mt-4 flex flex-wrap items-end gap-3">
        <div>
          <span className="block font-mono text-[11px] tracking-wide text-slate-400 uppercase">
            {t.modelLabel}
          </span>
          <div className="mt-1 flex flex-wrap gap-1.5" role="group" aria-label={t.modelLabel}>
            {modelOptions.map((option) => {
              const isActive = model === option.id;
              return (
                <button
                  key={option.id}
                  type="button"
                  aria-pressed={isActive}
                  onClick={() => handleModelChange(option.id)}
                  className={`rounded-md border px-3 py-1.5 font-mono text-xs transition-colors ${
                    isActive
                      ? 'border-violet-500/60 bg-violet-500/15 font-semibold text-violet-200 ring-1 ring-violet-500/40'
                      : 'border-[#1F2937] bg-[#0B0F19] text-slate-300 hover:border-slate-500/60'
                  }`}
                >
                  {option.label}
                </button>
              );
            })}
          </div>
        </div>
        <div>
          <label
            htmlFor="tree-inspector-select"
            className="block font-mono text-[11px] tracking-wide text-slate-400 uppercase"
          >
            {t.treeLabel}
          </label>
          <select
            id="tree-inspector-select"
            aria-label={t.treeLabel}
            value={clampedTree}
            onChange={(event) => setSelectedTree(Number(event.target.value))}
            className="mt-1 rounded-md border border-[#1F2937] bg-[#0B0F19] px-2.5 py-1.5 font-mono text-xs text-slate-100 outline-none focus:border-violet-500/60"
          >
            {treeOptions.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {!hasLive ? (
        <p className="mt-4 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waitingData}
        </p>
      ) : (
        <>
          {/* Selected tree / layer detail */}
          <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <h3 className="flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.selectedDetailTitle}
              {selectedLabel ? (
                <span className="text-slate-400 normal-case">— {selectedLabel}</span>
              ) : null}
              {live &&
              !(model === 'tier05'
                ? tier05Reached
                : model === 'tier1'
                  ? tier1Reached
                  : model === 'gbdt'
                    ? gbdtReached
                    : mlpReached) ? (
                <span className="rounded border border-amber-500/50 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200 normal-case">
                  {t.offlineReferenceBadge}
                </span>
              ) : null}
            </h3>
            <div className="mt-3">
              {model === 'tier05' && tier05 ? (
                tier05.trees[clampedTree] ? (
                  <PredicateList
                    steps={tier05.trees[clampedTree]?.path ?? []}
                    leafLabel={leafLine(
                      tier05.trees[clampedTree]?.leafIndex ?? -1,
                      tier05.trees[clampedTree]?.leafScore ?? 0,
                    )}
                    modifiedSet={modifiedSet}
                    copy={t}
                  />
                ) : (
                  <p className="font-mono text-xs text-slate-400">{t.waitingData}</p>
                )
              ) : model === 'tier1' && tier1 ? (
                <PredicateList
                  steps={tier1.path}
                  leafLabel={leafLine(
                    tier1.leafIndex,
                    tier1.leafScore,
                    tier1Reached
                      ? `${tier1.leafClassName} (${tier1.verdict})`
                      : tier1.leafClassName,
                  )}
                  modifiedSet={modifiedSet}
                  copy={t}
                />
              ) : model === 'gbdt' && selExpert && selGbdtTree ? (
                <div>
                  <p className="mb-2 font-mono text-[11px] text-slate-400">
                    E{selExpert.expertIndex} · {t.treeWord} {selGbdtTree.treeIndex} ·{' '}
                    {selExpert.expertIndex === gbdt?.primaryExpert
                      ? t.expertPrimary
                      : t.expertOther}
                  </p>
                  <PredicateList
                    steps={selGbdtTree.path}
                    leafLabel={leafLine(selGbdtTree.leafIndex, selGbdtTree.leafScore)}
                    modifiedSet={modifiedSet}
                    copy={t}
                  />
                </div>
              ) : model === 'mlp' && mlp ? (
                clampedTree === 0 ? (
                  <ActivationBars
                    title={t.quantizedTitle}
                    values={mlp.quantizedInput}
                    prefix="f"
                    positiveClass="bg-violet-400"
                  />
                ) : (
                  <ActivationBars
                    title={
                      clampedTree - 1 === mlpLayerCount - 1
                        ? t.outputTitle(mlp.layers[clampedTree - 1]?.outDim ?? 0)
                        : t.hiddenTitle(
                            clampedTree - 1,
                            mlp.layers[clampedTree - 1]?.outDim ?? 0,
                          )
                    }
                    values={mlp.layers[clampedTree - 1]?.activations ?? []}
                    prefix={
                      clampedTree - 1 === mlpLayerCount - 1
                        ? 'out_'
                        : `h${clampedTree - 1}_`
                    }
                    positiveClass="bg-violet-400"
                  />
                )
              ) : (
                <p className="font-mono text-xs text-slate-400">{t.waitingData}</p>
              )}
            </div>
          </div>

          {/* Tier-1 root-to-leaf predicates (always visible) */}
          <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <h3 className="flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              <ShieldCheck className="size-4 text-violet-400" aria-hidden="true" />
              {t.tier1Title}
              {live && !tier1Reached ? (
                <span className="rounded border border-amber-500/50 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200 normal-case">
                  {t.offlineReferenceBadge}
                </span>
              ) : null}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">{t.tier1Hint}</p>
            <div className="mt-3">
              {tier1 ? (
                <PredicateList
                  steps={tier1.path}
                  leafLabel={leafLine(
                    tier1.leafIndex,
                    tier1.leafScore,
                    tier1Reached
                      ? `${tier1.leafClassName} (${tier1.verdict})`
                      : tier1.leafClassName,
                  )}
                  modifiedSet={modifiedSet}
                  copy={t}
                />
              ) : (
                <p className="font-mono text-xs text-slate-400">{t.waitingData}</p>
              )}
            </div>
          </div>

          {/* Tier-0.5 expandable per-tree paths */}
          <div className="mt-4">
            <h3 className="flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              <Zap className="size-4 text-amber-400" aria-hidden="true" />
              {t.tier05Title}
              {live && !tier05Reached ? (
                <span className="rounded border border-amber-500/50 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200 normal-case">
                  {t.offlineReferenceBadge}
                </span>
              ) : null}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">
              {t.tier05Hint} · {t.expandHint}
              {tier05
                ? ` · ${t.scoreLabel} ${formatInt(tier05.score)} / τ ${typeof tau05 === 'number' ? formatInt(tau05) : '—'} ${tier05Reached ? `(${tier05.verdict})` : `(${t.offlineReferenceBadge})`}`
                : ''}
            </p>
            <div className="mt-2.5 space-y-2">
              {tier05 ? (
                tier05.trees.map((treeResult) => (
                  <details
                    key={`tier05-tree-${treeResult.treeIndex}`}
                    className="rounded-md border border-[#1F2937] bg-[#0B0F19]"
                  >
                    <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 px-3 py-2 font-mono text-xs text-slate-200 [&::-webkit-details-marker]:hidden">
                      <ChevronDown className="size-3.5 text-slate-400" aria-hidden="true" />
                      <span className="font-semibold">{t.tier05Tree(treeResult.treeIndex)}</span>
                      <span className="text-slate-400 tabular-nums">
                        {leafLine(treeResult.leafIndex, treeResult.leafScore)}
                      </span>
                    </summary>
                    <div className="border-t border-[#1F2937] px-3 py-2.5">
                      <PredicateList
                        steps={treeResult.path}
                        leafLabel={leafLine(treeResult.leafIndex, treeResult.leafScore)}
                        modifiedSet={modifiedSet}
                        copy={t}
                      />
                    </div>
                  </details>
                ))
              ) : (
                <p className="font-mono text-xs text-slate-400">{t.waitingData}</p>
              )}
            </div>
          </div>

          {/* GBDT-MTD expandable per-expert paths */}
          <div className="mt-4">
            <h3 className="flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              <Cpu className="size-4 text-emerald-400" aria-hidden="true" />
              {t.gbdtTitle}
              {live && !gbdtReached ? (
                <span className="rounded border border-amber-500/50 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200 normal-case">
                  {t.offlineReferenceBadge}
                </span>
              ) : null}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">
              {t.gbdtHint} · {t.expandHint}
              {gbdt
                ? ` · ${t.weightedScore} ${formatInt(gbdt.score)} / τ ${typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'} ${gbdtReached ? `(${gbdt.verdict})` : `(${t.offlineReferenceBadge})`} · ${t.primaryExpert} E${gbdt.primaryExpert}`
                : ''}
            </p>
            <div className="mt-2.5 space-y-2">
              {gbdt ? (
                gbdt.experts.map((expert) => {
                  const isPrimary = expert.expertIndex === gbdt.primaryExpert;
                  return (
                    <details
                      key={`gbdt-expert-${expert.expertIndex}`}
                      className={`rounded-md border bg-[#0B0F19] ${
                        isPrimary ? 'border-emerald-500/40' : 'border-[#1F2937]'
                      }`}
                    >
                      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 px-3 py-2 font-mono text-xs text-slate-200 [&::-webkit-details-marker]:hidden">
                        <ChevronDown className="size-3.5 text-slate-400" aria-hidden="true" />
                        <span className="font-semibold">E{expert.expertIndex}</span>
                        <span
                          className={`rounded-full border px-1.5 py-0.5 text-[10px] ${
                            isPrimary
                              ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                              : 'border-[#1F2937] bg-[#111827] text-slate-400'
                          }`}
                        >
                          {isPrimary ? t.expertPrimary : t.expertOther}
                        </span>
                        <span className="text-slate-400 tabular-nums">
                          {t.scoreLabel} {formatInt(expert.score)} · w{expert.weight}
                        </span>
                      </summary>
                      <div className="space-y-2.5 border-t border-[#1F2937] px-3 py-2.5">
                        {expert.trees.map((treeResult) => (
                          <div key={`gbdt-e${expert.expertIndex}-t${treeResult.treeIndex}`}>
                            <p className="mb-1 font-mono text-[11px] text-slate-400">
                              {t.treeWord} {treeResult.treeIndex} ·{' '}
                              {leafLine(treeResult.leafIndex, treeResult.leafScore)}
                            </p>
                            <PredicateList
                              steps={treeResult.path}
                              leafLabel={leafLine(treeResult.leafIndex, treeResult.leafScore)}
                              modifiedSet={modifiedSet}
                              copy={t}
                            />
                          </div>
                        ))}
                      </div>
                    </details>
                  );
                })
              ) : (
                <p className="font-mono text-xs text-slate-400">{t.waitingData}</p>
              )}
            </div>
          </div>

          {/* TinyMLP quantized input + hidden activation bars */}
          <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <h3 className="flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              <Cpu className="size-4 text-violet-400" aria-hidden="true" />
              {t.mlpTitle}
              {live && !mlpReached ? (
                <span className="rounded border border-amber-500/50 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200 normal-case">
                  {t.offlineReferenceBadge}
                </span>
              ) : null}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">{t.mlpHint}</p>
            {mlp ? (
              <div className="mt-3 space-y-4">
                <ActivationBars
                  title={t.quantizedTitle}
                  values={mlp.quantizedInput}
                  prefix="f"
                  positiveClass="bg-violet-400"
                />
                <ActivationBars
                  title={t.hiddenTitle(0, mlp.hiddenActivations[0]?.length ?? 0)}
                  values={mlp.hiddenActivations[0] ?? []}
                  prefix="h0_"
                  positiveClass="bg-violet-400"
                />
                <ActivationBars
                  title={t.hiddenTitle(1, mlp.hiddenActivations[1]?.length ?? 0)}
                  values={mlp.hiddenActivations[1] ?? []}
                  prefix="h1_"
                  positiveClass="bg-violet-400"
                />
                <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1 font-mono text-xs">
                  <span className="text-slate-400">{t.outputLabel}</span>
                  <span className="text-base font-semibold text-slate-50 tabular-nums">
                    {formatInt(mlp.score)}
                  </span>
                  <span className="text-slate-400 tabular-nums">
                    {t.thresholdLabel} {typeof tauMlp === 'number' ? formatInt(tauMlp) : '—'} ·{' '}
                    {mlpReached ? mlp.verdict : t.offlineReferenceBadge}
                  </span>
                </p>
              </div>
            ) : (
              <p className="mt-3 font-mono text-xs text-slate-400">{t.waitingData}</p>
            )}
          </div>
        </>
      )}

      {/* 4-layer parity strip (JS vs C oracle) + shipped counters */}
      <div
        data-parity-enabled={parityEnabled ? 'true' : 'false'}
        className={`mt-4 rounded-lg border p-4 ${
          parityEnabled
            ? 'border-emerald-500/40 bg-emerald-500/5'
            : 'border-[#1F2937] bg-[#0B0F19] opacity-80'
        }`}
      >
        <h3 className="flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
          <Layers className="size-4 text-emerald-400" aria-hidden="true" />
          {t.parityTitle}
        </h3>
        <p className="mt-1 max-w-3xl font-mono text-[11px] leading-4 text-slate-400">
          {t.parityHint}
        </p>
        <p className="mt-1 max-w-3xl font-mono text-[11px] leading-4 text-amber-200/90">
          {t.parityOfflineNote}
        </p>

        <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {parityRows.map((row) => {
            const evaluated = row.fields.map((field) => {
              const comparable =
                field.js !== null &&
                field.js !== undefined &&
                field.oracle !== null &&
                field.oracle !== undefined;
              return {
                ...field,
                comparable,
                match: comparable && field.js === field.oracle,
              };
            });
            const comparable = evaluated.length > 0 && evaluated.every((field) => field.comparable);
            const matches = comparable && evaluated.every((field) => field.match);
            return (
              <div
                key={row.id}
                data-layer={row.id}
                data-parity-match={parityEnabled ? String(matches) : undefined}
                className="rounded-md border border-[#1F2937] bg-[#111827] px-3 py-2.5"
              >
                <p className="font-mono text-xs font-semibold text-slate-100">{row.label}</p>
                <dl className="mt-1.5 space-y-1 font-mono text-[10px]">
                  {evaluated.map((field) => (
                    <div
                      key={field.key}
                      data-parity-field={field.key}
                      data-parity-field-match={parityEnabled ? String(field.match) : undefined}
                      className="rounded border border-[#1F2937]/70 bg-[#0B0F19] px-1.5 py-1"
                    >
                      <dt className="text-slate-400">{field.label}</dt>
                      <dd className="mt-0.5 flex items-baseline justify-between gap-2 tabular-nums">
                        <span className="text-slate-300">
                          <span className="text-[9px] text-slate-500">{t.parityJs} </span>
                          {parityEnabled && field.js !== null && field.js !== undefined
                            ? typeof field.js === 'number'
                              ? formatInt(field.js)
                              : String(field.js)
                            : '—'}
                        </span>
                        <span className="text-slate-300">
                          <span className="text-[9px] text-slate-500">{t.parityOracle} </span>
                          {parityEnabled && field.oracle !== null && field.oracle !== undefined
                            ? typeof field.oracle === 'number'
                              ? formatInt(field.oracle)
                              : String(field.oracle)
                            : '—'}
                        </span>
                      </dd>
                    </div>
                  ))}
                </dl>
                {parityEnabled && comparable ? (
                  <p
                    className={`mt-2 inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      matches
                        ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                        : 'border-red-500/50 bg-red-500/15 text-red-300'
                    }`}
                  >
                    {matches ? t.parityMatch : t.parityMismatch}
                  </p>
                ) : parityEnabled ? (
                  <p className="mt-2 inline-block rounded border border-[#1F2937] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                    —
                  </p>
                ) : (
                  <p className="mt-2 inline-block rounded border border-[#1F2937] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                    {t.parityDisabled}
                  </p>
                )}
              </div>
            );
          })}
        </div>

        {!parityEnabled && parityReason ? (
          <p className="mt-3 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 font-mono text-[11px] leading-4 text-amber-200">
            {parityReason}
          </p>
        ) : null}

        <h4 className="mt-4 font-mono text-[11px] tracking-[0.16em] text-slate-400 uppercase">
          {t.parityCountersTitle}
        </h4>
        <div className="mt-2 flex flex-wrap gap-2 font-mono text-[11px]">
          {counters.map((counter) => (
            <span
              key={counter.id}
              data-parity-counter={counter.id}
              className={`rounded-md border px-2.5 py-1 tabular-nums ${counter.className}`}
            >
              {counter.value} · {counter.label}
            </span>
          ))}
        </div>
        <p className="mt-3 font-mono text-[11px] leading-4 text-slate-400">
          {receipts ? t.receiptsDerived : t.receiptsFallback}
        </p>
      </div>
    </section>
  );
}

export default TreeInspector;
