import { useMemo, useState } from 'react';
import { evalGbdtMtd, evalTier05, evalTier1, evalTinyMlpInt8 } from '../engine/ogEval';
import { buildKernelReplayForFlow } from '../engine/kernelReplay';
import type { ActiveSlot, EvaluationMode, FlowKeyInput, ModelsV2Bundle, ReceiptsSummary, SampleFlowsBundle, SampleOracle, TraceStep } from '../engine/ogTypes';
import type { Locale } from '../i18n/copy';
import { RECEIPT_PARITY_COUNTERS } from '../receiptCounters';

/** Glass-box tree inspector (controlled, bilingual EN/VI). Scores/paths are recomputed live with the bit-exact TS evaluators; the parity strip is enabled only for an unmodified snapshot at a shipped salt and fails closed otherwise. */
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
  // AI Proof Lab inspected packet: replay uses one synthetic snapshot (see kernelStep).
  inspectedPktIdx?: number | null;
  inspectedEvalStage?: number | null;
}

type InspectorModel = 'tier05' | 'tier1' | 'gbdt' | 'mlp';


const enCopy = {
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
    tier05Tree: (i: number) => `Tier-0.5 tree ${i}`,
    tier1Tree: 'Tier-1 tree 0',
    gbdtTree: (expert: number, tree: number) => `Expert ${expert} · tree ${tree}`,
    mlpInputOption: 'Quantized input (30)',
    mlpLayerOption: (layer: number, dim: number) => `Layer ${layer} activations (${dim})`,
    mlpOutputOption: (dim: number) => `Output layer activations (${dim})`,
    outputTitle: (dim: number) => `Output layer (dim ${dim})`,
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
    hiddenTitle: (layer: number, dim: number) => `Hidden layer ${layer} (dim ${dim})`,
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
};
type InspectorCopy = typeof enCopy;
const COPY: Record<Locale, InspectorCopy> = { en: enCopy, vi: {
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

function OffB({ x }: { x: string }) {
  return <span className="og-offb">{x}</span>;
}
function SecH({ ti, off, x }: { ti: string; off?: boolean; x?: string }) {
  return <h3 className="og-h3">{ti}{off ? <OffB x={x ?? ''} /> : null}</h3>;
}
function Pv({ lab, on, v }: { lab: string; on: boolean; v: string | number | null }) {
  return <span className="og-mut"><span className="og-pvl">{lab}{' '}</span>{on && v !== null && v !== undefined ? (typeof v === 'number' ? formatInt(v) : String(v)) : '—'}</span>;
}

interface PredicateListProps {
  steps: readonly TraceStep[];
  leafLabel: string;
  modifiedSet: ReadonlySet<number>;
  copy: InspectorCopy;
}

function PredicateList({ steps, leafLabel, modifiedSet, copy }: PredicateListProps) {
  if (steps.length === 0) return <p className="og-ld">{leafLabel}</p>;
  return (
    <ol className="og-plol">
      {steps.map((step, i) => {
        const modified = modifiedSet.has(step.featureIdx);
        const isLeft = step.direction === 'left';
        return (
          <li key={`${step.nodeIdx}-${step.featureIdx}-${i}`} className={modified ? 'og-pli og-pli-ed' : 'og-pli'}>
            <span className="og-mut">#{i + 1} · {copy.nodeLabel} {step.nodeIdx}</span>
            <span><span className="og-mut">f{step.featureIdx}</span> {step.featureName}</span>
            <span className="og-mutn">= {formatInt(step.value)}</span>
            <span className="og-mutn">{isLeft ? '≤' : '>'}</span>
            <span className="og-mutn">{formatInt(step.threshold)}</span>
            <span aria-hidden="true" className="og-mut">→</span>
            <span className={isLeft ? 'og-fw6 og-passc' : 'og-fw6 og-warnc'}>{isLeft ? copy.leftLabel : copy.rightLabel}</span>
            {modified ? <span className="og-modt">● {copy.modifiedTag}</span> : null}
          </li>
        );
      })}
      <li className="og-pli og-fw6">{leafLabel}</li>
    </ol>
  );
}

interface ActivationBarsProps {
  title: string;
  values: readonly number[];
  prefix: string;
}

function ActivationBars({ title, values, prefix }: ActivationBarsProps) {
  const maxAbs = values.reduce((m, v) => Math.max(m, Math.abs(v)), 0) || 1;
  return (
    <div>
      <h5 className="og-actt">{title} <span className="og-mut">({values.length})</span></h5>
      {values.length === 0 ? <p className="og-mt1 og-ld">—</p> : (
        <div className="og-actg">
          {values.map((value, i) => (
            <div key={`${prefix}${i}`} tabIndex={0} title={`${prefix}${i}: ${Math.trunc(value)}`} className="og-actr">
              <span className="og-alab">{prefix}{i}</span>
              <span className="og-atrk" aria-hidden="true"><span className={value < 0 ? 'og-afill og-afill-n' : 'og-afill'} style={{ width: `${Math.min(100, (Math.abs(value) / maxAbs) * 100).toFixed(1)}%` }} /></span>
              <span className="og-aval">{formatInt(value)}</span>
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
  inspectedPktIdx = null,
  inspectedEvalStage = null,
}: TreeInspectorProps) {
  const t = COPY[lang] ?? COPY.en;
  const saltNow = epochSalt >>> 0;
  const saltHex = hex32(saltNow);
  const live = evalMode === 'kernel_live';

  const [model, setModel] = useState<InspectorModel>('tier1');
  const [selectedTree, setSelectedTree] = useState(0);

  const modifiedSet = useMemo<ReadonlySet<number>>(() => !modifiedIndices ? new Set<number>() : modifiedIndices instanceof Set ? modifiedIndices : new Set<number>(modifiedIndices as readonly number[]), [modifiedIndices]);
  const hasFeatures = features !== null && features.length === 30;
  const selectedFlow =
    sampleFlows?.flows.find((flow) => flow.id === selectedFlowId) ??
    sampleFlows?.flows[0] ??
    null;

  const kernelStep = useMemo(() => {
    if (!live || !bundle || !hasFeatures || !selectedFlow) return null;
    let replayFlow = selectedFlow;
    let replayIndex = snapshotIndex;
    if (inspectedPktIdx !== null && inspectedPktIdx !== undefined) {
      const baseSnap = selectedFlow.snapshots[Math.min(Math.max(Math.trunc(snapshotIndex) || 0, 0), Math.max(selectedFlow.snapshots.length - 1, 0))] ?? selectedFlow.snapshots[0] ?? null;
      if (!baseSnap) return null;
      replayFlow = { ...selectedFlow, flow_key_hex: typeof flowKey === 'string' ? flowKey : selectedFlow.flow_key_hex, snapshots: [{ ...baseSnap, pkt_idx: inspectedPktIdx, eval_stage: inspectedEvalStage ?? baseSnap.eval_stage, features: [...(features as readonly number[])] }] };
      replayIndex = 0;
    }
    return buildKernelReplayForFlow(bundle, replayFlow, replayIndex, features as readonly number[], { creationSalt, currentEpochSalt: saltNow, activeSlot, receipts })?.step ?? null;
  }, [live, bundle, hasFeatures, selectedFlow, snapshotIndex, features, creationSalt, saltNow, activeSlot, receipts, inspectedPktIdx, inspectedEvalStage, flowKey]);
  /* Raw ungated evaluators for the offline C-oracle parity strip, plus the
     display evaluators (live-kernel reference / executed values). */
  const rawTier05 = useMemo(() => (!bundle || !hasFeatures ? null : evalTier05(bundle, features as readonly number[])), [bundle, hasFeatures, features]);
  const rawTier1 = useMemo(() => (!bundle || !hasFeatures ? null : evalTier1(bundle, features as readonly number[])), [bundle, hasFeatures, features]);
  const rawGbdt = useMemo(() => (!bundle || !hasFeatures || flowKey === null ? null : evalGbdtMtd(bundle, features as readonly number[], saltNow, flowKey)), [bundle, hasFeatures, features, saltNow, flowKey]);
  const rawMlp = useMemo(() => (!bundle || !hasFeatures ? null : evalTinyMlpInt8(bundle, features as readonly number[])), [bundle, hasFeatures, features]);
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
  if (model === 'tier05') treeOptions = Array.from({ length: tier05Count }, (_, i) => ({ value: i, label: t.tier05Tree(i) }));
  else if (model === 'tier1') treeOptions = [{ value: 0, label: t.tier1Tree }];
  else if (model === 'gbdt') treeOptions = Array.from({ length: gbdtTreeCount }, (_, i) => { const expertPos = Math.floor(i / gbdtTreesPerExpert); return { value: i, label: t.gbdtTree(gbdtExperts[expertPos]?.expertIndex ?? expertPos, i % gbdtTreesPerExpert) }; });
  else treeOptions = [{ value: 0, label: t.mlpInputOption }, ...Array.from({ length: mlpLayerCount }, (_, i) => { const outDim = bundle?.tiny_mlp_int8.layers[i]?.out_dim ?? 0; return { value: i + 1, label: i === mlpLayerCount - 1 ? t.mlpOutputOption(outDim) : t.mlpLayerOption(i, outDim) }; })];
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
  const selExpertPos = gbdtExperts.length > 0 ? Math.min(Math.floor(clampedTree / gbdtTreesPerExpert), gbdtExperts.length - 1) : 0;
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

  const oracleGbdt = oracle ? oracle.gbdt_mtd_by_salt[saltHex] : undefined;
  const shippedSalt = oracleGbdt !== undefined;
  const hasOverrides = modifiedSet.size > 0;
  const modifiedUnknown = modifiedIndices === null;
  const flowKeyUnavailable = flowKey === null;
  const parityEnabled = oracle !== null && !modifiedUnknown && !flowKeyUnavailable && !hasOverrides && shippedSalt;
  const parityReason = !oracle ? t.waitingData : modifiedUnknown ? t.parityDisabledUnknownModified : flowKeyUnavailable ? t.parityDisabledNoFlowKey : hasOverrides ? t.parityDisabledOverrides : !shippedSalt ? t.parityDisabledSalt : null;
  interface ParityField { key: string; label: string; js: string | number | null; oracle: string | number | null; }
  const oracleTier1Verdict = oracle?.tier1.leaf_class === 2 ? 'DROP' : oracle?.tier1.leaf_class === 1 ? 'PASS' : oracle?.tier1.leaf_class === 0 ? 'ESCALATE' : null;
  const parityRows: { id: string; label: string; fields: ParityField[] }[] = [
    { id: 'tier05', label: t.tier05Short, fields: [{ key: 'score', label: t.parityScore, js: rawTier05?.score ?? null, oracle: oracle?.tier05.score ?? null }, { key: 'verdict', label: t.parityVerdict, js: rawTier05?.verdict ?? null, oracle: oracle?.tier05.verdict ?? null }] },
    { id: 'tier1', label: t.tier1Short, fields: [{ key: 'score', label: t.parityScore, js: rawTier1?.score ?? null, oracle: oracle?.tier1.score ?? null }, { key: 'leaf_class', label: t.parityLeafClass, js: rawTier1?.leafClass ?? null, oracle: oracle?.tier1.leaf_class ?? null }, { key: 'verdict', label: t.parityVerdict, js: rawTier1?.verdict ?? null, oracle: oracleTier1Verdict }] },
    { id: 'gbdt_mtd', label: t.gbdtShort, fields: [{ key: 'score', label: t.parityScore, js: rawGbdt?.score ?? null, oracle: oracleGbdt?.score ?? null }, { key: 'primary_expert', label: t.parityPrimaryExpert, js: rawGbdt?.primaryExpert ?? null, oracle: oracleGbdt?.primary_expert ?? null }, { key: 'verdict', label: t.parityVerdict, js: rawGbdt?.verdict ?? null, oracle: oracleGbdt?.verdict ?? null }] },
    { id: 'tiny_mlp', label: t.mlpShort, fields: [{ key: 'score', label: t.parityScore, js: rawMlp?.score ?? null, oracle: oracle?.tiny_mlp_int8.score ?? null }, { key: 'verdict', label: t.parityVerdict, js: rawMlp?.verdict ?? null, oracle: oracle?.tiny_mlp_int8.verdict ?? null }] },
  ];
  const counterClassById: Record<string, string> = { 'python-c': 'og-cnt-p', 'bpf-harness': 'og-cnt-w', 'js-c': 'og-cnt-n' };
  const counters = RECEIPT_PARITY_COUNTERS.map((counter) => ({ id: counter.id, value: receipts ? counter.value : '—', label: counter.label, className: counterClassById[counter.id] ?? 'og-cnt-m' }));
  const wp = () => <p className="og-ld">{t.waitingData}</p>;
  const pl = (s: readonly TraceStep[], l: string) => <PredicateList steps={s} leafLabel={l} modifiedSet={modifiedSet} copy={t} />;
  return (
    <section className="og-panel" aria-label={t.title}>
      <div className="og-hd">
        <div>
          <h2 className="og-h2 og-h2x">{t.title}</h2>
          <p className="og-sub">{t.subtitle}</p>
        </div>
        <p className="og-slotp">{t.activeSlotLabel}:{' '}<span className="og-fw6 og-inkc">{activeSlot}</span> · {saltHex}</p>
      </div>
      <div className="og-selrow">
        <div>
          <span className="og-lab11">{t.modelLabel}</span>
          <div className="og-btngrp" role="group" aria-label={t.modelLabel}>
            {modelOptions.map((option) => <button key={option.id} type="button" aria-pressed={model === option.id} onClick={() => handleModelChange(option.id)} className={model === option.id ? 'og-tbtn og-tbtn-on' : 'og-tbtn'}>{option.label}</button>)}
          </div>
        </div>
        <div>
          <label htmlFor="tree-inspector-select" className="og-lab11">{t.treeLabel}</label>
          <select id="tree-inspector-select" aria-label={t.treeLabel} value={clampedTree} onChange={(event) => setSelectedTree(Number(event.target.value))} className="og-sel">
            {treeOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
        </div>
      </div>
      {!hasLive ? <p className="og-waitd">{t.waitingData}</p> : (
        <>
          <div className="og-card og-tbox">
            <h3 className="og-h3">{t.selectedDetailTitle}{selectedLabel ? <span className="og-h3sp2">— {selectedLabel}</span> : null}{live && !(model === 'tier05' ? tier05Reached : model === 'tier1' ? tier1Reached : model === 'gbdt' ? gbdtReached : mlpReached) ? <OffB x={t.offlineReferenceBadge} /> : null}</h3>
            <div className="og-mt3">
              {model === 'tier05' && tier05 ? (tier05.trees[clampedTree] ? pl(tier05.trees[clampedTree]?.path ?? [], leafLine(tier05.trees[clampedTree]?.leafIndex ?? -1, tier05.trees[clampedTree]?.leafScore ?? 0)) : wp()) : model === 'tier1' && tier1 ? pl(tier1.path, leafLine(tier1.leafIndex, tier1.leafScore, tier1Reached ? `${tier1.leafClassName} (${tier1.verdict})` : tier1.leafClassName)) : model === 'gbdt' && selExpert && selGbdtTree ? (<><p className="og-treep">E{selExpert.expertIndex} · {t.treeWord} {selGbdtTree.treeIndex} · {selExpert.expertIndex === gbdt?.primaryExpert ? t.expertPrimary : t.expertOther}</p>{pl(selGbdtTree.path, leafLine(selGbdtTree.leafIndex, selGbdtTree.leafScore))}</>) : model === 'mlp' && mlp ? (clampedTree === 0 ? <ActivationBars title={t.quantizedTitle} values={mlp.quantizedInput} prefix="f" /> : <ActivationBars title={clampedTree - 1 === mlpLayerCount - 1 ? t.outputTitle(mlp.layers[clampedTree - 1]?.outDim ?? 0) : t.hiddenTitle(clampedTree - 1, mlp.layers[clampedTree - 1]?.outDim ?? 0)} values={mlp.layers[clampedTree - 1]?.activations ?? []} prefix={clampedTree - 1 === mlpLayerCount - 1 ? 'out_' : `h${clampedTree - 1}_`} />) : wp()}
            </div>
          </div>
          <div className="og-card og-tbox">
            <SecH ti={t.tier1Title} off={live && !tier1Reached} x={t.offlineReferenceBadge} />
            <p className="og-hint">{t.tier1Hint}</p>
            <div className="og-mt3">{tier1 ? pl(tier1.path, leafLine(tier1.leafIndex, tier1.leafScore, tier1Reached ? `${tier1.leafClassName} (${tier1.verdict})` : tier1.leafClassName)) : wp()}</div>
          </div>
          <div className="og-mt4">
            <SecH ti={t.tier05Title} off={live && !tier05Reached} x={t.offlineReferenceBadge} />
            <p className="og-hint">{t.tier05Hint} · {t.expandHint}{tier05 ? ` · ${t.scoreLabel} ${formatInt(tier05.score)} / τ ${typeof tau05 === 'number' ? formatInt(tau05) : '—'} ${tier05Reached ? `(${tier05.verdict})` : `(${t.offlineReferenceBadge})`}` : ''}</p>
            <div className="og-explist">{tier05 ? tier05.trees.map((treeResult) => (
              <details key={`tier05-tree-${treeResult.treeIndex}`} className="og-det">
                <summary className="og-sum"><span className="og-fw6">{t.tier05Tree(treeResult.treeIndex)}</span><span className="og-mutn">{leafLine(treeResult.leafIndex, treeResult.leafScore)}</span></summary>
                <div className="og-detb">{pl(treeResult.path, leafLine(treeResult.leafIndex, treeResult.leafScore))}</div>
              </details>)) : wp()}</div>
          </div>
          <div className="og-mt4">
            <SecH ti={t.gbdtTitle} off={live && !gbdtReached} x={t.offlineReferenceBadge} />
            <p className="og-hint">{t.gbdtHint} · {t.expandHint}{gbdt ? ` · ${t.weightedScore} ${formatInt(gbdt.score)} / τ ${typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'} ${gbdtReached ? `(${gbdt.verdict})` : `(${t.offlineReferenceBadge})`} · ${t.primaryExpert} E${gbdt.primaryExpert}` : ''}</p>
            <div className="og-explist">{gbdt ? gbdt.experts.map((expert) => { const isPrimary = expert.expertIndex === gbdt.primaryExpert; return (
              <details key={`gbdt-expert-${expert.expertIndex}`} className={isPrimary ? 'og-det og-det-p' : 'og-det'}>
                <summary className="og-sum"><span className="og-fw6">E{expert.expertIndex}</span><span className={isPrimary ? 'og-epill og-epill-p' : 'og-epill'}>{isPrimary ? t.expertPrimary : t.expertOther}</span><span className="og-mutn">{t.scoreLabel} {formatInt(expert.score)} · w{expert.weight}</span></summary>
                <div className="og-detb2">{expert.trees.map((treeResult) => (
                  <div key={`gbdt-e${expert.expertIndex}-t${treeResult.treeIndex}`}><p className="og-treep">{t.treeWord} {treeResult.treeIndex} · {leafLine(treeResult.leafIndex, treeResult.leafScore)}</p>{pl(treeResult.path, leafLine(treeResult.leafIndex, treeResult.leafScore))}</div>))}</div>
              </details>); }) : wp()}</div>
          </div>
          <div className="og-card og-tbox">
            <SecH ti={t.mlpTitle} off={live && !mlpReached} x={t.offlineReferenceBadge} />
            <p className="og-hint">{t.mlpHint}</p>
            {mlp ? (
              <div className="og-mlpcont">
                {[{ title: t.quantizedTitle, values: mlp.quantizedInput, prefix: 'f' }, { title: t.hiddenTitle(0, mlp.hiddenActivations[0]?.length ?? 0), values: mlp.hiddenActivations[0] ?? [], prefix: 'h0_' }, { title: t.hiddenTitle(1, mlp.hiddenActivations[1]?.length ?? 0), values: mlp.hiddenActivations[1] ?? [], prefix: 'h1_' }].map((b) => <ActivationBars key={b.prefix} title={b.title} values={b.values} prefix={b.prefix} />)}
                <p className="og-outl"><span className="og-mut">{t.outputLabel}</span><span className="og-big2 og-tn">{formatInt(mlp.score)}</span><span className="og-mutn">{t.thresholdLabel} {typeof tauMlp === 'number' ? formatInt(tauMlp) : '—'} · {mlpReached ? mlp.verdict : t.offlineReferenceBadge}</span></p>
              </div>
            ) : <p className="og-mt3 og-ld">{t.waitingData}</p>}
          </div>
        </>
      )}
      <div data-parity-enabled={parityEnabled ? 'true' : 'false'} className={parityEnabled ? 'og-card og-par og-par-on' : 'og-card og-par og-par-off'}>
        <SecH ti={t.parityTitle} />
        <p className="og-parhint">{t.parityHint}</p>
        <p className="og-parhintw">{t.parityOfflineNote}</p>
        <div className="og-pg">
          {parityRows.map((row) => {
            const evaluated = row.fields.map((field) => { const comparable = field.js !== null && field.js !== undefined && field.oracle !== null && field.oracle !== undefined; return { ...field, comparable, match: comparable && field.js === field.oracle }; });
            const comparable = evaluated.length > 0 && evaluated.every((field) => field.comparable);
            const matches = comparable && evaluated.every((field) => field.match);
            return (
              <div key={row.id} data-layer={row.id} data-parity-match={parityEnabled ? String(matches) : undefined} className="og-parcard">
                <p className="og-parlab">{row.label}</p>
                <dl className="og-pdl">{evaluated.map((field) => (
                  <div key={field.key} data-parity-field={field.key} data-parity-field-match={parityEnabled ? String(field.match) : undefined} className="og-pf">
                    <dt className="og-mut">{field.label}</dt>
                    <dd className="og-pdd"><Pv lab={t.parityJs} on={parityEnabled} v={field.js} /><Pv lab={t.parityOracle} on={parityEnabled} v={field.oracle} /></dd>
                  </div>))}</dl>
                {parityEnabled && comparable ? <p className={matches ? 'og-pmb og-pmb-p' : 'og-pmb og-pmb-d'}>{matches ? t.parityMatch : t.parityMismatch}</p> : parityEnabled ? <p className="og-pmb og-pmb-n">—</p> : <p className="og-pmb og-pmb-n">{t.parityDisabled}</p>}
              </div>
            );
          })}
        </div>
        {!parityEnabled && parityReason ? <p className="og-preason">{parityReason}</p> : null}
        <h4 className="og-cntth">{t.parityCountersTitle}</h4>
        <div className="og-cntrow">{counters.map((counter) => <span key={counter.id} data-parity-counter={counter.id} className={`og-cnt ${counter.className}`}>{counter.value} · {counter.label}</span>)}</div>
        <p className="og-mt3 og-note11">{receipts ? t.receiptsDerived : t.receiptsFallback}</p>
      </div>
    </section>
  );
}

export default TreeInspector;
