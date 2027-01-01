import { useMemo, useState, type ReactNode } from 'react';
import { evalGbdtMtd, evalTinyMlpInt8, runCascade } from '../engine/ogEval';
import { buildKernelReplayForFlow } from '../engine/kernelReplay';
import type { ActiveSlot, CascadeResult, EvaluationMode, KernelExecutedStage, KernelPacketResult, ModelsV2Bundle, ReceiptsSummary, SampleFlowsBundle } from '../engine/ogTypes';
import { getCopy, type Locale } from '../i18n/copy';

/** Cascade pipeline: live kernel-faithful replay (default) vs offline full-cascade oracle, badged as such. */
export interface PipelineStageProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  receipts: ReceiptsSummary | null;
  sampleFlows: SampleFlowsBundle | null;
  selectedFlowId: string | null;
  snapshotIndex: number;
  features: readonly number[] | null;
  epochSalt: number;
  creationSalt?: number;
  activeSlot: ActiveSlot;
  evalMode?: EvaluationMode;
  onEvalModeChange?: (mode: EvaluationMode) => void;
  selectFlow: (flowId: string) => void;
  selectSnapshot: (index: number) => void;
  resetOverrides: () => void;
  onSelectFlow?: (flowId: string) => void;
  onSelectSnapshot?: (index: number) => void;
  onResetOverrides?: () => void;
}


const enCopy = {
    title: 'Cascade pipeline',
    subtitle:
      'Live kernel path (default) replays stateful packet-stage gating from og_xdp_v2.bpf.c; switch to the offline full-cascade oracle for ungated all-tier scores.',
    modeGroup: 'Evaluation mode',
    modeLive: 'Live Kernel Path (og_xdp_v2.bpf.c)',
    modeOffline: 'Offline Full-Cascade Oracle (og_eval_v2)',
    modeLiveNote:
      'Live kernel path — BLOCK / CLEAR_BENIGN caches, packet-stage gating, flow-sticky expert_id and Tier-2 tail calls follow og_xdp_v2.bpf.c exactly.',
    modeOfflineNote:
      'Offline ungated mode — every tier runs on the vector regardless of packet stage. These scores are oracle diagnostics, not live kernel verdicts.',
    scenarios: 'Scenarios',
    snapshots: 'Snapshots',
    prevSnapshot: 'Previous snapshot',
    nextSnapshot: 'Next snapshot',
    snapshotPosition: (current: number, total: number) => `Snapshot ${current} / ${total}`,
    resetOverrides: 'Reset overrides',
    overrides: (n: number) => `${n} override${n === 1 ? '' : 's'}`,
    noOverrides: 'No overrides',
    ingress: 'Ingress',
    ingressHint: '44-byte flow key · f0–f29 effective vector',
    modifiedTag: 'edited',
    tier05Hint: '8-tree GBDT · drops when score > τ',
    tier1Hint: 'single-tree router · per-leaf class',
    slot2: 'Slot 2 — GBDT-MTD',
    slot2Hint: '3 experts × 6 trees · weights 24:13:13 ÷ 50',
    slot3: 'Slot 3 — TinyMLP INT8',
    slot3Hint: 'quantized dense MLP · ilog2-Q4 front-end',
    orLabel: 'or',
    egress: 'Reply path (TC egress) — clsact TC egress',
    egressHint:
      'Server→client reply packets · updates server reply counters f15/f16/f17 and the f29 denominator · TC_ACT_SHOT on replies of BLOCK flows',
    egressNote:
      'TC egress runs on server→client reply packets independently of the ingress verdict (including replies of BLOCK flows, which it shoots with TC_ACT_SHOT). f28 is XDP-ingress client lifetime bytes, not a TC-egress counter; only the f29 denominator is fed by server reply bytes.',
    egressReplyActive: 'Reply path active — server→client replies are processed by tc_og_v2_egress',
    egressReplyShot: 'Blocked flow — TC egress shoots replies of BLOCK flows (TC_ACT_SHOT)',
    f28Label: 'f28 flow_cum_client_bytes — XDP ingress client lifetime bytes',
    f29Label: 'f29 flow_cum_up_down_x100 — denominator fed by server reply bytes (TC egress + XDP)',
    terminalBadge: 'TERMINAL',
    notReached: 'not reached',
    notSelected: 'not selected — inactive slot',
    previewOnly: 'preview only — inactive slot offline sub-score',
    offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
    score: 'score',
    threshold: 'threshold τ',
    verdict: 'verdict',
    terminalStage: 'terminal stage',
    activeSlotLabel: 'active slot',
    creationSaltLabel: 'creation salt (sticky)',
    epochSaltLabel: 'epoch salt (current)',
    flowHashLabel: 'creation flow hash',
    dispatchLabel: 'kernel dispatch',
    flowCacheLabel: 'flow cache state',
    liveEvalPoint: 'live kernel evaluation point',
    notLiveEvalPoint: 'not a live kernel evaluation point',
    leafClass: 'leaf class',
    leafIndex: 'leaf',
    primaryExpert: 'primary expert',
    expertScores: 'expert scores',
    weightedNumerator: 'weighted numerator',
    divisorNote: (divisor: string) => `score = floor(weighted numerator ÷ ${divisor})`,
    hiddenShapes: 'hidden activations',
    kernelCost: 'Kernel reference cost (terminal path)',
    kernelPath: 'receipts path',
    verifierInsns: 'verifier insns',
    medianNs: 'median ns/pkt',
    iqrNs: 'IQR ns/pkt',
    perStage: 'Per-stage receipt costs',
    stageColumn: 'Stage',
    statusColumn: 'Status',
    fallbackTag: 'receipts not loaded',
    receiptsDerived:
      'Derived from receipts_summary.json — latency_10trial medians + verifier programs.',
    receiptsFallback:
      'Receipts not loaded — metrics appear when receipts_summary.json loads.',
    clearAttackNullTitle: 'kernel cost: null',
    clearAttackNullBody:
      'No receipts latency path exists for CLEAR_ATTACK; the cost is not separately benchmarked and tier1_clear_benign is never reused for an attack terminal.',
    clearAttackPath: 'CLEAR_ATTACK (no receipts path)',
    tier1EscalatePath: 'tier1_escalate (combined Tier-2 path)',
    tier1NotBenchmarked: 'Not separately benchmarked',
    tier1Escalated: 'Escalated to Tier-2 (combined path below)',
    referenceOnly: 'Reference only (not reached)',
    replyPathStatus: 'Reply path — runs on server→client replies independently of ingress verdict',
    waitingData:
      'Waiting for the model bundle and a 30-feature vector — the live kernel replay starts as soon as both are available.',
    noFlows: 'No sample flows loaded.',
    snapshotCount: (n: number) => `${n} snapshot${n === 1 ? '' : 's'}`,
    pkt2FlushPass: 'XDP_PASS (Unevaluated at pkt 2 — offline short-flow flush)',
    pkt2FlushPassNote:
      'pkt 2 is an offline extractor short-flow flush row; og_xdp_v2.bpf.c dispatches no evaluation stage for this packet, so the kernel passes it unevaluated.',
    pkt2FlushCachedDrop: 'XDP_DROP (entry_cached_drop — flow already BLOCK-cached before pkt 2)',
    pkt2FlushCachedDropNote:
      'This is an offline extractor short-flow flush row (pkt 2), but the flow was already BLOCK-cached by an earlier live packet, so the entry cache drops it before any stage dispatch.',
    offlineFlushNote:
      'Provenance: pkt 2, stage 2 is an offline extractor short-flow flush row — not a live kernel evaluation point; the offline oracle result above is diagnostic only and not a live kernel verdict.',
    offlineFlushHeadline:
      'Offline short-flow flush row (pkt 2, stage 2) — not a live kernel evaluation point',
    liveProvenanceLabel: 'Live-kernel provenance',
};
type StageCopy = typeof enCopy;
const COPY: Record<Locale, StageCopy> = { en: enCopy, vi: {
    title: 'Pipeline cascade',
    subtitle:
      'Đường kernel trực tiếp (mặc định) phát lại packet-stage gating có trạng thái từ og_xdp_v2.bpf.c; chuyển sang oracle full-cascade offline để xem điểm mọi tầng không gating.',
    modeGroup: 'Chế độ đánh giá',
    modeLive: 'Đường kernel trực tiếp (og_xdp_v2.bpf.c)',
    modeOffline: 'Oracle full-cascade offline (og_eval_v2)',
    modeLiveNote:
      'Đường kernel trực tiếp — cache BLOCK / CLEAR_BENIGN, packet-stage gating, expert_id dính theo flow và tail call Tier-2 khớp og_xdp_v2.bpf.c.',
    modeOfflineNote:
      'Chế độ offline không gating — mọi tầng chạy trên vector bất kể packet stage. Đây là chẩn đoán oracle, không phải phán quyết kernel trực tiếp.',
    scenarios: 'Kịch bản',
    snapshots: 'Snapshot',
    prevSnapshot: 'Snapshot trước',
    nextSnapshot: 'Snapshot tiếp',
    snapshotPosition: (current: number, total: number) => `Snapshot ${current} / ${total}`,
    resetOverrides: 'Đặt lại overrides',
    overrides: (n) => `${n} override`,
    noOverrides: 'Không có override',
    ingress: 'Ingress',
    ingressHint: 'Flow key 44 byte · vector hiệu dụng f0–f29',
    modifiedTag: 'đã sửa',
    tier05Hint: 'GBDT 8 cây · DROP khi score > τ',
    tier1Hint: 'router một cây · lớp theo từng lá',
    slot2: 'Slot 2 — GBDT-MTD',
    slot2Hint: '3 experts × 6 trees · trọng số 24:13:13 ÷ 50',
    slot3: 'Slot 3 — TinyMLP INT8',
    slot3Hint: 'MLP dense đã lượng tử hoá · front-end ilog2-Q4',
    orLabel: 'hoặc',
    egress: 'Đường phản hồi (TC egress) — clsact TC egress',
    egressHint:
      'Gói phản hồi server→client · cập nhật bộ đếm phản hồi server f15/f16/f17 và mẫu số f29 · TC_ACT_SHOT trên phản hồi của flow BLOCK',
    egressNote:
      'TC egress chạy trên gói phản hồi server→client độc lập với phán quyết ingress (kể cả phản hồi của flow BLOCK, bị bắn bằng TC_ACT_SHOT). f28 là byte vòng đời client ở XDP ingress, không phải bộ đếm TC egress; chỉ mẫu số f29 nhận byte phản hồi server.',
    egressReplyActive: 'Đường phản hồi hoạt động — phản hồi server→client được tc_og_v2_egress xử lý',
    egressReplyShot: 'Flow bị chặn — TC egress bắn phản hồi của flow BLOCK (TC_ACT_SHOT)',
    f28Label: 'f28 flow_cum_client_bytes — byte vòng đời client ở XDP ingress',
    f29Label: 'f29 flow_cum_up_down_x100 — mẫu số nhận byte phản hồi server (TC egress + XDP)',
    terminalBadge: 'KẾT THÚC',
    notReached: 'chưa tới',
    notSelected: 'không được chọn — slot không hoạt động',
    previewOnly: 'chỉ xem trước — điểm phụ offline của slot không hoạt động',
    offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
    score: 'điểm',
    threshold: 'ngưỡng τ',
    verdict: 'phán quyết',
    terminalStage: 'giai đoạn kết thúc',
    activeSlotLabel: 'slot hoạt động',
    creationSaltLabel: 'salt lúc tạo (dính)',
    epochSaltLabel: 'epoch salt (hiện tại)',
    flowHashLabel: 'flow hash lúc tạo',
    dispatchLabel: 'kernel dispatch',
    flowCacheLabel: 'trạng thái cache flow',
    liveEvalPoint: 'điểm đánh giá kernel trực tiếp',
    notLiveEvalPoint: 'không phải điểm đánh giá kernel trực tiếp',
    leafClass: 'lớp lá',
    leafIndex: 'lá',
    primaryExpert: 'expert chính',
    expertScores: 'điểm từng expert',
    weightedNumerator: 'tử số có trọng số',
    divisorNote: (divisor) => `score = floor(tử số có trọng số ÷ ${divisor})`,
    hiddenShapes: 'activations ẩn',
    kernelCost: 'Chi phí kernel tham chiếu (đường kết thúc)',
    kernelPath: 'đường receipts',
    verifierInsns: 'insns verifier',
    medianNs: 'median ns/pkt',
    iqrNs: 'IQR ns/pkt',
    perStage: 'Chi phí từng giai đoạn từ receipts',
    stageColumn: 'Giai đoạn',
    statusColumn: 'Trạng thái',
    fallbackTag: 'chưa tải receipts',
    receiptsDerived:
      'Tính từ receipts_summary.json — median latency_10trial + chương trình verifier.',
    receiptsFallback:
      'Receipts chưa tải — số liệu sẽ hiện khi receipts_summary.json tải xong.',
    clearAttackNullTitle: 'chi phí kernel: null',
    clearAttackNullBody:
      'Không tồn tại đường latency receipts cho CLEAR_ATTACK; chi phí không được benchmark riêng và tier1_clear_benign không bao giờ được dùng lại cho điểm cuối tấn công.',
    clearAttackPath: 'CLEAR_ATTACK (không có đường receipts)',
    tier1EscalatePath: 'tier1_escalate (đường Tier-2 tổng hợp)',
    tier1NotBenchmarked: 'Không benchmark riêng',
    tier1Escalated: 'Chuyển tiếp Tier-2 (đường tổng hợp bên dưới)',
    referenceOnly: 'Chỉ tham chiếu (không tới)',
    replyPathStatus: 'Đường phản hồi — chạy trên phản hồi server→client độc lập với phán quyết ingress',
    waitingData:
      'Đang chờ bundle mô hình và vector 30 feature — replay kernel trực tiếp bắt đầu ngay khi cả hai sẵn sàng.',
    noFlows: 'Chưa tải flow mẫu nào.',
    snapshotCount: (n) => `${n} snapshot`,
    pkt2FlushPass: 'XDP_PASS (Không đánh giá tại pkt 2 — offline short-flow flush)',
    pkt2FlushPassNote:
      'pkt 2 là dòng offline short-flow flush của extractor; og_xdp_v2.bpf.c không dispatch giai đoạn đánh giá nào cho gói này, nên kernel cho qua mà không đánh giá.',
    pkt2FlushCachedDrop: 'XDP_DROP (entry_cached_drop — flow đã bị cache BLOCK trước pkt 2)',
    pkt2FlushCachedDropNote:
      'Đây là dòng offline short-flow flush (pkt 2), nhưng flow đã bị cache BLOCK bởi gói trực tiếp trước đó, nên entry cache loại nó trước khi dispatch tầng nào.',
    offlineFlushNote:
      'Provenance: pkt 2, stage 2 là dòng offline short-flow flush của extractor — không phải điểm đánh giá kernel trực tiếp; kết quả oracle offline ở trên chỉ mang tính chẩn đoán và không phải phán quyết kernel trực tiếp.',
    offlineFlushHeadline:
      'Dòng offline short-flow flush (pkt 2, stage 2) — không phải điểm đánh giá kernel trực tiếp',
    liveProvenanceLabel: 'Provenance kernel trực tiếp',
  },
};

function formatInt(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}

function formatNs(value: number): string {
  return value.toLocaleString('en-US', {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  });
}

function hex32(value: number): string {
  return `0x${(value >>> 0).toString(16).padStart(8, '0')}`;
}

function receiptMedian(receipts: ReceiptsSummary | null, path: string): number | null {
  const median = receipts?.latency_10trial?.stats?.[path]?.median;
  return typeof median === 'number' && Number.isFinite(median) ? median : null;
}

function verifierInsnsOf(receipts: ReceiptsSummary | null, program: string): number | null {
  const found = receipts?.verifier?.programs?.find((p) => p.name === program);
  return found ? found.verified_insns : null;
}

interface StageCost {
  ns: number | null;
  fromReceipts: boolean;
  insns: number | null;
  program: string;
}

function formatCostNs(ns: number | null): string {
  return ns !== null ? `${formatNs(ns)} ns` : '—';
}

function stageCost(
  receipts: ReceiptsSummary | null,
  path: string,
  program: string,
): StageCost {
  const median = receiptMedian(receipts, path);
  return {
    ns: median,
    fromReceipts: median !== null,
    insns: verifierInsnsOf(receipts, program),
    program,
  };
}

function stageClasses(active: boolean, danger: boolean, dimmed: boolean): string {
  const b = 'og-card og-st';
  if (dimmed) return `${b} og-dim`;
  if (active && danger) return `${b} og-dng`;
  if (active) return `${b} og-on`;
  return b;
}
function verdictBadgeClass(verdict: string): string {
  if (verdict.includes('DROP')) return 'og-pill-drop';
  if (verdict.includes('PASS')) return 'og-pill-pass';
  return 'og-pill-warn';
}

interface StageRow {
  key: string;
  label: string;
  path: string;
  cost: StageCost;
  isTerminal: boolean;
  status: string | null;
  notReached: boolean;
  referenceBadge: boolean;
}

function R({ l, c, x }: { l: string; c?: string; x: ReactNode }) {
  return <div className="og-row"><dt className="og-dt">{l}</dt><dd className={c}>{x}</dd></div>;
}
function VB({ v, x }: { v: string; x?: string }) {
  return <span className={`og-vb ${verdictBadgeClass(v)}`}>{x ?? v}</span>;
}
function TB({ s, x }: { s: boolean; x: string }) {
  return s ? <span className="og-term">{x}</span> : null;
}
function Cost({ c, x }: { c: StageCost; x: string }) {
  return <>{formatCostNs(c.ns)}{!c.fromReceipts ? <span className="og-fb">({x})</span> : null}</>;
}
function Prev({ l, s, tau, x }: { l: string; s: number; tau: number | undefined; x: string }) {
  return <dl className="og-dl2"><R l={l} c="og-mn og-mut" x={<>{formatInt(s)} / {typeof tau === 'number' ? formatInt(tau) : '—'}</>} /><p className="og-prev">{x}</p></dl>;
}

export function PipelineStage(props: PipelineStageProps) {
  const {
    lang,
    bundle,
    receipts,
    sampleFlows,
    selectedFlowId,
    snapshotIndex,
    features,
    epochSalt,
    activeSlot,
  } = props;
  const selectFlow = props.selectFlow ?? props.onSelectFlow;
  const selectSnapshot = props.selectSnapshot ?? props.onSelectSnapshot;
  const resetOverrides = props.resetOverrides ?? props.onResetOverrides;
  const t = COPY[lang] ?? COPY.en;
  const shared = getCopy(lang);

  const [localMode, setLocalMode] = useState<EvaluationMode>('kernel_live');
  const evalMode = props.evalMode ?? localMode;
  const setEvalMode = (next: EvaluationMode) => {
    if (props.onEvalModeChange) props.onEvalModeChange(next);
    else setLocalMode(next);
  };

  const flows = useMemo(() => sampleFlows?.flows ?? [], [sampleFlows]);
  const selectedFlow =
    flows.find((flow) => flow.id === selectedFlowId) ?? flows[0] ?? null;
  const snapshotCount = selectedFlow?.snapshots.length ?? 0;
  const clampedIndex =
    snapshotCount > 0
      ? Math.min(Math.max(Math.trunc(snapshotIndex) || 0, 0), snapshotCount - 1)
      : 0;
  const snapshot = selectedFlow?.snapshots[clampedIndex] ?? null;

  const hasFeatures = features !== null && features.length === 30;

  const cascadeResult = useMemo<CascadeResult | null>(() => {
    if (!bundle || !hasFeatures) return null;
    return runCascade(bundle, features as readonly number[], { activeSlot, epochSalt: epochSalt >>> 0, flowKey: selectedFlow?.flow_key_hex, packetStage: snapshot?.eval_stage, receipts: receipts ?? undefined });
  }, [bundle, features, hasFeatures, activeSlot, epochSalt, selectedFlow?.flow_key_hex, snapshot?.eval_stage, receipts]);
  const kernelReplay = useMemo(() => {
    if (!bundle || !hasFeatures || !selectedFlow) return null;
    return buildKernelReplayForFlow(bundle, selectedFlow, clampedIndex, features as readonly number[], { creationSalt: props.creationSalt ?? 0, currentEpochSalt: epochSalt >>> 0, activeSlot, receipts: receipts ?? null });
  }, [bundle, features, hasFeatures, selectedFlow, clampedIndex, props.creationSalt, epochSalt, activeSlot, receipts]);
  const kernelStep: KernelPacketResult | null =
    evalMode === 'kernel_live' ? (kernelReplay?.step ?? null) : null;
  const offlineResult = evalMode === 'offline_full_cascade' ? cascadeResult : null;
  const activeResult = evalMode === 'kernel_live' ? kernelStep : offlineResult;

  const verdict = activeResult?.verdict ?? null;
  const terminalStage = activeResult?.terminalStage ?? null;
  const live = evalMode === 'kernel_live';

  const tier05Result = live ? (kernelStep?.reached.tier05 ? kernelStep.tier05 : undefined) : cascadeResult?.tier05;
  const tier1Result = live ? (kernelStep?.reached.tier1 ? kernelStep.tier1 : undefined) : cascadeResult?.tier1;
  const gbdtResult = live ? (kernelStep?.reached.tier2_gbdt ? kernelStep.gbdtMtd : undefined) : cascadeResult?.gbdtMtd;
  const mlpResult = live ? (kernelStep?.reached.tier2_mlp ? kernelStep.tinyMlp : undefined) : cascadeResult?.tinyMlp;
  const executedStages: readonly KernelExecutedStage[] = live
    ? (kernelStep?.stagesExecuted ?? [])
    : (['tier05', ...(cascadeResult?.tier1 ? ['tier1' as const] : []), ...(cascadeResult?.gbdtMtd ? ['tier2_gbdt' as const] : []), ...(cascadeResult?.tinyMlp ? ['tier2_mlp' as const] : [])]);

  const preview = useMemo(() => {
    if (!bundle || !hasFeatures || tier1Result?.verdict !== 'ESCALATE') return null;
    if (activeSlot === 'gbdt') return { kind: 'mlp' as const, mlp: evalTinyMlpInt8(bundle, features as readonly number[]) };
    if (!selectedFlow?.flow_key_hex) return null;
    const sticky = live ? kernelStep?.stickyPrimaryExpert ?? undefined : undefined;
    return { kind: 'gbdt' as const, gbdt: evalGbdtMtd(bundle, features as readonly number[], live ? (props.creationSalt ?? 0) : epochSalt >>> 0, selectedFlow.flow_key_hex, sticky) };
  }, [bundle, hasFeatures, tier1Result, activeSlot, selectedFlow?.flow_key_hex, live, kernelStep?.stickyPrimaryExpert, props.creationSalt, epochSalt]);
  const overrideCount = useMemo(() => {
    if (!snapshot || !hasFeatures) return 0;
    return (features as readonly number[]).reduce(
      (count, value, i) => count + (value !== snapshot.features[i] ? 1 : 0),
      0,
    );
  }, [snapshot, features, hasFeatures]);

  const tau05 = bundle?.thresholds.tau_05;
  const tauGbdt = bundle?.thresholds.tau_2_gbdt;
  const tauMlp = bundle?.thresholds.tau_2_mlp;
  const divisor = bundle?.gbdt_mtd.divisor;

  const tier05Cost = stageCost(receipts, 'tier05', 'xdp_og_v2_t05');
  const tier1Cost = stageCost(receipts, 'tier1_clear_benign', 'xdp_og_v2_tier1');
  const gbdtCost = stageCost(receipts, 'tier1_to_t2_gbdt_mtd', 'xdp_og_v2_gbdt');
  const mlpCost = stageCost(receipts, 'tier1_to_t2_tinymlp', 'xdp_og_v2_mlp');
  const tcCost = stageCost(receipts, 'tc_egress', 'tc_og_v2_egress');

  const tier05Executed = executedStages.includes('tier05');
  const tier1Executed = executedStages.includes('tier1');
  const gbdtExecuted = executedStages.includes('tier2_gbdt');
  const mlpExecuted = executedStages.includes('tier2_mlp');
  const reachedTier1 = tier1Executed;
  const escalated = tier1Executed && tier1Result?.verdict === 'ESCALATE';
  const gbdtActive = terminalStage === 'tier2_gbdt';
  const mlpActive = terminalStage === 'tier2_mlp';
  const clearAttack = terminalStage === 'tier1' && tier1Result?.leafClass === 2;
  const tier05Danger = terminalStage === 'tier05' && verdict === 'XDP_DROP';
  const gbdtDanger = gbdtActive && verdict === 'XDP_DROP';
  const mlpDanger = mlpActive && verdict === 'XDP_DROP';
  const flowCacheBlocked = live
    ? kernelStep?.nextFlowVerdict === 'BLOCK'
    : verdict === 'XDP_DROP';

  const kernel = activeResult?.kernelReferenceCost ?? null;

  const tier1CostText = (): string => {
    if (!tier1Result) return t.notReached;
    if (tier1Result.leafClass === 2) return t.tier1NotBenchmarked;
    if (tier1Result.leafClass === 0) return t.tier1Escalated;
    return tier1Cost.fromReceipts ? formatCostNs(tier1Cost.ns) : `— (${t.fallbackTag})`;
  };

  const perStageRows: StageRow[] = [
    { key: 'tier05', label: shared.tiers.tier05, path: 'tier05', cost: tier05Cost, isTerminal: terminalStage === 'tier05', status: null, notReached: !tier05Executed, referenceBadge: !tier05Executed },
    { key: 'tier1', label: shared.tiers.tier1, path: tier1Result?.leafClass === 2 ? t.clearAttackPath : tier1Result?.leafClass === 0 ? t.tier1EscalatePath : 'tier1_clear_benign', cost: tier1Result?.leafClass === 2 || tier1Result?.leafClass === 0 ? { ...tier1Cost, ns: null, fromReceipts: false } : tier1Cost, isTerminal: terminalStage === 'tier1' && !clearAttack, status: tier1Result?.leafClass === 2 ? t.tier1NotBenchmarked : tier1Result?.leafClass === 0 ? t.tier1Escalated : null, notReached: !tier1Executed, referenceBadge: !tier1Executed },
    { key: 'tier2_gbdt', label: t.slot2, path: 'tier1_to_t2_gbdt_mtd', cost: gbdtCost, isTerminal: gbdtActive, status: gbdtActive ? null : gbdtExecuted ? t.notSelected : null, notReached: !gbdtExecuted, referenceBadge: !gbdtExecuted },
    { key: 'tier2_mlp', label: t.slot3, path: 'tier1_to_t2_tinymlp', cost: mlpCost, isTerminal: mlpActive, status: mlpActive ? null : mlpExecuted ? t.notSelected : null, notReached: !mlpExecuted, referenceBadge: !mlpExecuted },
    { key: 'tc_egress', label: t.egress, path: 'tc_egress', cost: tcCost, isTerminal: false, status: t.replyPathStatus, notReached: false, referenceBadge: false },
  ];
  const flowHashForDisplay = live
    ? (kernelStep?.flowHashU32 ?? null)
    : (cascadeResult?.flowHashU32 ?? null);

  const provenanceBadge = (() => {
    if (!snapshot) return null;
    if (snapshot.offline_short_flow_flush) {
      if (live && kernelStep && verdict === 'XDP_DROP' && kernelStep.terminalStage === 'entry_cached_drop') return { headline: t.pkt2FlushCachedDrop, note: t.pkt2FlushCachedDropNote, tone: 'amber' };
      if (!live) return { headline: t.offlineFlushHeadline, note: t.offlineFlushNote, tone: 'amber' };
      return { headline: t.pkt2FlushPass, note: t.pkt2FlushPassNote, tone: 'amber' };
    }
    if (!snapshot.is_live_kernel_eval_point && live) return { headline: t.notLiveEvalPoint, note: null, tone: 'slate' };
    if (snapshot.is_live_kernel_eval_point) return { headline: `${t.liveEvalPoint} · ${snapshot.kernel_dispatch_stage}`, note: null, tone: 'emerald' };
    return null;
  })();
  return (
    <section className="og-card og-psec" aria-label={t.title} data-eval-mode={evalMode}>
      <div className="og-hd">
        <div>
          <h2 className="og-h2 og-h2x">{t.title}</h2>
          <p className="og-sub">{t.subtitle}</p>
        </div>
        {activeResult ? <span className={`og-hvb ${verdictBadgeClass(verdict ?? '')}`}>{verdict}<span className="og-hvsub">→ {terminalStage}{live ? '' : ' (offline)'}</span></span> : null}
      </div>
      <div className="og-card og-mbox">
        <div className="og-mrow" role="group" aria-label={t.modeGroup}>
          <button type="button" aria-pressed={live} onClick={() => setEvalMode('kernel_live')} className={live ? 'og-mbtn og-mbtn-on' : 'og-mbtn'}>{t.modeLive}</button>
          <button type="button" aria-pressed={!live} onClick={() => setEvalMode('offline_full_cascade')} className={!live ? 'og-mbtn og-mbtn-on' : 'og-mbtn'}>{t.modeOffline}</button>
        </div>
        <p className={live ? 'og-mnote' : 'og-mnote og-mnote-w'}>{live ? t.modeLiveNote : t.modeOfflineNote}</p>
      </div>
      <h3 className="og-mt6 og-kicker">{t.scenarios}{selectedFlow ? <span className="og-h3sp">{selectedFlow.title} · {selectedFlow.id}</span> : null}</h3>
      {flows.length === 0 ? <p className="og-mt2 og-ld">{t.noFlows}</p> : (
        <div className="og-fgrid" role="group" aria-label={t.scenarios}>
          {flows.map((flow) => {
            const isSelected = selectedFlow?.id === flow.id;
            const isAttack = flow.category === 'attack';
            return (
              <button key={flow.id} type="button" aria-pressed={isSelected} onClick={() => selectFlow?.(flow.id)} className={isSelected ? 'og-flow og-flow-on' : 'og-flow'}>
                <span className="og-frow"><span className="og-fti">{flow.title}</span><span className={`og-cat ${isAttack ? 'og-pill-drop' : 'og-pill-pass'}`}>{flow.category}</span></span>
                <span className="og-fsub">{flow.id} · {t.snapshotCount(flow.snapshots.length)}</span>
              </button>
            );
          })}
        </div>
      )}
      {selectedFlow && snapshotCount > 0 ? (
        <div className="og-snapbar">
          <span className="og-kicker">{t.snapshots}</span>
          <button type="button" aria-label={t.prevSnapshot} disabled={clampedIndex === 0} onClick={() => selectSnapshot?.(clampedIndex - 1)} className="og-navb"></button>
          <div className="og-dots" role="group" aria-label={t.snapshots}>
            {selectedFlow.snapshots.map((snap, i) => (
              <button key={`${snap.pkt_idx}-${snap.eval_stage}-${i}`} type="button" aria-label={`${t.snapshotPosition(i + 1, snapshotCount)} — ${snap.label}`} aria-current={i === clampedIndex ? 'true' : undefined} onClick={() => selectSnapshot?.(i)} className="og-dotb"><span aria-hidden="true" className={i === clampedIndex ? 'og-doti og-doti-on' : 'og-doti'} /></button>
            ))}
          </div>
          <button type="button" aria-label={t.nextSnapshot} disabled={clampedIndex >= snapshotCount - 1} onClick={() => selectSnapshot?.(clampedIndex + 1)} className="og-navb"></button>
          <span className="og-ld">{t.snapshotPosition(clampedIndex + 1, snapshotCount)}{snapshot ? ` · ${snapshot.label} · pkt ${snapshot.pkt_idx} · stage ${snapshot.eval_stage}` : ''}</span>
          <span className={overrideCount > 0 ? 'og-ov og-ov-on' : 'og-ov'}>{overrideCount > 0 ? t.overrides(overrideCount) : t.noOverrides}<button type="button" disabled={overrideCount === 0} onClick={() => resetOverrides?.()} className="og-rst">{t.resetOverrides}</button></span>
        </div>
      ) : null}
      {provenanceBadge ? (
        <div className={`og-pv ${provenanceBadge.tone === 'amber' ? 'og-pv-a' : provenanceBadge.tone === 'emerald' ? 'og-pv-e' : 'og-pv-n'}`}>
          <p className="og-fw6">{provenanceBadge.headline}</p>
          {provenanceBadge.note ? <p className="og-mt1">{provenanceBadge.note}</p> : null}
        </div>
      ) : null}
      {!activeResult ? <p className="og-waitd">{t.waitingData}</p> : (
        <>
          <div className="og-flowrow">
            <div className={`${stageClasses(true, false, false)} og-w72`}>
              <h4 className="og-h4">{t.ingress}</h4>
              <p className="og-hint">{t.ingressHint}</p>
              {selectedFlow?.flow_key_hex ? <p tabIndex={0} className="og-fk" title={selectedFlow.flow_key_hex}>{selectedFlow.flow_key_hex}</p> : null}
              <div className="og-featgrid">
                {(features as readonly number[]).map((value, i) => {
                  const edited = snapshot !== null && value !== snapshot.features[i];
                  return <span key={i} tabIndex={0} title={`${bundle?.features[i]?.key ?? `f${i}`} ${bundle?.features[i]?.name ?? ''}: ${formatInt(value)}${edited ? ` (${t.modifiedTag})` : ''}`} className={edited ? 'og-feat og-feat-ed' : 'og-feat'}><span className="og-blk og-mut">f{i}</span><span className="og-blk og-fw6 og-mn">{formatInt(value)}</span></span>;
                })}
              </div>
              <dl className="og-dl1">
                <R l={t.creationSaltLabel} c="og-mn" x={hex32(props.creationSalt ?? 0)} />
                <R l={t.epochSaltLabel} c="og-mn" x={hex32(epochSalt >>> 0)} />
                <R l={t.flowHashLabel} c="og-mn" x={flowHashForDisplay !== null ? hex32(flowHashForDisplay) : '—'} />
                <R l={t.activeSlotLabel} x={activeSlot} />
                {live && kernelStep ? <><R l={t.dispatchLabel} x={kernelStep.dispatchStage} /><R l={t.flowCacheLabel} x={<>{kernelStep.priorFlowVerdict} → {kernelStep.nextFlowVerdict}</>} /></> : null}
              </dl>
            </div>
            <div className={`${stageClasses(tier05Executed, tier05Danger, !tier05Executed)} og-w56`}>
              <h4 className="og-h4">{shared.tiers.tier05}<TB s={terminalStage === 'tier05'} x={t.terminalBadge} /></h4>
              <p className="og-hint">{t.tier05Hint} · τ = {typeof tau05 === 'number' ? formatInt(tau05) : '—'}{tier05Executed ? ` · ${formatCostNs(tier05Cost.ns)}` : ''}</p>
              {tier05Result ? (
                <dl className="og-dl">
                  <R l={t.score} c="og-big2" x={formatInt(tier05Result.score)} />
                  <R l={t.threshold} c="og-mn" x={typeof tau05 === 'number' ? formatInt(tau05) : '—'} />
                  <R l={t.verdict} x={<VB v={tier05Result.verdict} />} />
                  <R l={t.medianNs} c="og-mn" x={<Cost c={tier05Cost} x={t.fallbackTag} />} />
                </dl>
              ) : <p className="og-mt3 og-ld">{t.notReached}</p>}
              <p className="og-mt2 og-f10">score &gt; τ ({typeof tau05 === 'number' ? formatInt(tau05) : '—'}) ⇒ DROP</p>
            </div>
            <div className={`${stageClasses(reachedTier1, tier1Result?.verdict === 'DROP', !reachedTier1)} og-w60`}>
              <h4 className="og-h4">{shared.tiers.tier1}<TB s={terminalStage === 'tier1'} x={t.terminalBadge} /></h4>
              <p className="og-hint">{t.tier1Hint}{tier1Result ? ` · ${tier1CostText()}` : ''}</p>
              {reachedTier1 && tier1Result ? (
                <dl className="og-dl">
                  <R l={t.leafClass} x={<VB v={tier1Result.verdict} x={tier1Result.leafClassName} />} />
                  <R l={`${t.leafIndex} / ${t.score}`} c="og-mn" x={`#${tier1Result.leafIndex} · ${formatInt(tier1Result.score)}`} />
                  <R l={t.verdict} c="og-fw6" x={tier1Result.verdict} />
                  {clearAttack ? <p className="og-call og-call-d">{t.clearAttackNullTitle} — {t.clearAttackNullBody}</p> : tier1Result.leafClass === 0 ? <p className="og-call og-call-w">{t.tier1Escalated}</p> : <R l={t.medianNs} c="og-mn" x={<Cost c={tier1Cost} x={t.fallbackTag} />} />}
                </dl>
              ) : <p className="og-mt3 og-ld">{t.notReached}</p>}
            </div>
            <div className="og-t2col">
              <div className="og-orow" aria-hidden="true"><span className="og-oline" /><span className="og-olab">{t.orLabel}</span><span className="og-oline" /></div>
              <div className={stageClasses(gbdtActive || (activeSlot === 'gbdt' && escalated && !gbdtResult), gbdtDanger, !escalated && !gbdtResult)}>
                <h4 className="og-h4 og-h4w">{t.slot2}{gbdtActive ? <span className="og-term">{t.terminalBadge}</span> : escalated && activeSlot !== 'gbdt' ? <span className="og-nsel">{t.notSelected}</span> : null}</h4>
                <p className="og-hint">{t.slot2Hint}{gbdtExecuted ? ` · ${formatCostNs(gbdtCost.ns)}` : ''}</p>
                {gbdtResult ? (
                  <dl className="og-dl2">
                    <R l={`${t.score} / ${t.threshold}`} c="og-mn" x={<><span className="og-big2">{formatInt(gbdtResult.score)}</span> / {typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'}</>} />
                    <R l={t.verdict} x={<VB v={gbdtResult.verdict} />} />
                    <R l={t.primaryExpert} c="og-mn" x={`E${gbdtResult.primaryExpert} · ${hex32(gbdtResult.flowHashU32)}`} />
                    <R l={t.expertScores} c="og-mn" x={gbdtResult.expertScores.map((s, i) => <span key={i} className={i === gbdtResult.primaryExpert ? 'og-fw6 og-pass2' : undefined}>E{i}:{formatInt(s)}{' '}</span>)} />
                    <R l={t.weightedNumerator} c="og-mn" x={formatInt(gbdtResult.weightedNumerator)} />
                    <p className="og-f10">{t.divisorNote(typeof divisor === 'number' ? String(divisor) : '—')}</p>
                  </dl>
                ) : preview?.kind === 'gbdt' ? <Prev l={`${t.score} / ${t.threshold}`} s={preview.gbdt.score} tau={tauGbdt} x={t.previewOnly} /> : <p className="og-mt2 og-ld">{escalated && activeSlot !== 'gbdt' ? t.notSelected : t.notReached}</p>}
              </div>
              <div className={stageClasses(mlpActive || (activeSlot === 'mlp' && escalated && !mlpResult), mlpDanger, !escalated && !mlpResult)}>
                <h4 className="og-h4 og-h4w">{t.slot3}{mlpActive ? <span className="og-term">{t.terminalBadge}</span> : escalated && activeSlot !== 'mlp' ? <span className="og-nsel">{t.notSelected}</span> : null}</h4>
                <p className="og-hint">{t.slot3Hint}{mlpExecuted ? ` · ${formatCostNs(mlpCost.ns)}` : ''}</p>
                {mlpResult ? (
                  <dl className="og-dl2">
                    <R l={`${t.score} / ${t.threshold}`} c="og-mn" x={<><span className="og-big2">{formatInt(mlpResult.score)}</span> / {typeof tauMlp === 'number' ? formatInt(tauMlp) : '—'}</>} />
                    <R l={t.verdict} x={<VB v={mlpResult.verdict} />} />
                    <R l={t.hiddenShapes} c="og-mn" x={`[${mlpResult.hiddenActivations[0]?.length ?? 0}, ${mlpResult.hiddenActivations[1]?.length ?? 0}]`} />
                  </dl>
                ) : preview?.kind === 'mlp' ? <Prev l={`${t.score} / ${t.threshold}`} s={preview.mlp.score} tau={tauMlp} x={t.previewOnly} /> : <p className="og-mt2 og-ld">{escalated && activeSlot !== 'mlp' ? t.notSelected : t.notReached}</p>}
              </div>
            </div>
            <div className={`${stageClasses(true, flowCacheBlocked, false)} og-w56`}>
              <h4 className="og-h4">{t.egress}</h4>
              <p className="og-hint">{t.egressHint} · {formatCostNs(tcCost.ns)}</p>
              <dl className="og-dl">
                <R l={t.f28Label} c="og-mn" x={formatInt(features?.[28] ?? 0)} />
                <R l={t.f29Label} c="og-mn" x={formatInt(features?.[29] ?? 0)} />
                <R l={t.medianNs} c="og-mn" x={<Cost c={tcCost} x={t.fallbackTag} />} />
                <R l={t.verifierInsns} c="og-mn" x={tcCost.insns !== null ? formatInt(tcCost.insns) : '—'} />
              </dl>
              <p className={flowCacheBlocked ? 'og-rep og-rep-d' : 'og-rep og-rep-p'}>{flowCacheBlocked ? t.egressReplyShot : t.egressReplyActive}</p>
              <p className="og-mt2 og-f10">{t.egressNote}</p>
              <p className="og-mt2 og-f10">{tcCost.program}</p>
            </div>
          </div>
          <div className="og-termgrid">
            <div className="og-card og-tcard">
              <h4 className="og-h3f">{t.terminalStage} · {t.verdict}</h4>
              <dl className="og-dl">
                <R l={t.terminalStage} c="og-fw6" x={terminalStage} />
                <R l={t.verdict} x={<VB v={verdict ?? ''} />} />
                <R l={t.activeSlotLabel} x={activeSlot} />
                <R l={t.creationSaltLabel} c="og-mn" x={hex32(live ? (kernelStep?.creationSalt ?? 0) : epochSalt >>> 0)} />
                <R l={t.epochSaltLabel} c="og-mn" x={`${hex32(epochSalt >>> 0)} (${formatInt(epochSalt >>> 0)})`} />
                <R l={t.flowHashLabel} c="og-mn" x={flowHashForDisplay !== null ? hex32(flowHashForDisplay) : '—'} />
                {live && kernelStep ? <R l={t.flowCacheLabel} x={<>{kernelStep.priorFlowVerdict} → {kernelStep.nextFlowVerdict}</>} /> : null}
              </dl>
              <p className="og-mt3 og-note11">{live ? t.liveProvenanceLabel : t.modeOfflineNote}{tier05Executed && tier05Result ? ` · Tier-0.5: ${formatInt(tier05Result.score)} vs τ ${typeof tau05 === 'number' ? formatInt(tau05) : '—'} (${tier05Result.verdict})` : ''}{tier1Executed && tier1Result ? ` · Tier-1: ${tier1Result.leafClassName} (${tier1Result.verdict})` : ''}{gbdtResult ? ` · GBDT-MTD: ${formatInt(gbdtResult.score)} vs τ ${typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'} (${gbdtResult.verdict})` : ''}{mlpResult ? ` · TinyMLP: ${formatInt(mlpResult.score)} vs τ ${typeof tauMlp === 'number' ? formatInt(tauMlp) : '—'} (${mlpResult.verdict})` : ''}</p>
            </div>
            <div className="og-card og-tcard">
              <h4 className="og-h3f">{t.kernelCost}</h4>
              {clearAttack ? (
                <div className="og-null"><p className="og-nullt">{t.clearAttackNullTitle}</p><p className="og-nullb">{t.clearAttackNullBody}</p></div>
              ) : kernel ? (
                <dl className="og-dl">
                  <R l={t.kernelPath} x={kernel.path} />
                  <R l={t.medianNs} c="og-mn" x={kernel.median_ns_per_pkt !== null ? `${formatNs(kernel.median_ns_per_pkt)} ns/pkt` : '—'} />
                  <R l={t.iqrNs} c="og-mn" x={kernel.iqr_ns_per_pkt !== null ? formatNs(kernel.iqr_ns_per_pkt) : '—'} />
                  <R l={t.verifierInsns} c="og-mn" x={<>{kernel.verifier_program ?? '—'}{kernel.verifier_insns !== null ? ` · ${formatInt(kernel.verifier_insns)} insns` : ''}</>} />
                </dl>
              ) : <p className="og-mt3 og-ld">— ns/pkt ({live ? t.referenceOnly : t.receiptsFallback})</p>}
              <p className="og-mt3 og-note11">{receipts ? t.receiptsDerived : t.receiptsFallback}</p>
            </div>
          </div>
          <div className="og-card og-twrap">
            <h4 className="og-thd">{t.perStage}</h4>
            <table className="og-ptab">
              <thead><tr className="og-trh"><th className="og-th">{t.stageColumn}</th><th className="og-th">{t.kernelPath}</th><th className="og-th">{t.medianNs}</th><th className="og-th">{t.verifierInsns}</th><th className="og-th">{t.statusColumn}</th></tr></thead>
              <tbody>
                {perStageRows.map((row) => (
                  <tr key={row.key} className={row.isTerminal ? 'og-trow og-trow-on' : 'og-trow'}>
                    <td className="og-td">{row.label}</td>
                    <td className="og-td og-mut">{row.path}</td>
                    <td className="og-td og-mn">{formatCostNs(row.cost.ns)}{row.cost.ns !== null && !row.cost.fromReceipts ? <span className="og-fb">({t.fallbackTag})</span> : null}</td>
                    <td className="og-td og-mn">{row.cost.program}{row.cost.insns !== null ? ` · ${formatInt(row.cost.insns)}` : ''}</td>
                    <td className="og-td">{row.referenceBadge ? <span className="og-pill-warn og-plt">{t.referenceOnly}</span> : row.notReached ? <span className="og-mut">{t.notReached}</span> : row.status ? <span className="og-mut">{row.status}</span> : row.isTerminal ? <span>{t.terminalBadge}</span> : <span className="og-mut">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="og-tfoot">{shared.hero.scopeNote}</p>
          </div>
        </>
      )}
    </section>
  );
}

export default PipelineStage;
