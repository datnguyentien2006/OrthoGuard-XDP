import { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Network,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Timer,
  Zap,
} from 'lucide-react';
import {
  evalGbdtMtd,
  evalTinyMlpInt8,
  runCascade,
} from '../engine/ogEval';
import { buildKernelReplayForFlow } from '../engine/kernelReplay';
import type {
  ActiveSlot,
  CascadeResult,
  EvaluationMode,
  KernelExecutedStage,
  KernelPacketResult,
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlowsBundle,
} from '../engine/ogTypes';
import { getCopy } from '../i18n/copy';
import type { Locale } from '../i18n/copy';

/**
 * Cascade pipeline — dual-mode, kernel-faithful visualizer.
 *
 * Default mode is the LIVE KERNEL PATH: `simulateKernelFlow()` replays the
 * selected flow chronologically through `og_xdp_v2.bpf.c`'s stateful cache
 * and packet-stage gating (pkt 1 cleartext / pkt 3 -> Tier-0.5 only; pkt 6 /
 * periodic -> Tier-1 directly -> Tier-2 tail call; other packets unevaluated
 * PASS; BLOCK cache -> entry_cached_drop; CLEAR_BENIGN cache -> cached pass).
 *
 * The OFFLINE FULL-CASCADE ORACLE mode runs `runCascade()` (ungated all-tier
 * scores) and is clearly badged as offline, never presented as a live verdict.
 */

export interface PipelineStageProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  receipts: ReceiptsSummary | null;
  sampleFlows: SampleFlowsBundle | null;
  selectedFlowId: string | null;
  snapshotIndex: number;
  /** Effective f0–f29 vector (snapshot base + any user overrides). */
  features: readonly number[] | null;
  epochSalt: number;
  /** Creation-time salt pinned for existing flows (flow-sticky expert). */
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

interface StageCopy {
  title: string;
  subtitle: string;
  modeGroup: string;
  modeLive: string;
  modeOffline: string;
  modeLiveNote: string;
  modeOfflineNote: string;
  scenarios: string;
  snapshots: string;
  prevSnapshot: string;
  nextSnapshot: string;
  snapshotPosition: (current: number, total: number) => string;
  resetOverrides: string;
  overrides: (n: number) => string;
  noOverrides: string;
  ingress: string;
  ingressHint: string;
  modifiedTag: string;
  tier05Hint: string;
  tier1Hint: string;
  slot2: string;
  slot2Hint: string;
  slot3: string;
  slot3Hint: string;
  orLabel: string;
  egress: string;
  egressHint: string;
  egressNote: string;
  egressReplyActive: string;
  egressReplyShot: string;
  f28Label: string;
  f29Label: string;
  terminalBadge: string;
  notReached: string;
  notSelected: string;
  previewOnly: string;
  offlineReferenceBadge: string;
  score: string;
  threshold: string;
  verdict: string;
  terminalStage: string;
  activeSlotLabel: string;
  creationSaltLabel: string;
  epochSaltLabel: string;
  flowHashLabel: string;
  dispatchLabel: string;
  flowCacheLabel: string;
  liveEvalPoint: string;
  notLiveEvalPoint: string;
  leafClass: string;
  leafIndex: string;
  primaryExpert: string;
  expertScores: string;
  weightedNumerator: string;
  divisorNote: (divisor: string) => string;
  hiddenShapes: string;
  kernelCost: string;
  kernelPath: string;
  verifierInsns: string;
  medianNs: string;
  iqrNs: string;
  perStage: string;
  stageColumn: string;
  statusColumn: string;
  fallbackTag: string;
  receiptsDerived: string;
  receiptsFallback: string;
  clearAttackNullTitle: string;
  clearAttackNullBody: string;
  clearAttackPath: string;
  tier1EscalatePath: string;
  tier1NotBenchmarked: string;
  tier1Escalated: string;
  referenceOnly: string;
  replyPathStatus: string;
  waitingData: string;
  noFlows: string;
  snapshotCount: (n: number) => string;
  pkt2FlushPass: string;
  pkt2FlushPassNote: string;
  pkt2FlushCachedDrop: string;
  pkt2FlushCachedDropNote: string;
  offlineFlushNote: string;
  offlineFlushHeadline: string;
  liveProvenanceLabel: string;
}

const COPY: Record<Locale, StageCopy> = {
  en: {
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
    snapshotPosition: (current, total) => `Snapshot ${current} / ${total}`,
    resetOverrides: 'Reset overrides',
    overrides: (n) => `${n} override${n === 1 ? '' : 's'}`,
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
    divisorNote: (divisor) => `score = floor(weighted numerator ÷ ${divisor})`,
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
    snapshotCount: (n) => `${n} snapshot${n === 1 ? '' : 's'}`,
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
  },
  vi: {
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
    snapshotPosition: (current, total) => `Snapshot ${current} / ${total}`,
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
  const base = 'rounded-lg border p-4 transition-opacity';
  if (dimmed) return `${base} border-[#1F2937] bg-[#111827] opacity-45`;
  if (active && danger)
    return `${base} border-red-500/60 bg-red-500/10 ring-1 ring-red-500/40`;
  if (active)
    return `${base} border-emerald-500/50 bg-emerald-500/10 ring-1 ring-emerald-500/30`;
  return `${base} border-[#1F2937] bg-[#151D2E]`;
}

function verdictBadgeClass(verdict: string): string {
  if (verdict.includes('DROP'))
    return 'border-red-500/50 bg-red-500/15 text-red-300';
  if (verdict.includes('PASS'))
    return 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300';
  return 'border-amber-500/50 bg-amber-500/15 text-amber-300';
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
    return runCascade(bundle, features as readonly number[], {
      activeSlot,
      epochSalt: epochSalt >>> 0,
      flowKey: selectedFlow?.flow_key_hex,
      packetStage: snapshot?.eval_stage,
      receipts: receipts ?? undefined,
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    bundle,
    features,
    hasFeatures,
    activeSlot,
    epochSalt,
    selectedFlow?.flow_key_hex,
    snapshot?.eval_stage,
    receipts,
  ]);

  const kernelReplay = useMemo(() => {
    if (!bundle || !hasFeatures || !selectedFlow) return null;
    return buildKernelReplayForFlow(
      bundle,
      selectedFlow,
      clampedIndex,
      features as readonly number[],
      {
        creationSalt: props.creationSalt ?? 0,
        currentEpochSalt: epochSalt >>> 0,
        activeSlot,
        receipts: receipts ?? null,
      },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    bundle,
    features,
    hasFeatures,
    selectedFlow,
    clampedIndex,
    props.creationSalt,
    epochSalt,
    activeSlot,
    receipts,
  ]);

  const kernelStep: KernelPacketResult | null =
    evalMode === 'kernel_live' ? (kernelReplay?.step ?? null) : null;
  const offlineResult = evalMode === 'offline_full_cascade' ? cascadeResult : null;
  const activeResult = evalMode === 'kernel_live' ? kernelStep : offlineResult;

  const verdict = activeResult?.verdict ?? null;
  const terminalStage = activeResult?.terminalStage ?? null;
  const live = evalMode === 'kernel_live';

  const tier05Result = live
    ? kernelStep?.reached.tier05
      ? kernelStep.tier05
      : undefined
    : cascadeResult?.tier05;
  const tier1Result = live
    ? kernelStep?.reached.tier1
      ? kernelStep.tier1
      : undefined
    : cascadeResult?.tier1;
  const gbdtResult = live
    ? kernelStep?.reached.tier2_gbdt
      ? kernelStep.gbdtMtd
      : undefined
    : cascadeResult?.gbdtMtd;
  const mlpResult = live
    ? kernelStep?.reached.tier2_mlp
      ? kernelStep.tinyMlp
      : undefined
    : cascadeResult?.tinyMlp;

  const executedStages: readonly KernelExecutedStage[] = live
    ? (kernelStep?.stagesExecuted ?? [])
    : (['tier05', ...(cascadeResult?.tier1 ? ['tier1' as const] : []), ...(cascadeResult?.gbdtMtd ? ['tier2_gbdt' as const] : []), ...(cascadeResult?.tinyMlp ? ['tier2_mlp' as const] : [])]);

  const preview = useMemo(() => {
    if (!bundle || !hasFeatures) return null;
    if (tier1Result?.verdict !== 'ESCALATE') return null;
    if (activeSlot === 'gbdt') {
      return {
        kind: 'mlp' as const,
        mlp: evalTinyMlpInt8(bundle, features as readonly number[]),
      };
    }
    if (!selectedFlow?.flow_key_hex) return null;
    const sticky = live ? kernelStep?.stickyPrimaryExpert ?? undefined : undefined;
    const salt = live ? (props.creationSalt ?? 0) : epochSalt >>> 0;
    return {
      kind: 'gbdt' as const,
      gbdt: evalGbdtMtd(
        bundle,
        features as readonly number[],
        salt,
        selectedFlow.flow_key_hex,
        sticky,
      ),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    bundle,
    features,
    hasFeatures,
    tier1Result,
    activeSlot,
    selectedFlow?.flow_key_hex,
    live,
    kernelStep?.stickyPrimaryExpert,
    props.creationSalt,
    epochSalt,
  ]);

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
    {
      key: 'tier05',
      label: shared.tiers.tier05,
      path: 'tier05',
      cost: tier05Cost,
      isTerminal: terminalStage === 'tier05',
      status: tier05Executed ? null : null,
      notReached: !tier05Executed,
      referenceBadge: !tier05Executed,
    },
  ];
  {
    const status =
      tier1Result?.leafClass === 2
        ? t.tier1NotBenchmarked
        : tier1Result?.leafClass === 0
          ? t.tier1Escalated
          : null;
    const cost: StageCost =
      tier1Result?.leafClass === 2 || tier1Result?.leafClass === 0
        ? { ...tier1Cost, ns: null, fromReceipts: false }
        : tier1Cost;
    perStageRows.push({
      key: 'tier1',
      label: shared.tiers.tier1,
      path:
        tier1Result?.leafClass === 2
          ? t.clearAttackPath
          : tier1Result?.leafClass === 0
            ? t.tier1EscalatePath
            : 'tier1_clear_benign',
      cost,
      isTerminal: terminalStage === 'tier1' && !clearAttack,
      status,
      notReached: !tier1Executed,
      referenceBadge: !tier1Executed,
    });
  }
  perStageRows.push(
    {
      key: 'tier2_gbdt',
      label: t.slot2,
      path: 'tier1_to_t2_gbdt_mtd',
      cost: gbdtCost,
      isTerminal: gbdtActive,
      status: gbdtActive ? null : gbdtExecuted ? t.notSelected : null,
      notReached: !gbdtExecuted,
      referenceBadge: !gbdtExecuted,
    },
    {
      key: 'tier2_mlp',
      label: t.slot3,
      path: 'tier1_to_t2_tinymlp',
      cost: mlpCost,
      isTerminal: mlpActive,
      status: mlpActive ? null : mlpExecuted ? t.notSelected : null,
      notReached: !mlpExecuted,
      referenceBadge: !mlpExecuted,
    },
    {
      key: 'tc_egress',
      label: t.egress,
      path: 'tc_egress',
      cost: tcCost,
      isTerminal: false,
      status: t.replyPathStatus,
      notReached: false,
      referenceBadge: false,
    },
  );

  const flowHashForDisplay = live
    ? (kernelStep?.flowHashU32 ?? null)
    : (cascadeResult?.flowHashU32 ?? null);

  const arrow = (
    <span className="self-center text-slate-600" aria-hidden="true">
      <ArrowRight className="size-5 rotate-90 lg:rotate-0" />
    </span>
  );

  const provenanceBadge = (() => {
    if (!snapshot) return null;
    if (snapshot.offline_short_flow_flush) {
      if (live && kernelStep && verdict === 'XDP_DROP' && kernelStep.terminalStage === 'entry_cached_drop') {
        return {
          headline: t.pkt2FlushCachedDrop,
          note: t.pkt2FlushCachedDropNote,
          tone: 'amber',
        };
      }
      if (!live) {
        return {
          headline: t.offlineFlushHeadline,
          note: t.offlineFlushNote,
          tone: 'amber',
        };
      }
      return { headline: t.pkt2FlushPass, note: t.pkt2FlushPassNote, tone: 'amber' };
    }
    if (!snapshot.is_live_kernel_eval_point && live) {
      return { headline: t.notLiveEvalPoint, note: null, tone: 'slate' };
    }
    if (snapshot.is_live_kernel_eval_point) {
      return {
        headline: `${t.liveEvalPoint} · ${snapshot.kernel_dispatch_stage}`,
        note: null,
        tone: 'emerald',
      };
    }
    return null;
  })();

  return (
    <section
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
      data-eval-mode={evalMode}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <Activity className="size-5 text-emerald-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
        </div>
        {activeResult ? (
          <span
            className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 font-mono text-sm font-semibold ${verdictBadgeClass(verdict ?? '')}`}
          >
            {verdict}
            <span className="text-[11px] font-normal text-slate-400">
              → {terminalStage}
              {live ? '' : ' (offline)'}
            </span>
          </span>
        ) : null}
      </div>

      {/* Mode switch: live kernel path vs offline full-cascade oracle */}
      <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3">
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t.modeGroup}>
          <button
            type="button"
            aria-pressed={live}
            onClick={() => setEvalMode('kernel_live')}
            className={`rounded-md border px-3 py-1.5 font-mono text-xs transition-colors ${
              live
                ? 'border-emerald-500/60 bg-emerald-500/15 font-semibold text-emerald-200 ring-1 ring-emerald-500/40'
                : 'border-[#1F2937] bg-[#111827] text-slate-300 hover:border-slate-500/60'
            }`}
          >
            {t.modeLive}
          </button>
          <button
            type="button"
            aria-pressed={!live}
            onClick={() => setEvalMode('offline_full_cascade')}
            className={`rounded-md border px-3 py-1.5 font-mono text-xs transition-colors ${
              !live
                ? 'border-amber-500/60 bg-amber-500/15 font-semibold text-amber-200 ring-1 ring-amber-500/40'
                : 'border-[#1F2937] bg-[#111827] text-slate-300 hover:border-slate-500/60'
            }`}
          >
            {t.modeOffline}
          </button>
        </div>
        <p
          className={`mt-2 font-mono text-[11px] leading-4 ${
            live ? 'text-emerald-200/90' : 'text-amber-200'
          }`}
        >
          {live ? t.modeLiveNote : t.modeOfflineNote}
        </p>
      </div>

      {/* Scenario selector — all shipped flows */}
      <h3 className="mt-6 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        {t.scenarios}
        {selectedFlow ? (
          <span className="ml-2 text-slate-400 normal-case">
            {selectedFlow.title} · {selectedFlow.id}
          </span>
        ) : null}
      </h3>
      {flows.length === 0 ? (
        <p className="mt-2 font-mono text-xs text-slate-400">{t.noFlows}</p>
      ) : (
        <div className="mt-2 grid gap-2 sm:grid-cols-2 xl:grid-cols-3" role="group" aria-label={t.scenarios}>
          {flows.map((flow) => {
            const isSelected = selectedFlow?.id === flow.id;
            const isAttack = flow.category === 'attack';
            return (
              <button
                key={flow.id}
                type="button"
                aria-pressed={isSelected}
                onClick={() => selectFlow?.(flow.id)}
                className={`rounded-md border px-3 py-2.5 text-left transition-colors ${
                  isSelected
                    ? 'border-emerald-500/60 bg-emerald-500/10 ring-1 ring-emerald-500/40'
                    : 'border-[#1F2937] bg-[#0B0F19] hover:border-slate-500/60'
                }`}
              >
                <span className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium text-slate-100">{flow.title}</span>
                  <span
                    className={`rounded-full border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                      isAttack
                        ? 'border-red-500/50 bg-red-500/10 text-red-300'
                        : 'border-emerald-500/50 bg-emerald-500/10 text-emerald-300'
                    }`}
                  >
                    {flow.category}
                  </span>
                </span>
                <span className="mt-0.5 block font-mono text-[11px] text-slate-400">
                  {flow.id} · {t.snapshotCount(flow.snapshots.length)}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Snapshot stepper + override reset */}
      {selectedFlow && snapshotCount > 0 ? (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
            {t.snapshots}
          </span>
          <button
            type="button"
            aria-label={t.prevSnapshot}
            disabled={clampedIndex === 0}
            onClick={() => selectSnapshot?.(clampedIndex - 1)}
            className="grid size-8 place-items-center rounded-md border border-[#1F2937] bg-[#0B0F19] text-slate-200 transition-colors hover:border-slate-500/60 disabled:cursor-not-allowed disabled:opacity-35"
          >
            <ChevronLeft className="size-4" aria-hidden="true" />
          </button>
          <div className="flex items-center gap-1.5" role="group" aria-label={t.snapshots}>
            {selectedFlow.snapshots.map((snap, i) => (
              <button
                key={`${snap.pkt_idx}-${snap.eval_stage}-${i}`}
                type="button"
                aria-label={`${t.snapshotPosition(i + 1, snapshotCount)} — ${snap.label}`}
                aria-current={i === clampedIndex ? 'true' : undefined}
                onClick={() => selectSnapshot?.(i)}
                className="group grid size-6 place-items-center rounded-full transition-colors"
              >
                <span
                  aria-hidden="true"
                  className={`size-2.5 rounded-full transition-colors ${
                    i === clampedIndex ? 'bg-emerald-400' : 'bg-slate-600 group-hover:bg-slate-400'
                  }`}
                />
              </button>
            ))}
          </div>
          <button
            type="button"
            aria-label={t.nextSnapshot}
            disabled={clampedIndex >= snapshotCount - 1}
            onClick={() => selectSnapshot?.(clampedIndex + 1)}
            className="grid size-8 place-items-center rounded-md border border-[#1F2937] bg-[#0B0F19] text-slate-200 transition-colors hover:border-slate-500/60 disabled:cursor-not-allowed disabled:opacity-35"
          >
            <ChevronRight className="size-4" aria-hidden="true" />
          </button>
          <span className="font-mono text-xs text-slate-400">
            {t.snapshotPosition(clampedIndex + 1, snapshotCount)}
            {snapshot ? ` · ${snapshot.label} · pkt ${snapshot.pkt_idx} · stage ${snapshot.eval_stage}` : ''}
          </span>
          <span
            className={`ml-auto inline-flex items-center gap-2 rounded-md border px-2.5 py-1.5 font-mono text-xs ${
              overrideCount > 0
                ? 'border-amber-500/50 bg-amber-500/10 text-amber-200'
                : 'border-[#1F2937] bg-[#0B0F19] text-slate-400'
            }`}
          >
            {overrideCount > 0 ? t.overrides(overrideCount) : t.noOverrides}
            <button
              type="button"
              disabled={overrideCount === 0}
              onClick={() => resetOverrides?.()}
              className="inline-flex items-center gap-1 rounded border border-current px-1.5 py-0.5 text-[11px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-35"
            >
              <RotateCcw className="size-3" aria-hidden="true" />
              {t.resetOverrides}
            </button>
          </span>
        </div>
      ) : null}

      {provenanceBadge ? (
        <div
          className={`mt-3 rounded-md border px-3 py-2 font-mono text-[11px] leading-4 ${
            provenanceBadge.tone === 'amber'
              ? 'border-amber-500/50 bg-amber-500/10 text-amber-100'
              : provenanceBadge.tone === 'emerald'
                ? 'border-emerald-500/40 bg-emerald-500/5 text-emerald-200'
                : 'border-[#1F2937] bg-[#0B0F19] text-slate-300'
          }`}
        >
          <p className="font-semibold">{provenanceBadge.headline}</p>
          {provenanceBadge.note ? <p className="mt-1">{provenanceBadge.note}</p> : null}
        </div>
      ) : null}

      {!activeResult ? (
        <p className="mt-6 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waitingData}
        </p>
      ) : (
        <>
          {/* Pipeline flow */}
          <div className="mt-6 flex flex-col gap-3 lg:flex-row lg:items-stretch">
            {/* Ingress */}
            <div className={stageClasses(true, false, false) + ' lg:w-72 lg:shrink-0'}>
              <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Network className="size-4 text-emerald-400" aria-hidden="true" />
                {t.ingress}
              </h4>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">{t.ingressHint}</p>
              {selectedFlow?.flow_key_hex ? (
                <p
                  tabIndex={0}
                  className="mt-2 break-all font-mono text-[10px] leading-4 text-slate-400"
                  title={selectedFlow.flow_key_hex}
                >
                  {selectedFlow.flow_key_hex}
                </p>
              ) : null}
              <div className="mt-3 grid grid-cols-5 gap-1">
                {(features as readonly number[]).map((value, i) => {
                  const edited = snapshot !== null && value !== snapshot.features[i];
                  return (
                    <span
                      key={i}
                      tabIndex={0}
                      title={`${bundle?.features[i]?.key ?? `f${i}`} ${bundle?.features[i]?.name ?? ''}: ${formatInt(value)}${edited ? ` (${t.modifiedTag})` : ''}`}
                      className={`rounded border px-1 py-1 text-center font-mono text-[10px] leading-3 ${
                        edited
                          ? 'border-amber-500/60 bg-amber-500/10 text-amber-200'
                          : 'border-[#1F2937] bg-[#0B0F19] text-slate-400'
                      }`}
                    >
                      <span className="block text-slate-400">f{i}</span>
                      <span className="block font-semibold tabular-nums">{formatInt(value)}</span>
                    </span>
                  );
                })}
              </div>
              <dl className="mt-3 space-y-1 font-mono text-[11px] text-slate-400">
                <div className="flex justify-between gap-2">
                  <dt>{t.creationSaltLabel}</dt>
                  <dd className="tabular-nums">{hex32(props.creationSalt ?? 0)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>{t.epochSaltLabel}</dt>
                  <dd className="tabular-nums">{hex32(epochSalt >>> 0)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>{t.flowHashLabel}</dt>
                  <dd className="tabular-nums">
                    {flowHashForDisplay !== null ? hex32(flowHashForDisplay) : '—'}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>{t.activeSlotLabel}</dt>
                  <dd>{activeSlot}</dd>
                </div>
                {live && kernelStep ? (
                  <>
                    <div className="flex justify-between gap-2">
                      <dt>{t.dispatchLabel}</dt>
                      <dd>{kernelStep.dispatchStage}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt>{t.flowCacheLabel}</dt>
                      <dd>
                        {kernelStep.priorFlowVerdict} → {kernelStep.nextFlowVerdict}
                      </dd>
                    </div>
                  </>
                ) : null}
              </dl>
            </div>

            {arrow}

            {/* Tier-0.5 */}
            <div
              className={
                stageClasses(tier05Executed, tier05Danger, !tier05Executed) + ' lg:w-56 lg:shrink-0'
              }
            >
              <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Zap className="size-4 text-amber-400" aria-hidden="true" />
                {shared.tiers.tier05}
                {terminalStage === 'tier05' ? (
                  <span className="rounded-full border border-violet-500/50 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                    {t.terminalBadge}
                  </span>
                ) : null}
              </h4>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                {t.tier05Hint} · τ = {typeof tau05 === 'number' ? formatInt(tau05) : '—'}
                {tier05Executed ? ` · ${formatCostNs(tier05Cost.ns)}` : ''}
              </p>
              {tier05Result ? (
                <dl className="mt-3 space-y-1.5 font-mono text-xs">
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.score}</dt>
                    <dd className="text-base font-semibold text-slate-50 tabular-nums">
                      {formatInt(tier05Result.score)}
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.threshold}</dt>
                    <dd className="tabular-nums text-slate-200">
                      {typeof tau05 === 'number' ? formatInt(tau05) : '—'}
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.verdict}</dt>
                    <dd>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(tier05Result.verdict)}`}
                      >
                        {tier05Result.verdict}
                      </span>
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.medianNs}</dt>
                    <dd className="tabular-nums text-slate-200">
                      {formatCostNs(tier05Cost.ns)}
                      {!tier05Cost.fromReceipts ? (
                        <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                      ) : null}
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="mt-3 font-mono text-xs text-slate-400">{t.notReached}</p>
              )}
              <p className="mt-2 font-mono text-[10px] text-slate-400">
                score &gt; τ ({typeof tau05 === 'number' ? formatInt(tau05) : '—'}) ⇒ DROP
              </p>
            </div>

            {arrow}

            {/* Tier-1 router */}
            <div
              className={
                stageClasses(
                  reachedTier1,
                  tier1Result?.verdict === 'DROP',
                  !reachedTier1,
                ) + ' lg:w-60 lg:shrink-0'
              }
            >
              <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldCheck className="size-4 text-violet-400" aria-hidden="true" />
                {shared.tiers.tier1}
                {terminalStage === 'tier1' ? (
                  <span className="rounded-full border border-violet-500/50 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                    {t.terminalBadge}
                  </span>
                ) : null}
              </h4>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                {t.tier1Hint}
                {tier1Result ? ` · ${tier1CostText()}` : ''}
              </p>
              {reachedTier1 && tier1Result ? (
                <dl className="mt-3 space-y-1.5 font-mono text-xs">
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.leafClass}</dt>
                    <dd>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(tier1Result.verdict)}`}
                      >
                        {tier1Result.leafClassName}
                      </span>
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.leafIndex} / {t.score}</dt>
                    <dd className="tabular-nums text-slate-200">
                      #{tier1Result.leafIndex} · {formatInt(tier1Result.score)}
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.verdict}</dt>
                    <dd className="font-semibold text-slate-100">{tier1Result.verdict}</dd>
                  </div>
                  {clearAttack ? (
                    <p className="rounded border border-red-500/40 bg-red-500/10 px-2 py-1.5 text-[11px] leading-4 text-red-200">
                      {t.clearAttackNullTitle} — {t.clearAttackNullBody}
                    </p>
                  ) : tier1Result.leafClass === 0 ? (
                    <p className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1.5 text-[11px] leading-4 text-amber-200">
                      {t.tier1Escalated}
                    </p>
                  ) : (
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.medianNs}</dt>
                      <dd className="tabular-nums text-slate-200">
                        {formatCostNs(tier1Cost.ns)}
                        {!tier1Cost.fromReceipts ? (
                          <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                        ) : null}
                      </dd>
                    </div>
                  )}
                </dl>
              ) : (
                <p className="mt-3 font-mono text-xs text-slate-400">{t.notReached}</p>
              )}
            </div>

            {arrow}

            {/* Tier-2 slots */}
            <div className="flex flex-1 flex-col gap-3">
              <div className="flex items-center gap-3" aria-hidden="true">
                <span className="h-px flex-1 bg-[#1F2937]" />
                <span className="font-mono text-[10px] tracking-[0.2em] text-slate-400 uppercase">
                  {t.orLabel}
                </span>
                <span className="h-px flex-1 bg-[#1F2937]" />
              </div>

              {/* Slot 2 — GBDT-MTD */}
              <div
                className={stageClasses(
                  gbdtActive || (activeSlot === 'gbdt' && escalated && !gbdtResult),
                  gbdtDanger,
                  !escalated && !gbdtResult,
                )}
              >
                <h4 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-100">
                  <Cpu className="size-4 text-emerald-400" aria-hidden="true" />
                  {t.slot2}
                  {gbdtActive ? (
                    <span className="rounded-full border border-violet-500/50 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                      {t.terminalBadge}
                    </span>
                  ) : escalated && activeSlot !== 'gbdt' ? (
                    <span className="rounded-full border border-[#1F2937] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {t.notSelected}
                    </span>
                  ) : null}
                </h4>
                <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                  {t.slot2Hint}
                  {gbdtExecuted ? ` · ${formatCostNs(gbdtCost.ns)}` : ''}
                </p>
                {gbdtResult ? (
                  <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">
                        {t.score} / {t.threshold}
                      </dt>
                      <dd className="tabular-nums text-slate-200">
                        <span className="text-base font-semibold text-slate-50">
                          {formatInt(gbdtResult.score)}
                        </span>{' '}
                        / {typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.verdict}</dt>
                      <dd>
                        <span
                          className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(gbdtResult.verdict)}`}
                        >
                          {gbdtResult.verdict}
                        </span>
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.primaryExpert}</dt>
                      <dd className="tabular-nums text-slate-200">
                        E{gbdtResult.primaryExpert} · {hex32(gbdtResult.flowHashU32)}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.expertScores}</dt>
                      <dd className="tabular-nums text-slate-200">
                        {gbdtResult.expertScores.map((s, i) => (
                          <span
                            key={i}
                            className={
                              i === gbdtResult.primaryExpert
                                ? 'font-semibold text-emerald-300'
                                : undefined
                            }
                          >
                            E{i}:{formatInt(s)}{' '}
                          </span>
                        ))}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.weightedNumerator}</dt>
                      <dd className="tabular-nums text-slate-200">
                        {formatInt(gbdtResult.weightedNumerator)}
                      </dd>
                    </div>
                    <p className="text-[10px] text-slate-400">
                      {t.divisorNote(typeof divisor === 'number' ? String(divisor) : '—')}
                    </p>
                  </dl>
                ) : preview?.kind === 'gbdt' ? (
                  <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">
                        {t.score} / {t.threshold}
                      </dt>
                      <dd className="tabular-nums text-slate-400">
                        {formatInt(preview.gbdt.score)} /{' '}
                        {typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'}
                      </dd>
                    </div>
                    <p className="text-[11px] text-slate-400 italic">{t.previewOnly}</p>
                  </dl>
                ) : (
                  <p className="mt-2 font-mono text-xs text-slate-400">
                    {escalated && activeSlot !== 'gbdt' ? t.notSelected : t.notReached}
                  </p>
                )}
              </div>

              {/* Slot 3 — TinyMLP-int8 */}
              <div
                className={stageClasses(
                  mlpActive || (activeSlot === 'mlp' && escalated && !mlpResult),
                  mlpDanger,
                  !escalated && !mlpResult,
                )}
              >
                <h4 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-100">
                  <Cpu className="size-4 text-violet-400" aria-hidden="true" />
                  {t.slot3}
                  {mlpActive ? (
                    <span className="rounded-full border border-violet-500/50 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                      {t.terminalBadge}
                    </span>
                  ) : escalated && activeSlot !== 'mlp' ? (
                    <span className="rounded-full border border-[#1F2937] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {t.notSelected}
                    </span>
                  ) : null}
                </h4>
                <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                  {t.slot3Hint}
                  {mlpExecuted ? ` · ${formatCostNs(mlpCost.ns)}` : ''}
                </p>
                {mlpResult ? (
                  <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">
                        {t.score} / {t.threshold}
                      </dt>
                      <dd className="tabular-nums text-slate-200">
                        <span className="text-base font-semibold text-slate-50">
                          {formatInt(mlpResult.score)}
                        </span>{' '}
                        / {typeof tauMlp === 'number' ? formatInt(tauMlp) : '—'}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.verdict}</dt>
                      <dd>
                        <span
                          className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(mlpResult.verdict)}`}
                        >
                          {mlpResult.verdict}
                        </span>
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.hiddenShapes}</dt>
                      <dd className="tabular-nums text-slate-200">
                        [{mlpResult.hiddenActivations[0]?.length ?? 0},{' '}
                        {mlpResult.hiddenActivations[1]?.length ?? 0}]
                      </dd>
                    </div>
                  </dl>
                ) : preview?.kind === 'mlp' ? (
                  <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">
                        {t.score} / {t.threshold}
                      </dt>
                      <dd className="tabular-nums text-slate-400">
                        {formatInt(preview.mlp.score)} /{' '}
                        {typeof tauMlp === 'number' ? formatInt(tauMlp) : '—'}
                      </dd>
                    </div>
                    <p className="text-[11px] text-slate-400 italic">{t.previewOnly}</p>
                  </dl>
                ) : (
                  <p className="mt-2 font-mono text-xs text-slate-400">
                    {escalated && activeSlot !== 'mlp' ? t.notSelected : t.notReached}
                  </p>
                )}
              </div>
            </div>

            {arrow}

            {/* Reply path: clsact TC egress — NEVER dimmed / never "not reached" */}
            <div className={stageClasses(true, flowCacheBlocked, false) + ' lg:w-56 lg:shrink-0'}>
              <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldAlert className="size-4 text-amber-400" aria-hidden="true" />
                {t.egress}
              </h4>
              <p className="mt-0.5 font-mono text-[11px] leading-4 text-slate-400">
                {t.egressHint} · {formatCostNs(tcCost.ns)}
              </p>
              <dl className="mt-3 space-y-1.5 font-mono text-xs">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.f28Label}</dt>
                  <dd className="tabular-nums text-slate-100">
                    {formatInt(features?.[28] ?? 0)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.f29Label}</dt>
                  <dd className="tabular-nums text-slate-100">
                    {formatInt(features?.[29] ?? 0)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.medianNs}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {formatCostNs(tcCost.ns)}
                    {!tcCost.fromReceipts ? (
                      <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                    ) : null}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.verifierInsns}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {tcCost.insns !== null ? formatInt(tcCost.insns) : '—'}
                  </dd>
                </div>
              </dl>
              <p
                className={`mt-2 rounded border px-2 py-1.5 font-mono text-[10px] leading-4 ${
                  flowCacheBlocked
                    ? 'border-red-500/40 bg-red-500/10 text-red-200'
                    : 'border-emerald-500/40 bg-emerald-500/5 text-emerald-200'
                }`}
              >
                {flowCacheBlocked ? t.egressReplyShot : t.egressReplyActive}
              </p>
              <p className="mt-2 font-mono text-[10px] leading-4 text-slate-400">{t.egressNote}</p>
              <p className="mt-2 font-mono text-[10px] text-slate-400">{tcCost.program}</p>
            </div>
          </div>

          {/* Terminal verdict + kernel cost */}
          <div className="mt-6 grid gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
              <h4 className="flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
                <ShieldCheck className="size-4 text-emerald-400" aria-hidden="true" />
                {t.terminalStage} · {t.verdict}
              </h4>
              <dl className="mt-3 space-y-1.5 font-mono text-xs">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.terminalStage}</dt>
                  <dd className="font-semibold text-slate-100">{terminalStage}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.verdict}</dt>
                  <dd>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(verdict ?? '')}`}
                    >
                      {verdict}
                    </span>
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.activeSlotLabel}</dt>
                  <dd className="text-slate-200">{activeSlot}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.creationSaltLabel}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {hex32(live ? (kernelStep?.creationSalt ?? 0) : epochSalt >>> 0)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.epochSaltLabel}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {hex32(epochSalt >>> 0)} ({formatInt(epochSalt >>> 0)})
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.flowHashLabel}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {flowHashForDisplay !== null ? hex32(flowHashForDisplay) : '—'}
                  </dd>
                </div>
                {live && kernelStep ? (
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.flowCacheLabel}</dt>
                    <dd className="text-slate-200">
                      {kernelStep.priorFlowVerdict} → {kernelStep.nextFlowVerdict}
                    </dd>
                  </div>
                ) : null}
              </dl>
              <p className="mt-3 font-mono text-[11px] leading-4 text-slate-400">
                {live ? t.liveProvenanceLabel : t.modeOfflineNote}
                {tier05Executed && tier05Result
                  ? ` · Tier-0.5: ${formatInt(tier05Result.score)} vs τ ${typeof tau05 === 'number' ? formatInt(tau05) : '—'} (${tier05Result.verdict})`
                  : ''}
                {tier1Executed && tier1Result
                  ? ` · Tier-1: ${tier1Result.leafClassName} (${tier1Result.verdict})`
                  : ''}
                {gbdtResult
                  ? ` · GBDT-MTD: ${formatInt(gbdtResult.score)} vs τ ${typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'} (${gbdtResult.verdict})`
                  : ''}
                {mlpResult
                  ? ` · TinyMLP: ${formatInt(mlpResult.score)} vs τ ${typeof tauMlp === 'number' ? formatInt(tauMlp) : '—'} (${mlpResult.verdict})`
                  : ''}
              </p>
            </div>

            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
              <h4 className="flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
                <Timer className="size-4 text-amber-400" aria-hidden="true" />
                {t.kernelCost}
              </h4>
              {clearAttack ? (
                <div className="mt-3 rounded border border-red-500/40 bg-red-500/10 px-3 py-2.5">
                  <p className="font-mono text-sm font-semibold text-red-300">
                    {t.clearAttackNullTitle}
                  </p>
                  <p className="mt-1 text-xs leading-5 text-red-200/90">{t.clearAttackNullBody}</p>
                </div>
              ) : kernel ? (
                <dl className="mt-3 space-y-1.5 font-mono text-xs">
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.kernelPath}</dt>
                    <dd className="text-slate-200">{kernel.path}</dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.medianNs}</dt>
                    <dd className="tabular-nums text-slate-100">
                      {kernel.median_ns_per_pkt !== null
                        ? `${formatNs(kernel.median_ns_per_pkt)} ns/pkt`
                        : '—'}
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.iqrNs}</dt>
                    <dd className="tabular-nums text-slate-200">
                      {kernel.iqr_ns_per_pkt !== null ? formatNs(kernel.iqr_ns_per_pkt) : '—'}
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.verifierInsns}</dt>
                    <dd className="tabular-nums text-slate-200">
                      {kernel.verifier_program ?? '—'}
                      {kernel.verifier_insns !== null
                        ? ` · ${formatInt(kernel.verifier_insns)} insns`
                        : ''}
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="mt-3 font-mono text-xs text-slate-400">
                  — ns/pkt ({live ? t.referenceOnly : t.receiptsFallback})
                </p>
              )}
              <p className="mt-3 font-mono text-[11px] leading-4 text-slate-400">
                {receipts ? t.receiptsDerived : t.receiptsFallback}
              </p>
            </div>
          </div>

          {/* Per-stage receipt costs */}
          <div className="mt-4 overflow-x-auto rounded-lg border border-[#1F2937] bg-[#0B0F19]">
            <h4 className="border-b border-[#1F2937] px-3 py-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.perStage}
            </h4>
            <table className="w-full min-w-[760px] text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-[#1F2937] text-slate-400">
                  <th className="px-3 py-2 font-medium">{t.stageColumn}</th>
                  <th className="px-3 py-2 font-medium">{t.kernelPath}</th>
                  <th className="px-3 py-2 font-medium">{t.medianNs}</th>
                  <th className="px-3 py-2 font-medium">{t.verifierInsns}</th>
                  <th className="px-3 py-2 font-medium">{t.statusColumn}</th>
                </tr>
              </thead>
              <tbody>
                {perStageRows.map((row) => (
                  <tr
                    key={row.key}
                    className={`border-b border-[#1F2937]/60 last:border-0 ${
                      row.isTerminal ? 'bg-violet-500/10 text-violet-100' : 'text-slate-300'
                    }`}
                  >
                    <td className="px-3 py-2">{row.label}</td>
                    <td className="px-3 py-2 text-slate-400">{row.path}</td>
                    <td className="px-3 py-2 tabular-nums">
                      {formatCostNs(row.cost.ns)}
                      {row.cost.ns !== null && !row.cost.fromReceipts ? (
                        <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                      ) : null}
                    </td>
                    <td className="px-3 py-2 tabular-nums">
                      {row.cost.program}
                      {row.cost.insns !== null ? ` · ${formatInt(row.cost.insns)}` : ''}
                    </td>
                    <td className="px-3 py-2">
                      {row.referenceBadge ? (
                        <span className="rounded border border-amber-500/50 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200">
                          {t.referenceOnly}
                        </span>
                      ) : row.notReached ? (
                        <span className="text-slate-400">{t.notReached}</span>
                      ) : row.status ? (
                        <span className="text-slate-300">{row.status}</span>
                      ) : row.isTerminal ? (
                        <span className="text-violet-200">{t.terminalBadge}</span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="border-t border-[#1F2937] px-3 py-2 font-mono text-[10px] leading-4 text-amber-200/80">
              {shared.hero.scopeNote}
            </p>
          </div>
        </>
      )}
    </section>
  );
}

export default PipelineStage;
