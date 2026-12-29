import { useMemo } from 'react';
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
import { evalGbdtMtd, evalTinyMlpInt8, runCascade } from '../engine/ogEval';
import type {
  ActiveSlot,
  CascadeResult,
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlowsBundle,
} from '../engine/ogTypes';
import { getCopy } from '../i18n/copy';
import type { Locale } from '../i18n/copy';

/**
 * Live cascade pipeline (Ingress → Tier-0.5 → Tier-1 router → Tier-2 slot →
 * clsact TC egress).
 *
 * Fully controlled: the parent owns the selected flow, snapshot index, the
 * effective (possibly user-edited) 30-feature vector, the MTD epoch salt and
 * the active Tier-2 slot. Scores shown here are computed live by
 * `runCascade` (bit-exact TS mirror of the shipped C oracle); kernel costs
 * are taken from `receipts_summary.json` via the cascade result and render
 * as — until receipts_summary.json loads (no shipped median fallback).
 * CLEAR_ATTACK terminals carry `kernelReferenceCost: null` by construction
 * (no receipts latency path exists for that leaf class) and are shown as
 * such — the tier1_clear_benign cost is never reused for an attack.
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
  activeSlot: ActiveSlot;
  selectFlow: (flowId: string) => void;
  selectSnapshot: (index: number) => void;
  resetOverrides: () => void;
  /** Optional aliases; the primary `select*` props win when both are set. */
  onSelectFlow?: (flowId: string) => void;
  onSelectSnapshot?: (index: number) => void;
  onResetOverrides?: () => void;
}

/* Thresholds come from the loaded model bundle; receipt latencies/insns are
   read only from receipts_summary.json (never hardcoded). */
const FALLBACK_TAU_05 = -2965;

interface StageCopy {
  title: string;
  subtitle: string;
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
  terminalBadge: string;
  notReached: string;
  notSelected: string;
  previewOnly: string;
  score: string;
  threshold: string;
  verdict: string;
  terminalStage: string;
  activeSlotLabel: string;
  epochSaltLabel: string;
  flowHashLabel: string;
  leafClass: string;
  leafIndex: string;
  primaryExpert: string;
  expertScores: string;
  weightedNumerator: string;
  divisorNote: string;
  hiddenShapes: string;
  kernelCost: string;
  kernelPath: string;
  verifierInsns: string;
  medianNs: string;
  iqrNs: string;
  perStage: string;
  stageColumn: string;
  fallbackTag: string;
  receiptsDerived: string;
  receiptsFallback: string;
  clearAttackNullTitle: string;
  clearAttackNullBody: string;
  clearAttackPath: string;
  waitingData: string;
  noFlows: string;
  snapshotCount: (n: number) => string;
}

const COPY: Record<Locale, StageCopy> = {
  en: {
    title: 'Cascade pipeline',
    subtitle:
      'Live replay of the selected snapshot through runCascade — int32 scores mirror the shipped C oracle.',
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
    egress: 'clsact TC egress',
    egressHint: 'egress companion updates lifetime counters f28 / f29',
    terminalBadge: 'TERMINAL',
    notReached: 'not reached',
    notSelected: 'not selected — inactive slot',
    previewOnly: 'preview only — not executed on the active path',
    score: 'score',
    threshold: 'threshold τ',
    verdict: 'verdict',
    terminalStage: 'terminal stage',
    activeSlotLabel: 'active slot',
    epochSaltLabel: 'epoch salt',
    flowHashLabel: 'flow hash',
    leafClass: 'leaf class',
    leafIndex: 'leaf',
    primaryExpert: 'primary expert',
    expertScores: 'expert scores',
    weightedNumerator: 'weighted numerator',
    divisorNote: 'score = floor(weighted numerator ÷ divisor)',
    hiddenShapes: 'hidden activations',
    kernelCost: 'Kernel reference cost (terminal path)',
    kernelPath: 'receipts path',
    verifierInsns: 'verifier insns',
    medianNs: 'median ns/pkt',
    iqrNs: 'IQR ns/pkt',
    perStage: 'Per-stage receipt costs',
    stageColumn: 'Stage',
    fallbackTag: 'receipts not loaded',
    receiptsDerived:
      'Derived from receipts_summary.json — latency_10trial medians + verifier programs.',
    receiptsFallback:
      'Receipts not loaded — metrics appear when receipts_summary.json loads.',
    clearAttackNullTitle: 'kernel cost: null',
    clearAttackNullBody:
      'No receipts latency path exists for CLEAR_ATTACK. The tier1_clear_benign cost is never reused for an attack terminal.',
    clearAttackPath: 'CLEAR_ATTACK (no receipts path)',
    waitingData:
      'Waiting for the model bundle and a 30-feature vector — the live cascade starts as soon as both are available.',
    noFlows: 'No sample flows loaded.',
    snapshotCount: (n) => `${n} snapshot${n === 1 ? '' : 's'}`,
  },
  vi: {
    title: 'Pipeline cascade',
    subtitle:
      'Phát lại trực tiếp snapshot đã chọn qua runCascade — điểm int32 khớp với C oracle đã ship.',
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
    egress: 'clsact TC egress',
    egressHint: 'companion egress cập nhật bộ đếm vòng đời f28 / f29',
    terminalBadge: 'KẾT THÚC',
    notReached: 'chưa tới',
    notSelected: 'không được chọn — slot không hoạt động',
    previewOnly: 'chỉ xem trước — không chạy trên đường hoạt động',
    score: 'điểm',
    threshold: 'ngưỡng τ',
    verdict: 'phán quyết',
    terminalStage: 'giai đoạn kết thúc',
    activeSlotLabel: 'slot hoạt động',
    epochSaltLabel: 'epoch salt',
    flowHashLabel: 'flow hash',
    leafClass: 'lớp lá',
    leafIndex: 'lá',
    primaryExpert: 'expert chính',
    expertScores: 'điểm từng expert',
    weightedNumerator: 'tử số có trọng số',
    divisorNote: 'score = floor(tử số có trọng số ÷ mẫu số)',
    hiddenShapes: 'activations ẩn',
    kernelCost: 'Chi phí kernel tham chiếu (đường kết thúc)',
    kernelPath: 'đường receipts',
    verifierInsns: 'insns verifier',
    medianNs: 'median ns/pkt',
    iqrNs: 'IQR ns/pkt',
    perStage: 'Chi phí từng giai đoạn từ receipts',
    stageColumn: 'Giai đoạn',
    fallbackTag: 'chưa tải receipts',
    receiptsDerived:
      'Tính từ receipts_summary.json — median latency_10trial + chương trình verifier.',
    receiptsFallback:
      'Receipts chưa tải — số liệu sẽ hiện khi receipts_summary.json tải xong.',
    clearAttackNullTitle: 'chi phí kernel: null',
    clearAttackNullBody:
      'Không tồn tại đường latency receipts cho CLEAR_ATTACK. Chi phí tier1_clear_benign không bao giờ được dùng lại cho điểm cuối tấn công.',
    clearAttackPath: 'CLEAR_ATTACK (không có đường receipts)',
    waitingData:
      'Đang chờ bundle mô hình và vector 30 feature — cascade trực tiếp bắt đầu ngay khi cả hai sẵn sàng.',
    noFlows: 'Chưa tải flow mẫu nào.',
    snapshotCount: (n) => `${n} snapshot`,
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

  const result = useMemo<CascadeResult | null>(() => {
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

  /* Inactive-slot preview: computed with the single-engine evaluators and
     labelled as preview-only; it never influences the terminal verdict. */
  const preview = useMemo(() => {
    if (!bundle || !hasFeatures || !result) return null;
    if (result.tier1?.verdict !== 'ESCALATE') return null;
    if (activeSlot === 'gbdt') {
      return { kind: 'mlp' as const, mlp: evalTinyMlpInt8(bundle, features as readonly number[]) };
    }
    return {
      kind: 'gbdt' as const,
      gbdt: evalGbdtMtd(
        bundle,
        features as readonly number[],
        epochSalt >>> 0,
        selectedFlow?.flow_key_hex ?? result.flowHashU32,
      ),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    bundle,
    features,
    hasFeatures,
    result,
    activeSlot,
    epochSalt,
    selectedFlow?.flow_key_hex,
  ]);

  const overrideCount = useMemo(() => {
    if (!snapshot || !hasFeatures) return 0;
    return (features as readonly number[]).reduce(
      (count, value, i) => count + (value !== snapshot.features[i] ? 1 : 0),
      0,
    );
  }, [snapshot, features, hasFeatures]);

  const tau05 = bundle?.thresholds.tau_05 ?? FALLBACK_TAU_05;
  const tauGbdt = bundle?.thresholds.tau_2_gbdt ?? 558;
  const tauMlp = bundle?.thresholds.tau_2_mlp ?? 599;

  const tier05Cost = stageCost(receipts, 'tier05', 'xdp_og_v2_t05');
  const tier1Cost = stageCost(receipts, 'tier1_clear_benign', 'xdp_og_v2_tier1');
  const gbdtCost = stageCost(receipts, 'tier1_to_t2_gbdt_mtd', 'xdp_og_v2_gbdt');
  const mlpCost = stageCost(receipts, 'tier1_to_t2_tinymlp', 'xdp_og_v2_mlp');
  const tcCost = stageCost(receipts, 'tc_egress', 'tc_og_v2_egress');

  const terminal = result?.terminalStage ?? null;
  const tier05Danger = result?.tier05.verdict === 'DROP';
  const reachedTier1 = result?.tier1 !== undefined;
  const escalated = result?.tier1?.verdict === 'ESCALATE';
  const gbdtActive = terminal === 'tier2_gbdt';
  const mlpActive = terminal === 'tier2_mlp';
  const gbdtDanger = gbdtActive && result?.verdict === 'XDP_DROP';
  const mlpDanger = mlpActive && result?.verdict === 'XDP_DROP';
  const clearAttack =
    terminal === 'tier1' && result?.tier1?.leafClass === 2;
  const egressActive = result?.verdict === 'XDP_PASS';
  const kernel = result?.kernelReferenceCost ?? null;

  const clearAttackTier1Cost: StageCost = {
    ...tier1Cost,
    ns: null,
    insns: null,
    fromReceipts: false,
  };
  const perStageRows: { label: string; path: string; cost: StageCost; isTerminal: boolean }[] = [
    { label: shared.tiers.tier05, path: 'tier05', cost: tier05Cost, isTerminal: terminal === 'tier05' },
    {
      label: shared.tiers.tier1,
      path: clearAttack ? t.clearAttackPath : 'tier1_clear_benign',
      cost: clearAttack ? clearAttackTier1Cost : tier1Cost,
      isTerminal: terminal === 'tier1' && !clearAttack,
    },
    { label: t.slot2, path: 'tier1_to_t2_gbdt_mtd', cost: gbdtCost, isTerminal: gbdtActive },
    { label: t.slot3, path: 'tier1_to_t2_tinymlp', cost: mlpCost, isTerminal: mlpActive },
    { label: t.egress, path: 'tc_egress', cost: tcCost, isTerminal: false },
  ];

  const arrow = (
    <span className="self-center text-slate-600" aria-hidden="true">
      <ArrowRight className="size-5 rotate-90 lg:rotate-0" />
    </span>
  );

  return (
    <section
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <Activity className="size-5 text-emerald-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
        </div>
        {result ? (
          <span
            className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 font-mono text-sm font-semibold ${verdictBadgeClass(result.verdict)}`}
          >
            {result.verdict}
            <span className="text-[11px] font-normal text-slate-400">
              → {result.terminalStage}
            </span>
          </span>
        ) : null}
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

      {!result ? (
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
                  <dt>{t.epochSaltLabel}</dt>
                  <dd className="tabular-nums">{hex32(result.epochSalt)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>{t.flowHashLabel}</dt>
                  <dd className="tabular-nums">{hex32(result.flowHashU32)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>{t.activeSlotLabel}</dt>
                  <dd>{result.activeSlot}</dd>
                </div>
              </dl>
            </div>

            {arrow}

            {/* Tier-0.5 */}
            <div
              className={
                stageClasses(true, tier05Danger, false) + ' lg:w-56 lg:shrink-0'
              }
            >
              <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Zap className="size-4 text-amber-400" aria-hidden="true" />
                {shared.tiers.tier05}
                {terminal === 'tier05' ? (
                  <span className="rounded-full border border-violet-500/50 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                    {t.terminalBadge}
                  </span>
                ) : null}
              </h4>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                {t.tier05Hint} · τ = {formatInt(tau05)} · {formatCostNs(tier05Cost.ns)}
              </p>
              <dl className="mt-3 space-y-1.5 font-mono text-xs">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.score}</dt>
                  <dd className="text-base font-semibold text-slate-50 tabular-nums">
                    {formatInt(result.tier05.score)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.threshold}</dt>
                  <dd className="tabular-nums text-slate-200">{formatInt(tau05)}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.verdict}</dt>
                  <dd>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(result.tier05.verdict)}`}
                    >
                      {result.tier05.verdict}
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
              <p className="mt-2 font-mono text-[10px] text-slate-400">
                score &gt; τ ({formatInt(tau05)}) ⇒ DROP
              </p>
            </div>

            {arrow}

            {/* Tier-1 router */}
            <div
              className={
                stageClasses(
                  reachedTier1,
                  result.tier1?.verdict === 'DROP',
                  !reachedTier1,
                ) + ' lg:w-60 lg:shrink-0'
              }
            >
              <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldCheck className="size-4 text-violet-400" aria-hidden="true" />
                {shared.tiers.tier1}
                {terminal === 'tier1' ? (
                  <span className="rounded-full border border-violet-500/50 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                    {t.terminalBadge}
                  </span>
                ) : null}
              </h4>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                {t.tier1Hint}
                {!clearAttack ? ` · ${formatCostNs(tier1Cost.ns)}` : ''}
              </p>
              {reachedTier1 && result.tier1 ? (
                <dl className="mt-3 space-y-1.5 font-mono text-xs">
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.leafClass}</dt>
                    <dd>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(result.tier1.verdict)}`}
                      >
                        {result.tier1.leafClassName}
                      </span>
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.leafIndex} / {t.score}</dt>
                    <dd className="tabular-nums text-slate-200">
                      #{result.tier1.leafIndex} · {formatInt(result.tier1.score)}
                    </dd>
                  </div>
                  <div className="flex items-baseline justify-between gap-2">
                    <dt className="text-slate-400">{t.verdict}</dt>
                    <dd className="font-semibold text-slate-100">{result.tier1.verdict}</dd>
                  </div>
                  {clearAttack ? (
                    <p className="rounded border border-red-500/40 bg-red-500/10 px-2 py-1.5 text-[11px] leading-4 text-red-200">
                      {t.clearAttackNullTitle} — {t.clearAttackNullBody}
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
                  gbdtActive || (activeSlot === 'gbdt' && escalated && !result.gbdtMtd),
                  gbdtDanger,
                  !escalated,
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
                  {t.slot2Hint} · {formatCostNs(gbdtCost.ns)}
                </p>
                {result.gbdtMtd ? (
                  <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">
                        {t.score} / {t.threshold}
                      </dt>
                      <dd className="tabular-nums text-slate-200">
                        <span className="text-base font-semibold text-slate-50">
                          {formatInt(result.gbdtMtd.score)}
                        </span>{' '}
                        / {formatInt(tauGbdt)}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.verdict}</dt>
                      <dd>
                        <span
                          className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(result.gbdtMtd.verdict)}`}
                        >
                          {result.gbdtMtd.verdict}
                        </span>
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.primaryExpert}</dt>
                      <dd className="tabular-nums text-slate-200">
                        E{result.gbdtMtd.primaryExpert} · {hex32(result.gbdtMtd.flowHashU32)}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.expertScores}</dt>
                      <dd className="tabular-nums text-slate-200">
                        {result.gbdtMtd.expertScores.map((s, i) => (
                          <span key={i} className={i === result.gbdtMtd?.primaryExpert ? 'font-semibold text-emerald-300' : undefined}>
                            E{i}:{formatInt(s)}{' '}
                          </span>
                        ))}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.weightedNumerator}</dt>
                      <dd className="tabular-nums text-slate-200">
                        {formatInt(result.gbdtMtd.weightedNumerator)}
                      </dd>
                    </div>
                    <p className="text-[10px] text-slate-400">
                      {t.divisorNote} (÷ {bundle?.gbdt_mtd.divisor ?? 50})
                    </p>
                  </dl>
                ) : preview?.kind === 'gbdt' ? (
                  <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">
                        {t.score} / {t.threshold}
                      </dt>
                      <dd className="tabular-nums text-slate-400">
                        {formatInt(preview.gbdt.score)} / {formatInt(tauGbdt)}
                      </dd>
                    </div>
                    <p className="text-[11px] text-slate-400 italic">{t.previewOnly}</p>
                  </dl>
                ) : (
                  <p className="mt-2 font-mono text-xs text-slate-400">
                    {escalated ? t.notSelected : t.notReached}
                  </p>
                )}
              </div>

              {/* Slot 3 — TinyMLP-int8 */}
              <div
                className={stageClasses(
                  mlpActive || (activeSlot === 'mlp' && escalated && !result.tinyMlp),
                  mlpDanger,
                  !escalated,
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
                  {t.slot3Hint} · {formatCostNs(mlpCost.ns)}
                </p>
                {result.tinyMlp ? (
                  <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">
                        {t.score} / {t.threshold}
                      </dt>
                      <dd className="tabular-nums text-slate-200">
                        <span className="text-base font-semibold text-slate-50">
                          {formatInt(result.tinyMlp.score)}
                        </span>{' '}
                        / {formatInt(tauMlp)}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.verdict}</dt>
                      <dd>
                        <span
                          className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(result.tinyMlp.verdict)}`}
                        >
                          {result.tinyMlp.verdict}
                        </span>
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-2">
                      <dt className="text-slate-400">{t.hiddenShapes}</dt>
                      <dd className="tabular-nums text-slate-200">
                        [{result.tinyMlp.hiddenActivations[0]?.length ?? 0},{' '}
                        {result.tinyMlp.hiddenActivations[1]?.length ?? 0}]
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
                        {formatInt(preview.mlp.score)} / {formatInt(tauMlp)}
                      </dd>
                    </div>
                    <p className="text-[11px] text-slate-400 italic">{t.previewOnly}</p>
                  </dl>
                ) : (
                  <p className="mt-2 font-mono text-xs text-slate-400">
                    {escalated ? t.notSelected : t.notReached}
                  </p>
                )}
              </div>
            </div>

            {arrow}

            {/* clsact TC egress */}
            <div
              className={
                stageClasses(egressActive, false, !egressActive) + ' lg:w-56 lg:shrink-0'
              }
            >
              <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldAlert className="size-4 text-amber-400" aria-hidden="true" />
                {t.egress}
              </h4>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                {t.egressHint} · {formatCostNs(tcCost.ns)}
              </p>
              <dl className="mt-3 space-y-1.5 font-mono text-xs">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">
                    f28 {bundle?.features[28]?.name ?? 'flow_cum_client_bytes'}
                  </dt>
                  <dd className="tabular-nums text-slate-100">
                    {formatInt(features?.[28] ?? 0)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">
                    f29 {bundle?.features[29]?.name ?? 'flow_cum_up_down_x100'}
                  </dt>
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
              <p className="mt-2 font-mono text-[10px] text-slate-400">
                {tcCost.program}
                {egressActive ? '' : ` — ${t.notReached}`}
              </p>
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
                  <dd className="font-semibold text-slate-100">{result.terminalStage}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.verdict}</dt>
                  <dd>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-semibold ${verdictBadgeClass(result.verdict)}`}
                    >
                      {result.verdict}
                    </span>
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.activeSlotLabel}</dt>
                  <dd className="text-slate-200">{result.activeSlot}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.epochSaltLabel}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {hex32(result.epochSalt)} ({formatInt(result.epochSalt)})
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.flowHashLabel}</dt>
                  <dd className="tabular-nums text-slate-200">{hex32(result.flowHashU32)}</dd>
                </div>
              </dl>
              <p className="mt-3 font-mono text-[11px] leading-4 text-slate-400">
                Tier-0.5: {formatInt(result.tier05.score)} vs τ {formatInt(tau05)}{' '}
                ({result.tier05.verdict})
                {result.tier1
                  ? ` · Tier-1: ${result.tier1.leafClassName} (${result.tier1.verdict})`
                  : ''}
                {result.gbdtMtd
                  ? ` · GBDT-MTD: ${formatInt(result.gbdtMtd.score)} vs τ ${formatInt(tauGbdt)} (${result.gbdtMtd.verdict})`
                  : ''}
                {result.tinyMlp
                  ? ` · TinyMLP: ${formatInt(result.tinyMlp.score)} vs τ ${formatInt(tauMlp)} (${result.tinyMlp.verdict})`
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
                  — ns/pkt ({t.receiptsFallback})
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
            <table className="w-full min-w-[640px] text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-[#1F2937] text-slate-400">
                  <th className="px-3 py-2 font-medium">{t.stageColumn}</th>
                  <th className="px-3 py-2 font-medium">{t.kernelPath}</th>
                  <th className="px-3 py-2 font-medium">{t.medianNs}</th>
                  <th className="px-3 py-2 font-medium">{t.verifierInsns}</th>
                </tr>
              </thead>
              <tbody>
                {perStageRows.map((row) => (
                  <tr
                    key={row.path}
                    className={`border-b border-[#1F2937]/60 last:border-0 ${
                      row.isTerminal ? 'bg-violet-500/10 text-violet-100' : 'text-slate-300'
                    }`}
                  >
                    <td className="px-3 py-2">{row.label}</td>
                    <td className="px-3 py-2 text-slate-400">{row.path}</td>
                    <td className="px-3 py-2 tabular-nums">
                      {formatCostNs(row.cost.ns)}
                      {!row.cost.fromReceipts ? (
                        <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                      ) : null}
                    </td>
                    <td className="px-3 py-2 tabular-nums">
                      {row.cost.program}
                      {row.cost.insns !== null ? ` · ${formatInt(row.cost.insns)}` : ''}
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
