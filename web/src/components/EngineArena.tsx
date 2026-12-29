import { useMemo } from 'react';
import { Cpu, Gauge, ShieldCheck, Timer, Zap } from 'lucide-react';
import { evalGbdtMtd, evalTinyMlpInt8 } from '../engine/ogEval';
import { buildKernelReplayForFlow } from '../engine/kernelReplay';
import type {
  ActiveSlot,
  EvaluationMode,
  FlowKeyInput,
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlowsBundle,
} from '../engine/ogTypes';
import { getCopy } from '../i18n/copy';
import type { Locale } from '../i18n/copy';

/**
 * Engine arena (controlled, bilingual EN/VI): GBDT-MTD vs TinyMLP-INT8.
 *
 * The parent owns the Tier-2 slot (`activeSlot`); the swap buttons only
 * request a change via `onActiveSlotChange` — mirroring the live red-team
 * r6 engine swap, which switched slots with 0 program reloads. Both engines
 * are evaluated live on the same effective f0–f29 `features`
 * (`evalGbdtMtd` at the current epoch salt / flow key, `evalTinyMlpInt8`
 * salt-independent) and compared against their shipped thresholds,
 * verifier instruction counts and latency receipts. Verifier, latency and
 * EoT values render as — until receipts_summary.json loads (no hardcoded
 * fallback).
 *
 * Kernel Telemetry theme: canvas #0B0F19 · panels #111827 · borders #1F2937.
 */

export interface EngineArenaProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  receipts: ReceiptsSummary | null;
  /** Effective f0–f29 vector (snapshot base + any user overrides). */
  features: readonly number[] | null;
  flowKey: FlowKeyInput | null;
  epochSalt: number;
  activeSlot: ActiveSlot;
  onActiveSlotChange: (slot: ActiveSlot) => void;
  evalMode?: EvaluationMode;
  sampleFlows?: SampleFlowsBundle | null;
  selectedFlowId?: string | null;
  snapshotIndex?: number;
  creationSalt?: number;
}

interface ArenaCopy {
  title: string;
  subtitle: string;
  swapHint: string;
  gbdtName: string;
  gbdtHint: string;
  mlpName: string;
  mlpHint: string;
  activeBadge: string;
  zeroReloadLabel: string;
  swapsLabel: string;
  score: string;
  threshold: string;
  margin: string;
  verdict: string;
  agree: string;
  disagree: string;
  agreement: string;
  insnsTitle: string;
  insnsHint: string;
  latencyTitle: string;
  latencyHint: string;
  medianNs: string;
  iqrNs: string;
  eotTitle: string;
  eotHint: string;
  eotColModel: string;
  eotColDetAdv: string;
  eotColDetClean: string;
  eotColFprAdv: string;
  eotColFprClean: string;
  eotColAucAdv: string;
  eotColAucClean: string;
  eotColThr: string;
  saltLabel: string;
  primaryExpert: string;
  weightedNumerator: string;
  hiddenShapes: string;
  fallbackTag: string;
  receiptsDerived: string;
  receiptsFallback: string;
  waitingData: string;
  headToHeadLabel: string;
  reloadsUnit: string;
  offlineReferenceBadge: string;
  offlineReferenceScoreNote: string;
}

const COPY: Record<Locale, ArenaCopy> = {
  en: {
    title: 'Engine arena — GBDT-MTD vs TinyMLP INT8',
    subtitle:
      'Tier-2 engines on the same features; the active slot executes only when Tier-1 escalates — the live kernel path badges unreached models as offline reference only.',
    swapHint: 'Zero-reload swap — the BPF programs stay loaded; only the active-slot word changes.',
    gbdtName: 'GBDT-MTD',
    gbdtHint: '3 experts × 6 trees · weights 24:13:13 ÷ 50 · salt-rotated primary',
    mlpName: 'TinyMLP INT8',
    mlpHint: 'quantized dense MLP · ilog2-Q4 front-end · salt-independent',
    activeBadge: 'ACTIVE',
    zeroReloadLabel: 'Program reloads — engine swap',
    swapsLabel: 'engine swaps (r6)',
    score: 'score',
    threshold: 'threshold τ',
    margin: 'margin score − τ',
    verdict: 'verdict',
    agree: 'engines agree',
    disagree: 'engines disagree',
    agreement: 'agreement',
    insnsTitle: 'Verifier instructions',
    insnsHint: 'xdp_og_v2_gbdt vs xdp_og_v2_mlp — verified instruction counts from receipts_summary.json.',
    latencyTitle: 'Latency receipts — Tier-1 → Tier-2',
    latencyHint:
      'BPF_PROG_TEST_RUN medians over 10 trials (--bench-repeat 100000), read from receipts_summary.json.',
    medianNs: 'median ns/pkt',
    iqrNs: 'IQR ns/pkt',
    eotTitle: 'EoT B4 — salt-known attacker (receipt stats)',
    eotHint:
      'Expectation-over-transformation B4 salt-known attacker: all rates and calibrated thresholds below are read from receipts_summary.json eot_salt_aware.B4.',
    eotColModel: 'model (salt-known)',
    eotColDetAdv: 'det adv',
    eotColDetClean: 'det clean',
    eotColFprAdv: 'FPR adv',
    eotColFprClean: 'FPR clean',
    eotColAucAdv: 'AUC adv',
    eotColAucClean: 'AUC clean',
    eotColThr: 'τ cal 1.5%',
    saltLabel: 'epoch salt',
    primaryExpert: 'primary expert',
    weightedNumerator: 'weighted numerator',
    hiddenShapes: 'hidden activations',
    fallbackTag: 'receipts not loaded',
    receiptsDerived:
      'Derived from receipts_summary.json — verifier programs, latency_10trial medians/IQR and live_redteam r6.',
    receiptsFallback:
      'Receipts not loaded — metrics appear when receipts_summary.json loads.',
    waitingData:
      'Waiting for the model bundle and a 30-feature vector — both live engines start as soon as both are available.',
    headToHeadLabel: 'Live head-to-head — GBDT-MTD vs TinyMLP votes',
    reloadsUnit: 'reloads',
    offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
    offlineReferenceScoreNote:
      'Offline reference score only — this model was not executed on the current packet in the live kernel path.',
  },
  vi: {
    title: 'Đấu trường engine — GBDT-MTD vs TinyMLP INT8',
    subtitle:
      'Các engine Tier-2 trên cùng một features; slot hoạt động chỉ chạy khi Tier-1 chuyển tiếp — đường kernel trực tiếp gắn nhãn offline reference cho mô hình không được chạm tới.',
    swapHint: 'Swap không reload — chương trình BPF giữ nguyên; chỉ từ khoá slot hoạt động thay đổi.',
    gbdtName: 'GBDT-MTD',
    gbdtHint: '3 experts × 6 trees · trọng số 24:13:13 ÷ 50 · primary xoay theo salt',
    mlpName: 'TinyMLP INT8',
    mlpHint: 'MLP dense đã lượng tử hoá · front-end ilog2-Q4 · không phụ thuộc salt',
    activeBadge: 'ĐANG CHẠY',
    zeroReloadLabel: 'Reload chương trình — đổi engine',
    swapsLabel: 'lượt đổi engine (r6)',
    score: 'điểm',
    threshold: 'ngưỡng τ',
    margin: 'margin score − τ',
    verdict: 'phán quyết',
    agree: 'hai engine đồng ý',
    disagree: 'hai engine bất đồng',
    agreement: 'đồng thuận',
    insnsTitle: 'Chỉ thị verifier',
    insnsHint: 'xdp_og_v2_gbdt so với xdp_og_v2_mlp — số chỉ thị verifier đọc từ receipts_summary.json.',
    latencyTitle: 'Latency từ receipts — Tier-1 → Tier-2',
    latencyHint:
      'Median BPF_PROG_TEST_RUN trên 10 trials (--bench-repeat 100000), đọc từ receipts_summary.json.',
    medianNs: 'median ns/pkt',
    iqrNs: 'IQR ns/pkt',
    eotTitle: 'EoT B4 — attacker biết salt (thống kê receipts)',
    eotHint:
      'Expectation-over-transformation B4 attacker biết salt: mọi tỷ lệ và ngưỡng hiệu chỉnh bên dưới đọc từ receipts_summary.json eot_salt_aware.B4.',
    eotColModel: 'model (biết salt)',
    eotColDetAdv: 'det adv',
    eotColDetClean: 'det clean',
    eotColFprAdv: 'FPR adv',
    eotColFprClean: 'FPR clean',
    eotColAucAdv: 'AUC adv',
    eotColAucClean: 'AUC clean',
    eotColThr: 'τ cal 1,5%',
    saltLabel: 'epoch salt',
    primaryExpert: 'expert chính',
    weightedNumerator: 'tử số có trọng số',
    hiddenShapes: 'activations ẩn',
    fallbackTag: 'chưa tải receipts',
    receiptsDerived:
      'Tính từ receipts_summary.json — chương trình verifier, median/IQR latency_10trial và live_redteam r6.',
    receiptsFallback:
      'Receipts chưa tải — số liệu sẽ hiện khi receipts_summary.json tải xong.',
    waitingData:
      'Đang chờ bundle mô hình và vector 30 feature — cả hai engine trực tiếp bắt đầu ngay khi cả hai sẵn sàng.',
    headToHeadLabel: 'Đối đầu trực tiếp — phiếu GBDT-MTD vs TinyMLP',
    reloadsUnit: 'lần reload',
    offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
    offlineReferenceScoreNote:
      'Chỉ là điểm tham chiếu offline — mô hình này không được chạy trên gói hiện tại trong đường kernel trực tiếp.',
  },
};

function formatInt(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}

function formatSigned(value: number): string {
  const n = Math.trunc(value);
  return n > 0 ? `+${formatInt(n)}` : formatInt(n);
}

function formatNs(value: number): string {
  return value.toLocaleString('en-US', {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  });
}

function formatRate(value: number): string {
  return value.toFixed(4);
}

function hex32(value: number): string {
  return `0x${(value >>> 0).toString(16).padStart(8, '0')}`;
}

/** A null/empty flow key has no valid flow hash — GBDT-MTD stays null. */
function hasFlowKey(flowKey: FlowKeyInput | null): flowKey is FlowKeyInput {
  if (flowKey === null) return false;
  if (typeof flowKey === 'string') return flowKey.trim().length > 0;
  if (flowKey instanceof Uint8Array) return flowKey.length > 0;
  if (Array.isArray(flowKey)) return flowKey.length > 0;
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function numField(record: Record<string, unknown>, key: string): number | null {
  const value = record[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

interface LatencyRow {
  median: number | null;
  iqr: number | null;
  p25: number | null;
  p75: number | null;
  n: number | null;
  fromReceipts: boolean;
}

function latencyRow(receipts: ReceiptsSummary | null, path: string): LatencyRow {
  const stats = receipts?.latency_10trial?.stats?.[path];
  if (isRecord(stats)) {
    const median = numField(stats, 'median');
    const iqr = numField(stats, 'iqr');
    if (median !== null && iqr !== null) {
      return {
        median,
        iqr,
        p25: numField(stats, 'p25'),
        p75: numField(stats, 'p75'),
        n: numField(stats, 'n'),
        fromReceipts: true,
      };
    }
  }
  return { median: null, iqr: null, p25: null, p75: null, n: null, fromReceipts: false };
}

function verifierInsns(
  receipts: ReceiptsSummary | null,
  program: string,
): { insns: number | null; fromReceipts: boolean } {
  const found = receipts?.verifier?.programs?.find((p) => p.name === program);
  return found
    ? { insns: found.verified_insns, fromReceipts: true }
    : { insns: null, fromReceipts: false };
}

interface EotStats {
  detAdv: number;
  detClean: number;
  fprAdv: number;
  fprClean: number;
  aucAdv: number;
  aucClean: number;
  thr: number;
}

function eotStatsOf(holder: unknown): EotStats | null {
  if (!isRecord(holder)) return null;
  const detAdv = numField(holder, 'det_rate_adv_at_thr');
  const detClean = numField(holder, 'det_rate_clean_at_thr');
  const fprAdv = numField(holder, 'fpr_adv_at_thr');
  const fprClean = numField(holder, 'fpr_clean_at_thr');
  const aucAdv = numField(holder, 'roc_auc_adv');
  const aucClean = numField(holder, 'roc_auc_clean');
  const thr = numField(holder, 'threshold_cal_1p5');
  if (
    detAdv === null ||
    detClean === null ||
    fprAdv === null ||
    fprClean === null ||
    aucAdv === null ||
    aucClean === null ||
    thr === null
  ) {
    return null;
  }
  return { detAdv, detClean, fprAdv, fprClean, aucAdv, aucClean, thr };
}

function verdictBadgeClass(verdict: string): string {
  return verdict === 'DROP'
    ? 'border-red-500/50 bg-red-500/15 text-red-300'
    : 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300';
}

export function EngineArena({
  lang,
  bundle,
  receipts,
  features,
  flowKey,
  epochSalt,
  activeSlot,
  onActiveSlotChange,
  evalMode = 'kernel_live',
  sampleFlows = null,
  selectedFlowId = null,
  snapshotIndex = 0,
  creationSalt = 0,
}: EngineArenaProps) {
  const t = COPY[lang] ?? COPY.en;
  const shared = getCopy(lang);
  const saltNow = epochSalt >>> 0;
  const live = evalMode === 'kernel_live';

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
          receipts: null,
        },
      )?.step ?? null
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, bundle, hasFeatures, selectedFlow, snapshotIndex, features, creationSalt, saltNow, activeSlot]);

  /* Engine errors propagate to the App ErrorBoundary instead of being
     swallowed into a silent null score. */
  const gbdt = useMemo(() => {
    if (live && kernelStep) {
      return kernelStep.gbdtMtd ?? kernelStep.reference.gbdtMtd.result;
    }
    if (!bundle || !hasFeatures || !hasFlowKey(flowKey)) return null;
    return evalGbdtMtd(
      bundle,
      features as readonly number[],
      live ? creationSalt >>> 0 : saltNow,
      flowKey,
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, kernelStep, bundle, hasFeatures, features, saltNow, creationSalt, flowKey]);

  const mlp = useMemo(() => {
    if (live && kernelStep) {
      return kernelStep.tinyMlp ?? kernelStep.reference.tinyMlp.result;
    }
    if (!bundle || !hasFeatures) return null;
    return evalTinyMlpInt8(bundle, features as readonly number[]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, kernelStep, bundle, hasFeatures, features]);

  const gbdtReached = live ? Boolean(kernelStep?.reached.tier2_gbdt) : true;
  const mlpReached = live ? Boolean(kernelStep?.reached.tier2_mlp) : true;

  const tauGbdt: number | null =
    typeof bundle?.thresholds.tau_2_gbdt === 'number' &&
    Number.isFinite(bundle.thresholds.tau_2_gbdt)
      ? bundle.thresholds.tau_2_gbdt
      : null;
  const tauMlp: number | null =
    typeof bundle?.thresholds.tau_2_mlp === 'number' &&
    Number.isFinite(bundle.thresholds.tau_2_mlp)
      ? bundle.thresholds.tau_2_mlp
      : null;

  const agreement =
    gbdt && mlp && (!live || (gbdtReached && mlpReached))
      ? gbdt.verdict === mlp.verdict
        ? 'agree'
        : 'disagree'
      : null;

  const gbdtInsns = verifierInsns(receipts, 'xdp_og_v2_gbdt');
  const mlpInsns = verifierInsns(receipts, 'xdp_og_v2_mlp');
  const insnsRatio =
    gbdtInsns.insns !== null && mlpInsns.insns !== null && gbdtInsns.insns > 0
      ? mlpInsns.insns / gbdtInsns.insns
      : null;

  const gbdtLatency = latencyRow(receipts, 'tier1_to_t2_gbdt_mtd');
  const mlpLatency = latencyRow(receipts, 'tier1_to_t2_tinymlp');
  const latencyRatio =
    gbdtLatency.median !== null &&
    mlpLatency.median !== null &&
    gbdtLatency.median > 0
      ? mlpLatency.median / gbdtLatency.median
      : null;
  const latencyMax = Math.max(gbdtLatency.median ?? 0, mlpLatency.median ?? 0, 1);
  const insnsMax = Math.max(gbdtInsns.insns ?? 0, mlpInsns.insns ?? 0, 1);

  /* r6 reloads / swap count straight from the live red-team receipt. */
  const r6 = isRecord(receipts?.['live_redteam'])
    ? (receipts?.['live_redteam'] as Record<string, unknown>)['r6']
    : null;
  const r6Record = isRecord(r6) ? r6 : null;
  const r6Reloads = r6Record ? numField(r6Record, 'reloads') : null;
  const r6Swaps = r6Record ? numField(r6Record, 'engine_swaps') : null;

  /* EoT B4 salt-known / salt-unaware stats read from receipts_summary.json. */
  const eot = receipts?.['eot_salt_aware'];
  const eotRecord = isRecord(eot) ? eot : null;
  const b4 = eotRecord && isRecord(eotRecord['B4']) ? eotRecord['B4'] : null;
  const b4Models = b4 && isRecord(b4['models']) ? b4['models'] : null;
  const b4GbdtModel =
    b4Models && isRecord(b4Models['og_v2_gbdt_mtd']) ? b4Models['og_v2_gbdt_mtd'] : null;
  const eotFromReceipts = b4Models !== null;
  const eotGbdtKnown = eotStatsOf(b4GbdtModel ? b4GbdtModel['salt_known'] : null);
  const eotGbdtUnaware = eotStatsOf(b4GbdtModel ? b4GbdtModel['salt_unaware'] : null);
  const eotMlp = eotStatsOf(
    b4Models && isRecord(b4Models['tiny_mlp_int8']) ? b4Models['tiny_mlp_int8'] : null,
  );

  const marginMax = Math.max(
    gbdt && tauGbdt !== null ? Math.abs(gbdt.score - tauGbdt) : 0,
    mlp && tauMlp !== null ? Math.abs(mlp.score - tauMlp) : 0,
    1,
  );

  const engineCard = (
    slot: ActiveSlot,
    name: string,
    hint: string,
    score: number | null,
    tau: number | null,
    verdict: string | null,
    accent: 'emerald' | 'violet',
    reached: boolean,
  ) => {
    const isActive = activeSlot === slot;
    const margin = score !== null && tau !== null ? score - tau : null;
    const showLiveVerdict = !live || reached;
    const displayVerdict = showLiveVerdict ? verdict : null;
    const border = isActive
      ? accent === 'emerald'
        ? 'border-emerald-500/60 bg-emerald-500/10 ring-1 ring-emerald-500/40'
        : 'border-violet-500/60 bg-violet-500/10 ring-1 ring-violet-500/40'
      : 'border-[#1F2937] bg-[#0B0F19] hover:border-slate-500/60';
    const text = accent === 'emerald' ? 'text-emerald-400' : 'text-violet-400';
    return (
      <button
        type="button"
        tabIndex={0}
        aria-pressed={isActive}
        data-offline-reference={!showLiveVerdict ? 'true' : 'false'}
        onClick={() => onActiveSlotChange(slot)}
        className={`w-full rounded-lg border p-4 text-left transition-colors ${border}`}
      >
        <span className="flex flex-wrap items-center gap-2">
          <Cpu className={`size-4 ${text}`} aria-hidden="true" />
          <span className="text-sm font-semibold text-slate-100">{name}</span>
          {isActive ? (
            <span
              className={`rounded-full border px-1.5 py-0.5 font-mono text-[10px] ${
                accent === 'emerald'
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                  : 'border-violet-500/50 bg-violet-500/15 text-violet-300'
              }`}
            >
              {t.activeBadge}
            </span>
          ) : null}
          {displayVerdict ? (
            <span
              className={`ml-auto rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${verdictBadgeClass(displayVerdict)}`}
            >
              {displayVerdict}
            </span>
          ) : null}
        </span>
        <span className="mt-0.5 block font-mono text-[11px] text-slate-400">{hint}</span>
        {!showLiveVerdict ? (
          <span className="mt-2 block rounded border border-amber-500/50 bg-amber-500/10 px-2 py-1.5 font-mono text-[10px] leading-4 font-semibold text-amber-200">
            {t.offlineReferenceBadge}
          </span>
        ) : null}
        {score !== null ? (
          <>
            <span className="mt-3 flex flex-wrap items-baseline gap-x-2 font-mono">
              <span className="text-2xl font-semibold text-slate-50 tabular-nums">
                {formatInt(score)}
              </span>
              <span className="text-xs text-slate-400 tabular-nums">
                {t.threshold} {tau !== null ? formatInt(tau) : '—'}
              </span>
            </span>
            {margin !== null && showLiveVerdict ? (
              <>
                <span className="mt-2 block" aria-hidden="true">
                  <span className="block h-2 overflow-hidden rounded bg-[#111827]">
                    <span
                      className={`block h-full rounded transition-[width] duration-300 ${
                        margin > 0 ? 'bg-red-400' : 'bg-emerald-400'
                      }`}
                      style={{
                        width: `${Math.min(100, (Math.abs(margin) / marginMax) * 100).toFixed(1)}%`,
                      }}
                    />
                  </span>
                </span>
                <span className="mt-1.5 flex flex-wrap items-baseline justify-between gap-2 font-mono text-[11px]">
                  <span className="text-slate-400">{t.margin}</span>
                  <span
                    className={`tabular-nums ${margin > 0 ? 'text-red-300' : 'text-emerald-300'}`}
                  >
                    {formatSigned(margin)} ({score} {'>'} {tau} ⇒ {verdict})
                  </span>
                </span>
              </>
            ) : (
              <span className="mt-1.5 block font-mono text-[10px] leading-4 text-amber-200/90">
                {t.offlineReferenceScoreNote}
              </span>
            )}
          </>
        ) : (
          <span className="mt-3 block font-mono text-xs text-slate-400">{t.waitingData}</span>
        )}
      </button>
    );
  };

  const eotRows: { label: string; stats: EotStats | null; known: boolean }[] = [
    { label: 'og_v2_gbdt_mtd · salt_known', stats: eotGbdtKnown, known: true },
    { label: 'tiny_mlp_int8 · salt_known', stats: eotMlp, known: true },
    { label: 'og_v2_gbdt_mtd · salt_unaware', stats: eotGbdtUnaware, known: false },
  ];

  return (
    <section
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <Zap className="size-5 text-violet-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
          <p className="mt-1 font-mono text-[11px] text-slate-400">
            {t.saltLabel} {hex32(saltNow)} ({formatInt(saltNow)})
          </p>
        </div>
        <div className="flex flex-wrap items-stretch gap-2">
          <div
            title={t.swapHint}
            tabIndex={0}
            className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-right"
          >
            <p className="font-mono text-[10px] tracking-[0.16em] text-amber-200/80 uppercase">
              {t.zeroReloadLabel}
            </p>
            <p className="font-mono text-2xl leading-7 font-semibold text-amber-300 tabular-nums">
              {r6Reloads !== null ? r6Reloads : '—'}
              <span className="ml-1.5 text-xs font-normal text-amber-200/70">{t.reloadsUnit}</span>
            </p>
            <p className="font-mono text-[10px] leading-4 text-slate-400">
              {r6Swaps !== null
                ? `${t.swapsLabel}: ${formatInt(r6Swaps)}`
                : t.receiptsFallback}
            </p>
          </div>
          {agreement ? (
            <div
              className={`rounded-lg border px-3.5 py-2 text-right ${
                agreement === 'agree'
                  ? 'border-emerald-500/40 bg-emerald-500/10'
                  : 'border-red-500/50 bg-red-500/10'
              }`}
            >
              <p className="font-mono text-[10px] tracking-[0.16em] text-slate-400 uppercase">
                {t.agreement}
              </p>
              <p
                className={`mt-1 inline-flex items-center gap-1.5 font-mono text-xs font-semibold ${
                  agreement === 'agree' ? 'text-emerald-300' : 'text-red-300'
                }`}
              >
                <ShieldCheck className="size-3.5" aria-hidden="true" />
                {agreement === 'agree' ? t.agree : t.disagree}
              </p>
              <p className="mt-0.5 font-mono text-[10px] text-slate-400">
                GBDT {gbdt?.verdict ?? '—'} · MLP {mlp?.verdict ?? '—'}
              </p>
            </div>
          ) : null}
        </div>
      </div>

      <p className="mt-3 font-mono text-[11px] leading-4 text-slate-400">{t.swapHint}</p>

      {/* Live head-to-head (or offline reference when a model was not reached) */}
      {live && !(gbdtReached && mlpReached) ? (
        <p className="mt-3 font-mono text-[11px] text-amber-200/90">
          {t.offlineReferenceScoreNote}
        </p>
      ) : null}
      <div className="mt-3 grid gap-3 lg:grid-cols-2" role="group" aria-label={t.headToHeadLabel}>
        {engineCard(
          'gbdt',
          t.gbdtName,
          t.gbdtHint,
          gbdt?.score ?? null,
          tauGbdt,
          gbdt?.verdict ?? null,
          'emerald',
          gbdtReached,
        )}
        {engineCard(
          'mlp',
          t.mlpName,
          t.mlpHint,
          mlp?.score ?? null,
          tauMlp,
          mlp?.verdict ?? null,
          'violet',
          mlpReached,
        )}
      </div>

      {gbdt ? (
        <dl className="mt-3 grid gap-x-6 gap-y-1.5 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3.5 font-mono text-xs sm:grid-cols-2">
          <div className="flex items-baseline justify-between gap-2">
            <dt className="text-slate-400">{t.primaryExpert}</dt>
            <dd className="tabular-nums text-slate-200">
              E{gbdt.primaryExpert} · {hex32(gbdt.flowHashU32)}
            </dd>
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <dt className="text-slate-400">{t.weightedNumerator}</dt>
            <dd className="tabular-nums text-slate-200">
              {formatInt(gbdt.weightedNumerator)} ÷{' '}
              {typeof bundle?.gbdt_mtd.divisor === 'number' ? bundle.gbdt_mtd.divisor : '—'}
            </dd>
          </div>
          {mlp ? (
            <div className="flex items-baseline justify-between gap-2">
              <dt className="text-slate-400">{t.hiddenShapes}</dt>
              <dd className="tabular-nums text-slate-200">
                [{mlp.hiddenActivations[0]?.length ?? 0},{' '}
                {mlp.hiddenActivations[1]?.length ?? 0}]
              </dd>
            </div>
          ) : null}
          <div className="flex items-baseline justify-between gap-2">
            <dt className="text-slate-400">{t.verdict}</dt>
            <dd className="text-slate-200">
              {t.gbdtName}{' '}
              {live && !gbdtReached
                ? t.offlineReferenceBadge
                : gbdt.verdict}{' '}
              · {t.mlpName}{' '}
              {live && !mlpReached
                ? t.offlineReferenceBadge
                : (mlp?.verdict ?? '—')}
            </dd>
          </div>
        </dl>
      ) : null}

      {/* Verifier insns + latency receipts */}
      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
          <h3 className="flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
            <Gauge className="size-4 text-violet-400" aria-hidden="true" />
            {t.insnsTitle}
            <span className="ml-auto font-mono text-sm font-semibold text-violet-300 normal-case tabular-nums">
              {insnsRatio !== null ? `${insnsRatio.toFixed(2)}×` : '—'}
            </span>
          </h3>
          <div className="mt-3 space-y-2.5 font-mono text-xs">
            <div>
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-slate-300">xdp_og_v2_gbdt</span>
                <span className="tabular-nums text-slate-100">
                  {gbdtInsns.insns !== null ? `${formatInt(gbdtInsns.insns)} insns` : '—'}
                  {!gbdtInsns.fromReceipts ? (
                    <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                  ) : null}
                </span>
              </div>
              <span className="mt-1 block h-2 overflow-hidden rounded bg-[#111827]" aria-hidden="true">
                <span
                  className="block h-full rounded bg-emerald-400 transition-[width] duration-300"
                  style={{ width: `${(((gbdtInsns.insns ?? 0) / insnsMax) * 100).toFixed(1)}%` }}
                />
              </span>
            </div>
            <div>
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-slate-300">xdp_og_v2_mlp</span>
                <span className="tabular-nums text-slate-100">
                  {mlpInsns.insns !== null ? `${formatInt(mlpInsns.insns)} insns` : '—'}
                  {!mlpInsns.fromReceipts ? (
                    <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                  ) : null}
                </span>
              </div>
              <span className="mt-1 block h-2 overflow-hidden rounded bg-[#111827]" aria-hidden="true">
                <span
                  className="block h-full rounded bg-violet-400 transition-[width] duration-300"
                  style={{ width: `${(((mlpInsns.insns ?? 0) / insnsMax) * 100).toFixed(1)}%` }}
                />
              </span>
            </div>
          </div>
          <p className="mt-2.5 font-mono text-[11px] leading-4 text-slate-400">{t.insnsHint}</p>
        </div>

        <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
          <h3 className="flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
            <Timer className="size-4 text-amber-400" aria-hidden="true" />
            {t.latencyTitle}
            <span className="ml-auto font-mono text-sm font-semibold text-amber-300 normal-case tabular-nums">
              {latencyRatio !== null ? `${latencyRatio.toFixed(2)}×` : '—'}
            </span>
          </h3>
          <dl className="mt-3 space-y-2.5 font-mono text-xs">
            {[
              { name: t.gbdtName, row: gbdtLatency, bar: 'bg-emerald-400' },
              { name: t.mlpName, row: mlpLatency, bar: 'bg-violet-400' },
            ].map((entry) => (
              <div key={entry.name}>
                <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                  <dt className="text-slate-300">{entry.name}</dt>
                  <dd className="tabular-nums text-slate-100">
                    {entry.row.median !== null ? `${formatNs(entry.row.median)} ns` : '—'}
                    <span className="ml-1.5 text-slate-400">
                      · {t.iqrNs}{' '}
                      {entry.row.iqr !== null ? `${formatNs(entry.row.iqr)} ns` : '—'}
                    </span>
                    {entry.row.p25 !== null && entry.row.p75 !== null ? (
                      <span className="ml-1.5 text-slate-400">
                        (p25 {formatNs(entry.row.p25)} – p75 {formatNs(entry.row.p75)})
                      </span>
                    ) : null}
                    {!entry.row.fromReceipts ? (
                      <span className="ml-1 text-[10px] text-slate-400">({t.fallbackTag})</span>
                    ) : null}
                  </dd>
                </div>
                <span className="mt-1 block h-2 overflow-hidden rounded bg-[#111827]" aria-hidden="true">
                  <span
                    className={`block h-full rounded transition-[width] duration-300 ${entry.bar}`}
                    style={{
                      width: `${((((entry.row.median ?? 0) / latencyMax) * 100)).toFixed(1)}%`,
                    }}
                  />
                </span>
              </div>
            ))}
          </dl>
          <p className="mt-2.5 font-mono text-[11px] leading-4 text-slate-400">{t.latencyHint}</p>
        </div>
      </div>

      {/* EoT B4 salt-known receipt stats */}
      <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
        <h3 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
          {t.eotTitle}
          {!eotFromReceipts ? (
            <span className="ml-2 text-[10px] text-slate-400 normal-case">({t.fallbackTag})</span>
          ) : null}
        </h3>
        <p className="mt-1 font-mono text-[11px] leading-4 text-slate-400">{t.eotHint}</p>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full min-w-[720px] text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-[#1F2937] text-slate-400">
                <th className="px-2 py-1.5 font-medium">{t.eotColModel}</th>
                <th className="px-2 py-1.5 font-medium tabular-nums">{t.eotColDetAdv}</th>
                <th className="px-2 py-1.5 font-medium tabular-nums">{t.eotColDetClean}</th>
                <th className="px-2 py-1.5 font-medium tabular-nums">{t.eotColFprAdv}</th>
                <th className="px-2 py-1.5 font-medium tabular-nums">{t.eotColFprClean}</th>
                <th className="px-2 py-1.5 font-medium tabular-nums">{t.eotColAucAdv}</th>
                <th className="px-2 py-1.5 font-medium tabular-nums">{t.eotColAucClean}</th>
                <th className="px-2 py-1.5 font-medium tabular-nums">{t.eotColThr}</th>
              </tr>
            </thead>
            <tbody>
              {eotRows.map((row) => (
                <tr
                  key={row.label}
                  className={`border-b border-[#1F2937]/60 last:border-0 ${
                    row.known ? 'text-slate-200' : 'text-slate-400'
                  }`}
                >
                  <td className="px-2 py-1.5">{row.label}</td>
                  <td className="px-2 py-1.5 tabular-nums">
                    {row.stats ? formatRate(row.stats.detAdv) : '—'}
                  </td>
                  <td className="px-2 py-1.5 tabular-nums">
                    {row.stats ? formatRate(row.stats.detClean) : '—'}
                  </td>
                  <td className="px-2 py-1.5 tabular-nums">
                    {row.stats ? formatRate(row.stats.fprAdv) : '—'}
                  </td>
                  <td className="px-2 py-1.5 tabular-nums">
                    {row.stats ? formatRate(row.stats.fprClean) : '—'}
                  </td>
                  <td className="px-2 py-1.5 tabular-nums">
                    {row.stats ? formatRate(row.stats.aucAdv) : '—'}
                  </td>
                  <td className="px-2 py-1.5 tabular-nums">
                    {row.stats ? formatRate(row.stats.aucClean) : '—'}
                  </td>
                  <td className="px-2 py-1.5 tabular-nums">
                    {row.stats ? formatInt(row.stats.thr) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Exact WSL2 scope note + receipt provenance */}
      <p className="mt-4 border-l-2 border-amber-400 bg-amber-400/5 px-3 py-2 font-mono text-xs leading-5 text-amber-200">
        {shared.hero.scopeNote}
      </p>
      <p className="mt-2 font-mono text-[11px] leading-4 text-slate-400">
        {receipts ? t.receiptsDerived : t.receiptsFallback}
      </p>
    </section>
  );
}

export default EngineArena;
