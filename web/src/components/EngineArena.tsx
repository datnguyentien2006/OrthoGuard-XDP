import { useMemo, type ReactNode } from 'react';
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

/** Engine arena (EN/VI): GBDT-MTD vs TinyMLP-INT8 on the same features; receipt figures render as — until receipts load. */

export interface EngineArenaProps {
  lang: Locale; bundle: ModelsV2Bundle | null; receipts: ReceiptsSummary | null; features: readonly number[] | null;
  flowKey: FlowKeyInput | null; epochSalt: number; activeSlot: ActiveSlot; onActiveSlotChange: (slot: ActiveSlot) => void;
  evalMode?: EvaluationMode; sampleFlows?: SampleFlowsBundle | null; selectedFlowId?: string | null; snapshotIndex?: number;
  creationSalt?: number;
}

interface ArenaCopy {
  title: string; subtitle: string; swapHint: string; gbdtName: string;
  gbdtHint: string; mlpName: string; mlpHint: string; activeBadge: string;
  zeroReloadLabel: string; swapsLabel: string; threshold: string;
  margin: string; verdict: string; agree: string; disagree: string;
  agreement: string; insnsTitle: string; insnsHint: string; latencyTitle: string;
  latencyHint: string; iqrNs: string; eotTitle: string;
  eotHint: string; eotColModel: string; eotColDetAdv: string; eotColDetClean: string;
  eotColFprAdv: string; eotColFprClean: string; eotColAucAdv: string; eotColAucClean: string;
  eotColThr: string; saltLabel: string; primaryExpert: string; weightedNumerator: string;
  hiddenShapes: string; fallbackTag: string; receiptsDerived: string; receiptsFallback: string;
  waitingData: string; headToHeadLabel: string; reloadsUnit: string; offlineReferenceBadge: string;
  offlineReferenceScoreNote: string;
}

const COPY: Record<Locale, ArenaCopy> = {
  en: {
title: 'Engine arena — GBDT-MTD vs TinyMLP INT8',
  subtitle:
  'Tier-2 engines on the same features; the active slot executes only when Tier-1 escalates — the live kernel path badges unreached models as offline reference only.',
swapHint: 'Zero-reload swap — the BPF programs stay loaded; only the active-slot word changes.', gbdtName: 'GBDT-MTD', gbdtHint: '3 experts × 6 trees · weights 24:13:13 ÷ 50 · salt-rotated primary', mlpName: 'TinyMLP INT8', mlpHint: 'quantized dense MLP · ilog2-Q4 front-end · salt-independent', activeBadge: 'ACTIVE',
zeroReloadLabel: 'Program reloads — engine swap', swapsLabel: 'engine swaps (r6)', threshold: 'threshold τ', margin: 'margin score − τ', verdict: 'verdict',
agree: 'engines agree', disagree: 'engines disagree', agreement: 'agreement', insnsTitle: 'Verifier instructions', insnsHint: 'xdp_og_v2_gbdt vs xdp_og_v2_mlp — verified instruction counts from receipts_summary.json.', latencyTitle: 'Latency receipts — Tier-1 → Tier-2',
  latencyHint:
  'BPF_PROG_TEST_RUN medians over 10 trials (--bench-repeat 100000), read from receipts_summary.json.',
iqrNs: 'IQR ns/pkt', eotTitle: 'EoT B4 — salt-known attacker (receipt stats)',
  eotHint:
  'Expectation-over-transformation B4 salt-known attacker: all rates and calibrated thresholds below are read from receipts_summary.json eot_salt_aware.B4.',
eotColModel: 'model (salt-known)', eotColDetAdv: 'det adv', eotColDetClean: 'det clean', eotColFprAdv: 'FPR adv', eotColFprClean: 'FPR clean', eotColAucAdv: 'AUC adv',
eotColAucClean: 'AUC clean', eotColThr: 'τ cal 1.5%', saltLabel: 'epoch salt', primaryExpert: 'primary expert', weightedNumerator: 'weighted numerator', hiddenShapes: 'hidden activations',
fallbackTag: 'receipts not loaded',
  receiptsDerived:
  'Derived from receipts_summary.json — verifier programs, latency_10trial medians/IQR and live_redteam r6.',
  receiptsFallback:
  'Receipts not loaded — metrics appear when receipts_summary.json loads.',
  waitingData:
  'Waiting for the model bundle and a 30-feature vector — both live engines start as soon as both are available.',
headToHeadLabel: 'Live head-to-head — GBDT-MTD vs TinyMLP votes', reloadsUnit: 'reloads', offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
  offlineReferenceScoreNote:
  'Offline reference score only — this model was not executed on the current packet in the live kernel path.',
  },
  vi: {
title: 'Đấu trường engine — GBDT-MTD vs TinyMLP INT8',
  subtitle:
  'Các engine Tier-2 trên cùng một features; slot hoạt động chỉ chạy khi Tier-1 chuyển tiếp — đường kernel trực tiếp gắn nhãn offline reference cho mô hình không được chạm tới.',
swapHint: 'Swap không reload — chương trình BPF giữ nguyên; chỉ từ khoá slot hoạt động thay đổi.', gbdtName: 'GBDT-MTD', gbdtHint: '3 experts × 6 trees · trọng số 24:13:13 ÷ 50 · primary xoay theo salt', mlpName: 'TinyMLP INT8', mlpHint: 'MLP dense đã lượng tử hoá · front-end ilog2-Q4 · không phụ thuộc salt', activeBadge: 'ĐANG CHẠY',
zeroReloadLabel: 'Reload chương trình — đổi engine', swapsLabel: 'lượt đổi engine (r6)', threshold: 'ngưỡng τ', margin: 'margin score − τ', verdict: 'phán quyết',
agree: 'hai engine đồng ý', disagree: 'hai engine bất đồng', agreement: 'đồng thuận', insnsTitle: 'Chỉ thị verifier', insnsHint: 'xdp_og_v2_gbdt so với xdp_og_v2_mlp — số chỉ thị verifier đọc từ receipts_summary.json.', latencyTitle: 'Latency từ receipts — Tier-1 → Tier-2',
  latencyHint:
  'Median BPF_PROG_TEST_RUN trên 10 trials (--bench-repeat 100000), đọc từ receipts_summary.json.',
iqrNs: 'IQR ns/pkt', eotTitle: 'EoT B4 — attacker biết salt (thống kê receipts)',
  eotHint:
  'Expectation-over-transformation B4 attacker biết salt: mọi tỷ lệ và ngưỡng hiệu chỉnh bên dưới đọc từ receipts_summary.json eot_salt_aware.B4.',
eotColModel: 'model (biết salt)', eotColDetAdv: 'det adv', eotColDetClean: 'det clean', eotColFprAdv: 'FPR adv', eotColFprClean: 'FPR clean', eotColAucAdv: 'AUC adv',
eotColAucClean: 'AUC clean', eotColThr: 'τ cal 1,5%', saltLabel: 'epoch salt', primaryExpert: 'expert chính', weightedNumerator: 'tử số có trọng số', hiddenShapes: 'activations ẩn',
fallbackTag: 'chưa tải receipts',
  receiptsDerived:
  'Tính từ receipts_summary.json — chương trình verifier, median/IQR latency_10trial và live_redteam r6.',
  receiptsFallback:
  'Receipts chưa tải — số liệu sẽ hiện khi receipts_summary.json tải xong.',
  waitingData:
  'Đang chờ bundle mô hình và vector 30 feature — cả hai engine trực tiếp bắt đầu ngay khi cả hai sẵn sàng.',
headToHeadLabel: 'Đối đầu trực tiếp — phiếu GBDT-MTD vs TinyMLP', reloadsUnit: 'lần reload', offlineReferenceBadge: 'Offline Reference — Not Reached on This Packet',
  offlineReferenceScoreNote:
  'Chỉ là điểm tham chiếu offline — mô hình này không được chạy trên gói hiện tại trong đường kernel trực tiếp.',
  },
};

function formatInt(v: number): string { return Math.trunc(v).toLocaleString('en-US'); }
function formatSigned(v: number): string { const n = Math.trunc(v); return n > 0 ? `+${formatInt(n)}` : formatInt(n); }
function formatNs(v: number): string { return v.toLocaleString('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 }); }
function formatRate(v: number): string { return v.toFixed(4); }
function hex32(v: number): string { return `0x${(v >>> 0).toString(16).padStart(8, '0')}`; }

/** A null/empty flow key has no valid flow hash — GBDT-MTD stays null. */
function hasFlowKey(f: FlowKeyInput | null): f is FlowKeyInput {
  return f !== null && !(typeof f === 'string' && f.trim().length === 0) && !(f instanceof Uint8Array && f.length === 0) && !(Array.isArray(f) && f.length === 0);
}

function isRecord(v: unknown): v is Record<string, unknown> { return typeof v === 'object' && v !== null; }
function numField(record: Record<string, unknown>, key: string): number | null { const v = record[key]; return typeof v === 'number' && Number.isFinite(v) ? v : null; }

interface LatencyRow {
  median: number | null; iqr: number | null; p25: number | null; p75: number | null;
  n: number | null; fromReceipts: boolean;
}

function latencyRow(receipts: ReceiptsSummary | null, path: string): LatencyRow {
  const stats = receipts?.latency_10trial?.stats?.[path];
  if (isRecord(stats)) {
  const median = numField(stats, 'median'); const iqr = numField(stats, 'iqr');
  if (median !== null && iqr !== null) return { median, iqr, p25: numField(stats, 'p25'), p75: numField(stats, 'p75'), n: numField(stats, 'n'), fromReceipts: true };
  }
  return { median: null, iqr: null, p25: null, p75: null, n: null, fromReceipts: false };
}
function verifierInsns(receipts: ReceiptsSummary | null, program: string): { insns: number | null; fromReceipts: boolean } {
  const found = receipts?.verifier?.programs?.find((p) => p.name === program);
  return found ? { insns: found.verified_insns, fromReceipts: true } : { insns: null, fromReceipts: false };
}

interface EotStats {
  detAdv: number; detClean: number; fprAdv: number; fprClean: number;
  aucAdv: number; aucClean: number; thr: number;
}

function eotStatsOf(holder: unknown): EotStats | null {
  if (!isRecord(holder)) return null;
  const detAdv = numField(holder, 'det_rate_adv_at_thr'); const detClean = numField(holder, 'det_rate_clean_at_thr');
  const fprAdv = numField(holder, 'fpr_adv_at_thr'); const fprClean = numField(holder, 'fpr_clean_at_thr');
  const aucAdv = numField(holder, 'roc_auc_adv'); const aucClean = numField(holder, 'roc_auc_clean');
  const thr = numField(holder, 'threshold_cal_1p5');
  if (detAdv === null || detClean === null || fprAdv === null || fprClean === null || aucAdv === null || aucClean === null || thr === null) return null;
  return { detAdv, detClean, fprAdv, fprClean, aucAdv, aucClean, thr };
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
  const saltNow = epochSalt >>> 0;
  const live = evalMode === 'kernel_live';

  const hasFeatures = features !== null && features.length === 30;
  const selectedFlow = sampleFlows?.flows.find((flow) => flow.id === selectedFlowId) ?? sampleFlows?.flows[0] ?? null;

  const kernelStep = useMemo(() => {
  if (!live || !bundle || !hasFeatures || !selectedFlow) return null;
  return buildKernelReplayForFlow(bundle, selectedFlow, snapshotIndex, features as readonly number[], { creationSalt, currentEpochSalt: saltNow, activeSlot, receipts: null })?.step ?? null;
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, bundle, hasFeatures, selectedFlow, snapshotIndex, features, creationSalt, saltNow, activeSlot]);

  const gbdt = useMemo(() => {
  if (live && kernelStep) return kernelStep.gbdtMtd ?? kernelStep.reference.gbdtMtd.result;
  if (!bundle || !hasFeatures || !hasFlowKey(flowKey)) return null;
  return evalGbdtMtd(bundle, features as readonly number[], live ? creationSalt >>> 0 : saltNow, flowKey);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, kernelStep, bundle, hasFeatures, features, saltNow, creationSalt, flowKey]);

  const mlp = useMemo(() => {
  if (live && kernelStep) return kernelStep.tinyMlp ?? kernelStep.reference.tinyMlp.result;
  if (!bundle || !hasFeatures) return null;
  return evalTinyMlpInt8(bundle, features as readonly number[]);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, kernelStep, bundle, hasFeatures, features]);

  const gbdtReached = live ? Boolean(kernelStep?.reached.tier2_gbdt) : true;
  const mlpReached = live ? Boolean(kernelStep?.reached.tier2_mlp) : true;

  const tauGbdt: number | null = typeof bundle?.thresholds.tau_2_gbdt === 'number' && Number.isFinite(bundle.thresholds.tau_2_gbdt) ? bundle.thresholds.tau_2_gbdt : null;
  const tauMlp: number | null = typeof bundle?.thresholds.tau_2_mlp === 'number' && Number.isFinite(bundle.thresholds.tau_2_mlp) ? bundle.thresholds.tau_2_mlp : null;

  const agreement = gbdt && mlp && (!live || (gbdtReached && mlpReached)) ? (gbdt.verdict === mlp.verdict ? 'agree' : 'disagree') : null;

  const gbdtInsns = verifierInsns(receipts, 'xdp_og_v2_gbdt');
  const mlpInsns = verifierInsns(receipts, 'xdp_og_v2_mlp');
  const insnsRatio = gbdtInsns.insns !== null && mlpInsns.insns !== null && gbdtInsns.insns > 0 ? mlpInsns.insns / gbdtInsns.insns : null;

  const gbdtLatency = latencyRow(receipts, 'tier1_to_t2_gbdt_mtd');
  const mlpLatency = latencyRow(receipts, 'tier1_to_t2_tinymlp');
  const latencyRatio = gbdtLatency.median !== null && mlpLatency.median !== null && gbdtLatency.median > 0 ? mlpLatency.median / gbdtLatency.median : null;
  const latencyMax = Math.max(gbdtLatency.median ?? 0, mlpLatency.median ?? 0, 1);
  const insnsMax = Math.max(gbdtInsns.insns ?? 0, mlpInsns.insns ?? 0, 1);

  const r6 = isRecord(receipts?.['live_redteam']) ? (receipts?.['live_redteam'] as Record<string, unknown>)['r6'] : null;
  const r6Record = isRecord(r6) ? r6 : null;
  const r6Reloads = r6Record ? numField(r6Record, 'reloads') : null;
  const r6Swaps = r6Record ? numField(r6Record, 'engine_swaps') : null;

  const eot = receipts?.['eot_salt_aware'];
  const eotRecord = isRecord(eot) ? eot : null;
  const b4 = eotRecord && isRecord(eotRecord['B4']) ? eotRecord['B4'] : null;
  const b4Models = b4 && isRecord(b4['models']) ? b4['models'] : null;
  const b4GbdtModel = b4Models && isRecord(b4Models['og_v2_gbdt_mtd']) ? b4Models['og_v2_gbdt_mtd'] : null;
  const eotFromReceipts = b4Models !== null;
  const eotGbdtKnown = eotStatsOf(b4GbdtModel ? b4GbdtModel['salt_known'] : null);
  const eotGbdtUnaware = eotStatsOf(b4GbdtModel ? b4GbdtModel['salt_unaware'] : null);
  const eotMlp = eotStatsOf(b4Models && isRecord(b4Models['tiny_mlp_int8']) ? b4Models['tiny_mlp_int8'] : null);

  const marginMax = Math.max(gbdt && tauGbdt !== null ? Math.abs(gbdt.score - tauGbdt) : 0, mlp && tauMlp !== null ? Math.abs(mlp.score - tauMlp) : 0, 1);

  const engineCard = (slot: ActiveSlot, name: string, hint: string, score: number | null, tau: number | null, verdict: string | null, reached: boolean) => {
  const isActive = activeSlot === slot;
  const margin = score !== null && tau !== null ? score - tau : null;
  const showLiveVerdict = !live || reached;
  const displayVerdict = showLiveVerdict ? verdict : null;
  return (
  <button type="button" tabIndex={0} aria-pressed={isActive} data-offline-reference={!showLiveVerdict ? 'true' : 'false'} onClick={() => onActiveSlotChange(slot)} className={`og-card og-psec w-full text-left ${isActive ? 'og-on' : ''}`}>
  <span className="flex flex-wrap items-center gap-2">
  <span className="text-sm og-fw6">{name}</span>
  {isActive ? <span className="og-term">{t.activeBadge}</span> : null}
  {displayVerdict ? <span className={`ml-auto ${displayVerdict === 'DROP' ? 'og-pill-drop' : 'og-pill-pass'}`}>{displayVerdict}</span> : null}
  </span>
  <span className="mt-0.5 og-blk og-note11">{hint}</span>
  {!showLiveVerdict ? <span className="og-mt2 og-blk og-pv og-pv-a og-fw6">{t.offlineReferenceBadge}</span> : null}
  {score !== null ? (
  <>
  <span className="og-mt3 flex flex-wrap items-baseline gap-x-2 og-mn"><span className="og-big">{formatInt(score)}</span><span className="og-mn0 og-mut">{t.threshold} {tau !== null ? formatInt(tau) : '—'}</span></span>
  {margin !== null && showLiveVerdict ? (
  <>
  <span className="og-blk og-atrk og-mt2" aria-hidden="true">
  <span className={`og-afill ${margin > 0 ? 'bg-og-drop' : 'bg-og-pass'}`} style={{ width: `${Math.min(100, (Math.abs(margin) / marginMax) * 100).toFixed(1)}%` }} />
  </span>
  <span className="og-row og-mt2 og-mn0"><span className="og-mut">{t.margin}</span><span className={`og-mn ${margin > 0 ? 'text-og-drop' : 'og-passc'}`}>{formatSigned(margin)} ({score} {'>'} {tau} ⇒ {verdict})</span></span>
  </>
  ) : (
  <span className="mt-1.5 og-blk og-plt og-warnc">{t.offlineReferenceScoreNote}</span>
  )}
  </>
  ) : (
  <span className="og-mt3 og-blk og-mn0 og-mut">{t.waitingData}</span>
  )}
  </button>
  );
  };

  const eotRows: { label: string; stats: EotStats | null; known: boolean }[] = [
  { label: 'og_v2_gbdt_mtd · salt_known', stats: eotGbdtKnown, known: true }, { label: 'tiny_mlp_int8 · salt_known', stats: eotMlp, known: true },
  { label: 'og_v2_gbdt_mtd · salt_unaware', stats: eotGbdtUnaware, known: false },
  ];

  return (
  <section className="og-card og-psec" aria-label={t.title}>
  <div className="og-hd">
  <div>
  <h2 className="og-h2x og-h2">{t.title}</h2>
  <p className="og-sub">{t.subtitle}</p>
  <p className="mt-1 og-note11">{t.saltLabel} {hex32(saltNow)} ({formatInt(saltNow)})</p>
  </div>
  <div className="flex flex-wrap items-stretch gap-2">
  <div title={t.swapHint} tabIndex={0} className="og-pv og-pv-a text-right">
  <p className="og-plt og-warnc uppercase">{t.zeroReloadLabel}</p>
  <p className="og-big og-mn og-warnc">{r6Reloads !== null ? r6Reloads : '—'}<span className="ml-1.5 text-xs og-warnc">{t.reloadsUnit}</span></p>
  <p className="og-f10">{r6Swaps !== null ? `${t.swapsLabel}: ${formatInt(r6Swaps)}` : t.receiptsFallback}</p>
  </div>
  {agreement ? (
  <div className={`og-pv text-right ${agreement === 'agree' ? 'og-pv-e' : 'og-call-d'}`}>
  <p className="og-plt og-mut uppercase">{t.agreement}</p>
  <p className={`og-mt1 og-hrow2 og-mn0 og-fw6 ${agreement === 'agree' ? 'og-passc' : 'text-og-drop'}`}>{agreement === 'agree' ? t.agree : t.disagree}</p>
  <p className="mt-0.5 og-plt">GBDT {gbdt?.verdict ?? '—'} · MLP {mlp?.verdict ?? '—'}</p>
  </div>
  ) : null}
  </div>
  </div>

  <p className="og-mt3 og-note11">{t.swapHint}</p>

  {live && !(gbdtReached && mlpReached) ? <p className="og-mt3 og-mn0 og-warnc">{t.offlineReferenceScoreNote}</p> : null}
  <div className="mt-3 grid gap-3 lg:grid-cols-2" role="group" aria-label={t.headToHeadLabel}>
  {engineCard('gbdt', t.gbdtName, t.gbdtHint, gbdt?.score ?? null, tauGbdt, gbdt?.verdict ?? null, gbdtReached)}
  {engineCard('mlp', t.mlpName, t.mlpHint, mlp?.score ?? null, tauMlp, mlp?.verdict ?? null, mlpReached)}
  </div>

  {gbdt ? (
  <dl className="og-card og-mt3 grid gap-x-6 gap-y-1.5 p-3.5 og-mn0 sm:grid-cols-2">
  {([
  { k: t.primaryExpert, v: <>E{gbdt.primaryExpert} · {hex32(gbdt.flowHashU32)}</>, c: 'og-mn' },
  { k: t.weightedNumerator, v: <>{formatInt(gbdt.weightedNumerator)} ÷ {typeof bundle?.gbdt_mtd.divisor === 'number' ? bundle.gbdt_mtd.divisor : '—'}</>, c: 'og-mn' },
  ...(mlp ? [{ k: t.hiddenShapes, v: <>{'['}{mlp.hiddenActivations[0]?.length ?? 0}, {mlp.hiddenActivations[1]?.length ?? 0}{']'}</>, c: 'og-mn' }] : []),
  { k: t.verdict, v: <>{t.gbdtName} {live && !gbdtReached ? t.offlineReferenceBadge : gbdt.verdict} · {t.mlpName} {live && !mlpReached ? t.offlineReferenceBadge : (mlp?.verdict ?? '—')}</> },
  ] as { k: string; v: ReactNode; c?: string }[]).map((r) => (
  <div key={r.k} className="og-row"><dt className="og-dt">{r.k}</dt><dd className={r.c}>{r.v}</dd></div>
  ))}
  </dl>
  ) : null}

  <div className="mt-4 grid gap-3 lg:grid-cols-2">
  <div className="og-card og-psec">
  <h3 className="og-h3f">{t.insnsTitle}<span className="ml-auto og-mn text-sm og-fw6 normal-case">{insnsRatio !== null ? `${insnsRatio.toFixed(2)}×` : '—'}</span></h3>
  <div className="og-mt3 space-y-2.5 og-mn0">
  {[{ n: 'xdp_og_v2_gbdt', v: gbdtInsns, bar: 'bg-og-pass' }, { n: 'xdp_og_v2_mlp', v: mlpInsns, bar: 'bg-og-accent' }].map((e) => (
  <div key={e.n}>
  <div className="og-row"><span className="og-dt">{e.n}</span><span className="og-mn">{e.v.insns !== null ? `${formatInt(e.v.insns)} insns` : '—'}{!e.v.fromReceipts ? <span className="og-fb">({t.fallbackTag})</span> : null}</span></div>
  <span className="og-blk og-atrk mt-1" aria-hidden="true"><span className={`og-afill ${e.bar}`} style={{ width: `${(((e.v.insns ?? 0) / insnsMax) * 100).toFixed(1)}%` }} /></span>
  </div>
  ))}
  </div>
  <p className="mt-2.5 og-note11">{t.insnsHint}</p>
  </div>

  <div className="og-card og-psec">
  <h3 className="og-h3f">{t.latencyTitle}<span className="ml-auto og-mn text-sm og-fw6 og-warnc normal-case">{latencyRatio !== null ? `${latencyRatio.toFixed(2)}×` : '—'}</span></h3>
  <dl className="og-mt3 space-y-2.5 og-mn0">
  {[
  { name: t.gbdtName, row: gbdtLatency, bar: 'bg-og-pass' },
  { name: t.mlpName, row: mlpLatency, bar: 'bg-og-accent' },
  ].map((entry) => (
  <div key={entry.name}>
  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5"><dt className="og-dt">{entry.name}</dt><dd className="og-mn">{entry.row.median !== null ? `${formatNs(entry.row.median)} ns` : '—'}<span className="og-fb">· {t.iqrNs} {entry.row.iqr !== null ? `${formatNs(entry.row.iqr)} ns` : '—'}</span>{entry.row.p25 !== null && entry.row.p75 !== null ? <span className="og-fb">(p25 {formatNs(entry.row.p25)} – p75 {formatNs(entry.row.p75)})</span> : null}{!entry.row.fromReceipts ? <span className="og-fb">({t.fallbackTag})</span> : null}</dd></div>
  <span className="og-blk og-atrk mt-1" aria-hidden="true"><span className={`og-afill ${entry.bar}`} style={{ width: `${((((entry.row.median ?? 0) / latencyMax) * 100)).toFixed(1)}%` }} /></span>
  </div>
  ))}
  </dl>
  <p className="mt-2.5 og-note11">{t.latencyHint}</p>
  </div>
  </div>

  <div className="og-mt4 og-card og-psec">
  <h3 className="og-kicker">{t.eotTitle}{!eotFromReceipts ? <span className="ml-2 og-plt normal-case">({t.fallbackTag})</span> : null}</h3>
  <p className="mt-1 og-note11">{t.eotHint}</p>
  <div className="og-scroll3">
  <table className="og-table min-w-[720px] og-mn0 text-left">
  <thead><tr className="og-trh">{[t.eotColModel, t.eotColDetAdv, t.eotColDetClean, t.eotColFprAdv, t.eotColFprClean, t.eotColAucAdv, t.eotColAucClean, t.eotColThr].map((c, i) => <th key={i} className={i === 0 ? 'og-th' : 'og-th og-tn'}>{c}</th>)}</tr></thead>
  <tbody>
  {eotRows.map((row) => (
  <tr key={row.label} className={`og-trow ${row.known ? 'og-trow-on' : ''}`}>
  {[row.label, row.stats ? formatRate(row.stats.detAdv) : '—', row.stats ? formatRate(row.stats.detClean) : '—', row.stats ? formatRate(row.stats.fprAdv) : '—', row.stats ? formatRate(row.stats.fprClean) : '—', row.stats ? formatRate(row.stats.aucAdv) : '—', row.stats ? formatRate(row.stats.aucClean) : '—', row.stats ? formatInt(row.stats.thr) : '—'].map((c, i) => <td key={i} className={i === 0 ? 'og-td' : 'og-td og-tn'}>{c}</td>)}
  </tr>
  ))}
  </tbody>
  </table>
  </div>
  </div>

  <p className="og-mt4 og-note-warn">{getCopy(lang).hero.scopeNote}</p>
  <p className="og-mt2 og-note11">{receipts ? t.receiptsDerived : t.receiptsFallback}</p>
  </section>
  );
}

export default EngineArena;
