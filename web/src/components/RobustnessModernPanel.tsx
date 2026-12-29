import { useMemo, useState } from 'react';
import { Activity, ShieldCheck, Zap } from 'lucide-react';
import type { ReceiptsSummary } from '../engine/ogTypes';
import type { Locale } from '../i18n/copy';

/**
 * Robustness & modern scorecard panel — pure responsive SVG (no chart library).
 *
 * Every figure is read live from the `receipts` prop (the shipped
 * `receipts_summary.json`): the salt-aware EOT detection rates from
 * `eot_salt_aware` (B2/B4 toggle; GBDT salt_unaware / salt_known, NoMTD and
 * TinyMLP), the six leave-one-dataset-out folds from `lodo.folds`, and the
 * modern scenario rates from `modern_scorecard` (filterable All / Benign /
 * Attacks). Exact receipt fractions are shown verbatim — including zeros —
 * beside rounded percents. No hardcoded receipt metrics: every figure is
 * read live from the `receipts` prop, while fixed explanatory labels are
 * not receipt metrics (e.g. the fixed explanatory statistic name
 * `min_of_5`, rendered as min-of-5 in the EOT badge). That badge renders
 * only when receipts are present; with no receipts the panel shows
 * placeholders instead of figures.
 * Kernel Telemetry palette: panels #111827 · borders #1F2937 ·
 * emerald = GBDT/benign · violet = salt-known/TinyMLP accents ·
 * amber = NoMTD caution · slate = reference series.
 */

export interface RobustnessModernPanelProps {
  /** UI locale; English is the default when omitted. */
  lang?: Locale;
  /** Shipped receipts summary; figures render as placeholders when null. */
  receipts?: ReceiptsSummary | null;
}

type Budget = 'B2' | 'B4';
type ScoreKind = 'benign' | 'attack';
type ScoreFilter = 'all' | ScoreKind;

interface PanelCopy {
  title: string;
  subtitle: string;
  eotTitle: string;
  eotHint: string;
  budgetLabel: string;
  epsLabel: string;
  chaffLabel: string;
  candidatesLabel: string;
  gbdtTop: string;
  nomtdTop: string;
  mlpTop: string;
  detAxis: string;
  exactHeading: string;
  detAdv: string;
  detClean: string;
  rocAdv: string;
  thresholdLabel: string;
  sampleText: (attack: number, benign: number) => string;
  thresholdCalLabel: string;
  lodoTitle: string;
  lodoHint: string;
  teacherWord: string;
  tier05Word: string;
  lodoAxis: string;
  macroTeacherRoc: string;
  macroTier05Roc: string;
  macroTeacherPr: string;
  macroTeacherRecall: string;
  foldsWord: string;
  scorecardTitle: string;
  scorecardHint: string;
  filterAll: string;
  filterBenign: string;
  filterAttacks: string;
  filterLabel: string;
  kindBenign: string;
  kindAttack: string;
  showingText: (shown: number, total: number) => string;
  scenariosWord: string;
  e2eRuleLabel: string;
  waiting: string;
}

const COPY: Record<Locale, PanelCopy> = {
  en: {
    title: 'Robustness — salt-aware EOT, LODO & modern scorecard',
    subtitle:
      'Expectation-over-transformation detection with fresh salts, leave-one-dataset-out bars, and the modern scenario scorecard — every value read live from receipts_summary.json.',
    eotTitle: 'Salt-aware EOT — detection rate under attack',
    eotHint: 'det_rate_adv_at_thr per model variant; toggle the attack budget.',
    budgetLabel: 'Budget',
    epsLabel: 'eps_frac',
    chaffLabel: 'chaff_max',
    candidatesLabel: 'n_candidates',
    gbdtTop: 'GBDT-MTD',
    nomtdTop: 'GBDT NoMTD',
    mlpTop: 'TinyMLP',
    detAxis: 'det_rate_adv_at_thr',
    exactHeading: 'Exact receipt values',
    detAdv: 'det_rate_adv_at_thr',
    detClean: 'det_rate_clean_at_thr',
    rocAdv: 'roc_auc_adv',
    thresholdLabel: 'threshold_cal_1p5',
    sampleText: (attack, benign) => `${attack} attack · ${benign} benign sample`,
    thresholdCalLabel: 'Threshold calibration (receipts):',
    lodoTitle: 'Leave-one-dataset-out (LODO) — ROC AUC per fold',
    lodoHint: 'Teacher vs Tier-0.5 roc_auc on each held-out dataset fold.',
    teacherWord: 'Teacher',
    tier05Word: 'Tier-0.5',
    lodoAxis: 'roc_auc (0–1)',
    macroTeacherRoc: 'macro_roc_auc_teacher',
    macroTier05Roc: 'macro_roc_auc_tier0_5',
    macroTeacherPr: 'macro_pr_auc_teacher',
    macroTeacherRecall: 'macro_recall_at_operating_point_teacher',
    foldsWord: 'folds',
    scorecardTitle: 'Modern scorecard — scenario rates',
    scorecardHint: 'Exact modern_scorecard rates per scenario; filter by benign vs attack.',
    filterAll: 'All',
    filterBenign: 'Benign',
    filterAttacks: 'Attacks',
    filterLabel: 'Scorecard filter',
    kindBenign: 'Benign',
    kindAttack: 'Attack',
    showingText: (shown, total) => `Showing ${shown} of ${total}`,
    scenariosWord: 'scenarios',
    e2eRuleLabel: 'E2E rule (receipts):',
    waiting: 'Waiting for receipts_summary.json — figures appear once it loads.',
  },
  vi: {
    title: 'Độ bền vững — EOT salt-aware, LODO & scorecard hiện đại',
    subtitle:
      'Phát hiện expectation-over-transformation với salt mới, các cột leave-one-dataset-out, và bảng điểm kịch bản hiện đại — mọi giá trị đọc trực tiếp từ receipts_summary.json.',
    eotTitle: 'EOT salt-aware — tỉ lệ phát hiện dưới tấn công',
    eotHint: 'det_rate_adv_at_thr theo từng biến thể mô hình; chuyển ngân sách tấn công.',
    budgetLabel: 'Ngân sách',
    epsLabel: 'eps_frac',
    chaffLabel: 'chaff_max',
    candidatesLabel: 'n_candidates',
    gbdtTop: 'GBDT-MTD',
    nomtdTop: 'GBDT NoMTD',
    mlpTop: 'TinyMLP',
    detAxis: 'det_rate_adv_at_thr',
    exactHeading: 'Giá trị receipts chính xác',
    detAdv: 'det_rate_adv_at_thr',
    detClean: 'det_rate_clean_at_thr',
    rocAdv: 'roc_auc_adv',
    thresholdLabel: 'threshold_cal_1p5',
    sampleText: (attack, benign) => `${attack} tấn công · ${benign} lành tính (mẫu)`,
    thresholdCalLabel: 'Hiệu chuẩn ngưỡng (receipts):',
    lodoTitle: 'Leave-one-dataset-out (LODO) — ROC AUC từng fold',
    lodoHint: 'roc_auc của Teacher so với Tier-0.5 trên từng fold held-out.',
    teacherWord: 'Teacher',
    tier05Word: 'Tier-0.5',
    lodoAxis: 'roc_auc (0–1)',
    macroTeacherRoc: 'macro_roc_auc_teacher',
    macroTier05Roc: 'macro_roc_auc_tier0_5',
    macroTeacherPr: 'macro_pr_auc_teacher',
    macroTeacherRecall: 'macro_recall_at_operating_point_teacher',
    foldsWord: 'folds',
    scorecardTitle: 'Scorecard hiện đại — tỉ lệ từng kịch bản',
    scorecardHint: 'Tỉ lệ modern_scorecard chính xác theo từng kịch bản; lọc lành tính / tấn công.',
    filterAll: 'Tất cả',
    filterBenign: 'Lành tính',
    filterAttacks: 'Tấn công',
    filterLabel: 'Bộ lọc scorecard',
    kindBenign: 'Lành tính',
    kindAttack: 'Tấn công',
    showingText: (shown, total) => `Hiển thị ${shown} / ${total}`,
    scenariosWord: 'kịch bản',
    e2eRuleLabel: 'Quy tắc E2E (receipts):',
    waiting: 'Đang chờ receipts_summary.json — số liệu sẽ hiện khi tải xong.',
  },
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function digRecord(root: unknown, ...keys: string[]): Record<string, unknown> | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return isRecord(cur) ? cur : null;
}

function digNumber(root: unknown, ...keys: string[]): number | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return typeof cur === 'number' && Number.isFinite(cur) ? cur : null;
}

function digString(root: unknown, ...keys: string[]): string | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return typeof cur === 'string' && cur.length > 0 ? cur : null;
}

/** Exact receipt fraction, verbatim (String() round-trips the JSON number). */
function formatExact(value: number | null): string {
  return value !== null ? String(value) : '—';
}

function formatPct(value: number | null, digits: number): string {
  return value !== null ? `${(value * 100).toFixed(digits)}%` : '—';
}

interface ScenarioDescriptor {
  /** Path under modern_scorecard, e.g. ['dns_tunnel_vs_cdn', 'cdn_dns_e2e_fpr']. */
  path: readonly string[];
  /** Full receipt key, shown verbatim on the card. */
  key: string;
  kind: ScoreKind;
  en: string;
  vi: string;
}

/* The populated modern scenarios, in scorecard order. Values are prop-read. */
const SCENARIOS: readonly ScenarioDescriptor[] = [
  { path: ['dns_tunnel_vs_cdn', 'tunnel_e2e_rate'], key: 'dns_tunnel_vs_cdn.tunnel_e2e_rate', kind: 'attack', en: 'DNS tunnel — e2e rate', vi: 'DNS tunnel — tỉ lệ e2e' },
  { path: ['dns_tunnel_vs_cdn', 'tunnel_tier05_rate'], key: 'dns_tunnel_vs_cdn.tunnel_tier05_rate', kind: 'attack', en: 'DNS tunnel — Tier-0.5 rate', vi: 'DNS tunnel — tỉ lệ Tier-0.5' },
  { path: ['dns_tunnel_vs_cdn', 'cdn_dns_e2e_fpr'], key: 'dns_tunnel_vs_cdn.cdn_dns_e2e_fpr', kind: 'benign', en: 'CDN DNS — e2e FPR', vi: 'CDN DNS — FPR e2e' },
  { path: ['dns_tunnel_vs_cdn', 'cdn_dns_tier05_fpr'], key: 'dns_tunnel_vs_cdn.cdn_dns_tier05_fpr', kind: 'benign', en: 'CDN DNS — Tier-0.5 FPR', vi: 'CDN DNS — FPR Tier-0.5' },
  { path: ['dns_tunnel_vs_cdn', 'normal_dns_tier05_fpr'], key: 'dns_tunnel_vs_cdn.normal_dns_tier05_fpr', kind: 'benign', en: 'Normal DNS — Tier-0.5 FPR', vi: 'DNS thường — FPR Tier-0.5' },
  { path: ['bulk_exfil_vs_chunked_upload', 'exfil_e2e_rate'], key: 'bulk_exfil_vs_chunked_upload.exfil_e2e_rate', kind: 'attack', en: 'Bulk exfiltration — e2e rate', vi: 'Exfiltration hàng loạt — tỉ lệ e2e' },
  { path: ['bulk_exfil_vs_chunked_upload', 'chunked_upload_e2e_fpr'], key: 'bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr', kind: 'benign', en: 'Chunked upload — e2e FPR', vi: 'Upload theo chunk — FPR e2e' },
  { path: ['compound_and_modern_dos', 'http2_rapid_reset'], key: 'compound_and_modern_dos.http2_rapid_reset', kind: 'attack', en: 'HTTP/2 rapid reset', vi: 'HTTP/2 rapid reset' },
  { path: ['compound_and_modern_dos', 'https_c2_beacon'], key: 'compound_and_modern_dos.https_c2_beacon', kind: 'attack', en: 'HTTPS C2 beacon', vi: 'HTTPS C2 beacon' },
  { path: ['compound_and_modern_dos', 'keepalive_mimicry'], key: 'compound_and_modern_dos.keepalive_mimicry', kind: 'attack', en: 'Keep-alive mimicry', vi: 'Keep-alive mimicry' },
  { path: ['compound_and_modern_dos', 'rudy'], key: 'compound_and_modern_dos.rudy', kind: 'attack', en: 'RUDY (slow POST)', vi: 'RUDY (slow POST)' },
  { path: ['compound_and_modern_dos', 'slowloris'], key: 'compound_and_modern_dos.slowloris', kind: 'attack', en: 'Slowloris', vi: 'Slowloris' },
  { path: ['compound_and_modern_dos', 'slowread'], key: 'compound_and_modern_dos.slowread', kind: 'attack', en: 'Slowread', vi: 'Slowread' },
  { path: ['extra_regimes', 'cred_stuffing_api'], key: 'extra_regimes.cred_stuffing_api', kind: 'attack', en: 'Credential stuffing — API', vi: 'Credential stuffing — API' },
  { path: ['extra_regimes', 'http_sqli_abuse'], key: 'extra_regimes.http_sqli_abuse', kind: 'attack', en: 'HTTP SQLi abuse', vi: 'HTTP SQLi abuse' },
  { path: ['extra_regimes', 'reverse_shell_dump'], key: 'extra_regimes.reverse_shell_dump', kind: 'attack', en: 'Reverse shell dump', vi: 'Reverse shell dump' },
  { path: ['extra_regimes', 'syn_ack_udp_flood'], key: 'extra_regimes.syn_ack_udp_flood', kind: 'attack', en: 'SYN/ACK/UDP flood', vi: 'SYN/ACK/UDP flood' },
  { path: ['portscan_regimes', 'fast_recall'], key: 'portscan_regimes.fast_recall', kind: 'attack', en: 'Fast portscan — recall', vi: 'Fast portscan — recall' },
  { path: ['portscan_regimes', 'stealth_recall'], key: 'portscan_regimes.stealth_recall', kind: 'attack', en: 'Stealth portscan — recall', vi: 'Stealth portscan — recall' },
  { path: ['compound', 'any_modern_attack_rate'], key: 'compound.any_modern_attack_rate', kind: 'attack', en: 'Compound — any modern attack rate', vi: 'Compound — tỉ lệ tấn công hiện đại bất kỳ' },
  { path: ['compound', 'any_modern_benign_fpr'], key: 'compound.any_modern_benign_fpr', kind: 'benign', en: 'Compound — any modern benign FPR', vi: 'Compound — FPR lành tính hiện đại bất kỳ' },
  { path: ['keepalive_survival'], key: 'keepalive_survival', kind: 'benign', en: 'Keep-alive survival', vi: 'Keep-alive survival' },
];

const SERIES_COLOURS = ['#10B981', '#8B5CF6', '#F59E0B', '#94A3B8'] as const;

export function RobustnessModernPanel({ lang, receipts }: RobustnessModernPanelProps) {
  const locale: Locale = lang === 'vi' ? 'vi' : 'en';
  const t = COPY[locale];
  const [budget, setBudget] = useState<Budget>('B2');
  const [filter, setFilter] = useState<ScoreFilter>('all');

  /* --- Salt-aware EOT series for the selected budget --- */
  const eot = useMemo(() => {
    const root = digRecord(receipts, 'eot_salt_aware');
    const budgetRec = digRecord(root, budget);
    const models = digRecord(budgetRec, 'models');
    const gbdt = digRecord(models, 'og_v2_gbdt_mtd');
    const unaware = digRecord(gbdt, 'salt_unaware');
    const known = digRecord(gbdt, 'salt_known');
    const nomtd = digRecord(models, 'og_v2_nomtd');
    const mlp = digRecord(models, 'tiny_mlp_int8');
    const pick = (rec: Record<string, unknown> | null) => ({
      detAdv: digNumber(rec, 'det_rate_adv_at_thr'),
      detClean: digNumber(rec, 'det_rate_clean_at_thr'),
      rocAdv: digNumber(rec, 'roc_auc_adv'),
      rocClean: digNumber(rec, 'roc_auc_clean'),
      fprAdv: digNumber(rec, 'fpr_adv_at_thr'),
      threshold: digNumber(rec, 'threshold_cal_1p5'),
    });
    const nAttack = digNumber(root, 'sample', 'n_attack');
    const nBenign = digNumber(root, 'sample', 'n_benign');
    const nSample =
      digNumber(root, 'salt', 'n_sample') ??
      (nAttack !== null && nBenign !== null ? nAttack + nBenign : null);
    return {
      present: root !== null,
      series: [
        { id: 'salt_unaware', top: t.gbdtTop, bottom: 'salt_unaware', key: 'og_v2_gbdt_mtd.salt_unaware', ...pick(unaware) },
        { id: 'salt_known', top: t.gbdtTop, bottom: 'salt_known', key: 'og_v2_gbdt_mtd.salt_known', ...pick(known) },
        { id: 'nomtd', top: t.nomtdTop, bottom: 'og_v2_nomtd', key: 'og_v2_nomtd', ...pick(nomtd) },
        { id: 'tinymlp', top: t.mlpTop, bottom: 'tiny_mlp_int8', key: 'tiny_mlp_int8', ...pick(mlp) },
      ],
      eps: digNumber(budgetRec, 'eps_frac'),
      chaff: digNumber(budgetRec, 'chaff_max'),
      candidates: digNumber(budgetRec, 'n_candidates'),
      nSample,
      nAttack,
      nBenign,
      statistic: digString(root, 'statistic'),
      thresholdCal: digString(root, 'threshold_calibration'),
      derivation: digString(root, 'salt', 'derivation'),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [receipts, budget, locale]);

  // No hardcoded receipt metrics: `n` and the statistic in parentheses are
  // read live from the receipts prop (`eot.nSample` / `eot.statistic`).
  // The fixed text "min-of-5" is only the explanatory rendering of the
  // fixed explanatory statistic name `min_of_5`, not a receipt metric.
  // The whole badge is gated on receipts being present, so the
  // null-receipts placeholder shows no such prefix.
  const eotBadgeText =
    receipts != null && eot.present
      ? `n=${eot.nSample !== null ? eot.nSample : '—'} · min-of-5 (${eot.statistic ?? '—'})`
      : null;
  const budgetMetaText = `${t.epsLabel} ${formatExact(eot.eps)} · ${t.chaffLabel} ${formatExact(eot.chaff)} · ${t.candidatesLabel} ${formatExact(eot.candidates)}`;

  /* --- LODO folds --- */
  const lodo = useMemo(() => {
    const root = digRecord(receipts, 'lodo');
    const foldsRaw: unknown = root?.['folds'];
    const foldsArr = Array.isArray(foldsRaw) ? foldsRaw : [];
    const folds = foldsArr.map((fold, i) => {
      const testArr: unknown = isRecord(fold) ? fold['lodo_test'] : undefined;
      const id =
        Array.isArray(testArr) && typeof testArr[0] === 'string' && testArr[0].length > 0
          ? testArr[0]
          : `fold ${i + 1}`;
      return {
        id,
        teacherRoc: digNumber(fold, 'teacher', 'roc_auc'),
        tierRoc: digNumber(fold, 'tier0_5', 'roc_auc'),
        teacherRecall: digNumber(fold, 'teacher', 'recall_at_operating_point'),
        tierRecall: digNumber(fold, 'tier0_5', 'recall_at_operating_point'),
      };
    });
    return {
      present: root !== null,
      folds,
      nFolds: digNumber(root, 'n_folds') ?? (folds.length > 0 ? folds.length : null),
      macroTeacherRoc: digNumber(root, 'macro_roc_auc_teacher'),
      macroTier05Roc: digNumber(root, 'macro_roc_auc_tier0_5'),
      macroTeacherPr: digNumber(root, 'macro_pr_auc_teacher'),
      macroTeacherRecall: digNumber(root, 'macro_recall_at_operating_point_teacher'),
    };
  }, [receipts]);

  /* --- Modern scorecard scenarios (exact receipt values, zeros included) --- */
  const scorecard = useMemo(() => {
    const root = digRecord(receipts, 'modern_scorecard');
    const present = root !== null;
    const entries = present
      ? SCENARIOS.map((s) => ({ ...s, value: digNumber(root, ...s.path) })).filter(
          (entry) => entry.value !== null,
        )
      : [];
    return {
      present,
      entries,
      populated: digNumber(root, 'populated_scenarios'),
      e2eRule: digString(root, 'e2e_rule'),
    };
  }, [receipts]);

  const visibleScenarios =
    filter === 'all'
      ? scorecard.entries
      : scorecard.entries.filter((entry) => entry.kind === filter);
  const scorecardTotal = scorecard.populated ?? scorecard.entries.length;

  /* --- EOT vertical grouped-bar geometry (0–1 detection-rate scale) --- */
  const EOT_W = 760;
  const EOT_H = 330;
  const EOT_L = 48;
  const EOT_R = 744;
  const EOT_T = 34;
  const EOT_B = EOT_H - 92;
  const EOT_PLOT_H = EOT_B - EOT_T;
  const EOT_PLOT_W = EOT_R - EOT_L;
  const eotY = (v: number): number => EOT_B - Math.min(Math.max(v, 0), 1) * EOT_PLOT_H;

  /* --- LODO vertical grouped-bar geometry (0–1 ROC AUC scale) --- */
  const LODO_W = 760;
  const LODO_H = 340;
  const LODO_L = 48;
  const LODO_R = 744;
  const LODO_T = 36;
  const LODO_B = LODO_H - 96;
  const LODO_PLOT_H = LODO_B - LODO_T;
  const LODO_PLOT_W = LODO_R - LODO_L;
  const lodoY = (v: number): number => LODO_B - Math.min(Math.max(v, 0), 1) * LODO_PLOT_H;
  const lodoGroupW = lodo.folds.length > 0 ? LODO_PLOT_W / lodo.folds.length : LODO_PLOT_W;
  const LODO_BAR_W = 34;

  const filterButton = (value: ScoreFilter, label: string) => (
    <button
      key={value}
      type="button"
      aria-pressed={filter === value}
      onClick={() => setFilter(value)}
      className={`rounded-md border px-3 py-1.5 font-mono text-xs font-medium transition-colors ${
        filter === value
          ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200 ring-1 ring-emerald-500/40'
          : 'border-[#1F2937] bg-[#0B0F19] text-slate-300 hover:border-slate-500/60'
      }`}
    >
      {label}
    </button>
  );

  const macroRows: { label: string; value: number | null }[] = [
    { label: t.macroTeacherRoc, value: lodo.macroTeacherRoc },
    { label: t.macroTier05Roc, value: lodo.macroTier05Roc },
    { label: t.macroTeacherPr, value: lodo.macroTeacherPr },
    { label: t.macroTeacherRecall, value: lodo.macroTeacherRecall },
  ];

  return (
    <section
      data-testid="robustness-modern-panel"
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <ShieldCheck className="size-5 text-emerald-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
        </div>
        {eotBadgeText !== null ? (
          <span className="rounded-md border border-violet-500/40 bg-violet-500/10 px-3 py-1.5 font-mono text-xs font-semibold whitespace-nowrap text-violet-200">
            {eotBadgeText}
          </span>
        ) : null}
      </div>

      {/* ---- Salt-aware EOT (B2/B4 toggle, grouped bars) ---- */}
      <h3 className="mt-6 flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        <ShieldCheck className="size-4 text-violet-400" aria-hidden="true" />
        {t.eotTitle}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-slate-400">{t.eotHint}</p>

      <div className="mt-3 flex flex-wrap items-center gap-3">
        <span className="font-mono text-[11px] tracking-wide text-slate-400 uppercase">{t.budgetLabel}</span>
        <div className="flex rounded-md border border-[#1F2937] bg-[#0B0F19] p-0.5 font-mono text-sm">
          {(['B2', 'B4'] as const).map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={budget === value}
              onClick={() => setBudget(value)}
              className={`rounded px-3.5 py-1.5 font-semibold transition-colors ${
                budget === value
                  ? 'bg-emerald-500/20 text-emerald-200 ring-1 ring-emerald-500/50'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {value}
            </button>
          ))}
        </div>
        <span className="font-mono text-xs text-slate-400 tabular-nums">{budgetMetaText}</span>
        {eotBadgeText !== null ? (
          <span className="font-mono text-xs text-slate-400 tabular-nums">{eotBadgeText}</span>
        ) : null}
        {eot.nAttack !== null && eot.nBenign !== null ? (
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {t.sampleText(eot.nAttack, eot.nBenign)}
          </span>
        ) : null}
      </div>

      {!eot.present ? (
        <p className="mt-3 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waiting}
        </p>
      ) : (
        <>
          <div className="mt-3 overflow-x-auto rounded-lg border border-[#1F2937] bg-[#0B0F19] p-2">
            <svg
              viewBox={`0 0 ${EOT_W} ${EOT_H}`}
              width="100%"
              className="h-auto min-w-[640px]"
              role="img"
              aria-label={`${t.eotTitle} (${budget}): ${eot.series.map((s) => `${s.key} ${formatExact(s.detAdv)}`).join(', ')}`}
              preserveAspectRatio="xMidYMid meet"
            >
              <title>{`${t.eotTitle} — ${budget} — ${t.detAxis}`}</title>
              {[0, 0.5, 1].map((tick) => (
                <g key={`eot-tick-${tick}`}>
                  <line x1={EOT_L} y1={eotY(tick)} x2={EOT_R} y2={eotY(tick)} stroke="#1F2937" strokeWidth={1} />
                  <text x={EOT_L - 8} y={eotY(tick) + 4} textAnchor="end" fontSize={10} fill="#94A3B8" fontFamily="monospace">
                    {tick}
                  </text>
                </g>
              ))}
              {eot.series.map((series, i) => {
                const centre = EOT_L + (EOT_PLOT_W * (i + 0.5)) / eot.series.length;
                const colour = SERIES_COLOURS[i % SERIES_COLOURS.length];
                const top = series.detAdv !== null ? eotY(series.detAdv) : EOT_B;
                const height = Math.max(0, EOT_B - top);
                return (
                  <g key={series.id} data-series={series.key}>
                    <title>{`${series.top} ${series.bottom} (${series.key}): ${t.detAdv} ${formatExact(series.detAdv)} · ${t.detClean} ${formatExact(series.detClean)} · ${t.rocAdv} ${formatExact(series.rocAdv)}`}</title>
                    <rect x={centre - 46} y={top} width={92} height={height} fill={colour} fillOpacity={0.85} />
                    <text
                      x={centre}
                      y={top - 8}
                      textAnchor="middle"
                      fontSize={12}
                      fontWeight={600}
                      fill={colour}
                      fontFamily="monospace"
                    >
                      {formatPct(series.detAdv, 1)}
                    </text>
                    <text x={centre} y={EOT_B + 20} textAnchor="middle" fontSize={11} fill="#E5E7EB" fontFamily="monospace">
                      {series.top}
                    </text>
                    <text x={centre} y={EOT_B + 36} textAnchor="middle" fontSize={10} fill="#94A3B8" fontFamily="monospace">
                      {series.bottom}
                    </text>
                  </g>
                );
              })}
              <line x1={EOT_L} y1={EOT_B} x2={EOT_R} y2={EOT_B} stroke="#374151" strokeWidth={1.5} />
            </svg>
          </div>

          <h4 className="mt-3 font-mono text-[11px] tracking-[0.18em] text-slate-400 uppercase">
            {t.exactHeading} — {budget}
          </h4>
          <ul className="mt-2 space-y-1.5">
            {eot.series.map((series, i) => {
              const colour = SERIES_COLOURS[i % SERIES_COLOURS.length];
              return (
                <li
                  key={series.id}
                  data-series={series.key}
                  className="flex flex-wrap items-baseline gap-x-3 gap-y-1 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 font-mono text-xs"
                >
                  <span className="inline-flex items-center gap-2 text-slate-100">
                    <span className="size-2.5 shrink-0 rounded-sm" style={{ backgroundColor: colour }} aria-hidden="true" />
                    {series.top} {series.bottom}
                  </span>
                  <span className="text-slate-400">{series.key}</span>
                  <span className="tabular-nums text-slate-300">
                    {t.detAdv} <span className="font-semibold text-slate-50">{formatExact(series.detAdv)}</span>
                    <span className="text-slate-400"> ({formatPct(series.detAdv, 2)})</span>
                  </span>
                  <span className="tabular-nums text-slate-400">
                    {t.detClean} {formatExact(series.detClean)} · {t.rocAdv} {formatExact(series.rocAdv)}
                  </span>
                  <span className="tabular-nums text-slate-400">
                    {t.thresholdLabel} {series.threshold !== null ? series.threshold : '—'}
                  </span>
                </li>
              );
            })}
          </ul>
          {eot.thresholdCal ? (
            <p className="mt-2 font-mono text-[11px] leading-4 text-slate-400">
              {t.thresholdCalLabel} {eot.thresholdCal}
              {eot.derivation ? ` · salt: ${eot.derivation}` : ''}
            </p>
          ) : null}
        </>
      )}

      {/* ---- LODO folds ---- */}
      <h3 className="mt-8 flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        <Activity className="size-4 text-amber-400" aria-hidden="true" />
        {t.lodoTitle}
        {lodo.nFolds !== null ? (
          <span className="rounded-full border border-[#1F2937] bg-[#0B0F19] px-2 py-0.5 text-[10px] text-slate-300 normal-case tabular-nums">
            {lodo.nFolds} {t.foldsWord}
          </span>
        ) : null}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-slate-400">{t.lodoHint}</p>
      <div className="mt-2 flex flex-wrap items-center gap-4 font-mono text-[11px] text-slate-300">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-emerald-500" aria-hidden="true" />
          {t.teacherWord}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-violet-500" aria-hidden="true" />
          {t.tier05Word}
        </span>
        <span className="text-slate-400">{t.lodoAxis}</span>
      </div>

      {!lodo.present || lodo.folds.length === 0 ? (
        <p className="mt-3 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waiting}
        </p>
      ) : (
        <>
          <div className="mt-2 overflow-x-auto rounded-lg border border-[#1F2937] bg-[#0B0F19] p-2">
            <svg
              viewBox={`0 0 ${LODO_W} ${LODO_H}`}
              width="100%"
              className="h-auto min-w-[640px]"
              role="img"
              aria-label={`${t.lodoTitle}: ${lodo.folds.map((f) => `${f.id} ${formatExact(f.teacherRoc)}`).join(', ')}`}
              preserveAspectRatio="xMidYMid meet"
            >
              <title>{t.lodoTitle}</title>
              {[0, 0.5, 1].map((tick) => (
                <g key={`lodo-tick-${tick}`}>
                  <line x1={LODO_L} y1={lodoY(tick)} x2={LODO_R} y2={lodoY(tick)} stroke="#1F2937" strokeWidth={1} />
                  <text x={LODO_L - 8} y={lodoY(tick) + 4} textAnchor="end" fontSize={10} fill="#94A3B8" fontFamily="monospace">
                    {tick}
                  </text>
                </g>
              ))}
              {lodo.folds.map((fold, i) => {
                const centre = LODO_L + lodoGroupW * (i + 0.5);
                const teacherTop = fold.teacherRoc !== null ? lodoY(fold.teacherRoc) : LODO_B;
                const tierTop = fold.tierRoc !== null ? lodoY(fold.tierRoc) : LODO_B;
                return (
                  <g key={`${fold.id}-${i}`} data-fold={fold.id}>
                    <title>{`${fold.id}: ${t.teacherWord} roc_auc ${formatExact(fold.teacherRoc)} · ${t.tier05Word} roc_auc ${formatExact(fold.tierRoc)}`}</title>
                    <rect
                      x={centre - LODO_BAR_W - 3}
                      y={teacherTop}
                      width={LODO_BAR_W}
                      height={Math.max(0, LODO_B - teacherTop)}
                      fill="#10B981"
                      fillOpacity={0.9}
                    />
                    <rect
                      x={centre + 3}
                      y={tierTop}
                      width={LODO_BAR_W}
                      height={Math.max(0, LODO_B - tierTop)}
                      fill="#8B5CF6"
                      fillOpacity={0.9}
                    />
                    <text x={centre - LODO_BAR_W / 2 - 3} y={teacherTop - 6} textAnchor="middle" fontSize={9} fill="#34D399" fontFamily="monospace">
                      {fold.teacherRoc !== null ? fold.teacherRoc.toFixed(3) : '—'}
                    </text>
                    <text x={centre + LODO_BAR_W / 2 + 3} y={tierTop - 6} textAnchor="middle" fontSize={9} fill="#C4B5FD" fontFamily="monospace">
                      {fold.tierRoc !== null ? fold.tierRoc.toFixed(3) : '—'}
                    </text>
                    <text
                      x={centre}
                      y={LODO_B + 18}
                      textAnchor="end"
                      fontSize={9}
                      fill="#CBD5E1"
                      fontFamily="monospace"
                      transform={`rotate(-24 ${centre} ${LODO_B + 18})`}
                    >
                      {fold.id}
                    </text>
                  </g>
                );
              })}
              <line x1={LODO_L} y1={LODO_B} x2={LODO_R} y2={LODO_B} stroke="#374151" strokeWidth={1.5} />
            </svg>
          </div>

          <ul className="mt-2 space-y-1.5">
            {lodo.folds.map((fold, i) => (
              <li
                key={`${fold.id}-exact-${i}`}
                data-fold={fold.id}
                className="flex flex-wrap items-baseline gap-x-3 gap-y-1 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 font-mono text-xs"
              >
                <span className="font-semibold text-slate-100">{fold.id}</span>
                <span className="tabular-nums text-emerald-300">
                  {t.teacherWord} roc_auc {formatExact(fold.teacherRoc)}
                </span>
                <span className="tabular-nums text-violet-300">
                  {t.tier05Word} roc_auc {formatExact(fold.tierRoc)}
                </span>
                <span className="tabular-nums text-slate-400">
                  {t.teacherWord} recall {formatExact(fold.teacherRecall)} · {t.tier05Word} recall{' '}
                  {formatExact(fold.tierRecall)}
                </span>
              </li>
            ))}
          </ul>

          <dl className="mt-3 grid gap-2 font-mono text-xs sm:grid-cols-2 lg:grid-cols-4">
            {macroRows.map((row) => (
              <div key={row.label} className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2">
                <dt className="text-[10px] tracking-wide text-slate-400 uppercase">{row.label}</dt>
                <dd className="mt-0.5 text-base font-semibold text-slate-100 tabular-nums">
                  {formatExact(row.value)}
                </dd>
              </div>
            ))}
          </dl>
        </>
      )}

      {/* ---- Modern scorecard (filterable pills) ---- */}
      <h3 className="mt-8 flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        <Zap className="size-4 text-emerald-400" aria-hidden="true" />
        {t.scorecardTitle}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-slate-400">{t.scorecardHint}</p>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={t.filterLabel}>
          {filterButton('all', t.filterAll)}
          {filterButton('benign', t.filterBenign)}
          {filterButton('attack', t.filterAttacks)}
        </div>
        {scorecard.present ? (
          <span className="ml-auto font-mono text-xs text-slate-400 tabular-nums">
            {t.showingText(visibleScenarios.length, scorecardTotal)} {t.scenariosWord}
          </span>
        ) : null}
      </div>

      {!scorecard.present ? (
        <p className="mt-3 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waiting}
        </p>
      ) : (
        <>
          <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {visibleScenarios.map((entry) => {
              const isBenign = entry.kind === 'benign';
              const label = locale === 'vi' ? entry.vi : entry.en;
              return (
                <article
                  key={entry.key}
                  data-scenario={entry.key}
                  data-kind={entry.kind}
                  tabIndex={0}
                  title={`${label} (${entry.key}): ${formatExact(entry.value)}`}
                  className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2.5 outline-none focus-visible:ring-2 focus-visible:ring-emerald-400/60"
                >
                  <div className="flex items-start justify-between gap-2">
                    <h4 className="text-[13px] leading-4 font-medium text-slate-100">{label}</h4>
                    <span
                      className={`shrink-0 rounded-full border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                        isBenign
                          ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-300'
                          : 'border-red-500/50 bg-red-500/10 text-red-300'
                      }`}
                    >
                      {isBenign ? t.kindBenign : t.kindAttack}
                    </span>
                  </div>
                  <p className="mt-0.5 font-mono text-[10px] break-all text-slate-500">{entry.key}</p>
                  <p className="mt-1.5 flex flex-wrap items-baseline gap-x-2 gap-y-1">
                    <span className="font-mono text-lg leading-5 font-semibold text-slate-50 tabular-nums">
                      {formatExact(entry.value)}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                      {formatPct(entry.value, 2)}
                    </span>
                  </p>
                </article>
              );
            })}
          </div>
          {scorecard.e2eRule ? (
            <p className="mt-3 font-mono text-[11px] leading-4 text-slate-400">
              {t.e2eRuleLabel} {scorecard.e2eRule}
            </p>
          ) : null}
        </>
      )}
    </section>
  );
}

export default RobustnessModernPanel;
