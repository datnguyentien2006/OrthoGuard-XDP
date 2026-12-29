import { useMemo, useState } from 'react';
import { Gauge, ShieldCheck, Timer } from 'lucide-react';
import type { LatencyStats, ReceiptsSummary } from '../engine/ogTypes';
import { getCopy } from '../i18n/copy';
import type { Locale } from '../i18n/copy';

/**
 * Latency & verifier receipts panel — pure responsive SVG (no chart library).
 *
 * Every receipt figure is read live from the `receipts` prop (the shipped
 * `receipts_summary.json`): the 10-trial per-path distributions from
 * `latency_10trial.stats` (min · p25 · IQR · median · p95 · max) and the
 * verifier instruction counts from `verifier.programs`. Both headline ratios
 * (TinyMLP ÷ GBDT median latency and TinyMLP ÷ GBDT verifier insns) are
 * computed from those prop values at render time — no receipt metric is
 * hardcoded, while labelled explanatory constants (the 512 B kernel stack
 * limit) are fixed text, not receipt metrics. That explanatory stack note
 * renders only when receipts are present; the null-receipts placeholder
 * shows no numeric metric literal, and until receipts load the panel shows
 * placeholders instead of figures.
 * Kernel Telemetry palette: panels #111827 · borders #1F2937 ·
 * emerald = GBDT/pass · violet = TinyMLP engine · amber = caution/scope.
 */

export interface LatencyVerifierPanelProps {
  /** UI locale; English is the default when omitted. */
  lang?: Locale;
  /** Shipped receipts summary; figures render as placeholders when null. */
  receipts?: ReceiptsSummary | null;
}

interface PanelCopy {
  title: string;
  subtitle: string;
  latencyTitle: string;
  latencyHint: string;
  trialsBadge: (n: number | null) => string;
  ratioText: (ratio: string, gbdt: string, mlp: string) => string;
  ratioWaiting: string;
  boxLegend: string;
  detailTitle: string;
  detailHint: string;
  min: string;
  p25: string;
  median: string;
  p75: string;
  iqr: string;
  p95: string;
  max: string;
  mean: string;
  n: string;
  verifierTitle: string;
  verifierHint: string;
  insnsWord: string;
  verifierRatioText: (approx: string, ratio: string, mlp: string, gbdt: string) => string;
  verifierRatioWaiting: string;
  stackNote: string;
  totalLabel: string;
  honestyLabel: string;
  waiting: string;
}

const COPY: Record<Locale, PanelCopy> = {
  en: {
    title: 'Latency & verifier receipts',
    subtitle:
      'Per-path latency distributions and verified instruction counts, read live from receipts_summary.json — hover or focus a box to inspect its exact statistics.',
    latencyTitle: 'Latency per path — box/whisker',
    latencyHint: '10-trial kernel durations per receipts latency path (ns/pkt).',
    trialsBadge: (n) => `${n !== null ? n : '—'} trials · ns/pkt`,
    ratioText: (ratio, gbdt, mlp) =>
      `TinyMLP median is ${ratio}× the GBDT-MTD median (${mlp} ÷ ${gbdt} ns/pkt)`,
    ratioWaiting: 'TinyMLP ÷ GBDT median ratio appears when receipts load.',
    boxLegend: 'Box = p25–p75 (IQR) · line = median · whisker = min–max · diamond = p95',
    detailTitle: 'Path details',
    detailHint: 'Hover or focus a box to inspect min · p25 · median · p75 · IQR · p95 · max.',
    min: 'min',
    p25: 'p25',
    median: 'median',
    p75: 'p75',
    iqr: 'IQR',
    p95: 'p95',
    max: 'max',
    mean: 'mean',
    n: 'n',
    verifierTitle: 'Verifier programs — verified instructions',
    verifierHint: 'Verified insns per BPF program from verifier.programs.',
    insnsWord: 'verified insns',
    verifierRatioText: (approx, ratio, mlp, gbdt) =>
      `TinyMLP verifier size is ~${approx}× GBDT (${ratio}× = ${mlp} ÷ ${gbdt} ${'insns'})`,
    verifierRatioWaiting: 'TinyMLP ÷ GBDT verifier ratio appears when receipts load.',
    stackNote:
      'Stack proxy ≤ 512 B — static r10-offset proxy ceiling, not the verifier insns number.',
    totalLabel: 'Total verified insns',
    honestyLabel: 'Latency scope honesty (receipts):',
    waiting: 'Waiting for receipts_summary.json — figures appear once it loads.',
  },
  vi: {
    title: 'Receipts latency & verifier',
    subtitle:
      'Phân phối latency theo từng đường dẫn và số chỉ thị đã verifier, đọc trực tiếp từ receipts_summary.json — di chuột hoặc focus vào một box để xem thống kê chính xác.',
    latencyTitle: 'Latency theo đường dẫn — box/whisker',
    latencyHint: 'Thời lượng kernel của các lượt chạy thử theo từng đường receipts (ns/pkt).',
    trialsBadge: (n) => `${n !== null ? n : '—'} lượt chạy thử · ns/pkt`,
    ratioText: (ratio, gbdt, mlp) =>
      `Median TinyMLP gấp ${ratio}× median GBDT-MTD (${mlp} ÷ ${gbdt} ns/pkt)`,
    ratioWaiting: 'Tỉ lệ median TinyMLP ÷ GBDT sẽ hiện khi receipts tải xong.',
    boxLegend: 'Hộp = p25–p75 (IQR) · vạch = median · râu = min–max · kim cương = p95',
    detailTitle: 'Chi tiết đường dẫn',
    detailHint: 'Di chuột hoặc focus vào một box để xem min · p25 · median · p75 · IQR · p95 · max.',
    min: 'min',
    p25: 'p25',
    median: 'median',
    p75: 'p75',
    iqr: 'IQR',
    p95: 'p95',
    max: 'max',
    mean: 'mean',
    n: 'n',
    verifierTitle: 'Chương trình verifier — chỉ thị đã kiểm chứng',
    verifierHint: 'Số insns đã verifier của từng chương trình BPF từ verifier.programs.',
    insnsWord: 'insns đã verifier',
    verifierRatioText: (approx, ratio, mlp, gbdt) =>
      `Kích thước verifier của TinyMLP là ~${approx}× GBDT (${ratio}× = ${mlp} ÷ ${gbdt} insns)`,
    verifierRatioWaiting: 'Tỉ lệ verifier TinyMLP ÷ GBDT sẽ hiện khi receipts tải xong.',
    stackNote:
      'Stack proxy ≤ 512 B — trần proxy tĩnh r10-offset, không phải số insns của verifier.',
    totalLabel: 'Tổng insns đã verifier',
    honestyLabel: 'Phạm vi latency trung thực (receipts):',
    waiting: 'Đang chờ receipts_summary.json — số liệu sẽ hiện khi tải xong.',
  },
};

/* Receipt path keys, in display order. Values always come from the prop. */
const PATH_ORDER = [
  'entry_cached_drop',
  'entry_cached_pass(amortized)',
  'tier05',
  'tier1_clear_benign',
  'tier1_to_t2_gbdt_mtd',
  'tier1_to_t2_tinymlp',
  'tc_egress',
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function finiteNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function formatInt(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}

function formatNs(value: number): string {
  return value.toLocaleString('en-US', {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  });
}

/* Kernel Telemetry semantic colours, keyed only by path/program name. */
function colourFor(name: string): string {
  const key = name.toLowerCase();
  if (key.includes('mlp') || key.includes('tinymlp')) return '#8B5CF6';
  if (key.includes('gbdt')) return '#10B981';
  if (key.includes('tc_') || key.includes('egress') || key.includes('t05') || key.includes('tier05'))
    return '#F59E0B';
  if (key.includes('tier1')) return '#34D399';
  return '#94A3B8';
}

interface LatRow {
  path: string;
  stats: LatencyStats;
}

export function LatencyVerifierPanel({ lang, receipts }: LatencyVerifierPanelProps) {
  const locale: Locale = lang === 'vi' ? 'vi' : 'en';
  const t = COPY[locale];
  const shared = getCopy(locale);
  const [activePath, setActivePath] = useState<string | null>(null);

  const rows = useMemo<LatRow[]>(() => {
    const stats = receipts?.latency_10trial?.stats;
    if (!isRecord(stats)) return [];
    const latencyRec = isRecord(receipts?.latency_10trial)
      ? (receipts.latency_10trial as Record<string, unknown>)
      : null;
    const methodRec = isRecord(latencyRec?.['method']) ? latencyRec['method'] : null;
    const pathsRaw = methodRec?.['paths'];
    const fromMethod = Array.isArray(pathsRaw)
      ? pathsRaw.filter((p): p is string => typeof p === 'string')
      : [];
    const ordered = fromMethod.length > 0 ? fromMethod : [...PATH_ORDER];
    const seen = new Set<string>();
    const out: LatRow[] = [];
    for (const path of ordered) {
      if (seen.has(path)) continue;
      seen.add(path);
      const raw: unknown = stats[path];
      if (!isRecord(raw)) continue;
      const min = finiteNumber(raw['min']);
      const median = finiteNumber(raw['median']);
      const max = finiteNumber(raw['max']);
      if (min === null || median === null || max === null) continue;
      const p25 = finiteNumber(raw['p25']) ?? median;
      const p75 = finiteNumber(raw['p75']) ?? median;
      const iqr = finiteNumber(raw['iqr']) ?? Math.max(0, p75 - p25);
      const p95 = finiteNumber(raw['p95']) ?? max;
      const mean = finiteNumber(raw['mean']) ?? median;
      const n = finiteNumber(raw['n']) ?? 0;
      out.push({ path, stats: { min, p25, p75, median, mean, p95, max, iqr, n } });
    }
    return out;
  }, [receipts]);

  const trials = useMemo<number | null>(() => {
    const latencyRec = isRecord(receipts?.latency_10trial)
      ? (receipts.latency_10trial as Record<string, unknown>)
      : null;
    const methodRec = isRecord(latencyRec?.['method']) ? latencyRec['method'] : null;
    return finiteNumber(methodRec?.['trials']) ?? (rows[0] ? rows[0].stats.n : null);
  }, [receipts, rows]);

  const programs = useMemo(() => {
    const list = receipts?.verifier?.programs ?? [];
    return list
      .filter((p) => typeof p?.name === 'string' && finiteNumber(p.verified_insns) !== null)
      .slice()
      .sort((a, b) => a.index - b.index);
  }, [receipts]);

  const gbdtMedian = rows.find((r) => r.path === 'tier1_to_t2_gbdt_mtd')?.stats.median ?? null;
  const mlpMedian = rows.find((r) => r.path === 'tier1_to_t2_tinymlp')?.stats.median ?? null;
  const latencyRatio =
    gbdtMedian !== null && mlpMedian !== null && gbdtMedian > 0
      ? mlpMedian / gbdtMedian
      : null;
  const latencyRatioText =
    latencyRatio !== null && gbdtMedian !== null && mlpMedian !== null
      ? t.ratioText(latencyRatio.toFixed(2), formatNs(gbdtMedian), formatNs(mlpMedian))
      : t.ratioWaiting;

  const gbdtInsns =
    programs.find((p) => p.name.toLowerCase().includes('gbdt'))?.verified_insns ?? null;
  const mlpInsns =
    programs.find((p) => p.name.toLowerCase().includes('mlp'))?.verified_insns ?? null;
  const verifierRatio =
    gbdtInsns !== null && mlpInsns !== null && gbdtInsns > 0 ? mlpInsns / gbdtInsns : null;
  const verifierRatioText =
    verifierRatio !== null && gbdtInsns !== null && mlpInsns !== null
      ? t.verifierRatioText(
          String(Math.round(verifierRatio)),
          verifierRatio.toFixed(2),
          formatInt(mlpInsns),
          formatInt(gbdtInsns),
        )
      : t.verifierRatioWaiting;

  const totalInsns = finiteNumber(receipts?.verifier?.total_verified_insns);
  const honestyRaw: unknown = receipts?.scope?.latency?.honesty;
  const honesty = typeof honestyRaw === 'string' && honestyRaw.length > 0 ? honestyRaw : null;

  const preferredPath =
    rows.find((r) => r.path === 'tier1_to_t2_gbdt_mtd')?.path ?? rows[0]?.path ?? null;
  const activeRow =
    rows.find((r) => r.path === (activePath ?? preferredPath)) ?? rows[0] ?? null;

  const detailString = (row: LatRow): string =>
    `${row.path}: ${t.min} ${formatNs(row.stats.min)} · ${t.p25} ${formatNs(row.stats.p25)} · ${t.median} ${formatNs(row.stats.median)} · ${t.p75} ${formatNs(row.stats.p75)} · ${t.iqr} ${formatNs(row.stats.iqr)} · ${t.p95} ${formatNs(row.stats.p95)} · ${t.max} ${formatNs(row.stats.max)} ns/pkt`;

  /* --- Latency box/whisker geometry (horizontal, linear ns/pkt scale) --- */
  const LAT_W = 760;
  const LAT_PLOT_L = 248;
  const LAT_PLOT_R = 736;
  const LAT_PLOT_W = LAT_PLOT_R - LAT_PLOT_L;
  const LAT_ROW_H = 46;
  const LAT_TOP = 14;
  const latGlobalMax = rows.reduce((m, r) => Math.max(m, r.stats.max), 0);
  const latAxisMax = Math.max(1, Math.ceil((latGlobalMax * 1.06) / 50) * 50);
  const latH = LAT_TOP + Math.max(rows.length, 1) * LAT_ROW_H + 38;
  const latX = (v: number): number => LAT_PLOT_L + (Math.min(Math.max(v, 0), latAxisMax) / latAxisMax) * LAT_PLOT_W;
  const latTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => latAxisMax * f);

  /* --- Verifier bar geometry (horizontal, linear insns scale) --- */
  const VER_W = 760;
  const VER_PLOT_L = 196;
  const VER_PLOT_R = 560;
  const VER_PLOT_W = VER_PLOT_R - VER_PLOT_L;
  const VER_ROW_H = 38;
  const VER_TOP = 12;
  const verGlobalMax = programs.reduce((m, p) => Math.max(m, p.verified_insns), 0);
  const verAxisMax = Math.max(1, Math.ceil((verGlobalMax * 1.06) / 100) * 100);
  const verH = VER_TOP + Math.max(programs.length, 1) * VER_ROW_H + 30;
  const verX = (v: number): number =>
    VER_PLOT_L + (Math.min(Math.max(v, 0), verAxisMax) / verAxisMax) * VER_PLOT_W;

  const detailFields: { label: string; value: string }[] = activeRow
    ? [
        { label: t.min, value: formatNs(activeRow.stats.min) },
        { label: t.p25, value: formatNs(activeRow.stats.p25) },
        { label: t.median, value: formatNs(activeRow.stats.median) },
        { label: t.p75, value: formatNs(activeRow.stats.p75) },
        { label: t.iqr, value: formatNs(activeRow.stats.iqr) },
        { label: t.p95, value: formatNs(activeRow.stats.p95) },
        { label: t.max, value: formatNs(activeRow.stats.max) },
        { label: t.mean, value: formatNs(activeRow.stats.mean) },
        { label: t.n, value: String(activeRow.stats.n) },
      ]
    : [];

  return (
    <section
      data-testid="latency-verifier-panel"
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <Timer className="size-5 text-emerald-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
        </div>
        <span className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-1.5 font-mono text-xs text-slate-300">
          {t.trialsBadge(trials)}
        </span>
      </div>

      {/* Exact WSL2 generic-XDP scope banner + verbatim receipts honesty */}
      <p
        tabIndex={0}
        title={shared.tooltips.scope}
        className="mt-4 border-l-2 border-amber-400 bg-amber-400/5 px-3 py-2 font-mono text-xs leading-5 text-amber-200"
      >
        {shared.hero.scopeNote}
      </p>
      {honesty ? (
        <p className="mt-2 font-mono text-[11px] leading-4 text-slate-400">
          {t.honestyLabel} {honesty}
        </p>
      ) : null}

      {/* Median ratio callout — computed from the prop; no receipt metric is hardcoded */}
      <div className="mt-4 flex flex-wrap items-center gap-3 rounded-lg border border-violet-500/40 bg-violet-500/10 px-4 py-3">
        <Gauge className="size-5 shrink-0 text-violet-300" aria-hidden="true" />
        <p className="font-mono text-sm font-semibold text-violet-100">{latencyRatioText}</p>
      </div>

      {/* Latency box/whisker chart */}
      <h3 className="mt-6 flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        <Timer className="size-4 text-amber-400" aria-hidden="true" />
        {t.latencyTitle}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-slate-400">{t.latencyHint}</p>

      {rows.length === 0 ? (
        <p className="mt-3 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waiting}
        </p>
      ) : (
        <>
          <div className="mt-3 overflow-x-auto rounded-lg border border-[#1F2937] bg-[#0B0F19] p-2">
            <svg
              viewBox={`0 0 ${LAT_W} ${latH}`}
              width="100%"
              className="h-auto min-w-[640px]"
              role="img"
              aria-label={`${t.latencyTitle} — ${rows.map((r) => r.path).join(', ')}`}
              preserveAspectRatio="xMidYMid meet"
            >
              <title>{t.latencyTitle}</title>
              {latTicks.map((tick) => (
                <g key={`tick-${tick}`}>
                  <line
                    x1={latX(tick)}
                    y1={LAT_TOP - 4}
                    x2={latX(tick)}
                    y2={LAT_TOP + rows.length * LAT_ROW_H}
                    stroke="#1F2937"
                    strokeWidth={1}
                  />
                  <text
                    x={latX(tick)}
                    y={latH - 10}
                    textAnchor="middle"
                    fontSize={10}
                    fill="#94A3B8"
                    fontFamily="monospace"
                  >
                    {formatInt(tick)}
                  </text>
                </g>
              ))}
              {rows.map((row, i) => {
                const cy = LAT_TOP + i * LAT_ROW_H + LAT_ROW_H / 2;
                const colour = colourFor(row.path);
                const isActive = activeRow?.path === row.path;
                const boxX = latX(Math.min(row.stats.p25, row.stats.p75));
                const boxW = Math.max(1, Math.abs(latX(row.stats.p75) - latX(row.stats.p25)));
                const p95x = latX(row.stats.p95);
                return (
                  <g
                    key={row.path}
                    data-path={row.path}
                    tabIndex={0}
                    role="img"
                    aria-label={detailString(row)}
                    className="cursor-pointer outline-none"
                    onMouseEnter={() => setActivePath(row.path)}
                    onMouseOver={() => setActivePath(row.path)}
                    onFocus={() => setActivePath(row.path)}
                    onClick={() => setActivePath(row.path)}
                  >
                    <title>{detailString(row)}</title>
                    <line
                      x1={latX(row.stats.min)}
                      y1={cy}
                      x2={latX(row.stats.max)}
                      y2={cy}
                      stroke={colour}
                      strokeWidth={1.5}
                    />
                    <line
                      x1={latX(row.stats.min)}
                      y1={cy - 7}
                      x2={latX(row.stats.min)}
                      y2={cy + 7}
                      stroke={colour}
                      strokeWidth={1.5}
                    />
                    <line
                      x1={latX(row.stats.max)}
                      y1={cy - 7}
                      x2={latX(row.stats.max)}
                      y2={cy + 7}
                      stroke={colour}
                      strokeWidth={1.5}
                    />
                    <rect
                      x={boxX}
                      y={cy - 10}
                      width={boxW}
                      height={20}
                      fill={colour}
                      fillOpacity={0.28}
                      stroke={colour}
                      strokeWidth={isActive ? 2.5 : 1.5}
                    />
                    <line
                      x1={latX(row.stats.median)}
                      y1={cy - 10}
                      x2={latX(row.stats.median)}
                      y2={cy + 10}
                      stroke="#F8FAFC"
                      strokeWidth={2.5}
                    />
                    <polygon
                      points={`${p95x},${cy - 7} ${p95x + 6},${cy} ${p95x},${cy + 7} ${p95x - 6},${cy}`}
                      fill="#F59E0B"
                    />
                    <text
                      x={LAT_PLOT_L - 8}
                      y={cy + 4}
                      textAnchor="end"
                      fontSize={10}
                      fill="#CBD5E1"
                      fontFamily="monospace"
                    >
                      {row.path}
                    </text>
                    <text
                      x={latX(row.stats.median)}
                      y={cy - 14}
                      textAnchor="middle"
                      fontSize={10}
                      fill="#E5E7EB"
                      fontFamily="monospace"
                    >
                      {formatNs(row.stats.median)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
          <p className="mt-2 font-mono text-[11px] text-slate-400">{t.boxLegend}</p>

          {/* Hover/focus detail panel (aria-live) */}
          <div
            aria-live="polite"
            className="mt-3 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4"
          >
            <h4 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.detailTitle}
              {activeRow ? <span className="ml-2 text-emerald-300 normal-case">{activeRow.path}</span> : null}
            </h4>
            <p className="mt-1 font-mono text-[11px] text-slate-400">{t.detailHint}</p>
            {activeRow ? (
              <dl className="mt-3 grid grid-cols-3 gap-2 font-mono text-xs sm:grid-cols-5 lg:grid-cols-9">
                {detailFields.map((field) => (
                  <div
                    key={field.label}
                    className="rounded border border-[#1F2937] bg-[#111827] px-2 py-1.5 text-center"
                  >
                    <dt className="text-[10px] tracking-wide text-slate-400 uppercase">{field.label}</dt>
                    <dd className="mt-0.5 font-semibold text-slate-100 tabular-nums">{field.value}</dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="mt-2 font-mono text-xs text-slate-400">{t.waiting}</p>
            )}
          </div>

          {/* Exact per-path statistics table */}
          <div className="mt-3 overflow-x-auto rounded-lg border border-[#1F2937] bg-[#0B0F19]">
            <table className="w-full min-w-[720px] text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-[#1F2937] text-slate-400">
                  <th className="px-3 py-2 font-medium">{t.detailTitle}</th>
                  <th className="px-3 py-2 font-medium">{t.min}</th>
                  <th className="px-3 py-2 font-medium">{t.p25}</th>
                  <th className="px-3 py-2 font-medium">{t.median}</th>
                  <th className="px-3 py-2 font-medium">{t.p75}</th>
                  <th className="px-3 py-2 font-medium">{t.iqr}</th>
                  <th className="px-3 py-2 font-medium">{t.p95}</th>
                  <th className="px-3 py-2 font-medium">{t.max}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr
                    key={row.path}
                    data-path={row.path}
                    tabIndex={0}
                    onMouseEnter={() => setActivePath(row.path)}
                    onMouseOver={() => setActivePath(row.path)}
                    onFocus={() => setActivePath(row.path)}
                    className={`border-b border-[#1F2937]/60 last:border-0 ${
                      activeRow?.path === row.path ? 'bg-violet-500/10 text-violet-100' : 'text-slate-300'
                    }`}
                  >
                    <td className="px-3 py-2">{row.path}</td>
                    <td className="px-3 py-2 tabular-nums">{formatNs(row.stats.min)}</td>
                    <td className="px-3 py-2 tabular-nums">{formatNs(row.stats.p25)}</td>
                    <td className="px-3 py-2 font-semibold tabular-nums">{formatNs(row.stats.median)}</td>
                    <td className="px-3 py-2 tabular-nums">{formatNs(row.stats.p75)}</td>
                    <td className="px-3 py-2 tabular-nums">{formatNs(row.stats.iqr)}</td>
                    <td className="px-3 py-2 tabular-nums">{formatNs(row.stats.p95)}</td>
                    <td className="px-3 py-2 tabular-nums">{formatNs(row.stats.max)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* Verifier programs */}
      <h3 className="mt-6 flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        <ShieldCheck className="size-4 text-emerald-400" aria-hidden="true" />
        {t.verifierTitle}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-slate-400">{t.verifierHint}</p>

      <div className="mt-3 flex flex-wrap items-center gap-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3">
        <ShieldCheck className="size-5 shrink-0 text-emerald-300" aria-hidden="true" />
        <p className="font-mono text-sm font-semibold text-emerald-100">{verifierRatioText}</p>
        {totalInsns !== null ? (
          <p className="ml-auto font-mono text-xs text-emerald-200/80 tabular-nums">
            {t.totalLabel}: {formatInt(totalInsns)}
          </p>
        ) : null}
      </div>
      {/* Explanatory fixed text (512 B kernel stack limit), not a receipt
          metric — rendered only when receipts are present so the
          null-receipts placeholder shows no numeric metric literal. */}
      {receipts != null ? (
        <p className="mt-2 border-l-2 border-slate-500 bg-[#0B0F19] px-3 py-1.5 font-mono text-[11px] leading-4 text-slate-300">
          {t.stackNote}
        </p>
      ) : null}

      {programs.length === 0 ? (
        <p className="mt-3 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waiting}
        </p>
      ) : (
        <div className="mt-3 overflow-x-auto rounded-lg border border-[#1F2937] bg-[#0B0F19] p-2">
          <svg
            viewBox={`0 0 ${VER_W} ${verH}`}
            width="100%"
            className="h-auto min-w-[620px]"
            role="img"
            aria-label={`${t.verifierTitle}: ${programs.map((p) => `${p.name} ${formatInt(p.verified_insns)}`).join(', ')}`}
            preserveAspectRatio="xMidYMid meet"
          >
            <title>{t.verifierTitle}</title>
            {programs.map((program, i) => {
              const cy = VER_TOP + i * VER_ROW_H + VER_ROW_H / 2;
              const colour = colourFor(program.name);
              const w = Math.max(1, verX(program.verified_insns) - VER_PLOT_L);
              return (
                <g key={`${program.index}-${program.name}`} data-program={program.name}>
                  <title>{`${program.name}: ${formatInt(program.verified_insns)} ${t.insnsWord}`}</title>
                  <text
                    x={VER_PLOT_L - 8}
                    y={cy + 4}
                    textAnchor="end"
                    fontSize={11}
                    fill="#CBD5E1"
                    fontFamily="monospace"
                  >
                    {program.name}
                  </text>
                  <rect x={VER_PLOT_L} y={cy - 9} width={w} height={18} fill={colour} fillOpacity={0.85} />
                  <text
                    x={verX(program.verified_insns) + 8}
                    y={cy + 4}
                    fontSize={11}
                    fill="#E5E7EB"
                    fontFamily="monospace"
                    fontWeight={600}
                  >
                    {formatInt(program.verified_insns)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </section>
  );
}

export default LatencyVerifierPanel;
