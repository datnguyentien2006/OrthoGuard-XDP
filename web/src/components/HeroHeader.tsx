import { useState } from 'react';
import {
  Activity,
  Braces,
  Gauge,
  Languages,
  Network,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
  Timer,
  Zap,
} from 'lucide-react';
import type { ReceiptsSummary } from '../engine/ogTypes';
import { DEFAULT_LOCALE, getCopy } from '../i18n/copy';
import type { Locale, ScenarioId } from '../i18n/copy';
import {
  BPF_HARNESS_PARITY_COUNTER,
  JS_C_PARITY_COUNTER,
  PYTHON_C_PARITY_COUNTER,
} from '../receiptCounters';

/**
 * Kernel Telemetry hero header.
 *
 * - Sticky title bar: brand, ABI v2 badge, section nav, EN|VI toggle.
 * - Hero block: title, subtitle, the WSL2 scope note, four receipt-derived
 *   KPI cards (GBDT median, TinyMLP/GBDT ratio, parity counters, reloads) and
 *   the DNS Tunnel / CDN DNS / Fast Portscan quick-launch buttons.
 *
 * Latency medians and reloads are read from receipts_summary.json; they show
 * an em dash until that JSON is loaded (no hardcoded metric fallback).
 * Parity counters are imported from ../receiptCounters (sourced there from
 * their own receipts, not receipts_summary.json) and likewise show an em
 * dash until receipts have loaded.
 */

export interface HeroHeaderProps {
  /** Controlled locale; omit for uncontrolled (internal EN-default state). */
  lang?: Locale;
  onLangChange?: (lang: Locale) => void;
  receipts?: ReceiptsSummary | null;
  loading?: boolean;
  error?: string | null;
  activeScenarioId?: ScenarioId | string | null;
  onQuickLaunch?: (scenarioId: ScenarioId) => void;
}

type IconType = typeof Activity;

interface Kpi {
  id: string;
  label: string;
  value: string;
  secondaryValue?: string;
  tertiaryValue?: string;
  unit: string;
  hint: string;
  tooltip: string;
  valueClass: string;
  icon: IconType;
}

interface QuickLaunch {
  id: ScenarioId;
  label: string;
  tooltip: string;
  icon: IconType;
  className: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function latencyMedian(receipts: ReceiptsSummary | null | undefined, path: string): number | null {
  const stats = receipts?.latency_10trial?.stats;
  if (!isRecord(stats)) return null;
  const entry = stats[path];
  if (!isRecord(entry)) return null;
  const median = entry['median'];
  return typeof median === 'number' && Number.isFinite(median) ? median : null;
}

function reloadsTotal(receipts: ReceiptsSummary | null | undefined): number | null {
  const live = receipts?.['live_redteam'];
  if (!isRecord(live)) return null;
  let total: number | null = null;
  for (const key of ['r5', 'r6'] as const) {
    const scenario = live[key];
    if (isRecord(scenario) && typeof scenario['reloads'] === 'number') {
      total = (total ?? 0) + (scenario['reloads'] as number);
    }
  }
  return total;
}

function formatNs(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

export function HeroHeader({
  lang: langProp,
  onLangChange,
  receipts,
  loading = false,
  error = null,
  activeScenarioId = null,
  onQuickLaunch,
}: HeroHeaderProps) {
  const [internalLang, setInternalLang] = useState<Locale>(DEFAULT_LOCALE);
  const lang = langProp ?? internalLang;
  const t = getCopy(lang);

  const handleLangChange = (next: Locale) => {
    setInternalLang(next);
    onLangChange?.(next);
  };

  const handleQuickLaunch = (scenarioId: ScenarioId) => {
    onQuickLaunch?.(scenarioId);
    if (typeof document === 'undefined') return;
    const target = document.getElementById('cascade');
    if (!target) return;
    target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    target.focus({ preventScroll: true });
  };

  const gbdtNs = latencyMedian(receipts, 'tier1_to_t2_gbdt_mtd');
  const mlpNs = latencyMedian(receipts, 'tier1_to_t2_tinymlp');
  const ratio =
    gbdtNs !== null && mlpNs !== null && gbdtNs > 0
      ? (mlpNs / gbdtNs).toFixed(2)
      : null;
  const reloads = reloadsTotal(receipts);

  const kpis: Kpi[] = [
    {
      id: 'latency-gbdt',
      label: t.kpis.latencyLabel,
      value: gbdtNs !== null ? formatNs(gbdtNs) : '—',
      unit: t.kpis.latencyUnit,
      hint: t.kpis.latencyHint,
      tooltip: t.tooltips.latency,
      valueClass: 'text-emerald-400',
      icon: Timer,
    },
    {
      id: 'ratio-mlp-gbdt',
      label: t.kpis.ratioLabel,
      value: ratio ?? '—',
      unit: t.kpis.ratioUnit,
      hint: t.kpis.ratioHint,
      tooltip: t.tooltips.ratio,
      valueClass: 'text-violet-400',
      icon: Gauge,
    },
    {
      id: 'receipt-counters',
      label: t.kpis.countersLabel,
      value: receipts ? PYTHON_C_PARITY_COUNTER.value : '—',
      secondaryValue: receipts ? BPF_HARNESS_PARITY_COUNTER.value : '—',
      tertiaryValue: receipts ? JS_C_PARITY_COUNTER.value : '—',
      unit: t.kpis.countersUnit,
      hint: t.kpis.countersHint,
      tooltip: t.tooltips.counters,
      valueClass: 'text-emerald-400',
      icon: ShieldCheck,
    },
    {
      id: 'reloads',
      label: t.kpis.reloadsLabel,
      value: reloads !== null ? String(reloads) : '—',
      unit: t.kpis.reloadsUnit,
      hint: t.kpis.reloadsHint,
      tooltip: t.tooltips.reloads,
      valueClass: 'text-amber-400',
      icon: RefreshCw,
    },
  ];

  const launches: QuickLaunch[] = [
    {
      id: 'dns_tunneling_attack',
      label: t.quickLaunch.dnsTunnel.label,
      tooltip: t.quickLaunch.dnsTunnel.tooltip,
      icon: Network,
      className:
        'border-red-500/40 bg-red-500/10 text-red-200 hover:bg-red-500/20',
    },
    {
      id: 'benign_cdn_dns',
      label: t.quickLaunch.cdnDns.label,
      tooltip: t.quickLaunch.cdnDns.tooltip,
      icon: Activity,
      className:
        'border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20',
    },
    {
      id: 'fast_multi_port_scan',
      label: t.quickLaunch.fastPortscan.label,
      tooltip: t.quickLaunch.fastPortscan.tooltip,
      icon: ScanSearch,
      className:
        'border-amber-500/40 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20',
    },
  ];

  const navItems = [
    { href: '#overview', label: t.nav.overview },
    { href: '#cascade', label: t.nav.cascade },
    { href: '#scenarios', label: t.nav.scenarios },
    // Keep the #receipts jump link (App renders ReceiptsDashboard inside
    // id="receipts") and give it the localized Receipts Dashboard tooltip.
    {
      href: '#receipts',
      label: t.nav.receipts,
      tooltip: t.receiptsDashboard.navTooltip,
    },
    { href: '#abi', label: t.nav.abi },
  ] as const;

  return (
    <>
      {/* Sticky title bar */}
      <header className="sticky top-0 z-40 border-b border-[#1F2937] bg-[#0B0F19]/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 sm:px-6 lg:px-8">
          <a href="#overview" className="flex min-w-0 max-w-full items-center gap-3">
            <span className="grid size-9 shrink-0 place-items-center rounded-md border border-emerald-500/40 bg-emerald-500/10 text-emerald-400">
              <ShieldCheck className="size-5" aria-hidden="true" />
            </span>
            <span className="min-w-0">
              <span className="block font-mono text-base font-semibold tracking-tight break-words text-slate-50">
                OrthoGuard-XDP
              </span>
              <span className="block text-[11px] tracking-[0.18em] break-words text-slate-400 uppercase">
                {t.hero.eyebrow}
              </span>
            </span>
          </a>

          <span
            tabIndex={0}
            title={t.abi.tooltip}
            className="inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-full border border-violet-500/40 bg-violet-500/10 px-2.5 py-1 font-mono text-[11px] font-medium break-words text-violet-300"
          >
            <Braces className="size-3.5" aria-hidden="true" />
            {t.abi.badge}
          </span>

          <nav
            aria-label={t.nav.ariaLabel}
            className="order-3 flex w-full min-w-0 flex-wrap items-center gap-x-1 gap-y-1 lg:order-none lg:w-auto lg:flex-1"
          >
            {navItems.map((item) => (
              <a
                key={item.href}
                href={item.href}
                title={'tooltip' in item ? item.tooltip : undefined}
                className="max-w-full rounded-md px-2.5 py-1.5 font-mono text-xs tracking-wide break-words text-slate-300 uppercase transition-colors hover:bg-[#111827] hover:text-emerald-300"
              >
                {item.label}
              </a>
            ))}
          </nav>

          <div
            role="group"
            aria-label={t.language.toggleAria}
            className="ml-auto flex max-w-full min-w-0 items-center gap-2"
          >
            {loading ? (
              <span
                role="status"
                className="hidden font-mono text-[11px] text-slate-400 sm:inline"
              >
                {t.data.loading}
              </span>
            ) : null}
            {error ? (
              <span
                role="alert"
                title={error}
                className="hidden max-w-56 truncate rounded-md border border-red-500/40 bg-red-500/10 px-2 py-1 font-mono text-[11px] text-red-300 sm:inline"
              >
                {t.data.errorTitle}
              </span>
            ) : null}
            <Languages className="size-4 text-slate-400" aria-hidden="true" />
            <div className="flex rounded-md border border-[#1F2937] bg-[#111827] p-0.5 font-mono text-xs">
              {(['en', 'vi'] as const).map((locale) => (
                <button
                  key={locale}
                  type="button"
                  aria-pressed={lang === locale}
                  aria-label={locale === 'en' ? t.language.enTooltip : t.language.viTooltip}
                  title={locale === 'en' ? t.language.enTooltip : t.language.viTooltip}
                  onClick={() => handleLangChange(locale)}
                  className={`rounded px-2.5 py-1 transition-colors ${
                    lang === locale
                      ? 'bg-emerald-500/15 font-semibold text-emerald-300'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {locale === 'en' ? 'EN' : 'VI'}
                </button>
              ))}
            </div>
          </div>
        </div>
      </header>

      {/* Hero block */}
      <section className="border-b border-[#1F2937] bg-[#0B0F19]">
        <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
          <p className="font-mono text-xs tracking-[0.22em] text-emerald-400 uppercase">
            {t.hero.eyebrow}
          </p>
          <h1 className="mt-2 max-w-3xl text-3xl font-semibold tracking-tight text-slate-50 sm:text-4xl">
            {t.hero.title}
          </h1>
          <p className="mt-3 max-w-3xl text-sm leading-6 text-slate-400 sm:text-base">
            {t.hero.subtitle}
          </p>

          <p
            tabIndex={0}
            title={t.tooltips.scope}
            className="mt-4 max-w-3xl border-l-2 border-amber-400 bg-amber-400/5 px-3 py-2 font-mono text-xs leading-5 text-amber-200"
          >
            {t.hero.scopeNote}
          </p>

          <div className="mt-8 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
            <h2 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.kpis.heading}
            </h2>
            <p className="font-mono text-[11px] text-slate-400">
              {receipts ? t.kpis.sourceLoaded : t.kpis.sourceFallback}
            </p>
          </div>

          <dl className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {kpis.map((kpi) => {
              const Icon = kpi.icon;
              return (
                <div
                  key={kpi.id}
                  data-kpi={kpi.id}
                  tabIndex={0}
                  title={kpi.tooltip}
                  className="min-w-0 rounded-lg border border-[#1F2937] bg-[#111827] p-4 outline-none focus-visible:ring-2 focus-visible:ring-emerald-400/60"
                >
                  <dt className="flex items-center gap-2 text-[11px] font-medium tracking-wide text-slate-400 uppercase">
                    <Icon className={`size-4 ${kpi.valueClass}`} aria-hidden="true" />
                    {kpi.label}
                  </dt>
                  <dd className="mt-2 flex flex-wrap items-baseline gap-x-2 gap-y-1">
                    <span
                      className={`max-w-full font-mono text-2xl font-semibold break-words tabular-nums ${kpi.valueClass}`}
                    >
                      {kpi.value}
                    </span>
                    {kpi.secondaryValue ? (
                      <span className="font-mono text-lg font-medium text-slate-400 tabular-nums">
                        {kpi.secondaryValue}
                      </span>
                    ) : null}
                    {kpi.tertiaryValue ? (
                      <span className="font-mono text-lg font-medium text-slate-400 tabular-nums">
                        {kpi.tertiaryValue}
                      </span>
                    ) : null}
                    <span className="font-mono text-xs text-slate-400">{kpi.unit}</span>
                  </dd>
                  <p className="mt-1.5 font-mono text-[11px] leading-4 text-slate-400">
                    {kpi.hint}
                  </p>
                </div>
              );
            })}
          </dl>

          <div className="mt-8">
            <h2 className="flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              <Zap className="size-4 text-violet-400" aria-hidden="true" />
              {t.quickLaunch.heading}
            </h2>
            <p className="mt-1 text-xs text-slate-400">{t.quickLaunch.hint}</p>
            <div className="mt-3 flex flex-wrap gap-2">
              {launches.map((launch) => {
                const Icon = launch.icon;
                const isActive = activeScenarioId === launch.id;
                return (
                  <button
                    key={launch.id}
                    type="button"
                    data-scenario-id={launch.id}
                    aria-pressed={isActive}
                    title={launch.tooltip}
                    onClick={() => handleQuickLaunch(launch.id)}
                    className={`inline-flex max-w-full items-center gap-2 rounded-md border px-3.5 py-2 font-mono text-sm font-medium break-words transition-colors ${launch.className} ${
                      isActive ? 'ring-2 ring-slate-100/70 ring-offset-2 ring-offset-[#0B0F19]' : ''
                    }`}
                  >
                    <Icon className="size-4" aria-hidden="true" />
                    {launch.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </section>
    </>
  );
}

export default HeroHeader;
