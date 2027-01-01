import { useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import type { ModelsV2Bundle, ReceiptsSummary } from '../engine/ogTypes';
import { getCopy, type Locale } from '../i18n/copy';
import { GATE2_TARGET_RECALL, MANIFEST_CORPUS_ROWS_FORMATTED } from '../receiptManifestCaveats';
import { LatencyVerifierPanel } from './LatencyVerifierPanel';
import { LiveRedTeamPanel } from './LiveRedTeamPanel';
import { RobustnessModernPanel } from './RobustnessModernPanel';

/** Receipts Dashboard (Module 5): four tabs; every figure read live from props. */

export interface ReceiptsDashboardProps {
  /** UI locale; English is the default when omitted. */
  lang?: Locale;
  /** Shipped receipts summary; forwarded to the three live panels verbatim. */
  receipts?: ReceiptsSummary | null;
  /** Shipped model bundle; Tab 4 reads `source.abi_sha256` from it. */
  bundle?: ModelsV2Bundle | null;
}

const REPO_URL = 'https://github.com/datnguyentien2006/OrthoGuard-XDP' as const;
const RELEASE_URL = `${REPO_URL}/releases/tag/v2.0.0` as const;
const REPRODUCIBILITY_URL = `${REPO_URL}/blob/main/paper_v2/REPRODUCIBILITY.md` as const;

type TabId = 'latency-verifier' | 'robustness-modern' | 'live-redteam' | 'scope-provenance';

const TAB_IDS: readonly TabId[] = [
  'latency-verifier',
  'robustness-modern',
  'live-redteam',
  'scope-provenance',
] as const;

interface DashboardCopy {
  title: string; subtitle: string; tablistLabel: string; keyboardHint: string;
  tabLatency: string; tabRobustness: string; tabLive: string; tabScope: string;
  waiting: string; linksTitle: string; linksHint: string; releaseLabel: string;
  releaseHint: string; reproducibilityLabel: string; reproducibilityHint: string; repoLabel: string;
  repoHint: string; abiTitle: string; abiLabel: string; abiHeaderLabel: string;
  thresholdsTitle: string; thresholdsHint: string; thresholdsSourceLabel: string; provenanceTitle: string;
  provenanceHint: string; provenanceCount: (n: number) => string; provenanceEmpty: string; pathColumn: string;
  shaColumn: string; caveatsTitle: string; caveatsIntro: string; caveatScopeSuffix: string;
  caveatCorpus: (rows: string) => string; caveatTier1: (offloadPct: string, escape: string, allStagePct: string) => string; caveatGate2Recorded: ( recall: string,
  target: string, verdict: string, gap: string, source: string,
  ) => string; caveatHeadlineRescore: (recall: string, source: string) => string;
}

const COPY: Record<Locale, DashboardCopy> = {
  en: {
title: 'Receipts Dashboard',
    subtitle:
      'Module 5 evidence hub — latency & verifier receipts, robustness scorecards, live red-team runs, and scope/provenance, all read live from the shipped receipts and model bundle.',
tablistLabel: 'Receipts evidence sections',
    keyboardHint:
      'Keyboard: use ← → arrow keys (or Home / End) to move between tabs; the selected tab panel is shown.',
tabLatency: 'Latency & Verifier', tabRobustness: 'EoT, LODO & Modern Scorecard', tabLive: 'Live R1–R7 & Rule-3 T4', tabScope: 'Scope, Limitations & Provenance', waiting: 'Waiting for receipts_summary.json — figures appear once it loads.', linksTitle: 'Release & reproducibility',
linksHint: 'Canonical sources for this evidence set.', releaseLabel: 'GitHub release v2.0.0', releaseHint: 'Tagged release carrying the v2 receipts and artifacts.', reproducibilityLabel: 'paper_v2/REPRODUCIBILITY.md',
    reproducibilityHint:
      'Receipt map, provenance digests and exact verification commands.',
repoLabel: 'OrthoGuard-XDP repository', repoHint: 'Source tree for the data plane, control plane and receipts.', abiTitle: 'ABI provenance (from the model bundle)', abiLabel: 'ABI SHA-256 — bundle.source.abi_sha256', abiHeaderLabel: 'ABI header — bundle.source.abi_header', thresholdsTitle: 'Receipt thresholds',
thresholdsHint: 'Shipped thresholds read verbatim from receipts.thresholds.', thresholdsSourceLabel: 'Threshold source (receipts.thresholds.source):', provenanceTitle: 'Receipt provenance',
    provenanceHint:
      'Path and SHA-256 of each source receipt, read verbatim from receipts.provenance[].',
    provenanceCount: (n) => `${n} source receipt${n === 1 ? '' : 's'}`,
provenanceEmpty: 'No provenance entries in the loaded receipts.', pathColumn: 'Receipt path', shaColumn: 'SHA-256', caveatsTitle: 'Scope & limitations — manifest caveats',
    caveatsIntro:
      'The scope caveat reuses the typed i18n scope note; the corpus row count and Gate-2 target come from receiptManifestCaveats.ts, while the Tier-1 offload/escape, all-stage share, recorded Gate-2 verdict/gap and final R1 rescore headline are derived live from the receipts prop (modern_scorecard.tier1_holdout_metrics, quality_gates.gates.gate2_cascade_recall and cascade_headline.recall) — keep the recorded Gate-2 verdict separate from the later rescore — the caveats below must accompany any citation of this evidence.',
    caveatScopeSuffix:
      'every live/benched number was measured on the WSL2 generic XDP/TC path, so it licenses no native-NIC or hardware-throughput extrapolation.',
    caveatCorpus: (rows) =>
      `Capped corpus: offline evidence comes from a capped ${rows}-row corpus — not a full raw-corpus run and not live traffic.`,
    caveatTier1: (offloadPct, escape, allStagePct) =>
      `Tier-1-eligible cohort: stage-3/4 offload ${offloadPct} with escape ${escape}, versus the all-stage figure of ${allStagePct} — the two denominators answer different questions and must not be conflated.`,
    caveatGate2Recorded: (recall, target, verdict, gap, source) =>
      `Gate-2 — recorded Phase 4A2 / R7 gate receipt (${source}): recall ${recall} vs target ${target} → ${verdict}; gap ${gap} below the gate — the recorded gate verdict is FAIL and is never replaced by a later rescore.`,
    caveatHeadlineRescore: (recall, source) =>
      `Final R1 rescore headline — Phase 4C (${source}): recall ${recall} — not the Gate-2 evaluation value; shown separately from the recorded Gate-2 verdict.`,
  },
  vi: {
title: 'Bảng Receipts',
    subtitle:
      'Trung tâm bằng chứng Module 5 — receipts latency & verifier, scorecard độ bền vững, các lượt red-team trực tiếp, và phạm vi/provenance, tất cả đọc trực tiếp từ receipts và bundle mô hình đã ship.',
tablistLabel: 'Các mục bằng chứng receipts',
    keyboardHint:
      'Bàn phím: dùng phím ← → (hoặc Home / End) để di chuyển giữa các tab; panel của tab đã chọn sẽ được hiển thị.',
tabLatency: 'Latency & Verifier', tabRobustness: 'EoT, LODO & Scorecard hiện đại', tabLive: 'Live R1–R7 & Rule-3 T4', tabScope: 'Phạm vi, Giới hạn & Provenance', waiting: 'Đang chờ receipts_summary.json — số liệu sẽ hiện khi tải xong.', linksTitle: 'Release & khả năng tái hiện',
linksHint: 'Nguồn chuẩn cho bộ bằng chứng này.', releaseLabel: 'GitHub release v2.0.0', releaseHint: 'Release gắn tag chứa các receipts và artifact v2.', reproducibilityLabel: 'paper_v2/REPRODUCIBILITY.md',
    reproducibilityHint:
      'Bản đồ receipts, các digest provenance và lệnh kiểm chứng chính xác.',
repoLabel: 'Kho OrthoGuard-XDP', repoHint: 'Cây nguồn của data plane, control plane và receipts.', abiTitle: 'Provenance ABI (từ bundle mô hình)', abiLabel: 'ABI SHA-256 — bundle.source.abi_sha256', abiHeaderLabel: 'Header ABI — bundle.source.abi_header', thresholdsTitle: 'Ngưỡng receipts',
thresholdsHint: 'Ngưỡng đã ship đọc nguyên văn từ receipts.thresholds.', thresholdsSourceLabel: 'Nguồn ngưỡng (receipts.thresholds.source):', provenanceTitle: 'Provenance của receipts',
    provenanceHint:
      'Đường dẫn và SHA-256 của từng receipt nguồn, đọc nguyên văn từ receipts.provenance[].',
    provenanceCount: (n) => `${n} receipt nguồn`,
provenanceEmpty: 'Receipts đã tải không có mục provenance nào.', pathColumn: 'Đường dẫn receipt', shaColumn: 'SHA-256', caveatsTitle: 'Phạm vi & giới hạn — lưu ý trong manifest',
    caveatsIntro:
      'Lưu ý phạm vi tái sử dụng scope note i18n đã gõ kiểu; số dòng corpus và target Gate-2 đến từ receiptManifestCaveats.ts, còn offload/escape của Tier-1, tỉ lệ all-stage, phán quyết/khoảng cách Gate-2 đã ghi nhận và recall headline rescore R1 cuối cùng được suy ra trực tiếp từ prop receipts (modern_scorecard.tier1_holdout_metrics, quality_gates.gates.gate2_cascade_recall và cascade_headline.recall) — luôn tách phán quyết Gate-2 đã ghi nhận khỏi lần rescore sau — các lưu ý dưới đây phải đi kèm khi trích dẫn bộ bằng chứng này.',
    caveatScopeSuffix:
      'mọi số liệu live/bench đều đo trên đường generic XDP/TC của WSL2, nên không suy ra được native NIC hay thông lượng phần cứng.',
    caveatCorpus: (rows) =>
      `Corpus đã capped: bằng chứng offline đến từ corpus capped ${rows} dòng — không phải lượt chạy toàn bộ corpus thô và không phải lưu lượng trực tiếp.`,
    caveatTier1: (offloadPct, escape, allStagePct) =>
      `Cohort đủ điều kiện Tier-1: offload stage-3/4 là ${offloadPct} với escape ${escape}, so với con số all-stage là ${allStagePct} — hai mẫu số trả lời hai câu hỏi khác nhau và không được đánh đồng.`,
    caveatGate2Recorded: (recall, target, verdict, gap, source) =>
      `Gate-2 — bản ghi gate Phase 4A2 / R7 (${source}): recall ${recall} so với target ${target} → ${verdict}; thấp hơn gate ${gap} — phán quyết gate đã ghi nhận là FAIL và không bao giờ bị thay thế bởi lần rescore sau.`,
    caveatHeadlineRescore: (recall, source) =>
      `Headline rescore R1 cuối cùng — Phase 4C (${source}): recall ${recall} — không phải giá trị đánh giá Gate-2; hiển thị tách biệt khỏi phán quyết Gate-2 đã ghi nhận.`,
  },
};

function isRecord(v: unknown): v is Record<string, unknown> { return typeof v === 'object' && v !== null && !Array.isArray(v); }
function digV(root: unknown, ...keys: string[]): unknown { let cur: unknown = root; for (const key of keys) { if (!isRecord(cur)) return null; cur = cur[key]; } return cur; }
function digString(root: unknown, ...keys: string[]): string | null { const v = digV(root, ...keys); return typeof v === 'string' && v.length > 0 ? v : null; }
function digNumber(root: unknown, ...keys: string[]): number | null { const v = digV(root, ...keys); return typeof v === 'number' && Number.isFinite(v) ? v : null; }
function formatExact(v: number | null): string { return v !== null ? String(v) : '—'; }
function formatPct2(v: number | null): string { return v !== null ? `${(v * 100).toFixed(2)}%` : '—'; }
function formatScientific(v: number | null): string {
  if (v === null) return '—';
  if (v === 0) return '0';
  const [coeff, exp] = v.toExponential(10).split('e');
  return `${coeff.replace(/\.?0+$/, '')}e${exp}`;
}
function formatRecall(v: number | null): string { return v !== null ? v.toFixed(6) : '—'; }

interface ProvenanceEntry {
  path: string; sha256: string;
}

const LINK_ITEMS = [
  {
key: 'release',
    href: RELEASE_URL,
labelKey: 'releaseLabel', hintKey: 'releaseHint',
  },
  {
key: 'reproducibility',
    href: REPRODUCIBILITY_URL,
labelKey: 'reproducibilityLabel', hintKey: 'reproducibilityHint',
  },
  {
key: 'repo',
    href: REPO_URL,
labelKey: 'repoLabel', hintKey: 'repoHint',
  },
] as const;

export function ReceiptsDashboard({ lang, receipts, bundle }: ReceiptsDashboardProps) {
  const locale: Locale = lang === 'vi' ? 'vi' : 'en';
  const t = COPY[locale];
  const scopeNote = getCopy(locale).receiptsDashboard.scopeNote;
  const [activeTab, setActiveTab] = useState<TabId>('latency-verifier');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const tabLabels: Record<TabId, string> = { 'latency-verifier': t.tabLatency, 'robustness-modern': t.tabRobustness, 'live-redteam': t.tabLive, 'scope-provenance': t.tabScope };

  const abiSha256 = digString(bundle?.source, 'abi_sha256');
  const abiHeader = digString(bundle?.source, 'abi_header');
  const thresholdRows = useMemo(() => (['tau_05', 'tau_2_gbdt', 'tau_2_mlp'] as const).map((key) => ({ key, value: digNumber(receipts, 'thresholds', key) })), [receipts]);
  const thresholdsSource = digString(receipts, 'thresholds', 'source');
  const provenance = useMemo<ProvenanceEntry[]>(() => {
    const raw: unknown = receipts?.provenance;
    if (!Array.isArray(raw)) return [];
    const out: ProvenanceEntry[] = [];
    for (const entry of raw) {
      if (!isRecord(entry)) continue;
      const path = digString(entry, 'path');
      const sha256 = digString(entry, 'sha256');
      if (path !== null && sha256 !== null) out.push({ path, sha256 });
    }
    return out;
  }, [receipts]);

  const eligibleOffload = digNumber(receipts, 'modern_scorecard', 'tier1_holdout_metrics', 'gate1_eligible_stage34', 'offload_benign');
  const eligibleEscape = digNumber(receipts, 'modern_scorecard', 'tier1_holdout_metrics', 'gate1_eligible_stage34', 'attack_escape');
  const allStageShare = digNumber(receipts, 'modern_scorecard', 'tier1_holdout_metrics', 'all_stage_benign_share', 'all_stage_benign_share') ?? digNumber(receipts, 'modern_scorecard', 'tier1_holdout_metrics', 'offload_benign');
  const gate2Recall = digNumber(receipts, 'quality_gates', 'gates', 'gate2_cascade_recall', 'recall');
  const gate2Target = digNumber(receipts, 'quality_gates', 'gates', 'gate2_cascade_recall', 'target') ?? GATE2_TARGET_RECALL;
  const gate2Verdict = digString(receipts, 'quality_gates', 'gates', 'gate2_cascade_recall', 'verdict') ?? '—';
  const gate2Source = digString(receipts, 'quality_gates', 'source') ?? digString(receipts, 'quality_gates', 'gates', 'gate2_cascade_recall', 'source') ?? 'docs/receipts/v2/phase4a2/phase2-full-run-eval.json';
  const gate2Gap = gate2Recall !== null ? (gate2Target - gate2Recall).toFixed(5) : '—';
  const headlineRecall = digNumber(receipts, 'cascade_headline', 'recall');
  const headlineSource = digString(receipts, 'cascade_headline_source') ?? 'docs/receipts/v2/phase4c/phase2-errata-rescore.json';
  const caveats: readonly string[] = [
    `${scopeNote} — ${t.caveatScopeSuffix}`, t.caveatCorpus(MANIFEST_CORPUS_ROWS_FORMATTED),
    t.caveatTier1(formatPct2(eligibleOffload), formatScientific(eligibleEscape), formatPct2(allStageShare)),
    t.caveatGate2Recorded(formatRecall(gate2Recall), String(gate2Target), gate2Verdict, gate2Gap, gate2Source),
    t.caveatHeadlineRescore(formatRecall(headlineRecall), headlineSource),
  ];

  const activateTab = (index: number) => {
    const next = TAB_IDS[index];
    if (next) setActiveTab(next);
  };

  const handleTabKeyDown = (index: number, event: ReactKeyboardEvent<HTMLButtonElement>) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % TAB_IDS.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + TAB_IDS.length) % TAB_IDS.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = TAB_IDS.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    activateTab(nextIndex);
    tabRefs.current[nextIndex]?.focus();
  };

  const renderTabPanel = (id: TabId, children: React.ReactNode) => {
    const isActive = activeTab === id;
    return (
      <div key={id} role="tabpanel" id={`receipts-panel-${id}`} aria-labelledby={`receipts-tab-${id}`} tabIndex={0} hidden={!isActive} className="mt-4">{children}</div>
    );
  };

  const linkLabel = (key: (typeof LINK_ITEMS)[number]['labelKey']): string => t[key];
  const linkHint = (key: (typeof LINK_ITEMS)[number]['hintKey']): string => t[key];

  return (
  <section data-testid="receipts-dashboard" aria-labelledby="receipts-dashboard-title" className="og-card og-psec">
  <div className="og-hd">
  <div>
  <h2 id="receipts-dashboard-title" className="og-h2x og-h2">{t.title}</h2>
  <p className="og-sub">{t.subtitle}</p>
  </div>
  <span className="og-term">Module 5</span>
  </div>

  <p className="og-mt4 og-note11">{t.keyboardHint}</p>

  <div role="tablist" aria-label={t.tablistLabel} className="og-card og-mt3 flex flex-wrap gap-1.5 p-1.5">
  {TAB_IDS.map((id, i) => {
  const isActive = activeTab === id;
  return (
  <button key={id} ref={(el) => { tabRefs.current[i] = el; }} type="button" role="tab" id={`receipts-tab-${id}`} data-tab={id} aria-selected={isActive} aria-controls={`receipts-panel-${id}`} tabIndex={isActive ? 0 : -1} onClick={() => activateTab(i)} onKeyDown={(event) => handleTabKeyDown(i, event)} className="og-tab og-mn0 whitespace-normal">{tabLabels[id]}</button>
  );
  })}
  </div>

  {renderTabPanel('latency-verifier', <LatencyVerifierPanel lang={locale} receipts={receipts ?? null} />)}
  {renderTabPanel('robustness-modern', <RobustnessModernPanel lang={locale} receipts={receipts ?? null} />)}
  {renderTabPanel('live-redteam', <LiveRedTeamPanel lang={locale} receipts={receipts ?? null} />)}

  {renderTabPanel('scope-provenance', (
  <div className="space-y-6">
  <div>
  <h3 className="og-h3f">{t.linksTitle}</h3>
  <p className="mt-1 og-note11">{t.linksHint}</p>
  <ul className="mt-3 grid gap-2 md:grid-cols-3">
  {LINK_ITEMS.map((item) => (
  <li key={item.key}>
  <a href={item.href} target="_blank" rel="noreferrer" className="og-flow group flex h-full items-start justify-between gap-2">
  <span>
  <span className="og-blk og-mn text-[13px] og-fw6 break-all og-passc">{linkLabel(item.labelKey)}</span>
  <span className="mt-0.5 og-blk og-note11">{linkHint(item.hintKey)}</span>
  <span className="og-mt1 og-blk og-plt og-mut break-all">{item.href}</span>
  </span>
  </a>
  </li>
  ))}
  </ul>
  </div>

  <div className="grid gap-4 lg:grid-cols-2">
  <div className="og-card og-psec">
  <h3 className="og-h3f">{t.abiTitle}</h3>
  <dl className="og-mt3 space-y-3 og-mn0">
  <div><dt className="og-dt">{t.abiLabel}</dt><dd data-testid="abi-sha256" aria-label={`${t.abiLabel}: ${abiSha256 ?? '—'}`} className="og-win og-mn break-all">{abiSha256 ?? '—'}</dd></div>
  <div className="og-row"><dt className="og-dt">{t.abiHeaderLabel}</dt><dd className="break-all">{abiHeader ?? '—'}</dd></div>
  </dl>
  </div>

  <div className="og-card og-psec">
  <h3 className="og-kicker">{t.thresholdsTitle}</h3>
  <p className="mt-1 og-note11">{t.thresholdsHint}</p>
  <dl className="og-mt3 grid grid-cols-3 gap-2 og-mn0">
  {thresholdRows.map((row) => (
  <div key={row.key} className="og-mini px-2.5 py-2"><dt className="og-note11">{row.key}</dt><dd className="og-mt1 og-big2 og-mn">{formatExact(row.value)}</dd></div>
  ))}
  </dl>
  {thresholdsSource ? <p className="og-mt2 og-note11 break-all">{t.thresholdsSourceLabel} {thresholdsSource}</p> : null}
  </div>
  </div>

  <div className="og-card og-psec border-og-warn-line bg-og-warn-bg">
  <h3 className="og-mn0 og-warnc uppercase">{t.caveatsTitle}</h3>
  <p className="og-mt2 max-w-4xl text-sm leading-5">{t.caveatsIntro}</p>
  <ul className="og-mt3 space-y-2.5">
  {caveats.map((caveat, i) => (
  <li key={`caveat-${i}`} className="flex gap-2.5 border-l-2 border-og-warn px-3 py-2.5">
  <span aria-hidden="true" className="mt-1.5 size-1.5 shrink-0 rounded-full bg-og-warn" />
  <span className="og-mn text-xs leading-5">{caveat}</span>
  </li>
  ))}
  </ul>
  </div>

  <div>
  <h3 className="og-h3">
  {t.provenanceTitle}
  {provenance.length > 0 ? <span className="og-pill-neutral og-mn text-[10px] normal-case">{t.provenanceCount(provenance.length)}</span> : null}
  </h3>
  <p className="mt-1 og-note11">{t.provenanceHint}</p>
  {provenance.length === 0 ? (
  <p className="og-waitd">{receipts ? t.provenanceEmpty : t.waiting}</p>
  ) : (
  <div className="og-card og-mt3 overflow-x-auto">
  <table className="og-table min-w-[640px] og-mn0 text-left">
  <caption className="sr-only">{t.provenanceTitle}</caption>
  <thead><tr className="og-trh">{[t.pathColumn, t.shaColumn].map((c) => <th key={c} scope="col" className="og-th">{c}</th>)}</tr></thead>
  <tbody>
  {provenance.map((entry) => (
  <tr key={`${entry.path}-${entry.sha256}`} className="og-trow og-trow-on">
  <td className="og-td break-all">{entry.path}</td>
  <td className="og-td break-all og-mn text-og-ink-muted">{entry.sha256}</td>
  </tr>
  ))}
  </tbody>
  </table>
  </div>
  )}
  </div>
  </div>
  ))}
  </section>
  );
}

export default ReceiptsDashboard;
