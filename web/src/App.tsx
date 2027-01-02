import { Component, useEffect, useMemo, useRef, useState, type ErrorInfo, type KeyboardEvent, type ReactNode } from 'react';
import { HoldoutReplayTab } from './components/HoldoutReplayTab';
import { RandomStressTab } from './components/RandomStressTab';
import type { InspectedSample } from './components/proofShared';
import { DecisionTreeSvg } from './components/DecisionTreeSvg';
import { EngineArena } from './components/EngineArena';
import { FeatureControls } from './components/FeatureControls';
import { MtdSaltSandbox } from './components/MtdSaltSandbox';
import { PipelineStage } from './components/PipelineStage';
import { ReceiptsDashboard } from './components/ReceiptsDashboard';
import { Tier2FlowSvg } from './components/Tier2FlowSvg';
import { TreeInspector } from './components/TreeInspector';
import { dataUrl, useOrthoGuardData, type OrthoGuardData } from './hooks/useOrthoGuardData';
import type { ActiveSlot, EvaluationMode, HoldoutReplayDataset, SampleFlow, SampleSnapshot } from './engine/ogTypes';
import { clampInt32, evalGbdtMtd, evalTier05, evalTier1, evalTinyMlpInt8 } from './engine/ogEval';
import { buildKernelReplayForFlow } from './engine/kernelReplay';
import { DEFAULT_LOCALE, getCopy, type Locale } from './i18n/copy';

/** Console shell (sticky top bar + tablist); App owns locale/flow/snapshot/overrides/salts/slot/mode/inspected-sample state. `flowCreationSalt` stays pinned at 0. */
export const DEFAULT_FLOW_ID = 'dns_tunneling_attack';
/** Final snapshot index (0 for empty/missing flow). */
export function lastSnapshotIndex(flow: SampleFlow | null | undefined): number { return flow && flow.snapshots.length ? flow.snapshots.length - 1 : 0; }
/** Quick launch always lands on snapshot 0 (DNS pkt 1 = early_pkt1). */
export function quickLaunchSnapshotIndex(_flow: SampleFlow | null | undefined): number { return 0; }

const APP_COPY = {
  en: { abiTitle: 'ABI v2', abiFlowKey: 'Flow key', abiFlowKeyValue: '44 bytes', abiFeatures: 'Features', abiScores: 'Scores', abiScoresValue: 'deterministic int32', abiSchema: 'Bundle schema', abiThresholds: 'Thresholds τ', footerRepro: 'Reproduce receipts' },
  vi: { abiTitle: 'ABI v2', abiFlowKey: 'Flow key', abiFlowKeyValue: '44 byte', abiFeatures: 'Features', abiScores: 'Điểm số', abiScoresValue: 'int32 xác định', abiSchema: 'Schema bundle', abiThresholds: 'Ngưỡng τ', footerRepro: 'Tái hiện receipts' },
} as const;
const SHELL_COPY = {
  en: { inspectedLabel: 'Inspected sample', holdoutBadge: 'Holdout', perturbedBadge: 'Perturbed', returnToSamples: 'Return to Sample Scenarios', pktLabel: 'pkt', stageLabel: 'stage', flowKeyLabel: 'flow key', anatomyTreeSelector: 'Decision tree selector', waitingData: 'Waiting for bundle + features…' },
  vi: { inspectedLabel: 'Mẫu đang kiểm tra', holdoutBadge: 'Holdout', perturbedBadge: 'Perturbed', returnToSamples: 'Quay lại kịch bản mẫu', pktLabel: 'pkt', stageLabel: 'stage', flowKeyLabel: 'flow key', anatomyTreeSelector: 'Bộ chọn cây quyết định', waitingData: 'Đang chờ bundle + features…' },
} as const;
function formatInt(value: number): string { return Math.trunc(value).toLocaleString('en-US'); }
const ERROR_BOUNDARY_COPY = {
  en: { title: 'Something went wrong', body: 'Render error — reload; if it persists, loaded data is likely malformed.', details: 'Error details', reload: 'Reload page' },
  vi: { title: 'Đã xảy ra lỗi', body: 'Lỗi render — tải lại trang; nếu còn lỗi, dữ liệu có thể không hợp lệ.', details: 'Chi tiết lỗi', reload: 'Tải lại trang' },
} as const;

export interface ErrorBoundaryProps { children: ReactNode; lang?: Locale; }
export interface ErrorBoundaryState { error: Error | null; }
/** Render-error boundary: shows the localized fallback instead of stale scores. */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };
  static getDerivedStateFromError(error: Error): ErrorBoundaryState { return { error }; }
  componentDidCatch(error: Error, info: ErrorInfo): void { console.error('[OrthoGuard] render error caught by ErrorBoundary', error, info.componentStack); }
  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;
    const copy = ERROR_BOUNDARY_COPY[this.props.lang ?? DEFAULT_LOCALE] ?? ERROR_BOUNDARY_COPY.en;
    return (
      <div className="og-shell"><main className="og-wrap-sm py-10"><section role="alert" className="og-panel og-err">
        <h1 className="mt-2 text-base font-semibold">{copy.title}</h1>
        <p className="og-note mx-auto mt-2 max-w-xl text-sm leading-6">{copy.body}</p>
        <p className="og-label mx-auto mt-3 max-w-xl leading-5 break-all text-og-drop">{copy.details}: {error.message}</p>
        <button type="button" onClick={() => { if (typeof window !== 'undefined') window.location.reload(); }} className="og-btn mt-4">{copy.reload}</button>
      </section></main></div>
    );
  }
}

export interface AppProps { initialData?: OrthoGuardData | null; }
type ConsoleTab = 'pipeline' | 'random-lab' | 'holdout-replay' | 'anatomy' | 'receipts';
const TAB_IDS: readonly ConsoleTab[] = ['pipeline', 'random-lab', 'holdout-replay', 'anatomy', 'receipts'];
type AnatomyKind = 'tier05' | 'tier1' | 'gbdt';

export function App({ initialData = null }: AppProps = {}) {
  const { data: fetchedData, loading: fetchedLoading, error: fetchedError, refetch } = useOrthoGuardData({ enabled: initialData === null });
  const data = initialData ?? fetchedData;
  const loading = initialData ? false : fetchedLoading;
  const error = initialData ? null : fetchedError;
  const [lang, setLang] = useState<Locale>(DEFAULT_LOCALE);
  const [activeTab, setActiveTab] = useState<ConsoleTab>('pipeline');
  const [selectedFlowId, setSelectedFlowId] = useState<string | null>(null);
  const [snapshotIndex, setSnapshotIndex] = useState<number | null>(null);
  const [overrides, setOverrides] = useState<Readonly<Record<number, number>>>({});
  const [epochSalt, setEpochSalt] = useState(0);
  const [flowCreationSalt, setFlowCreationSalt] = useState<number>(0); // pinned 0; tab/epoch changes never move it
  const [activeSlot, setActiveSlot] = useState<ActiveSlot>('gbdt');
  const [evalMode, setEvalMode] = useState<EvaluationMode>('kernel_live');
  const [inspectedSample, setInspectedSample] = useState<InspectedSample | null>(null);
  const [anatomyKind, setAnatomyKind] = useState<AnatomyKind>('tier1');
  const [anatomyExpert, setAnatomyExpert] = useState(0);
  const [holdoutData, setHoldoutData] = useState<HoldoutReplayDataset | null>(null);
  const [holdoutLoading, setHoldoutLoading] = useState(false);
  const [holdoutError, setHoldoutError] = useState<string | null>(null);
  const [holdoutRetry, setHoldoutRetry] = useState(0);
  const holdoutBusy = useRef(false);
  const holdoutTried = useRef(false);
  useEffect(() => { document.documentElement.lang = lang; }, [lang]);
  useEffect(() => {
    const need = activeTab === 'random-lab' || activeTab === 'holdout-replay';
    if (!need || holdoutData || holdoutBusy.current || holdoutTried.current) return;
    holdoutBusy.current = true;
    holdoutTried.current = true;
    setHoldoutLoading(true);
    setHoldoutError(null);
    const url = dataUrl('holdout_replay.json');
    fetch(url)
      .then(async (r) => {
        if (!r.ok) throw new Error(`Failed to load ${url} (HTTP ${r.status})`);
        return (await r.json()) as HoldoutReplayDataset;
      })
      .then((d) => {
        holdoutBusy.current = false;
        setHoldoutLoading(false);
        setHoldoutData(d);
      })
      .catch((e: unknown) => {
        holdoutBusy.current = false;
        setHoldoutLoading(false);
        setHoldoutError(e instanceof Error ? e.message : String(e));
      });
  }, [activeTab, holdoutData, holdoutRetry]);
  const retryHoldout = () => { holdoutBusy.current = false; holdoutTried.current = false; setHoldoutError(null); setHoldoutRetry((k) => k + 1); };
  const activeCopy = getCopy(lang);
  const appCopy = APP_COPY[lang];
  const shellCopy = SHELL_COPY[lang];
  const flows = useMemo(() => data?.sampleFlows.flows ?? [], [data]);
  const defaultFlow = flows.find((f) => f.id === DEFAULT_FLOW_ID) ?? flows[0] ?? null;
  const selectedFlow = flows.find((f) => f.id === selectedFlowId) ?? defaultFlow;
  const resolvedSnapshotIndex = snapshotIndex ?? quickLaunchSnapshotIndex(selectedFlow);
  const clampedSnapshotIndex = selectedFlow ? Math.min(Math.max(Math.trunc(resolvedSnapshotIndex) || 0, 0), Math.max(selectedFlow.snapshots.length - 1, 0)) : 0;
  const snapshot = selectedFlow?.snapshots[clampedSnapshotIndex] ?? null;
  const bundle = data?.models ?? null;
  const receipts = data?.receipts ?? null;
  // Inspected sample replaces snapshot base vector/flow key/pkt-stage; clearing restores the snapshot.
  const baseFeatures: readonly number[] | null = inspectedSample ? inspectedSample.features : (snapshot?.features ?? null);
  const features = useMemo<readonly number[] | null>(() => !baseFeatures ? null : baseFeatures.map((value, i) => overrides[i] ?? value), [baseFeatures, overrides]);
  const modifiedIndices = useMemo<number[]>(() => !baseFeatures || !features ? [] : features.flatMap((value, i) => value !== baseFeatures[i] ? [i] : []), [baseFeatures, features]);
  const flowKey = inspectedSample?.flowKeyHex ?? selectedFlow?.flow_key_hex ?? null;
  const effectiveOracle = inspectedSample ? null : (snapshot?.oracle ?? null);
  const clearInspection = (pinSalt: boolean) => { setOverrides({}); setInspectedSample(null); if (pinSalt) setFlowCreationSalt(0); };
  const handleSelectFlow = (flowId: string) => { setSelectedFlowId(flowId); setSnapshotIndex(0); clearInspection(true); };
  const handleSelectSnapshot = (index: number) => { setSnapshotIndex(index); clearInspection(false); };
  const handleFeatureChange = (index: number, value: number) => setOverrides((prev) => ({ ...prev, [index]: clampInt32(value) }));
  const handleQuickLaunch = (scenarioId: string) => { const flow = flows.find((f) => f.id === scenarioId) ?? null; if (!flow) return; setSelectedFlowId(flow.id); setSnapshotIndex(quickLaunchSnapshotIndex(flow)); clearInspection(true); };
  const ql = activeCopy.quickLaunch;
  const quickLaunchItems = ([['dns_tunneling_attack', ql.dnsTunnel], ['benign_cdn_dns', ql.cdnDns], ['fast_multi_port_scan', ql.fastPortscan]] as const).filter(([id]) => flows.some((f) => f.id === id)).map(([id, item]) => ({ id, label: item.label, tooltip: item.tooltip }));
  const handleInspectSample = (sample: InspectedSample) => {
    setInspectedSample({ ...sample, features: [...sample.features], flowKeyHex: sample.flowKeyHex, ...(sample.perturbedFeatures ? { perturbedFeatures: [...sample.perturbedFeatures] } : {}), ...(sample.baseFeatures ? { baseFeatures: [...sample.baseFeatures] } : {}) });
    setOverrides({}); setFlowCreationSalt(0);
    if (sample.activeSlot === 'gbdt' || sample.activeSlot === 'mlp') setActiveSlot(sample.activeSlot);
    if (typeof sample.epochSalt === 'number' && Number.isFinite(sample.epochSalt)) setEpochSalt(sample.epochSalt >>> 0);
    if (sample.executionMode === 'offline_cascade') setEvalMode('offline_full_cascade');
    else if (sample.executionMode === 'live_kernel') setEvalMode('kernel_live');
    setActiveTab('anatomy');
  };
  const handleSelectTab = (tab: ConsoleTab) => { if (tab === 'pipeline' && inspectedSample) clearInspection(true); setActiveTab(tab); };
  const handleReturnToSamples = () => { clearInspection(true); setActiveTab('pipeline'); };
  const tabLabels: Record<ConsoleTab, string> = { pipeline: activeCopy.tabs.livePipeline, 'random-lab': activeCopy.tabs.randomStressLab, 'holdout-replay': activeCopy.tabs.holdoutReplay, anatomy: activeCopy.tabs.modelAnatomy, receipts: activeCopy.tabs.paperReceipts };
  const handleTabKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    const i = TAB_IDS.indexOf(activeTab); const n = TAB_IDS.length; const k = event.key;
    const next = k === 'ArrowRight' ? TAB_IDS[(i + 1) % n] : k === 'ArrowLeft' ? TAB_IDS[(i - 1 + n) % n] : k === 'Home' ? TAB_IDS[0] : k === 'End' ? TAB_IDS[n - 1] : null;
    if (!next) return;
    event.preventDefault(); handleSelectTab(next);
    if (typeof document !== 'undefined') document.getElementById(`tab-${next}`)?.focus();
  };

  // Single-snapshot flow carrying the inspected pkt/stage/flow key for the anatomy replay.
  const replayFlow = useMemo<SampleFlow | null>(() => {
    if (!selectedFlow || !inspectedSample) return selectedFlow;
    const baseSnap: SampleSnapshot | null = snapshot ?? selectedFlow.snapshots[0] ?? null;
    if (!baseSnap) return selectedFlow;
    return { ...selectedFlow, id: inspectedSample.id, flow_key_hex: inspectedSample.flowKeyHex, snapshots: [{ ...baseSnap, pkt_idx: inspectedSample.pktIdx, eval_stage: inspectedSample.evalStage, features: [...inspectedSample.features], label: inspectedSample.id, is_live_kernel_eval_point: inspectedSample.isLiveKernelEvalPoint, kernel_dispatch_stage: inspectedSample.kernelDispatchStage }] };
  }, [selectedFlow, snapshot, inspectedSample]);
  const anatomyLive = evalMode === 'kernel_live';
  const anatomyKernelStep = useMemo(() => {
    if (activeTab !== 'anatomy' || !anatomyLive || !bundle || !features || features.length !== 30 || !replayFlow) return null;
    return buildKernelReplayForFlow(bundle, replayFlow, inspectedSample ? 0 : clampedSnapshotIndex, features as readonly number[], { creationSalt: flowCreationSalt, currentEpochSalt: epochSalt, activeSlot, receipts })?.step ?? null;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab, anatomyLive, bundle, features, replayFlow, inspectedSample, clampedSnapshotIndex, flowCreationSalt, epochSalt, activeSlot, receipts]);
  const anatomyResults = useMemo(() => {
    if (activeTab !== 'anatomy' || !bundle || !features || features.length !== 30) return null;
    const step = anatomyKernelStep;
    const tier05 = step?.tier05 ?? step?.reference.tier05.result ?? evalTier05(bundle, features);
    const tier1 = step?.tier1 ?? step?.reference.tier1.result ?? evalTier1(bundle, features);
    const mlp = step?.tinyMlp ?? step?.reference.tinyMlp.result ?? evalTinyMlpInt8(bundle, features);
    const gbdt = step?.gbdtMtd ?? step?.reference.gbdtMtd.result ?? (flowKey !== null ? evalGbdtMtd(bundle, features, anatomyLive ? flowCreationSalt >>> 0 : epochSalt >>> 0, flowKey) : null);
    return { tier05, tier1, gbdt, mlp };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab, bundle, features, anatomyKernelStep, flowKey, anatomyLive, flowCreationSalt, epochSalt]);
  const anatomyExpertResult = anatomyResults?.gbdt?.experts.find((e) => e.expertIndex === anatomyExpert) ?? null;
  const anatomyTree = !bundle ? null : anatomyKind === 'tier05' ? (bundle.tier0_5.trees[0] ?? null) : anatomyKind === 'tier1' ? (bundle.tier1.trees[0] ?? null) : (bundle.gbdt_mtd.experts.find((e) => e.expert_index === anatomyExpert)?.trees[0] ?? null);
  const anatomyTrace = (() => {
    if (!anatomyResults) return null;
    if (anatomyKind === 'tier05') { const tree = anatomyResults.tier05.trees[0]; return tree ? { path: tree.path, leafIndex: tree.leafIndex } : null; }
    if (anatomyKind === 'tier1') return { path: anatomyResults.tier1.path, leafIndex: anatomyResults.tier1.leafIndex };
    const tree = anatomyExpertResult?.trees[0];
    return tree ? { path: tree.path, leafIndex: tree.leafIndex } : null;
  })();
  const anatomyReached = anatomyKind === 'tier05' ? !anatomyLive || Boolean(anatomyKernelStep?.reached.tier05) : anatomyKind === 'tier1' ? !anatomyLive || Boolean(anatomyKernelStep?.reached.tier1) : !anatomyLive || Boolean(anatomyKernelStep?.reached.tier2_gbdt);
  const anatomyOptions: { kind: AnatomyKind; expert: number; label: string; selected: boolean }[] = [
    { kind: 'tier05', expert: 0, label: 'Tier-0.5', selected: anatomyKind === 'tier05' },
    { kind: 'tier1', expert: 0, label: 'Tier-1', selected: anatomyKind === 'tier1' },
    ...[0, 1, 2].map((expert) => ({ kind: 'gbdt' as AnatomyKind, expert, label: `GBDT E${expert}`, selected: anatomyKind === 'gbdt' && anatomyExpert === expert })),
  ];
  const featureNames = useMemo(() => bundle?.features.map((f) => f.name) ?? [], [bundle]);

  return (
    <ErrorBoundary lang={lang}><div className="og-shell"><div id="overview"><header className="og-head">
      <div className="og-wrap flex flex-wrap items-center gap-x-4 gap-y-2 py-3">
        <a href="#overview" className="flex min-w-0 max-w-full items-center gap-3">
          
          <span className="min-w-0"><span className="og-title">OrthoGuard-XDP</span><span className="og-kicker block text-[11px] break-words">{activeCopy.hero.eyebrow}</span></span>
        </a>
        <span tabIndex={0} title={activeCopy.tooltips.abi} className="og-pill-neutral font-mono text-[11px] font-medium break-words">{activeCopy.abi.badge}</span>
        <div role="group" aria-label={activeCopy.language.toggleAria} className="og-lang">
          {loading ? <span role="status" className="og-label hidden text-[11px] sm:inline">{activeCopy.data.loading}</span> : null}
          {error ? <span role="alert" title={error} className="og-pill-drop hidden max-w-56 truncate sm:inline">{activeCopy.data.errorTitle}</span> : null}
          <div className="og-segbar">{(['en', 'vi'] as const).map((locale) => (
            <button key={locale} type="button" aria-pressed={lang === locale} aria-label={locale === 'en' ? activeCopy.language.enTooltip : activeCopy.language.viTooltip} title={locale === 'en' ? activeCopy.language.enTooltip : activeCopy.language.viTooltip} onClick={() => setLang(locale)} className={`og-segtab${lang === locale ? ' og-segtab-on' : ''}`}>{locale === 'en' ? 'EN' : 'VI'}</button>
          ))}</div>
        </div>
      </div>
      <div className="og-wrap pb-3"><div role="tablist" aria-label={activeCopy.tabs.ariaLabel} className="flex max-w-full flex-wrap gap-1.5 overflow-x-auto">
        {TAB_IDS.map((tabId) => {
          const isActive = activeTab === tabId;
          const common = { role: 'tab' as const, id: `tab-${tabId}`, 'data-testid': `tab-${tabId}`, 'aria-selected': isActive, 'aria-controls': `panel-${tabId}`, tabIndex: isActive ? 0 : -1, onKeyDown: handleTabKeyDown, className: 'og-tab' };
          return tabId === 'receipts' ? (
            <a key={tabId} {...common} href="#receipts" title={activeCopy.receiptsDashboard.navTooltip} onClick={(event) => { event.preventDefault(); handleSelectTab(tabId); }}>{tabLabels[tabId]}</a>
          ) : (
            <button key={tabId} {...common} type="button" onClick={() => handleSelectTab(tabId)}>{tabLabels[tabId]}</button>
          );
        })}
      </div></div>
    </header></div>

        <main className="og-wrap space-y-6 py-6">
          {error && !data ? (
            <section role="alert" className="og-panel og-err">
              <h2 className="mt-2 text-base font-semibold">{activeCopy.data.errorTitle}</h2>
              <p className="og-label mx-auto mt-1 max-w-xl leading-5 break-all text-og-drop">{error}</p>
              <button type="button" onClick={refetch} className="og-btn mt-4">{activeCopy.data.retry}</button>
            </section>
          ) : loading && !data ? (
            <section role="status" className="og-panel og-wait">
              <p className="og-label text-sm">{activeCopy.data.loading}</p>
              <button type="button" onClick={refetch} className="og-btn mt-3 px-3 py-1.5 text-xs">{activeCopy.data.retry}</button>
            </section>
          ) : data ? (
            <>
              <p role="status" className="og-label text-[11px]">{activeCopy.data.loaded}</p>
              {inspectedSample ? (
                <section aria-label={shellCopy.inspectedLabel} className="og-panel flex flex-wrap items-center gap-2 p-3 sm:p-4">
                  <span className="og-pill-warn">{inspectedSample.source === 'perturbation' ? shellCopy.perturbedBadge : shellCopy.holdoutBadge}</span>
                  <span className="og-label text-og-ink">{shellCopy.inspectedLabel}: {inspectedSample.id}<span className="text-og-ink-muted">{' '}· {inspectedSample.family}/{inspectedSample.subtype} ·{' '}{shellCopy.pktLabel} {inspectedSample.pktIdx} · {shellCopy.stageLabel}{' '}{inspectedSample.evalStage} · {shellCopy.flowKeyLabel}{' '}{inspectedSample.flowKeyHex}</span></span>
                  <button type="button" onClick={handleReturnToSamples} className="og-btn og-btn-primary ml-auto px-3 py-1.5 text-xs">{shellCopy.returnToSamples}</button>
                </section>
              ) : null}
              {activeTab !== 'receipts' ? <div id="receipts" hidden className="scroll-mt-20"><ReceiptsDashboard lang={lang} receipts={data.receipts} bundle={data.models} /></div> : null}

              {activeTab === 'pipeline' ? (
                <section role="tabpanel" id="panel-pipeline" data-testid="panel-pipeline" aria-labelledby="tab-pipeline" tabIndex={0} className="space-y-6">
                  <div className="og-panel">
                    <h2 className="og-kicker">{activeCopy.quickLaunch.heading}</h2>
                    <p className="og-note mt-1">{activeCopy.quickLaunch.hint}</p>
                    <div role="group" aria-label={activeCopy.quickLaunch.heading} className="mt-3 flex flex-wrap gap-2">
                      {quickLaunchItems.map((item) => {
                        const isActive = !inspectedSample && selectedFlow?.id === item.id;
                        return <button key={item.id} type="button" data-scenario-id={item.id} aria-pressed={isActive} title={item.tooltip} onClick={() => handleQuickLaunch(item.id)} className={`og-seg max-w-full px-3.5 py-2 text-sm break-words${isActive ? ' og-seg-on' : ''}`}>{item.label}</button>;
                      })}
                    </div>
                  </div>
                  <div id="scenarios" className="space-y-6">
                    <div id="cascade"><PipelineStage lang={lang} bundle={bundle} receipts={receipts} sampleFlows={data.sampleFlows} selectedFlowId={selectedFlow?.id ?? null} snapshotIndex={clampedSnapshotIndex} features={features} epochSalt={epochSalt} creationSalt={flowCreationSalt} activeSlot={activeSlot} evalMode={evalMode} onEvalModeChange={setEvalMode} selectFlow={handleSelectFlow} selectSnapshot={handleSelectSnapshot} resetOverrides={() => setOverrides({})} /></div>
                    <EngineArena lang={lang} bundle={bundle} receipts={receipts} features={features} flowKey={flowKey} epochSalt={epochSalt} activeSlot={activeSlot} onActiveSlotChange={setActiveSlot} evalMode={evalMode} sampleFlows={data.sampleFlows} selectedFlowId={selectedFlow?.id ?? null} snapshotIndex={clampedSnapshotIndex} creationSalt={flowCreationSalt} />
                    <FeatureControls lang={lang} bundle={bundle} features={features} modifiedIndices={modifiedIndices} onFeatureChange={handleFeatureChange} onReset={() => setOverrides({})} defaultCollapsed />
                  </div>
                </section>
              ) : activeTab === 'random-lab' ? (
                <section role="tabpanel" id="panel-random-lab" data-testid="panel-random-lab" aria-labelledby="tab-random-lab" tabIndex={0}>
                  <RandomStressTab lang={lang} bundle={bundle} replayDataset={holdoutData} loading={holdoutLoading && !holdoutError} error={holdoutError} onRetry={retryHoldout} onInspectSample={handleInspectSample} />
                </section>
              ) : activeTab === 'holdout-replay' ? (
                <section role="tabpanel" id="panel-holdout-replay" data-testid="panel-holdout-replay" aria-labelledby="tab-holdout-replay" tabIndex={0}>
                  <HoldoutReplayTab lang={lang} bundle={bundle} replayDataset={holdoutData} loading={holdoutLoading && !holdoutError} error={holdoutError} onRetry={retryHoldout} onInspectSample={handleInspectSample} />
                </section>
              ) : activeTab === 'anatomy' ? (
                <section role="tabpanel" id="panel-anatomy" data-testid="panel-anatomy" aria-labelledby="tab-anatomy" tabIndex={0} className="space-y-6">
                  <div className="og-panel">
                    <h2 className="og-kicker">{activeCopy.modelAnatomy.title}</h2>
                    <div role="group" aria-label={shellCopy.anatomyTreeSelector} className="mt-3 flex flex-wrap gap-1.5">
                      {anatomyOptions.map((option) => (
                        <button key={`${option.kind}-${option.expert}`} type="button" aria-pressed={option.selected} data-anatomy-kind={option.kind} data-anatomy-expert={option.expert} onClick={() => { setAnatomyKind(option.kind); setAnatomyExpert(option.expert); }} className={`og-seg${option.selected ? ' og-seg-on' : ''}`}>{option.label}</button>
                      ))}
                    </div>
                    <div className="mt-4">{anatomyTree && anatomyTrace ? (
                      <DecisionTreeSvg tree={anatomyTree} activeTrace={anatomyTrace} featureNames={featureNames} reached={anatomyReached} leafClasses={anatomyKind === 'tier1' ? bundle?.tier1.leaf_class : undefined} locale={lang} />
                    ) : <p className="og-label">{shellCopy.waitingData}</p>}</div>
                  </div>
                  <div className="og-panel"><Tier2FlowSvg activeSlot={activeSlot} gbdt={anatomyResults?.gbdt ?? null} mlp={anatomyResults?.mlp ?? null} bundle={bundle} thresholds={bundle?.thresholds ?? null} features={features} quantizedInput={anatomyResults?.mlp.quantizedInput ?? null} primaryExpert={anatomyResults?.gbdt?.primaryExpert ?? null} reachedGbdt={!anatomyLive || Boolean(anatomyKernelStep?.reached.tier2_gbdt)} reachedMlp={!anatomyLive || Boolean(anatomyKernelStep?.reached.tier2_mlp)} locale={lang} /></div>
                  <TreeInspector lang={lang} bundle={bundle} receipts={receipts} features={features} flowKey={flowKey} epochSalt={epochSalt} activeSlot={activeSlot} oracle={effectiveOracle} modifiedIndices={modifiedIndices} evalMode={evalMode} sampleFlows={data.sampleFlows} selectedFlowId={selectedFlow?.id ?? null} snapshotIndex={clampedSnapshotIndex} creationSalt={flowCreationSalt} inspectedPktIdx={inspectedSample?.pktIdx ?? null} inspectedEvalStage={inspectedSample?.evalStage ?? null} />
                  <MtdSaltSandbox lang={lang} bundle={bundle} receipts={receipts} sampleFlows={data.sampleFlows} selectedFlowId={selectedFlow?.id ?? null} snapshotIndex={clampedSnapshotIndex} features={features} epochSalt={epochSalt} creationSalt={flowCreationSalt} activeSlot={activeSlot} onEpochSaltChange={(s) => setEpochSalt(s >>> 0)} inspectedFlowKey={inspectedSample?.flowKeyHex ?? null} />
                </section>
              ) : (
                <section role="tabpanel" id="panel-receipts" data-testid="panel-receipts" aria-labelledby="tab-receipts" tabIndex={0}>
                  <div id="receipts" className="scroll-mt-20"><ReceiptsDashboard lang={lang} receipts={data.receipts} bundle={data.models} /></div>
                </section>
              )}

              <section id="abi" className="og-panel" aria-label={appCopy.abiTitle}>
                <h2 className="og-kicker">{appCopy.abiTitle}</h2>
                <dl className="og-kv-grid">
                  {[
                    [appCopy.abiFlowKey, appCopy.abiFlowKeyValue],
                    [appCopy.abiFeatures, `${data.models.features.length} · f0–f${data.models.features.length - 1}`],
                    [appCopy.abiScores, appCopy.abiScoresValue],
                    [appCopy.abiSchema, data.models.schema],
                    [appCopy.abiThresholds, `τ₀.₅ ${formatInt(data.models.thresholds.tau_05)} · τ₂ GBDT ${formatInt(data.models.thresholds.tau_2_gbdt)} · τ₂ MLP ${formatInt(data.models.thresholds.tau_2_mlp)}`],
                  ].map(([k, v]) => <div className="og-kv" key={k}><dt className="og-label">{k}</dt><dd className="og-mono-num">{v}</dd></div>)}
                </dl>
                <p tabIndex={0} title={activeCopy.tooltips.abi} className="og-notebar">{activeCopy.abi.tooltip}</p>
              </section>
            </>
          ) : (
            <section role="status" className="og-panel og-wait"><p className="og-label text-sm">{activeCopy.data.loading}</p></section>
          )}
        </main>
        <footer className="og-foot">
          <div className="og-wrap space-y-2 py-6">
            <p className="og-label text-[11px]">{appCopy.footerRepro}:{' '}<a href="https://github.com/datnguyentien2006/OrthoGuard-XDP/blob/main/paper_v2/REPRODUCIBILITY.md" target="_blank" rel="noreferrer" className="text-og-accent underline underline-offset-2 hover:opacity-80">paper_v2/REPRODUCIBILITY.md</a></p>
            <p tabIndex={0} title={activeCopy.tooltips.scope} className="og-note-warn">{activeCopy.hero.scopeNote}</p>
          </div>
        </footer>
      </div>
    </ErrorBoundary>
  );
}

export default App;
