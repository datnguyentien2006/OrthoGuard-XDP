import {
  Component,
  useEffect,
  useMemo,
  useState,
  type ErrorInfo,
  type ReactNode,
} from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';
import { EngineArena } from './components/EngineArena';
import { FeatureControls } from './components/FeatureControls';
import { HeroHeader } from './components/HeroHeader';
import { MtdSaltSandbox } from './components/MtdSaltSandbox';
import { PipelineStage } from './components/PipelineStage';
import { TreeInspector } from './components/TreeInspector';
import { useOrthoGuardData } from './hooks/useOrthoGuardData';
import type { OrthoGuardData } from './hooks/useOrthoGuardData';
import type { ActiveSlot, SampleFlow } from './engine/ogTypes';
import { DEFAULT_LOCALE, getCopy } from './i18n/copy';
import type { Locale, ScenarioId } from './i18n/copy';

/**
 * OrthoGuard-XDP web console shell.
 *
 * Owns the page-level state — locale, selected flow + snapshot, sparse
 * feature overrides, MTD epoch salt (+ the salt it replaced) and the active
 * Tier-2 slot — and wires the six modules (HeroHeader, PipelineStage,
 * FeatureControls, TreeInspector, EngineArena, MtdSaltSandbox) to the
 * frozen JSON artifacts loaded by `useOrthoGuardData`. Quick launch loads
 * the DNS Tunnel flow at its last snapshot (the other scenarios at their
 * first snapshot) and clears feature overrides so the snapshot is pristine.
 * The initial selection mirrors the DNS Tunnel quick launch.
 */

export const DEFAULT_FLOW_ID = 'dns_tunneling_attack';

/** Index of the final snapshot of a flow (0 for an empty/missing flow). */
export function lastSnapshotIndex(flow: SampleFlow | null | undefined): number {
  if (!flow || flow.snapshots.length === 0) return 0;
  return flow.snapshots.length - 1;
}

/**
 * Snapshot a quick launch should land on: the DNS Tunnel defaults to its
 * last snapshot (the developed tunneling payload); every other scenario
 * starts at its first snapshot.
 */
export function quickLaunchSnapshotIndex(
  flow: SampleFlow | null | undefined,
): number {
  if (!flow) return 0;
  return flow.id === DEFAULT_FLOW_ID ? lastSnapshotIndex(flow) : 0;
}

interface AppCopy {
  receiptsTitle: string;
  receiptsHint: string;
  programCol: string;
  insnsCol: string;
  receiptsEmpty: string;
  abiTitle: string;
  abiFlowKey: string;
  abiFlowKeyValue: string;
  abiFeatures: string;
  abiScores: string;
  abiScoresValue: string;
  abiSchema: string;
  abiThresholds: string;
  footerPhase: string;
  footerRepro: string;
}

const APP_COPY: Record<Locale, AppCopy> = {
  en: {
    receiptsTitle: 'Receipts — verifier programs',
    receiptsHint:
      'Verified instruction counts from receipts_summary.json (verifier programs). Latency medians are shown per stage in the cascade above.',
    programCol: 'Program',
    insnsCol: 'Verified insns',
    receiptsEmpty: 'No verifier receipts loaded.',
    abiTitle: 'ABI v2 — frozen contract',
    abiFlowKey: 'Flow key',
    abiFlowKeyValue: '44 bytes (88 hex chars)',
    abiFeatures: 'Features',
    abiScores: 'Scores',
    abiScoresValue: 'deterministic int32',
    abiSchema: 'Model bundle schema',
    abiThresholds: 'Thresholds τ',
    footerPhase: 'Phase W3 Receipts Dashboard — next; every number here traces to a shipped receipt.',
    footerRepro: 'Reproduce the receipts',
  },
  vi: {
    receiptsTitle: 'Receipts — chương trình verifier',
    receiptsHint:
      'Số chỉ thị đã verifier từ receipts_summary.json (chương trình verifier). Median latency được hiển thị theo từng giai đoạn trong cascade ở trên.',
    programCol: 'Chương trình',
    insnsCol: 'Insns đã verifier',
    receiptsEmpty: 'Chưa tải receipts verifier nào.',
    abiTitle: 'ABI v2 — hợp đồng đã đóng băng',
    abiFlowKey: 'Flow key',
    abiFlowKeyValue: '44 byte (88 ký tự hex)',
    abiFeatures: 'Features',
    abiScores: 'Điểm số',
    abiScoresValue: 'int32 xác định',
    abiSchema: 'Schema bundle mô hình',
    abiThresholds: 'Ngưỡng τ',
    footerPhase: 'Phase W3 Receipts Dashboard — tiếp theo; mọi con số ở đây đều truy vết về một receipt đã ship.',
    footerRepro: 'Tái hiện receipts',
  },
};

function formatInt(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}

const ERROR_BOUNDARY_COPY: Record<
  Locale,
  { title: string; body: string; details: string; reload: string }
> = {
  en: {
    title: 'Something went wrong',
    body: 'The console stopped at a rendering error instead of showing incorrect scores. Reload the page to try again — if this keeps happening, the loaded data or engine input is likely malformed.',
    details: 'Error details',
    reload: 'Reload page',
  },
  vi: {
    title: 'Đã xảy ra lỗi',
    body: 'Bảng điều khiển đã dừng tại lỗi render thay vì hiển thị điểm số sai. Hãy tải lại trang để thử lại — nếu lỗi vẫn tiếp diễn, dữ liệu đã tải hoặc đầu vào engine có thể không hợp lệ.',
    details: 'Chi tiết lỗi',
    reload: 'Tải lại trang',
  },
};

export interface ErrorBoundaryProps {
  children: ReactNode;
  lang?: Locale;
}

export interface ErrorBoundaryState {
  error: Error | null;
}

/**
 * Render-error boundary around the console shell. Engine/evaluator errors
 * propagate here (components no longer swallow them) and the fallback says
 * so honestly in the active locale instead of showing stale/fabricated
 * scores.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('[OrthoGuard] render error caught by ErrorBoundary', error, info.componentStack);
  }

  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;
    const copy =
      ERROR_BOUNDARY_COPY[this.props.lang ?? DEFAULT_LOCALE] ?? ERROR_BOUNDARY_COPY.en;
    return (
      <div className="min-h-screen bg-[#0B0F19] font-sans text-slate-100">
        <main className="mx-auto max-w-3xl px-4 py-10 sm:px-6">
          <section
            role="alert"
            className="rounded-lg border border-red-500/50 bg-red-500/10 p-6 text-center"
          >
            <ShieldAlert className="mx-auto size-6 text-red-300" aria-hidden="true" />
            <h1 className="mt-2 text-base font-semibold text-red-100">{copy.title}</h1>
            <p className="mx-auto mt-2 max-w-xl text-sm leading-6 text-red-200/90">{copy.body}</p>
            <p className="mx-auto mt-3 max-w-xl font-mono text-xs leading-5 break-all text-red-200/80">
              {copy.details}: {error.message}
            </p>
            <button
              type="button"
              onClick={() => {
                if (typeof window !== 'undefined') window.location.reload();
              }}
              className="mt-4 inline-flex items-center gap-2 rounded-md border border-red-400/60 bg-[#111827] px-4 py-2 font-mono text-sm text-red-100 transition-colors hover:border-red-300 hover:text-white"
            >
              <RefreshCw className="size-4" aria-hidden="true" />
              {copy.reload}
            </button>
          </section>
        </main>
      </div>
    );
  }
}

export interface AppProps {
  /** Optional preloaded data for deterministic SSR/tests; production fetches. */
  initialData?: OrthoGuardData | null;
}

export function App({ initialData = null }: AppProps = {}) {
  const {
    data: fetchedData,
    loading: fetchedLoading,
    error: fetchedError,
    refetch,
  } = useOrthoGuardData({ enabled: initialData === null });
  const data = initialData ?? fetchedData;
  const loading = initialData ? false : fetchedLoading;
  const error = initialData ? null : fetchedError;

  const [lang, setLang] = useState<Locale>(DEFAULT_LOCALE);
  const [selectedFlowId, setSelectedFlowId] = useState<string | null>(null);
  const [snapshotIndex, setSnapshotIndex] = useState<number | null>(null);
  const [overrides, setOverrides] = useState<Readonly<Record<number, number>>>({});
  const [epochSalt, setEpochSalt] = useState(0);
  const [prevSalt, setPrevSalt] = useState(0);
  const [activeSlot, setActiveSlot] = useState<ActiveSlot>('gbdt');

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const activeCopy = getCopy(lang);
  const appCopy = APP_COPY[lang];

  const flows = useMemo(() => data?.sampleFlows.flows ?? [], [data]);
  const defaultFlow = flows.find((f) => f.id === DEFAULT_FLOW_ID) ?? flows[0] ?? null;
  const selectedFlow =
    flows.find((f) => f.id === selectedFlowId) ?? defaultFlow;
  const resolvedSnapshotIndex =
    snapshotIndex ?? quickLaunchSnapshotIndex(selectedFlow);
  const clampedSnapshotIndex = selectedFlow
    ? Math.min(
        Math.max(Math.trunc(resolvedSnapshotIndex) || 0, 0),
        Math.max(selectedFlow.snapshots.length - 1, 0),
      )
    : 0;
  const snapshot = selectedFlow?.snapshots[clampedSnapshotIndex] ?? null;

  const features = useMemo<readonly number[] | null>(() => {
    if (!snapshot) return null;
    return snapshot.features.map((value, i) => overrides[i] ?? value);
  }, [snapshot, overrides]);

  const modifiedIndices = useMemo<number[]>(() => {
    if (!snapshot || !features) return [];
    const out: number[] = [];
    features.forEach((value, i) => {
      if (value !== snapshot.features[i]) out.push(i);
    });
    return out;
  }, [snapshot, features]);

  const handleSelectFlow = (flowId: string) => {
    setSelectedFlowId(flowId);
    setSnapshotIndex(0);
    setOverrides({});
  };

  const handleSelectSnapshot = (index: number) => {
    setSnapshotIndex(index);
    setOverrides({});
  };

  const handleResetOverrides = () => {
    setOverrides({});
  };

  const handleFeatureChange = (index: number, value: number) => {
    setOverrides((prev) => ({ ...prev, [index]: value | 0 }));
  };

  const handleQuickLaunch = (scenarioId: ScenarioId) => {
    const flow = flows.find((f) => f.id === scenarioId) ?? null;
    if (!flow) return;
    setSelectedFlowId(flow.id);
    setSnapshotIndex(quickLaunchSnapshotIndex(flow));
    setOverrides({});
  };

  const handleEpochSaltChange = (nextSalt: number) => {
    setPrevSalt(epochSalt >>> 0);
    setEpochSalt(nextSalt >>> 0);
  };

  const handleActiveSlotChange = (slot: ActiveSlot) => {
    setActiveSlot(slot);
  };

  const bundle = data?.models ?? null;
  const receipts = data?.receipts ?? null;
  const flowKey = selectedFlow?.flow_key_hex ?? null;

  return (
    <ErrorBoundary lang={lang}>
      <div className="min-h-screen bg-[#0B0F19] font-sans text-slate-100">
        <div id="overview">
        <HeroHeader
          lang={lang}
          onLangChange={setLang}
          receipts={receipts}
          loading={loading}
          error={error}
          activeScenarioId={selectedFlow?.id ?? null}
          onQuickLaunch={handleQuickLaunch}
        />
      </div>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        {error && !data ? (
          <section
            role="alert"
            className="rounded-lg border border-red-500/50 bg-red-500/10 p-6 text-center"
          >
            <ShieldAlert className="mx-auto size-6 text-red-300" aria-hidden="true" />
            <h2 className="mt-2 text-base font-semibold text-red-100">
              {activeCopy.data.errorTitle}
            </h2>
            <p className="mx-auto mt-1 max-w-xl font-mono text-xs leading-5 break-all text-red-200/90">
              {error}
            </p>
            <button
              type="button"
              onClick={refetch}
              className="mt-4 inline-flex items-center gap-2 rounded-md border border-red-400/60 bg-[#111827] px-4 py-2 font-mono text-sm text-red-100 transition-colors hover:border-red-300 hover:text-white"
            >
              <RefreshCw className="size-4" aria-hidden="true" />
              {activeCopy.data.retry}
            </button>
          </section>
        ) : loading && !data ? (
          <section
            role="status"
            className="rounded-lg border border-[#1F2937] bg-[#111827] p-6 text-center"
          >
            <p className="font-mono text-sm text-slate-300">{activeCopy.data.loading}</p>
            <button
              type="button"
              onClick={refetch}
              className="mt-3 inline-flex items-center gap-2 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-1.5 font-mono text-xs text-slate-200 transition-colors hover:border-emerald-500/60 hover:text-emerald-300"
            >
              <RefreshCw className="size-3.5" aria-hidden="true" />
              {activeCopy.data.retry}
            </button>
          </section>
        ) : data ? (
          <>
            <p role="status" className="font-mono text-[11px] text-slate-400">
              {activeCopy.data.loaded}
            </p>

            <div id="scenarios" className="space-y-6">
              <div id="cascade">
                <PipelineStage
                  lang={lang}
                  bundle={bundle}
                  receipts={receipts}
                  sampleFlows={data.sampleFlows}
                  selectedFlowId={selectedFlow?.id ?? null}
                  snapshotIndex={clampedSnapshotIndex}
                  features={features}
                  epochSalt={epochSalt}
                  activeSlot={activeSlot}
                  selectFlow={handleSelectFlow}
                  selectSnapshot={handleSelectSnapshot}
                  resetOverrides={handleResetOverrides}
                />
              </div>

              <FeatureControls
                lang={lang}
                bundle={bundle}
                features={features}
                modifiedIndices={modifiedIndices}
                onFeatureChange={handleFeatureChange}
                onReset={handleResetOverrides}
              />

              <MtdSaltSandbox
                lang={lang}
                bundle={bundle}
                receipts={receipts}
                sampleFlows={data.sampleFlows}
                selectedFlowId={selectedFlow?.id ?? null}
                snapshotIndex={clampedSnapshotIndex}
                features={features}
                epochSalt={epochSalt}
                previousEpochSalt={prevSalt}
                activeSlot={activeSlot}
                onEpochSaltChange={handleEpochSaltChange}
              />

              <EngineArena
                lang={lang}
                bundle={bundle}
                receipts={receipts}
                features={features}
                flowKey={flowKey}
                epochSalt={epochSalt}
                activeSlot={activeSlot}
                onActiveSlotChange={handleActiveSlotChange}
              />

              <TreeInspector
                lang={lang}
                bundle={bundle}
                receipts={receipts}
                features={features}
                flowKey={flowKey}
                epochSalt={epochSalt}
                activeSlot={activeSlot}
                oracle={snapshot?.oracle ?? null}
                modifiedIndices={modifiedIndices}
              />
            </div>

            {/* Receipts (verifier programs) */}
            <section
              id="receipts"
              className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
              aria-label={appCopy.receiptsTitle}
            >
              <h2 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
                {appCopy.receiptsTitle}
              </h2>
              <p className="mt-1 max-w-3xl font-mono text-[11px] leading-4 text-slate-400">
                {appCopy.receiptsHint}
              </p>
              {receipts && receipts.verifier.programs.length > 0 ? (
                <div className="mt-3 overflow-x-auto rounded-md border border-[#1F2937] bg-[#0B0F19]">
                  <table className="w-full min-w-[480px] text-left font-mono text-xs">
                    <thead>
                      <tr className="border-b border-[#1F2937] text-slate-400">
                        <th className="px-3 py-2 font-medium">{appCopy.programCol}</th>
                        <th className="px-3 py-2 font-medium">{appCopy.insnsCol}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {receipts.verifier.programs.map((program) => (
                        <tr
                          key={`${program.index}-${program.name}`}
                          className="border-b border-[#1F2937]/60 text-slate-200 last:border-0"
                        >
                          <td className="px-3 py-2">{program.name}</td>
                          <td className="px-3 py-2 tabular-nums">
                            {formatInt(program.verified_insns)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="mt-3 font-mono text-xs text-slate-400">
                  {appCopy.receiptsEmpty}
                </p>
              )}
            </section>

            {/* Frozen ABI v2 contract */}
            <section
              id="abi"
              className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
              aria-label={appCopy.abiTitle}
            >
              <h2 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
                {appCopy.abiTitle}
              </h2>
              <dl className="mt-3 grid gap-x-8 gap-y-2 font-mono text-xs sm:grid-cols-2">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{appCopy.abiFlowKey}</dt>
                  <dd className="text-slate-200">{appCopy.abiFlowKeyValue}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{appCopy.abiFeatures}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {data.models.features.length} · f0–f{data.models.features.length - 1}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{appCopy.abiScores}</dt>
                  <dd className="text-slate-200">{appCopy.abiScoresValue}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{appCopy.abiSchema}</dt>
                  <dd className="text-slate-200">{data.models.schema}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{appCopy.abiThresholds}</dt>
                  <dd className="tabular-nums text-slate-200">
                    τ₀.₅ {formatInt(data.models.thresholds.tau_05)} · τ₂ GBDT{' '}
                    {formatInt(data.models.thresholds.tau_2_gbdt)} · τ₂ MLP{' '}
                    {formatInt(data.models.thresholds.tau_2_mlp)}
                  </dd>
                </div>
              </dl>
              <p
                tabIndex={0}
                title={activeCopy.tooltips.abi}
                className="mt-3 border-l-2 border-violet-500 bg-violet-500/5 px-3 py-2 font-mono text-[11px] leading-4 text-violet-200"
              >
                {activeCopy.abi.tooltip}
              </p>
            </section>
          </>
        ) : (
          <section
            role="status"
            className="rounded-lg border border-[#1F2937] bg-[#111827] p-6 text-center"
          >
            <p className="font-mono text-sm text-slate-300">{activeCopy.data.loading}</p>
          </section>
        )}
      </main>

      <footer className="border-t border-[#1F2937] bg-[#111827]">
        <div className="mx-auto max-w-7xl space-y-2 px-4 py-6 sm:px-6 lg:px-8">
          <p className="font-mono text-xs text-slate-300">{appCopy.footerPhase}</p>
          <p className="font-mono text-[11px] text-slate-400">
            {appCopy.footerRepro}:{' '}
            <a
              href="https://github.com/datnguyentien2006/OrthoGuard-XDP/blob/main/paper_v2/REPRODUCIBILITY.md"
              target="_blank"
              rel="noreferrer"
              className="text-emerald-300 underline underline-offset-2 hover:text-emerald-200"
            >
              paper_v2/REPRODUCIBILITY.md
            </a>
          </p>
          <p
            tabIndex={0}
            title={activeCopy.tooltips.scope}
            className="max-w-3xl border-l-2 border-amber-400 bg-amber-400/5 px-3 py-2 font-mono text-xs leading-5 text-amber-200"
          >
            {activeCopy.hero.scopeNote}
          </p>
        </div>
      </footer>
      </div>
    </ErrorBoundary>
  );
}

export default App;
