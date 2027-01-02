import { useEffect, useMemo, useState } from 'react';
import {
  CASCADE_FUNNEL_BUCKETS,
  runHoldoutBatch,
  runMtdSaltSweep,
} from '../engine/batchReplay';
import { dataUrl } from '../hooks/useOrthoGuardData';
import type {
  BatchSampleOutcome as BSO,
  HoldoutReplayDataset as DS,
  HoldoutSample as HS,
  ModelsV2Bundle as Bnd,
  ScoreHistogram as SH,
} from '../engine/ogTypes';
import { getCopy, type Locale } from '../i18n/copy';
import {
  FAMO,
  FI,
  F4,
  F6,
  FR,
  FSR,
  Grp,
  MODES,
  PILL,
  RC,
  SD,
  SB,
  Seg,
  TH,
  TD,
  att,
  emsg,
  hx,
  makeInspected,
  type InspectedSample,
} from './proofShared';

export type { InspectedSample } from './proofShared';

export interface HoldoutReplayTabProps {
  lang?: Locale;
  bundle: Bnd | null;
  replayDataset?: DS | null;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  onInspectSample?: (s: InspectedSample) => void;
}

export function HoldoutReplayTab({
  lang = 'en',
  bundle: B,
  replayDataset: RD,
  loading: loadProp,
  error: errProp,
  onRetry,
  onInspectSample: cb,
}: HoldoutReplayTabProps) {
  const loc = lang === 'vi' ? 'vi' : 'en';
  const t = getCopy(loc).holdoutReplay;
  const famA = [
    t.family.benign,
    t.family.availabilityDos,
    t.family.confidentialityExfilC2,
    t.family.integrityScanAbuse,
  ];
  const famL = (f: string): string => famA[FAMO.indexOf(f as (typeof FAMO)[number])] ?? f;
  const funL = [
    t.funnel.tier05Drop,
    t.funnel.tier05Pass,
    t.funnel.tier1ClearBenign,
    t.funnel.tier1ClearAttack,
    t.funnel.tier2GbdtPass,
    t.funnel.tier2GbdtDrop,
    t.funnel.tier2MlpPass,
    t.funnel.tier2MlpDrop,
    t.funnel.entryUnevaluatedPass,
  ];
  const FF = [SD, '#15803D', '#15803D', SD, '#15803D', SD, '#15803D', SD, '#B45309'];
  const [mode, setMode] = useState<'offline_cascade' | 'live_kernel'>('offline_cascade');
  const [slot, setSlot] = useState<'gbdt' | 'mlp'>('gbdt');
  const [salt, setSalt] = useState(0);
  const [flt, setFlt] = useState('All');
  const [hv, setHv] = useState('all');
  // Standalone fallback fetch (App passes replayDataset/loading/error/onRetry).
  const external = RD !== undefined || loadProp !== undefined || errProp !== undefined || onRetry !== undefined;
  const [fds, setFds] = useState<DS | null>(null);
  const [ferr, setFerr] = useState<string | null>(null);
  const [rel, setRel] = useState(0);
  useEffect(() => {
    if (external) return;
    if (typeof fetch !== 'function') {
      setFerr('fetch unavailable');
      return;
    }
    const c = new AbortController();
    const u = dataUrl('holdout_replay.json');
    setFerr(null);
    fetch(u, { signal: c.signal })
      .then(async (r) => {
        if (!r.ok) throw new Error(`Failed to load ${u} (HTTP ${r.status})`);
        return (await r.json()) as DS;
      })
      .then((d) => {
        if (!c.signal.aborted) setFds(d);
      })
      .catch((e: unknown) => {
        if (c.signal.aborted) return;
        setFds(null);
        setFerr(e instanceof Error ? e.message : String(e));
      });
    return () => c.abort();
  }, [external, rel]);
  const ds: DS | null = external ? (RD ?? null) : fds;
  const ferrShown = external ? (errProp ?? null) : ferr;
  const loading = external ? Boolean(loadProp) : !fds && !ferr;
  useEffect(() => {
    if (ds && ds.salts.length && !ds.salts.some((s) => (s.u32 >>> 0) === (salt >>> 0))) {
      const f = ds.salts[0];
      if (f) setSalt(f.u32 >>> 0);
    }
  }, [ds, salt]);
  const opts = { activeSlot: slot, epochSalt: salt >>> 0, executionMode: mode };
  const run = (d: DS | null) =>
    !B || !d ? { result: null, error: null } : att(() => runHoldoutBatch(B, d, opts));
  const batch = useMemo(() => run(ds), [B, ds, slot, salt, mode]);
  const winDs = useMemo(
    () => (ds ? { ...ds, samples: ds.samples.filter((s) => s.pkt_idx >= 6) } : null),
    [ds],
  );
  const winBatch = useMemo(() => run(winDs), [B, winDs, slot, salt, mode]);
  const sweep = useMemo(() => {
    if (!B || !ds) return { result: null, error: null };
    const sl = ds.salts.map((s) => s.u32 >>> 0);
    return att(() => runMtdSaltSweep(B, ds, sl.length ? sl : [salt >>> 0], mode));
  }, [B, ds, salt, mode]);
  const famRows = useMemo(() => {
    if (!B || !ds) return [];
    const pr = [...new Set(ds.samples.map((s) => s.family))];
    const od = [...FAMO.filter((f) => pr.includes(f)), ...pr.filter((f) => !(FAMO as readonly string[]).includes(f)).sort()];
    return od.map((family) => ({
      family,
      ...run({ ...ds, samples: ds.samples.filter((s) => s.family === family) }),
    }));
  }, [B, ds, slot, salt, mode]);
  const byId = new Map((ds?.samples ?? []).map((s) => [s.id, s] as const));
  const res = batch.result;
  const wres = winBatch.result;
  const p = ds?.provenance;
  const tot = p?.n_samples ?? ds?.summary?.n_samples ?? ds?.samples.length ?? 0;
  const srcSha = (p as { source_files_sha256?: string } | undefined)?.source_files_sha256;
  const provSha = ((typeof srcSha === 'string' && srcSha ? srcSha : ds?.abi_sha256)?.slice(0, 12)) ?? '—';
  const smp = ds?.samples ?? [];
  const defer = smp.filter((s) => s.pkt_idx >= 1 && s.pkt_idx <= 3).length;
  const win = smp.filter((s) => s.pkt_idx >= 6).length;
  const mkInsp = (s: HS, o: BSO): InspectedSample =>
    makeInspected(s, 'holdout', slot, salt, mode, o);
  const hp: [SH, string][] = res
    ? [
        [res.histograms.tier05, t.histogram.tier05],
        [res.histograms.gbdt_mtd, t.histogram.gbdtMtd],
        [res.histograms.tiny_mlp_int8, t.histogram.tinyMlp],
      ]
    : [];
  const hshow = hv === 'all' ? hp : hv === 'tier05' ? hp.slice(0, 1) : hp.slice(1);
  const fmax = res ? Math.max(1, ...CASCADE_FUNNEL_BUCKETS.map((x) => res.funnel.counts[x])) : 1;
  const famRates = famRows.map((r) => {
    const c = r.result?.confusion;
    return {
      family: r.family,
      n: c?.total ?? 0,
      benignPass: c && c.tn + c.fp > 0 ? c.tn / (c.tn + c.fp) : null,
      attackDrop: c && c.tp + c.fn > 0 ? c.tp / (c.tp + c.fn) : null,
    };
  });
  const retry = (): void => {
    if (onRetry) onRetry();
    else setRel((k) => k + 1);
  };
  const provSources = (p?.source_files ?? []).map((f) => `${f.name} (${f.rows_selected}/${f.rows_total}) ${f.sha256}`);
  const overlap = (p?.overlap_with_sample_scenarios?.sample_ids ?? []).join(', ');
  const pctStr = (v: number | null): string => (v === null ? '—' : `${(v * 100).toFixed(1)}%`);
  const famW = 250;
  const saltPer = sweep.result?.perSalt ?? [];

  return (
    <section
      data-testid="holdout-replay-tab"
      data-execution-mode={mode}
      data-active-slot={slot}
      data-epoch-salt={salt >>> 0}
      className="og-panel"
    >
      <div data-testid="holdout-replay">
        <h2>{t.title}</h2>
        <p className="og-note mt-1">{t.summary}</p>
        <p className="og-warnb">{t.scopeBanner}</p>
        {ds ? (
          <>
            <p className="og-prv">
              Provenance · {p?.dataset ?? 'og_modern_cia'}/heldout_eval · 240=12×20 · seed 20261229 ·{' '}
              {FI(tot)} samples · {`${defer}/${tot} ${loc === 'vi' ? 'pkt1/2/3 bị hoãn so với pkt6+' : 'pkt1/2/3 deferred vs pkt6+'}`} · pkt6+ {FI(win)} · Gate-2 0.610890 vs R1 0.648641
            </p>
            <details className="og-det">
              <summary className="og-sum">Provenance details · SHA-256 · shards · overlap IDs</summary>
              <p className="og-mn2">ABI SHA {provSha}… · {ds.abi_sha256}</p>
              <p className="og-mn2">Weighted selection · {p?.selection_method ?? 'stratified heldout_eval'}</p>
              <p className="og-mn2">Shards: {provSources.length ? provSources.join('; ') : '—'}</p>
              <p className="og-mn2">Overlap sample IDs ({p?.overlap_with_sample_scenarios?.n_rows ?? 0}): {overlap || '—'}</p>
            </details>
          </>
        ) : null}
        <div className="og-cc">
          <Grp l="Mode" c={MODES.map(([v, l]) => (
            <Seg key={v} a={['data-value', v]} on={mode === v} click={() => setMode(v)}>{l}</Seg>
          ))} />
          <Grp l="Tier-2" c={([['gbdt', t.histogram.gbdtMtd], ['mlp', t.histogram.tinyMlp]] as ['gbdt' | 'mlp', string][]).map(([v, l]) => (
            <Seg key={v} a={['data-slot', v]} on={slot === v} click={() => setSlot(v)}>{l}</Seg>
          ))} />
          {ds?.salts.length ? (
            <Grp l={t.saltSweep.salt} c={ds.salts.map((s) => (
              <Seg key={s.u32} a={['data-salt', hx(s.u32)]} on={(salt >>> 0) === (s.u32 >>> 0)} al={`${t.saltSweep.salt} ${s.hex}`} click={() => setSalt(s.u32 >>> 0)}>{s.hex}</Seg>
            ))} />
          ) : null}
        </div>
        {ferrShown && !ds ? (
          <div role="alert" className="og-errc">
            <h4 className="og-errh">Could not load holdout replay</h4>
            <p className="og-errp">{ferrShown}</p>
            <button onClick={retry} className="og-btn og-mt3">Retry</button>
          </div>
        ) : !B ? (
          <p className="og-waitc">Waiting for model bundle…</p>
        ) : !ds ? (
          <p className="og-waitc">{loading ? 'Waiting for holdout dataset…' : 'Waiting for holdout dataset…'}</p>
        ) : batch.error || !res ? (
          <p className="og-alr">{emsg(batch.error)}</p>
        ) : (
          <>
            <div className="og-grid2">
              <div className="og-sv">
                <svg data-testid="proof-funnel-svg" role="img" aria-label={t.funnel.title} viewBox={`0 0 980 ${38 + CASCADE_FUNNEL_BUCKETS.length * 26}`} className="og-svg" fontSize={11}>
                  <text x={8} y={18}>{t.funnel.title} (n={FI(res.funnel.total)})</text>
                  {CASCADE_FUNNEL_BUCKETS.map((b, i) => {
                    const c = res.funnel.counts[b];
                    const q = res.funnel.percentages[b];
                    const y = 30 + i * 26;
                    const w = (c / fmax) * 340;
                    return (
                      <g key={b} data-bucket={b} data-count={c} data-pct={F4(q)} data-bar-x="368" data-label-width="360">
                        <text x={8} y={y + 15}>{funL[i]}</text>
                        <rect x={368} y={y + 5} width={w} height={14} fill={FF[i]} data-bar-x="368" />
                        <text x={376 + w} y={y + 16} fill="#52525B">{FI(c)} · {q === null ? '—' : `${q.toFixed(1)}%`}</text>
                      </g>
                    );
                  })}
                </svg>
                {mode === 'live_kernel' ? (
                  <p data-testid="proof-live-funnel-deferred" className="og-mn2">
                    Live funnel — pkt1/2/3 deferred vs pkt6+ · {FI(defer)} deferred · Entry unevaluated PASS
                  </p>
                ) : null}
              </div>
              <div className="og-sv">
                <div className="og-hrow2">
                  {([['all', 'All panels'], ['tier05', 'Tier-0.5'], ['tier2', 'Tier-2']] as const).map(([v, l]) => (
                    <Seg key={v} a={['data-hist-view', v]} on={hv === v} click={() => setHv(v)}>{l}</Seg>
                  ))}
                </div>
                <svg data-testid="proof-histogram-svg" viewBox={`0 0 760 ${24 + hshow.length * 104}`} className="og-svg">
                  {hshow.map(([h, label], pi) => {
                    const tp = 16 + pi * 104;
                    const bs = tp + 68;
                    const bw = h.bins.length ? 696 / h.bins.length : 696;
                    const mx = Math.max(1, ...h.bins.map((b) => b.benign + b.attack));
                    const ti = h.bins.findIndex((bin) => bin.lower === h.threshold || bin.upper === h.threshold);
                    const tx = ti < 0 ? 48 + 6 * bw : h.bins[ti]?.lower === h.threshold ? 48 + ti * bw : 48 + (ti + 1) * bw;
                    const tc = Math.min(48 + h.bins.length * bw, Math.max(48, tx));
                    return (
                      <g key={h.model} data-model={h.model} data-threshold={h.threshold}>
                        <text x={48} y={tp + 4}>{label}</text>
                        <g data-legend-group={h.model}>
                          <rect x={540} y={tp - 6} width={12} height={10} fill={SB} data-legend-item="benign" />
                          <text x={556} y={tp + 4} data-legend-label="benign">{t.histogram.benign}</text>
                          <rect x={648} y={tp - 6} width={12} height={10} fill={SD} data-legend-item="attack" />
                          <text x={664} y={tp + 4} data-legend-label="attack">{t.histogram.attack}</text>
                        </g>
                        {h.bins.map((bin, i) => {
                          const x = 48 + i * bw;
                          const w = Math.max(1, bw - 2);
                          const bh = (bin.benign / mx) * 52;
                          const ah = (bin.attack / mx) * 52;
                          return [
                            <rect key={`b${i}`} x={x + 1} y={bs - bh} width={w / 2} height={bh} fill={SB} data-benign={bin.benign} />,
                            <rect key={`a${i}`} x={x + 1 + w / 2} y={bs - ah} width={w / 2} height={ah} fill={SD} data-attack={bin.attack} />,
                          ];
                        })}
                        <line x1={tc} y1={tp + 10} x2={tc} y2={bs} stroke="#18181B" strokeWidth={2} strokeDasharray="4 2" data-tau-marker="true" data-threshold={h.threshold} data-tau-x={tc.toFixed(1)} />
                        <text x={tc} y={tp + 22} textAnchor="middle" fill="#18181B" fontWeight={700} data-tau-label="true" data-threshold={h.threshold}>{`τ ${h.threshold}`}</text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            </div>
            <div className="og-bx4">
              <h4>{t.family.title} · Benign-Pass / Attack-Drop · 4-Salt MTD Stability</h4>
              <svg data-testid="proof-family-mtd-svg" role="img" aria-label={t.family.title} viewBox="0 0 980 250" className="og-svg" fontSize={11}>
                {famRates.map((r, i) => {
                  const y = 34 + i * 27;
                  const bwB = r.benignPass === null ? 0 : r.benignPass * famW;
                  const bwA = r.attackDrop === null ? 0 : r.attackDrop * famW;
                  return (
                    <g key={r.family} data-family={r.family} data-n={r.n} data-benign-pass-rate={F6(r.benignPass)} data-attack-drop-rate={F6(r.attackDrop)}>
                      <text x={8} y={y + 14}>{famL(r.family)}</text>
                      {bwB > 0 ? <rect x={246} y={y + 2} width={bwB} height={6} fill="#15803D" data-rate="benign-pass" /> : null}
                      {bwA > 0 ? <rect x={246} y={y + 11} width={bwA} height={6} fill={SD} data-rate="attack-drop" /> : null}
                      <text x={510} y={y + 13} fill="#52525B">B {pctStr(r.benignPass)} · A {pctStr(r.attackDrop)}</text>
                    </g>
                  );
                })}
                <line x1={8} y1={148} x2={972} y2={148} stroke="#E4E4E7" />
                <text x={8} y={166}>
                  4-Salt MTD Stability · ΔRecall {FSR(sweep.result?.recallDelta ?? null)} · ΔFPR {FSR(sweep.result?.fprDelta ?? null)}
                </text>
                {saltPer.map((e, i) => {
                  const x = 8 + i * 241;
                  return (
                    <g key={e.saltHex} data-salt={e.saltHex} data-recall={F6(e.recall)} data-fpr={F6(e.fpr)}>
                      <rect x={x} y={178} width={232} height={56} rx={6} fill="#FAFAFA" stroke="#E4E4E7" />
                      <text x={x + 8} y={197} fill="#18181B" fontWeight={700}>{e.saltHex}</text>
                      <text x={x + 8} y={216} fill="#52525B">R {FR(e.recall)} · FPR {FR(e.fpr)}</text>
                    </g>
                  );
                })}
              </svg>
            </div>
            <div className="og-bx4">
              <h4>Confusion 2×2</h4>
              <div data-testid="proof-confusion" data-recall={F6(res.confusion.recall)} data-fpr={F6(res.confusion.fpr)} className="og-confgrid">
                {([['TP', res.confusion.tp], ['FN', res.confusion.fn], ['FP', res.confusion.fp], ['TN', res.confusion.tn]] as [string, number][]).map(([code, n]) => {
                  const ok = code === 'TP' || code === 'TN';
                  return (
                    <div key={code} data-cell={code} className={ok ? 'og-okc' : 'og-bdc'}>
                      <p className="og-ld">{code} → {code === 'TP' || code === 'FP' ? 'DROP' : 'PASS'}</p>
                      <p className="og-big">{FI(n)}</p>
                    </div>
                  );
                })}
              </div>
              <p className="og-mn2">Recall {FR(res.confusion.recall)} · FPR {FR(res.confusion.fpr)} · Precision {FR(res.confusion.precision)} · Accuracy {FR(res.confusion.accuracy)}</p>
              {winBatch.error || !wres ? (
                <p className="og-e2">{emsg(winBatch.error)}</p>
              ) : (
                <div data-testid="proof-window-evaluated" data-recall={F6(wres.confusion.recall)} data-fpr={F6(wres.confusion.fpr)} className="og-win">
                  Window-Evaluated (pkt6+) · Full-{FI(tot)} · n={FI(wres.total)} · Recall {FR(wres.confusion.recall)} · FPR {FR(wres.confusion.fpr)} · Precision {FR(wres.confusion.precision)} · TP {FI(wres.confusion.tp)} · FP {FI(wres.confusion.fp)} · TN {FI(wres.confusion.tn)} · FN {FI(wres.confusion.fn)}
                </div>
              )}
            </div>
            <div className="og-bx">
              <h4>{t.family.title}</h4>
              <table className="og-table og-t1"><thead><tr>{TH(['Family', 'n', 'TP', 'FP', 'TN', 'FN', 'Recall', 'FPR', 'Precision'])}</tr></thead>
                <tbody>
                  {famRows.map((r) => (
                    <tr key={r.family} data-family={r.family}>
                      <td>{famL(r.family)}</td>
                      {r.error || !r.result ? <td colSpan={8} className="og-mn text-og-drop">{emsg(r.error)}</td> : RC(r.result.confusion)}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="og-bx">
              <h4>{t.saltSweep.title}</h4>
              {sweep.error || !sweep.result ? (
                <p className="og-e2">{emsg(sweep.error)}</p>
              ) : (
                <>
                  <table className="og-table og-t1" data-testid="proof-salt-sweep" data-recall-delta={F6(sweep.result.recallDelta)} data-fpr-delta={F6(sweep.result.fprDelta)}>
                    <thead><tr>{TH([t.saltSweep.salt, 'TP', 'FP', 'TN', 'FN', t.saltSweep.recall, t.saltSweep.fpr, 'Precision'])}</tr></thead>
                    <tbody>
                      {sweep.result.perSalt.map((e) => (
                        <tr key={e.saltHex} data-salt={e.saltHex}>
                          <td>{e.saltHex}</td>
                          {TD([e.tp, e.fp, e.tn, e.fn].map(FI))}
                          {TD([e.recall, e.fpr, e.precision].map(FR))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="og-mn2">ΔRecall {FSR(sweep.result.recallDelta)} · ΔFPR {FSR(sweep.result.fprDelta)}</p>
                </>
              )}
            </div>
            <div className="og-bx">
              <div className="og-hrow">
                <div className="og-hrow2">
                  {['All', 'TP', 'FP', 'TN', 'FN', 'Boundary'].map((f) => (
                    <Seg key={f} a={['data-filter', f]} on={flt === f} click={() => setFlt(f)}>{f}</Seg>
                  ))}
                </div>
              </div>
              <div className="og-scroll">
                <table className="og-table og-t860" data-testid="proof-sample-table">
                  <thead><tr>{TH(['ID', 'Family', 'Truth', 'Pkt', 'Outcome', 'Action'])}</tr></thead>
                  <tbody>
                    {(flt === 'All' ? res.outcomes : flt === 'Boundary' ? res.outcomes.filter((x) => x.isBoundary) : res.outcomes.filter((x) => x.outcome === flt)).map((o) => {
                      const s = byId.get(o.id);
                      const atk = s?.ground_truth === 1;
                      return s ? (
                        <tr key={o.id} data-outcome={o.outcome}>
                          <td>{s.id}</td>
                          <td>{famL(s.family)}<span className="og-lb">{s.subtype}</span></td>
                          <td><span className={atk ? 'og-pill-drop' : 'og-pill-pass'}>{atk ? t.histogram.attack : t.histogram.benign}</span></td>
                          <td>{s.pkt_idx}</td>
                          <td><span className={PILL[o.outcome]}>{o.outcome}</span>{o.isBoundary ? <span className="og-pill-warn ml-1">Boundary</span> : null}</td>
                          <td><button data-action="inspect-model-anatomy" data-sample-id={s.id} onClick={() => cb?.(mkInsp(s, o))} className="og-btn">Inspect in Model Anatomy</button></td>
                        </tr>
                      ) : null;
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
        <p className="og-notebar">{t.disclaimer}</p>
      </div>
    </section>
  );
}
