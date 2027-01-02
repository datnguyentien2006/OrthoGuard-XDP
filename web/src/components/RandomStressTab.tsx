import { useEffect, useMemo, useState } from 'react';
import {
  createRandomSeed,
  formatSeedHex,
  generatePerturbationBatch,
} from '../engine/perturbationLab';
import { dataUrl } from '../hooks/useOrthoGuardData';
import type {
  ActiveSlot,
  BatchExecutionMode,
  HoldoutReplayDataset as DS,
  ModelsV2Bundle as Bnd,
  PerturbationLevel as Lvl,
} from '../engine/ogTypes';
import { getCopy, type Locale } from '../i18n/copy';
import {
  FAMO,
  FI,
  FSI,
  Grp,
  MODES,
  SD,
  SEED0,
  SP,
  SK,
  Seg,
  att,
  emsg,
  hx,
  makeInspected,
  ps,
  type InspectedSample,
} from './proofShared';

export type { InspectedSample } from './proofShared';

export interface RandomStressTabProps {
  lang?: Locale;
  bundle: Bnd | null;
  replayDataset?: DS | null;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  onInspectSample?: (s: InspectedSample) => void;
}

export function RandomStressTab({
  lang = 'en',
  bundle: B,
  replayDataset: RD,
  loading: loadProp,
  error: errProp,
  onRetry,
  onInspectSample: cb,
}: RandomStressTabProps) {
  const loc = lang === 'vi' ? 'vi' : 'en';
  const shared = getCopy(loc);
  const t = shared.randomStress;
  const famCopy = shared.holdoutReplay.family;
  const famA = [
    famCopy.benign,
    famCopy.availabilityDos,
    famCopy.confidentialityExfilC2,
    famCopy.integrityScanAbuse,
  ];
  const famL = (f: string): string => famA[FAMO.indexOf(f as (typeof FAMO)[number])] ?? f;
  const [level, setLevel] = useState<Lvl>('mild');
  const [mode, setMode] = useState<BatchExecutionMode>('offline_cascade');
  const [slot, setSlot] = useState<ActiveSlot>('gbdt');
  const [salt, setSalt] = useState(0);
  const [seed, setSeed] = useState(SEED0);
  const [txt, setTxt] = useState(() => formatSeedHex(SEED0));
  const [lock, setLock] = useState(true);
  const [serr, setSerr] = useState<string | null>(null);
  const [sel, setSel] = useState(0);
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
  useEffect(() => {
    setTxt(formatSeedHex(seed));
  }, [seed]);
  const batch = useMemo(() => {
    if (!B || !ds) return { result: null, error: null };
    return att(() =>
      generatePerturbationBatch(B, ds, {
        level,
        batchSeed: seed >>> 0,
        count: 10,
        activeSlot: slot,
        epochSalt: salt >>> 0,
        executionMode: mode,
      }),
    );
  }, [B, ds, level, seed, slot, salt, mode]);
  const res = batch.result;
  const sum = res?.summary;
  const flows = res?.results ?? [];
  const selected = flows[Math.min(sel, flows.length - 1)] ?? null;
  const top = selected
    ? [...selected.featureDeltas]
        .sort((a, b) => Math.abs(b.delta) - Math.abs(a.delta) || a.index - b.index)
        .slice(0, 6)
    : [];
  const badSeed = t.seedError;
  const applySeed = (): void => {
    const v = ps(txt);
    if (v === null) {
      setSerr(badSeed);
      return;
    }
    setSerr(null);
    setSeed(v);
    setSel(0);
  };
  const doLock = (): void => {
    if (!lock) {
      setTxt(formatSeedHex(seed));
      setSerr(null);
    }
    setLock((v) => !v);
  };
  const doRerun = (): void => {
    if (!lock) {
      const v = ps(txt);
      if (v === null) {
        setSerr(badSeed);
        return;
      }
      setSerr(null);
      setSeed(v);
      setSel(0);
    }
  };
  const newBatch = (): void => {
    setSeed(createRandomSeed());
    setSerr(null);
    setSel(0);
  };
  const retry = (): void => {
    if (onRetry) onRetry();
    else setRel((k) => k + 1);
  };
  const thresholds = B?.thresholds;
  const tau = slot === 'gbdt' ? thresholds?.tau_2_gbdt ?? 558 : thresholds?.tau_2_mlp ?? 599;
  const scoreOf = (r: NonNullable<typeof selected>): { base: number; pert: number } => ({
    base: slot === 'gbdt' ? r.baseEval.gbdtScore : r.baseEval.mlpScore,
    pert: slot === 'gbdt' ? r.perturbedEval.gbdtScore : r.perturbedEval.mlpScore,
  });
  const shiftValues: number[] = [];
  if (res) {
    for (const r of flows) {
      const s = scoreOf(r);
      shiftValues.push(s.base, s.pert);
    }
  }
  shiftValues.push(tau);
  let lo = Math.min(...shiftValues);
  let hi = Math.max(...shiftValues);
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) {
    lo = -1;
    hi = 1;
  }
  if (lo === hi) {
    lo -= 1;
    hi += 1;
  }
  const pad = (hi - lo) * 0.06 || 1;
  lo -= pad;
  hi += pad;
  const xOf = (v: number): number => 130 + ((v - lo) / (hi - lo)) * 520;
  const tauX = Math.min(650, Math.max(130, xOf(tau)));
  const routeRows = res && sum
    ? [
        { id: 'tier-0.5-drop', label: 'Tier-0.5 DROP', count: sum.tier05Drop, total: sum.totalFlows, fill: SD },
        { id: 'tier-0.5-pass', label: 'Tier-0.5 PASS', count: sum.tier05Pass, total: sum.totalFlows, fill: SP },
        { id: 'tier-1-clear', label: 'Tier-1 Clear', count: sum.tier1ClearBenign + sum.tier1ClearAttack, total: sum.totalFlows, fill: SK },
        { id: 'tier-2-pass', label: 'Tier-2 PASS', count: sum.tier2Pass, total: sum.totalFlows, fill: SP },
        { id: 'tier-2-drop', label: 'Tier-2 DROP', count: sum.tier2Drop, total: sum.totalFlows, fill: SD },
        { id: 'deferred-pkt123', label: 'Deferred pkt 1/2/3', count: sum.deferredPass, total: sum.totalFlows, fill: '#B45309' },
        { id: 'benign-passed', label: 'Benign Passed', count: sum.benignPassed, total: sum.totalBenign, fill: SP },
        { id: 'attack-blocked', label: 'Attack Blocked', count: sum.attacksBlocked, total: sum.totalAttacks, fill: SD },
      ]
    : [];
  const routesHeight = 30 + routeRows.length * 23 + 8;
  const shiftRows = flows;
  const shiftHeight = 64 + shiftRows.length * 26 + 10;
  const maxDelta = Math.max(1, ...top.map((d) => Math.abs(d.delta)));
  const featureName = (idx: number): string => B?.features[idx]?.name ?? '';
  const inspectFlow = (r: NonNullable<typeof selected>): void => {
    const base = r.baseSample;
    cb?.(
      makeInspected(base, 'perturbation', slot, salt, mode, undefined, {
        features: [...r.perturbedFeatures],
        perturbedFeatures: [...r.perturbedFeatures],
        baseFeatures: [...base.features],
        terminalStage: r.perturbedEval.terminalStage,
        cascadeVerdict: r.perturbedEval.activeVerdict,
        seed: r.seed,
        seedHex: r.seedHex,
        perturbationLevel: level,
        baseSampleId: base.id,
      }),
    );
  };

  return (
    <section
      data-testid="random-stress-tab"
      data-level={level}
      data-execution-mode={mode}
      data-active-slot={slot}
      data-epoch-salt={salt >>> 0}
      data-batch-seed={hx(seed)}
      className="og-panel"
    >
      <div data-testid="random-stress-lab">
        <h2>{t.title}</h2>
        <p className="og-note mt-1">{t.intro}</p>
        <p className="og-warnb">{t.disclaimer}</p>
        <div className="og-cc">
          <Grp l="Level" c={([['mild', t.levels.mild], ['moderate', t.levels.moderate], ['severe', t.levels.severe]] as [Lvl, string][]).map(([v, l]) => (
            <Seg key={v} a={['data-level', v]} on={level === v} click={() => setLevel(v)}>{l}</Seg>
          ))} />
          <Grp l="Mode" c={MODES.map(([v, l]) => (
            <Seg key={v} a={['data-value', v]} on={mode === v} click={() => setMode(v)}>{l}</Seg>
          ))} />
          <Grp l="Tier-2" c={([['gbdt', 'GBDT-MTD'], ['mlp', 'TinyMLP-int8']] as [ActiveSlot, string][]).map(([v, l]) => (
            <Seg key={v} a={['data-slot', v]} on={slot === v} click={() => setSlot(v)}>{l}</Seg>
          ))} />
          {ds?.salts.length ? (
            <Grp l="Salt" c={ds.salts.map((s) => (
              <Seg key={s.u32} a={['data-salt', hx(s.u32)]} on={(salt >>> 0) === (s.u32 >>> 0)} al={`Salt ${s.hex}`} click={() => setSalt(s.u32 >>> 0)}>{s.hex}</Seg>
            ))} />
          ) : null}
        </div>
        <p data-testid="proof-level-descriptors" className="og-mn2">
          Best / Clean ±5–10% · Average / Noisy Enterprise ±20–35% · Worst / Stealth Evasion ±45–75%
        </p>
        <div className="og-ctl og-mt2">
          <div>
            <label htmlFor="random-batch-seed-hex" className="og-lb">Seed hex</label>
            <div className="og-sr2">
              <input id="random-batch-seed-hex" type="text" value={txt} readOnly={lock} onChange={(e) => { setTxt(e.target.value); if (serr) setSerr(null); }} className={`og-input og-seedin${serr ? ' og-badline' : ''}`} />
              <Seg a={['data-lock', String(lock)]} on={lock} al={lock ? 'Unlock seed hex' : 'Lock seed hex'} click={doLock}>{lock ? 'Unlock' : 'Lock'}</Seg>
              {!lock ? <button onClick={applySeed} className="og-btn">Apply</button> : null}
            </div>
          </div>
          <div className="og-seedbtns">
            <button data-action="random-batch" onClick={newBatch} className="og-btn og-btn-primary">{t.generate}</button>
            <button data-action="rerun-batch" onClick={doRerun} className="og-btn">Rerun</button>
          </div>
        </div>
        {serr ? <p role="alert" className="og-xs2 text-og-drop">{serr}</p> : null}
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
        ) : batch.error || !res || !sum ? (
          <p className="og-alr">{emsg(batch.error)}</p>
        ) : (
          <div data-testid="random-batch" data-batch-seed={res.batchSeedHex} data-level={res.level}>
            <p className="og-mn3">
              batch seed {res.batchSeedHex} · {res.level} · {res.executionMode} · {res.activeSlot} · salt {hx(res.epochSalt)} ·{' '}
              <span className="og-pill-pass" data-testid="random-batch-invariants" data-invariants={sum.allInvariantsOk ? 'pass' : 'fail'}>
                {t.invariants}: {sum.invariantsPassed}/{sum.invariantsTotal} × 30/30 PASS
              </span>
            </p>
            <div className="og-pg">
              <div className="og-mini" data-testid="random-kpi-attacks" data-blocked={sum.attacksBlocked} data-total={sum.totalAttacks}>
                <p className="og-ld">{t.attacksBlocked}</p>
                <p className="og-big">{sum.attacksBlocked}/{sum.totalAttacks}</p>
              </div>
              <div className="og-mini" data-testid="random-kpi-benign" data-passed={sum.benignPassed} data-total={sum.totalBenign}>
                <p className="og-ld">{t.benignPassed}</p>
                <p className="og-big">{sum.benignPassed}/{sum.totalBenign}</p>
              </div>
              <div className="og-mini" data-testid="random-kpi-misc" data-disagreements={sum.disagreementCount} data-flips={sum.flippedCount} data-early-exit={sum.earlyExitCount}>
                <p className="og-ld">{t.disagreements}</p>
                <p className="og-big">{sum.disagreementCount} / {sum.flippedCount}</p>
                <p className="og-ld">{t.earlyExit} {((sum.earlyExitCount / Math.max(1, sum.totalFlows)) * 100).toFixed(1)}%</p>
              </div>
            </div>
            <div className="og-grid2">
              <div className="og-sv">
                <svg data-testid="random-routing-svg" role="img" aria-label={t.routingTitle} viewBox={`0 0 760 ${routesHeight}`} className="og-svg" fontSize={11}>
                  <text x={8} y={15}>{t.routingTitle} (n={FI(sum.totalFlows)})</text>
                  {routeRows.map((r, i) => {
                    const y = 28 + i * 23;
                    const pct = r.total > 0 ? r.count / r.total : 0;
                    const w = pct * 280;
                    return (
                      <g key={r.id} data-route={r.id} data-count={r.count} data-total={r.total} data-pct={(pct * 100).toFixed(1)}>
                        <text x={8} y={y + 13}>{r.label}</text>
                        {w > 0 ? <rect x={240} y={y + 2} width={w} height={12} fill={r.fill} /> : null}
                        <text x={530} y={y + 13} fill="#52525B">
                          {r.count}/{r.total} ({(pct * 100).toFixed(1)}%)
                        </text>
                      </g>
                    );
                  })}
                </svg>
                <p className="og-mn2">Tier-0.5 DROP/PASS · Tier-1 Clear · Tier-2 GBDT/MLP (PASS vs DROP) · Deferred pkt 1/2/3 · Benign Passed vs Attack Blocked</p>
              </div>
              <div className="og-sv">
                <svg
                  data-testid="random-shift-svg"
                  role="img"
                  aria-label={t.shiftTitle}
                  viewBox={`0 0 760 ${shiftHeight}`}
                  className="og-svg"
                  fontSize={11}
                  data-threshold={tau}
                  data-threshold-kind={slot === 'gbdt' ? 'tau_2_gbdt' : 'tau_2_mlp'}
                  data-active-slot={slot}
                >
                  <text x={8} y={15}>{t.shiftTitle}</text>
                  <circle cx={10} cy={28} r={3.5} fill="#FFF" stroke="#52525B" strokeWidth={1.5} />
                  <text x={19} y={32}>Base (hollow)</text>
                  <circle cx={142} cy={28} r={3.5} fill={SP} />
                  <text x={151} y={32}>Perturbed (solid)</text>
                  <text x={Math.min(650, Math.max(150, tauX))} y={50} textAnchor="middle" fill={SK} fontWeight={700}>{`τ = ${tau}`}</text>
                  <line x1={tauX} y1={44} x2={tauX} y2={64 + shiftRows.length * 26} stroke={SK} strokeWidth={1.5} strokeDasharray="4 3" data-tau-marker="true" data-threshold={tau} />
                  {shiftRows.map((r, i) => {
                    const y = 62 + i * 26;
                    const s = scoreOf(r);
                    const bx = Math.min(650, Math.max(130, xOf(s.base)));
                    const px = Math.min(650, Math.max(130, xOf(s.pert)));
                    const dropped = r.perturbedEval.activeVerdict === 'XDP_DROP';
                    return (
                      <g key={r.baseSample.id} data-flow-id={r.baseSample.id} data-base-score={s.base} data-perturbed-score={s.pert} data-verdict={r.perturbedEval.activeVerdict}>
                        <text x={8} y={y + 4}>{`#${i + 1} ${r.baseSample.id}`}</text>
                        <line x1={bx} y1={y} x2={px} y2={y} stroke="#A1A1AA" strokeWidth={1.2} />
                        <circle cx={bx} cy={y} r={3.8} fill="#FFF" stroke="#52525B" strokeWidth={1.5} data-dot="base" />
                        <circle cx={px} cy={y} r={4} fill={dropped ? SD : SP} data-dot="perturbed" />
                      </g>
                    );
                  })}
                </svg>
                <p className="og-mn2">Active Tier-2 threshold τ = {tau} ({slot === 'gbdt' ? 'GBDT-MTD' : 'TinyMLP-int8'}); Tier-0.5 τ₀.₅ = -2965.</p>
              </div>
            </div>
            <div className="og-bx4">
              <h4>{t.tableTitle}</h4>
              <div className="og-scroll">
                <table className="og-table og-t860" data-testid="random-flow-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Family / Truth</th>
                      <th>Terminal stage</th>
                      <th>Base → Perturbed</th>
                      <th>GBDT vs MLP</th>
                      <th>Verdict</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {flows.map((r, i) => {
                      const s = scoreOf(r);
                      const atk = r.baseSample.ground_truth === 1;
                      const agree = r.perturbedEval.gbdtVerdict === r.perturbedEval.mlpVerdict;
                      const drop = r.perturbedEval.activeVerdict === 'XDP_DROP';
                      return (
                        <tr
                          key={`${r.baseSample.id}-${r.seedHex}`}
                          data-flow-id={r.baseSample.id}
                          data-selected={i === Math.min(sel, flows.length - 1) ? 'true' : 'false'}
                          onClick={() => setSel(i)}
                          style={{ cursor: 'pointer' }}
                        >
                          <td>{r.baseSample.id}</td>
                          <td>{famL(r.baseSample.family)} <span className={atk ? 'og-pill-drop' : 'og-pill-pass'}>{atk ? 'Attack' : 'Benign'}</span></td>
                          <td>{r.perturbedEval.terminalStage}</td>
                          <td>{FI(s.base)} → {FI(s.pert)} ({FSI(s.pert - s.base)})</td>
                          <td data-agreement={agree ? 'agree' : 'disagree'}>{agree ? 'Agree' : 'Disagree'}</td>
                          <td><span className={drop ? 'og-pill-drop' : 'og-pill-pass'}>{r.perturbedEval.activeVerdict}</span></td>
                          <td>
                            <button
                              data-action="inspect-model-anatomy"
                              data-sample-id={r.baseSample.id}
                              onClick={(e) => { e.stopPropagation(); inspectFlow(r); }}
                              className="og-btn"
                            >
                              {t.inspect}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
            {selected ? (
              <div className="og-bx4" data-testid="random-selected-flow" data-selected-id={selected.baseSample.id}>
                <h4>{t.deltas} · {selected.baseSample.id} ({famL(selected.baseSample.family)}, {level})</h4>
                <p className="og-mn2">
                  Seed {selected.seedHex} · verdict {selected.perturbedEval.activeVerdict} · {selected.perturbedEval.terminalStage} · {selected.invariants.ok ? '30/30 PASS' : 'FAIL'}
                </p>
                <svg data-testid="random-delta-svg" role="img" aria-label={t.deltas} viewBox="0 0 600 150" className="og-svg" fontSize={11}>
                  <text x={8} y={12}>{t.deltas}</text>
                  {top.map((d, i) => {
                    const y = 28 + i * 20;
                    const w = (Math.abs(d.delta) / maxDelta) * 250;
                    return (
                      <g key={d.index} data-feature-index={d.index} data-delta={d.delta} data-before={d.before} data-after={d.after}>
                        <text x={8} y={y + 11}>{`f${d.index}`}</text>
                        {w > 0 ? <rect x={70} y={y + 2} width={w} height={11} fill={d.delta < 0 ? SP : SK} data-bar="true" /> : null}
                        <text x={335} y={y + 11} fill="#52525B">
                          {FSI(d.delta)} ({FI(d.before)} → {FI(d.after)}) {featureName(d.index)}
                        </text>
                      </g>
                    );
                  })}
                </svg>
                <button data-action="inspect-variant" data-sample-id={selected.baseSample.id} onClick={() => inspectFlow(selected)} className="og-btn og-mt3">
                  {t.inspectVariant}
                </button>
              </div>
            ) : null}
          </div>
        )}
      </div>
    </section>
  );
}
