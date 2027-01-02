import { describe, expect, it } from 'vitest';
import { renderToString } from 'react-dom/server';

// Real shipped JSON artifacts — the same files public/data/ serves.
import bundleJson from '../../public/data/models_v2_bundle.json';
import receiptsJson from '../../public/data/receipts_summary.json';
import sampleFlowsJson from '../../public/data/sample_flows.json';

import type {
  ActiveSlot,
  FlowKeyInput,
  MlpLayer,
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlow,
  SampleFlowsBundle,
  SampleOracle,
} from '../engine/ogTypes';
import { evalGbdtMtd } from '../engine/ogEval';
import { getCopy } from '../i18n/copy';
import type { Locale } from '../i18n/copy';
import App, { quickLaunchSnapshotIndex } from '../App';
import {
  validateModelsV2Bundle,
  validateReceiptsSummary,
  validateSampleFlowsBundle,
} from '../hooks/useOrthoGuardData';
import { EngineArena } from './EngineArena';
import { FeatureControls } from './FeatureControls';
import { HeroHeader } from './HeroHeader';
import { MtdSaltSandbox } from './MtdSaltSandbox';
import { PipelineStage } from './PipelineStage';
import { TreeInspector } from './TreeInspector';

const bundle = bundleJson as unknown as ModelsV2Bundle;
const receipts = receiptsJson as unknown as ReceiptsSummary;
const sampleFlows = sampleFlowsJson as unknown as SampleFlowsBundle;

const SALT_ZERO = 0;
const SALT_ROTATED = 0x3c6ef372;
const ZERO_RELOADS = />0<span[^>]*>reloads</;

const noop = () => undefined;

function must<T>(value: T | undefined, label: string): T {
  if (value === undefined) throw new Error(`missing ${label}`);
  return value;
}

function flowById(id: string): SampleFlow {
  return must(
    sampleFlows.flows.find((f) => f.id === id),
    `flow ${id}`,
  );
}

function snapshotAt(flow: SampleFlow, index: number) {
  return must(flow.snapshots[index], `${flow.id}@${index}`);
}

/** SampleFlowsBundle with the DNS Tunnel first-snapshot oracle mutated. */
function sampleFlowsWithOracle(mutate: (oracle: SampleOracle) => void): SampleFlowsBundle {
  const tunnel = flowById('dns_tunneling_attack');
  const oracle = JSON.parse(
    JSON.stringify(snapshotAt(tunnel, 0).oracle),
  ) as SampleOracle;
  mutate(oracle);
  const mutatedTunnel: SampleFlow = {
    ...tunnel,
    snapshots: tunnel.snapshots.map((snap, i) =>
      i === 0 ? { ...snap, oracle } : snap,
    ),
  };
  return {
    ...sampleFlows,
    flows: sampleFlows.flows.map((flow) =>
      flow.id === tunnel.id ? mutatedTunnel : flow,
    ),
  };
}

/** React SSR inserts `<!-- -->` between text nodes; strip before regexes. */
function normalized(html: string): string {
  return html.replace(/<!-- -->/g, '');
}

/** Slice from the parity strip onward (parity cells + counters live there). */
function paritySegment(html: string): string {
  const clean = normalized(html);
  const idx = clean.indexOf('data-parity-enabled');
  return idx >= 0 ? clean.slice(idx) : '';
}

/** Assign a deliberately wrong-typed value in malformed-payload tests. */
const asBad = (value: unknown): never => value as never;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** live_redteam r5 (salt rotation) + r6 (engine swap) reloads, receipts JSON. */
function liveRedteamReloadsTotal(): number {
  const live = receipts['live_redteam'];
  if (!isRecord(live)) return -1;
  let total = 0;
  for (const key of ['r5', 'r6'] as const) {
    const scenario = live[key];
    if (!isRecord(scenario)) return -1;
    const reloads = scenario['reloads'];
    if (typeof reloads !== 'number') return -1;
    total += reloads;
  }
  return total;
}

function renderPipeline(
  flowId: string,
  snapshotIdx: number,
  slot: ActiveSlot,
  lang: Locale = 'en',
  evalMode: 'kernel_live' | 'offline_full_cascade' = 'offline_full_cascade',
): string {
  const flow = flowById(flowId);
  const snap = snapshotAt(flow, snapshotIdx);
  return renderToString(
    <PipelineStage
      lang={lang}
      bundle={bundle}
      receipts={receipts}
      sampleFlows={sampleFlows}
      selectedFlowId={flow.id}
      snapshotIndex={snapshotIdx}
      features={snap.features}
      epochSalt={SALT_ZERO}
      activeSlot={slot}
      evalMode={evalMode}
      selectFlow={noop}
      selectSnapshot={noop}
      resetOverrides={noop}
    />,
  );
}

function renderTreeInspector(
  flowId: string,
  snapshotIdx: number,
  opts: {
    salt?: number;
    modified?: readonly number[] | null;
    lang?: Locale;
    flowKey?: FlowKeyInput | null;
  } = {},
): string {
  const flow = flowById(flowId);
  const snap = snapshotAt(flow, snapshotIdx);
  return renderToString(
    <TreeInspector
      lang={opts.lang ?? 'en'}
      bundle={bundle}
      receipts={receipts}
      features={snap.features}
      flowKey={opts.flowKey === undefined ? flow.flow_key_hex : opts.flowKey}
      epochSalt={opts.salt ?? SALT_ZERO}
      activeSlot="gbdt"
      oracle={snap.oracle}
      modifiedIndices={opts.modified === undefined ? [] : opts.modified}
    />,
  );
}

function renderSandbox(
  epochSalt: number,
  creationSalt: number,
  lang: Locale = 'en',
): string {
  const flow = flowById('dns_tunneling_attack');
  const idx = flow.snapshots.length - 1;
  const snap = snapshotAt(flow, idx);
  return renderToString(
    <MtdSaltSandbox
      lang={lang}
      bundle={bundle}
      receipts={receipts}
      sampleFlows={sampleFlows}
      selectedFlowId={flow.id}
      snapshotIndex={idx}
      features={snap.features}
      epochSalt={epochSalt}
      creationSalt={creationSalt}
      activeSlot="gbdt"
      onEpochSaltChange={noop}
    />,
  );
}

function renderArena(
  slot: ActiveSlot,
  opts: { flowKey?: FlowKeyInput | null; lang?: Locale } = {},
): string {
  const flow = flowById('dns_tunneling_attack');
  const snap = snapshotAt(flow, flow.snapshots.length - 1);
  return renderToString(
    <EngineArena
      lang={opts.lang ?? 'en'}
      bundle={bundle}
      receipts={receipts}
      features={snap.features}
      flowKey={opts.flowKey === undefined ? flow.flow_key_hex : opts.flowKey}
      epochSalt={SALT_ZERO}
      activeSlot={slot}
      onActiveSlotChange={noop}
    />,
  );
}

/** aria-pressed sequence of the two engine cards (GBDT first, MLP second). */
function pressedSequence(html: string): string[] {
  const out: string[] = [];
  for (const match of html.matchAll(/aria-pressed="(true|false)"/g)) {
    out.push(match[1] ?? '');
  }
  return out;
}

describe('W2 modules render (react-dom/server + real JSON)', () => {
  it('all six modules render with the DNS Tunnel last snapshot, and App shows its loading state', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const lastIdx = tunnel.snapshots.length - 1;
    const snap = snapshotAt(tunnel, lastIdx);

    const hero = renderToString(
      <HeroHeader
        lang="en"
        receipts={receipts}
        activeScenarioId={tunnel.id}
        onQuickLaunch={noop}
      />,
    );
    expect(hero).toContain('OrthoGuard-XDP');
    expect(hero).toContain('Quick launch');

    const pipeline = renderPipeline(tunnel.id, lastIdx, 'gbdt');
    expect(pipeline).toContain('Cascade pipeline');
    expect(pipeline).toContain('XDP_DROP');
    expect(pipeline).toContain('tier2_gbdt');

    const controls = renderToString(
      <FeatureControls
        lang="en"
        bundle={bundle}
        features={snap.features}
        modifiedIndices={[]}
        onFeatureChange={noop}
        onReset={noop}
      />,
    );
    expect(controls).toContain('Feature controls');
    expect(controls).toContain('f23');

    const inspector = renderTreeInspector(tunnel.id, lastIdx);
    expect(inspector).toContain('Tree inspector');
    expect(inspector).toContain('Tier-1 — root-to-leaf predicates');
    expect(inspector).toContain('Quantized input (int8)');

    const arena = renderArena('gbdt');
    expect(arena).toContain('Engine arena');
    expect(arena).toContain('GBDT-MTD');

    const sandbox = renderSandbox(SALT_ZERO, SALT_ZERO);
    expect(sandbox).toContain('MTD epoch-salt sandbox');
    expect(sandbox).toContain('unchanged');

    // App itself: effects do not run under SSR, so the loading branch shows.
    const appLoading = renderToString(<App />);
    expect(appLoading).toContain(getCopy('en').data.loading);

    // With the real artifacts preloaded, the full App renders every module.
    const appLoaded = normalized(
      renderToString(
        <App initialData={{ models: bundle, receipts, sampleFlows }} />,
      ),
    );
    // App mounts one tab panel (Live Pipeline by default under SSR, where
    // tab clicks cannot run); the sandbox/tree renders above cover those
    // modules directly, so here we pin the pipeline panel + the 5 tabs.
    expect(appLoaded).toContain('Live Pipeline');
    expect(appLoaded).toContain('Random Stress Lab');
    expect(appLoaded).toContain('Holdout Replay');
    expect(appLoaded).toContain('Model Anatomy');
    expect(appLoaded).toContain('Paper Receipts');
    expect(appLoaded).toContain('Cascade pipeline');
    expect(appLoaded).toContain('Feature controls');
    expect(appLoaded).toContain('Engine arena');
    expect(appLoaded).not.toContain('MTD epoch-salt sandbox');
    expect(appLoaded).not.toContain('Tree inspector');
    expect(appLoaded).toContain('XDP_DROP');
    expect(appLoaded).toContain('paper_v2/REPRODUCIBILITY.md');
  });

  it('DNS Tunnel quick-launch lands on its first (live eval) snapshot and drops; CDN DNS passes', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const tunnelIdx = quickLaunchSnapshotIndex(tunnel);
    expect(tunnelIdx).toBe(0);
    expect(snapshotAt(tunnel, tunnelIdx).is_live_kernel_eval_point).toBe(true);

    const tunnelSnap = snapshotAt(tunnel, tunnelIdx);
    // Shipped C-oracle expectation for this exact snapshot/salt/slot.
    expect(
      tunnelSnap.oracle.cascade_by_salt['0x00000000']?.gbdt.verdict,
    ).toBe('XDP_DROP');
    const tunnelHtml = renderPipeline(tunnel.id, tunnelIdx, 'gbdt');
    expect(tunnelHtml).toContain('XDP_DROP');
    expect(tunnelHtml).not.toContain('XDP_PASS');

    const cdn = flowById('benign_cdn_dns');
    const cdnIdx = quickLaunchSnapshotIndex(cdn);
    expect(cdnIdx).toBe(0);
    const cdnSnap = snapshotAt(cdn, cdnIdx);
    expect(
      cdnSnap.oracle.cascade_by_salt['0x00000000']?.gbdt.verdict,
    ).toBe('XDP_PASS');
    const cdnHtml = renderPipeline(cdn.id, cdnIdx, 'gbdt');
    expect(cdnHtml).toContain('XDP_PASS');
    expect(cdnHtml).not.toContain('XDP_DROP');
  });

  it('salt rotation 0 -> 0x3c6ef372 shifts the primary expert with 0 reloads', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const snap = snapshotAt(tunnel, tunnel.snapshots.length - 1);

    const atZero = evalGbdtMtd(bundle, snap.features, SALT_ZERO, tunnel.flow_key_hex);
    const atRotated = evalGbdtMtd(
      bundle,
      snap.features,
      SALT_ROTATED,
      tunnel.flow_key_hex,
    );
    expect(atRotated.primaryExpert).not.toBe(atZero.primaryExpert);
    expect(atRotated.flowHashU32).not.toBe(atZero.flowHashU32);

    // r5 (rotation) + r6 (swap) reloads straight from the receipts JSON.
    expect(liveRedteamReloadsTotal()).toBe(0);

    const before = normalized(renderSandbox(SALT_ZERO, SALT_ZERO));
    expect(before).toContain('unchanged');
    expect(before).toMatch(ZERO_RELOADS);

    const after = normalized(renderSandbox(SALT_ROTATED, SALT_ZERO));
    expect(after).toContain('shifted');
    expect(after).toContain('0x3c6ef372');
    expect(after).toMatch(ZERO_RELOADS);
  });

  it('GBDT <-> TinyMLP slot swap flips the active engine with 0 reloads', () => {
    const gbdtArena = normalized(renderArena('gbdt'));
    expect(pressedSequence(gbdtArena)).toEqual(['true', 'false']);
    expect(gbdtArena).toMatch(ZERO_RELOADS);

    const mlpArena = normalized(renderArena('mlp'));
    expect(pressedSequence(mlpArena)).toEqual(['false', 'true']);
    expect(mlpArena).toMatch(ZERO_RELOADS);

    // Same DNS Tunnel snapshot: GBDT slot terminates at tier2_gbdt (DROP),
    // MLP slot at tier2_mlp — the swap re-votes without any reload.
    const tunnel = flowById('dns_tunneling_attack');
    const lastIdx = tunnel.snapshots.length - 1;
    expect(renderPipeline(tunnel.id, lastIdx, 'gbdt')).toContain('tier2_gbdt');
    const mlpHtml = renderPipeline(tunnel.id, lastIdx, 'mlp');
    expect(mlpHtml).toContain('tier2_mlp');
    expect(mlpHtml).toContain('XDP_PASS');
  });

  it('TreeInspector parity strip: enabled only for the pristine shipped-salt snapshot; counters verbatim', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const lastIdx = tunnel.snapshots.length - 1;
    const snap = snapshotAt(tunnel, lastIdx);

    const enabled = renderTreeInspector(tunnel.id, lastIdx);
    expect(enabled).toContain('data-parity-enabled="true"');
    // Tier-0.5 live score equals the shipped oracle score (formatted int).
    expect(enabled).toContain(formatIntForTest(snap.oracle.tier05.score));
    expect(enabled).toContain('0 / 200,000');
    expect(enabled).toContain('Python-C');
    expect(enabled).toContain('5,264 / 5,264');
    expect(enabled).toContain('BPF harness');
    expect(enabled).toContain('0 / 61,418');
    expect(enabled).toContain('JS-C');

    const overridden = renderTreeInspector(tunnel.id, lastIdx, {
      modified: [23],
    });
    expect(overridden).toContain('data-parity-enabled="false"');
    expect(overridden).toContain('feature overrides are active');

    const customSalt = renderTreeInspector(tunnel.id, lastIdx, {
      salt: 0xdeadbeef,
    });
    expect(customSalt).toContain('data-parity-enabled="false"');
    expect(customSalt).toContain('custom epoch salt');
  });

  it('EN/VI copy switches', () => {
    const heroEn = renderToString(
      <HeroHeader lang="en" receipts={receipts} onQuickLaunch={noop} />,
    );
    const heroVi = renderToString(
      <HeroHeader lang="vi" receipts={receipts} onQuickLaunch={noop} />,
    );
    expect(heroEn).toContain('Quick launch');
    expect(heroVi).toContain('Khởi chạy nhanh');

    const tunnel = flowById('dns_tunneling_attack');
    const lastIdx = tunnel.snapshots.length - 1;
    expect(renderTreeInspector(tunnel.id, lastIdx, { lang: 'en' })).toContain(
      'Tree inspector',
    );
    expect(renderTreeInspector(tunnel.id, lastIdx, { lang: 'vi' })).toContain(
      'Trình kiểm tra cây',
    );

    expect(renderPipeline(tunnel.id, lastIdx, 'gbdt', 'en')).toContain(
      'Cascade pipeline',
    );
    expect(renderPipeline(tunnel.id, lastIdx, 'gbdt', 'vi')).toContain(
      'Pipeline cascade',
    );

    // Reloads unit is localized in both arenas (EN "reloads", VI "lần reload").
    expect(normalized(renderSandbox(SALT_ZERO, SALT_ZERO, 'en'))).toMatch(
      ZERO_RELOADS,
    );
    expect(normalized(renderSandbox(SALT_ZERO, SALT_ZERO, 'vi'))).toContain(
      'lần reload',
    );
  });

  it('JSON shape validators accept the real artifacts and reject malformed payloads', () => {
    expect(() => validateModelsV2Bundle(bundle)).not.toThrow();
    expect(() => validateReceiptsSummary(receipts)).not.toThrow();
    expect(() => validateSampleFlowsBundle(sampleFlows)).not.toThrow();

    expect(() => validateModelsV2Bundle({})).toThrow(/Invalid models_v2_bundle\.json/);
    expect(() =>
      validateReceiptsSummary({ ...receipts, verifier: {} }),
    ).toThrow(/Invalid receipts_summary\.json/);

    const tunnel = flowById('dns_tunneling_attack');
    const badSnapshots = tunnel.snapshots.map((snap) => ({
      ...snap,
      features: snap.features.slice(0, 2),
    }));
    expect(() =>
      validateSampleFlowsBundle({
        ...sampleFlows,
        flows: [{ ...tunnel, snapshots: badSnapshots }],
      }),
    ).toThrow(/Invalid sample_flows\.json/);
  });

  it('model validators reject malformed tree-node and MLP fields', () => {
    // Every Tier-0.5 tree-node field must be a finite number.
    for (const field of ['feature', 'threshold', 'left', 'right', 'leaf_score'] as const) {
      const mutated: ModelsV2Bundle = {
        ...bundle,
        tier0_5: {
          ...bundle.tier0_5,
          trees: bundle.tier0_5.trees.map((tree, ti) =>
            ti === 0
              ? {
                  ...tree,
                  nodes: tree.nodes.map((node, ni) => {
                    if (ni !== 0) return node;
                    const copy: Record<string, unknown> = { ...node };
                    copy[field] = 'bad';
                    return copy as unknown as typeof node;
                  }),
                }
              : tree,
          ),
        },
      };
      expect(() => validateModelsV2Bundle(mutated)).toThrow(
        new RegExp('nodes\\[0\\]\\.' + field),
      );
    }

    // GBDT expert tree nodes are deep-checked too (Infinity leaf_score).
    const badExpertNode: ModelsV2Bundle = {
      ...bundle,
      gbdt_mtd: {
        ...bundle.gbdt_mtd,
        experts: bundle.gbdt_mtd.experts.map((expert, ei) =>
          ei === 0
            ? {
                ...expert,
                trees: expert.trees.map((tree, ti) =>
                  ti === 0
                    ? {
                        ...tree,
                        nodes: tree.nodes.map((node, ni) =>
                          ni === 0
                            ? { ...node, leaf_score: asBad(Number.POSITIVE_INFINITY) }
                            : node,
                        ),
                      }
                    : tree,
                ),
              }
            : expert,
        ),
      },
    };
    expect(() => validateModelsV2Bundle(badExpertNode)).toThrow(
      /gbdt_mtd\.experts\[0\]\.trees\[0\]\.nodes\[0\]\.leaf_score/,
    );

    // TinyMLP layer weights / bias / dims / shift must be finite + consistent.
    const withLayer0 = (mutate: (layer: MlpLayer) => void): ModelsV2Bundle => {
      const base = must(bundle.tiny_mlp_int8.layers[0], 'tiny_mlp layer 0');
      const layer: MlpLayer = {
        ...base,
        weights: base.weights.map((row) => [...row]),
        bias: [...base.bias],
      };
      mutate(layer);
      return {
        ...bundle,
        tiny_mlp_int8: {
          ...bundle.tiny_mlp_int8,
          layers: bundle.tiny_mlp_int8.layers.map((entry, i) =>
            i === 0 ? layer : entry,
          ),
        },
      };
    };
    const mlpCases: [string, (layer: MlpLayer) => void, RegExp][] = [
      [
        'weights entry',
        (layer) => {
          const row = must(layer.weights[0], 'mlp weights row 0');
          row[0] = asBad('bad');
        },
        /layers\[0\]\.weights\[0\]\[0\] must be a finite number/,
      ],
      [
        'bias entry',
        (layer) => {
          layer.bias[0] = asBad(null);
        },
        /layers\[0\]\.bias\[0\] must be a finite number/,
      ],
      [
        'shift',
        (layer) => {
          layer.shift = asBad('fast');
        },
        /layers\[0\]\.shift must be a finite number/,
      ],
      [
        'in_dim mismatch',
        (layer) => {
          layer.in_dim = 999;
        },
        /layers\[0\]\.weights\[0\] must have length 999/,
      ],
      [
        'out_dim mismatch',
        (layer) => {
          layer.out_dim = 999;
        },
        /layers\[0\]\.weights must have length 999/,
      ],
    ];
    for (const [, mutate, pattern] of mlpCases) {
      expect(() => validateModelsV2Bundle(withLayer0(mutate))).toThrow(pattern);
    }

    // Normalization arrays are finite-number checked as well.
    const badMean: ModelsV2Bundle = {
      ...bundle,
      tiny_mlp_int8: {
        ...bundle.tiny_mlp_int8,
        mean_q4: bundle.tiny_mlp_int8.mean_q4.map((value, i) =>
          i === 0 ? asBad(Number.NaN) : value,
        ),
      },
    };
    expect(() => validateModelsV2Bundle(badMean)).toThrow(
      /tiny_mlp_int8\.mean_q4\[0\] must be a finite number/,
    );
  });

  it('sample-flows validator rejects malformed oracle inner fields and flow_key_hex', () => {
    const oracleCases: [string, (oracle: SampleOracle) => void, RegExp][] = [
      [
        'tier05 score',
        (oracle) => {
          oracle.tier05.score = asBad('bad');
        },
        /oracle\.tier05\.score must be a finite number/,
      ],
      [
        'tier05 verdict',
        (oracle) => {
          oracle.tier05.verdict = asBad('MAYBE');
        },
        /oracle\.tier05\.verdict must be one of/,
      ],
      [
        'tier1 leaf_index',
        (oracle) => {
          oracle.tier1.leaf_index = asBad(Number.NaN);
        },
        /oracle\.tier1\.leaf_index must be a finite number/,
      ],
      [
        'tier1 leaf_class_name',
        (oracle) => {
          oracle.tier1.leaf_class_name = 'BOGUS';
        },
        /oracle\.tier1\.leaf_class_name must be one of/,
      ],
      [
        'tier1 score',
        (oracle) => {
          oracle.tier1.score = asBad(null);
        },
        /oracle\.tier1\.score must be a finite number/,
      ],
      [
        'tiny mlp score',
        (oracle) => {
          oracle.tiny_mlp_int8.score = asBad(Number.POSITIVE_INFINITY);
        },
        /oracle\.tiny_mlp_int8\.score must be a finite number/,
      ],
      [
        'tiny mlp verdict',
        (oracle) => {
          oracle.tiny_mlp_int8.verdict = asBad(123);
        },
        /oracle\.tiny_mlp_int8\.verdict must be one of/,
      ],
      [
        'gbdt by-salt score',
        (oracle) => {
          must(oracle.gbdt_mtd_by_salt['0x00000000'], 'gbdt oracle 0x0').score =
            asBad('bad');
        },
        /gbdt_mtd_by_salt\.0x00000000\.score must be a finite number/,
      ],
      [
        'gbdt by-salt verdict',
        (oracle) => {
          must(oracle.gbdt_mtd_by_salt['0x00000000'], 'gbdt oracle 0x0').verdict =
            asBad('MAYBE');
        },
        /gbdt_mtd_by_salt\.0x00000000\.verdict must be one of/,
      ],
      [
        'cascade verdict',
        (oracle) => {
          must(oracle.cascade_by_salt['0x00000000'], 'cascade oracle 0x0').gbdt.verdict =
            asBad('PASS');
        },
        /cascade_by_salt\.0x00000000\.gbdt\.verdict must be one of/,
      ],
      [
        'cascade terminal_stage',
        (oracle) => {
          must(oracle.cascade_by_salt['0x00000000'], 'cascade oracle 0x0').mlp.terminal_stage =
            asBad('tier9');
        },
        /cascade_by_salt\.0x00000000\.mlp\.terminal_stage must be one of/,
      ],
    ];
    for (const [, mutate, pattern] of oracleCases) {
      expect(() => validateSampleFlowsBundle(sampleFlowsWithOracle(mutate))).toThrow(
        pattern,
      );
    }

    // flow_key_hex must be exactly 88 lowercase hex chars (canonical shipped form).
    const tunnel = flowById('dns_tunneling_attack');
    const badFlowKeys = [
      tunnel.flow_key_hex.slice(0, 87),
      `${tunnel.flow_key_hex}00`,
      tunnel.flow_key_hex.replace(/^[0-9a-f]/, 'g'),
      `0x${tunnel.flow_key_hex}`,
      tunnel.flow_key_hex.toUpperCase(),
    ];
    for (const badHex of badFlowKeys) {
      const mutated: SampleFlowsBundle = {
        ...sampleFlows,
        flows: sampleFlows.flows.map((flow) =>
          flow.id === tunnel.id ? { ...flow, flow_key_hex: badHex } : flow,
        ),
      };
      expect(() => validateSampleFlowsBundle(mutated)).toThrow(
        /flow_key_hex must be exactly 88 lowercase hex chars/,
      );
    }
  });

  it('TreeInspector flowKey=null / modifiedIndices=null and EngineArena flowKey=null SSR-disable parity and GBDT detail', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const lastIdx = tunnel.snapshots.length - 1;

    // flowKey=null: parity fails closed with neutral (dash/disabled) cells.
    const noFlowKey = renderTreeInspector(tunnel.id, lastIdx, { flowKey: null });
    expect(noFlowKey).toContain('data-parity-enabled="false"');
    expect(noFlowKey).toContain('flow key is unavailable');
    const noFlowParity = paritySegment(noFlowKey);
    expect(noFlowParity).toContain('disabled');
    expect(noFlowParity).toContain('—');
    expect(noFlowParity).not.toContain('MATCH');

    // modifiedIndices=null: unknown override state also fails closed, and
    // no predicate cell is marked as edited (neutral modified set).
    const unknownModified = renderTreeInspector(tunnel.id, lastIdx, {
      modified: null,
    });
    expect(unknownModified).toContain('data-parity-enabled="false"');
    expect(unknownModified).toContain('modified-feature state is unknown');
    const unknownParity = paritySegment(unknownModified);
    expect(unknownParity).toContain('disabled');
    expect(unknownParity).toContain('—');
    expect(unknownParity).not.toContain('MATCH');
    expect(normalized(unknownModified)).not.toContain('● edited');

    // EngineArena flowKey=null: GBDT card waits (no primary-expert detail),
    // the slot buttons and the 0-reloads receipt still render.
    const arenaNull = normalized(renderArena('gbdt', { flowKey: null }));
    expect(arenaNull).toContain('Engine arena');
    expect(pressedSequence(arenaNull)).toEqual(['true', 'false']);
    expect(arenaNull).toContain('Waiting for the model bundle');
    expect(arenaNull).not.toContain('primary expert');
    expect(arenaNull).toMatch(ZERO_RELOADS);
    // Head-to-head group has its own localized aria-label (distinct from title).
    expect(arenaNull).toContain('aria-label="Live head-to-head');
    const arenaViNull = normalized(
      renderArena('gbdt', { flowKey: null, lang: 'vi' }),
    );
    expect(arenaViNull).toContain('aria-label="Đối đầu trực tiếp');
    expect(arenaViNull).toContain('lần reload');
    expect(arenaViNull).not.toMatch(/>0<span[^>]*>reloads</);
  });
});

function formatIntForTest(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}
