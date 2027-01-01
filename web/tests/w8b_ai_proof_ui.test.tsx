// @vitest-environment jsdom
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

// Real shipped JSON artifacts — the same files public/data/ serves.
import bundleJson from '../public/data/models_v2_bundle.json';
import holdoutJson from '../public/data/holdout_replay.json';
import receiptsJson from '../public/data/receipts_summary.json';
import sampleFlowsJson from '../public/data/sample_flows.json';

import type {
  HoldoutReplayDataset,
  ModelsV2Bundle,
  PerturbationLevel,
  ReceiptsSummary,
  SampleFlow,
  SampleFlowsBundle,
  TraceStep,
} from '../src/engine/ogTypes';
import {
  CASCADE_FUNNEL_BUCKETS,
  runHoldoutBatch,
  runMtdSaltSweep,
} from '../src/engine/batchReplay';
import {
  evalGbdtMtd,
  evalTier1,
  evalTinyMlpInt8,
} from '../src/engine/ogEval';
import { generatePerturbedSample } from '../src/engine/perturbationLab';
import App from '../src/App';
import { AiProofLab, type InspectedSample } from '../src/components/AiProofLab';
import { DecisionTreeSvg } from '../src/components/DecisionTreeSvg';
import { Tier2FlowSvg } from '../src/components/Tier2FlowSvg';
import { dataUrl } from '../src/hooks/useOrthoGuardData';

const bundle = bundleJson as unknown as ModelsV2Bundle;
const receipts = receiptsJson as unknown as ReceiptsSummary;
const sampleFlows = sampleFlowsJson as unknown as SampleFlowsBundle;
const dataset = holdoutJson as unknown as HoldoutReplayDataset;

const SALT_ZERO_HEX = '0x00000000';

function must<T>(value: T | undefined, label: string): T {
  if (value === undefined) throw new Error(`missing ${label}`);
  return value;
}

function flowById(id: string): SampleFlow {
  return must(sampleFlows.flows.find((f) => f.id === id), `flow ${id}`);
}

function renderApp() {
  return render(<App initialData={{ models: bundle, receipts, sampleFlows }} />);
}

function sectionByAriaLabel(label: string): HTMLElement {
  const section = document.querySelector<HTMLElement>(`section[aria-label="${label}"]`);
  if (!section) throw new Error(`missing section ${label}`);
  return section;
}

function sandboxSection(): HTMLElement {
  return sectionByAriaLabel('MTD epoch-salt sandbox');
}

function pipelineSection(): HTMLElement {
  return sectionByAriaLabel('Cascade pipeline');
}

type TabId = 'pipeline' | 'proof-lab' | 'anatomy' | 'receipts';

function clickTab(tabId: TabId): void {
  fireEvent.click(screen.getByTestId(`tab-${tabId}`));
}

function tabIsSelected(tabId: TabId): void {
  expect(screen.getByTestId(`tab-${tabId}`).getAttribute('aria-selected')).toBe('true');
}

/** <dd> text for the first <dt> with exactly this text inside `root`. */
function definitionValue(root: HTMLElement, term: string): string {
  const terms = Array.from(root.querySelectorAll('dt'));
  const termEl = terms.find((el) => (el.textContent ?? '').trim() === term);
  const dd = termEl?.parentElement?.querySelector('dd');
  if (!dd) throw new Error(`missing definition value for ${term}`);
  return dd.textContent ?? '';
}

function allDefinitionValues(root: HTMLElement, term: string): string[] {
  return Array.from(root.querySelectorAll('dt'))
    .filter((el) => (el.textContent ?? '').trim() === term)
    .map((el) => el.parentElement?.querySelector('dd')?.textContent ?? '');
}

function fmtInt(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}

function fmtRatio(value: number | null): string {
  return value === null ? '—' : value.toFixed(4);
}

function fmtSignedRatio(value: number | null): string {
  if (value === null) return '—';
  return value > 0 ? `+${value.toFixed(4)}` : value.toFixed(4);
}

function hex32(salt: number): string {
  return `0x${(salt >>> 0).toString(16).padStart(8, '0')}`;
}

/** Active node indices exactly as DecisionTreeSvg trace order produces them. */
function expectedActiveNodes(path: readonly TraceStep[], leafIndex: number): string {
  const ordered: number[] = [];
  const seen = new Set<number>();
  const mark = (idx: number) => {
    if (!seen.has(idx)) {
      seen.add(idx);
      ordered.push(idx);
    }
  };
  path.forEach((step) => mark(step.nodeIdx));
  if (leafIndex >= 0) mark(leafIndex);
  return ordered.join(',');
}

beforeAll(() => {
  // jsdom does not implement scrollIntoView (some mounted components call it).
  Element.prototype.scrollIntoView = () => undefined;
});

beforeEach(() => {
  // App mounts AiProofLab without an injected dataset, so it fetches
  // ./data/holdout_replay.json; serve the real shipped artifact.
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => dataset,
    })),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  document.documentElement.lang = 'en';
});

describe('W8B tabs + pinned creation salt', () => {
  it('switches all 4 tabs and flowCreationSalt stays 0x00000000 across 3 rotations (Pipeline <-> Anatomy)', async () => {
    renderApp();

    // Default: Live Pipeline only.
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();
    expect(screen.queryByTestId('panel-proof-lab')).toBeNull();
    expect(screen.queryByTestId('panel-anatomy')).toBeNull();
    expect(screen.queryByTestId('panel-receipts')).toBeNull();
    await waitFor(() => {
      expect(allDefinitionValues(pipelineSection(), 'creation salt (sticky)').length).toBeGreaterThan(0);
    });

    clickTab('proof-lab');
    tabIsSelected('proof-lab');
    expect(screen.getByTestId('panel-proof-lab')).toBeTruthy();
    expect(screen.queryByTestId('panel-pipeline')).toBeNull();

    clickTab('anatomy');
    tabIsSelected('anatomy');
    expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
    await waitFor(() => {
      expect(definitionValue(sandboxSection(), 'creation salt')).toContain(SALT_ZERO_HEX);
    });

    clickTab('receipts');
    tabIsSelected('receipts');
    expect(screen.getByTestId('panel-receipts')).toBeTruthy();
    expect(screen.queryByTestId('panel-anatomy')).toBeNull();

    clickTab('pipeline');
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();

    // Three deterministic epoch rotations; after each, creation stays 0 in
    // both Pipeline and Anatomy while the current epoch salt tracks.
    const rotations = ['0x3c6ef372', '0xdeadbeef', '0xffffffff'];
    for (const rotated of rotations) {
      clickTab('anatomy');
      const input = screen.getByLabelText(/Custom salt \(hex\)/) as HTMLInputElement;
      fireEvent.change(input, { target: { value: rotated } });
      fireEvent.click(screen.getByRole('button', { name: /Apply salt/ }));
      await waitFor(() => {
        expect((screen.getByLabelText(/Custom salt \(hex\)/) as HTMLInputElement).value).toBe(rotated);
        expect(definitionValue(sandboxSection(), 'current salt')).toContain(rotated);
        expect(definitionValue(sandboxSection(), 'creation salt')).toContain(SALT_ZERO_HEX);
        expect(definitionValue(sandboxSection(), 'creation salt')).toContain('(0)');
      });

      clickTab('pipeline');
      await waitFor(() => {
        const creations = allDefinitionValues(pipelineSection(), 'creation salt (sticky)');
        expect(creations.length).toBeGreaterThan(0);
        for (const value of creations) expect(value.trim()).toBe(SALT_ZERO_HEX);
        expect(allDefinitionValues(pipelineSection(), 'epoch salt (current)').join(' ')).toContain(
          rotated,
        );
      });

      clickTab('anatomy');
      await waitFor(() => {
        expect(definitionValue(sandboxSection(), 'creation salt')).toContain(SALT_ZERO_HEX);
        expect(definitionValue(sandboxSection(), 'current salt')).toContain(rotated);
        const footer = sandboxSection().querySelector('[data-contribution-before="creation"]');
        expect(footer?.textContent ?? '').toContain(`(${SALT_ZERO_HEX})`);
      });
    }
  });
});

describe('W8B AI Proof Lab', () => {
  const baseOpts = {
    activeSlot: 'gbdt' as const,
    epochSalt: 0,
    executionMode: 'offline_cascade' as const,
  };

  it('EN: funnel/histogram SVGs, exact runHoldoutBatch confusion, per-family rows, 4-salt deltas, og_modern_cia zero-shot + pkt1/2/3 deferred disclosure', () => {
    const expected = runHoldoutBatch(bundle, dataset, baseOpts);
    const { container } = render(
      <AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />,
    );
    const lab = screen.getByTestId('ai-proof-lab');
    expect(lab.getAttribute('data-active-slot')).toBe('gbdt');
    expect(lab.getAttribute('data-execution-mode')).toBe('offline_cascade');
    expect(lab.getAttribute('data-epoch-salt')).toBe('0');

    // Funnel SVG: every bucket count equals the engine funnel exactly.
    const funnelSvg = screen.getByTestId('proof-funnel-svg');
    let funnelTotal = 0;
    for (const bucket of CASCADE_FUNNEL_BUCKETS) {
      const row = funnelSvg.querySelector(`[data-bucket="${bucket}"]`);
      expect(row).not.toBeNull();
      const count = expected.funnel.counts[bucket];
      funnelTotal += count;
      expect(row?.getAttribute('data-count')).toBe(String(count));
      const pct = expected.funnel.percentages[bucket];
      expect(row?.getAttribute('data-pct')).toBe(pct === null ? '' : pct.toFixed(4));
      expect(row?.textContent ?? '').toContain(`${fmtInt(count)} · ${pct === null ? '—' : `${pct.toFixed(1)}%`}`);
    }
    expect(funnelTotal).toBe(expected.total);
    expect(expected.total).toBe(dataset.samples.length);

    // Histogram SVG: one panel per model, thresholds + bin sums exact.
    const histogramSvg = screen.getByTestId('proof-histogram-svg');
    const panels = Array.from(histogramSvg.querySelectorAll('g[data-model]'));
    expect(panels.map((p) => p.getAttribute('data-model'))).toEqual([
      'tier05',
      'gbdt_mtd',
      'tiny_mlp_int8',
    ]);
    for (const panel of panels) {
      const model = panel.getAttribute('data-model') as 'tier05' | 'gbdt_mtd' | 'tiny_mlp_int8';
      const hist = expected.histograms[model];
      expect(panel.getAttribute('data-threshold')).toBe(String(hist.threshold));
      const benignSum = Array.from(panel.querySelectorAll('[data-benign]')).reduce(
        (sum, el) => sum + Number(el.getAttribute('data-benign') ?? 0),
        0,
      );
      const attackSum = Array.from(panel.querySelectorAll('[data-attack]')).reduce(
        (sum, el) => sum + Number(el.getAttribute('data-attack') ?? 0),
        0,
      );
      expect(benignSum).toBe(hist.benignTotal);
      expect(attackSum).toBe(hist.attackTotal);
      expect(hist.benignTotal + hist.attackTotal).toBe(expected.total);
    }

    // Confusion: cells + data-* metrics equal the engine result exactly.
    const confusionEl = screen.getByTestId('proof-confusion');
    expect(confusionEl.getAttribute('data-recall')).toBe(
      expected.confusion.recall === null ? '' : expected.confusion.recall.toFixed(6),
    );
    expect(confusionEl.getAttribute('data-fpr')).toBe(
      expected.confusion.fpr === null ? '' : expected.confusion.fpr.toFixed(6),
    );
    const cellCounts: Record<string, number> = {
      TP: expected.confusion.tp,
      FN: expected.confusion.fn,
      FP: expected.confusion.fp,
      TN: expected.confusion.tn,
    };
    for (const [code, count] of Object.entries(cellCounts)) {
      const cell = confusionEl.querySelector(`[data-cell="${code}"]`);
      expect(cell?.textContent ?? '').toContain(code);
      expect(cell?.textContent ?? '').toContain(fmtInt(count));
    }
    expect(lab.textContent ?? '').toContain(fmtRatio(expected.confusion.recall));
    expect(lab.textContent ?? '').toContain(fmtRatio(expected.confusion.fpr));

    // Per-family rows: subset replays through the same engine.
    for (const family of ['benign', 'availability_dos', 'confidentiality_exfil_c2', 'integrity_scan_abuse']) {
      const subset: HoldoutReplayDataset = {
        ...dataset,
        samples: dataset.samples.filter((s) => s.family === family),
      };
      const fam = runHoldoutBatch(bundle, subset, baseOpts);
      const row = container.querySelector(`tr[data-family="${family}"]`);
      expect(row).not.toBeNull();
      const cells = Array.from(row?.querySelectorAll('td') ?? []).map((td) => td.textContent ?? '');
      expect(cells[1]).toBe(fmtInt(fam.total));
      expect(cells[2]).toBe(fmtInt(fam.confusion.tp));
      expect(cells[3]).toBe(fmtInt(fam.confusion.fp));
      expect(cells[4]).toBe(fmtInt(fam.confusion.tn));
      expect(cells[5]).toBe(fmtInt(fam.confusion.fn));
      expect(cells[6]).toBe(fmtRatio(fam.confusion.recall));
      expect(cells[7]).toBe(fmtRatio(fam.confusion.fpr));
      expect(cells[8]).toBe(fmtRatio(fam.confusion.precision));
    }

    // 4-salt sweep table + ΔRecall/ΔFPR equal runMtdSaltSweep exactly.
    const sweep = runMtdSaltSweep(
      bundle,
      dataset,
      dataset.salts.map((s) => s.u32),
      'offline_cascade',
    );
    const sweepTable = screen.getByTestId('proof-salt-sweep');
    expect(sweepTable.getAttribute('data-recall-delta')).toBe(
      sweep.recallDelta === null ? '' : sweep.recallDelta.toFixed(6),
    );
    expect(sweepTable.getAttribute('data-fpr-delta')).toBe(
      sweep.fprDelta === null ? '' : sweep.fprDelta.toFixed(6),
    );
    const sweepRows = Array.from(sweepTable.querySelectorAll('tr[data-salt]'));
    expect(sweepRows.map((r) => r.getAttribute('data-salt'))).toEqual(
      sweep.perSalt.map((e) => e.saltHex),
    );
    sweep.perSalt.forEach((entry, i) => {
      const cells = Array.from(sweepRows[i]?.querySelectorAll('td') ?? []).map(
        (td) => td.textContent ?? '',
      );
      expect(cells[0]).toBe(entry.saltHex);
      expect(cells[1]).toBe(fmtInt(entry.tp));
      expect(cells[2]).toBe(fmtInt(entry.fp));
      expect(cells[3]).toBe(fmtInt(entry.tn));
      expect(cells[4]).toBe(fmtInt(entry.fn));
      expect(cells[5]).toBe(fmtRatio(entry.recall));
      expect(cells[6]).toBe(fmtRatio(entry.fpr));
      expect(cells[7]).toBe(fmtRatio(entry.precision));
    });
    expect(lab.textContent ?? '').toContain(`ΔRecall ${fmtSignedRatio(sweep.recallDelta)}`);
    expect(lab.textContent ?? '').toContain(`ΔFPR ${fmtSignedRatio(sweep.fprDelta)}`);

    // EN disclosure: zero-shot og_modern_cia scope + deferred pkt1/2/3.
    const text = lab.textContent ?? '';
    expect(text).toContain('og_modern_cia');
    expect(text).toContain('zero-shot');
    expect(text).toContain('excluded from public LODO folds');
    expect(text).toContain('Live pkt1/2/3 verdicts are deferred');
    expect(text).toContain('window_first');
    expect(text).toContain('0.610890');
    expect(text).toContain('0.648641');
    const deferred = dataset.samples.filter((s) => s.pkt_idx >= 1 && s.pkt_idx <= 3).length;
    expect(deferred).toBe(202);
    expect(text).toContain(`${deferred}/${dataset.samples.length}`);
    expect(text).toContain('pkt1/2/3 deferred vs pkt6+');
  });

  it('VI: same exact confusion/funnel data with Vietnamese zero-shot + deferred disclosure', () => {
    const expected = runHoldoutBatch(bundle, dataset, baseOpts);
    render(<AiProofLab lang="vi" bundle={bundle} replayDataset={dataset} />);
    const lab = screen.getByTestId('ai-proof-lab');
    expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy();
    expect(screen.getByTestId('proof-histogram-svg')).toBeTruthy();
    const confusionEl = screen.getByTestId('proof-confusion');
    expect(confusionEl.getAttribute('data-recall')).toBe(
      expected.confusion.recall?.toFixed(6) ?? '',
    );
    expect(
      confusionEl.querySelector('[data-cell="TP"]')?.textContent ?? '',
    ).toContain(fmtInt(expected.confusion.tp));

    const text = lab.textContent ?? '';
    expect(screen.getByRole('heading', { name: 'Lab kiểm chứng AI' })).toBeTruthy();
    expect(text).toContain('og_modern_cia');
    expect(text).toContain('zero-shot');
    expect(text).toContain('pkt1/2/3');
    expect(text).toContain('window_first');
    expect(text).toContain('pkt1/2/3 bị hoãn so với pkt6+');
    expect(text).toContain('0.610890');
    expect(text).toContain('0.648641');
    expect(text).not.toContain('Live pkt1/2/3 verdicts are deferred');
  });

  it('Random seed across mild/moderate/severe: distinct seeds, distinct engine vectors, 30/30 badge', async () => {
    const { container } = render(
      <AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />,
    );
    const lab = screen.getByTestId('ai-proof-lab');
    const levels: PerturbationLevel[] = ['mild', 'moderate', 'severe'];
    const seenSeeds: string[] = [];
    const seenVectors: string[] = [];

    for (const level of levels) {
      const levelButton = container.querySelector<HTMLButtonElement>(
        `button[data-level="${level}"]`,
      );
      expect(levelButton).not.toBeNull();
      fireEvent.click(levelButton as HTMLButtonElement);
      fireEvent.click(
        container.querySelector<HTMLButtonElement>('button[data-action="random-seed"]') as HTMLButtonElement,
      );

      await waitFor(() => {
        const badge = lab.querySelector('[data-invariants="pass"]');
        expect(badge?.textContent ?? '').toContain('30/30 PASS');
      });

      const seedInput = lab.querySelector<HTMLInputElement>('#proof-seed-hex');
      const seedHex = seedInput?.value ?? '';
      expect(seedHex).toMatch(/^0x[0-9a-f]{8}$/);
      const seed = Number.parseInt(seedHex, 16) >>> 0;
      expect(seed).not.toBe(0);

      // The DOM vector readout is the engine vector for exactly this
      // (level, seed): top-6 deltas must match generatePerturbedSample.
      const engine = generatePerturbedSample(bundle, dataset, {
        level,
        seed,
        activeSlot: 'gbdt',
        epochSalt: 0,
        executionMode: 'offline_cascade',
      });
      expect(engine.seedHex).toBe(seedHex);
      expect(engine.invariants.ok).toBe(true);
      expect(engine.invariants.featureCount).toBe(30);
      expect(engine.perturbedFeatures.length).toBe(30);
      const engineTop = [...engine.featureDeltas]
        .sort((a, b) => Math.abs(b.delta) - Math.abs(a.delta) || a.index - b.index)
        .slice(0, 6);
      const domRows = Array.from(
        lab.querySelectorAll('[data-testid="proof-top-deltas"] tbody tr'),
      );
      expect(domRows.length).toBe(6);
      engineTop.forEach((delta, i) => {
        const cells = Array.from(domRows[i]?.querySelectorAll('td') ?? []).map(
          (td) => td.textContent ?? '',
        );
        expect(cells[0]).toContain(`f${delta.index}`);
        expect(cells[1]).toBe(fmtInt(delta.before));
        expect(cells[2]).toBe(fmtInt(delta.after));
        expect(cells[3]).toBe(delta.delta > 0 ? `+${fmtInt(delta.delta)}` : fmtInt(delta.delta));
      });

      seenSeeds.push(seedHex);
      seenVectors.push(JSON.stringify(engine.perturbedFeatures));
    }

    expect(new Set(seenSeeds).size).toBe(3);
    expect(new Set(seenVectors).size).toBe(3);
  });
});

describe('W8B Inspect -> Model Anatomy', () => {
  it('Inspect in Model Anatomy switches tabs and loads the sample (banner, sandbox vote, tree traces); Return restores Pipeline', async () => {
    const sample = must(
      dataset.samples.find((s) => s.pkt_idx === 6),
      'first pkt6 holdout sample',
    );
    renderApp();
    clickTab('proof-lab');
    await waitFor(() => expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy());

    const inspectButton = document.querySelector<HTMLButtonElement>(
      `button[data-action="inspect-model-anatomy"][data-sample-id="${sample.id}"]`,
    );
    expect(inspectButton).not.toBeNull();
    fireEvent.click(inspectButton as HTMLButtonElement);

    tabIsSelected('anatomy');
    expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
    const banner = sectionByAriaLabel('Inspected sample');
    const bannerText = banner.textContent ?? '';
    expect(bannerText).toContain('Holdout');
    expect(bannerText).toContain(`Inspected sample: ${sample.id}`);
    expect(bannerText).toContain(`${sample.family}/${sample.subtype}`);
    expect(bannerText).toContain(`pkt ${sample.pkt_idx}`);
    expect(bannerText).toContain(`stage ${sample.eval_stage}`);
    expect(bannerText).toContain(sample.flow_key_hex);

    // Loaded vector proof: sandbox creation-salt vote for this flow key.
    const gbdtAtCreation = evalGbdtMtd(bundle, sample.features, 0, sample.flow_key_hex);
    const existingHeading = within(sandboxSection()).getByRole('heading', {
      name: /Existing flow — Flow-Sticky/,
    });
    const existingCard = existingHeading.closest('div.rounded-lg');
    expect(existingCard?.textContent ?? '').toContain(
      `E${gbdtAtCreation.primaryExpert} · ${hex32(gbdtAtCreation.flowHashU32)}`,
    );
    expect(existingCard?.textContent ?? '').toContain(fmtInt(gbdtAtCreation.weightedNumerator));
    expect(existingCard?.textContent ?? '').toContain(fmtInt(gbdtAtCreation.score));

    // Tier-1 tree trace in Anatomy equals the direct ogEval trace.
    const tier1 = evalTier1(bundle, sample.features);
    const treeSvg = screen.getByTestId('decision-tree-svg');
    await waitFor(() => {
      expect(treeSvg.getAttribute('data-active-nodes')).toBe(
        expectedActiveNodes(tier1.path, tier1.leafIndex),
      );
    });

    // GBDT E0 selector: active nodes equal expert-0 tree-0 ogEval trace.
    fireEvent.click(
      screen.getByTestId('panel-anatomy').querySelector<HTMLButtonElement>(
        'button[data-anatomy-kind="gbdt"][data-anatomy-expert="0"]',
      ) as HTMLButtonElement,
    );
    const expert0Tree0 = must(
      gbdtAtCreation.experts.find((e) => e.expertIndex === 0)?.trees[0],
      'gbdt expert0 tree0 trace',
    );
    await waitFor(() => {
      expect(screen.getByTestId('decision-tree-svg').getAttribute('data-active-nodes')).toBe(
        expectedActiveNodes(expert0Tree0.path, expert0Tree0.leafIndex),
      );
    });

    fireEvent.click(screen.getByRole('button', { name: 'Return to Sample Scenarios' }));
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();
    expect(document.querySelector('section[aria-label="Inspected sample"]')).toBeNull();
  });
});

describe('W8B SVG traces', () => {
  it('DecisionTreeSvg active nodes match the ogEval Tier-1 trace exactly', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const features = must(
      tunnel.snapshots[tunnel.snapshots.length - 1]?.features,
      'dns tunnel last snapshot features',
    );
    const tier1 = evalTier1(bundle, features);
    expect(tier1.path.length).toBeGreaterThan(0);
    expect(tier1.leafIndex).toBeGreaterThanOrEqual(0);
    const expected = expectedActiveNodes(tier1.path, tier1.leafIndex);

    const { container } = render(
      <DecisionTreeSvg
        tree={must(bundle.tier1.trees[0], 'tier1 tree 0')}
        activeTrace={{ path: tier1.path, leafIndex: tier1.leafIndex }}
        featureNames={bundle.features.map((f) => f.name)}
        reached={true}
        leafClasses={bundle.tier1.leaf_class}
        locale="en"
      />,
    );
    const svg = screen.getByTestId('decision-tree-svg');
    expect(svg.getAttribute('data-active-nodes')).toBe(expected);
    const activeIdx = Array.from(svg.querySelectorAll('g[data-node-index][data-active="true"]')).map(
      (g) => g.getAttribute('data-node-index'),
    );
    expect(new Set(activeIdx)).toEqual(new Set(expected.split(',')));
    expect(svg.getAttribute('aria-label') ?? '').toContain(expected.split(',').join(' → '));
    expect(container.textContent ?? '').not.toContain('Offline Reference — Not Reached on This Packet');
  });

  it('Tier2FlowSvg GBDT mode (reached): experts, weights, score and verdict match evalGbdtMtd', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const features = must(
      tunnel.snapshots[tunnel.snapshots.length - 1]?.features,
      'dns tunnel last snapshot features',
    );
    const gbdt = evalGbdtMtd(bundle, features, 0, tunnel.flow_key_hex);
    render(
      <Tier2FlowSvg
        view="gbdt"
        gbdt={gbdt}
        bundle={bundle}
        thresholds={bundle.thresholds}
        features={features}
        primaryExpert={gbdt.primaryExpert}
        reachedGbdt={true}
        locale="en"
      />,
    );
    const svg = screen.getByTestId('tier2-flow-svg');
    expect(svg.getAttribute('data-view')).toBe('gbdt');
    const text = svg.textContent ?? '';
    expect(text).toContain('Tier-2 GBDT-MTD');
    expect(text).toContain('E0');
    expect(text).toContain('E1');
    expect(text).toContain('E2');
    expect(text).toContain('24/50');
    expect(text).toContain('13/50');
    expect(text).toContain(`score ${gbdt.score}`);
    expect(text).toContain(gbdt.verdict);
    expect(text).toContain('primary');
    expect(text).not.toContain('Offline Reference — Not Reached on This Packet');
  });

  it('Tier2FlowSvg MLP mode (reached): hidden layers, score and verdict match evalTinyMlpInt8', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const features = must(
      tunnel.snapshots[tunnel.snapshots.length - 1]?.features,
      'dns tunnel last snapshot features',
    );
    const mlp = evalTinyMlpInt8(bundle, features);
    render(
      <Tier2FlowSvg
        view="mlp"
        mlp={mlp}
        bundle={bundle}
        thresholds={bundle.thresholds}
        features={features}
        quantizedInput={mlp.quantizedInput}
        reachedMlp={true}
        locale="en"
      />,
    );
    const svg = screen.getByTestId('tier2-flow-svg');
    expect(svg.getAttribute('data-view')).toBe('mlp');
    const text = svg.textContent ?? '';
    expect(text).toContain('Tier-2 TinyMLP INT8');
    expect(text).toContain('30 normalized');
    expect(text).toContain('h1 hidden');
    expect(text).toContain('h2 hidden');
    expect(text).toContain(`${mlp.hiddenActivations[0].length} activations`);
    expect(mlp.layers[0]?.outDim).toBe(mlp.hiddenActivations[0].length);
    expect(text).toContain(`score ${mlp.score}`);
    expect(text).toContain(mlp.verdict);
    expect(text).not.toContain('Offline Reference — Not Reached on This Packet');
  });

  it('Tier2FlowSvg on pkt1 in Anatomy (App): Offline Reference badge in both GBDT and MLP slots', async () => {
    renderApp();
    const arenaSection = () => sectionByAriaLabel('Engine arena — GBDT-MTD vs TinyMLP INT8');

    // Default pipeline snapshot is DNS Tunnel pkt1 (early_pkt1): Tier-2 is
    // not reached in the live kernel path.
    clickTab('anatomy');
    await waitFor(() => {
      const svg = screen.getByTestId('tier2-flow-svg');
      expect(svg.getAttribute('data-view')).toBe('gbdt');
      expect(svg.textContent ?? '').toContain('Tier-2 GBDT-MTD');
      expect(svg.textContent ?? '').toContain('Offline Reference — Not Reached on This Packet');
    });

    clickTab('pipeline');
    fireEvent.click(within(arenaSection()).getByRole('button', { name: /TinyMLP INT8/ }));
    clickTab('anatomy');
    await waitFor(() => {
      const svg = screen.getByTestId('tier2-flow-svg');
      expect(svg.getAttribute('data-view')).toBe('mlp');
      expect(svg.textContent ?? '').toContain('Tier-2 TinyMLP INT8');
      expect(svg.textContent ?? '').toContain('Offline Reference — Not Reached on This Packet');
    });
  });
});

describe('W8B QA fixes 2-5 AiProofLab live/window/filters/histogram', () => {
  const baseOpts = {
    activeSlot: 'gbdt' as const,
    epochSalt: 0,
    executionMode: 'offline_cascade' as const,
  };

  it('live_kernel/live-funnel: funnel/confusion match live engine; deferred note only in live mode', async () => {
    const liveOpts = { activeSlot: 'gbdt' as const, epochSalt: 0, executionMode: 'live_kernel' as const };
    const expectedLive = runHoldoutBatch(bundle, dataset, liveOpts);
    const { container } = render(<AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />);
    const lab = screen.getByTestId('ai-proof-lab');
    expect(screen.queryByTestId('proof-live-funnel-deferred')).toBeNull();

    fireEvent.click(
      container.querySelector<HTMLButtonElement>('button[data-value="live_kernel"]') as HTMLButtonElement,
    );
    await waitFor(() => {
      expect(lab.getAttribute('data-execution-mode')).toBe('live_kernel');
    });
    const deferred = dataset.samples.filter((s) => s.pkt_idx >= 1 && s.pkt_idx <= 3).length;
    expect(deferred).toBe(202);
    const note = screen.getByTestId('proof-live-funnel-deferred');
    expect(note.textContent ?? '').toContain('Live funnel');
    expect(note.textContent ?? '').toContain('pkt1/2/3 deferred vs pkt6+');
    expect(note.textContent ?? '').toContain(`${fmtInt(deferred)} deferred`);
    expect(note.textContent ?? '').toContain('Entry unevaluated PASS');

    const funnelSvg = screen.getByTestId('proof-funnel-svg');
    for (const bucket of CASCADE_FUNNEL_BUCKETS) {
      const row = funnelSvg.querySelector(`[data-bucket="${bucket}"]`);
      expect(row?.getAttribute('data-count')).toBe(String(expectedLive.funnel.counts[bucket]));
      const pct = expectedLive.funnel.percentages[bucket];
      expect(row?.getAttribute('data-pct')).toBe(pct === null ? '' : pct.toFixed(4));
    }
    expect(
      funnelSvg.querySelector('[data-bucket="entry_unevaluated_pass"]')?.getAttribute('data-count'),
    ).toBe(String(expectedLive.funnel.counts.entry_unevaluated_pass));
    const confusionEl = screen.getByTestId('proof-confusion');
    expect(confusionEl.getAttribute('data-recall')).toBe(
      expectedLive.confusion.recall === null ? '' : expectedLive.confusion.recall.toFixed(6),
    );
    expect(confusionEl.getAttribute('data-fpr')).toBe(
      expectedLive.confusion.fpr === null ? '' : expectedLive.confusion.fpr.toFixed(6),
    );

    fireEvent.click(
      container.querySelector<HTMLButtonElement>(
        'button[data-value="offline_cascade"]',
      ) as HTMLButtonElement,
    );
    await waitFor(() => {
      expect(lab.getAttribute('data-execution-mode')).toBe('offline_cascade');
    });
    expect(screen.queryByTestId('proof-live-funnel-deferred')).toBeNull();
  });

  it('window-panel values match the pkt>=6 subset replay exactly', () => {
    const subset: HoldoutReplayDataset = {
      ...dataset,
      samples: dataset.samples.filter((s) => s.pkt_idx >= 6),
    };
    const expectedWin = runHoldoutBatch(bundle, subset, baseOpts);
    const expectedFull = runHoldoutBatch(bundle, dataset, baseOpts);
    render(<AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />);
    const winEl = screen.getByTestId('proof-window-evaluated');
    expect(expectedWin.total).toBe(subset.samples.length);
    expect(expectedWin.total).toBeLessThan(expectedFull.total);
    expect(winEl.getAttribute('data-recall')).toBe(
      expectedWin.confusion.recall === null ? '' : expectedWin.confusion.recall.toFixed(6),
    );
    expect(winEl.getAttribute('data-fpr')).toBe(
      expectedWin.confusion.fpr === null ? '' : expectedWin.confusion.fpr.toFixed(6),
    );
    const text = winEl.textContent ?? '';
    expect(text).toContain(`Full-${fmtInt(dataset.samples.length)}`);
    expect(text).toContain(`n=${fmtInt(expectedWin.total)}`);
    expect(text).toContain(`Recall ${fmtRatio(expectedWin.confusion.recall)}`);
    expect(text).toContain(`FPR ${fmtRatio(expectedWin.confusion.fpr)}`);
    expect(text).toContain(`Precision ${fmtRatio(expectedWin.confusion.precision)}`);
    expect(text).toContain(`TP ${fmtInt(expectedWin.confusion.tp)}`);
    expect(text).toContain(`FP ${fmtInt(expectedWin.confusion.fp)}`);
    expect(text).toContain(`TN ${fmtInt(expectedWin.confusion.tn)}`);
    expect(text).toContain(`FN ${fmtInt(expectedWin.confusion.fn)}`);
  });

  it('filters/hist toggle: sample rows and histogram panels switch exactly', () => {
    const expected = runHoldoutBatch(bundle, dataset, baseOpts);
    const { container } = render(<AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />);
    const lab = screen.getByTestId('ai-proof-lab');
    const table = screen.getByTestId('proof-sample-table');
    const domIds = (): string[] =>
      Array.from(table.querySelectorAll('tbody tr')).map(
        (row) => (row.querySelector('td')?.textContent ?? '').trim(),
      );
    const cases: Array<{ filter: string; ids: string[] }> = [
      { filter: 'All', ids: expected.outcomes.map((o) => o.id) },
      { filter: 'TP', ids: expected.outcomes.filter((o) => o.outcome === 'TP').map((o) => o.id) },
      { filter: 'FP', ids: expected.outcomes.filter((o) => o.outcome === 'FP').map((o) => o.id) },
      { filter: 'TN', ids: expected.outcomes.filter((o) => o.outcome === 'TN').map((o) => o.id) },
      { filter: 'FN', ids: expected.outcomes.filter((o) => o.outcome === 'FN').map((o) => o.id) },
      {
        filter: 'Boundary',
        ids: expected.outcomes.filter((o) => o.isBoundary).map((o) => o.id),
      },
    ];
    for (const { filter, ids } of cases) {
      const btn = lab.querySelector<HTMLButtonElement>(
        `button[data-filter="${filter}"]`,
      ) as HTMLButtonElement;
      expect(btn).not.toBeNull();
      fireEvent.click(btn);
      expect(btn.getAttribute('aria-pressed')).toBe('true');
      expect(domIds()).toEqual(ids);
    }

    const histogramModels = (): Array<string | null> =>
      Array.from(screen.getByTestId('proof-histogram-svg').querySelectorAll('g[data-model]')).map(
        (p) => p.getAttribute('data-model'),
      );
    expect(histogramModels()).toEqual(['tier05', 'gbdt_mtd', 'tiny_mlp_int8']);
    const histBtn = (view: string): HTMLButtonElement =>
      container.querySelector<HTMLButtonElement>(
        `button[data-hist-view="${view}"]`,
      ) as HTMLButtonElement;
    fireEvent.click(histBtn('tier05'));
    expect(histBtn('tier05').getAttribute('aria-pressed')).toBe('true');
    expect(histogramModels()).toEqual(['tier05']);
    fireEvent.click(histBtn('tier2'));
    expect(histBtn('tier2').getAttribute('aria-pressed')).toBe('true');
    expect(histogramModels()).toEqual(['gbdt_mtd', 'tiny_mlp_int8']);
    fireEvent.click(histBtn('all'));
    expect(histogramModels()).toEqual(['tier05', 'gbdt_mtd', 'tiny_mlp_int8']);
  });

  it('funnel label/bar overlap fixed; histogram benign/attack legend + tau marker per panel', () => {
    const expected = runHoldoutBatch(bundle, dataset, baseOpts);
    render(<AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />);
    const funnelSvg = screen.getByTestId('proof-funnel-svg');
    expect(funnelSvg.getAttribute('viewBox') ?? '').toMatch(/^0 0 980 /);
    for (const bucket of CASCADE_FUNNEL_BUCKETS) {
      const row = funnelSvg.querySelector(`[data-bucket="${bucket}"]`);
      expect(row).not.toBeNull();
      expect(row?.getAttribute('data-bar-x')).toBe('368');
      const rect = row?.querySelector('rect');
      const barX = Number(rect?.getAttribute('x'));
      expect(barX).toBeGreaterThanOrEqual(360);
      const texts = Array.from(row?.querySelectorAll('text') ?? []);
      expect(Number(texts[0]?.getAttribute('x'))).toBe(8);
      expect(Number(texts[1]?.getAttribute('x'))).toBeGreaterThan(barX);
    }

    const histogramSvg = screen.getByTestId('proof-histogram-svg');
    const panels = Array.from(histogramSvg.querySelectorAll('g[data-model]'));
    expect(panels).toHaveLength(3);
    for (const panel of panels) {
      const model = panel.getAttribute('data-model') as 'tier05' | 'gbdt_mtd' | 'tiny_mlp_int8';
      const hist = expected.histograms[model];
      const legendBenign = panel.querySelector('[data-legend-item="benign"]');
      const legendAttack = panel.querySelector('[data-legend-item="attack"]');
      expect(legendBenign?.getAttribute('fill')).toBe('#A1A1AA');
      expect(legendAttack?.getAttribute('fill')).toBe('#B91C1C');
      expect(panel.querySelector('[data-legend-label="benign"]')?.textContent).toBe('Benign');
      expect(panel.querySelector('[data-legend-label="attack"]')?.textContent).toBe('Attack');

      const bw = 696 / hist.bins.length;
      const ti = hist.bins.findIndex(
        (b) => b.lower === hist.threshold || b.upper === hist.threshold,
      );
      const tiBin = ti >= 0 ? hist.bins[ti] : undefined;
      const expectedTauX = ti < 0 ? 48 + 6 * bw : tiBin?.lower === hist.threshold ? 48 + ti * bw : 48 + (ti + 1) * bw;
      const marker = panel.querySelector('[data-tau-marker="true"]');
      expect(marker).not.toBeNull();
      expect(marker?.getAttribute('data-threshold')).toBe(String(hist.threshold));
      expect(Number(marker?.getAttribute('x1'))).toBeCloseTo(expectedTauX, 5);
      expect(marker?.getAttribute('x1')).toBe(marker?.getAttribute('x2'));
      expect(Number(marker?.getAttribute('y2'))).toBeGreaterThan(Number(marker?.getAttribute('y1')));
      const tauX = Number(marker?.getAttribute('x1'));
      expect(tauX).toBeGreaterThanOrEqual(48);
      expect(tauX).toBeLessThanOrEqual(48 + hist.bins.length * bw);
      const tauLabel = panel.querySelector('[data-tau-label="true"]');
      expect(tauLabel?.textContent ?? '').toContain(`τ ${hist.threshold}`);
      expect(tauLabel?.getAttribute('data-threshold')).toBe(String(hist.threshold));

      const benignSum = Array.from(panel.querySelectorAll('[data-benign]')).reduce(
        (sum, el) => sum + Number(el.getAttribute('data-benign') ?? 0),
        0,
      );
      const attackSum = Array.from(panel.querySelectorAll('[data-attack]')).reduce(
        (sum, el) => sum + Number(el.getAttribute('data-attack') ?? 0),
        0,
      );
      expect(benignSum).toBe(hist.benignTotal);
      expect(attackSum).toBe(hist.attackTotal);
    }
  });

  it('MLP slot/nonzero salt inspect: callback sample carries mlp slot + 0xdeadbeef salt + engine scores', () => {
    const seen: InspectedSample[] = [];
    const { container } = render(
      <AiProofLab
        lang="en"
        bundle={bundle}
        replayDataset={dataset}
        onInspectSample={(s) => {
          seen.push(s);
        }}
      />,
    );
    const lab = screen.getByTestId('ai-proof-lab');
    fireEvent.click(
      container.querySelector<HTMLButtonElement>('button[data-slot="mlp"]') as HTMLButtonElement,
    );
    fireEvent.click(
      container.querySelector<HTMLButtonElement>(
        'button[data-salt="0xdeadbeef"]',
      ) as HTMLButtonElement,
    );
    expect(lab.getAttribute('data-active-slot')).toBe('mlp');
    expect(lab.getAttribute('data-epoch-salt')).toBe(String(0xdeadbeef >>> 0));

    const sample = must(dataset.samples.find((s) => s.pkt_idx === 6), 'pkt6 sample');
    const expectedBatch = runHoldoutBatch(bundle, dataset, {
      activeSlot: 'mlp',
      epochSalt: 0xdeadbeef >>> 0,
      executionMode: 'offline_cascade',
    });
    const expectedOutcome = must(
      expectedBatch.outcomes.find((o) => o.id === sample.id),
      'mlp outcome',
    );
    fireEvent.click(
      container.querySelector<HTMLButtonElement>(
        `button[data-action="inspect-model-anatomy"][data-sample-id="${sample.id}"]`,
      ) as HTMLButtonElement,
    );
    expect(seen).toHaveLength(1);
    const inspected = must(seen[0], 'inspected sample');
    expect(inspected.activeSlot).toBe('mlp');
    expect(inspected.epochSalt).toBe(0xdeadbeef >>> 0);
    expect(inspected.executionMode).toBe('offline_cascade');
    expect(inspected.source).toBe('holdout');
    expect(inspected.id).toBe(sample.id);
    expect(inspected.features).toEqual(sample.features);
    expect(inspected.outcome).toBe(expectedOutcome.outcome);
    expect(inspected.scores).toEqual(expectedOutcome.scores);
    expect(inspected.isBoundary).toBe(expectedOutcome.isBoundary);
    expect(inspected.marginToThreshold).toBe(expectedOutcome.marginToThreshold);
    expect(inspected.terminalStage).toBe(expectedOutcome.terminalStage);
    expect(inspected.cascadeVerdict).toBe(
      expectedOutcome.outcome === 'TP' || expectedOutcome.outcome === 'FP'
        ? 'XDP_DROP'
        : 'XDP_PASS',
    );
  });

  it('seed unlock/apply/invalid/rerun: apply+rerun honor hex, invalid keeps seed, lock resets text', async () => {
    const badSeed = 'Enter 1–8 hex digits, e.g. 0x9e3779b9.';
    render(<AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />);
    const lab = screen.getByTestId('ai-proof-lab');
    const seedInput = (): HTMLInputElement =>
      lab.querySelector<HTMLInputElement>('#proof-seed-hex') as HTMLInputElement;
    const buttonByText = (text: string): HTMLButtonElement =>
      Array.from(lab.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => (b.textContent ?? '').trim() === text,
      ) as HTMLButtonElement;
    const perturbationText = (): string =>
      screen.getByTestId('proof-perturbation').textContent ?? '';

    expect(seedInput().readOnly).toBe(true);
    expect(seedInput().value).toBe('0x9e3779b9');
    expect(perturbationText()).toContain('Seed 0x9e3779b9');
    expect(Array.from(lab.querySelectorAll('button')).some((b) => b.textContent?.trim() === 'Apply')).toBe(false);
    expect(lab.querySelector('button[data-lock="true"]')).not.toBeNull();

    fireEvent.click(buttonByText('Unlock'));
    expect(seedInput().readOnly).toBe(false);
    expect(buttonByText('Apply')).toBeTruthy();
    expect(lab.querySelector('button[data-lock="false"]')?.getAttribute('aria-pressed')).toBe('false');

    fireEvent.change(seedInput(), { target: { value: '0x2a' } });
    fireEvent.click(buttonByText('Apply'));
    await waitFor(() => {
      expect(seedInput().value).toBe('0x0000002a');
      expect(perturbationText()).toContain('Seed 0x0000002a');
    });
    expect(screen.queryByText(badSeed)).toBeNull();
    const engine42 = generatePerturbedSample(bundle, dataset, {
      level: 'mild',
      seed: 42,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    expect(engine42.seedHex).toBe('0x0000002a');
    expect(perturbationText()).toContain(`Base sample ${engine42.baseSample.id}`);

    fireEvent.change(seedInput(), { target: { value: 'zz-top' } });
    fireEvent.click(buttonByText('Apply'));
    await waitFor(() => {
      expect(screen.getByText(badSeed)).toBeTruthy();
    });
    expect(seedInput().value).toBe('zz-top');
    expect(perturbationText()).toContain('Seed 0x0000002a');

    fireEvent.click(
      lab.querySelector<HTMLButtonElement>(
        'button[data-action="rerun-perturbation"]',
      ) as HTMLButtonElement,
    );
    expect(screen.getByText(badSeed)).toBeTruthy();
    expect(perturbationText()).toContain('Seed 0x0000002a');

    fireEvent.change(seedInput(), { target: { value: '0x7' } });
    fireEvent.click(
      lab.querySelector<HTMLButtonElement>(
        'button[data-action="rerun-perturbation"]',
      ) as HTMLButtonElement,
    );
    await waitFor(() => {
      expect(seedInput().value).toBe('0x00000007');
      expect(perturbationText()).toContain('Seed 0x00000007');
    });
    expect(screen.queryByText(badSeed)).toBeNull();
    const engine7 = generatePerturbedSample(bundle, dataset, {
      level: 'mild',
      seed: 7,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    expect(perturbationText()).toContain(`Base sample ${engine7.baseSample.id}`);

    fireEvent.change(seedInput(), { target: { value: 'junk' } });
    fireEvent.click(buttonByText('Lock'));
    expect(seedInput().value).toBe('0x00000007');
    expect(seedInput().readOnly).toBe(true);
    expect(Array.from(lab.querySelectorAll('button')).some((b) => b.textContent?.trim() === 'Apply')).toBe(false);

    fireEvent.click(
      lab.querySelector<HTMLButtonElement>(
        'button[data-action="rerun-perturbation"]',
      ) as HTMLButtonElement,
    );
    expect(screen.queryByText(badSeed)).toBeNull();
    expect(perturbationText()).toContain('Seed 0x00000007');
  });

  it('direct-verdict rows/pill consistency: direct verdicts beside scores; pill follows direct equality', () => {
    const pt = generatePerturbedSample(bundle, dataset, {
      level: 'mild',
      seed: 0x9e3779b9,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    render(<AiProofLab lang="en" bundle={bundle} replayDataset={dataset} />);

    const gbdtRow = screen.getByTestId('proof-perturbation-row-gbdt');
    expect(gbdtRow.getAttribute('data-slot')).toBe('gbdt');
    expect(gbdtRow.getAttribute('data-score-before')).toBe(String(pt.baseEval.gbdtScore));
    expect(gbdtRow.getAttribute('data-score-after')).toBe(String(pt.perturbedEval.gbdtScore));
    expect(gbdtRow.getAttribute('data-direct-before')).toBe(pt.baseEval.gbdtVerdict);
    expect(gbdtRow.getAttribute('data-direct-after')).toBe(pt.perturbedEval.gbdtVerdict);
    expect(gbdtRow.getAttribute('data-cascade-before')).toBe(pt.baseEval.gbdtCascadeVerdict);
    expect(gbdtRow.getAttribute('data-cascade-after')).toBe(pt.perturbedEval.gbdtCascadeVerdict);
    expect(gbdtRow.textContent ?? '').toContain(
      `${fmtInt(pt.baseEval.gbdtScore)} → ${fmtInt(pt.perturbedEval.gbdtScore)}`,
    );
    expect(gbdtRow.querySelector('[data-direct-verdict="true"]')?.textContent ?? '').toBe(
      `direct ${pt.baseEval.gbdtVerdict} → ${pt.perturbedEval.gbdtVerdict}`,
    );
    expect(gbdtRow.querySelector('[data-cascade-verdict="true"]')?.textContent ?? '').toBe(
      `cascade ${pt.baseEval.gbdtCascadeVerdict} → ${pt.perturbedEval.gbdtCascadeVerdict}`,
    );

    const mlpRow = screen.getByTestId('proof-perturbation-row-mlp');
    expect(mlpRow.getAttribute('data-slot')).toBe('mlp');
    expect(mlpRow.getAttribute('data-score-before')).toBe(String(pt.baseEval.mlpScore));
    expect(mlpRow.getAttribute('data-score-after')).toBe(String(pt.perturbedEval.mlpScore));
    expect(mlpRow.getAttribute('data-direct-before')).toBe(pt.baseEval.mlpVerdict);
    expect(mlpRow.getAttribute('data-direct-after')).toBe(pt.perturbedEval.mlpVerdict);
    expect(mlpRow.getAttribute('data-cascade-before')).toBe(pt.baseEval.mlpCascadeVerdict);
    expect(mlpRow.getAttribute('data-cascade-after')).toBe(pt.perturbedEval.mlpCascadeVerdict);
    expect(mlpRow.textContent ?? '').toContain(
      `${fmtInt(pt.baseEval.mlpScore)} → ${fmtInt(pt.perturbedEval.mlpScore)}`,
    );
    expect(mlpRow.querySelector('[data-direct-verdict="true"]')?.textContent ?? '').toBe(
      `direct ${pt.baseEval.mlpVerdict} → ${pt.perturbedEval.mlpVerdict}`,
    );

    const expectedDisagree = pt.perturbedEval.gbdtVerdict !== pt.perturbedEval.mlpVerdict;
    expect(pt.tier2Disagreement).toBe(expectedDisagree);
    const expectedWord = expectedDisagree ? 'disagree' : 'agree';
    expect(screen.getByTestId('proof-perturbation').getAttribute('data-agreement')).toBe(expectedWord);
    const agreementEl = screen.getByTestId('proof-agreement');
    expect(agreementEl.getAttribute('data-agreement')).toBe(expectedWord);
    expect(agreementEl.getAttribute('data-gbdt-direct')).toBe(pt.perturbedEval.gbdtVerdict);
    expect(agreementEl.getAttribute('data-mlp-direct')).toBe(pt.perturbedEval.mlpVerdict);
    expect(agreementEl.getAttribute('data-gbdt-cascade')).toBe(pt.perturbedEval.gbdtCascadeVerdict);
    expect(agreementEl.getAttribute('data-mlp-cascade')).toBe(pt.perturbedEval.mlpCascadeVerdict);
    expect((screen.getByTestId('proof-agreement-pill').textContent ?? '').trim()).toBe(expectedWord);
    expect((screen.getByTestId('proof-agreement-pill').textContent ?? '').trim() === 'agree').toBe(
      pt.perturbedEval.gbdtVerdict === pt.perturbedEval.mlpVerdict,
    );
    expect(agreementEl.textContent ?? '').toContain(
      `direct ${pt.perturbedEval.gbdtVerdict} vs ${pt.perturbedEval.mlpVerdict}`,
    );
  });

  it('inspect-variant path (unit): callback gets perturbed features + provenance matching engine', async () => {
    const seen: InspectedSample[] = [];
    const { container } = render(
      <AiProofLab
        lang="en"
        bundle={bundle}
        replayDataset={dataset}
        onInspectSample={(s) => {
          seen.push(s);
        }}
      />,
    );
    const pt = generatePerturbedSample(bundle, dataset, {
      level: 'mild',
      seed: 0x9e3779b9,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    const btn = container.querySelector<HTMLButtonElement>(
      'button[data-action="inspect-variant"]',
    ) as HTMLButtonElement;
    expect(btn).not.toBeNull();
    expect(btn.getAttribute('data-sample-id')).toBe(pt.baseSample.id);
    fireEvent.click(btn);
    expect(seen).toHaveLength(1);
    const inspected = must(seen[0], 'variant sample');
    expect(inspected.source).toBe('perturbation');
    expect(inspected.id).toBe(pt.baseSample.id);
    expect(inspected.features).toEqual(pt.perturbedFeatures);
    expect(inspected.perturbedFeatures).toEqual(pt.perturbedFeatures);
    expect(inspected.baseFeatures).toEqual(pt.baseSample.features);
    expect(inspected.seed).toBe(pt.seed);
    expect(inspected.seedHex).toBe(pt.seedHex);
    expect(inspected.perturbationLevel).toBe(pt.level);
    expect(inspected.baseSampleId).toBe(pt.baseSample.id);
    expect(inspected.terminalStage).toBe(pt.perturbedEval.terminalStage);
    expect(inspected.cascadeVerdict).toBe(pt.perturbedEval.activeVerdict);
    expect(inspected.activeSlot).toBe('gbdt');
    expect(inspected.epochSalt).toBe(0);
    expect(inspected.executionMode).toBe('offline_cascade');
    expect(inspected.groundTruth).toBe(pt.baseSample.ground_truth);
    await waitFor(() => expect(seen).toHaveLength(1));
  });

  it('fetch failure/Retry honoring URL: error names dataUrl(holdout_replay.json); Retry refetches same URL and recovers', async () => {
    const url = dataUrl('holdout_replay.json');
    const fetchMock = vi.fn(async (..._args: unknown[]) => ({
      ok: false,
      status: 404,
      json: async (): Promise<unknown> => {
        throw new Error('no json on failure');
      },
    }));
    vi.stubGlobal('fetch', fetchMock);
    render(<AiProofLab lang="en" bundle={bundle} />);
    await waitFor(() => {
      expect(screen.getByText('Could not load holdout replay')).toBeTruthy();
    });
    expect(screen.getByTestId('ai-proof-lab').textContent ?? '').toContain(
      `Failed to load ${url} (HTTP 404)`,
    );
    expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(url);

    fetchMock.mockImplementation(async (..._args: unknown[]) => ({
      ok: true,
      status: 200,
      json: async (): Promise<unknown> => dataset,
    }));
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => {
      expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy();
    });
    expect(screen.queryByText('Could not load holdout replay')).toBeNull();
    expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(2);
    for (const call of fetchMock.mock.calls) {
      expect(call[0]).toBe(url);
    }
  });
});

describe('W8B QA fixes Tier2 threshold bars/strips/data-reached', () => {
  const OFF_TEXT = 'Offline Reference — Not Reached on This Packet';

  it('Tier2 GBDT threshold bar geometry matches evalGbdtMtd score/tau', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const features = must(
      tunnel.snapshots[tunnel.snapshots.length - 1]?.features,
      'dns tunnel last snapshot features',
    );
    const gbdt = evalGbdtMtd(bundle, features, 0, tunnel.flow_key_hex);
    render(
      <Tier2FlowSvg
        view="gbdt"
        gbdt={gbdt}
        bundle={bundle}
        thresholds={bundle.thresholds}
        features={features}
        primaryExpert={gbdt.primaryExpert}
        reachedGbdt={true}
        locale="en"
      />,
    );
    const svg = screen.getByTestId('tier2-flow-svg');
    const bar = svg.querySelector('[data-testid="tier2-gbdt-threshold-bar"]');
    expect(bar).not.toBeNull();
    const tg = bundle.thresholds.tau_2_gbdt;
    expect(bar?.getAttribute('data-threshold')).toBe(String(tg));
    expect(bar?.getAttribute('data-tau')).toBe(String(tg));
    expect(bar?.getAttribute('data-score')).toBe(String(gbdt.score));
    const bx = 560;
    const bw2 = 300;
    const mx = Math.max(tg * 1.25, gbdt.score * 1.05, 1);
    const expTauX = bx + Math.min(bw2, (tg / mx) * bw2);
    const expScoreX = bx + Math.min(bw2, (Math.max(0, gbdt.score) / mx) * bw2);
    expect(bar?.getAttribute('data-tau-x')).toBe(expTauX.toFixed(1));
    expect(bar?.getAttribute('data-score-x')).toBe(expScoreX.toFixed(1));
    const fill = bar?.querySelector('[data-score-fill="true"]');
    expect(Number(fill?.getAttribute('width'))).toBeCloseTo(Math.max(0, expScoreX - bx), 4);
    const marker = bar?.querySelector('[data-tau-marker="true"]');
    expect(Number(marker?.getAttribute('x1'))).toBeCloseTo(expTauX, 4);
    expect(marker?.getAttribute('x1')).toBe(marker?.getAttribute('x2'));
    expect(svg.textContent ?? '').toContain(`τ ${Math.trunc(tg)}`);
    expect(svg.textContent ?? '').toContain(gbdt.verdict);
  });

  it('Tier2 MLP threshold bar + activation strips match evalTinyMlpInt8 exactly', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const features = must(
      tunnel.snapshots[tunnel.snapshots.length - 1]?.features,
      'dns tunnel last snapshot features',
    );
    const mlp = evalTinyMlpInt8(bundle, features);
    render(
      <Tier2FlowSvg
        view="mlp"
        mlp={mlp}
        bundle={bundle}
        thresholds={bundle.thresholds}
        features={features}
        quantizedInput={mlp.quantizedInput}
        reachedMlp={true}
        locale="en"
      />,
    );
    const svg = screen.getByTestId('tier2-flow-svg');
    const bar = svg.querySelector('[data-testid="tier2-mlp-threshold-bar"]');
    expect(bar).not.toBeNull();
    const tm = bundle.thresholds.tau_2_mlp;
    expect(bar?.getAttribute('data-threshold')).toBe(String(tm));
    expect(bar?.getAttribute('data-tau')).toBe(String(tm));
    expect(bar?.getAttribute('data-score')).toBe(String(mlp.score));
    const bx = 704;
    const bw2 = 168;
    const mx = Math.max(tm * 1.25, mlp.score * 1.05, 1);
    const expTauX = bx + Math.min(bw2, (tm / mx) * bw2);
    const expScoreX = bx + Math.min(bw2, (Math.max(0, mlp.score) / mx) * bw2);
    expect(bar?.getAttribute('data-tau-x')).toBe(expTauX.toFixed(1));
    expect(bar?.getAttribute('data-score-x')).toBe(expScoreX.toFixed(1));
    const fill = bar?.querySelector('[data-score-fill="true"]');
    expect(Number(fill?.getAttribute('width'))).toBeCloseTo(Math.max(0, expScoreX - bx), 4);
    const marker = bar?.querySelector('[data-tau-marker="true"]');
    expect(Number(marker?.getAttribute('x1'))).toBeCloseTo(expTauX, 4);
    expect(svg.textContent ?? '').toContain(`τ ${Math.trunc(tm)}`);
    expect(svg.textContent ?? '').toContain(mlp.verdict);

    const layers: Array<{ id: string; values: number[] }> = [
      { id: 'h1', values: mlp.hiddenActivations[0] },
      { id: 'h2', values: mlp.hiddenActivations[1] },
    ];
    for (const { id, values } of layers) {
      const strip = svg.querySelector(`[data-testid="mlp-activation-strip-${id}"]`);
      expect(strip).not.toBeNull();
      const rects = Array.from(strip?.querySelectorAll('rect') ?? []);
      expect(rects).toHaveLength(values.length);
      values.forEach((value, idx) => {
        expect(rects[idx]?.getAttribute('data-value')).toBe(String(value));
        expect(rects[idx]?.getAttribute('data-activation-index')).toBe(String(idx));
        expect(rects[idx]?.getAttribute('data-zero')).toBe(value <= 0 ? 'true' : 'false');
      });
    }
  });

  it('Tier2 data-reached derived from rendered view reach flags, consistent with Offline badge', () => {
    const tunnel = flowById('dns_tunneling_attack');
    const features = must(
      tunnel.snapshots[tunnel.snapshots.length - 1]?.features,
      'dns tunnel last snapshot features',
    );
    const gbdt = evalGbdtMtd(bundle, features, 0, tunnel.flow_key_hex);
    const mlp = evalTinyMlpInt8(bundle, features);
    const cases: Array<{
      label: string;
      view?: 'gbdt' | 'mlp';
      useGbdt: boolean;
      useMlp: boolean;
      reached?: boolean;
      reachedGbdt?: boolean;
      reachedMlp?: boolean;
      expView: string;
      expReached: string;
      expGbdt: string;
      expMlp: string;
      expOff: number;
    }> = [
      { label: 'gbdt reached', view: 'gbdt', useGbdt: true, useMlp: false, reachedGbdt: true, expView: 'gbdt', expReached: 'true', expGbdt: 'true', expMlp: 'false', expOff: 0 },
      { label: 'gbdt not reached overrides default reached', view: 'gbdt', useGbdt: true, useMlp: false, reachedGbdt: false, expView: 'gbdt', expReached: 'false', expGbdt: 'false', expMlp: 'false', expOff: 1 },
      { label: 'mlp reached', view: 'mlp', useGbdt: false, useMlp: true, reachedMlp: true, expView: 'mlp', expReached: 'true', expGbdt: 'false', expMlp: 'true', expOff: 0 },
      { label: 'mlp not reached', view: 'mlp', useGbdt: false, useMlp: true, reachedMlp: false, expView: 'mlp', expReached: 'false', expGbdt: 'false', expMlp: 'false', expOff: 1 },
      { label: 'both: gbdt only reached => root false, one badge', useGbdt: true, useMlp: true, reachedGbdt: true, reachedMlp: false, expView: 'gbdt,mlp', expReached: 'false', expGbdt: 'true', expMlp: 'false', expOff: 1 },
      { label: 'both: mlp only reached => root false, one badge', useGbdt: true, useMlp: true, reachedGbdt: false, reachedMlp: true, expView: 'gbdt,mlp', expReached: 'false', expGbdt: 'false', expMlp: 'true', expOff: 1 },
      { label: 'both reached', useGbdt: true, useMlp: true, reachedGbdt: true, reachedMlp: true, expView: 'gbdt,mlp', expReached: 'true', expGbdt: 'true', expMlp: 'true', expOff: 0 },
      { label: 'legacy reached=false gbdt', view: 'gbdt', useGbdt: true, useMlp: false, reached: false, expView: 'gbdt', expReached: 'false', expGbdt: 'false', expMlp: 'false', expOff: 1 },
      { label: 'legacy reached=true mlp', view: 'mlp', useGbdt: false, useMlp: true, reached: true, expView: 'mlp', expReached: 'true', expGbdt: 'false', expMlp: 'true', expOff: 0 },
    ];
    for (const c of cases) {
      render(
        <Tier2FlowSvg
          view={c.view}
          gbdt={c.useGbdt ? gbdt : null}
          mlp={c.useMlp ? mlp : null}
          bundle={bundle}
          thresholds={bundle.thresholds}
          reached={c.reached}
          reachedGbdt={c.reachedGbdt}
          reachedMlp={c.reachedMlp}
          locale="en"
        />,
      );
      const svg = screen.getByTestId('tier2-flow-svg');
      expect(svg.getAttribute('data-view'), c.label).toBe(c.expView);
      expect(svg.getAttribute('data-reached'), c.label).toBe(c.expReached);
      expect(svg.getAttribute('data-reached-gbdt'), c.label).toBe(c.expGbdt);
      expect(svg.getAttribute('data-reached-mlp'), c.label).toBe(c.expMlp);
      const offCount = (svg.textContent ?? '').split(OFF_TEXT).length - 1;
      expect(offCount, c.label).toBe(c.expOff);
      expect(svg.getAttribute('data-reached') === 'true', c.label).toBe(c.expOff === 0);
      cleanup();
    }
  });
});

describe('W8B QA fixes console tabs + inspection clearing + variant App path', () => {
  it('console-tab keyboard nav: ArrowRight/Left/Home/End move+focus tabs, wrap works, unknown key no-op', async () => {
    renderApp();
    const tabEl = (id: TabId): HTMLElement => screen.getByTestId(`tab-${id}`) as HTMLElement;
    tabIsSelected('pipeline');

    fireEvent.keyDown(tabEl('pipeline'), { key: 'ArrowRight' });
    tabIsSelected('proof-lab');
    expect(screen.getByTestId('panel-proof-lab')).toBeTruthy();
    await waitFor(() => {
      expect(document.activeElement).toBe(tabEl('proof-lab'));
    });

    fireEvent.keyDown(tabEl('proof-lab'), { key: 'ArrowRight' });
    tabIsSelected('anatomy');
    expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
    await waitFor(() => {
      expect(document.activeElement).toBe(tabEl('anatomy'));
    });

    fireEvent.keyDown(tabEl('anatomy'), { key: 'ArrowLeft' });
    tabIsSelected('proof-lab');

    fireEvent.keyDown(tabEl('proof-lab'), { key: 'End' });
    tabIsSelected('receipts');
    expect(screen.getByTestId('panel-receipts')).toBeTruthy();
    await waitFor(() => {
      expect(document.activeElement).toBe(tabEl('receipts'));
    });

    fireEvent.keyDown(tabEl('receipts'), { key: 'ArrowRight' });
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();

    fireEvent.keyDown(tabEl('pipeline'), { key: 'End' });
    tabIsSelected('receipts');
    fireEvent.keyDown(tabEl('receipts'), { key: 'Home' });
    tabIsSelected('pipeline');
    await waitFor(() => {
      expect(document.activeElement).toBe(tabEl('pipeline'));
    });

    fireEvent.keyDown(tabEl('pipeline'), { key: 'a' });
    tabIsSelected('pipeline');
  });

  it('manual Pipeline-tab-while-inspected clears inspection (not only Return button)', async () => {
    const sample = must(
      dataset.samples.find((s) => s.pkt_idx === 6),
      'first pkt6 holdout sample',
    );
    renderApp();
    clickTab('proof-lab');
    await waitFor(() => expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy());
    const inspectButton = document.querySelector<HTMLButtonElement>(
      `button[data-action="inspect-model-anatomy"][data-sample-id="${sample.id}"]`,
    );
    expect(inspectButton).not.toBeNull();
    fireEvent.click(inspectButton as HTMLButtonElement);
    tabIsSelected('anatomy');
    expect(document.querySelector('section[aria-label="Inspected sample"]')).not.toBeNull();

    clickTab('pipeline');
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();
    expect(document.querySelector('section[aria-label="Inspected sample"]')).toBeNull();
    await waitFor(() => {
      const creations = allDefinitionValues(pipelineSection(), 'creation salt (sticky)');
      expect(creations.length).toBeGreaterThan(0);
      for (const value of creations) expect(value.trim()).toBe(SALT_ZERO_HEX);
    });
  });

  it('inspect-variant App path: switches to Anatomy with Perturbed banner + sandbox vote on perturbed features', async () => {
    const pt = generatePerturbedSample(bundle, dataset, {
      level: 'mild',
      seed: 0x9e3779b9,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    renderApp();
    clickTab('proof-lab');
    await waitFor(() => {
      expect(
        document.querySelector('button[data-action="inspect-variant"]'),
      ).not.toBeNull();
    });
    const variantBtn = document.querySelector<HTMLButtonElement>(
      'button[data-action="inspect-variant"]',
    ) as HTMLButtonElement;
    expect(variantBtn.getAttribute('data-sample-id')).toBe(pt.baseSample.id);
    fireEvent.click(variantBtn);

    tabIsSelected('anatomy');
    expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
    const banner = sectionByAriaLabel('Inspected sample');
    const bannerText = banner.textContent ?? '';
    expect(bannerText).toContain('Perturbed');
    expect(bannerText).toContain(`Inspected sample: ${pt.baseSample.id}`);
    expect(bannerText).toContain(`${pt.baseSample.family}/${pt.baseSample.subtype}`);
    expect(bannerText).toContain(`pkt ${pt.baseSample.pkt_idx}`);
    expect(bannerText).toContain(`stage ${pt.baseSample.eval_stage}`);
    expect(bannerText).toContain(pt.baseSample.flow_key_hex);

    const gbdtAtCreation = evalGbdtMtd(
      bundle,
      pt.perturbedFeatures,
      0,
      pt.baseSample.flow_key_hex,
    );
    await waitFor(() => {
      expect(
        within(sandboxSection()).getByRole('heading', {
          name: /Existing flow — Flow-Sticky/,
        }),
      ).toBeTruthy();
    });
    const existingHeading = within(sandboxSection()).getByRole('heading', {
      name: /Existing flow — Flow-Sticky/,
    });
    const existingCard = existingHeading.closest('div.rounded-lg');
    expect(existingCard?.textContent ?? '').toContain(
      `E${gbdtAtCreation.primaryExpert} · ${hex32(gbdtAtCreation.flowHashU32)}`,
    );
    expect(existingCard?.textContent ?? '').toContain(fmtInt(gbdtAtCreation.weightedNumerator));
    expect(existingCard?.textContent ?? '').toContain(fmtInt(gbdtAtCreation.score));

    fireEvent.click(screen.getByRole('button', { name: 'Return to Sample Scenarios' }));
    tabIsSelected('pipeline');
    expect(document.querySelector('section[aria-label="Inspected sample"]')).toBeNull();
  });
});

describe('W8B QA feature-edit persistence + App MLP inspect integration', () => {
  const noInspection = (): void => {
    expect(document.querySelector('section[aria-label="Inspected sample"]')).toBeNull();
  };

  it('feature edit survives Pipeline -> Anatomy -> Pipeline and clicking the active Pipeline tab (values/override count preserved, no inspection)', async () => {
    const tunnel = flowById('dns_tunneling_attack');
    // App quick-launch lands on snapshot 0 (DNS pkt1); read its shipped vector.
    const snap0 = must(tunnel.snapshots[0], 'dns tunnel snapshot 0');
    const origF23 = must(snap0.features[23], 'f23 of snapshot 0');
    const origF24 = must(snap0.features[24], 'f24 of snapshot 0');
    const editF23 = origF23 + 1;
    const editF24 = origF24 + 1;
    const f23Input = (): HTMLInputElement =>
      screen.getByLabelText('dns f23 value') as HTMLInputElement;
    const f24Input = (): HTMLInputElement =>
      screen.getByLabelText('dns f24 value') as HTMLInputElement;

    renderApp();
    tabIsSelected('pipeline');
    noInspection();
    fireEvent.click(await screen.findByRole('button', { name: /Expand feature controls/ }));
    await waitFor(() => {
      expect(Number(f23Input().value)).toBe(origF23);
      expect(Number(f24Input().value)).toBe(origF24);
      expect(screen.getByText('0 modified')).toBeTruthy();
      expect(screen.getByText('No overrides')).toBeTruthy();
    });

    // Commit two numeric edits (Enter commits, per FeatureControls contract).
    fireEvent.change(f23Input(), { target: { value: String(editF23) } });
    fireEvent.keyDown(f23Input(), { key: 'Enter' });
    await waitFor(() => {
      expect(Number(f23Input().value)).toBe(editF23);
      expect(screen.getByText('1 modified')).toBeTruthy();
      expect(screen.getByText('1 override')).toBeTruthy();
    });
    fireEvent.change(f24Input(), { target: { value: String(editF24) } });
    fireEvent.keyDown(f24Input(), { key: 'Enter' });
    await waitFor(() => {
      expect(Number(f24Input().value)).toBe(editF24);
      expect(screen.getByText('2 modified')).toBeTruthy();
      expect(screen.getByText('2 overrides')).toBeTruthy();
    });

    // Pipeline -> Anatomy -> Pipeline, with no inspection involved:
    // the override state (App-owned) must survive the tab round-trip even
    // though FeatureControls itself unmounts/remounts collapsed.
    clickTab('anatomy');
    tabIsSelected('anatomy');
    expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
    noInspection();

    clickTab('pipeline');
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();
    noInspection();
    await waitFor(() => {
      expect(screen.getByText('2 overrides')).toBeTruthy();
      expect(screen.getByText('2 modified')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Expand feature controls/ }));
    await waitFor(() => {
      expect(Number(f23Input().value)).toBe(editF23);
      expect(Number(f24Input().value)).toBe(editF24);
      expect(screen.getByText('2 modified')).toBeTruthy();
    });

    // Clicking the already-active Pipeline tab must not clear the edit
    // either (inspection clearing on Pipeline only applies when inspected).
    clickTab('pipeline');
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();
    noInspection();
    await waitFor(() => {
      expect(Number(f23Input().value)).toBe(editF23);
      expect(Number(f24Input().value)).toBe(editF24);
      expect(screen.getByText('2 modified')).toBeTruthy();
      expect(screen.getByText('2 overrides')).toBeTruthy();
    });
  });

  it('App integration: MLP + 0xdeadbeef holdout inspect opens Model Anatomy with sandbox current 0xdeadbeef / creation 0x00000000 and eval mode follows sample via data-eval-mode (offline_full_cascade, then live_kernel)', async () => {
    const sample = must(
      dataset.samples.find((s) => s.pkt_idx === 6),
      'first pkt6 holdout sample',
    );
    const labEl = (): HTMLElement => screen.getByTestId('ai-proof-lab');
    const selectLabOpts = async (mode: 'offline_cascade' | 'live_kernel'): Promise<void> => {
      fireEvent.click(
        document.querySelector<HTMLButtonElement>(
          'button[data-slot="mlp"]',
        ) as HTMLButtonElement,
      );
      fireEvent.click(
        document.querySelector<HTMLButtonElement>(
          'button[data-salt="0xdeadbeef"]',
        ) as HTMLButtonElement,
      );
      fireEvent.click(
        document.querySelector<HTMLButtonElement>(
          `button[data-value="${mode}"]`,
        ) as HTMLButtonElement,
      );
      await waitFor(() => {
        expect(labEl().getAttribute('data-active-slot')).toBe('mlp');
        expect(labEl().getAttribute('data-epoch-salt')).toBe(String(0xdeadbeef >>> 0));
        expect(labEl().getAttribute('data-execution-mode')).toBe(mode);
      });
    };
    const inspectSample = (): void => {
      const btn = document.querySelector<HTMLButtonElement>(
        `button[data-action="inspect-model-anatomy"][data-sample-id="${sample.id}"]`,
      );
      expect(btn).not.toBeNull();
      fireEvent.click(btn as HTMLButtonElement);
      tabIsSelected('anatomy');
      expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
      const bannerText = sectionByAriaLabel('Inspected sample').textContent ?? '';
      expect(bannerText).toContain('Holdout');
      expect(bannerText).toContain(`Inspected sample: ${sample.id}`);
    };
    const expectAnatomySalts = async (): Promise<void> => {
      await waitFor(() => {
        expect(definitionValue(sandboxSection(), 'current salt')).toContain('0xdeadbeef');
        expect(definitionValue(sandboxSection(), 'creation salt')).toContain(SALT_ZERO_HEX);
        expect(definitionValue(sandboxSection(), 'creation salt')).toContain('(0)');
      });
      await waitFor(() => {
        expect(screen.getByTestId('tier2-flow-svg').getAttribute('data-view')).toBe('mlp');
      });
    };
    // data-eval-mode lives on the Pipeline cascade section, so read it after
    // returning to Pipeline (which also clears the inspection banner).
    const expectPipelineEvalMode = async (
      mode: 'offline_full_cascade' | 'kernel_live',
    ): Promise<void> => {
      clickTab('pipeline');
      tabIsSelected('pipeline');
      expect(screen.getByTestId('panel-pipeline')).toBeTruthy();
      noInspection();
      await waitFor(() => {
        expect(pipelineSection().getAttribute('data-eval-mode')).toBe(mode);
      });
    };

    renderApp();
    clickTab('proof-lab');
    await waitFor(() => expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy());

    // Offline leg (the lab default mode, selected explicitly).
    await selectLabOpts('offline_cascade');
    inspectSample();
    await expectAnatomySalts();
    await expectPipelineEvalMode('offline_full_cascade');

    // Live leg: the lab remounts on tab return, so reselect the same MLP
    // slot + 0xdeadbeef salt with live_kernel mode before inspecting again.
    clickTab('proof-lab');
    await waitFor(() => expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy());
    await selectLabOpts('live_kernel');
    inspectSample();
    await expectAnatomySalts();
    await expectPipelineEvalMode('kernel_live');
  });
});
