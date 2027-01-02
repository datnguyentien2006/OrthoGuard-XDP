// @vitest-environment jsdom
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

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
} from '../src/engine/ogTypes';
import { CASCADE_FUNNEL_BUCKETS, runHoldoutBatch, runMtdSaltSweep } from '../src/engine/batchReplay';
import { evalGbdtMtd, evalTier1, evalTinyMlpInt8 } from '../src/engine/ogEval';
import { generatePerturbationBatch } from '../src/engine/perturbationLab';
import App from '../src/App';
import { HoldoutReplayTab } from '../src/components/HoldoutReplayTab';
import { RandomStressTab } from '../src/components/RandomStressTab';
import { DecisionTreeSvg } from '../src/components/DecisionTreeSvg';
import { Tier2FlowSvg } from '../src/components/Tier2FlowSvg';
import { dataUrl } from '../src/hooks/useOrthoGuardData';
import type { InspectedSample } from '../src/components/proofShared';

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
const fmtInt = (v: number): string => Math.trunc(v).toLocaleString('en-US');
const fmtHex = (s: number): string => `0x${(s >>> 0).toString(16).padStart(8, '0')}`;
const STAGE_ROUTE_IDS = [
  'tier-0.5-drop',
  'tier-0.5-pass',
  'tier-1-clear',
  'tier-2-pass',
  'tier-2-drop',
  'deferred-pkt123',
] as const;
function routeCounts(svg: HTMLElement): Map<string, number> {
  return new Map(
    Array.from(svg.querySelectorAll('g[data-route]')).map((g) => [
      g.getAttribute('data-route') ?? '',
      Number(g.getAttribute('data-count') ?? 0),
    ]),
  );
}
function expectStageRoutesSumTo(svg: HTMLElement, total: number): void {
  const counts = routeCounts(svg);
  let stageSum = 0;
  for (const id of STAGE_ROUTE_IDS) {
    expect(counts.has(id)).toBe(true);
    stageSum += counts.get(id) ?? 0;
  }
  expect(stageSum).toBe(total);
}
function activeNodesOf(tier1: ReturnType<typeof evalTier1>): string {
  const ordered: number[] = [];
  const seen = new Set<number>();
  tier1.path.forEach((s) => {
    if (!seen.has(s.nodeIdx)) {
      seen.add(s.nodeIdx);
      ordered.push(s.nodeIdx);
    }
  });
  if (tier1.leafIndex >= 0 && !seen.has(tier1.leafIndex)) ordered.push(tier1.leafIndex);
  return ordered.join(',');
}

type TabId = 'pipeline' | 'random-lab' | 'holdout-replay' | 'anatomy' | 'receipts';
function clickTab(tabId: TabId): void {
  fireEvent.click(screen.getByTestId(`tab-${tabId}`));
}
function tabIsSelected(tabId: TabId): void {
  expect(screen.getByTestId(`tab-${tabId}`).getAttribute('aria-selected')).toBe('true');
}

beforeAll(() => {
  Element.prototype.scrollIntoView = () => undefined;
});
beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => ({ ok: true, status: 200, json: async () => dataset })),
  );
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  document.documentElement.lang = 'en';
});

describe('W8D 5-tab shell + pinned creation salt', () => {
  it('switches all 5 tabs and flowCreationSalt stays 0x00000000 across 3 rotations', async () => {
    renderApp();
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();
    expect(screen.queryByTestId('panel-random-lab')).toBeNull();
    expect(screen.queryByTestId('panel-holdout-replay')).toBeNull();
    expect(screen.queryByTestId('panel-anatomy')).toBeNull();
    expect(screen.queryByTestId('panel-receipts')).toBeNull();
    await waitFor(() =>
      expect(allDefinitionValues(pipelineSection(), 'creation salt (sticky)').length).toBeGreaterThan(0),
    );

    clickTab('random-lab');
    tabIsSelected('random-lab');
    expect(screen.getByTestId('panel-random-lab')).toBeTruthy();
    expect(screen.queryByTestId('panel-pipeline')).toBeNull();
    await waitFor(() => expect(screen.getByTestId('random-routing-svg')).toBeTruthy());

    clickTab('holdout-replay');
    tabIsSelected('holdout-replay');
    expect(screen.getByTestId('panel-holdout-replay')).toBeTruthy();
    await waitFor(() => expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy());

    clickTab('anatomy');
    tabIsSelected('anatomy');
    expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
    await waitFor(() =>
      expect(definitionValue(sandboxSection(), 'creation salt')).toContain(SALT_ZERO_HEX),
    );

    clickTab('receipts');
    tabIsSelected('receipts');
    expect(screen.getByTestId('panel-receipts')).toBeTruthy();
    expect(screen.queryByTestId('panel-anatomy')).toBeNull();

    clickTab('pipeline');
    tabIsSelected('pipeline');
    expect(screen.getByTestId('panel-pipeline')).toBeTruthy();

    for (const rotated of ['0x3c6ef372', '0xdeadbeef', '0xffffffff']) {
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
        expect(allDefinitionValues(pipelineSection(), 'epoch salt (current)').join(' ')).toContain(rotated);
      });
      clickTab('anatomy');
      await waitFor(() => {
        expect(definitionValue(sandboxSection(), 'creation salt')).toContain(SALT_ZERO_HEX);
        expect(definitionValue(sandboxSection(), 'current salt')).toContain(rotated);
      });
    }
  });

  it('console-tab keyboard nav: ArrowRight/Left/Home/End move+focus across 5 tabs, wrap works, unknown key no-op', async () => {
    renderApp();
    const tabEl = (id: TabId): HTMLElement => screen.getByTestId(`tab-${id}`) as HTMLElement;
    tabIsSelected('pipeline');
    fireEvent.keyDown(tabEl('pipeline'), { key: 'ArrowRight' });
    tabIsSelected('random-lab');
    expect(screen.getByTestId('panel-random-lab')).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(tabEl('random-lab')));
    fireEvent.keyDown(tabEl('random-lab'), { key: 'ArrowRight' });
    tabIsSelected('holdout-replay');
    await waitFor(() => expect(document.activeElement).toBe(tabEl('holdout-replay')));
    fireEvent.keyDown(tabEl('holdout-replay'), { key: 'ArrowRight' });
    tabIsSelected('anatomy');
    expect(screen.getByTestId('panel-anatomy')).toBeTruthy();
    fireEvent.keyDown(tabEl('anatomy'), { key: 'ArrowLeft' });
    tabIsSelected('holdout-replay');
    fireEvent.keyDown(tabEl('holdout-replay'), { key: 'Home' });
    tabIsSelected('pipeline');
    fireEvent.keyDown(tabEl('pipeline'), { key: 'End' });
    tabIsSelected('receipts');
    expect(screen.getByTestId('panel-receipts')).toBeTruthy();
    fireEvent.keyDown(tabEl('receipts'), { key: 'ArrowRight' });
    tabIsSelected('pipeline');
    fireEvent.keyDown(tabEl('pipeline'), { key: 'a' });
    tabIsSelected('pipeline');
  });
});

describe('W8D Random Stress Lab', () => {
  const baseOpts = { activeSlot: 'gbdt' as const, epochSalt: 0, executionMode: 'offline_cascade' as const };

  it('renders both proof SVGs, 3/7 summary, invariants badge, 10-flow table and exact top-6 deltas', () => {
    const expected = generatePerturbationBatch(bundle, dataset, {
      level: 'mild',
      batchSeed: 0x9e3779b9,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    render(<RandomStressTab lang="en" bundle={bundle} replayDataset={dataset} />);
    const root = screen.getByTestId('random-stress-tab');
    expect(root.getAttribute('data-level')).toBe('mild');
    expect(root.getAttribute('data-batch-seed')).toBe('0x9e3779b9');
    expect(screen.getByTestId('random-routing-svg')).toBeTruthy();
    expect(screen.getByTestId('random-shift-svg')).toBeTruthy();
    expect(screen.getByTestId('random-delta-svg')).toBeTruthy();
    const badge = screen.getByTestId('random-batch-invariants');
    expect(badge.textContent ?? '').toContain('10/10 × 30/30 PASS');
    expect(badge.getAttribute('data-invariants')).toBe('pass');
    expect(root.textContent ?? '').toContain('batch seed 0x9e3779b9');

    const s = expected.summary;
    const kAtt = screen.getByTestId('random-kpi-attacks');
    expect(kAtt.getAttribute('data-blocked')).toBe(String(s.attacksBlocked));
    expect(kAtt.getAttribute('data-total')).toBe(String(s.totalAttacks));
    expect(kAtt.textContent ?? '').toContain(`${s.attacksBlocked}/${s.totalAttacks}`);
    const kBen = screen.getByTestId('random-kpi-benign');
    expect(kBen.textContent ?? '').toContain(`${s.benignPassed}/${s.totalBenign}`);
    const kMisc = screen.getByTestId('random-kpi-misc');
    expect(kMisc.textContent ?? '').toContain(`${s.disagreementCount} / ${s.flippedCount}`);
    expect(s.totalBenign).toBe(3);
    expect(s.totalAttacks).toBe(7);

    const rows = Array.from(screen.getByTestId('random-flow-table').querySelectorAll('tbody tr'));
    expect(rows).toHaveLength(10);
    expected.flows.forEach((r, i) => {
      expect(rows[i]?.getAttribute('data-flow-id')).toBe(r.baseSample.id);
    });

    const top = [...expected.flows[0]!.featureDeltas]
      .sort((a, b) => Math.abs(b.delta) - Math.abs(a.delta) || a.index - b.index)
      .slice(0, 6);
    const deltaRows = Array.from(screen.getByTestId('random-delta-svg').querySelectorAll('g[data-feature-index]'));
    expect(deltaRows.map((g) => Number(g.getAttribute('data-feature-index')))).toEqual(top.map((d) => d.index));
    expect(deltaRows.map((g) => Number(g.getAttribute('data-delta')))).toEqual(top.map((d) => d.delta));

    const second = expected.flows[1]!;
    fireEvent.click(rows[1] as HTMLElement);
    expect(screen.getByTestId('random-selected-flow').getAttribute('data-selected-id')).toBe(second.baseSample.id);
    const top2 = [...second.featureDeltas]
      .sort((a, b) => Math.abs(b.delta) - Math.abs(a.delta) || a.index - b.index)
      .slice(0, 6);
    expect(
      Array.from(screen.getByTestId('random-delta-svg').querySelectorAll('g[data-feature-index]')).map((g) =>
        Number(g.getAttribute('data-delta')),
      ),
    ).toEqual(top2.map((d) => d.delta));

    const routing = screen.getByTestId('random-routing-svg');
    const routes = Array.from(routing.querySelectorAll('g[data-route]'));
    expect(routes.map((g) => g.getAttribute('data-route'))).toEqual([
      'tier-0.5-drop',
      'tier-0.5-pass',
      'tier-1-clear',
      'tier-2-pass',
      'tier-2-drop',
      'deferred-pkt123',
      'benign-passed',
      'attack-blocked',
    ]);
    expect(routes.find((g) => g.getAttribute('data-route') === 'tier-0.5-pass')?.getAttribute('data-count')).toBe(
      String(s.tier05Pass),
    );
    expect(routes.find((g) => g.getAttribute('data-route') === 'benign-passed')?.getAttribute('data-count')).toBe(
      String(s.benignPassed),
    );
    expect(routes.find((g) => g.getAttribute('data-route') === 'attack-blocked')?.getAttribute('data-count')).toBe(
      String(s.attacksBlocked),
    );
    expectStageRoutesSumTo(routing, 10);
    const shift = screen.getByTestId('random-shift-svg');
    expect(shift.getAttribute('data-threshold')).toBe(String(bundle.thresholds.tau_2_gbdt));
    expect(shift.querySelectorAll('g[data-flow-id]')).toHaveLength(10);
    expect(shift.querySelectorAll('[data-dot="base"]')).toHaveLength(10);
    expect(shift.querySelectorAll('[data-dot="perturbed"]')).toHaveLength(10);
    expect(shift.querySelectorAll('[data-tau-marker="true"]')).toHaveLength(1);
  });

  it('Generate button produces fresh seeds/batches across mild/moderate/severe and variants inspect correctly', () => {
    const seen: InspectedSample[] = [];
    const { container } = render(
      <RandomStressTab lang="en" bundle={bundle} replayDataset={dataset} onInspectSample={(s) => seen.push(s)} />,
    );
    const root = screen.getByTestId('random-stress-tab');
    const levels: PerturbationLevel[] = ['mild', 'moderate', 'severe'];
    const seeds: string[] = [];
    for (const level of levels) {
      fireEvent.click(container.querySelector<HTMLButtonElement>(`button[data-level="${level}"]`) as HTMLButtonElement);
      fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-action="random-batch"]') as HTMLButtonElement);
      const seedHex = root.getAttribute('data-batch-seed') ?? '';
      expect(seedHex).toMatch(/^0x[0-9a-f]{8}$/);
      expect(seedHex).not.toBe('0x9e3779b9');
      expect((screen.getByTestId('random-batch-invariants').textContent ?? '')).toContain('10/10 × 30/30 PASS');
      const batch = generatePerturbationBatch(bundle, dataset, {
        level,
        batchSeed: Number.parseInt(seedHex, 16) >>> 0,
        activeSlot: 'gbdt',
        epochSalt: 0,
        executionMode: 'offline_cascade',
      });
      expect(batch.summary.totalBenign).toBe(3);
      expect(batch.summary.totalAttacks).toBe(7);
      expect(batch.summary.allInvariantsOk).toBe(true);
      expect(batch.results.every((r) => r.invariants.ok)).toBe(true);
      expect(screen.getByTestId('random-kpi-attacks').getAttribute('data-blocked')).toBe(
        String(batch.summary.attacksBlocked),
      );
      expect(screen.getByTestId('random-flow-table').querySelectorAll('tbody tr')).toHaveLength(10);
      const row = screen
        .getByTestId('random-flow-table')
        .querySelector<HTMLButtonElement>('button[data-action="inspect-model-anatomy"]') as HTMLButtonElement;
      expect(row).toBeTruthy();
      seen.length = 0;
      fireEvent.click(row);
      expect(seen).toHaveLength(1);
      expect(seen[0]!.source).toBe('perturbation');
      expect(seen[0]!.perturbedFeatures).toEqual(batch.results[0]!.perturbedFeatures);
      expect(seen[0]!.perturbationLevel).toBe(level);
      expect(seen[0]!.seedHex).toBe(batch.results[0]!.seedHex);
      expect(seen[0]!.cascadeVerdict).toBe(batch.results[0]!.perturbedEval.activeVerdict);
      seeds.push(seedHex);
    }
    expect(new Set(seeds).size).toBe(3);

    // Tier-2 slot change moves threshold line and scores to TinyMLP.
    fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-slot="mlp"]') as HTMLButtonElement);
    expect(screen.getByTestId('random-shift-svg').getAttribute('data-threshold')).toBe(
      String(bundle.thresholds.tau_2_mlp),
    );
    // Live kernel mode populates deferred bucket and stage buckets still sum to 10.
    fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-value="live_kernel"]') as HTMLButtonElement);
    const liveRouting = screen.getByTestId('random-routing-svg');
    expect(liveRouting.querySelector('[data-route="deferred-pkt123"]')).toBeTruthy();
    const liveSeedHex = root.getAttribute('data-batch-seed') ?? '';
    const liveExpected = generatePerturbationBatch(bundle, dataset, {
      level: (root.getAttribute('data-level') as PerturbationLevel) ?? 'mild',
      batchSeed: Number.parseInt(liveSeedHex, 16) >>> 0,
      activeSlot: 'mlp',
      epochSalt: 0,
      executionMode: 'live_kernel',
    });
    expect(liveRouting.querySelector('[data-route="tier-0.5-pass"]')?.getAttribute('data-count')).toBe(
      String(liveExpected.summary.tier05Pass),
    );
    expectStageRoutesSumTo(liveRouting, 10);
    // VI copy shows disclaimers.
    cleanup();
    render(<RandomStressTab lang="vi" bundle={bundle} replayDataset={dataset} />);
    const viText = screen.getByTestId('random-stress-tab').textContent ?? '';
    expect(viText).toContain('không phải live traffic');
    expect(viText).toContain('không khẳng định latency/verifier/Mpps');
    expect(viText).toContain('không thay thế benchmark holdout');
  });

  it('seed hex unlock/apply/invalid hex/lock reset/rerun flows', () => {
    const { container } = render(<RandomStressTab lang="en" bundle={bundle} replayDataset={dataset} />);
    const root = screen.getByTestId('random-stress-tab');
    const input = screen.getByLabelText('Seed hex') as HTMLInputElement;
    expect(input.value).toBe('0x9e3779b9');
    expect(input.readOnly).toBe(true);
    expect(container.querySelector('button[data-lock="true"]')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Apply' })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Unlock seed hex' }));
    expect(input.readOnly).toBe(false);
    expect(container.querySelector('button[data-lock="false"]')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Apply' })).toBeTruthy();

    fireEvent.change(input, { target: { value: '1234abcd' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
    expect(root.getAttribute('data-batch-seed')).toBe('0x1234abcd');
    expect(input.value).toBe('0x1234abcd');
    const applied = generatePerturbationBatch(bundle, dataset, {
      level: 'mild',
      batchSeed: 0x1234abcd,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'offline_cascade',
    });
    expect(screen.getByTestId('random-kpi-attacks').getAttribute('data-blocked')).toBe(
      String(applied.summary.attacksBlocked),
    );
    expect(screen.getByTestId('random-flow-table').querySelectorAll('tbody tr')).toHaveLength(10);

    fireEvent.change(input, { target: { value: '0xZZZZ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
    const alert = screen.getByRole('alert');
    expect(alert.textContent ?? '').toContain('hex digits');
    expect(alert.textContent ?? '').toContain('0x9e3779b9');
    expect(root.getAttribute('data-batch-seed')).toBe('0x1234abcd');
    expect(input.value).toBe('0xZZZZ');

    fireEvent.click(screen.getByRole('button', { name: 'Lock seed hex' }));
    expect(input.readOnly).toBe(true);
    expect(input.value).toBe('0x1234abcd');
    expect(screen.queryByRole('alert')).toBeNull();
    expect(container.querySelector('button[data-lock="true"]')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Apply' })).toBeNull();

    // Locked rerun leaves the committed seed untouched.
    fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-action="rerun-batch"]') as HTMLButtonElement);
    expect(root.getAttribute('data-batch-seed')).toBe('0x1234abcd');
    expect(input.value).toBe('0x1234abcd');

    // Unlocked rerun applies edited hex and resets the selected row.
    const rows = Array.from(screen.getByTestId('random-flow-table').querySelectorAll('tbody tr'));
    fireEvent.click(rows[1] as HTMLElement);
    expect(screen.getByTestId('random-selected-flow').getAttribute('data-selected-id')).toBe(
      rows[1]?.getAttribute('data-flow-id'),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Unlock seed hex' }));
    fireEvent.change(input, { target: { value: 'deadbeef' } });
    fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-action="rerun-batch"]') as HTMLButtonElement);
    expect(root.getAttribute('data-batch-seed')).toBe('0xdeadbeef');
    expect(input.value).toBe('0xdeadbeef');
    expect(screen.queryByRole('alert')).toBeNull();
    const rerunRows = Array.from(screen.getByTestId('random-flow-table').querySelectorAll('tbody tr'));
    expect(rerunRows[0]?.getAttribute('data-selected')).toBe('true');
  });

  it('standalone RandomStressTab fetch failure/Retry honors dataUrl(holdout_replay.json) and recovers', async () => {
    const url = dataUrl('holdout_replay.json');
    const fetchMock = vi.fn(async () => ({
      ok: false,
      status: 404,
      json: async () => {
        throw new Error('no json');
      },
    }));
    vi.stubGlobal('fetch', fetchMock);
    render(<RandomStressTab lang="en" bundle={bundle} />);
    await waitFor(() => expect(screen.getByText('Could not load holdout replay')).toBeTruthy());
    expect(screen.getByTestId('random-stress-tab').textContent ?? '').toContain(
      `Failed to load ${url} (HTTP 404)`,
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(url);
    fetchMock.mockImplementation(async () => ({ ok: true, status: 200, json: async () => dataset }));
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByTestId('random-routing-svg')).toBeTruthy());
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1]?.[0]).toBe(url);
  });
});

describe('W8D Holdout Replay', () => {
  const baseOpts = { activeSlot: 'gbdt' as const, epochSalt: 0, executionMode: 'offline_cascade' as const };

  it('EN: three proof SVGs, exact confusion/family/salt numbers, disclosures and provenance details', () => {
    const expected = runHoldoutBatch(bundle, dataset, baseOpts);
    const sweep = runMtdSaltSweep(bundle, dataset, dataset.salts.map((s) => s.u32), 'offline_cascade');
    const { container } = render(<HoldoutReplayTab lang="en" bundle={bundle} replayDataset={dataset} />);
    const root = screen.getByTestId('holdout-replay-tab');
    expect(root.getAttribute('data-active-slot')).toBe('gbdt');
    expect(root.getAttribute('data-execution-mode')).toBe('offline_cascade');
    expect(root.getAttribute('data-epoch-salt')).toBe('0');
    expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy();
    expect(screen.getByTestId('proof-histogram-svg')).toBeTruthy();
    const famSvg = screen.getByTestId('proof-family-mtd-svg');
    expect(famSvg.querySelectorAll('g[data-family]')).toHaveLength(4);
    expect(famSvg.querySelectorAll('g[data-salt]')).toHaveLength(4);
    // Per-family benign-pass / attack-drop computed through the same engine.
    for (const family of ['benign', 'availability_dos', 'confidentiality_exfil_c2', 'integrity_scan_abuse']) {
      const fam = runHoldoutBatch(bundle, { ...dataset, samples: dataset.samples.filter((s) => s.family === family) }, baseOpts);
      const g = famSvg.querySelector(`g[data-family="${family}"]`);
      const bp = fam.confusion.tn + fam.confusion.fp > 0 ? fam.confusion.tn / (fam.confusion.tn + fam.confusion.fp) : null;
      const ad = fam.confusion.tp + fam.confusion.fn > 0 ? fam.confusion.tp / (fam.confusion.tp + fam.confusion.fn) : null;
      expect(g?.getAttribute('data-benign-pass-rate')).toBe(bp === null ? '' : bp.toFixed(6));
      expect(g?.getAttribute('data-attack-drop-rate')).toBe(ad === null ? '' : ad.toFixed(6));
      const row = container.querySelector(`tr[data-family="${family}"]`);
      expect(row).not.toBeNull();
      const cells = Array.from(row?.querySelectorAll('td') ?? []).map((td) => td.textContent ?? '');
      expect(cells[1]).toBe(fmtInt(fam.total));
      expect(cells[2]).toBe(fmtInt(fam.confusion.tp));
      expect(cells[6]).toBe(fam.confusion.recall === null ? '—' : fam.confusion.recall.toFixed(4));
    }
    // Funnel counts.
    const funnelSvg = screen.getByTestId('proof-funnel-svg');
    for (const bucket of CASCADE_FUNNEL_BUCKETS) {
      const row = funnelSvg.querySelector(`[data-bucket="${bucket}"]`);
      expect(row?.getAttribute('data-count')).toBe(String(expected.funnel.counts[bucket]));
    }
    // Confusion exact.
    const confEl = screen.getByTestId('proof-confusion');
    expect(confEl.getAttribute('data-recall')).toBe(expected.confusion.recall?.toFixed(6));
    expect(confEl.querySelector('[data-cell="TP"]')?.textContent ?? '').toContain(fmtInt(expected.confusion.tp));
    expect(confEl.querySelector('[data-cell="TN"]')?.textContent ?? '').toContain(fmtInt(expected.confusion.tn));
    // Salt sweep exact.
    const sweepEl = screen.getByTestId('proof-salt-sweep');
    expect(sweepEl.getAttribute('data-recall-delta')).toBe(sweep.recallDelta?.toFixed(6));
    expect(sweepEl.getAttribute('data-fpr-delta')).toBe(sweep.fprDelta?.toFixed(6));
    expect(sweepEl.querySelectorAll('tr[data-salt]')).toHaveLength(4);
    // Family-MTD salt strip values.
    for (const e of sweep.perSalt) {
      const g = famSvg.querySelector(`g[data-salt="${e.saltHex}"]`);
      expect(g?.getAttribute('data-recall')).toBe(e.recall === null ? '' : e.recall.toFixed(6));
      expect(g?.getAttribute('data-fpr')).toBe(e.fpr === null ? '' : e.fpr.toFixed(6));
    }
    const text = root.textContent ?? '';
    for (const token of [
      '240 unseen held-out flows',
      'og_modern_cia',
      'heldout_eval',
      'zero cherry-picking',
      '1.4%–4.2%',
      'ΔFPR = 0.000',
      'zero-shot',
      'excluded from public LODO folds',
      'Live pkt1/2/3 verdicts are deferred',
      'window_first',
      '0.610890',
      '0.648641',
      'pkt1/2/3 deferred vs pkt6+',
      '202/240',
      '240=12×20',
      'seed 20261229',
      'Gate-2 0.610890 vs R1 0.648641',
    ]) expect(text).toContain(token);
    expect(root.querySelector('details summary')?.textContent ?? '').toContain('Provenance details');
    expect(root.querySelector('details')?.textContent ?? '').toContain(dataset.abi_sha256);
    expect(root.querySelector('details')?.textContent ?? '').toContain('Overlap sample IDs');
  });

  it('live mode / window / filters / histogram toggle / MLP+salt inspect / VI honesty', () => {
    const liveOpts = { activeSlot: 'gbdt' as const, epochSalt: 0, executionMode: 'live_kernel' as const };
    const expectedLive = runHoldoutBatch(bundle, dataset, liveOpts);
    const { container } = render(
      <HoldoutReplayTab lang="en" bundle={bundle} replayDataset={dataset} />,
    );
    expect(screen.queryByTestId('proof-live-funnel-deferred')).toBeNull();
    fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-value="live_kernel"]') as HTMLButtonElement);
    const note = screen.getByTestId('proof-live-funnel-deferred');
    expect(note.textContent ?? '').toContain('202 deferred');
    expect(note.textContent ?? '').toContain('pkt1/2/3 deferred vs pkt6+');
    expect(
      screen.getByTestId('proof-funnel-svg').querySelector('[data-bucket="entry_unevaluated_pass"]')?.getAttribute('data-count'),
    ).toBe(String(expectedLive.funnel.counts.entry_unevaluated_pass));

    // Filters.
    const table = screen.getByTestId('proof-sample-table');
    for (const filter of ['TP', 'FP', 'TN', 'FN', 'Boundary', 'All']) {
      fireEvent.click(container.querySelector<HTMLButtonElement>(`button[data-filter="${filter}"]`) as HTMLButtonElement);
      const count = table.querySelectorAll('tbody tr').length;
      if (filter !== 'All') {
        const expectedCount =
          filter === 'Boundary'
            ? expectedLive.outcomes.filter((o) => o.isBoundary).length
            : expectedLive.outcomes.filter((o) => o.outcome === filter).length;
        expect(count).toBe(expectedCount);
      } else expect(count).toBe(240);
    }
    // Histogram toggle.
    fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-hist-view="tier05"]') as HTMLButtonElement);
    expect(screen.getByTestId('proof-histogram-svg').querySelectorAll('g[data-model]')).toHaveLength(1);
    fireEvent.click(container.querySelector<HTMLButtonElement>('button[data-hist-view="all"]') as HTMLButtonElement);
    expect(screen.getByTestId('proof-histogram-svg').querySelectorAll('g[data-model]')).toHaveLength(3);

    // Inspect with MLP + 0xdeadbeef.
    cleanup();
    const seen: InspectedSample[] = [];
    const r2 = render(
      <HoldoutReplayTab lang="en" bundle={bundle} replayDataset={dataset} onInspectSample={(s) => seen.push(s)} />,
    );
    fireEvent.click(r2.container.querySelector<HTMLButtonElement>('button[data-slot="mlp"]') as HTMLButtonElement);
    fireEvent.click(r2.container.querySelector<HTMLButtonElement>('button[data-salt="0xdeadbeef"]') as HTMLButtonElement);
    const sample = must(dataset.samples.find((s) => s.pkt_idx === 6), 'pkt6 sample');
    const exp = runHoldoutBatch(bundle, dataset, {
      activeSlot: 'mlp',
      epochSalt: 0xdeadbeef,
      executionMode: 'offline_cascade',
    }).outcomes.find((o) => o.id === sample.id)!;
    fireEvent.click(
      r2.container.querySelector<HTMLButtonElement>(
        `button[data-action="inspect-model-anatomy"][data-sample-id="${sample.id}"]`,
      ) as HTMLButtonElement,
    );
    expect(seen[0]!.activeSlot).toBe('mlp');
    expect(seen[0]!.epochSalt).toBe(0xdeadbeef);
    expect(seen[0]!.features).toEqual(sample.features);
    expect(seen[0]!.scores).toEqual(exp.scores);

    // VI.
    cleanup();
    render(<HoldoutReplayTab lang="vi" bundle={bundle} replayDataset={dataset} />);
    const viText = screen.getByTestId('holdout-replay-tab').textContent ?? '';
    expect(viText).toContain('og_modern_cia');
    expect(viText).toContain('zero-shot');
    expect(viText).toContain('pkt1/2/3 bị hoãn so với pkt6+');
    expect(viText).not.toContain('Live pkt1/2/3 verdicts are deferred');
    expect(viText).toContain('không phải traffic XDP kernel trực tiếp');
    expect(viText).toContain('không tuyên bố latency/verifier/Mpps');
  });

  it('standalone fetch failure/Retry honors dataUrl(holdout_replay.json) and recovers', async () => {
    const url = dataUrl('holdout_replay.json');
    const fetchMock = vi.fn(async () => ({ ok: false, status: 404, json: async () => { throw new Error('no json'); } }));
    vi.stubGlobal('fetch', fetchMock);
    render(<HoldoutReplayTab lang="en" bundle={bundle} />);
    await waitFor(() => expect(screen.getByText('Could not load holdout replay')).toBeTruthy());
    expect(screen.getByTestId('holdout-replay-tab').textContent ?? '').toContain(`Failed to load ${url} (HTTP 404)`);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(url);
    fetchMock.mockImplementation(async () => ({ ok: true, status: 200, json: async () => dataset }));
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy());
  });
});

describe('W8D App shared fetch + inspect flows', () => {
  it('fetches holdout_replay.json exactly once across Random Stress Lab and Holdout Replay; Inspect/Return work', async () => {
    const fetchMock = vi.fn(async () => ({ ok: true, status: 200, json: async () => dataset }));
    vi.stubGlobal('fetch', fetchMock);
    renderApp();
    expect(fetchMock).not.toHaveBeenCalled();
    clickTab('random-lab');
    await waitFor(() => expect(screen.getByTestId('random-routing-svg')).toBeTruthy());
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(dataUrl('holdout_replay.json'));

    clickTab('holdout-replay');
    await waitFor(() => expect(screen.getByTestId('proof-funnel-svg')).toBeTruthy());
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const sample = must(dataset.samples.find((s) => s.pkt_idx === 6), 'pkt6 holdout sample');
    fireEvent.click(
      document.querySelector<HTMLButtonElement>(
        `button[data-action="inspect-model-anatomy"][data-sample-id="${sample.id}"]`,
      ) as HTMLButtonElement,
    );
    tabIsSelected('anatomy');
    expect(sectionByAriaLabel('Inspected sample').textContent ?? '').toContain(`Inspected sample: ${sample.id}`);
    await waitFor(() =>
      expect(definitionValue(sandboxSection(), 'creation salt')).toContain(SALT_ZERO_HEX),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Return to Sample Scenarios' }));
    tabIsSelected('pipeline');
    expect(document.querySelector('section[aria-label="Inspected sample"]')).toBeNull();

    // Random stress inspect -> Anatomy with Perturbed banner, then Return resets.
    clickTab('random-lab');
    await waitFor(() => expect(screen.getByTestId('random-flow-table')).toBeTruthy());
    const inspect = screen
      .getByTestId('random-flow-table')
      .querySelector<HTMLButtonElement>('button[data-action="inspect-model-anatomy"]') as HTMLButtonElement;
    fireEvent.click(inspect);
    tabIsSelected('anatomy');
    const banner = sectionByAriaLabel('Inspected sample').textContent ?? '';
    expect(banner).toContain('Perturbed');
    expect(banner).toContain('Inspected sample:');
    fireEvent.click(screen.getByRole('button', { name: 'Return to Sample Scenarios' }));
    tabIsSelected('pipeline');
    await waitFor(() => {
      const vals = allDefinitionValues(pipelineSection(), 'creation salt (sticky)');
      expect(vals.length).toBeGreaterThan(0);
      for (const v of vals) expect(v.trim()).toBe(SALT_ZERO_HEX);
    });
  });

  it('shared holdout fetch 404 -> Retry recovers across both tabs with one fetch per attempt', async () => {
    const url = dataUrl('holdout_replay.json');
    for (const start of ['random-lab', 'holdout-replay'] as const) {
      cleanup();
      let fail = true;
      const fetchMock = vi.fn(async () =>
        fail
          ? {
              ok: false,
              status: 404,
              json: async () => {
                throw new Error('no json');
              },
            }
          : { ok: true, status: 200, json: async () => dataset },
      );
      vi.stubGlobal('fetch', fetchMock);
      const view = renderApp();
      clickTab(start);
      await waitFor(() => expect(screen.getByText('Could not load holdout replay')).toBeTruthy());
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(fetchMock.mock.calls[0]?.[0]).toBe(url);
      expect(document.querySelector(`[data-testid="panel-${start}"]`)?.textContent ?? '').toContain(
        `Failed to load ${url} (HTTP 404)`,
      );
      fail = false;
      fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
      const successTestId = start === 'random-lab' ? 'random-routing-svg' : 'proof-funnel-svg';
      await waitFor(() => expect(screen.getByTestId(successTestId)).toBeTruthy());
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(fetchMock.mock.calls[1]?.[0]).toBe(url);
      const other = start === 'random-lab' ? 'holdout-replay' : 'random-lab';
      clickTab(other);
      const otherTestId = other === 'random-lab' ? 'random-routing-svg' : 'proof-funnel-svg';
      await waitFor(() => expect(screen.getByTestId(otherTestId)).toBeTruthy());
      expect(fetchMock).toHaveBeenCalledTimes(2);
      view.unmount();
    }
  });

  it('anatomy replay and salt sandbox evaluate the inspected perturbed vector', async () => {
    const expected = generatePerturbationBatch(bundle, dataset, {
      level: 'severe',
      batchSeed: 0x9e3779b9,
      activeSlot: 'gbdt',
      epochSalt: 0,
      executionMode: 'live_kernel',
    });
    const gbdtDiff = (r: (typeof expected.results)[number]): boolean => {
      if (!r.perturbedFeatures.some((v, i) => v !== r.baseSample.features[i])) return false;
      const pert = evalGbdtMtd(bundle, r.perturbedFeatures, 0, r.baseSample.flow_key_hex);
      const base = evalGbdtMtd(bundle, r.baseSample.features, 0, r.baseSample.flow_key_hex);
      return pert.weightedNumerator !== base.weightedNumerator;
    };
    const candidate =
      expected.results.find(
        (r) =>
          gbdtDiff(r) &&
          activeNodesOf(evalTier1(bundle, r.perturbedFeatures)) !==
            activeNodesOf(evalTier1(bundle, r.baseSample.features)),
      ) ?? expected.results.find(gbdtDiff);
    if (!candidate) throw new Error('expected a perturbed flow with a differing GBDT weighted numerator');
    const pertTier1 = evalTier1(bundle, candidate.perturbedFeatures);
    const baseTier1 = evalTier1(bundle, candidate.baseSample.features);
    const pertGbdt = evalGbdtMtd(bundle, candidate.perturbedFeatures, 0, candidate.baseSample.flow_key_hex);
    const baseGbdt = evalGbdtMtd(bundle, candidate.baseSample.features, 0, candidate.baseSample.flow_key_hex);
    expect(pertGbdt.weightedNumerator).not.toBe(baseGbdt.weightedNumerator);

    const view = renderApp();
    clickTab('random-lab');
    await waitFor(() => expect(screen.getByTestId('random-routing-svg')).toBeTruthy());
    fireEvent.click(view.container.querySelector<HTMLButtonElement>('button[data-level="severe"]') as HTMLButtonElement);
    fireEvent.click(
      view.container.querySelector<HTMLButtonElement>('button[data-value="live_kernel"]') as HTMLButtonElement,
    );
    const inspectSelector = `button[data-action="inspect-model-anatomy"][data-sample-id="${candidate.baseSample.id}"]`;
    await waitFor(() => expect(view.container.querySelector(inspectSelector)).toBeTruthy());
    fireEvent.click(view.container.querySelector<HTMLButtonElement>(inspectSelector) as HTMLButtonElement);
    tabIsSelected('anatomy');
    expect(sectionByAriaLabel('Inspected sample').textContent ?? '').toContain('Perturbed');
    expect(screen.getByTestId('decision-tree-svg').getAttribute('data-active-nodes')).toBe(
      activeNodesOf(pertTier1),
    );
    if (activeNodesOf(pertTier1) !== activeNodesOf(baseTier1)) {
      expect(screen.getByTestId('decision-tree-svg').getAttribute('data-active-nodes')).not.toBe(
        activeNodesOf(baseTier1),
      );
    }
    await waitFor(() => {
      expect(definitionValue(sandboxSection(), 'weighted numerator')).toBe(
        fmtInt(pertGbdt.weightedNumerator),
      );
    });
    expect(definitionValue(sandboxSection(), 'weighted score')).toContain(fmtInt(pertGbdt.score));
    expect(definitionValue(sandboxSection(), 'weighted numerator')).not.toBe(
      fmtInt(baseGbdt.weightedNumerator),
    );
  });
});

describe('W6.1/W8C SVG non-regression', () => {
  const tunnel = flowById('dns_tunneling_attack');
  const features = must(tunnel.snapshots[tunnel.snapshots.length - 1]?.features, 'dns tunnel last features');
  it('DecisionTreeSvg active nodes match ogEval Tier-1 trace', () => {
    const tier1 = evalTier1(bundle, features);
    render(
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
    const ordered: number[] = [];
    const seen = new Set<number>();
    tier1.path.forEach((s) => {
      if (!seen.has(s.nodeIdx)) {
        seen.add(s.nodeIdx);
        ordered.push(s.nodeIdx);
      }
    });
    if (tier1.leafIndex >= 0 && !seen.has(tier1.leafIndex)) ordered.push(tier1.leafIndex);
    expect(svg.getAttribute('data-active-nodes')).toBe(ordered.join(','));
  });
  it('Tier2FlowSvg MLP mode renders hidden activations and score/verdict', () => {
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
    const text = svg.textContent ?? '';
    expect(text).toContain('Tier-2 TinyMLP INT8');
    expect(text).toContain('score ' + mlp.score);
    expect(text).toContain(mlp.verdict);
    expect(svg.querySelectorAll('[data-testid^="mlp-activation-strip-"] rect').length).toBeGreaterThan(0);
  });
  it('Tier2FlowSvg GBDT mode renders score/verdict matching evalGbdtMtd', () => {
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
    const text = screen.getByTestId('tier2-flow-svg').textContent ?? '';
    expect(text).toContain('Tier-2 GBDT-MTD');
    expect(text).toContain('score ' + gbdt.score);
    expect(text).toContain(gbdt.verdict);
  });
});
