// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import bundleJson from '../public/data/models_v2_bundle.json';
import receiptsJson from '../public/data/receipts_summary.json';
import sampleFlowsJson from '../public/data/sample_flows.json';

import type {
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlow,
  SampleFlowsBundle,
} from '../src/engine/ogTypes';
import {
  clampInt32,
  evalGbdtMtd,
  evalTier05,
  evalTier1,
  evalTinyMlpInt8,
  mapKernelReferenceCost,
  runCascade,
  runKernelPacket,
  simulateKernelFlow,
} from '../src/engine/ogEval';
import App from '../src/App';
import { MtdSaltSandbox } from '../src/components/MtdSaltSandbox';
import { ReceiptsDashboard } from '../src/components/ReceiptsDashboard';

const bundle = bundleJson as unknown as ModelsV2Bundle;
const receipts = receiptsJson as unknown as ReceiptsSummary;
const sampleFlows = sampleFlowsJson as unknown as SampleFlowsBundle;

const SALT_ZERO = 0;
const SALT_ROTATED = 0x3c6ef372;

function flowById(id: string): SampleFlow {
  const flow = sampleFlows.flows.find((f) => f.id === id);
  if (!flow) throw new Error(`missing flow ${id}`);
  return flow;
}

function sectionByAriaLabel(label: string): HTMLElement {
  const section = document.querySelector<HTMLElement>(`section[aria-label="${label}"]`);
  if (!section) throw new Error(`missing section ${label}`);
  return section;
}

function renderApp() {
  return render(<App initialData={{ models: bundle, receipts, sampleFlows }} />);
}

/** App mounts one tab panel at a time; Pipeline and Anatomy never coexist. */
function clickConsoleTab(tabId: 'pipeline' | 'random-lab' | 'holdout-replay' | 'anatomy' | 'receipts'): void {
  fireEvent.click(screen.getByTestId(`tab-${tabId}`));
}

function pipelineSection(): HTMLElement {
  return sectionByAriaLabel('Cascade pipeline');
}

function sandboxSection(): HTMLElement {
  return sectionByAriaLabel('MTD epoch-salt sandbox');
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

afterEach(() => {
  cleanup();
  document.documentElement.lang = 'en';
});

describe('W6 engine: kernel-faithful packet/flow replay + guards', () => {
  it('clampInt32 saturates to the exact int32 range and normalizes non-finite input', () => {
    expect(clampInt32(0)).toBe(0);
    expect(clampInt32(12.9)).toBe(12);
    expect(clampInt32(-12.9)).toBe(-12);
    expect(clampInt32(2147483647)).toBe(2147483647);
    expect(clampInt32(2147483648)).toBe(2147483647);
    expect(clampInt32(3000000000)).toBe(2147483647);
    expect(clampInt32(-2147483648)).toBe(-2147483648);
    expect(clampInt32(-2147483649)).toBe(-2147483648);
    expect(clampInt32(Number.NaN)).toBe(0);
    expect(clampInt32(Number.POSITIVE_INFINITY)).toBe(0);
  });

  it('every shipped snapshot/salt/slot matches oracle.kernel_live_by_salt via stateful replay', () => {
    let comparisons = 0;
    for (const flow of sampleFlows.flows) {
      for (const salt of sampleFlows.salts) {
        for (const slot of ['gbdt', 'mlp'] as const) {
          const replay = simulateKernelFlow(bundle, flow.snapshots, {
            creationSalt: salt.u32,
            currentEpochSalt: salt.u32,
            activeSlot: slot,
            flowKey: flow.flow_key_hex,
            receipts,
          });
          flow.snapshots.forEach((snap, idx) => {
            const entry = snap.oracle.kernel_live_by_salt[salt.hex]?.[slot];
            const step = replay.steps[idx];
            expect(entry).toBeDefined();
            expect(step).toBeDefined();
            if (!entry || !step) return;
            comparisons += 1;
            expect(step.verdict).toBe(entry.verdict);
            expect(step.terminalStage).toBe(entry.terminal_stage);
            expect(step.stagesExecuted).toEqual(entry.stages_executed);
            expect(step.reached).toEqual(entry.reached);
            expect(step.priorFlowVerdict).toBe(entry.flow_verdict_before);
            expect(step.nextFlowVerdict).toBe(entry.flow_verdict_after);
            expect(step.dispatchStage).toBe(entry.dispatch_stage);
            expect(step.isLiveKernelEvalPoint).toBe(entry.is_live_kernel_eval_point);
            expect(step.offlineShortFlowFlush).toBe(entry.offline_short_flow_flush);
            expect(step.flowHashU32).toBe(entry.flow_hash_u32);
            expect(step.stickyPrimaryExpert).toBe(entry.primary_expert);
            expect(step.tier05?.score ?? null).toBe(entry.tier05_score);
            expect(step.tier05?.verdict ?? null).toBe(entry.tier05_verdict);
            expect(step.tier1?.leafClass ?? null).toBe(entry.tier1_leaf_class);
            expect(step.tier1?.verdict ?? null).toBe(entry.tier1_verdict);
            expect(step.tier1?.score ?? null).toBe(entry.tier1_score);
            expect(step.gbdtMtd?.score ?? step.tinyMlp?.score ?? null).toBe(entry.tier2_score);
            expect(step.gbdtMtd?.verdict ?? step.tinyMlp?.verdict ?? null).toBe(entry.tier2_verdict);
          });
        }
      }
    }
    expect(comparisons).toBe(11 * 2 * 2);
  });

  it('H1: live kernel path never executes Tier-2 on pkt 1/2/3; exact gating and cache semantics', () => {
    const dns = flowById('dns_tunneling_attack');
    const replayDns = simulateKernelFlow(bundle, dns.snapshots, {
      creationSalt: SALT_ZERO,
      currentEpochSalt: SALT_ZERO,
      activeSlot: 'gbdt',
      flowKey: dns.flow_key_hex,
      receipts,
    });
    expect(replayDns.steps[0]?.terminalStage).toBe('tier05');
    expect(replayDns.steps[0]?.verdict).toBe('XDP_DROP');
    expect(replayDns.steps[0]?.nextFlowVerdict).toBe('BLOCK');
    expect(replayDns.steps[0]?.stagesExecuted).toEqual(['tier05']);
    expect(replayDns.steps[1]?.terminalStage).toBe('entry_cached_drop');
    expect(replayDns.steps[1]?.verdict).toBe('XDP_DROP');
    expect(replayDns.steps[1]?.stagesExecuted).toEqual([]);
    expect(replayDns.steps[1]?.reached).toEqual({
      tier05: false,
      tier1: false,
      tier2_gbdt: false,
      tier2_mlp: false,
    });

    const keepalive = flowById('benign_http_keepalive');
    const replayKeepalive = simulateKernelFlow(bundle, keepalive.snapshots, {
      creationSalt: SALT_ZERO,
      currentEpochSalt: SALT_ZERO,
      activeSlot: 'gbdt',
      flowKey: keepalive.flow_key_hex,
      receipts,
    });
    expect(replayKeepalive.steps[0]?.pktIdx).toBe(3);
    expect(replayKeepalive.steps[0]?.terminalStage).toBe('tier05');
    expect(replayKeepalive.steps[0]?.reached.tier1).toBe(false);
    expect(replayKeepalive.steps[0]?.reached.tier2_gbdt).toBe(false);
    expect(replayKeepalive.steps[0]?.reference.tier1.reached).toBe(false);
    expect(replayKeepalive.steps[0]?.reference.tier1.reason).toBe('packet_gated_to_tier05_only');
    expect(replayKeepalive.steps[1]?.pktIdx).toBe(38);
    expect(replayKeepalive.steps[1]?.stagesExecuted).toEqual(['tier1', 'tier2_gbdt']);
    expect(replayKeepalive.steps[1]?.terminalStage).toBe('tier2_gbdt');
    expect(replayKeepalive.steps[1]?.reference.tier05.reached).toBe(false);
    expect(replayKeepalive.steps[1]?.reference.tier05.reason).toBe('packet_gated_to_tier1_directly');
    expect(replayKeepalive.steps[2]?.terminalStage).toBe('tier2_gbdt');

    const flood = flowById('high_rate_syn_udp_flood');
    const floodStep = replayStep(flood, 0);
    expect(floodStep.terminalStage).toBe('entry_unevaluated_pass');
    expect(floodStep.verdict).toBe('XDP_PASS');
    expect(floodStep.offlineShortFlowFlush).toBe(true);
    expect(floodStep.isLiveKernelEvalPoint).toBe(false);
    expect(floodStep.isPeriodic).toBe(false);
    // Offline full-cascade oracle differs (Tier-0.5 DROP) — provenance split is real.
    expect(flood.snapshots[0]?.oracle.cascade_by_salt['0x00000000']?.gbdt).toEqual({
      verdict: 'XDP_DROP',
      terminal_stage: 'tier05',
    });

    const exfil = flowById('sustained_bulk_exfiltration');
    const exfilReplay = simulateKernelFlow(bundle, exfil.snapshots, {
      creationSalt: SALT_ZERO,
      currentEpochSalt: SALT_ZERO,
      activeSlot: 'gbdt',
      flowKey: exfil.flow_key_hex,
    });
    expect(exfilReplay.steps[0]?.terminalStage).toBe('tier05');
    expect(exfilReplay.steps[1]?.terminalStage).toBe('tier1');
    expect(exfilReplay.steps[1]?.verdict).toBe('XDP_DROP');
    expect(exfilReplay.steps[1]?.stagesExecuted).toEqual(['tier1']);
    expect(exfilReplay.steps[1]?.reference.tier05.reason).toBe('packet_gated_to_tier1_directly');

    // Global invariant across every shipped snapshot/salt/slot.
    for (const flow of sampleFlows.flows) {
      for (const salt of sampleFlows.salts) {
        for (const slot of ['gbdt', 'mlp'] as const) {
          const replay = simulateKernelFlow(bundle, flow.snapshots, {
            creationSalt: salt.u32,
            currentEpochSalt: salt.u32,
            activeSlot: slot,
            flowKey: flow.flow_key_hex,
          });
          for (const step of replay.steps) {
            if (step.pktIdx === 1 || step.pktIdx === 2 || step.pktIdx === 3) {
              expect(step.reached.tier2_gbdt).toBe(false);
              expect(step.reached.tier2_mlp).toBe(false);
              expect(step.terminalStage).not.toBe('tier2_gbdt');
              expect(step.terminalStage).not.toBe('tier2_mlp');
            }
          }
        }
      }
    }
  });

  it('H2: flow-sticky expert survives salt rotation for existing flows while new flows re-hash', () => {
    const dns = flowById('dns_tunneling_attack');
    const snap = dns.snapshots[dns.snapshots.length - 1]!;
    const atZero = evalGbdtMtd(bundle, snap.features, SALT_ZERO, dns.flow_key_hex);
    const newFlowAtRotated = evalGbdtMtd(bundle, snap.features, SALT_ROTATED, dns.flow_key_hex);
    expect(newFlowAtRotated.primaryExpert).not.toBe(atZero.primaryExpert);

    const sticky = evalGbdtMtd(
      bundle,
      snap.features,
      SALT_ROTATED,
      dns.flow_key_hex,
      atZero.primaryExpert,
    );
    expect(sticky.primaryExpert).toBe(atZero.primaryExpert);
    expect(sticky.weightedNumerator).toBe(atZero.weightedNumerator);
    expect(sticky.score).toBe(atZero.score);
    expect(sticky.expertOrder).toEqual(atZero.expertOrder);

    const packet = runKernelPacket(bundle, snap.features, {
      pktIdx: 38,
      creationSalt: SALT_ZERO,
      currentEpochSalt: SALT_ROTATED,
      stickyPrimaryExpert: atZero.primaryExpert,
      activeSlot: 'gbdt',
      flowKey: dns.flow_key_hex,
      receipts,
    });
    expect(packet.stickyPrimaryExpert).toBe(atZero.primaryExpert);
    expect(packet.gbdtMtd?.primaryExpert).toBe(atZero.primaryExpert);
    expect(packet.gbdtMtd?.epochSalt).toBe(SALT_ZERO);
    expect(packet.gbdtMtd?.score).toBe(atZero.score);

    expect(() =>
      evalGbdtMtd(bundle, snap.features, SALT_ROTATED, dns.flow_key_hex, 3),
    ).toThrow(/stickyPrimaryExpert/);
  });

  it('cost mapping includes entry_cached_drop and entry_cached_pass(amortized)', () => {
    const drop = mapKernelReferenceCost(receipts, 'entry_cached_drop', 'gbdt');
    expect(drop?.path).toBe('entry_cached_drop');
    expect(drop?.verifier_program).toBe('xdp_og_v2_entry');
    expect(drop?.median_ns_per_pkt).toBe(45.0);
    const pass = mapKernelReferenceCost(receipts, 'entry_cached_pass', 'gbdt');
    expect(pass?.path).toBe('entry_cached_pass(amortized)');
    expect(pass?.verifier_program).toBe('xdp_og_v2_entry');
    expect(pass?.median_ns_per_pkt).toBe(53.5);
  });

  it('validates thresholds, expert-index uniqueness, leaf-class bounds, and never fabricates 0x00000000', () => {
    const features = flowById('dns_tunneling_attack').snapshots[0]!.features;
    const noTau = clone(bundle);
    delete (noTau.thresholds as unknown as Record<string, unknown>).tau_05;
    expect(() => evalTier05(noTau, features)).toThrow(/tau_05 must be a finite number/);

    const nanTau = clone(bundle);
    nanTau.thresholds.tau_2_gbdt = Number.NaN;
    expect(() =>
      evalGbdtMtd(nanTau, features, 0, flowById('dns_tunneling_attack').flow_key_hex),
    ).toThrow(/tau_2_gbdt must be a finite number/);

    const dupExperts = clone(bundle);
    dupExperts.gbdt_mtd.experts[1]!.expert_index = dupExperts.gbdt_mtd.experts[0]!.expert_index;
    expect(() =>
      evalGbdtMtd(dupExperts, features, 0, flowById('dns_tunneling_attack').flow_key_hex),
    ).toThrow(/duplicate expert_index/);

    // Deterministic vector landing on a leaf index >= 3; shortening the
    // leaf-class table below that index must fail safe to ESCALATE.
    let outsideVector: (typeof sampleFlows.flows)[number]['snapshots'][number] | null = null;
    let leafIndex = -1;
    for (const flow of sampleFlows.flows) {
      for (const snap of flow.snapshots) {
        const leaf = evalTier1(bundle, snap.features).leafIndex;
        if (leaf >= 3) {
          outsideVector = snap;
          leafIndex = leaf;
          break;
        }
      }
      if (outsideVector) break;
    }
    expect(outsideVector).not.toBeNull();
    expect(leafIndex).toBeGreaterThanOrEqual(3);
    const shortLeafClass = clone(bundle);
    shortLeafClass.tier1.leaf_class = shortLeafClass.tier1.leaf_class.slice(0, leafIndex);
    const evalOutside = evalTier1(shortLeafClass, outsideVector!.features);
    expect(evalOutside.leafIndex).toBe(leafIndex);
    expect(evalOutside.leafClass).toBe(0);
    expect(evalOutside.verdict).toBe('ESCALATE');

    const noFlow = runCascade(bundle, features, { activeSlot: 'gbdt' });
    expect(noFlow.flowHashU32).toBeNull();
    expect(noFlow.hasFlowKey).toBe(false);

    // Escalating to GBDT-MTD without a flow key/hash must throw rather than
    // fabricating hash 0x00000000 / primary expert 0. MLP needs no hash;
    // an explicit flowHash: 0 is still a legitimate caller-supplied hash.
    const escalatingFeatures = flowById('benign_http_keepalive').snapshots[1]!.features;
    expect(() =>
      runCascade(bundle, escalatingFeatures, { activeSlot: 'gbdt' }),
    ).toThrow(/requires flowKey or flowHash/);
    const mlpNoKey = runCascade(bundle, escalatingFeatures, { activeSlot: 'mlp' });
    expect(mlpNoKey.terminalStage).toBe('tier2_mlp');
    const explicitZero = runCascade(bundle, escalatingFeatures, {
      activeSlot: 'gbdt',
      flowHash: 0,
    });
    expect(explicitZero.hasFlowKey).toBe(true);
    expect(explicitZero.flowHashU32).toBe(0);
    expect(explicitZero.terminalStage).toBe('tier2_gbdt');
    expect(explicitZero.gbdtMtd?.flowHashU32).toBe(0);

    // Malformed MLP shapes throw; non-finite tree node fields fail safe.
    const badShift = clone(bundle);
    badShift.tiny_mlp_int8.layers[0]!.shift = 32;
    expect(() => evalTinyMlpInt8(badShift, features)).toThrow(/shift/);
    const badNIn = clone(bundle);
    badNIn.tiny_mlp_int8.n_in = 29;
    expect(() => evalTinyMlpInt8(badNIn, features)).toThrow(/n_in/);
    const badWeights = clone(bundle);
    badWeights.tiny_mlp_int8.layers[0]!.weights[0] = [1, 2];
    expect(() => evalTinyMlpInt8(badWeights, features)).toThrow(/weights\[0\]/);
    const badNode = clone(bundle);
    const badTree = badNode.tier1.trees[0]!;
    const badRoot = badTree.nodes[badTree.root]!;
    badRoot.threshold = Number.NaN;
    const failSafeTree = evalTier1(badNode, features);
    expect(failSafeTree.leafIndex).toBe(-1);
    expect(failSafeTree.leafScore).toBe(0);
    expect(failSafeTree.leafClass).toBe(0);
    expect(failSafeTree.verdict).toBe('ESCALATE');

    const mtd = runKernelPacket(bundle, features, {
      pktIdx: 2,
      creationSalt: 0,
      currentEpochSalt: 0,
      activeSlot: 'gbdt',
      receipts,
    });
    // No flow key/hash: no fabricated flow hash primary expert (pkt 2 is unevaluated).
    expect(mtd.flowHashU32).toBeNull();
    expect(mtd.stickyPrimaryExpert).toBeNull();
    expect(mtd.terminalStage).toBe('entry_unevaluated_pass');
    expect(mtd.offlineShortFlowFlush).toBe(false);
    expect(() => runKernelPacket(bundle, features, {
      pktIdx: 38,
      creationSalt: 0,
      currentEpochSalt: 0,
      activeSlot: 'gbdt',
    })).toThrow(/requires flowKey or flowHash/);
  });
});

function replayStep(flow: SampleFlow, idx: number) {
  const replay = simulateKernelFlow(bundle, flow.snapshots, {
    creationSalt: SALT_ZERO,
    currentEpochSalt: SALT_ZERO,
    activeSlot: 'gbdt',
    flowKey: flow.flow_key_hex,
    receipts,
  });
  return replay.steps[idx]!;
}

describe('W6 DOM: live kernel path, MTD, costs, parity, validation & Gate-2 honesty', () => {
  it('H1: defaults to Live Kernel Path; DNS snap 1 is entry_cached_drop; pkt 2 unevaluated PASS is explicit', async () => {
    renderApp();
    const pipeline = sectionByAriaLabel('Cascade pipeline');
    await waitFor(() => {
      expect(pipeline.getAttribute('data-eval-mode')).toBe('kernel_live');
      expect(pipeline.textContent ?? '').toContain('XDP_DROP');
      expect(pipeline.textContent ?? '').toContain('tier05');
    });

    // Switch to DNS snap 2 (pkt 2): cached BLOCK drop, not a Tier-2 score.
    fireEvent.click(within(pipeline).getByRole('button', { name: /Snapshot 2 \/ 2/ }));
    await waitFor(() => {
      expect(pipeline.textContent ?? '').toContain('entry_cached_drop');
      expect(pipeline.textContent ?? '').toContain(
        'XDP_DROP (entry_cached_drop — flow already BLOCK-cached before pkt 2)',
      );
      expect(pipeline.textContent ?? '').toContain('kernel dispatch');
    });

    // Offline full-cascade mode is clearly badged and evaluates all tiers ungated.
    fireEvent.click(
      within(pipeline).getByRole('button', { name: 'Offline Full-Cascade Oracle (og_eval_v2)' }),
    );
    await waitFor(() => {
      expect(pipeline.getAttribute('data-eval-mode')).toBe('offline_full_cascade');
      expect(pipeline.textContent ?? '').toContain('tier2_gbdt');
      expect(pipeline.textContent ?? '').toContain('(offline)');
    });

    // High-rate flood: pkt 2 is unevaluated in live kernel mode.
    fireEvent.click(
      within(pipeline).getByRole('button', { name: 'Live Kernel Path (og_xdp_v2.bpf.c)' }),
    );
    fireEvent.click(within(pipeline).getByRole('button', { name: /High-Rate SYN\/UDP Flood/ }));
    await waitFor(() => {
      expect(pipeline.textContent ?? '').toContain(
        'XDP_PASS (Unevaluated at pkt 2 — offline short-flow flush)',
      );
      expect(pipeline.textContent ?? '').not.toContain('XDP_DROP');
    });
  });

  it('M1: Tier-1 ESCALATE never shows 26.0 ns; TC egress is a reply path and never "not reached"; f28 is XDP ingress', async () => {
    renderApp();
    expect(screen.getByText(/Cascade pipeline/)).toBeTruthy();
    const pipeline = sectionByAriaLabel('Cascade pipeline');

    fireEvent.click(within(pipeline).getByRole('button', { name: /Benign HTTP Keep-Alive/ }));
    fireEvent.click(within(pipeline).getByRole('button', { name: /Snapshot 2 \/ 3/ }));

    await waitFor(() => {
      expect(pipeline.textContent ?? '').toContain('tier2_gbdt');
      expect(pipeline.textContent ?? '').toContain('Escalated to Tier-2 (combined path below)');
    });
    expect(pipeline.textContent ?? '').not.toContain('26.0 ns');
    // ESCALATE row uses its own combined-path label, never tier1_clear_benign.
    expect(pipeline.textContent ?? '').toContain('tier1_escalate (combined Tier-2 path)');
    expect(pipeline.textContent ?? '').not.toContain('tier1_clear_benign');
    expect(pipeline.textContent ?? '').toContain('f28 flow_cum_client_bytes — XDP ingress client lifetime bytes');
    expect(pipeline.textContent ?? '').toContain('TC_ACT_SHOT');
    expect(pipeline.textContent ?? '').not.toContain('egress companion updates lifetime counters f28 / f29');

    const tcHeading = within(pipeline).getByRole('heading', { name: /Reply path \(TC egress\)/ });
    const tcBox = tcHeading.parentElement;
    expect(tcBox).not.toBeNull();
    expect(tcBox?.className ?? '').not.toContain('opacity-45');
    expect(tcBox?.textContent ?? '').not.toContain('not reached');
    expect(tcBox?.textContent ?? '').toContain('Reply path active');

    const tcRow = within(pipeline).getByText('tc_egress').closest('tr');
    expect(tcRow?.textContent ?? '').toContain('Reply path');
    expect(tcRow?.textContent ?? '').not.toContain('Reference only');

    // Tier-1 CLEAR_ATTACK terminal also never shows the clear-benign median.
    fireEvent.click(within(pipeline).getByRole('button', { name: /Sustained Bulk Exfiltration/ }));
    fireEvent.click(within(pipeline).getByRole('button', { name: /Snapshot 2 \/ 2/ }));
    await waitFor(() => {
      expect(pipeline.textContent ?? '').toContain('CLEAR_ATTACK');
      expect(pipeline.textContent ?? '').toContain('Not separately benchmarked');
    });
    expect(pipeline.textContent ?? '').not.toContain('26.0 ns');
  });

  it('H2/L1/M2/L4: sandbox shows sticky existing flow + rotated new flow with signed contribution deltas; keepalive pkt 3 not Tier-2; hexError translates; reloads reject partial/NaN', () => {
    const dns = flowById('dns_tunneling_attack');
    const last = dns.snapshots[dns.snapshots.length - 1]!;
    const baseProps = {
      bundle,
      receipts,
      sampleFlows,
      selectedFlowId: dns.id,
      snapshotIndex: dns.snapshots.length - 1,
      features: last.features,
      epochSalt: SALT_ROTATED,
      creationSalt: SALT_ZERO,
      activeSlot: 'gbdt' as const,
      onEpochSaltChange: () => undefined,
    };
    const { container, rerender } = render(<MtdSaltSandbox lang="en" {...baseProps} />);

    const text = container.textContent ?? '';
    expect(text).toContain('Existing flow — Flow-Sticky');
    expect(text).toContain('expert_id FIXED at creation');
    expect(text).toContain('New flow after salt rotation');
    expect(text).toContain('pinned expert_id');

    const beforeEval = evalGbdtMtd(bundle, last.features, SALT_ZERO, dns.flow_key_hex);
    const afterEval = evalGbdtMtd(bundle, last.features, SALT_ROTATED, dns.flow_key_hex);
    expect(afterEval.primaryExpert).not.toBe(beforeEval.primaryExpert);
    const weightOf = (r: typeof beforeEval, e: number) => r.expertWeights[r.expertOrder.indexOf(e)] ?? 0;
    const deltas = [0, 1, 2].map(
      (e) =>
        weightOf(afterEval, e) * (afterEval.expertScores[e] ?? 0) -
        weightOf(beforeEval, e) * (beforeEval.expertScores[e] ?? 0),
    );
    const nonzero = deltas.find((d) => d !== 0);
    expect(nonzero).toBeDefined();
    const signed = (n: number) => (n > 0 ? `+${n.toLocaleString('en-US')}` : n.toLocaleString('en-US'));
    expect(text).toContain(`Δ contribution ${signed(nonzero ?? 0)}`);
    expect(text).toContain('Signed weighted contributions');

    // Keep-alive survival: pkt 3 is Tier-0.5 only; pkt 38 / 70 are the only Tier-2 rows.
    const heading = screen.getByText(/Benign HTTP keep-alive check/);
    const panel = heading.parentElement;
    const rows = panel ? Array.from(panel.querySelectorAll('ul > li')) : [];
    expect(rows.length).toBe(3);
    expect(rows[0]?.textContent ?? '').toContain('Tier-0.5 only (Tier-2 not reached in live kernel)');
    expect(rows[0]?.textContent ?? '').not.toContain('PASS — stays benign');
    expect(rows[1]?.textContent ?? '').toContain('PASS — stays benign');
    expect(rows[2]?.textContent ?? '').toContain('PASS — stays benign');

    // Typed hexError re-translates on locale change (state preserved across rerender).
    const customInput = screen.getByLabelText(/Custom salt \(hex\)/) as HTMLInputElement;
    fireEvent.change(customInput, { target: { value: '0xZZ' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply salt/ }));
    expect(screen.getByText(/Enter 1–8 hex digits/)).toBeTruthy();
    rerender(<MtdSaltSandbox lang="vi" {...baseProps} />);
    expect(screen.getByText(/Nhập 1–8 chữ số hex/)).toBeTruthy();
    expect(screen.queryByText(/Enter 1–8 hex digits/)).toBeNull();

    // Partial / NaN reload values fail closed to the waiting placeholder (no fabricated sum).
    const badReceipts = clone(receipts);
    const live = badReceipts.live_redteam as Record<string, Record<string, unknown>>;
    live.r6!.reloads = Number.NaN;
    cleanup();
    const partial = render(<MtdSaltSandbox lang="en" {...baseProps} receipts={badReceipts} />);
    expect(partial.container.textContent ?? '').toContain('waiting for complete r5 + r6 reload values');
  });

  it('W6.1/M1: App multi-rotation flow-sticky state remains pinned while new flow rotates; DNS offline stays pinned', async () => {
    renderApp();

    const cardByHeading = (root: HTMLElement, pattern: RegExp): HTMLElement => {
      const heading = within(root).getByRole('heading', { name: pattern });
      const card = heading.closest('div.rounded-lg');
      if (!card) throw new Error(`missing card for ${pattern}`);
      return card as HTMLElement;
    };
    const existingCard = () => cardByHeading(sandboxSection(), /Existing flow — Flow-Sticky/);
    const newFlowCard = () => cardByHeading(sandboxSection(), /New flow after salt rotation/);
    const keepalivePanel = () => {
      const heading = within(sandboxSection()).getByRole('heading', { name: /Benign HTTP keep-alive check/ });
      if (!heading.parentElement) throw new Error('missing keepalive panel');
      return heading.parentElement;
    };
    const creationFooter = () => {
      const el = sandboxSection().querySelector<HTMLElement>('[data-contribution-before="creation"]');
      if (!el) throw new Error('missing creation contribution footer');
      return el;
    };
    const liveSlot2 = () => {
      const heading = within(pipelineSection()).getByRole('heading', { name: /Slot 2 — GBDT-MTD/ });
      if (!heading.parentElement) throw new Error('missing slot 2 card');
      return heading.parentElement;
    };
    const customSaltInputNow = () =>
      screen.getByLabelText(/Custom salt \(hex\)/) as HTMLInputElement;

    await waitFor(() => {
      expect(within(pipelineSection()).getByRole('button', { name: /Benign HTTP Keep-Alive/ })).toBeTruthy();
    });
    fireEvent.click(within(pipelineSection()).getByRole('button', { name: /Benign HTTP Keep-Alive/ }));
    await waitFor(() => {
      expect(pipelineSection().textContent ?? '').toContain('benign_http_keepalive');
    });
    fireEvent.click(within(pipelineSection()).getByRole('button', { name: /Snapshot 2 \/ 3/ }));

    const assertPinned = async (
      expectedSaltHex: string,
      expectedNewPrimary: number,
      expectedNewHash: string,
    ) => {
      clickConsoleTab('anatomy');
      await waitFor(() => {
        const ex = existingCard().textContent ?? '';
        expect(ex).toContain('creation salt (pinned)');
        expect(ex).toContain('0x00000000');
        expect(ex).toContain('E0 · 0xe131a1f0');
        expect(ex).toContain('-536,609');
        expect(ex).toContain('-10,733');

        const footer = creationFooter().textContent ?? '';
        expect(footer).toContain('before (creation salt) (0x00000000)');
        expect(footer).not.toContain('0x3c6ef372');
        expect(footer).not.toContain('0xdeadbeef');
        expect(footer).not.toContain('0xffffffff');

        const nf = newFlowCard().textContent ?? '';
        expect(nf).toContain(`after E${expectedNewPrimary}`);
        expect(nf).toContain(expectedNewHash);
        expect(nf).toContain(expectedSaltHex);
        expect(sandboxSection().textContent ?? '').toMatch(/0reloads/);

        const rows = Array.from(keepalivePanel().querySelectorAll('ul > li'));
        expect(rows.length).toBe(3);
        expect(rows[0]?.textContent ?? '').toContain('Tier-0.5 -7,621 (PASS_TO_NEXT)');
        expect(rows[0]?.textContent ?? '').toContain(
          'Tier-0.5 only (Tier-2 not reached in live kernel)',
        );
        expect(rows[0]?.textContent ?? '').not.toContain('PASS — stays benign');
        expect(rows[1]?.textContent ?? '').toContain('-10,733');
        expect(rows[1]?.textContent ?? '').toContain('E0');
        expect(rows[1]?.textContent ?? '').toContain('creation salt 0x00000000');
        expect(rows[1]?.textContent ?? '').toContain('PASS — stays benign');
        expect(rows[1]?.textContent ?? '').not.toContain('→');
        expect(rows[1]?.textContent ?? '').not.toContain('-12,411');
        expect(rows[2]?.textContent ?? '').toContain('-13,251');
        expect(rows[2]?.textContent ?? '').toContain('E0');
        expect(rows[2]?.textContent ?? '').toContain('creation salt 0x00000000');
        expect(rows[2]?.textContent ?? '').toContain('PASS — stays benign');
        expect(rows[2]?.textContent ?? '').not.toContain('→');
        expect(rows[2]?.textContent ?? '').not.toContain('-13,651');
      });

      clickConsoleTab('pipeline');
      await waitFor(() => {
        const slot = liveSlot2().textContent ?? '';
        expect(slot).toContain('E0 · 0xe131a1f0');
        expect(slot).toContain('-10,733');
      });
      fireEvent.click(within(pipelineSection()).getByRole('button', { name: /Snapshot 3 \/ 3/ }));
      await waitFor(() => {
        const slot = liveSlot2().textContent ?? '';
        expect(slot).toContain('E0 · 0xe131a1f0');
        expect(slot).toContain('-13,251');
        expect(slot).not.toContain('-13,651');
        expect(slot).not.toContain('-13,398');
      });
      fireEvent.click(within(pipelineSection()).getByRole('button', { name: /Snapshot 2 \/ 3/ }));
      await waitFor(() => {
        expect(liveSlot2().textContent ?? '').toContain('-10,733');
      });
      clickConsoleTab('anatomy');
    };

    await assertPinned('0x00000000', 0, '0xe131a1f0');

    const rotateButton = within(sandboxSection()).getByRole('button', { name: /Rotate Epoch Salt/ });
    fireEvent.click(rotateButton);
    await waitFor(() => {
      expect((screen.getByLabelText(/Custom salt \(hex\)/) as HTMLInputElement).value).toBe(
        '0x3c6ef372',
      );
    });
    await assertPinned('0x3c6ef372', 2, '0x073f039a');

    fireEvent.change(customSaltInputNow(), { target: { value: '0xdeadbeef' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply salt/ }));
    await waitFor(() => expect(customSaltInputNow().value).toBe('0xdeadbeef'));
    await assertPinned('0xdeadbeef', 1, '0x64116a66');

    fireEvent.change(customSaltInputNow(), { target: { value: '0xffffffff' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply salt/ }));
    await waitFor(() => expect(customSaltInputNow().value).toBe('0xffffffff'));
    await assertPinned('0xffffffff', 2, '0xc213e192');

    clickConsoleTab('pipeline');
    fireEvent.click(within(pipelineSection()).getByRole('button', { name: /DNS Tunneling Attack/ }));
    await waitFor(() => {
      expect(pipelineSection().textContent ?? '').toContain('dns_tunneling_attack');
    });
    fireEvent.click(within(pipelineSection()).getByRole('button', { name: /Snapshot 2 \/ 2/ }));
    fireEvent.click(
      within(pipelineSection()).getByRole('button', { name: 'Offline Full-Cascade Oracle (og_eval_v2)' }),
    );
    await waitFor(() => {
      expect(pipelineSection().getAttribute('data-eval-mode')).toBe('offline_full_cascade');
    });
    clickConsoleTab('anatomy');
    await waitFor(() => {
      const ex = existingCard().textContent ?? '';
      expect(ex).toContain('0x00000000');
      expect(ex).toContain('E0 · 0x130fc818');
      expect(ex).toContain('90,276');
      expect(ex).toContain('1,805');

      const nf = newFlowCard().textContent ?? '';
      expect(nf).toContain('0xffffffff');
      expect(nf).toContain('after E2');
      expect(nf).toContain('0xbc9174d5');
      expect(nf).toContain('77,923');
      expect(nf).toContain('1,558');
      expect(creationFooter().textContent ?? '').toContain('0x00000000');
    });
  });

  it('M2/L4: EngineArena & TreeInspector mark unreached live stages with the offline-reference badge, never bare verdicts; TreeInspector layer-2 is Output layer; parity verifies score/leaf/verdict/primary', async () => {
    renderApp();
    const arenaSectionNow = () => sectionByAriaLabel('Engine arena — GBDT-MTD vs TinyMLP INT8');
    await waitFor(() => {
      const cards = Array.from(arenaSectionNow().querySelectorAll<HTMLButtonElement>('button[data-offline-reference="true"]'));
      expect(cards.length).toBe(2);
      for (const card of cards) {
        expect(card.textContent ?? '').toContain('Offline Reference — Not Reached on This Packet');
        expect(card.textContent ?? '').not.toMatch(/\b(PASS|DROP)\b/);
      }
    });

    clickConsoleTab('anatomy');
    const inspector = sectionByAriaLabel('Tree inspector');
    await waitFor(() => {
      expect(
        within(inspector).getAllByText('Offline Reference — Not Reached on This Packet').length,
      ).toBeGreaterThanOrEqual(3);
    });
    // Parity strip verifies score + leaf class + verdict + primary expert against offline C oracle.
    for (const layer of ['tier05', 'tier1', 'gbdt_mtd', 'tiny_mlp']) {
      const cell = inspector.querySelector(`[data-layer="${layer}"]`);
      expect(cell?.getAttribute('data-parity-match')).toBe('true');
    }
    expect(
      inspector.querySelector('[data-layer="tier1"] [data-parity-field="leaf_class"]')?.getAttribute('data-parity-field-match'),
    ).toBe('true');
    expect(
      inspector.querySelector('[data-layer="gbdt_mtd"] [data-parity-field="primary_expert"]')?.getAttribute('data-parity-field-match'),
    ).toBe('true');
    expect(inspector.textContent ?? '').toContain('Offline C-oracle comparison');

    // Switch to offline full cascade: all models reached, no offline-reference badges.
    clickConsoleTab('pipeline');
    fireEvent.click(
      within(pipelineSection()).getByRole('button', { name: 'Offline Full-Cascade Oracle (og_eval_v2)' }),
    );
    await waitFor(() => {
      expect(within(arenaSectionNow()).queryByText('Offline Reference — Not Reached on This Packet')).toBeNull();
    });
    clickConsoleTab('anatomy');
    await waitFor(() => {
      expect(
        within(sectionByAriaLabel('Tree inspector')).queryByText('Offline Reference — Not Reached on This Packet'),
      ).toBeNull();
    });

    // TinyMLP layer 2 label is "Output layer (dim 1)" (EN) / "Lớp output (dim 1)" (VI).
    const inspectorNow = sectionByAriaLabel('Tree inspector');
    fireEvent.click(within(inspectorNow).getByRole('button', { name: 'TinyMLP' }));
    fireEvent.change(within(inspectorNow).getByLabelText('Tree / layer'), { target: { value: '3' } });
    await waitFor(() => {
      expect(inspectorNow.textContent ?? '').toContain('Output layer (dim 1)');
      expect(inspectorNow.textContent ?? '').not.toContain('Hidden layer 2');
    });
    fireEvent.click(screen.getByText('VI'));
    await waitFor(() => {
      expect(inspectorNow.textContent ?? '').toContain('Lớp output (dim 1)');
      expect(inspectorNow.textContent ?? '').not.toContain('Hidden layer 2');
    });
  });

  it('M4: number fields commit on Enter/blur only, invalid text shows localized feedback, and Show-all has no duplicate rows', async () => {
    renderApp();
    fireEvent.click(await screen.findByRole('button', { name: /Expand feature controls/ }));
    const f23 = (await screen.findByLabelText('dns f23 value')) as HTMLInputElement;
    const original = Number(f23.value);
    fireEvent.change(f23, { target: { value: String(original + 1) } });
    expect(f23.value).toBe(String(original + 1));
    expect(screen.getByText('0 modified')).toBeTruthy();
    expect(screen.queryByText('1 modified')).toBeNull();

    fireEvent.blur(f23);
    await waitFor(() => {
      expect(screen.getByText('1 modified')).toBeTruthy();
      expect(screen.getByText('1 override')).toBeTruthy();
    });

    // Invalid text is rejected with visible localized feedback (no silent discard).
    const f24 = screen.getByLabelText('dns f24 value') as HTMLInputElement;
    const f24Original = f24.value;
    fireEvent.change(f24, { target: { value: '12.7' } });
    fireEvent.keyDown(f24, { key: 'Enter' });
    await waitFor(() => {
      expect(screen.getByRole('alert').textContent ?? '').toContain(
        'Enter a whole number (int32).',
      );
      expect(f24.getAttribute('aria-invalid')).toBe('true');
    });
    fireEvent.blur(f24);
    expect(f24.value).toBe('12.7');
    expect(screen.getByText('1 modified')).toBeTruthy();
    expect(f24Original).toBeDefined();

    // VI feedback.
    fireEvent.click(screen.getByText('VI'));
    await waitFor(() => {
      expect(screen.getByRole('alert').textContent ?? '').toContain(
        'Nhập một số nguyên (int32).',
      );
    });
    fireEvent.click(screen.getByText('EN'));

    // Show all 30: exactly one numeric input per feature, no duplicate drafts.
    fireEvent.click(screen.getByRole('button', { name: /Show all 30 features/ }));
    await waitFor(() => {
      const numberInputs = document.querySelectorAll('input[type="number"]');
      expect(numberInputs.length).toBe(30);
      const allPanel = document.querySelectorAll('#feature-all-panel input[type="number"]');
      expect(allPanel.length).toBe(30);
      expect(document.querySelectorAll('#feature-all-panel input[type="range"]').length).toBe(30);
      // Shortcut groups are unmounted while the all-30 panel is open.
      expect(document.getElementById('dns-num-23')).toBeNull();
    });
    fireEvent.click(screen.getByRole('button', { name: /Hide all features/ }));
    await waitFor(() => {
      expect(document.getElementById('dns-num-23')).not.toBeNull();
    });
  });

  it('M3: Receipts Dashboard renders Gate-2 0.610890 FAIL (gap 0.03911) and R1 rescore 0.648641 separately in EN and VI', () => {
    for (const lang of ['en', 'vi'] as const) {
      const { container, unmount } = render(
        <ReceiptsDashboard lang={lang} receipts={receipts} bundle={bundle} />,
      );
      fireEvent.click(screen.getByRole('tab', { name: /Scope|Phạm vi/ }));
      const text = container.textContent ?? '';
      expect(text).toContain('0.610890');
      expect(text).toContain('0.65');
      expect(text).toContain('FAIL');
      expect(text).toContain('0.03911');
      expect(text).toContain('0.648641');
      expect(text).toContain('docs/receipts/v2/phase4a2/phase2-full-run-eval.json');
      expect(text).toContain('docs/receipts/v2/phase4c/phase2-errata-rescore.json');
      expect(text).toContain(
        lang === 'en' ? 'not the Gate-2 evaluation value' : 'không phải giá trị đánh giá Gate-2',
      );
      expect(text).not.toContain('gap of 0.00136');
      unmount();
    }
  });
});
