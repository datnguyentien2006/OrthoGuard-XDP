import { describe, expect, it } from 'vitest';

// Vite/Vitest load these JSON artifacts natively at runtime.
import bundleJson from '../../public/data/models_v2_bundle.json';
import sampleFlowsJson from '../../public/data/sample_flows.json';
import receiptsJson from '../../public/data/receipts_summary.json';
import parityJson from '../../tests/fixtures/parity_vectors_500.json';

import type {
  ActiveSlot,
  ModelsV2Bundle,
  ParityVectorsBundle,
  ReceiptsSummary,
  SampleFlowsBundle,
  TerminalStage,
} from './ogTypes';
import {
  evalGbdtMtd,
  evalTier05,
  evalTier1,
  evalTinyMlpInt8,
  flowKeyHexToBytes,
  flowKeyToBytes,
  ilog2Q4,
  mapKernelReferenceCost,
  ogV2HashKey,
  runCascade,
  selectMtdVariantIndices,
} from './ogEval';

const bundle = bundleJson as unknown as ModelsV2Bundle;
const sampleFlows = sampleFlowsJson as unknown as SampleFlowsBundle;
const receipts = receiptsJson as unknown as ReceiptsSummary;
const parity = parityJson as unknown as ParityVectorsBundle;

function must<T>(value: T | undefined, label: string): T {
  if (value === undefined) throw new Error(`missing ${label}`);
  return value;
}

/** Deep clone of the real bundle so a test can mutate it safely. */
function cloneBundle(): ModelsV2Bundle {
  return JSON.parse(JSON.stringify(bundle)) as ModelsV2Bundle;
}

function deepEqual(actual: unknown, expected: unknown): boolean {
  if (Array.isArray(actual) && Array.isArray(expected)) {
    if (actual.length !== expected.length) return false;
    return actual.every((v, i) => deepEqual(v, expected[i]));
  }
  return Object.is(actual, expected);
}

interface Comparator {
  comparisons: number;
  mismatches: string[];
  check: (label: string, actual: unknown, expected: unknown) => void;
  checkArray: (
    label: string,
    actual: readonly number[],
    expected: readonly number[],
  ) => void;
}

function makeComparator(): Comparator {
  const state: Comparator = {
    comparisons: 0,
    mismatches: [],
    check(label, actual, expected) {
      state.comparisons += 1;
      if (!deepEqual(actual, expected)) {
        state.mismatches.push(
          `${label}: actual=${JSON.stringify(actual)} expected=${JSON.stringify(expected)}`,
        );
      }
    },
    checkArray(label, actual, expected) {
      if (actual.length !== expected.length) {
        state.comparisons += 1;
        state.mismatches.push(
          `${label}: length actual=${actual.length} expected=${expected.length}`,
        );
        return;
      }
      for (let i = 0; i < actual.length; i++) {
        state.check(`${label}[${i}]`, actual[i], expected[i]);
      }
    },
  };
  return state;
}

function expectNoMismatches(c: Comparator): void {
  expect(c.mismatches.slice(0, 20)).toEqual([]);
  expect(c.mismatches.length).toBe(0);
}

describe('ogEval: bit-exact parity vs C oracle + JSON fixtures', () => {
  it('parity 500 vectors x 4 salts (Tier-0.5/Tier-1/TinyMLP/GBDT-MTD/cascade)', () => {
    const c = makeComparator();

    // Fixture coverage: 4 distinct salts, all 3 Tier-1 classes, and
    // exact-threshold vectors present.
    expect(parity.vectors.length).toBe(500);
    expect(parity.salts.length).toBe(4);
    expect(new Set(parity.salts.map((s) => s.u32)).size).toBe(4);
    const leafClassesPresent = new Set(
      parity.vectors.map((v) => v.expected.tier1.leaf_class),
    );
    expect([...leafClassesPresent].sort()).toEqual([0, 1, 2]);
    expect(parity.coverage.tier1_leaf_class_present).toEqual([0, 1, 2]);
    expect(parity.coverage.threshold_exact.tier05_exact_vectors ?? 0).toBeGreaterThan(0);
    expect(parity.coverage.threshold_exact.gbdt_exact_vectors ?? 0).toBeGreaterThan(0);
    expect(parity.coverage.threshold_exact.mlp_exact_vectors ?? 0).toBeGreaterThan(0);

    const slots: ActiveSlot[] = ['gbdt', 'mlp'];

    for (const vector of parity.vectors) {
      const features = vector.features;

      const tier05 = evalTier05(bundle, features);
      c.check(
        `${vector.id} tier05.score`,
        tier05.score,
        vector.expected.tier05.score,
      );
      c.check(
        `${vector.id} tier05.verdict`,
        tier05.verdict,
        vector.expected.tier05.verdict,
      );

      const tier1 = evalTier1(bundle, features);
      c.check(
        `${vector.id} tier1.leafIndex`,
        tier1.leafIndex,
        vector.expected.tier1.leaf_index,
      );
      c.check(
        `${vector.id} tier1.leafClass`,
        tier1.leafClass,
        vector.expected.tier1.leaf_class,
      );
      c.check(
        `${vector.id} tier1.leafClassName`,
        tier1.leafClassName,
        vector.expected.tier1.leaf_class_name,
      );
      c.check(
        `${vector.id} tier1.score`,
        tier1.score,
        vector.expected.tier1.score,
      );

      const mlp = evalTinyMlpInt8(bundle, features);
      c.checkArray(
        `${vector.id} tiny_mlp.quantizedInput`,
        mlp.quantizedInput,
        must(vector.expected.tiny_mlp_int8.quantized_input, 'quantized_input'),
      );
      const hidden = must(
        vector.expected.tiny_mlp_int8.hidden_activations,
        'hidden_activations',
      );
      expect(hidden.length).toBe(2);
      c.checkArray(
        `${vector.id} tiny_mlp.hiddenActivations[0]`,
        mlp.hiddenActivations[0],
        hidden[0] ?? [],
      );
      c.checkArray(
        `${vector.id} tiny_mlp.hiddenActivations[1]`,
        mlp.hiddenActivations[1],
        hidden[1] ?? [],
      );
      c.check(
        `${vector.id} tiny_mlp.score`,
        mlp.score,
        vector.expected.tiny_mlp_int8.score,
      );
      c.check(
        `${vector.id} tiny_mlp.verdict`,
        mlp.verdict,
        vector.expected.tiny_mlp_int8.verdict,
      );

      for (const salt of parity.salts) {
        const expGbdt = vector.expected.gbdt_mtd_by_salt[salt.hex];
        if (!expGbdt) {
          c.mismatches.push(`${vector.id} ${salt.hex}: missing gbdt oracle`);
          continue;
        }
        const gbdt = evalGbdtMtd(bundle, features, salt.u32, vector.flow_key_hex);
        c.check(
          `${vector.id} ${salt.hex} gbdt.flowHashU32`,
          gbdt.flowHashU32,
          expGbdt.flow_hash_u32,
        );
        c.check(
          `${vector.id} ${salt.hex} gbdt.primaryExpert`,
          gbdt.primaryExpert,
          expGbdt.primary_expert,
        );
        c.checkArray(
          `${vector.id} ${salt.hex} gbdt.expertOrder`,
          gbdt.expertOrder,
          expGbdt.expert_order,
        );
        c.checkArray(
          `${vector.id} ${salt.hex} gbdt.expertScores`,
          gbdt.expertScores,
          expGbdt.expert_scores,
        );
        c.check(
          `${vector.id} ${salt.hex} gbdt.weightedNumerator`,
          gbdt.weightedNumerator,
          expGbdt.weighted_numerator,
        );
        c.check(
          `${vector.id} ${salt.hex} gbdt.score`,
          gbdt.score,
          expGbdt.score,
        );
        c.check(
          `${vector.id} ${salt.hex} gbdt.verdict`,
          gbdt.verdict,
          expGbdt.verdict,
        );

        for (const slot of slots) {
          const expCascade =
            vector.expected.cascade_by_salt[salt.hex]?.[slot];
          if (!expCascade) {
            c.mismatches.push(
              `${vector.id} ${salt.hex} ${slot}: missing cascade oracle`,
            );
            continue;
          }
          const result = runCascade(bundle, features, {
            epochSalt: salt.u32,
            flowHash: vector.flow_key_hex,
            activeSlot: slot,
          });
          c.check(
            `${vector.id} ${salt.hex} cascade.${slot}.verdict`,
            result.verdict,
            expCascade.verdict,
          );
          c.check(
            `${vector.id} ${salt.hex} cascade.${slot}.terminalStage`,
            result.terminalStage,
            expCascade.terminal_stage,
          );
        }
      }
    }

    console.log(
      `PARITY_SUMMARY: vectors=500 salts=4 comparisons=${c.comparisons} mismatches=${c.mismatches.length}`,
    );
    expectNoMismatches(c);
  });

  it('sample flows: 6 flows x snapshots x 2 salts vs oracle', () => {
    const c = makeComparator();
    expect(sampleFlows.flows.length).toBe(6);
    expect(sampleFlows.salts.map((s) => s.u32)).toEqual([0x00000000, 0x3c6ef372]);
    const slots: ActiveSlot[] = ['gbdt', 'mlp'];

    let snapshots = 0;
    for (const flow of sampleFlows.flows) {
      for (const snapshot of flow.snapshots) {
        snapshots += 1;
        const label = `${flow.id}@pkt${snapshot.pkt_idx}`;
        const features = snapshot.features;
        const oracle = snapshot.oracle;

        const tier05 = evalTier05(bundle, features);
        c.check(`${label} tier05.score`, tier05.score, oracle.tier05.score);
        c.check(
          `${label} tier05.verdict`,
          tier05.verdict,
          oracle.tier05.verdict,
        );

        const tier1 = evalTier1(bundle, features);
        c.check(`${label} tier1.leafIndex`, tier1.leafIndex, oracle.tier1.leaf_index);
        c.check(`${label} tier1.leafClass`, tier1.leafClass, oracle.tier1.leaf_class);
        c.check(
          `${label} tier1.leafClassName`,
          tier1.leafClassName,
          oracle.tier1.leaf_class_name,
        );
        c.check(`${label} tier1.score`, tier1.score, oracle.tier1.score);

        const mlp = evalTinyMlpInt8(bundle, features);
        c.check(`${label} tiny_mlp.score`, mlp.score, oracle.tiny_mlp_int8.score);
        c.check(
          `${label} tiny_mlp.verdict`,
          mlp.verdict,
          oracle.tiny_mlp_int8.verdict,
        );

        const primaries: number[] = [];
        for (const salt of sampleFlows.salts) {
          const expGbdt = oracle.gbdt_mtd_by_salt[salt.hex];
          if (!expGbdt) {
            c.mismatches.push(`${label} ${salt.hex}: missing gbdt oracle`);
            continue;
          }
          const gbdt = evalGbdtMtd(bundle, features, salt.u32, flow.flow_key_hex);
          primaries.push(gbdt.primaryExpert);
          c.check(
            `${label} ${salt.hex} gbdt.flowHashU32`,
            gbdt.flowHashU32,
            expGbdt.flow_hash_u32,
          );
          c.check(
            `${label} ${salt.hex} gbdt.primaryExpert`,
            gbdt.primaryExpert,
            expGbdt.primary_expert,
          );
          c.checkArray(
            `${label} ${salt.hex} gbdt.expertOrder`,
            gbdt.expertOrder,
            expGbdt.expert_order,
          );
          c.checkArray(
            `${label} ${salt.hex} gbdt.expertScores`,
            gbdt.expertScores,
            expGbdt.expert_scores,
          );
          c.check(
            `${label} ${salt.hex} gbdt.weightedNumerator`,
            gbdt.weightedNumerator,
            expGbdt.weighted_numerator,
          );
          c.check(`${label} ${salt.hex} gbdt.score`, gbdt.score, expGbdt.score);
          c.check(
            `${label} ${salt.hex} gbdt.verdict`,
            gbdt.verdict,
            expGbdt.verdict,
          );

          for (const slot of slots) {
            const expCascade = oracle.cascade_by_salt[salt.hex]?.[slot];
            if (!expCascade) {
              c.mismatches.push(`${label} ${salt.hex} ${slot}: missing cascade oracle`);
              continue;
            }
            const result = runCascade(bundle, features, {
              epochSalt: salt.u32,
              flowHash: flow.flow_key_hex,
              activeSlot: slot,
            });
            c.check(
              `${label} ${salt.hex} cascade.${slot}.verdict`,
              result.verdict,
              expCascade.verdict,
            );
            c.check(
              `${label} ${salt.hex} cascade.${slot}.terminalStage`,
              result.terminalStage,
              expCascade.terminal_stage,
            );
          }
        }

        // Primary expert must rotate between the two salts.
        expect(primaries.length).toBe(2);
        expect(primaries[0]).not.toBe(primaries[1]);
      }
    }

    // DNS tunneling: final snapshot, GBDT slot, drops under both salts.
    const tunnel = must(
      sampleFlows.flows.find((f) => f.id === 'dns_tunneling_attack'),
      'dns_tunneling_attack flow',
    );
    const tunnelFinal = must(
      tunnel.snapshots[tunnel.snapshots.length - 1],
      'dns_tunneling_attack final snapshot',
    );
    for (const salt of sampleFlows.salts) {
      const result = runCascade(bundle, tunnelFinal.features, {
        epochSalt: salt.u32,
        flowHash: tunnel.flow_key_hex,
        activeSlot: 'gbdt',
      });
      expect(result.verdict).toBe('XDP_DROP');
    }

    // CDN DNS: every snapshot/salt, GBDT slot, passes.
    const cdn = must(
      sampleFlows.flows.find((f) => f.id === 'benign_cdn_dns'),
      'benign_cdn_dns flow',
    );
    for (const snapshot of cdn.snapshots) {
      for (const salt of sampleFlows.salts) {
        const result = runCascade(bundle, snapshot.features, {
          epochSalt: salt.u32,
          flowHash: cdn.flow_key_hex,
          activeSlot: 'gbdt',
        });
        expect(result.verdict).toBe('XDP_PASS');
      }
    }

    console.log(
      `SAMPLE_FLOW_PARITY: snapshots=${snapshots} salt_runs=${snapshots * 2} comparisons=${c.comparisons} mismatches=${c.mismatches.length}`,
    );
    expectNoMismatches(c);
  });

  it('glass-box traces + kernel reference-cost mapping from receipts JSON', () => {
    const flow = must(sampleFlows.flows[0], 'first sample flow');
    const snapshot = must(flow.snapshots[0], 'first snapshot');
    const features = snapshot.features;

    // Tier-0.5 trace: every traversed internal node is recorded.
    const tier05 = evalTier05(bundle, features);
    expect(tier05.trees.length).toBe(bundle.tier0_5.trees.length);
    let tier05Steps = 0;
    for (const treeResult of tier05.trees) {
      for (const step of treeResult.path) {
        tier05Steps += 1;
        expect(step.featureName).toBe(bundle.features[step.featureIdx]?.name);
        expect(step.featureName.length).toBeGreaterThan(0);
        expect(step.value).toBe((features[step.featureIdx] ?? 0) | 0);
        expect(step.threshold).toBe(
          must(
            bundle.tier0_5.trees[treeResult.treeIndex]?.nodes[step.nodeIdx],
            'tier05 node',
          ).threshold,
        );
        expect(step.direction).toBe(
          step.value <= step.threshold ? 'left' : 'right',
        );
      }
    }
    expect(tier05Steps).toBeGreaterThan(0);

    // Tier-1 trace.
    const tier1 = evalTier1(bundle, features);
    expect(tier1.path.length).toBeGreaterThan(0);
    for (const step of tier1.path) {
      expect(step.featureName).toBe(bundle.features[step.featureIdx]?.name);
      expect(step.value).toBe((features[step.featureIdx] ?? 0) | 0);
    }

    // GBDT-MTD trace: 3 experts x 6 trees, scores consistent.
    const gbdt = evalGbdtMtd(bundle, features, 0, flow.flow_key_hex);
    expect(gbdt.experts.length).toBe(3);
    expect(gbdt.experts.reduce((n, e) => n + e.trees.length, 0)).toBe(18);
    let gbdtSteps = 0;
    for (const expert of gbdt.experts) {
      expect(expert.score).toBe(gbdt.expertScores[expert.expertIndex]);
      for (const treeResult of expert.trees) {
        for (const step of treeResult.path) {
          gbdtSteps += 1;
          expect(step.featureName).toBe(bundle.features[step.featureIdx]?.name);
          expect(step.value).toBe((features[step.featureIdx] ?? 0) | 0);
        }
      }
    }
    expect(gbdtSteps).toBeGreaterThan(0);

    // TinyMLP trace: quantized input + per-layer activations.
    const mlp = evalTinyMlpInt8(bundle, features);
    expect(mlp.quantizedInput.length).toBe(bundle.tiny_mlp_int8.n_in);
    expect(mlp.log2q4Input.length).toBe(bundle.tiny_mlp_int8.n_in);
    expect(mlp.layers.length).toBe(bundle.tiny_mlp_int8.layers.length);
    expect(mlp.hiddenActivations[0].length).toBe(
      must(bundle.tiny_mlp_int8.layers[0], 'mlp layer 0').out_dim,
    );
    expect(mlp.hiddenActivations[1].length).toBe(
      must(bundle.tiny_mlp_int8.layers[1], 'mlp layer 1').out_dim,
    );
    expect(mlp.score).toBe(mlp.layers[2]?.activations[0]);

    // Cost mapping: every value read dynamically from the receipts JSON.
    const stats = receipts.latency_10trial.stats;
    const mappings: Array<{
      terminalStage: TerminalStage;
      path: string;
      program: string;
    }> = [
      { terminalStage: 'tier05', path: 'tier05', program: 'xdp_og_v2_t05' },
      {
        terminalStage: 'tier1',
        path: 'tier1_clear_benign',
        program: 'xdp_og_v2_tier1',
      },
      {
        terminalStage: 'tier2_gbdt',
        path: 'tier1_to_t2_gbdt_mtd',
        program: 'xdp_og_v2_gbdt',
      },
      {
        terminalStage: 'tier2_mlp',
        path: 'tier1_to_t2_tinymlp',
        program: 'xdp_og_v2_mlp',
      },
    ];
    for (const mapping of mappings) {
      const cost = must(
        mapKernelReferenceCost(receipts, mapping.terminalStage),
        `cost ${mapping.terminalStage}`,
      );
      if (cost === null) {
        throw new Error(`missing cost ${mapping.terminalStage}`);
      }
      const expectedStats = must(stats[mapping.path], `stats ${mapping.path}`);
      const expectedProgram = must(
        receipts.verifier.programs.find((p) => p.name === mapping.program),
        `program ${mapping.program}`,
      );
      expect(cost.path).toBe(mapping.path);
      expect(cost.median_ns_per_pkt).toBe(expectedStats.median);
      expect(cost.iqr_ns_per_pkt).toBe(expectedStats.iqr);
      expect(cost.verifier_program).toBe(expectedProgram.name);
      expect(cost.verifier_insns).toBe(expectedProgram.verified_insns);
      expect(cost.scope_honesty).toBe(receipts.scope.latency.honesty);
    }

    // runCascade with receipts: tier05-terminating vector.
    const tier05Vector = must(
      parity.vectors.find((v) =>
        Object.values(v.expected.cascade_by_salt).every(
          (entry) => entry.gbdt.terminal_stage === 'tier05',
        ),
      ),
      'tier05-terminating parity vector',
    );
    const tier05Cascade = runCascade(bundle, tier05Vector.features, {
      epochSalt: parity.salts[0]?.u32 ?? 0,
      flowHash: tier05Vector.flow_key_hex,
      activeSlot: 'gbdt',
      receipts,
    });
    expect(tier05Cascade.terminalStage).toBe('tier05');
    expect('tier1' in tier05Cascade).toBe(false);
    expect(tier05Cascade.kernelReferenceCost?.median_ns_per_pkt).toBe(
      must(stats.tier05, 'tier05 stats').median,
    );
    expect(tier05Cascade.kernelReferenceCost?.verifier_insns).toBe(
      must(
        receipts.verifier.programs.find((p) => p.name === 'xdp_og_v2_t05'),
        'xdp_og_v2_t05 program',
      ).verified_insns,
    );

    // runCascade with receipts: Tier-1 CLEAR_ATTACK (class 2) has
    // NO receipts latency path, so its cost must be null -- never
    // the tier1_clear_benign cost (the direct mapKernelReferenceCost
    // tier1 mapping above stays, for class 1 only).
    const attackVector = must(
      parity.vectors.find(
        (v) =>
          v.expected.tier1.leaf_class === 2 &&
          v.expected.tier05.verdict === 'PASS_TO_NEXT' &&
          Object.values(v.expected.cascade_by_salt).every(
            (entry) => entry.gbdt.terminal_stage === 'tier1',
          ),
      ),
      'tier1 clear-attack parity vector',
    );
    const attackCascade = runCascade(bundle, attackVector.features, {
      epochSalt: parity.salts[0]?.u32 ?? 0,
      flowHash: attackVector.flow_key_hex,
      activeSlot: 'gbdt',
      receipts,
    });
    expect(attackCascade.terminalStage).toBe('tier1');
    expect(attackCascade.tier1?.leafClass).toBe(2);
    expect(attackCascade.tier1?.leafClassName).toBe('CLEAR_ATTACK');
    expect(attackCascade.verdict).toBe('XDP_DROP');
    expect(attackCascade.kernelReferenceCost).toBeNull();

    // runCascade with receipts: Tier-1 CLEAR_BENIGN (class 1, PASS)
    // does map to the tier1_clear_benign receipts path.
    const benignVector = must(
      parity.vectors.find(
        (v) =>
          v.expected.tier1.leaf_class === 1 &&
          v.expected.tier05.verdict === 'PASS_TO_NEXT' &&
          Object.values(v.expected.cascade_by_salt).every(
            (entry) => entry.gbdt.terminal_stage === 'tier1',
          ),
      ),
      'tier1 clear-benign parity vector',
    );
    const benignCascade = runCascade(bundle, benignVector.features, {
      epochSalt: parity.salts[0]?.u32 ?? 0,
      flowHash: benignVector.flow_key_hex,
      activeSlot: 'gbdt',
      receipts,
    });
    expect(benignCascade.terminalStage).toBe('tier1');
    expect(benignCascade.tier1?.leafClass).toBe(1);
    expect(benignCascade.tier1?.leafClassName).toBe('CLEAR_BENIGN');
    expect(benignCascade.verdict).toBe('XDP_PASS');
    expect(benignCascade.kernelReferenceCost?.path).toBe(
      'tier1_clear_benign',
    );
    expect(benignCascade.kernelReferenceCost?.median_ns_per_pkt).toBe(
      must(stats.tier1_clear_benign, 'tier1_clear_benign stats').median,
    );
    expect(benignCascade.kernelReferenceCost?.verifier_insns).toBe(
      must(
        receipts.verifier.programs.find(
          (p) => p.name === 'xdp_og_v2_tier1',
        ),
        'xdp_og_v2_tier1 program',
      ).verified_insns,
    );

    // runCascade with receipts: tier2_mlp-terminating sample snapshot.
    const mlpCascade = runCascade(bundle, features, {
      epochSalt: 0,
      flowHash: flow.flow_key_hex,
      activeSlot: 'mlp',
      receipts,
    });
    expect(mlpCascade.terminalStage).toBe('tier2_mlp');
    expect(mlpCascade.tinyMlp).toBeDefined();
    expect(mlpCascade.kernelReferenceCost?.median_ns_per_pkt).toBe(
      must(stats.tier1_to_t2_tinymlp, 'tier2_mlp stats').median,
    );
    expect(mlpCascade.kernelReferenceCost?.verifier_insns).toBe(
      must(
        receipts.verifier.programs.find((p) => p.name === 'xdp_og_v2_mlp'),
        'xdp_og_v2_mlp program',
      ).verified_insns,
    );

    // Without receipts the cost stays null (no invented numbers).
    const noReceipts = runCascade(bundle, features, {
      epochSalt: 0,
      flowHash: flow.flow_key_hex,
      activeSlot: 'mlp',
    });
    expect(noReceipts.kernelReferenceCost).toBeNull();
  });

  it('threshold boundary semantics: strict > (equal threshold passes)', () => {
    // Shipped thresholds pinned from the bundle.
    expect(bundle.thresholds.tau_05).toBe(-2965);
    expect(bundle.thresholds.tau_2_gbdt).toBe(558);
    expect(bundle.thresholds.tau_2_mlp).toBe(599);

    // ilog2_q4 spot values (Q4 log2): 0->0, 1->0, 2->16, 3->24, 4->32.
    expect(ilog2Q4(0)).toBe(0);
    expect(ilog2Q4(1)).toBe(0);
    expect(ilog2Q4(2)).toBe(16);
    expect(ilog2Q4(3)).toBe(24);
    expect(ilog2Q4(4)).toBe(32);

    const tier05Exact = must(
      parity.vectors.find(
        (v) => v.expected.tier05.score === bundle.thresholds.tau_05,
      ),
      'tier05 exact-threshold vector',
    );
    const tier05 = evalTier05(bundle, tier05Exact.features);
    expect(tier05.score).toBe(bundle.thresholds.tau_05);
    expect(tier05.verdict).toBe('PASS_TO_NEXT');

    let gbdtExactVector = must(parity.vectors[0], 'parity vector 0');
    let gbdtExactSalt = must(parity.salts[0], 'parity salt 0');
    let foundGbdtExact = false;
    for (const vector of parity.vectors) {
      for (const salt of parity.salts) {
        if (
          vector.expected.gbdt_mtd_by_salt[salt.hex]?.score ===
          bundle.thresholds.tau_2_gbdt
        ) {
          gbdtExactVector = vector;
          gbdtExactSalt = salt;
          foundGbdtExact = true;
          break;
        }
      }
      if (foundGbdtExact) break;
    }
    expect(foundGbdtExact).toBe(true);
    const gbdt = evalGbdtMtd(
      bundle,
      gbdtExactVector.features,
      gbdtExactSalt.u32,
      gbdtExactVector.flow_key_hex,
    );
    expect(gbdt.score).toBe(bundle.thresholds.tau_2_gbdt);
    expect(gbdt.verdict).toBe('PASS');

    const mlpExact = must(
      parity.vectors.find(
        (v) => v.expected.tiny_mlp_int8.score === bundle.thresholds.tau_2_mlp,
      ),
      'mlp exact-threshold vector',
    );
    const mlp = evalTinyMlpInt8(bundle, mlpExact.features);
    expect(mlp.score).toBe(bundle.thresholds.tau_2_mlp);
    expect(mlp.verdict).toBe('PASS');
  });

  it('hash/selection: ogV2HashKey + selectMtdVariantIndices vs fixture', () => {
    const probeVectors = parity.vectors.slice(0, 5);
    for (const vector of probeVectors) {
      const bytes = flowKeyHexToBytes(vector.flow_key_hex);
      expect(bytes.length).toBe(44);
      for (const salt of parity.salts) {
        const expected = must(
          vector.expected.gbdt_mtd_by_salt[salt.hex],
          `gbdt oracle ${vector.id} ${salt.hex}`,
        );
        expect(ogV2HashKey(vector.flow_key_hex, salt.u32)).toBe(
          expected.flow_hash_u32,
        );
        // Byte-array and number[] inputs hash identically to hex.
        expect(ogV2HashKey(bytes, salt.u32)).toBe(expected.flow_hash_u32);
        expect(ogV2HashKey(Array.from(bytes), salt.u32)).toBe(
          expected.flow_hash_u32,
        );

        const selection = selectMtdVariantIndices(
          salt.u32,
          vector.flow_key_hex,
          bundle,
        );
        expect(selection.epochSalt).toBe(salt.u32 >>> 0);
        expect(selection.flowHashU32).toBe(expected.flow_hash_u32);
        expect(selection.primaryExpert).toBe(expected.primary_expert);
        expect(selection.primaryExpert).toBe(selection.flowHashU32 % 3);
        expect(selection.expertOrder).toEqual(expected.expert_order);
        expect(selection.expertWeights).toEqual([24, 13, 13]);
      }
    }

    // Active-tree inventory: 18 trees, 6 primary (w24) + 12 other (w13),
    // ordered expertOrder x treeIndex 0..5 with global ids expert*6+tree.
    const selection = selectMtdVariantIndices(
      parity.salts[0]?.u32 ?? 0,
      must(parity.vectors[0], 'parity vector 0').flow_key_hex,
      bundle,
    );
    expect(selection.activeTreeIds.length).toBe(18);
    expect(
      selection.activeTreeIds.filter((t) => t.weight === 24).length,
    ).toBe(6);
    expect(
      selection.activeTreeIds.filter((t) => t.weight === 13).length,
    ).toBe(12);
    expect(
      selection.activeTreeIds.filter((t) => t.role === 'primary').length,
    ).toBe(6);
    expect(
      selection.activeTreeIds.filter((t) => t.role === 'other').length,
    ).toBe(12);
    for (let pos = 0; pos < selection.activeTreeIds.length; pos++) {
      const active = must(selection.activeTreeIds[pos], `activeTreeIds[${pos}]`);
      const expectedExpert =
        selection.expertOrder[Math.floor(pos / 6)] ?? -1;
      expect(active.expertIndex).toBe(expectedExpert);
      expect(active.treeIndex).toBe(pos % 6);
      expect(active.globalTreeId).toBe(active.expertIndex * 6 + active.treeIndex);
      expect(active.weight).toBe(
        active.expertIndex === selection.primaryExpert ? 24 : 13,
      );
    }
    expect(
      new Set(selection.activeTreeIds.map((t) => t.globalTreeId)).size,
    ).toBe(18);
  });

  it('strict flow-key validation: malformed hex and wrong byte lengths throw', () => {
    const validHex = must(parity.vectors[0], 'parity vector 0').flow_key_hex;
    expect(validHex.length).toBe(88);
    expect(flowKeyHexToBytes(validHex).length).toBe(44);
    expect(flowKeyHexToBytes(`0x${validHex}`).length).toBe(44);
    expect(flowKeyToBytes(validHex).length).toBe(44);

    // 88-char strings containing non-hex characters must throw
    // (parseInt alone would accept `-1` / `0g` pairs).
    const withG = `g${'a'.repeat(87)}`;
    const withDash = `${'a'.repeat(43)}-${'a'.repeat(44)}`;
    const withTrailing0g = `${'a'.repeat(86)}0g`;
    for (const bad of [withG, withDash, withTrailing0g, `0x${withG}`]) {
      expect(bad.replace(/^0x/, '').length).toBe(88);
      expect(() => flowKeyHexToBytes(bad)).toThrow();
      expect(() => flowKeyToBytes(bad)).toThrow();
    }
    expect(() => flowKeyHexToBytes('aa')).toThrow();

    // Length 44 is required for BOTH Uint8Array and number[] inputs.
    for (const len of [43, 45]) {
      expect(() => flowKeyToBytes(new Uint8Array(len))).toThrow();
      expect(() => flowKeyToBytes(new Array<number>(len).fill(0))).toThrow();
      expect(() => ogV2HashKey(new Uint8Array(len), 0)).toThrow();
      expect(() => ogV2HashKey(new Array<number>(len).fill(0), 0)).toThrow();
    }
    expect(flowKeyToBytes(new Uint8Array(44)).length).toBe(44);
    expect(flowKeyToBytes(new Array<number>(44).fill(0)).length).toBe(44);
  });

  it('feature-vector length: public entry points throw unless exactly 30 features', () => {
    const vector = must(parity.vectors[0], 'parity vector 0');
    expect(vector.features.length).toBe(30);
    const short = vector.features.slice(0, 29);
    const long = [...vector.features, 0];
    for (const bad of [short, long, []]) {
      expect(() => evalTier05(bundle, bad)).toThrow();
      expect(() => evalTier1(bundle, bad)).toThrow();
      expect(() => evalGbdtMtd(bundle, bad, 0, vector.flow_key_hex)).toThrow();
      expect(() => evalTinyMlpInt8(bundle, bad)).toThrow();
      expect(() => runCascade(bundle, bad, {})).toThrow();
    }
    // The valid 30-feature vector does not throw.
    expect(() => evalTier05(bundle, vector.features)).not.toThrow();
    expect(() => evalTier1(bundle, vector.features)).not.toThrow();
    expect(() => evalTinyMlpInt8(bundle, vector.features)).not.toThrow();
  });

  it('C fail-safe tree walk: feature>=32, out-of-bounds child, and cycle map Tier-1 to ESCALATE sentinel', () => {
    const features = must(parity.vectors[0], 'parity vector 0').features;

    // feature = 32 at the Tier-1 root: bounds-checked before read.
    const feat32 = cloneBundle();
    const featTree = must(feat32.tier1.trees[0], 'tier1 tree (feature=32)');
    must(featTree.nodes[featTree.root], 'tier1 root').feature = 32;
    const rFeat = evalTier1(feat32, features);
    expect(rFeat.leafIndex).toBe(-1);
    expect(rFeat.leafScore).toBe(0);
    expect(rFeat.score).toBe(0);
    expect(rFeat.leafClass).toBe(0);
    expect(rFeat.leafClassName).toBe('ESCALATE');
    expect(rFeat.verdict).toBe('ESCALATE');

    // Out-of-bounds child index from the Tier-1 root.
    const oob = cloneBundle();
    const oobTree = must(oob.tier1.trees[0], 'tier1 tree (oob child)');
    const oobRoot = must(oobTree.nodes[oobTree.root], 'tier1 root (oob)');
    oobRoot.left = 9999;
    oobRoot.right = 9999;
    const rOob = evalTier1(oob, features);
    expect(rOob.leafIndex).toBe(-1);
    expect(rOob.leafScore).toBe(0);
    expect(rOob.leafClass).toBe(0);
    expect(rOob.leafClassName).toBe('ESCALATE');
    expect(rOob.verdict).toBe('ESCALATE');

    // Cycle: Tier-1 root points at itself on both branches.
    const cyc = cloneBundle();
    const cycTree = must(cyc.tier1.trees[0], 'tier1 tree (cycle)');
    const cycRoot = must(cycTree.nodes[cycTree.root], 'tier1 root (cycle)');
    cycRoot.left = cycTree.root;
    cycRoot.right = cycTree.root;
    const rCyc = evalTier1(cyc, features);
    expect(rCyc.leafIndex).toBe(-1);
    expect(rCyc.leafScore).toBe(0);
    expect(rCyc.leafClass).toBe(0);
    expect(rCyc.verdict).toBe('ESCALATE');

    // Cycle in a Tier-0.5 tree fails safe the same way (score 0).
    const cyc05 = cloneBundle();
    const t05 = must(cyc05.tier0_5.trees[0], 'tier05 tree (cycle)');
    const t05Root = must(t05.nodes[t05.root], 'tier05 root (cycle)');
    t05Root.left = t05.root;
    t05Root.right = t05.root;
    const r05 = evalTier05(cyc05, features);
    expect(r05.trees[0]?.leafIndex).toBe(-1);
    expect(r05.trees[0]?.leafScore).toBe(0);
  });

  it("active slot normalization: bogus runtime slot defaults to GBDT-MTD", () => {
    const flow = must(sampleFlows.flows[0], 'first sample flow');
    const snapshot = must(flow.snapshots[0], 'first snapshot');
    // Precondition: this snapshot escalates to Tier-2.
    const mlpResult = runCascade(bundle, snapshot.features, {
      epochSalt: 0,
      flowHash: flow.flow_key_hex,
      activeSlot: 'mlp',
    });
    expect(mlpResult.terminalStage).toBe('tier2_mlp');

    const bogus = 'bogus' as unknown as ActiveSlot;
    const result = runCascade(bundle, snapshot.features, {
      epochSalt: 0,
      flowHash: flow.flow_key_hex,
      activeSlot: bogus,
    });
    expect(result.activeSlot).toBe('gbdt');
    expect(result.terminalStage).toBe('tier2_gbdt');
    expect(result.gbdtMtd).toBeDefined();
    expect(result.tinyMlp).toBeUndefined();
  });

  it('bundle gbdt_mtd field mirror: frozen constants present, mismatch throws', () => {
    expect(bundle.gbdt_mtd.n_experts).toBe(3);
    expect(bundle.gbdt_mtd.n_trees_per_expert).toBe(6);
    expect(bundle.gbdt_mtd.weights).toEqual([24, 13, 13]);
    expect(bundle.gbdt_mtd.divisor).toBe(50);

    const vector = must(parity.vectors[0], 'parity vector 0');
    // Sanity: the real bundle does not throw.
    expect(() =>
      evalGbdtMtd(bundle, vector.features, 0, vector.flow_key_hex),
    ).not.toThrow();

    const mutations: Array<(b: ModelsV2Bundle) => void> = [
      (b) => {
        b.gbdt_mtd.n_experts = 2;
      },
      (b) => {
        b.gbdt_mtd.n_trees_per_expert = 5;
      },
      (b) => {
        b.gbdt_mtd.weights = [24, 13, 12];
      },
      (b) => {
        b.gbdt_mtd.weights = [24, 13];
      },
      (b) => {
        b.gbdt_mtd.divisor = 49;
      },
    ];
    for (const mutate of mutations) {
      const mutated = cloneBundle();
      mutate(mutated);
      expect(() =>
        evalGbdtMtd(mutated, vector.features, 0, vector.flow_key_hex),
      ).toThrow();
      expect(() =>
        selectMtdVariantIndices(0, vector.flow_key_hex, mutated),
      ).toThrow();
    }
  });
});
