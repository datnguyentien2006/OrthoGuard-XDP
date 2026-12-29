import { useCallback, useEffect, useState } from 'react';
import type {
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlowsBundle,
} from '../engine/ogTypes';

/**
 * Loads the three frozen JSON artifacts served from public/data/:
 *   - models_v2_bundle.json  (integer model trees / MLP weights)
 *   - receipts_summary.json  (verifier + latency + live red-team receipts)
 *   - sample_flows.json      (frozen flows with C-oracle expectations)
 *
 * URLs are built from Vite's BASE_URL (e.g. "/OrthoGuard-XDP/") so the app
 * works both at the dev root and under the GitHub Pages sub-path.
 */

export const DATA_FILES = {
  models: 'models_v2_bundle.json',
  receipts: 'receipts_summary.json',
  sampleFlows: 'sample_flows.json',
} as const;

export type DataFileKey = keyof typeof DATA_FILES;

export function dataUrl(file: string): string {
  const base = import.meta.env.BASE_URL || '/';
  const prefix = base.endsWith('/') ? base : `${base}/`;
  return `${prefix}data/${file}`;
}

export const ORTHOGUARD_DATA_URLS: Record<DataFileKey, string> = {
  models: dataUrl(DATA_FILES.models),
  receipts: dataUrl(DATA_FILES.receipts),
  sampleFlows: dataUrl(DATA_FILES.sampleFlows),
};

export interface OrthoGuardData {
  models: ModelsV2Bundle;
  receipts: ReceiptsSummary;
  sampleFlows: SampleFlowsBundle;
}

export interface UseOrthoGuardDataResult {
  data: OrthoGuardData | null;
  loading: boolean;
  /** Human-readable failure (includes the failing URL and HTTP status). */
  error: string | null;
  /** Re-run all three fetches. */
  refetch: () => void;
}

async function fetchJson<T>(url: string, signal: AbortSignal): Promise<T> {
  const res = await fetch(url, {
    signal,
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Failed to load ${url} (HTTP ${res.status})`);
  }
  return (await res.json()) as T;
}

/* ------------------------------------------------------------------ */
/* Minimal shape validation of the three frozen JSON artifacts.        */
/* Malformed payloads throw descriptive errors (surfaced via the       */
/* hook's `error` state) instead of flowing into the engines.          */
/* ------------------------------------------------------------------ */

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function invalid(file: string, url: string | undefined, detail: string): never {
  const where = url ? ` (${url})` : '';
  throw new Error(`Invalid ${file}${where}: ${detail}`);
}

function describe(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return `array(length ${value.length})`;
  return typeof value;
}

function requireRecord(
  value: unknown,
  file: string,
  url: string | undefined,
  path: string,
): Record<string, unknown> {
  if (!isRecord(value)) {
    invalid(file, url, `${path} must be an object (got ${describe(value)})`);
  }
  return value as Record<string, unknown>;
}

function requireArray(
  value: unknown,
  file: string,
  url: string | undefined,
  path: string,
  exactLength?: number,
): unknown[] {
  if (!Array.isArray(value)) {
    invalid(file, url, `${path} must be an array (got ${describe(value)})`);
  }
  const arr = value as unknown[];
  if (exactLength !== undefined && arr.length !== exactLength) {
    invalid(file, url, `${path} must have length ${exactLength} (got length ${arr.length})`);
  }
  if (exactLength === undefined && arr.length === 0) {
    invalid(file, url, `${path} must be a non-empty array (got length 0)`);
  }
  return arr;
}

function requireString(
  value: unknown,
  file: string,
  url: string | undefined,
  path: string,
): string {
  if (typeof value !== 'string' || value.length === 0) {
    invalid(file, url, `${path} must be a non-empty string (got ${describe(value)})`);
  }
  return value as string;
}

function requireFiniteNumber(
  value: unknown,
  file: string,
  url: string | undefined,
  path: string,
): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    invalid(file, url, `${path} must be a finite number (got ${describe(value)})`);
  }
  return value as number;
}

function requirePositiveInteger(
  value: unknown,
  file: string,
  url: string | undefined,
  path: string,
): number {
  const num = requireFiniteNumber(value, file, url, path);
  if (!Number.isInteger(num) || num <= 0) {
    invalid(file, url, `${path} must be a positive integer (got ${num})`);
  }
  return num;
}

function requireFiniteNumberArray(
  value: unknown,
  file: string,
  url: string | undefined,
  path: string,
  exactLength?: number,
): number[] {
  const arr = requireArray(value, file, url, path, exactLength);
  arr.forEach((entry, i) => {
    requireFiniteNumber(entry, file, url, `${path}[${i}]`);
  });
  return arr as number[];
}

function requireEnumValue(
  value: unknown,
  allowed: readonly string[],
  file: string,
  url: string | undefined,
  path: string,
): string {
  if (typeof value !== 'string' || !allowed.includes(value)) {
    const got = typeof value === 'string' ? JSON.stringify(value) : describe(value);
    invalid(file, url, `${path} must be one of ${allowed.join('|')} (got ${got})`);
  }
  return value as string;
}

export function validateModelsV2Bundle(value: unknown, url?: string): void {
  const file = DATA_FILES.models;
  const bundle = requireRecord(value, file, url, 'models bundle');
  requireString(bundle.schema, file, url, 'schema');

  const features = requireArray(bundle.features, file, url, 'features', 30);
  features.forEach((feature, i) => {
    const entry = requireRecord(feature, file, url, `features[${i}]`);
    requireFiniteNumber(entry.index, file, url, `features[${i}].index`);
    requireString(entry.name, file, url, `features[${i}].name`);
    requireString(entry.key, file, url, `features[${i}].key`);
  });

  const thresholds = requireRecord(bundle.thresholds, file, url, 'thresholds');
  for (const key of ['tau_05', 'tau_2_gbdt', 'tau_2_mlp']) {
    requireFiniteNumber(thresholds[key], file, url, `thresholds.${key}`);
  }

  const checkTree = (treeValue: unknown, path: string): void => {
    const entry = requireRecord(treeValue, file, url, path);
    const nodes = requireArray(entry.nodes, file, url, `${path}.nodes`);
    requireFiniteNumber(entry.root, file, url, `${path}.root`);
    nodes.forEach((node, j) => {
      const nodePath = `${path}.nodes[${j}]`;
      const nodeEntry = requireRecord(node, file, url, nodePath);
      for (const field of ['feature', 'threshold', 'left', 'right', 'leaf_score']) {
        requireFiniteNumber(nodeEntry[field], file, url, `${nodePath}.${field}`);
      }
    });
  };

  const checkTrees = (treesValue: unknown, path: string): void => {
    const trees = requireArray(treesValue, file, url, path);
    trees.forEach((tree, i) => {
      checkTree(tree, `${path}[${i}]`);
    });
  };

  const tier05 = requireRecord(bundle.tier0_5, file, url, 'tier0_5');
  checkTrees(tier05.trees, 'tier0_5.trees');

  const tier1 = requireRecord(bundle.tier1, file, url, 'tier1');
  checkTrees(tier1.trees, 'tier1.trees');
  requireFiniteNumberArray(tier1.leaf_class, file, url, 'tier1.leaf_class');

  const gbdt = requireRecord(bundle.gbdt_mtd, file, url, 'gbdt_mtd');
  const experts = requireArray(gbdt.experts, file, url, 'gbdt_mtd.experts');
  requireFiniteNumberArray(gbdt.weights, file, url, 'gbdt_mtd.weights', experts.length);
  const divisor = requireFiniteNumber(gbdt.divisor, file, url, 'gbdt_mtd.divisor');
  if (divisor === 0) {
    invalid(file, url, 'gbdt_mtd.divisor must be non-zero (got 0)');
  }
  requireFiniteNumber(gbdt.n_experts, file, url, 'gbdt_mtd.n_experts');
  requireFiniteNumber(gbdt.n_trees_per_expert, file, url, 'gbdt_mtd.n_trees_per_expert');
  experts.forEach((expert, i) => {
    const entry = requireRecord(expert, file, url, `gbdt_mtd.experts[${i}]`);
    checkTrees(entry.trees, `gbdt_mtd.experts[${i}].trees`);
  });

  const mlp = requireRecord(bundle.tiny_mlp_int8, file, url, 'tiny_mlp_int8');
  requireArray(mlp.layers, file, url, 'tiny_mlp_int8.layers');
  const nIn = requireFiniteNumber(mlp.n_in, file, url, 'tiny_mlp_int8.n_in');
  if (nIn !== 30) {
    invalid(file, url, `tiny_mlp_int8.n_in must be 30 (got ${nIn})`);
  }
  requireFiniteNumberArray(mlp.mean_q4, file, url, 'tiny_mlp_int8.mean_q4', 30);
  requireFiniteNumberArray(mlp.inv_std_q8, file, url, 'tiny_mlp_int8.inv_std_q8', 30);
  (mlp.layers as unknown[]).forEach((layer, i) => {
    const layerPath = `tiny_mlp_int8.layers[${i}]`;
    const entry = requireRecord(layer, file, url, layerPath);
    const inDim = requirePositiveInteger(entry.in_dim, file, url, `${layerPath}.in_dim`);
    const outDim = requirePositiveInteger(entry.out_dim, file, url, `${layerPath}.out_dim`);
    requireFiniteNumber(entry.shift, file, url, `${layerPath}.shift`);
    const weights = requireArray(entry.weights, file, url, `${layerPath}.weights`, outDim);
    weights.forEach((row, r) => {
      requireFiniteNumberArray(row, file, url, `${layerPath}.weights[${r}]`, inDim);
    });
    requireFiniteNumberArray(entry.bias, file, url, `${layerPath}.bias`, outDim);
  });
}

export function validateReceiptsSummary(value: unknown, url?: string): void {
  const file = DATA_FILES.receipts;
  const root = requireRecord(value, file, url, 'receipts summary');

  const verifier = requireRecord(root.verifier, file, url, 'verifier');
  const programs = requireArray(verifier.programs, file, url, 'verifier.programs');
  programs.forEach((program, i) => {
    const entry = requireRecord(program, file, url, `verifier.programs[${i}]`);
    requireString(entry.name, file, url, `verifier.programs[${i}].name`);
    requireFiniteNumber(entry.verified_insns, file, url, `verifier.programs[${i}].verified_insns`);
    requireFiniteNumber(entry.index, file, url, `verifier.programs[${i}].index`);
  });

  const latency = requireRecord(root.latency_10trial, file, url, 'latency_10trial');
  const stats = requireRecord(latency.stats, file, url, 'latency_10trial.stats');
  const statEntries = Object.entries(stats);
  if (statEntries.length === 0) {
    invalid(file, url, 'latency_10trial.stats must be a non-empty object (got no entries)');
  }
  for (const [name, entryValue] of statEntries) {
    const entry = requireRecord(entryValue, file, url, `latency_10trial.stats.${name}`);
    requireFiniteNumber(entry.median, file, url, `latency_10trial.stats.${name}.median`);
    requireFiniteNumber(entry.iqr, file, url, `latency_10trial.stats.${name}.iqr`);
  }

  const scope = requireRecord(root.scope, file, url, 'scope');
  const scopeLatency = requireRecord(scope.latency, file, url, 'scope.latency');
  requireString(scopeLatency.honesty, file, url, 'scope.latency.honesty');

  const qualityGates = requireRecord(root.quality_gates, file, url, 'quality_gates');
  requireString(qualityGates.source, file, url, 'quality_gates.source');
  const gates = requireRecord(qualityGates.gates, file, url, 'quality_gates.gates');
  const gate2 = requireRecord(
    gates.gate2_cascade_recall,
    file,
    url,
    'quality_gates.gates.gate2_cascade_recall',
  );
  requireFiniteNumber(gate2.recall, file, url, 'quality_gates.gates.gate2_cascade_recall.recall');
  requireFiniteNumber(gate2.target, file, url, 'quality_gates.gates.gate2_cascade_recall.target');
  requireString(gate2.verdict, file, url, 'quality_gates.gates.gate2_cascade_recall.verdict');
  if (gate2.gap !== undefined) {
    requireFiniteNumber(gate2.gap, file, url, 'quality_gates.gates.gate2_cascade_recall.gap');
  }
  if (gate2.source !== undefined) {
    requireString(gate2.source, file, url, 'quality_gates.gates.gate2_cascade_recall.source');
  }
  if (root.cascade_headline_source !== undefined) {
    requireString(root.cascade_headline_source, file, url, 'cascade_headline_source');
  }
}

export function validateSampleFlowsBundle(value: unknown, url?: string): void {
  const file = DATA_FILES.sampleFlows;
  const root = requireRecord(value, file, url, 'sample flows bundle');
  requireString(root.schema, file, url, 'schema');
  requireArray(root.salts, file, url, 'salts');
  const oracleInfo = requireRecord(root.oracle, file, url, 'oracle');
  requireString(oracleInfo.sha256, file, url, 'oracle.sha256');

  const flows = requireArray(root.flows, file, url, 'flows');
  flows.forEach((flow, i) => {
    const flowPath = `flows[${i}]`;
    const entry = requireRecord(flow, file, url, flowPath);
    requireString(entry.id, file, url, `${flowPath}.id`);
    const flowKeyHex = requireString(
      entry.flow_key_hex,
      file,
      url,
      `${flowPath}.flow_key_hex`,
    );
    if (!/^[0-9a-f]{88}$/.test(flowKeyHex)) {
      invalid(
        file,
        url,
        `${flowPath}.flow_key_hex must be exactly 88 lowercase hex chars (got ${JSON.stringify(flowKeyHex)})`,
      );
    }
    requireRecord(entry.flow_key, file, url, `${flowPath}.flow_key`);
    const snapshots = requireArray(entry.snapshots, file, url, `${flowPath}.snapshots`);
    snapshots.forEach((snapshot, j) => {
      const snapPath = `${flowPath}.snapshots[${j}]`;
      const snap = requireRecord(snapshot, file, url, snapPath);
      const featureValues = requireArray(snap.features, file, url, `${snapPath}.features`, 30);
      featureValues.forEach((featureValue, k) => {
        requireFiniteNumber(featureValue, file, url, `${snapPath}.features[${k}]`);
      });
      const pktIdx = requireFiniteNumber(snap.pkt_idx, file, url, `${snapPath}.pkt_idx`);
      const evalStage = requireFiniteNumber(snap.eval_stage, file, url, `${snapPath}.eval_stage`);
      if (typeof snap.is_live_kernel_eval_point !== 'boolean') {
        invalid(file, url, `${snapPath}.is_live_kernel_eval_point must be a boolean`);
      }
      if (typeof snap.offline_short_flow_flush !== 'boolean') {
        invalid(file, url, `${snapPath}.offline_short_flow_flush must be a boolean`);
      }
      const dispatchStage = requireEnumValue(
        snap.kernel_dispatch_stage,
        ['early_pkt1', 'early_pkt3', 'window_first', 'window_periodic', 'none_unevaluated'],
        file,
        url,
        `${snapPath}.kernel_dispatch_stage`,
      );
      const hasMeta =
        (featureValues[21] as number) !== 0 ||
        (featureValues[22] as number) !== 0 ||
        (featureValues[23] as number) !== 0;
      const expectedDispatch =
        pktIdx === 1 && hasMeta
          ? 'early_pkt1'
          : pktIdx === 3
            ? 'early_pkt3'
            : pktIdx === 6
              ? 'window_first'
              : pktIdx > 6 && (pktIdx - 6) % 32 === 0
                ? 'window_periodic'
                : 'none_unevaluated';
      if (dispatchStage !== expectedDispatch) {
        invalid(
          file,
          url,
          `${snapPath}.kernel_dispatch_stage ${dispatchStage} disagrees with pkt_idx/features (${expectedDispatch})`,
        );
      }
      if (snap.is_live_kernel_eval_point !== (expectedDispatch !== 'none_unevaluated')) {
        invalid(file, url, `${snapPath}.is_live_kernel_eval_point disagrees with dispatch stage`);
      }
      const expectedFlush = pktIdx === 2 && evalStage === 2;
      if (snap.offline_short_flow_flush !== expectedFlush) {
        invalid(file, url, `${snapPath}.offline_short_flow_flush disagrees with pkt_idx/eval_stage`);
      }
      const oraclePath = `${snapPath}.oracle`;
      const snapOracle = requireRecord(snap.oracle, file, url, oraclePath);

      const tier05 = requireRecord(snapOracle.tier05, file, url, `${oraclePath}.tier05`);
      requireFiniteNumber(tier05.score, file, url, `${oraclePath}.tier05.score`);
      requireEnumValue(
        tier05.verdict,
        ['DROP', 'PASS_TO_NEXT'],
        file,
        url,
        `${oraclePath}.tier05.verdict`,
      );

      const tier1 = requireRecord(snapOracle.tier1, file, url, `${oraclePath}.tier1`);
      requireFiniteNumber(tier1.score, file, url, `${oraclePath}.tier1.score`);
      requireFiniteNumber(tier1.leaf_index, file, url, `${oraclePath}.tier1.leaf_index`);
      requireFiniteNumber(tier1.leaf_class, file, url, `${oraclePath}.tier1.leaf_class`);
      requireEnumValue(
        tier1.leaf_class_name,
        ['ESCALATE', 'CLEAR_BENIGN', 'CLEAR_ATTACK'],
        file,
        url,
        `${oraclePath}.tier1.leaf_class_name`,
      );

      const mlpOracle = requireRecord(
        snapOracle.tiny_mlp_int8,
        file,
        url,
        `${oraclePath}.tiny_mlp_int8`,
      );
      requireFiniteNumber(mlpOracle.score, file, url, `${oraclePath}.tiny_mlp_int8.score`);
      requireEnumValue(
        mlpOracle.verdict,
        ['DROP', 'PASS'],
        file,
        url,
        `${oraclePath}.tiny_mlp_int8.verdict`,
      );
      if (mlpOracle.quantized_input !== undefined) {
        if (!Array.isArray(mlpOracle.quantized_input)) {
          invalid(
            file,
            url,
            `${oraclePath}.tiny_mlp_int8.quantized_input must be an array (got ${describe(mlpOracle.quantized_input)})`,
          );
        }
        (mlpOracle.quantized_input as unknown[]).forEach((value, k) => {
          requireFiniteNumber(
            value,
            file,
            url,
            `${oraclePath}.tiny_mlp_int8.quantized_input[${k}]`,
          );
        });
      }
      if (mlpOracle.hidden_activations !== undefined) {
        if (!Array.isArray(mlpOracle.hidden_activations)) {
          invalid(
            file,
            url,
            `${oraclePath}.tiny_mlp_int8.hidden_activations must be an array (got ${describe(mlpOracle.hidden_activations)})`,
          );
        }
        (mlpOracle.hidden_activations as unknown[]).forEach((row, r) => {
          if (!Array.isArray(row)) {
            invalid(
              file,
              url,
              `${oraclePath}.tiny_mlp_int8.hidden_activations[${r}] must be an array (got ${describe(row)})`,
            );
          }
          (row as unknown[]).forEach((value, k) => {
            requireFiniteNumber(
              value,
              file,
              url,
              `${oraclePath}.tiny_mlp_int8.hidden_activations[${r}][${k}]`,
            );
          });
        });
      }

      const gbdtBySalt = requireRecord(
        snapOracle.gbdt_mtd_by_salt,
        file,
        url,
        `${oraclePath}.gbdt_mtd_by_salt`,
      );
      const gbdtEntries = Object.entries(gbdtBySalt);
      if (gbdtEntries.length === 0) {
        invalid(file, url, `${oraclePath}.gbdt_mtd_by_salt must be a non-empty object (got no entries)`);
      }
      for (const [saltHex, entryValue] of gbdtEntries) {
        const entryPath = `${oraclePath}.gbdt_mtd_by_salt.${saltHex}`;
        const entry = requireRecord(entryValue, file, url, entryPath);
        requireFiniteNumber(entry.score, file, url, `${entryPath}.score`);
        requireFiniteNumber(
          entry.weighted_numerator,
          file,
          url,
          `${entryPath}.weighted_numerator`,
        );
        requireFiniteNumber(entry.flow_hash_u32, file, url, `${entryPath}.flow_hash_u32`);
        requireFiniteNumber(entry.primary_expert, file, url, `${entryPath}.primary_expert`);
        requireEnumValue(entry.verdict, ['DROP', 'PASS'], file, url, `${entryPath}.verdict`);
        requireFiniteNumberArray(entry.expert_order, file, url, `${entryPath}.expert_order`);
        requireFiniteNumberArray(entry.expert_scores, file, url, `${entryPath}.expert_scores`);
      }

      const cascadeBySalt = requireRecord(
        snapOracle.cascade_by_salt,
        file,
        url,
        `${oraclePath}.cascade_by_salt`,
      );
      const cascadeEntries = Object.entries(cascadeBySalt);
      if (cascadeEntries.length === 0) {
        invalid(file, url, `${oraclePath}.cascade_by_salt must be a non-empty object (got no entries)`);
      }
      for (const [saltHex, entryValue] of cascadeEntries) {
        const entryPath = `${oraclePath}.cascade_by_salt.${saltHex}`;
        const entry = requireRecord(entryValue, file, url, entryPath);
        for (const slot of ['gbdt', 'mlp'] as const) {
          const slotPath = `${entryPath}.${slot}`;
          const slotEntry = requireRecord(entry[slot], file, url, slotPath);
          requireEnumValue(
            slotEntry.verdict,
            ['XDP_DROP', 'XDP_PASS'],
            file,
            url,
            `${slotPath}.verdict`,
          );
          requireEnumValue(
            slotEntry.terminal_stage,
            ['tier05', 'tier1', 'tier2_gbdt', 'tier2_mlp'],
            file,
            url,
            `${slotPath}.terminal_stage`,
          );
        }
      }

      const kernelLiveBySalt = requireRecord(
        snapOracle.kernel_live_by_salt,
        file,
        url,
        `${oraclePath}.kernel_live_by_salt`,
      );
      const kernelLiveEntries = Object.entries(kernelLiveBySalt);
      if (kernelLiveEntries.length === 0) {
        invalid(
          file,
          url,
          `${oraclePath}.kernel_live_by_salt must be a non-empty object (got no entries)`,
        );
      }
      for (const [saltHex, entryValue] of kernelLiveEntries) {
        const entryPath = `${oraclePath}.kernel_live_by_salt.${saltHex}`;
        const entry = requireRecord(entryValue, file, url, entryPath);
        for (const slot of ['gbdt', 'mlp'] as const) {
          const slotPath = `${entryPath}.${slot}`;
          const slotEntry = requireRecord(entry[slot], file, url, slotPath);
          requireEnumValue(
            slotEntry.verdict,
            ['XDP_DROP', 'XDP_PASS'],
            file,
            url,
            `${slotPath}.verdict`,
          );
          requireEnumValue(
            slotEntry.terminal_stage,
            [
              'entry_cached_drop',
              'entry_cached_pass',
              'entry_unevaluated_pass',
              'tier05',
              'tier1',
              'tier2_gbdt',
              'tier2_mlp',
            ],
            file,
            url,
            `${slotPath}.terminal_stage`,
          );
          if (!Array.isArray(slotEntry.stages_executed)) {
            invalid(
              file,
              url,
              `${slotPath}.stages_executed must be an array (got ${describe(slotEntry.stages_executed)})`,
            );
          }
          const stages = slotEntry.stages_executed as unknown[];
          for (const stage of stages) {
            if (
              stage !== 'tier05' &&
              stage !== 'tier1' &&
              stage !== 'tier2_gbdt' &&
              stage !== 'tier2_mlp'
            ) {
              invalid(file, url, `${slotPath}.stages_executed contains invalid stage ${JSON.stringify(stage)}`);
            }
          }
          const reached = requireRecord(slotEntry.reached, file, url, `${slotPath}.reached`);
          for (const stage of ['tier05', 'tier1', 'tier2_gbdt', 'tier2_mlp']) {
            if (typeof reached[stage] !== 'boolean') {
              invalid(file, url, `${slotPath}.reached.${stage} must be a boolean`);
            }
          }
          requireEnumValue(
            slotEntry.flow_verdict_before,
            ['NONE', 'BLOCK', 'CLEAR_BENIGN'],
            file,
            url,
            `${slotPath}.flow_verdict_before`,
          );
          requireEnumValue(
            slotEntry.flow_verdict_after,
            ['NONE', 'BLOCK', 'CLEAR_BENIGN'],
            file,
            url,
            `${slotPath}.flow_verdict_after`,
          );
          for (const field of [
            'primary_expert',
            'flow_hash_u32',
            'tier05_score',
            'tier1_leaf_class',
            'tier1_score',
            'tier2_score',
          ]) {
            const value = slotEntry[field];
            if (value !== null && (typeof value !== 'number' || !Number.isFinite(value))) {
              invalid(file, url, `${slotPath}.${field} must be a finite number or null`);
            }
          }
        }
      }
    });
  });
}

export interface UseOrthoGuardDataOptions {
  /**
   * When false, no fetch is issued (preloaded/injected data is used by the
   * caller instead). Defaults to true.
   */
  enabled?: boolean;
}

export function useOrthoGuardData(
  optionsOrEnabled: boolean | UseOrthoGuardDataOptions = {},
): UseOrthoGuardDataResult {
  const enabled =
    typeof optionsOrEnabled === 'boolean'
      ? optionsOrEnabled
      : (optionsOrEnabled.enabled ?? true);
  const [data, setData] = useState<OrthoGuardData | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const refetch = useCallback(() => {
    setReloadKey((key) => key + 1);
  }, []);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      setError(null);
      return undefined;
    }
    const controller = new AbortController();
    let cancelled = false;

    setLoading(true);
    setError(null);

    Promise.all([
      fetchJson<ModelsV2Bundle>(ORTHOGUARD_DATA_URLS.models, controller.signal),
      fetchJson<ReceiptsSummary>(ORTHOGUARD_DATA_URLS.receipts, controller.signal),
      fetchJson<SampleFlowsBundle>(ORTHOGUARD_DATA_URLS.sampleFlows, controller.signal),
    ])
      .then(([models, receipts, sampleFlows]) => {
        if (cancelled || controller.signal.aborted) return;
        validateModelsV2Bundle(models, ORTHOGUARD_DATA_URLS.models);
        validateReceiptsSummary(receipts, ORTHOGUARD_DATA_URLS.receipts);
        validateSampleFlowsBundle(sampleFlows, ORTHOGUARD_DATA_URLS.sampleFlows);
        setData({ models, receipts, sampleFlows });
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        setData(null);
        setError(err instanceof Error ? err.message : String(err));
        setLoading(false);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [enabled, reloadKey]);

  return { data, loading, error, refetch };
}

export default useOrthoGuardData;
