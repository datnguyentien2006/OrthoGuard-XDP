import { simulateKernelFlow } from './ogEval';
import type {
  ActiveSlot,
  KernelFlowSimulationResult,
  KernelPacketResult,
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlow,
  SampleSnapshot,
} from './ogTypes';

export interface KernelReplayForFlowResult {
  snapshotIndex: number;
  snapshot: SampleSnapshot;
  replay: KernelFlowSimulationResult;
  step: KernelPacketResult | null;
}

/**
 * Replay a sample flow chronologically in the live kernel model. Prior
 * snapshots use their pristine vectors; the selected snapshot uses the
 * effective (possibly edited) 30-feature vector.
 */
export function buildKernelReplayForFlow(
  bundle: ModelsV2Bundle | null,
  flow: SampleFlow | null | undefined,
  snapshotIndex: number,
  effectiveFeatures: readonly number[] | null,
  opts: {
    creationSalt?: number;
    currentEpochSalt?: number;
    activeSlot: ActiveSlot;
    receipts?: ReceiptsSummary | null;
  },
): KernelReplayForFlowResult | null {
  if (!bundle || !flow || flow.snapshots.length === 0) return null;
  const clamped = Math.min(
    Math.max(Math.trunc(snapshotIndex) || 0, 0),
    flow.snapshots.length - 1,
  );
  const snapshot = flow.snapshots[clamped];
  if (!snapshot) return null;
  const selectedFeatures =
    effectiveFeatures && effectiveFeatures.length === 30
      ? effectiveFeatures
      : snapshot.features;
  const snapshots = flow.snapshots.map((snap, i) => ({
    pkt_idx: snap.pkt_idx,
    eval_stage: snap.eval_stage,
    features: i === clamped ? selectedFeatures : snap.features,
  }));
  const replay = simulateKernelFlow(bundle, snapshots, {
    creationSalt: opts.creationSalt ?? 0,
    currentEpochSalt: opts.currentEpochSalt ?? 0,
    activeSlot: opts.activeSlot,
    flowKey: flow.flow_key_hex,
    receipts: opts.receipts ?? undefined,
  });
  return {
    snapshotIndex: clamped,
    snapshot,
    replay,
    step: replay.steps[clamped] ?? null,
  };
}
