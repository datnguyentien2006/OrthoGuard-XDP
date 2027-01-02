import type { ReactNode } from 'react';
import type {
  ActiveSlot,
  BatchExecutionMode,
  BatchSampleOutcome,
  HoldoutSample,
  KernelDispatchStage,
  PerturbationLevel,
} from '../engine/ogTypes';

export type Mode = BatchExecutionMode;
export type Slot = ActiveSlot;
export type Lvl = PerturbationLevel;

export interface InspectedSample {
  id: string;
  family: string;
  subtype: string;
  groundTruth: 0 | 1;
  features: number[];
  perturbedFeatures?: number[];
  baseFeatures?: number[];
  flowKeyHex: string;
  pktIdx: number;
  evalStage: number;
  kernelDispatchStage: KernelDispatchStage;
  isLiveKernelEvalPoint: boolean;
  outcome?: BatchSampleOutcome['outcome'];
  isBoundary?: boolean;
  marginToThreshold?: number | null;
  terminalStage?: string;
  cascadeVerdict?: 'XDP_DROP' | 'XDP_PASS';
  scores?: BatchSampleOutcome['scores'];
  activeSlot: Slot;
  epochSalt: number;
  executionMode: Mode;
  source: 'holdout' | 'perturbation';
  seed?: number;
  seedHex?: string;
  perturbationLevel?: Lvl;
  baseSampleId?: string;
}

export const FILTERS = ['All', 'TP', 'FP', 'TN', 'FN', 'Boundary'] as const;
export const FAMO = [
  'benign',
  'availability_dos',
  'confidentiality_exfil_c2',
  'integrity_scan_abuse',
] as const;
export const MODES: readonly (readonly [Mode, string])[] = [
  ['offline_cascade', 'Offline Full-Cascade'],
  ['live_kernel', 'Live Kernel Single-Packet'],
];
export const SEED0 = 0x9e3779b9;
export const SM = '#52525B';
export const SP = '#15803D';
export const SD = '#B91C1C';
export const SA = '#B45309';
export const SB = '#A1A1AA';
export const SK = '#0F172A';

export const FI = (v: number): string => Math.trunc(v).toLocaleString('en-US');
export const FR = (v: number | null): string => (v === null ? '—' : v.toFixed(4));
export const F6 = (v: number | null): string => (v === null ? '' : v.toFixed(6));
export const F4 = (v: number | null): string => (v === null ? '' : v.toFixed(4));
export const FSI = (v: number): string => {
  const n = Math.trunc(v);
  return n > 0 ? `+${FI(n)}` : FI(n);
};
export const FSR = (v: number | null): string =>
  v === null ? '—' : v > 0 ? `+${v.toFixed(4)}` : v.toFixed(4);
export const hx = (s: number): string => `0x${(s >>> 0).toString(16).padStart(8, '0')}`;
export const ps = (tx: string): number | null => {
  const b = tx.trim().toLowerCase().replace(/^0x/, '');
  return /^[0-9a-f]{1,8}$/.test(b) ? parseInt(b, 16) >>> 0 : null;
};
export function att<T>(f: () => T): { result: T | null; error: string | null } {
  try {
    return { result: f(), error: null };
  } catch (e) {
    return { result: null, error: e instanceof Error ? e.message : String(e) };
  }
}
export const PILL: Record<string, string> = {
  TP: 'og-pill-pass',
  FP: 'og-pill-warn',
  FN: 'og-pill-drop',
  TN: 'og-pill-neutral',
};
export const emsg = (e: string | null): string => `Computation failed: ${e ?? '—'}`;
export const TH = (hs: string[]): ReactNode => hs.map((h) => <th key={h}>{h}</th>);
export const TD = (vs: ReactNode[]): ReactNode =>
  vs.map((v, i) => <td key={i}>{v}</td>);
export interface RCr {
  total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  recall: number | null;
  fpr: number | null;
  precision: number | null;
}
export const RC = (r: RCr): ReactNode => (
  <>
    {TD([r.total, r.tp, r.fp, r.tn, r.fn].map(FI))}
    {TD([r.recall, r.fpr, r.precision].map(FR))}
  </>
);
export function Seg({
  a,
  on,
  click,
  al,
  children,
}: {
  a: [string, string];
  on: boolean;
  click: () => void;
  al?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      {...({ [a[0]]: a[1] } as Record<string, string>)}
      aria-pressed={on}
      aria-label={al}
      onClick={click}
      className={`og-seg${on ? ' og-seg-on' : ''}`}
    >
      {children}
    </button>
  );
}
export const Grp = ({ l, c }: { l: string; c: ReactNode }) => (
  <div role="group" aria-label={l}>
    <span className="og-lb">{l}</span>
    <div className="og-sr">{c}</div>
  </div>
);

export const BASE_STYLE = { background: 'none', border: 0, textAlign: 'left' as const, width: '100%' };

export function makeInspected(
  s: HoldoutSample,
  source: InspectedSample['source'],
  slot: Slot,
  salt: number,
  mode: Mode,
  outcome?: BatchSampleOutcome,
  extra: Partial<InspectedSample> = {},
): InspectedSample {
  const r: InspectedSample = {
    id: s.id,
    family: s.family,
    subtype: s.subtype,
    groundTruth: s.ground_truth,
    features: [...s.features],
    flowKeyHex: s.flow_key_hex,
    pktIdx: s.pkt_idx,
    evalStage: s.eval_stage,
    kernelDispatchStage: s.kernel_dispatch_stage,
    isLiveKernelEvalPoint: s.is_live_kernel_eval_point,
    activeSlot: slot,
    epochSalt: salt >>> 0,
    executionMode: mode,
    source,
    ...extra,
  };
  if (outcome) {
    r.outcome = outcome.outcome;
    r.isBoundary = outcome.isBoundary;
    r.marginToThreshold = outcome.marginToThreshold;
    r.terminalStage = outcome.terminalStage;
    r.scores = outcome.scores;
    r.cascadeVerdict =
      outcome.outcome === 'TP' || outcome.outcome === 'FP' ? 'XDP_DROP' : 'XDP_PASS';
  }
  return r;
}
