import { useEffect, useMemo, useState } from 'react';
import { Activity, ArrowRight, RefreshCw, ShieldCheck } from 'lucide-react';
import { evalGbdtMtd, runKernelPacket } from '../engine/ogEval';
import type {
  ActiveSlot,
  ActiveTreeId,
  EvalGbdtMtdResult,
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlowsBundle,
} from '../engine/ogTypes';
import type { Locale } from '../i18n/copy';

/**
 * MTD epoch-salt sandbox (controlled, bilingual EN/VI).
 *
 * Models BOTH real kernel behaviors side by side:
 *  - Existing flow (flow-sticky): expert_id is assigned once from
 *    hash(flow_key, creationSalt) at flow creation and never changes while
 *    the epoch salt rotates (og_xdp_v2.bpf.c:157-159, :558).
 *  - New flow after rotation: hashed under the rotated current epoch salt,
 *    re-picking the primary expert and the 24:13:13 weights (og_v2_ctl.c).
 */

export interface MtdSaltSandboxProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  receipts: ReceiptsSummary | null;
  sampleFlows: SampleFlowsBundle | null;
  selectedFlowId: string | null;
  snapshotIndex: number;
  features: readonly number[] | null;
  epochSalt: number;
  creationSalt: number;
  activeSlot: ActiveSlot;
  onEpochSaltChange: (salt: number) => void;
}

const SALT_ZERO = 0;
const SALT_ROTATED = 0x3c6ef372;
const KEEPALIVE_FLOW_ID = 'benign_http_keepalive';

interface SandboxCopy {
  title: string;
  subtitle: string;
  saltNow: string;
  saltCreation: string;
  rotate: string;
  rotateHint: string;
  customHexLabel: string;
  customHexPlaceholder: string;
  applySalt: string;
  invalidHex: string;
  reloadsLabel: string;
  reloadsHint: string;
  reloadsFallback: string;
  reloadsUnit: string;
  primaryShift: string;
  shiftChanged: string;
  shiftSame: string;
  flowHash: string;
  expertOrder: string;
  weightsNote: string;
  weightedScore: string;
  weightedNumerator: string;
  delta: string;
  before: string;
  after: string;
  existingFlowTitle: string;
  existingFlowBadge: string;
  existingFlowHint: string;
  existingPinned: string;
  existingCreationSalt: string;
  existingEpochContext: (salt: string) => string;
  newFlowTitle: string;
  newFlowBadge: string;
  newFlowHint: string;
  newFlowShift: string;
  existingUnchangedNote: string;
  weightedContribution: string;
  contributionBefore: string;
  contributionAfter: string;
  contributionDelta: string;
  expertsTitle: (nExperts: number, nTrees: number) => string;
  expertsHint: (nTrees: number) => string;
  expertPrimaryTemplate: (w: string) => string;
  expertOtherTemplate: (w: string) => string;
  treeVote: string;
  leaf: string;
  activeTreesTitle: string;
  activeTreesHint: (nExperts: number, nTrees: number, primaryWeight: string, otherWeight: string) => string;
  rolePrimary: string;
  roleOther: string;
  keepaliveTitle: string;
  keepaliveHint: (tau: string) => string;
  keepalivePass: string;
  keepaliveDrop: string;
  keepaliveTier05Only: string;
  keepaliveNotReached: (stage: string) => string;
  keepaliveTier2OnlyNote: string;
  tauLabel: string;
  scoreFormula: (divisor: string, verdict: string, tau: string) => string;
  snapshotLabel: string;
  selectedFlow: string;
  activeSlotLabel: string;
  previewNote: string;
  waitingData: string;
  noKeepalive: string;
}

const COPY: Record<Locale, SandboxCopy> = {
  en: {
    title: 'MTD epoch-salt sandbox',
    subtitle:
      'Rotate the epoch salt: an existing flow keeps its flow-sticky expert_id from creationSalt, while a new flow is re-hashed under the rotated current salt — with zero program reloads.',
    saltNow: 'current salt',
    saltCreation: 'creation salt',
    rotate: 'Rotate Epoch Salt',
    rotateHint: '0 → 0x3c6ef372 → random u32 → 0 …',
    customHexLabel: 'Custom salt (hex)',
    customHexPlaceholder: '0x3c6ef372',
    applySalt: 'Apply salt',
    invalidHex: 'Enter 1–8 hex digits, e.g. 0x3c6ef372.',
    reloadsLabel: 'Program reloads — rotation + swap',
    reloadsHint: 'live_redteam r5 + r6 reloads from receipts_summary.json',
    reloadsFallback: 'waiting for complete r5 + r6 reload values',
    reloadsUnit: 'reloads',
    primaryShift: 'Primary-expert shift',
    shiftChanged: 'shifted',
    shiftSame: 'unchanged',
    flowHash: 'flow hash',
    expertOrder: 'expert order',
    weightsNote: 'weights use the shipped 24:13:13 ÷ 50 constants · primary expert = flowHash mod 3',
    weightedScore: 'weighted score',
    weightedNumerator: 'weighted numerator',
    delta: 'Δ after − before',
    before: 'before',
    after: 'after',
    existingFlowTitle: 'Existing flow — Flow-Sticky (og_xdp_v2.bpf.c:157-159)',
    existingFlowBadge: 'expert_id FIXED at creation',
    existingFlowHint:
      'expert_id is assigned once at flow creation from hash(flow_key, creationSalt); rotating the epoch salt does NOT touch active flows.',
    existingPinned: 'pinned expert_id',
    existingCreationSalt: 'creation salt (pinned)',
    existingEpochContext: (salt) =>
      `Unaffected by epoch rotation to ${salt}; this existing flow stays pinned to its creation salt.`,
    newFlowTitle: 'New flow after salt rotation (og_v2_ctl.c:32-37)',
    newFlowBadge: 're-hashed under current epoch salt',
    newFlowHint:
      'A flow created after the rotation is hashed with the current epoch salt: primary expert, weights and weighted score change immediately.',
    newFlowShift: 'New-flow primary',
    existingUnchangedNote:
      'Existing flow: same expert_id, same weighted numerator, same weighted score — 0 disruption to active flows, 0 program reloads.',
    weightedContribution: 'Signed weighted contributions (w_i × score_i)',
    contributionBefore: 'before (creation salt)',
    contributionAfter: 'after (current salt)',
    contributionDelta: 'Δ contribution',
    expertsTitle: (nExperts, nTrees) => `${nExperts} experts × ${nTrees} trees — integer votes (new flow under current salt)`,
    expertsHint: (nTrees) =>
      `Each tree casts its integer leaf_score; the expert score is the sum of its ${nTrees} trees.`,
    expertPrimaryTemplate: (w) => `primary · w${w}`,
    expertOtherTemplate: (w) => `other · w${w}`,
    treeVote: 'tree',
    leaf: 'leaf',
    activeTreesTitle: 'Active tree sequence (activeTreeIds)',
    activeTreesHint: (_nExperts, nTrees, primaryWeight, otherWeight) =>
      `Voting order: expertOrder × tree 0..${nTrees - 1} — primary trees at w${primaryWeight}, other trees at w${otherWeight}.`,
    rolePrimary: 'primary',
    roleOther: 'other',
    keepaliveTitle: 'Benign HTTP keep-alive check — flow-sticky live kernel replay at creation salt',
    keepaliveHint: (tau) =>
      `benign_http_keepalive snapshots replayed through the live kernel packet-stage gating at the pinned creation salt; rotating the epoch salt never re-scores this existing flow. Only snapshots that actually reach Tier-2 GBDT-MTD are scored against τ ${tau}.`,
    keepalivePass: 'PASS — stays benign',
    keepaliveDrop: 'DROP — benign traffic would be blocked',
    keepaliveTier05Only: 'Tier-0.5 only (Tier-2 not reached in live kernel)',
    keepaliveNotReached: (stage) => `Tier-2 not reached in live kernel (terminal: ${stage})`,
    keepaliveTier2OnlyNote:
      'Only pkt 38 and pkt 70 reach Tier-2 GBDT-MTD in the live kernel; pkt 3 runs Tier-0.5 only.',
    tauLabel: 'τ₂ GBDT',
    scoreFormula: (divisor, verdict, tau) =>
      `score = floor(weighted numerator ÷ ${divisor}) · ${verdict} vs τ ${tau}`,
    snapshotLabel: 'snapshot',
    selectedFlow: 'selected flow',
    activeSlotLabel: 'active Tier-2 slot',
    previewNote:
      'The MLP slot is active — this sandbox previews the GBDT-MTD vote only; it does not change the cascade verdict.',
    waitingData:
      'Waiting for the model bundle and a 30-feature vector — the live salt vote starts as soon as both are available.',
    noKeepalive: 'benign_http_keepalive sample flow not loaded.',
  },
  vi: {
    title: 'Sandbox epoch-salt MTD',
    subtitle:
      'Xoay epoch salt: flow đang tồn tại giữ expert_id dính theo creationSalt, còn flow mới được băm lại theo salt hiện tại — với 0 lần reload chương trình.',
    saltNow: 'salt hiện tại',
    saltCreation: 'salt lúc tạo',
    rotate: 'Xoay Epoch Salt',
    rotateHint: '0 → 0x3c6ef372 → u32 ngẫu nhiên → 0 …',
    customHexLabel: 'Salt tuỳ chỉnh (hex)',
    customHexPlaceholder: '0x3c6ef372',
    applySalt: 'Áp dụng salt',
    invalidHex: 'Nhập 1–8 chữ số hex, ví dụ 0x3c6ef372.',
    reloadsLabel: 'Reload chương trình — rotation + swap',
    reloadsHint: 'reloads live_redteam r5 + r6 từ receipts_summary.json',
    reloadsFallback: 'đang chờ đủ giá trị reload r5 + r6',
    reloadsUnit: 'lần reload',
    primaryShift: 'Dịch chuyển expert chính',
    shiftChanged: 'đã dịch',
    shiftSame: 'không đổi',
    flowHash: 'flow hash',
    expertOrder: 'thứ tự expert',
    weightsNote: 'trọng số theo hằng số đã ship 24:13:13 ÷ 50 · expert chính = flowHash mod 3',
    weightedScore: 'điểm có trọng số',
    weightedNumerator: 'tử số có trọng số',
    delta: 'Δ sau − trước',
    before: 'trước',
    after: 'sau',
    existingFlowTitle: 'Flow đang tồn tại — Flow-Sticky (og_xdp_v2.bpf.c:157-159)',
    existingFlowBadge: 'expert_id CỐ ĐỊNH từ lúc tạo',
    existingFlowHint:
      'expert_id được gán một lần lúc tạo flow từ hash(flow_key, creationSalt); xoay epoch salt KHÔNG tác động flow đang hoạt động.',
    existingPinned: 'expert_id được ghim',
    existingCreationSalt: 'salt lúc tạo (ghim)',
    existingEpochContext: (salt) =>
      `Không bị ảnh hưởng bởi xoay epoch salt tới ${salt}; flow đang tồn tại vẫn ghim theo salt lúc tạo.`,
    newFlowTitle: 'Flow mới sau khi xoay salt (og_v2_ctl.c:32-37)',
    newFlowBadge: 'băm lại theo epoch salt hiện tại',
    newFlowHint:
      'Flow tạo sau khi xoay được băm bằng epoch salt hiện tại: expert chính, trọng số và điểm có trọng số đổi ngay.',
    newFlowShift: 'Expert chính của flow mới',
    existingUnchangedNote:
      'Flow đang tồn tại: cùng expert_id, cùng tử số có trọng số, cùng điểm có trọng số — 0 gián đoạn cho flow đang hoạt động, 0 reload chương trình.',
    weightedContribution: 'Đóng góp có trọng số có dấu (w_i × score_i)',
    contributionBefore: 'trước (salt lúc tạo)',
    contributionAfter: 'sau (salt hiện tại)',
    contributionDelta: 'Δ đóng góp',
    expertsTitle: (nExperts, nTrees) => `${nExperts} experts × ${nTrees} cây — phiếu nguyên (flow mới dưới salt hiện tại)`,
    expertsHint: (nTrees) =>
      `Mỗi cây bỏ phiếu bằng leaf_score nguyên của lá; điểm expert là tổng của ${nTrees} cây.`,
    expertPrimaryTemplate: (w) => `chính · w${w}`,
    expertOtherTemplate: (w) => `phụ · w${w}`,
    treeVote: 'cây',
    leaf: 'lá',
    activeTreesTitle: 'Chuỗi cây hoạt động (activeTreeIds)',
    activeTreesHint: (_nExperts, nTrees, primaryWeight, otherWeight) =>
      `Thứ tự bỏ phiếu: expertOrder × cây 0..${nTrees - 1} — cây chính ở w${primaryWeight}, cây phụ ở w${otherWeight}.`,
    rolePrimary: 'chính',
    roleOther: 'phụ',
    keepaliveTitle: 'Kiểm tra HTTP keep-alive lành tính — replay kernel trực tiếp flow-sticky theo salt lúc tạo',
    keepaliveHint: (tau) =>
      `Các snapshot benign_http_keepalive phát lại qua packet-stage gating của kernel trực tiếp theo salt lúc tạo được ghim; xoay epoch salt không chấm lại flow đang tồn tại này. Chỉ snapshot thực sự tới Tier-2 GBDT-MTD mới được chấm so với τ ${tau}.`,
    keepalivePass: 'PASS — vẫn lành tính',
    keepaliveDrop: 'DROP — sẽ chặn nhầm traffic lành tính',
    keepaliveTier05Only: 'Chỉ Tier-0.5 (Tier-2 không được chạm tới trong kernel trực tiếp)',
    keepaliveNotReached: (stage) => `Tier-2 không được chạm tới trong kernel trực tiếp (kết thúc: ${stage})`,
    keepaliveTier2OnlyNote:
      'Chỉ pkt 38 và pkt 70 tới Tier-2 GBDT-MTD trong kernel trực tiếp; pkt 3 chỉ chạy Tier-0.5.',
    tauLabel: 'τ₂ GBDT',
    scoreFormula: (divisor, verdict, tau) =>
      `score = floor(tử số có trọng số ÷ ${divisor}) · ${verdict} so với τ ${tau}`,
    snapshotLabel: 'snapshot',
    selectedFlow: 'flow đã chọn',
    activeSlotLabel: 'slot Tier-2 hoạt động',
    previewNote:
      'Slot MLP đang hoạt động — sandbox chỉ xem trước phiếu GBDT-MTD; không đổi phán quyết cascade.',
    waitingData:
      'Đang chờ bundle mô hình và vector 30 feature — phiếu salt trực tiếp bắt đầu ngay khi cả hai sẵn sàng.',
    noKeepalive: 'Chưa tải flow mẫu benign_http_keepalive.',
  },
};

function hex32(value: number): string {
  return `0x${(value >>> 0).toString(16).padStart(8, '0')}`;
}

function formatInt(value: number): string {
  return Math.trunc(value).toLocaleString('en-US');
}

function formatSigned(value: number): string {
  const n = Math.trunc(value);
  return n > 0 ? `+${formatInt(n)}` : formatInt(n);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** Strictly require BOTH r5 and r6 finite reload counts; never a partial sum. */
function reloadsTotal(receipts: ReceiptsSummary | null): number | null {
  const live = receipts?.['live_redteam'];
  if (!isRecord(live)) return null;
  let total = 0;
  for (const key of ['r5', 'r6'] as const) {
    const scenario = live[key];
    if (!isRecord(scenario)) return null;
    const reloads = scenario['reloads'];
    if (typeof reloads !== 'number' || !Number.isFinite(reloads) || reloads < 0) {
      return null;
    }
    total += reloads;
  }
  return total;
}

function randomU32(exclude: readonly number[]): number {
  const banned = new Set(exclude.map((v) => v >>> 0));
  for (let attempt = 0; attempt < 8; attempt++) {
    let candidate: number;
    const cryptoObj = globalThis.crypto;
    if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
      const buf = new Uint32Array(1);
      cryptoObj.getRandomValues(buf);
      candidate = (buf[0] ?? 0) >>> 0;
    } else {
      candidate = Math.floor(Math.random() * 4294967296) >>> 0;
    }
    if (!banned.has(candidate)) return candidate;
  }
  return 0x9e3779b9 >>> 0;
}

function parseSaltHex(text: string): number | null {
  const trimmed = text.trim().toLowerCase();
  const body = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed;
  if (!/^[0-9a-f]{1,8}$/.test(body)) return null;
  return Number.parseInt(body, 16) >>> 0;
}

interface KeepaliveRow {
  key: string;
  label: string;
  pktIdx: number;
  kind: 'tier2' | 'not_reached';
  score: number | null;
  primary: number | null;
  verdict: string | null;
  tier05Score: number | null;
  tier05Verdict: string | null;
  terminalStage: string | null;
}

function weightOf(result: EvalGbdtMtdResult, expertIndex: number): number {
  const pos = result.expertOrder.indexOf(expertIndex);
  if (pos < 0) return 0;
  return result.expertWeights[pos] ?? 0;
}

function SignedBar({
  value,
  maxAbs,
  positiveClass,
}: {
  value: number;
  maxAbs: number;
  positiveClass: string;
}) {
  const pct = maxAbs > 0 ? Math.min(50, (Math.abs(value) / maxAbs) * 50) : 0;
  return (
    <div className="relative h-2 overflow-hidden rounded bg-[#111827]" aria-hidden="true">
      <span className="absolute inset-y-0 left-1/2 w-px bg-slate-600" />
      <span
        className={`absolute inset-y-0 rounded ${value >= 0 ? positiveClass : 'bg-red-400'}`}
        style={
          value >= 0
            ? { left: '50%', width: `${pct.toFixed(1)}%` }
            : { right: '50%', width: `${pct.toFixed(1)}%` }
        }
      />
    </div>
  );
}

export function MtdSaltSandbox({
  lang,
  bundle,
  receipts,
  sampleFlows,
  selectedFlowId,
  snapshotIndex,
  features,
  epochSalt,
  creationSalt,
  activeSlot,
  onEpochSaltChange,
}: MtdSaltSandboxProps) {
  const t = COPY[lang] ?? COPY.en;
  const saltNow = epochSalt >>> 0;
  const saltCreated = creationSalt >>> 0;

  const [customHex, setCustomHex] = useState<string>(hex32(saltNow));
  const [hexErrorKey, setHexErrorKey] = useState<'invalidHex' | null>(null);
  const hexError = hexErrorKey ? t[hexErrorKey] : null;

  useEffect(() => {
    setCustomHex(hex32(saltNow));
    setHexErrorKey(null);
  }, [saltNow]);

  const flows = useMemo(() => sampleFlows?.flows ?? [], [sampleFlows]);
  const selectedFlow =
    flows.find((flow) => flow.id === selectedFlowId) ?? flows[0] ?? null;
  const clampedSnapshot =
    selectedFlow && selectedFlow.snapshots.length > 0
      ? Math.min(
          Math.max(Math.trunc(snapshotIndex) || 0, 0),
          selectedFlow.snapshots.length - 1,
        )
      : 0;

  const hasFeatures = features !== null && features.length === 30;
  const flowKeyHex = selectedFlow?.flow_key_hex ?? null;

  const evalAtSalt = (salt: number): EvalGbdtMtdResult | null => {
    if (!bundle || !hasFeatures || flowKeyHex === null) return null;
    return evalGbdtMtd(
      bundle,
      features as readonly number[],
      salt >>> 0,
      flowKeyHex,
    );
  };

  const after = useMemo<EvalGbdtMtdResult | null>(
    () => evalAtSalt(saltNow),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [bundle, hasFeatures, features, saltNow, flowKeyHex],
  );
  const before = useMemo<EvalGbdtMtdResult | null>(
    () => evalAtSalt(saltCreated),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [bundle, hasFeatures, features, saltCreated, flowKeyHex],
  );

  const tauGbdt = bundle?.thresholds.tau_2_gbdt;
  const divisor = bundle?.gbdt_mtd.divisor;
  const nExperts = bundle?.gbdt_mtd.n_experts ?? after?.expertScores.length ?? 0;
  const nTreesPerExpert = bundle?.gbdt_mtd.n_trees_per_expert ?? 0;
  const weights = bundle?.gbdt_mtd.weights ?? [];
  const primaryWeight = weights[0];
  const otherWeight = weights[1];

  const reloads = reloadsTotal(receipts);

  const keepaliveRows = useMemo<KeepaliveRow[]>(() => {
    const keepalive = flows.find((flow) => flow.id === KEEPALIVE_FLOW_ID);
    if (!bundle || !keepalive) return [];
    const rows: KeepaliveRow[] = [];
    let priorFlowVerdict: 'NONE' | 'BLOCK' | 'CLEAR_BENIGN' = 'NONE';
    keepalive.snapshots.forEach((snap, i) => {
      const key = `${keepalive.id}-${snap.pkt_idx}-${snap.eval_stage}-${i}`;
      const isEarlyPacket = snap.pkt_idx === 1 || snap.pkt_idx === 3;
      if (isEarlyPacket) {
        // Early packet: route through the exact kernel packet dispatcher
        // (cleartext gate, cache short-circuits, Tier-0.5 only). No Tier-2 /
        // GBDT-MTD survival row is emitted for an early packet.
        const step = runKernelPacket(bundle, snap.features, {
          pktIdx: snap.pkt_idx,
          evalStage: snap.eval_stage,
          priorFlowVerdict,
          creationSalt: saltCreated,
          currentEpochSalt: saltNow,
          activeSlot: 'gbdt',
          flowKey: keepalive.flow_key_hex,
        });
        priorFlowVerdict = step.nextFlowVerdict;
        rows.push({
          key,
          label: snap.label,
          pktIdx: snap.pkt_idx,
          kind: 'not_reached',
          score: null,
          primary: null,
          verdict: null,
          tier05Score: step.tier05?.score ?? null,
          tier05Verdict: step.tier05?.verdict ?? null,
          terminalStage: step.terminalStage,
        });
        return;
      }
      // Window packet (pkt 6 / periodic): run the live kernel step; Tier-2
      // GBDT-MTD survival is checked only when Tier-1 actually escalates.
      const step = runKernelPacket(bundle, snap.features, {
        pktIdx: snap.pkt_idx,
        evalStage: snap.eval_stage,
        priorFlowVerdict,
        creationSalt: saltCreated,
        currentEpochSalt: saltNow,
        activeSlot: 'gbdt',
        flowKey: keepalive.flow_key_hex,
      });
      priorFlowVerdict = step.nextFlowVerdict;
      const reachesTier2 = step.reached.tier2_gbdt && step.gbdtMtd !== undefined;
      if (reachesTier2 && step.gbdtMtd) {
        rows.push({
          key,
          label: snap.label,
          pktIdx: snap.pkt_idx,
          kind: 'tier2',
          score: step.gbdtMtd.score,
          primary: step.gbdtMtd.primaryExpert,
          verdict: step.gbdtMtd.verdict,
          tier05Score: null,
          tier05Verdict: null,
          terminalStage: step.terminalStage,
        });
      } else {
        rows.push({
          key,
          label: snap.label,
          pktIdx: snap.pkt_idx,
          kind: 'not_reached',
          score: null,
          primary: null,
          verdict: null,
          tier05Score: step.tier05?.score ?? null,
          tier05Verdict: step.tier05?.verdict ?? null,
          terminalStage: step.terminalStage,
        });
      }
    });
    return rows;
  }, [bundle, flows, saltCreated, saltNow]);

  const keepaliveFlow = flows.find((flow) => flow.id === KEEPALIVE_FLOW_ID) ?? null;

  const activeByGlobal = useMemo(() => {
    const map = new Map<number, ActiveTreeId>();
    for (const entry of after?.activeTreeIds ?? []) {
      map.set(entry.globalTreeId, entry);
    }
    return map;
  }, [after]);

  const expertsByIndex = useMemo(() => {
    const map = new Map<number, EvalGbdtMtdResult['experts'][number]>();
    for (const expert of after?.experts ?? []) map.set(expert.expertIndex, expert);
    return map;
  }, [after]);

  const contributionRows = useMemo(() => {
    if (!before || !after) return [];
    return Array.from({ length: nExperts }, (_, expertIndex) => {
      const beforeValue =
        weightOf(before, expertIndex) * (before.expertScores[expertIndex] ?? 0);
      const afterValue =
        weightOf(after, expertIndex) * (after.expertScores[expertIndex] ?? 0);
      return {
        expertIndex,
        beforeValue,
        afterValue,
        delta: afterValue - beforeValue,
      };
    });
  }, [before, after, nExperts]);

  const barMaxAbs = useMemo(() => {
    const values = contributionRows.flatMap((row) => [
      Math.abs(row.beforeValue),
      Math.abs(row.afterValue),
    ]);
    const max = values.reduce((m, v) => Math.max(m, v), 0);
    return max > 0 ? max : 1;
  }, [contributionRows]);

  const handleRotate = () => {
    let next: number;
    if (saltNow === SALT_ZERO) next = SALT_ROTATED;
    else if (saltNow === SALT_ROTATED) next = randomU32([SALT_ZERO, SALT_ROTATED, saltNow]);
    else next = SALT_ZERO;
    onEpochSaltChange(next >>> 0);
  };

  const handleApplyCustom = () => {
    const parsed = parseSaltHex(customHex);
    if (parsed === null) {
      setHexErrorKey('invalidHex');
      return;
    }
    setHexErrorKey(null);
    onEpochSaltChange(parsed >>> 0);
  };

  const newFlowPrimaryShifted =
    before !== null && after !== null && before.primaryExpert !== after.primaryExpert;

  return (
    <section
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <RefreshCw className="size-5 text-emerald-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
        </div>
        <div
          title={t.reloadsHint}
          tabIndex={0}
          className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-right"
        >
          <p className="font-mono text-[10px] tracking-[0.16em] text-amber-200/80 uppercase">
            {t.reloadsLabel}
          </p>
          <p className="font-mono text-2xl leading-7 font-semibold text-amber-300 tabular-nums">
            {reloads !== null ? reloads : '—'}
            <span className="ml-1.5 text-xs font-normal text-amber-200/70">{t.reloadsUnit}</span>
          </p>
          <p className="font-mono text-[10px] leading-4 text-slate-400">
            {reloads !== null ? t.reloadsHint : t.reloadsFallback}
          </p>
        </div>
      </div>

      {/* Salt controls */}
      <div className="mt-5 grid gap-3 lg:grid-cols-[1fr_auto] lg:items-stretch">
        <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
          <dl className="flex flex-wrap items-baseline gap-x-6 gap-y-2 font-mono text-xs">
            <div className="flex items-baseline gap-2">
              <dt className="text-slate-400">{t.saltCreation}</dt>
              <dd className="text-sm text-slate-200 tabular-nums">
                {hex32(saltCreated)}
                <span className="ml-1 text-slate-400">({formatInt(saltCreated)})</span>
              </dd>
            </div>
            <ArrowRight className="size-4 self-center text-slate-400" aria-hidden="true" />
            <div className="flex items-baseline gap-2">
              <dt className="text-slate-400">{t.saltNow}</dt>
              <dd className="text-sm font-semibold text-emerald-300 tabular-nums">
                {hex32(saltNow)}
                <span className="ml-1 font-normal text-slate-400">
                  ({formatInt(saltNow)})
                </span>
              </dd>
            </div>
            <div className="flex items-baseline gap-2">
              <dt className="text-slate-400">{t.activeSlotLabel}</dt>
              <dd className="text-slate-200">{activeSlot}</dd>
            </div>
            {selectedFlow ? (
              <div className="flex items-baseline gap-2">
                <dt className="text-slate-400">{t.selectedFlow}</dt>
                <dd className="text-slate-200">
                  {selectedFlow.id}
                  <span className="ml-1 text-slate-400">
                    · {t.snapshotLabel} {clampedSnapshot + 1}
                  </span>
                </dd>
              </div>
            ) : null}
          </dl>
          <p className="mt-2 font-mono text-[11px] text-slate-400">{t.weightsNote}</p>
          {activeSlot !== 'gbdt' ? (
            <p className="mt-2 rounded border border-violet-500/40 bg-violet-500/10 px-2.5 py-1.5 font-mono text-[11px] leading-4 text-violet-200">
              {t.previewNote}
            </p>
          ) : null}

          <div className="mt-3 flex flex-wrap items-end gap-2">
            <div>
              <label
                htmlFor="mtd-custom-salt"
                className="block font-mono text-[11px] tracking-wide text-slate-400 uppercase"
              >
                {t.customHexLabel}
              </label>
              <input
                id="mtd-custom-salt"
                type="text"
                inputMode="text"
                spellCheck={false}
                autoComplete="off"
                placeholder={t.customHexPlaceholder}
                value={customHex}
                aria-invalid={hexError !== null}
                onChange={(event) => {
                  setCustomHex(event.target.value);
                  if (hexErrorKey) setHexErrorKey(null);
                }}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') handleApplyCustom();
                }}
                className={`mt-1 w-44 rounded-md border bg-[#111827] px-2.5 py-1.5 font-mono text-sm tabular-nums text-slate-100 outline-none focus:border-emerald-500/60 ${
                  hexError ? 'border-red-500/60' : 'border-[#1F2937]'
                }`}
              />
            </div>
            <button
              type="button"
              onClick={handleApplyCustom}
              className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-1.5 font-mono text-xs text-slate-200 transition-colors hover:border-emerald-500/60 hover:text-emerald-300"
            >
              {t.applySalt}
            </button>
            {hexError ? (
              <p role="alert" className="font-mono text-[11px] text-red-300">
                {hexError}
              </p>
            ) : null}
          </div>
        </div>

        <div className="flex flex-col items-stretch justify-center gap-1.5">
          <button
            type="button"
            onClick={handleRotate}
            className="inline-flex items-center justify-center gap-2 rounded-md border border-emerald-500/50 bg-emerald-500/15 px-4 py-2.5 font-mono text-sm font-semibold whitespace-nowrap text-emerald-200 transition-colors hover:bg-emerald-500/25"
          >
            <RefreshCw className="size-4" aria-hidden="true" />
            {t.rotate}
          </button>
          <p className="text-center font-mono text-[10px] text-slate-400">{t.rotateHint}</p>
        </div>
      </div>

      {!after || !before ? (
        <p className="mt-4 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waitingData}
        </p>
      ) : (
        <>
          {/* Existing flow (flow-sticky) vs new flow (re-hashed) */}
          <div className="mt-4 grid gap-3 lg:grid-cols-2">
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/5 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-mono text-xs tracking-[0.14em] text-emerald-100 uppercase">
                  {t.existingFlowTitle}
                </h3>
                <span className="rounded-full border border-emerald-500/50 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-200">
                  {t.existingFlowBadge}
                </span>
              </div>
              <p className="mt-1.5 font-mono text-[11px] leading-4 text-slate-300">{t.existingFlowHint}</p>
              <dl className="mt-3 space-y-1.5 font-mono text-xs">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.existingPinned}</dt>
                  <dd className="font-semibold text-emerald-200">
                    E{before.primaryExpert} · {hex32(before.flowHashU32)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.expertOrder}</dt>
                  <dd className="tabular-nums text-slate-200">[{before.expertOrder.join(', ')}]</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.weightedNumerator}</dt>
                  <dd className="tabular-nums text-slate-200">{formatInt(before.weightedNumerator)}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.weightedScore}</dt>
                  <dd className="tabular-nums text-slate-100">
                    {formatInt(before.score)}
                    <span className="ml-1.5 text-emerald-300">(Δ {formatSigned(0)})</span>
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.existingCreationSalt}</dt>
                  <dd className="tabular-nums text-slate-200">{hex32(saltCreated)}</dd>
                </div>
              </dl>
              <p className="mt-2 font-mono text-[11px] leading-4 text-emerald-200/90">
                {t.existingUnchangedNote}
              </p>
              <p className="mt-1 font-mono text-[11px] leading-4 text-slate-400">
                {t.existingEpochContext(hex32(saltNow))}
              </p>
            </div>

            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-mono text-xs tracking-[0.14em] text-slate-300 uppercase">
                  {t.newFlowTitle}
                </h3>
                <span
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                    newFlowPrimaryShifted
                      ? 'border-violet-500/50 bg-violet-500/15 text-violet-300'
                      : 'border-[#1F2937] bg-[#111827] text-slate-400'
                  }`}
                >
                  {newFlowPrimaryShifted ? t.shiftChanged : t.shiftSame}
                </span>
              </div>
              <p className="mt-1.5 font-mono text-[11px] leading-4 text-slate-400">{t.newFlowHint}</p>
              <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2 font-mono text-sm">
                <span className="rounded-md border border-[#1F2937] bg-[#111827] px-2.5 py-1.5 text-slate-300">
                  <span className="text-[10px] text-slate-400">{t.before} </span>E
                  {before.primaryExpert}
                  <span className="ml-1.5 text-[11px] text-slate-400">
                    {hex32(before.flowHashU32)}
                  </span>
                </span>
                <ArrowRight className="size-4 text-slate-400" aria-hidden="true" />
                <span className="rounded-md border border-emerald-500/50 bg-emerald-500/10 px-2.5 py-1.5 font-semibold text-emerald-200">
                  <span className="text-[10px] font-normal text-slate-400">{t.after} </span>E
                  {after.primaryExpert}
                  <span className="ml-1.5 text-[11px] font-normal text-slate-400">
                    {hex32(after.flowHashU32)}
                  </span>
                </span>
              </div>
              <dl className="mt-3 space-y-1.5 font-mono text-xs">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">
                    {t.flowHash} ({t.before} → {t.after})
                  </dt>
                  <dd className="tabular-nums text-slate-200">
                    {hex32(before.flowHashU32)} → {hex32(after.flowHashU32)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.expertOrder}</dt>
                  <dd className="tabular-nums text-slate-200">
                    [{before.expertOrder.join(', ')}] → [{after.expertOrder.join(', ')}]
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.weightedNumerator}</dt>
                  <dd className="tabular-nums text-slate-200">
                    {formatInt(before.weightedNumerator)} → {formatInt(after.weightedNumerator)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">
                    {t.weightedScore} / {t.tauLabel} {typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'}
                  </dt>
                  <dd className="tabular-nums text-slate-100">
                    <span className="text-slate-400">{formatInt(before.score)}</span>
                    {' → '}
                    <span className="font-semibold">{formatInt(after.score)}</span>
                    <span
                      className={`ml-1.5 ${
                        after.score - before.score > 0
                          ? 'text-red-300'
                          : after.score - before.score < 0
                            ? 'text-emerald-300'
                            : 'text-slate-400'
                      }`}
                    >
                      ({t.delta} {formatSigned(after.score - before.score)})
                    </span>
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">{t.saltNow}</dt>
                  <dd className="tabular-nums text-slate-200">{hex32(saltNow)}</dd>
                </div>
              </dl>
              {typeof divisor === 'number' && typeof tauGbdt === 'number' ? (
                <p className="mt-2 font-mono text-[10px] text-slate-400">
                  {t.scoreFormula(String(divisor), after.verdict, formatInt(tauGbdt))}
                </p>
              ) : null}
            </div>
          </div>

          {/* Signed weighted contribution chart (new flow: before vs after salt) */}
          <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <h3 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.weightedContribution} — {t.weightedScore}
            </h3>
            <div className="mt-3 space-y-3">
              {contributionRows.map((row) => {
                const isAfterPrimary = row.expertIndex === after.primaryExpert;
                return (
                  <div key={row.expertIndex}>
                    <div className="flex flex-wrap items-baseline justify-between gap-2 font-mono text-xs">
                      <span className={isAfterPrimary ? 'font-semibold text-emerald-300' : 'text-slate-300'}>
                        E{row.expertIndex}
                        {isAfterPrimary ? ` · ${t.rolePrimary}` : ''}
                      </span>
                      <span className="tabular-nums text-slate-400">
                        {formatInt(row.beforeValue)} → {formatInt(row.afterValue)}
                        <span
                          className={
                            row.delta === 0 ? 'ml-1 text-slate-400' : 'ml-1 text-violet-300'
                          }
                        >
                          ({t.contributionDelta} {formatSigned(row.delta)})
                        </span>
                      </span>
                    </div>
                    <div className="mt-1 space-y-1">
                      <SignedBar value={row.beforeValue} maxAbs={barMaxAbs} positiveClass="bg-slate-400" />
                      <SignedBar
                        value={row.afterValue}
                        maxAbs={barMaxAbs}
                        positiveClass={isAfterPrimary ? 'bg-emerald-400' : 'bg-violet-400/80'}
                      />
                    </div>
                  </div>
                );
              })}
              <div className="flex flex-wrap items-center gap-4 pt-0.5 font-mono text-[10px] text-slate-400">
                <span className="inline-flex items-center gap-1.5" data-contribution-before="creation">
                  <span className="size-2 rounded bg-slate-400" aria-hidden="true" />
                  {t.contributionBefore} ({hex32(saltCreated)})
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="size-2 rounded bg-emerald-400" aria-hidden="true" />
                  {t.contributionAfter} ({hex32(saltNow)})
                </span>
              </div>
            </div>
          </div>

          {/* 3 experts × N trees */}
          <div className="mt-4">
            <h3 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.expertsTitle(nExperts, nTreesPerExpert)}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">
              {t.expertsHint(nTreesPerExpert)}
            </p>
            <div className="mt-2 grid gap-3 md:grid-cols-3">
              {Array.from({ length: nExperts }, (_, expertIndex) => expertIndex).map((expertIndex) => {
                const expert = expertsByIndex.get(expertIndex);
                const isPrimary = expertIndex === after.primaryExpert;
                const weight = isPrimary ? primaryWeight : otherWeight;
                return (
                  <div
                    key={expertIndex}
                    className={`rounded-lg border p-3.5 ${
                      isPrimary
                        ? 'border-emerald-500/50 bg-emerald-500/5 ring-1 ring-emerald-500/30'
                        : 'border-[#1F2937] bg-[#0B0F19]'
                    }`}
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h4 className="font-mono text-sm font-semibold text-slate-100">
                        E{expertIndex}
                        <span
                          className={`ml-2 rounded-full border px-1.5 py-0.5 text-[10px] font-normal ${
                            isPrimary
                              ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                              : 'border-[#1F2937] bg-[#111827] text-slate-400'
                          }`}
                        >
                          {isPrimary
                            ? t.expertPrimaryTemplate(String(weight ?? '—'))
                            : t.expertOtherTemplate(String(weight ?? '—'))}
                        </span>
                      </h4>
                      <span className="font-mono text-base font-semibold text-slate-50 tabular-nums">
                        {formatInt(expert?.score ?? after.expertScores[expertIndex] ?? 0)}
                      </span>
                    </div>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-400">
                      w{weight ?? '—'} · #{after.expertOrder.indexOf(expertIndex) + 1} {t.expertOrder}
                    </p>
                    <div className="mt-2.5 grid grid-cols-2 gap-1.5">
                      {(expert?.trees ?? []).map((tree) => {
                        const globalTreeId = expertIndex * nTreesPerExpert + tree.treeIndex;
                        const active = activeByGlobal.get(globalTreeId);
                        return (
                          <div
                            key={globalTreeId}
                            title={`G${globalTreeId} · E${expertIndex} · T${tree.treeIndex} · ${t.leaf} #${tree.leafIndex}`}
                            tabIndex={0}
                            className={`rounded border px-2 py-1.5 ${
                              isPrimary
                                ? 'border-emerald-500/30 bg-[#111827]'
                                : 'border-[#1F2937] bg-[#111827]'
                            }`}
                          >
                            <span className="flex items-baseline justify-between gap-1 font-mono text-[10px] text-slate-400">
                              <span>
                                {t.treeVote} {tree.treeIndex} · G{globalTreeId}
                              </span>
                              <span className={active?.role === 'primary' ? 'text-emerald-400' : undefined}>
                                w{active?.weight ?? weight ?? '—'}
                              </span>
                            </span>
                            <span className="mt-0.5 block font-mono text-sm font-semibold text-slate-100 tabular-nums">
                              {formatInt(tree.leafScore)}
                            </span>
                            <span className="block font-mono text-[10px] text-slate-400 tabular-nums">
                              {t.leaf} #{tree.leafIndex}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* activeTreeIds / roles */}
          <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <h3 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.activeTreesTitle}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">
              {t.activeTreesHint(
                nExperts,
                nTreesPerExpert,
                String(primaryWeight ?? '—'),
                String(otherWeight ?? '—'),
              )}
            </p>
            <ol className="mt-2.5 flex flex-wrap gap-1.5" aria-label={t.activeTreesTitle}>
              {after.activeTreeIds.map((entry) => (
                <li
                  key={entry.globalTreeId}
                  title={`E${entry.expertIndex} · T${entry.treeIndex} · G${entry.globalTreeId}`}
                  tabIndex={0}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px] tabular-nums ${
                    entry.role === 'primary'
                      ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-200'
                      : 'border-[#1F2937] bg-[#111827] text-slate-400'
                  }`}
                >
                  <span className="font-semibold">G{entry.globalTreeId}</span>
                  <span>
                    E{entry.expertIndex}·T{entry.treeIndex}
                  </span>
                  <span className={entry.role === 'primary' ? 'text-emerald-400' : 'text-slate-400'}>
                    {entry.role === 'primary' ? t.rolePrimary : t.roleOther} w{entry.weight}
                  </span>
                </li>
              ))}
            </ol>
          </div>
        </>
      )}

      {/* Live benign_http_keepalive check with kernel stage gating */}
      <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
        <h3 className="flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
          <ShieldCheck className="size-4 text-emerald-400" aria-hidden="true" />
          {t.keepaliveTitle}
        </h3>
        <p className="mt-1 font-mono text-[11px] leading-4 text-slate-400">
          {t.keepaliveHint(typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—')}
        </p>
        <p className="mt-1 font-mono text-[11px] leading-4 text-slate-400">{t.keepaliveTier2OnlyNote}</p>
        {!keepaliveFlow ? (
          <p className="mt-3 font-mono text-xs text-slate-400">{t.noKeepalive}</p>
        ) : keepaliveRows.length === 0 ? (
          <p className="mt-3 font-mono text-xs text-slate-400">{t.waitingData}</p>
        ) : (
          <ul className="mt-3 space-y-2">
            {keepaliveRows.map((row) => {
              if (row.kind === 'tier2') {
                const passes = row.verdict === 'PASS';
                return (
                  <li
                    key={row.key}
                    className={`flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border px-3 py-2 font-mono text-xs ${
                      passes
                        ? 'border-emerald-500/40 bg-emerald-500/5'
                        : 'border-red-500/50 bg-red-500/10'
                    }`}
                  >
                    <Activity className="size-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                    <span className="text-slate-200">
                      {row.label}
                      <span className="text-slate-400"> · pkt {row.pktIdx}</span>
                    </span>
                    <span className="tabular-nums text-slate-300">
                      {formatInt(row.score ?? 0)} ·{' '}
                    </span>
                    <span className="tabular-nums text-slate-400">
                      E{row.primary} · {t.saltCreation} {hex32(saltCreated)} ·{' '}
                    </span>
                    <span
                      className={`ml-auto rounded border px-1.5 py-0.5 font-semibold ${
                        passes
                          ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                          : 'border-red-500/50 bg-red-500/15 text-red-300'
                      }`}
                    >
                      {row.verdict}
                    </span>
                    <span className={passes ? 'text-emerald-300/90' : 'text-red-300'}>
                      {passes ? t.keepalivePass : t.keepaliveDrop}
                    </span>
                  </li>
                );
              }
              const tier05Only = row.terminalStage === 'tier05';
              return (
                <li
                  key={row.key}
                  className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 font-mono text-xs"
                >
                  <Activity className="size-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                  <span className="text-slate-200">
                    {row.label}
                    <span className="text-slate-400"> · pkt {row.pktIdx}</span>
                  </span>
                  {row.tier05Score !== null ? (
                    <span className="tabular-nums text-slate-300">
                      Tier-0.5 {formatInt(row.tier05Score)}
                      {row.tier05Verdict ? ` (${row.tier05Verdict})` : ''}
                    </span>
                  ) : null}
                  <span className="ml-auto rounded border border-amber-500/50 bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-semibold text-amber-200">
                    {tier05Only
                      ? t.keepaliveTier05Only
                      : t.keepaliveNotReached(row.terminalStage ?? '—')}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}

export default MtdSaltSandbox;
