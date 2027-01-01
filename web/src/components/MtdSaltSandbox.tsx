import { Fragment, useEffect, useMemo, useState, type ReactNode } from 'react';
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

/** MTD epoch-salt sandbox (EN/VI): existing flows stay flow-sticky at creationSalt; new flows re-hash under the rotated epoch salt. */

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
  inspectedFlowKey?: string | null;
}

const SALT_ZERO = 0;
const SALT_ROTATED = 0x3c6ef372;
const KEEPALIVE_FLOW_ID = 'benign_http_keepalive';

interface SandboxCopy {
  title: string; subtitle: string; saltNow: string; saltCreation: string;
  rotate: string; rotateHint: string; customHexLabel: string; customHexPlaceholder: string;
  applySalt: string; invalidHex: string; reloadsLabel: string; reloadsHint: string;
  reloadsFallback: string; reloadsUnit: string; primaryShift: string; shiftChanged: string;
  shiftSame: string; flowHash: string; expertOrder: string; weightsNote: string;
  weightedScore: string; weightedNumerator: string; delta: string; before: string;
  after: string; existingFlowTitle: string; existingFlowBadge: string; existingFlowHint: string;
  existingPinned: string; existingCreationSalt: string; existingEpochContext: (salt: string) => string; newFlowTitle: string;
  newFlowBadge: string; newFlowHint: string; newFlowShift: string; existingUnchangedNote: string;
  weightedContribution: string; contributionBefore: string; contributionAfter: string; contributionDelta: string;
  expertsTitle: (nExperts: number, nTrees: number) => string; expertsHint: (nTrees: number) => string; expertPrimaryTemplate: (w: string) => string; expertOtherTemplate: (w: string) => string;
  treeVote: string; leaf: string; activeTreesTitle: string; activeTreesHint: (nExperts: number, nTrees: number, primaryWeight: string, otherWeight: string) => string;
  rolePrimary: string; roleOther: string; keepaliveTitle: string; keepaliveHint: (tau: string) => string;
  keepalivePass: string; keepaliveDrop: string; keepaliveTier05Only: string; keepaliveNotReached: (stage: string) => string;
  keepaliveTier2OnlyNote: string; tauLabel: string; scoreFormula: (divisor: string, verdict: string, tau: string) => string; snapshotLabel: string;
  selectedFlow: string; activeSlotLabel: string; previewNote: string; waitingData: string;
  noKeepalive: string;
}

const COPY: Record<Locale, SandboxCopy> = {
  en: {
title: 'MTD epoch-salt sandbox',
    subtitle:
      'Rotate the epoch salt: an existing flow keeps its flow-sticky expert_id from creationSalt, while a new flow is re-hashed under the rotated current salt — with zero program reloads.',
saltNow: 'current salt', saltCreation: 'creation salt', rotate: 'Rotate Epoch Salt', rotateHint: '0 → 0x3c6ef372 → random u32 → 0 …', customHexLabel: 'Custom salt (hex)', customHexPlaceholder: '0x3c6ef372',
applySalt: 'Apply salt', invalidHex: 'Enter 1–8 hex digits, e.g. 0x3c6ef372.', reloadsLabel: 'Program reloads — rotation + swap', reloadsHint: 'live_redteam r5 + r6 reloads from receipts_summary.json', reloadsFallback: 'waiting for complete r5 + r6 reload values', reloadsUnit: 'reloads',
primaryShift: 'Primary-expert shift', shiftChanged: 'shifted', shiftSame: 'unchanged', flowHash: 'flow hash', expertOrder: 'expert order', weightsNote: 'weights use the shipped 24:13:13 ÷ 50 constants · primary expert = flowHash mod 3',
weightedScore: 'weighted score', weightedNumerator: 'weighted numerator', delta: 'Δ after − before', before: 'before', after: 'after', existingFlowTitle: 'Existing flow — Flow-Sticky (og_xdp_v2.bpf.c:157-159)',
existingFlowBadge: 'expert_id FIXED at creation',
    existingFlowHint:
      'expert_id is assigned once at flow creation from hash(flow_key, creationSalt); rotating the epoch salt does NOT touch active flows.',
existingPinned: 'pinned expert_id', existingCreationSalt: 'creation salt (pinned)',
    existingEpochContext: (salt) =>
      `Unaffected by epoch rotation to ${salt}; this existing flow stays pinned to its creation salt.`,
newFlowTitle: 'New flow after salt rotation (og_v2_ctl.c:32-37)', newFlowBadge: 're-hashed under current epoch salt',
    newFlowHint:
      'A flow created after the rotation is hashed with the current epoch salt: primary expert, weights and weighted score change immediately.',
newFlowShift: 'New-flow primary',
    existingUnchangedNote:
      'Existing flow: same expert_id, same weighted numerator, same weighted score — 0 disruption to active flows, 0 program reloads.',
weightedContribution: 'Signed weighted contributions (w_i × score_i)', contributionBefore: 'before (creation salt)', contributionAfter: 'after (current salt)', contributionDelta: 'Δ contribution',
    expertsTitle: (nExperts, nTrees) => `${nExperts} experts × ${nTrees} trees — integer votes (new flow under current salt)`,
    expertsHint: (nTrees) =>
      `Each tree casts its integer leaf_score; the expert score is the sum of its ${nTrees} trees.`,
    expertPrimaryTemplate: (w) => `primary · w${w}`,
    expertOtherTemplate: (w) => `other · w${w}`,
treeVote: 'tree', leaf: 'leaf', activeTreesTitle: 'Active tree sequence (activeTreeIds)',
    activeTreesHint: (_nExperts, nTrees, primaryWeight, otherWeight) =>
      `Voting order: expertOrder × tree 0..${nTrees - 1} — primary trees at w${primaryWeight}, other trees at w${otherWeight}.`,
rolePrimary: 'primary', roleOther: 'other', keepaliveTitle: 'Benign HTTP keep-alive check — flow-sticky live kernel replay at creation salt',
    keepaliveHint: (tau) =>
      `benign_http_keepalive snapshots replayed through the live kernel packet-stage gating at the pinned creation salt; rotating the epoch salt never re-scores this existing flow. Only snapshots that actually reach Tier-2 GBDT-MTD are scored against τ ${tau}.`,
keepalivePass: 'PASS — stays benign', keepaliveDrop: 'DROP — benign traffic would be blocked', keepaliveTier05Only: 'Tier-0.5 only (Tier-2 not reached in live kernel)',
    keepaliveNotReached: (stage) => `Tier-2 not reached in live kernel (terminal: ${stage})`,
    keepaliveTier2OnlyNote:
      'Only pkt 38 and pkt 70 reach Tier-2 GBDT-MTD in the live kernel; pkt 3 runs Tier-0.5 only.',
tauLabel: 'τ₂ GBDT',
    scoreFormula: (divisor, verdict, tau) =>
      `score = floor(weighted numerator ÷ ${divisor}) · ${verdict} vs τ ${tau}`,
snapshotLabel: 'snapshot', selectedFlow: 'selected flow', activeSlotLabel: 'active Tier-2 slot',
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
saltNow: 'salt hiện tại', saltCreation: 'salt lúc tạo', rotate: 'Xoay Epoch Salt', rotateHint: '0 → 0x3c6ef372 → u32 ngẫu nhiên → 0 …', customHexLabel: 'Salt tuỳ chỉnh (hex)', customHexPlaceholder: '0x3c6ef372',
applySalt: 'Áp dụng salt', invalidHex: 'Nhập 1–8 chữ số hex, ví dụ 0x3c6ef372.', reloadsLabel: 'Reload chương trình — rotation + swap', reloadsHint: 'reloads live_redteam r5 + r6 từ receipts_summary.json', reloadsFallback: 'đang chờ đủ giá trị reload r5 + r6', reloadsUnit: 'lần reload',
primaryShift: 'Dịch chuyển expert chính', shiftChanged: 'đã dịch', shiftSame: 'không đổi', flowHash: 'flow hash', expertOrder: 'thứ tự expert', weightsNote: 'trọng số theo hằng số đã ship 24:13:13 ÷ 50 · expert chính = flowHash mod 3',
weightedScore: 'điểm có trọng số', weightedNumerator: 'tử số có trọng số', delta: 'Δ sau − trước', before: 'trước', after: 'sau', existingFlowTitle: 'Flow đang tồn tại — Flow-Sticky (og_xdp_v2.bpf.c:157-159)',
existingFlowBadge: 'expert_id CỐ ĐỊNH từ lúc tạo',
    existingFlowHint:
      'expert_id được gán một lần lúc tạo flow từ hash(flow_key, creationSalt); xoay epoch salt KHÔNG tác động flow đang hoạt động.',
existingPinned: 'expert_id được ghim', existingCreationSalt: 'salt lúc tạo (ghim)',
    existingEpochContext: (salt) =>
      `Không bị ảnh hưởng bởi xoay epoch salt tới ${salt}; flow đang tồn tại vẫn ghim theo salt lúc tạo.`,
newFlowTitle: 'Flow mới sau khi xoay salt (og_v2_ctl.c:32-37)', newFlowBadge: 'băm lại theo epoch salt hiện tại',
    newFlowHint:
      'Flow tạo sau khi xoay được băm bằng epoch salt hiện tại: expert chính, trọng số và điểm có trọng số đổi ngay.',
newFlowShift: 'Expert chính của flow mới',
    existingUnchangedNote:
      'Flow đang tồn tại: cùng expert_id, cùng tử số có trọng số, cùng điểm có trọng số — 0 gián đoạn cho flow đang hoạt động, 0 reload chương trình.',
weightedContribution: 'Đóng góp có trọng số có dấu (w_i × score_i)', contributionBefore: 'trước (salt lúc tạo)', contributionAfter: 'sau (salt hiện tại)', contributionDelta: 'Δ đóng góp',
    expertsTitle: (nExperts, nTrees) => `${nExperts} experts × ${nTrees} cây — phiếu nguyên (flow mới dưới salt hiện tại)`,
    expertsHint: (nTrees) =>
      `Mỗi cây bỏ phiếu bằng leaf_score nguyên của lá; điểm expert là tổng của ${nTrees} cây.`,
    expertPrimaryTemplate: (w) => `chính · w${w}`,
    expertOtherTemplate: (w) => `phụ · w${w}`,
treeVote: 'cây', leaf: 'lá', activeTreesTitle: 'Chuỗi cây hoạt động (activeTreeIds)',
    activeTreesHint: (_nExperts, nTrees, primaryWeight, otherWeight) =>
      `Thứ tự bỏ phiếu: expertOrder × cây 0..${nTrees - 1} — cây chính ở w${primaryWeight}, cây phụ ở w${otherWeight}.`,
rolePrimary: 'chính', roleOther: 'phụ', keepaliveTitle: 'Kiểm tra HTTP keep-alive lành tính — replay kernel trực tiếp flow-sticky theo salt lúc tạo',
    keepaliveHint: (tau) =>
      `Các snapshot benign_http_keepalive phát lại qua packet-stage gating của kernel trực tiếp theo salt lúc tạo được ghim; xoay epoch salt không chấm lại flow đang tồn tại này. Chỉ snapshot thực sự tới Tier-2 GBDT-MTD mới được chấm so với τ ${tau}.`,
keepalivePass: 'PASS — vẫn lành tính', keepaliveDrop: 'DROP — sẽ chặn nhầm traffic lành tính', keepaliveTier05Only: 'Chỉ Tier-0.5 (Tier-2 không được chạm tới trong kernel trực tiếp)',
    keepaliveNotReached: (stage) => `Tier-2 không được chạm tới trong kernel trực tiếp (kết thúc: ${stage})`,
    keepaliveTier2OnlyNote:
      'Chỉ pkt 38 và pkt 70 tới Tier-2 GBDT-MTD trong kernel trực tiếp; pkt 3 chỉ chạy Tier-0.5.',
tauLabel: 'τ₂ GBDT',
    scoreFormula: (divisor, verdict, tau) =>
      `score = floor(tử số có trọng số ÷ ${divisor}) · ${verdict} so với τ ${tau}`,
snapshotLabel: 'snapshot', selectedFlow: 'flow đã chọn', activeSlotLabel: 'slot Tier-2 hoạt động',
    previewNote:
      'Slot MLP đang hoạt động — sandbox chỉ xem trước phiếu GBDT-MTD; không đổi phán quyết cascade.',
    waitingData:
      'Đang chờ bundle mô hình và vector 30 feature — phiếu salt trực tiếp bắt đầu ngay khi cả hai sẵn sàng.',
noKeepalive: 'Chưa tải flow mẫu benign_http_keepalive.',
  },
};

function hex32(v: number): string { return `0x${(v >>> 0).toString(16).padStart(8, '0')}`; }
function formatInt(v: number): string { return Math.trunc(v).toLocaleString('en-US'); }
function formatSigned(v: number): string { const n = Math.trunc(v); return n > 0 ? `+${formatInt(n)}` : formatInt(n); }
function isRecord(v: unknown): v is Record<string, unknown> { return typeof v === 'object' && v !== null; }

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
    } else candidate = Math.floor(Math.random() * 4294967296) >>> 0;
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
  key: string; label: string; pktIdx: number; kind: 'tier2' | 'not_reached';
  score: number | null; primary: number | null; verdict: string | null; tier05Score: number | null;
  tier05Verdict: string | null; terminalStage: string | null;
}

function weightOf(result: EvalGbdtMtdResult, expertIndex: number): number {
  const pos = result.expertOrder.indexOf(expertIndex);
  if (pos < 0) return 0;
  return result.expertWeights[pos] ?? 0;
}

function SignedBar({ value, maxAbs, positiveClass }: { value: number; maxAbs: number; positiveClass: string }) {
  const pct = maxAbs > 0 ? Math.min(50, (Math.abs(value) / maxAbs) * 50) : 0;
  return (
    <div className="relative og-atrk" aria-hidden="true">
      <span className="absolute inset-y-0 left-1/2 w-px og-mut bg-current" />
      <span className={`absolute inset-y-0 rounded ${value >= 0 ? positiveClass : 'bg-og-drop'}`} style={value >= 0 ? { left: '50%', width: `${pct.toFixed(1)}%` } : { right: '50%', width: `${pct.toFixed(1)}%` }} />
    </div>
  );
}
const R = ({ k, v, c }: { k: ReactNode; v: ReactNode; c?: string }) => (
  <div className="og-row"><dt className="og-dt">{k}</dt><dd className={c ?? 'og-tn'}>{v}</dd></div>
);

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
  inspectedFlowKey = null,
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
  const flowKeyHex = inspectedFlowKey ?? selectedFlow?.flow_key_hex ?? null;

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
    let prior: 'NONE' | 'BLOCK' | 'CLEAR_BENIGN' = 'NONE';
    keepalive.snapshots.forEach((snap, i) => {
      const step = runKernelPacket(bundle, snap.features, { pktIdx: snap.pkt_idx, evalStage: snap.eval_stage, priorFlowVerdict: prior, creationSalt: saltCreated, currentEpochSalt: saltNow, activeSlot: 'gbdt', flowKey: keepalive.flow_key_hex });
      prior = step.nextFlowVerdict;
      const base = { key: `${keepalive.id}-${snap.pkt_idx}-${snap.eval_stage}-${i}`, label: snap.label, pktIdx: snap.pkt_idx };
      if (snap.pkt_idx !== 1 && snap.pkt_idx !== 3 && step.reached.tier2_gbdt && step.gbdtMtd) {
        rows.push({ ...base, kind: 'tier2', score: step.gbdtMtd.score, primary: step.gbdtMtd.primaryExpert, verdict: step.gbdtMtd.verdict, tier05Score: null, tier05Verdict: null, terminalStage: step.terminalStage });
      } else {
        rows.push({ ...base, kind: 'not_reached', score: null, primary: null, verdict: null, tier05Score: step.tier05?.score ?? null, tier05Verdict: step.tier05?.verdict ?? null, terminalStage: step.terminalStage });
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
    <section className="og-card og-psec rounded-lg" aria-label={t.title}>
      <div className="og-hd">
        <div>
          <h2 className="og-h2x og-h2">{t.title}</h2>
          <p className="og-sub">{t.subtitle}</p>
        </div>
        <div title={t.reloadsHint} tabIndex={0} className="og-pv og-pv-a text-right">
          <p className="og-plt og-warnc uppercase">{t.reloadsLabel}</p>
          <p className="og-big og-warnc">{reloads !== null ? reloads : '—'}<span className="ml-1.5 text-xs og-warnc">{t.reloadsUnit}</span></p>
          <p className="og-f10">{reloads !== null ? t.reloadsHint : t.reloadsFallback}</p>
        </div>
      </div>

      <div className="mt-5 grid gap-3 lg:grid-cols-[1fr_auto] lg:items-stretch">
        <div className="og-card og-psec rounded-lg">
          <dl className="flex flex-wrap items-baseline gap-x-6 gap-y-2 og-mn0">
            {([
              { k: t.saltCreation, v: <>{hex32(saltCreated)}<span className="og-fb">({formatInt(saltCreated)})</span></>, c: 'og-mn text-sm' },
              { k: t.saltNow, v: <>{hex32(saltNow)}<span className="og-fb">({formatInt(saltNow)})</span></>, c: 'og-mn text-sm og-fw6 og-passc' },
              { k: t.activeSlotLabel, v: activeSlot },
              ...(selectedFlow ? [{ k: t.selectedFlow, v: <>{selectedFlow.id}<span className="og-fb">· {t.snapshotLabel} {clampedSnapshot + 1}</span></> }] : []),
            ] as { k: string; v: ReactNode; c?: string }[]).map((r) => (
              <Fragment key={r.k}>
                <div className="flex items-baseline gap-2"><dt className="og-dt">{r.k}</dt><dd className={r.c}>{r.v}</dd></div>
              </Fragment>
            ))}
          </dl>
          <p className="og-mt2 og-note11">{t.weightsNote}</p>
          {activeSlot !== 'gbdt' ? <p className="mt-2 og-win og-note11">{t.previewNote}</p> : null}

          <div className="mt-3 flex flex-wrap items-end gap-2">
            <div>
              <label htmlFor="mtd-custom-salt" className="og-lab11">{t.customHexLabel}</label>
              <input id="mtd-custom-salt" type="text" inputMode="text" spellCheck={false} autoComplete="off" placeholder={t.customHexPlaceholder} value={customHex} aria-invalid={hexError !== null} onChange={(event) => { setCustomHex(event.target.value); if (hexErrorKey) setHexErrorKey(null); }} onKeyDown={(event) => { if (event.key === 'Enter') handleApplyCustom(); }} className={`og-input mt-1 w-44 text-sm ${hexError ? 'og-badline' : ''}`} />
            </div>
            <button type="button" onClick={handleApplyCustom} className="og-mbtn">{t.applySalt}</button>
            {hexError ? <p role="alert" className="og-e2">{hexError}</p> : null}
          </div>
        </div>

        <div className="flex flex-col items-stretch justify-center gap-1.5">
          <button type="button" onClick={handleRotate} className="og-btn og-btn-primary justify-center whitespace-nowrap">{t.rotate}</button>
          <p className="og-ctr og-f10">{t.rotateHint}</p>
        </div>
      </div>

      {!after || !before ? (
        <p className="og-waitd">{t.waitingData}</p>
      ) : (
        <>
          <div className="og-mt4 grid gap-3 lg:grid-cols-2">
            <div className="og-pv og-pv-e rounded-lg">
              <div className="og-frow">
                <h3 className="og-mn0 og-passc uppercase">{t.existingFlowTitle}</h3>
                <span className="og-pill-pass text-[10px]">{t.existingFlowBadge}</span>
              </div>
              <p className="mt-1.5 og-note11">{t.existingFlowHint}</p>
              <dl className="og-mt3 space-y-1.5 og-mn0">
                <R k={t.existingPinned} c="og-fw6 og-passc" v={<>E{before.primaryExpert} · {hex32(before.flowHashU32)}</>} />
                <R k={t.expertOrder} v={`[${before.expertOrder.join(', ')}]`} />
                <R k={t.weightedNumerator} v={formatInt(before.weightedNumerator)} />
                <R k={t.weightedScore} v={<>{formatInt(before.score)}<span className="ml-1.5 og-passc">(Δ {formatSigned(0)})</span></>} />
                <R k={t.existingCreationSalt} v={hex32(saltCreated)} />
              </dl>
              <p className="og-mt2 og-mn0 og-passc">{t.existingUnchangedNote}</p>
              <p className="mt-1 og-note11">{t.existingEpochContext(hex32(saltNow))}</p>
            </div>

            <div className="og-card og-psec rounded-lg">
              <div className="og-frow">
                <h3 className="og-kicker">{t.newFlowTitle}</h3>
                <span className={`og-pill-neutral text-[10px] ${newFlowPrimaryShifted ? 'border-og-accent text-og-ink' : 'bg-og-card'}`}>{newFlowPrimaryShifted ? t.shiftChanged : t.shiftSame}</span>
              </div>
              <p className="mt-1.5 og-note11">{t.newFlowHint}</p>
              <div className="og-mt3 flex flex-wrap items-center gap-x-3 gap-y-2 og-mn text-sm">
                <span className="rounded-md border border-og-line bg-og-card px-2.5 py-1.5 og-mut"><span className="og-plt og-mut">{t.before} </span>E{before.primaryExpert}<span className="og-fb">{hex32(before.flowHashU32)}</span></span>
                <span className="rounded-md border border-og-pass-line bg-og-pass-bg px-2.5 py-1.5 og-fw6 og-passc"><span className="og-plt og-mut">{t.after} </span>E{after.primaryExpert}<span className="og-fb">{hex32(after.flowHashU32)}</span></span>
              </div>
              <dl className="og-mt3 space-y-1.5 og-mn0">
                <R k={`${t.flowHash} (${t.before} → ${t.after})`} v={`${hex32(before.flowHashU32)} → ${hex32(after.flowHashU32)}`} />
                <R k={t.expertOrder} v={`[${before.expertOrder.join(', ')}] → [${after.expertOrder.join(', ')}]`} />
                <R k={t.weightedNumerator} v={`${formatInt(before.weightedNumerator)} → ${formatInt(after.weightedNumerator)}`} />
                <R k={`${t.weightedScore} / ${t.tauLabel} ${typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—'}`} v={<><span className="og-mut">{formatInt(before.score)}</span>{' → '}<span className="og-fw6">{formatInt(after.score)}</span><span className={`ml-1.5 ${after.score - before.score > 0 ? 'text-og-drop' : after.score - before.score < 0 ? 'og-passc' : 'og-mut'}`}>({t.delta} {formatSigned(after.score - before.score)})</span></>} />
                <R k={t.saltNow} v={hex32(saltNow)} />
              </dl>
              {typeof divisor === 'number' && typeof tauGbdt === 'number' ? <p className="og-mt2 og-plt og-mut">{t.scoreFormula(String(divisor), after.verdict, formatInt(tauGbdt))}</p> : null}
            </div>
          </div>

          <div className="mt-4 og-card og-psec rounded-lg">
            <h3 className="og-kicker">{t.weightedContribution} — {t.weightedScore}</h3>
            <div className="og-mt3 space-y-3">
              {contributionRows.map((row) => {
                const isAfterPrimary = row.expertIndex === after.primaryExpert;
                return (
                  <div key={row.expertIndex}>
                    <div className="og-row og-mn0">
                      <span className={isAfterPrimary ? 'og-fw6 og-passc' : 'og-mut'}>E{row.expertIndex}{isAfterPrimary ? ` · ${t.rolePrimary}` : ''}</span>
                      <span className="og-mutn">{formatInt(row.beforeValue)} → {formatInt(row.afterValue)}<span className={row.delta === 0 ? 'ml-1 og-mut' : 'ml-1'}>({t.contributionDelta} {formatSigned(row.delta)})</span></span>
                    </div>
                    <div className="mt-1 space-y-1"><SignedBar value={row.beforeValue} maxAbs={barMaxAbs} positiveClass="bg-og-ink-muted" /><SignedBar value={row.afterValue} maxAbs={barMaxAbs} positiveClass={isAfterPrimary ? 'bg-og-pass' : 'bg-og-accent'} /></div>
                  </div>
                );
              })}
              <div className="flex flex-wrap items-center gap-4 pt-0.5 og-plt og-mut">
                <span className="og-hrow2" data-contribution-before="creation"><span className="size-2 rounded bg-og-ink-muted" aria-hidden="true" />{t.contributionBefore} ({hex32(saltCreated)})</span>
                <span className="og-hrow2"><span className="size-2 rounded bg-og-pass" aria-hidden="true" />{t.contributionAfter} ({hex32(saltNow)})</span>
              </div>
            </div>
          </div>

          <div className="mt-4 rounded-lg">
            <h3 className="og-kicker">{t.expertsTitle(nExperts, nTreesPerExpert)}</h3>
            <p className="mt-0.5 og-note11">{t.expertsHint(nTreesPerExpert)}</p>
            <div className="mt-2 grid gap-3 md:grid-cols-3">
              {Array.from({ length: nExperts }, (_, expertIndex) => expertIndex).map((expertIndex) => {
                const expert = expertsByIndex.get(expertIndex);
                const isPrimary = expertIndex === after.primaryExpert;
                const weight = isPrimary ? primaryWeight : otherWeight;
                return (
                  <div key={expertIndex} className={`rounded-lg border p-3.5 ${isPrimary ? 'border-og-pass-line bg-og-pass-bg ring-1 ring-og-pass-line' : 'border-og-line bg-og-bg'}`}>
                    <div className="og-row">
                      <h4 className="og-mn text-sm og-fw6">E{expertIndex}<span className={`ml-2 text-[10px] ${isPrimary ? 'og-pill-pass' : 'og-pill-neutral'}`}>{isPrimary ? t.expertPrimaryTemplate(String(weight ?? '—')) : t.expertOtherTemplate(String(weight ?? '—'))}</span></h4>
                      <span className="og-mn og-big2">{formatInt(expert?.score ?? after.expertScores[expertIndex] ?? 0)}</span>
                    </div>
                    <p className="mt-0.5 og-plt">w{weight ?? '—'} · #{after.expertOrder.indexOf(expertIndex) + 1} {t.expertOrder}</p>
                    <div className="mt-2.5 grid grid-cols-2 gap-1.5">
                      {(expert?.trees ?? []).map((tree) => {
                        const globalTreeId = expertIndex * nTreesPerExpert + tree.treeIndex;
                        const active = activeByGlobal.get(globalTreeId);
                        return (
                          <div key={globalTreeId} title={`G${globalTreeId} · E${expertIndex} · T${tree.treeIndex} · ${t.leaf} #${tree.leafIndex}`} tabIndex={0} className={`rounded border bg-og-card px-2 py-1.5 ${isPrimary ? 'border-og-pass-line' : 'border-og-line'}`}>
                            <span className="og-row og-plt og-mut"><span>{t.treeVote} {tree.treeIndex} · G{globalTreeId}</span><span className={active?.role === 'primary' ? 'og-passc' : undefined}>w{active?.weight ?? weight ?? '—'}</span></span>
                            <span className="mt-0.5 og-blk og-mn text-sm og-fw6">{formatInt(tree.leafScore)}</span>
                            <span className="og-blk og-plt og-mut og-tn">{t.leaf} #{tree.leafIndex}</span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-4 og-card og-psec rounded-lg">
            <h3 className="og-kicker">{t.activeTreesTitle}</h3>
            <p className="mt-0.5 og-note11">{t.activeTreesHint(nExperts, nTreesPerExpert, String(primaryWeight ?? '—'), String(otherWeight ?? '—'))}</p>
            <ol className="og-mt3 flex flex-wrap gap-1.5" aria-label={t.activeTreesTitle}>
              {after.activeTreeIds.map((entry) => (
                <li key={entry.globalTreeId} title={`E${entry.expertIndex} · T${entry.treeIndex} · G${entry.globalTreeId}`} tabIndex={0} className={`og-mn rounded-md border px-2 py-1 text-[11px] ${entry.role === 'primary' ? 'og-pill-pass' : 'og-pill-neutral'}`}>
                  <span className="og-fw6">G{entry.globalTreeId}</span><span>E{entry.expertIndex}·T{entry.treeIndex}</span><span className={entry.role === 'primary' ? 'og-passc' : 'og-mut'}>{entry.role === 'primary' ? t.rolePrimary : t.roleOther} w{entry.weight}</span>
                </li>
              ))}
            </ol>
          </div>
        </>
      )}

      <div className="mt-4 og-card og-psec rounded-lg">
        <h3 className="og-h3f">{t.keepaliveTitle}</h3>
        <p className="mt-1 og-note11">{t.keepaliveHint(typeof tauGbdt === 'number' ? formatInt(tauGbdt) : '—')}</p>
        <p className="mt-1 og-note11">{t.keepaliveTier2OnlyNote}</p>
        {!keepaliveFlow ? (
          <p className="og-mt3 og-mn0 og-mut">{t.noKeepalive}</p>
        ) : keepaliveRows.length === 0 ? (
          <p className="og-mt3 og-mn0 og-mut">{t.waitingData}</p>
        ) : (
          <ul className="og-mt3 space-y-2">
            {keepaliveRows.map((row) => {
              const passes = row.kind === 'tier2' && row.verdict === 'PASS';
              return (
                <li key={row.key} className={`og-mn0 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border px-3 py-2 ${row.kind === 'tier2' ? (passes ? 'border-og-pass-line bg-og-pass-bg' : 'border-og-drop-line bg-og-drop-bg') : 'border-og-warn-line bg-og-warn-bg'}`}>
                  <span>{row.label}<span className="og-mut"> · pkt {row.pktIdx}</span></span>
                  {row.kind === 'tier2' ? (<>
                    <span className="og-mutn">{formatInt(row.score ?? 0)} ·{' '}</span>
                    <span className="og-mutn">E{row.primary} · {t.saltCreation} {hex32(saltCreated)} ·{' '}</span>
                    <span className={`ml-auto ${passes ? 'og-pill-pass' : 'og-pill-drop'}`}>{row.verdict}</span>
                    <span className={passes ? 'og-passc' : 'text-og-drop'}>{passes ? t.keepalivePass : t.keepaliveDrop}</span>
                  </>) : (<>
                    {row.tier05Score !== null ? <span className="og-mutn">Tier-0.5 {formatInt(row.tier05Score)}{row.tier05Verdict ? ` (${row.tier05Verdict})` : ''}</span> : null}
                    <span className="og-pill-warn ml-auto text-[11px]">{row.terminalStage === 'tier05' ? t.keepaliveTier05Only : t.keepaliveNotReached(row.terminalStage ?? '—')}</span>
                  </>)}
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
