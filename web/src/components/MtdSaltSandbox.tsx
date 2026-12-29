import { useEffect, useMemo, useState } from 'react';
import { Activity, ArrowRight, RefreshCw, ShieldCheck } from 'lucide-react';
import { evalGbdtMtd } from '../engine/ogEval';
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
 * The parent owns `epochSalt` (and optionally reports the salt it replaced
 * via `previousEpochSalt`); this component only *requests* changes through
 * `onEpochSaltChange`. Every score shown is recomputed live with
 * `evalGbdtMtd` — the bit-exact TS mirror of the shipped C oracle — for the
 * effective f0–f29 `features` of the selected sample flow. Rotating the salt
 * rehashes the flow key, so the flow-sticky primary expert
 * (`flowHash mod 3`), each expert's 24/13 weight and the weighted score
 * all re-vote instantly. The kernel evidence for a reload-free rotation is
 * read from `receipts_summary.json` (`live_redteam.r5.reloads +
 * r6.reloads`, shipped value 0 + 0); nothing here reloads a BPF program.
 *
 * Kernel Telemetry theme: canvas #0B0F19 · panels #111827 · borders #1F2937.
 */

export interface MtdSaltSandboxProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  receipts: ReceiptsSummary | null;
  sampleFlows: SampleFlowsBundle | null;
  selectedFlowId: string | null;
  snapshotIndex: number;
  /** Effective f0–f29 vector (snapshot base + any user overrides). */
  features: readonly number[] | null;
  epochSalt: number;
  /** Salt replaced by `epochSalt`; defaults to the 0 baseline when omitted. */
  previousEpochSalt?: number | null;
  activeSlot: ActiveSlot;
  onEpochSaltChange: (salt: number) => void;
}

/* Shipped salts (sample_flows.json): 0x00000000 and 0x3c6ef372 (r5). */
const SALT_ZERO = 0;
const SALT_ROTATED = 0x3c6ef372;
const KEEPALIVE_FLOW_ID = 'benign_http_keepalive';
const FALLBACK_TAU_GBDT = 558;

interface SandboxCopy {
  title: string;
  subtitle: string;
  saltNow: string;
  saltBefore: string;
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
  beforeAfter: string;
  before: string;
  after: string;
  expertsTitle: string;
  expertsHint: string;
  expertPrimary: string;
  expertOther: string;
  treeVote: string;
  leaf: string;
  activeTreesTitle: string;
  activeTreesHint: string;
  rolePrimary: string;
  roleOther: string;
  keepaliveTitle: string;
  keepaliveHint: (tau: number) => string;
  keepalivePass: string;
  keepaliveDrop: string;
  tauLabel: string;
  scoreFormula: (divisor: number, verdict: string, tau: string) => string;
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
      'Rotate the epoch salt live — the flow hash re-picks the primary expert and every tree re-votes, with zero program reloads.',
    saltNow: 'current salt',
    saltBefore: 'previous salt',
    rotate: 'Rotate Epoch Salt',
    rotateHint: '0 → 0x3c6ef372 → random u32 → 0 …',
    customHexLabel: 'Custom salt (hex)',
    customHexPlaceholder: '0x3c6ef372',
    applySalt: 'Apply salt',
    invalidHex: 'Enter 1–8 hex digits, e.g. 0x3c6ef372.',
    reloadsLabel: 'Program reloads — rotation + swap',
    reloadsHint: 'live_redteam r5 + r6 reloads from receipts_summary.json',
    reloadsFallback: 'waiting for receipts_summary.json',
    reloadsUnit: 'reloads',
    primaryShift: 'Primary-expert shift',
    shiftChanged: 'shifted',
    shiftSame: 'unchanged',
    flowHash: 'flow hash',
    expertOrder: 'expert order',
    weightsNote: 'weights 24 : 13 : 13 ÷ 50 · primary expert = flowHash mod 3',
    weightedScore: 'weighted score',
    weightedNumerator: 'weighted numerator',
    delta: 'Δ after − before',
    beforeAfter: 'Before → after',
    before: 'before',
    after: 'after',
    expertsTitle: '3 experts × 6 trees — integer votes',
    expertsHint:
      'Each tree casts its integer leaf_score; the expert score is the sum of its 6 trees.',
    expertPrimary: 'primary · w24',
    expertOther: 'other · w13',
    treeVote: 'tree',
    leaf: 'leaf',
    activeTreesTitle: 'Active tree sequence (activeTreeIds)',
    activeTreesHint:
      'Voting order: expertOrder × tree 0..5 — 6 primary trees at w24, 12 other trees at w13.',
    rolePrimary: 'primary',
    roleOther: 'other',
    keepaliveTitle: 'Benign HTTP keep-alive check — live under the new salt',
    keepaliveHint: (tau) =>
      `benign_http_keepalive snapshots replayed through evalGbdtMtd at the current salt; a benign flow must stay PASS (score ≤ τ ${tau}).`,
    keepalivePass: 'PASS — stays benign',
    keepaliveDrop: 'DROP — benign traffic would be blocked',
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
      'Xoay epoch salt trực tiếp — flow hash chọn lại expert chính và mọi cây bỏ phiếu lại, với 0 lần reload chương trình.',
    saltNow: 'salt hiện tại',
    saltBefore: 'salt trước',
    rotate: 'Xoay Epoch Salt',
    rotateHint: '0 → 0x3c6ef372 → u32 ngẫu nhiên → 0 …',
    customHexLabel: 'Salt tuỳ chỉnh (hex)',
    customHexPlaceholder: '0x3c6ef372',
    applySalt: 'Áp dụng salt',
    invalidHex: 'Nhập 1–8 chữ số hex, ví dụ 0x3c6ef372.',
    reloadsLabel: 'Reload chương trình — rotation + swap',
    reloadsHint: 'reloads live_redteam r5 + r6 từ receipts_summary.json',
    reloadsFallback: 'đang chờ receipts_summary.json',
    reloadsUnit: 'lần reload',
    primaryShift: 'Dịch chuyển expert chính',
    shiftChanged: 'đã dịch',
    shiftSame: 'không đổi',
    flowHash: 'flow hash',
    expertOrder: 'thứ tự expert',
    weightsNote: 'trọng số 24 : 13 : 13 ÷ 50 · expert chính = flowHash mod 3',
    weightedScore: 'điểm có trọng số',
    weightedNumerator: 'tử số có trọng số',
    delta: 'Δ sau − trước',
    beforeAfter: 'Trước → sau',
    before: 'trước',
    after: 'sau',
    expertsTitle: '3 experts × 6 trees — phiếu nguyên',
    expertsHint:
      'Mỗi cây bỏ phiếu bằng leaf_score nguyên của lá; điểm expert là tổng của 6 cây.',
    expertPrimary: 'chính · w24',
    expertOther: 'phụ · w13',
    treeVote: 'cây',
    leaf: 'lá',
    activeTreesTitle: 'Chuỗi cây hoạt động (activeTreeIds)',
    activeTreesHint:
      'Thứ tự bỏ phiếu: expertOrder × tree 0..5 — 6 cây chính ở w24, 12 cây phụ ở w13.',
    rolePrimary: 'chính',
    roleOther: 'phụ',
    keepaliveTitle: 'Kiểm tra HTTP keep-alive lành tính — trực tiếp dưới salt mới',
    keepaliveHint: (tau) =>
      `Các snapshot benign_http_keepalive phát lại qua evalGbdtMtd ở salt hiện tại; flow lành tính phải giữ PASS (score ≤ τ ${tau}).`,
    keepalivePass: 'PASS — vẫn lành tính',
    keepaliveDrop: 'DROP — sẽ chặn nhầm traffic lành tính',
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

/** r5 (salt rotation) + r6 (engine swap) reloads from receipts, or null. */
function reloadsTotal(receipts: ReceiptsSummary | null): number | null {
  const live = receipts?.['live_redteam'];
  if (!isRecord(live)) return null;
  let total: number | null = null;
  for (const key of ['r5', 'r6'] as const) {
    const scenario = live[key];
    if (isRecord(scenario) && typeof scenario['reloads'] === 'number') {
      total = (total ?? 0) + (scenario['reloads'] as number);
    }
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
  beforeScore: number;
  afterScore: number;
  beforePrimary: number;
  afterPrimary: number;
  verdict: string;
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
  previousEpochSalt,
  activeSlot,
  onEpochSaltChange,
}: MtdSaltSandboxProps) {
  const t = COPY[lang] ?? COPY.en;
  const saltNow = epochSalt >>> 0;
  const saltBefore = (previousEpochSalt ?? SALT_ZERO) >>> 0;

  const [customHex, setCustomHex] = useState<string>(hex32(saltNow));
  const [hexError, setHexError] = useState<string | null>(null);

  useEffect(() => {
    setCustomHex(hex32(saltNow));
    setHexError(null);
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

  // `features` length is stable when hasFeatures holds; re-evaluate per salt.
  const after = useMemo<EvalGbdtMtdResult | null>(
    () => evalAtSalt(saltNow),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [bundle, hasFeatures, features, saltNow, flowKeyHex],
  );
  const before = useMemo<EvalGbdtMtdResult | null>(
    () => (saltBefore === saltNow ? after : evalAtSalt(saltBefore)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [bundle, hasFeatures, features, saltBefore, saltNow, flowKeyHex, after],
  );

  const tauGbdt = bundle?.thresholds.tau_2_gbdt ?? FALLBACK_TAU_GBDT;

  const reloads = reloadsTotal(receipts);

  const keepaliveRows = useMemo<KeepaliveRow[]>(() => {
    const keepalive = flows.find((flow) => flow.id === KEEPALIVE_FLOW_ID);
    if (!bundle || !keepalive) return [];
    const rows: KeepaliveRow[] = [];
    keepalive.snapshots.forEach((snap, i) => {
      const afterK = evalGbdtMtd(
        bundle,
        snap.features,
        saltNow,
        keepalive.flow_key_hex,
      );
      const beforeK =
        saltBefore === saltNow
          ? afterK
          : evalGbdtMtd(bundle, snap.features, saltBefore, keepalive.flow_key_hex);
      rows.push({
        key: `${keepalive.id}-${snap.pkt_idx}-${snap.eval_stage}-${i}`,
        label: snap.label,
        pktIdx: snap.pkt_idx,
        beforeScore: beforeK.score,
        afterScore: afterK.score,
        beforePrimary: beforeK.primaryExpert,
        afterPrimary: afterK.primaryExpert,
        verdict: afterK.verdict,
      });
    });
    return rows;
  }, [bundle, flows, saltNow, saltBefore]);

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

  const barMaxAbs = useMemo(() => {
    const values = [
      ...(after?.expertScores ?? []),
      ...(before?.expertScores ?? []),
      after?.score ?? 0,
      before?.score ?? 0,
    ];
    const max = values.reduce((m, v) => Math.max(m, Math.abs(v)), 0);
    return max > 0 ? max : 1;
  }, [after, before]);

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
      setHexError(t.invalidHex);
      return;
    }
    setHexError(null);
    onEpochSaltChange(parsed >>> 0);
  };

  const primaryShifted =
    before !== null && after !== null && before.primaryExpert !== after.primaryExpert;

  const barWidth = (value: number): string =>
    `${Math.min(100, (Math.abs(value) / barMaxAbs) * 100).toFixed(1)}%`;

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
              <dt className="text-slate-400">{t.saltBefore}</dt>
              <dd className="text-sm text-slate-200 tabular-nums">
                {hex32(saltBefore)}
                <span className="ml-1 text-slate-400">({formatInt(saltBefore)})</span>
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
                  if (hexError) setHexError(null);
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
          {/* Primary-expert shift + before/after delta bars */}
          <div className="mt-4 grid gap-3 lg:grid-cols-2">
            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
              <h3 className="flex flex-wrap items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
                {t.primaryShift}
                <span
                  className={`rounded-full border px-1.5 py-0.5 text-[10px] ${
                    primaryShifted
                      ? 'border-violet-500/50 bg-violet-500/15 text-violet-300'
                      : 'border-[#1F2937] bg-[#111827] text-slate-400'
                  }`}
                >
                  {primaryShifted ? t.shiftChanged : t.shiftSame}
                </span>
              </h3>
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
                    {formatInt(before.weightedNumerator)} →{' '}
                    {formatInt(after.weightedNumerator)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-slate-400">
                    {t.weightedScore} / {t.tauLabel} {formatInt(tauGbdt)}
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
              </dl>
              <p className="mt-2 font-mono text-[10px] text-slate-400">
                {t.scoreFormula(
                  bundle?.gbdt_mtd.divisor ?? 50,
                  after.verdict,
                  formatInt(tauGbdt),
                )}
              </p>
            </div>

            {/* Before/after delta bars per expert */}
            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
              <h3 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
                {t.beforeAfter} — {t.weightedScore}
              </h3>
              <div className="mt-3 space-y-3">
                {[0, 1, 2].map((expertIndex) => {
                  const beforeScore = before.expertScores[expertIndex] ?? 0;
                  const afterScore = after.expertScores[expertIndex] ?? 0;
                  const isAfterPrimary = expertIndex === after.primaryExpert;
                  return (
                    <div key={expertIndex}>
                      <div className="flex items-baseline justify-between gap-2 font-mono text-xs">
                        <span className={isAfterPrimary ? 'font-semibold text-emerald-300' : 'text-slate-300'}>
                          E{expertIndex}
                          {isAfterPrimary ? ` · ${t.rolePrimary}` : ''}
                        </span>
                        <span className="tabular-nums text-slate-400">
                          {formatInt(beforeScore)} → {formatInt(afterScore)}
                          <span
                            className={
                              afterScore - beforeScore === 0
                                ? 'ml-1 text-slate-400'
                                : 'ml-1 text-violet-300'
                            }
                          >
                            ({formatSigned(afterScore - beforeScore)})
                          </span>
                        </span>
                      </div>
                      <div className="mt-1 space-y-1" aria-hidden="true">
                        <div className="h-2 overflow-hidden rounded bg-[#111827]">
                          <div
                            className="h-full rounded bg-slate-500/70 transition-[width] duration-300"
                            style={{ width: barWidth(beforeScore) }}
                          />
                        </div>
                        <div className="h-2 overflow-hidden rounded bg-[#111827]">
                          <div
                            className={`h-full rounded transition-[width] duration-300 ${
                              isAfterPrimary ? 'bg-emerald-400' : 'bg-violet-400/80'
                            }`}
                            style={{ width: barWidth(afterScore) }}
                          />
                        </div>
                      </div>
                    </div>
                  );
                })}
                <div className="flex items-center gap-4 pt-0.5 font-mono text-[10px] text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="size-2 rounded bg-slate-500/70" aria-hidden="true" />
                    {t.before} ({hex32(saltBefore)})
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="size-2 rounded bg-emerald-400" aria-hidden="true" />
                    {t.after} ({hex32(saltNow)})
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* 3 experts × 6 trees */}
          <div className="mt-4">
            <h3 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.expertsTitle}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">{t.expertsHint}</p>
            <div className="mt-2 grid gap-3 md:grid-cols-3">
              {[0, 1, 2].map((expertIndex) => {
                const expert = expertsByIndex.get(expertIndex);
                const isPrimary = expertIndex === after.primaryExpert;
                const weight = isPrimary
                  ? (bundle?.gbdt_mtd.weights[0] ?? 24)
                  : (bundle?.gbdt_mtd.weights[1] ?? 13);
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
                          {isPrimary ? t.expertPrimary : t.expertOther}
                        </span>
                      </h4>
                      <span className="font-mono text-base font-semibold text-slate-50 tabular-nums">
                        {formatInt(expert?.score ?? after.expertScores[expertIndex] ?? 0)}
                      </span>
                    </div>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-400">
                      w{weight} · #{after.expertOrder.indexOf(expertIndex) + 1} {t.expertOrder}
                    </p>
                    <div className="mt-2.5 grid grid-cols-2 gap-1.5">
                      {(expert?.trees ?? []).map((tree) => {
                        const globalTreeId = expertIndex * 6 + tree.treeIndex;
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
                                w{active?.weight ?? weight}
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
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">{t.activeTreesHint}</p>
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

      {/* Live benign_http_keepalive check under the new salt */}
      <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
        <h3 className="flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
          <ShieldCheck className="size-4 text-emerald-400" aria-hidden="true" />
          {t.keepaliveTitle}
        </h3>
        <p className="mt-1 font-mono text-[11px] leading-4 text-slate-400">{t.keepaliveHint(tauGbdt)}</p>
        {!keepaliveFlow ? (
          <p className="mt-3 font-mono text-xs text-slate-400">{t.noKeepalive}</p>
        ) : keepaliveRows.length === 0 ? (
          <p className="mt-3 font-mono text-xs text-slate-400">{t.waitingData}</p>
        ) : (
          <ul className="mt-3 space-y-2">
            {keepaliveRows.map((row) => {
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
                    {formatInt(row.beforeScore)} → {formatInt(row.afterScore)}
                    <span className="ml-1 text-slate-400">
                      ({formatSigned(row.afterScore - row.beforeScore)})
                    </span>
                  </span>
                  <span className="tabular-nums text-slate-400">
                    E{row.beforePrimary} → E{row.afterPrimary} · {hex32(saltNow)}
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
            })}
          </ul>
        )}
      </div>
    </section>
  );
}

export default MtdSaltSandbox;
