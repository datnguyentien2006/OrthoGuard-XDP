import { useMemo, useState } from 'react';
import { Activity, Gauge, Server, ShieldCheck, Zap } from 'lucide-react';
import type { ReceiptsSummary } from '../engine/ogTypes';
import { getCopy, type Locale } from '../i18n/copy';

/**
 * Live red-team panel — pure responsive SVG (no chart library).
 *
 * Every figure is read live from the `receipts` prop (the shipped
 * `receipts_summary.json`): the R1–R7 NetNS veth scenarios from
 * `live_redteam` (run unpatched on the shipped thresholds in
 * `live_redteam.shipped_thresholds`) and the paired sustained-exfiltration
 * trials from `t4_5trial`. Headline rates, the R1 packet-vs-request explainer,
 * the T4 median delta and the per-pair bytes are all computed from those
 * receipt fields at render time — nothing is baked into this component, and
 * until receipts load the panel shows placeholders instead of figures. The
 * R1 packet-vs-request and T4 timing disclosures are the typed
 * `getCopy(lang).receiptsDashboard.{r1FlowVsPacketNote,t4TimingNote}` strings;
 * the R1 explainer shows only the receipt-backed packet-level
 * (packets_blocked / packets_seen) and request-level
 * (requests_failed / requests) rates — the receipts carry no per-flow
 * blocked count, so no flow-level rate is derived.
 * Kernel Telemetry palette: panels #111827 · borders #1F2937 ·
 * emerald = bidir / blocked · violet = rx-only accents · amber = caution ·
 * slate = reference series.
 */

export interface LiveRedTeamPanelProps {
  /** UI locale; English is the default when omitted. */
  lang?: Locale;
  /** Shipped receipts summary; figures render as placeholders when null. */
  receipts?: ReceiptsSummary | null;
}

type ScenarioId = 'r1' | 'r2' | 'r3' | 'r4' | 'r5' | 'r6' | 'r7';

interface PanelCopy {
  title: string;
  subtitle: string;
  thresholdsLabel: string;
  honestyLabel: string;
  gridTitle: string;
  gridHint: string;
  selectHint: string;
  detailTitle: string;
  detailHint: string;
  waiting: string;
  yes: string;
  no: string;
  bytesWord: string;
  dropsWord: string;
  reloadsWord: string;
  serverAliveWord: string;
  cleanWord: string;
  tailcallWord: string;
  packetRateLabel: string;
  requestRateLabel: string;
  explainerTitle: string;
  requestFormulaText: (failed: string, requests: string, pct: string) => string;
  packetFormulaText: (blocked: string, seen: string, pct: string) => string;
  budgetText: (failed: string, requests: string, rate: string, target: string) => string;
  r1Name: string;
  r2Name: string;
  r3Name: string;
  r4Name: string;
  r5Name: string;
  r6Name: string;
  r7Name: string;
  tunnelWord: string;
  cdnWord: string;
  t4Title: string;
  t4Hint: string;
  bidirWord: string;
  rxOnlyWord: string;
  pairWord: string;
  completedWord: string;
  earlyBlockWord: string;
  medianDeltaLabel: string;
  medianDeltaText: (value: string) => string;
  completedText: (bidirDone: string, bidirTotal: string, rxDone: string, rxTotal: string) => string;
  egressPktsLabel: string;
  egressBytesLabel: string;
  egressDropLabel: string;
  pongText: (bidirBytes: string, rxBytes: string) => string;
  timingTitle: string;
  timingText: (earlyList: string, equalCount: string, total: string) => string;
  timingNoneText: (total: string) => string;
  axisBytes: string;
  pairDetailTitle: string;
  bytesBeforeBlockLabel: string;
  bytesRxOnlyLabel: string;
  diffLabel: string;
}

const COPY: Record<Locale, PanelCopy> = {
  en: {
    title: 'Live red team — NetNS veth R1–R7 & paired sustained exfiltration',
    subtitle:
      'Functional NetNS veth runs on the unpatched shipped thresholds — every figure read live from receipts_summary.json.',
    thresholdsLabel: 'Shipped thresholds (receipts, untouched):',
    honestyLabel: 'Scope (receipts):',
    gridTitle: 'Live scenarios R1–R7 — interactive cards',
    gridHint: 'Select a card to inspect its exact receipt counters.',
    selectHint: 'Selected scenario',
    detailTitle: 'Receipt counters',
    detailHint: 'Exact live_redteam fields for the selected scenario.',
    waiting: 'Waiting for receipts_summary.json — figures appear once it loads.',
    yes: 'yes',
    no: 'no',
    bytesWord: 'B',
    dropsWord: 'drops',
    reloadsWord: 'reloads',
    serverAliveWord: 'server alive',
    cleanWord: 'clean teardown',
    tailcallWord: 'tailcall_fail',
    packetRateLabel: 'packet block rate',
    requestRateLabel: 'request failure rate',
    explainerTitle: 'R1 explainer — packet-level vs request-level harm',
    requestFormulaText: (failed, requests, pct) =>
      `Request-level: requests_failed ${failed} / requests ${requests} = ${pct}`,
    packetFormulaText: (blocked, seen, pct) =>
      `Packet-level: packets_blocked ${blocked} / packets_seen ${seen} = ${pct}`,
    budgetText: (failed, requests, rate, target) =>
      `Request budget (receipts): ${failed} of ${requests} requests failed (request_failure_rate ${rate}; model_target_row_fpr ${target}).`,
    r1Name: 'Benign hard negatives',
    r2Name: 'Modern flood availability',
    r3Name: 'Confidentiality — DNS tunnel vs CDN',
    r4Name: 'Portscan',
    r5Name: 'Perturbation + salt rotation',
    r6Name: 'Engine swap GBDT ↔ MLP',
    r7Name: 'Teardown',
    tunnelWord: 'DNS tunnel blocked',
    cdnWord: 'CDN DNS blocked',
    t4Title: 'Rule-3 T4 — paired trials (bidir vs rx-only)',
    t4Hint: 'Bytes sent before block or completion per pair; hover or focus a pair to inspect it.',
    bidirWord: 'bidir',
    rxOnlyWord: 'rx-only',
    pairWord: 'Pair',
    completedWord: 'complete',
    earlyBlockWord: 'early block',
    medianDeltaLabel: 'bytes_rx_minus_bidir · median',
    medianDeltaText: (value) => `Median paired difference (rx-only − bidir): ${value} B`,
    completedText: (bidirDone, bidirTotal, rxDone, rxTotal) =>
      `Completed: bidir ${bidirDone} / ${bidirTotal} · rx-only ${rxDone} / ${rxTotal}`,
    egressPktsLabel: 'egress_pkts_delta · median',
    egressBytesLabel: 'egress_bytes_delta · median',
    egressDropLabel: 'egress_drop_delta · median',
    pongText: (bidirBytes, rxBytes) =>
      `Server PONG across TC egress: median egress bytes ${bidirBytes} B with TC egress attached (bidir) vs ${rxBytes} B without it (rx-only).`,
    timingTitle: 'Timing-dependent — read with care',
    timingText: (earlyList, equalCount, total) =>
      `Non-deterministic: only pair(s) ${earlyList} stopped early; the other ${equalCount} of ${total} pairs completed with identical bytes in both modes. Whether the periodic evaluation lands before completion decides the outcome, so a single early block is not a stable gap.`,
    timingNoneText: (total) =>
      `All ${total} pairs completed with identical bytes in both modes; no early block was observed in this batch.`,
    axisBytes: 'bytes_sent',
    pairDetailTitle: 'Pair detail',
    bytesBeforeBlockLabel: 'bidir_bytes_sent',
    bytesRxOnlyLabel: 'rx_only_bytes_sent',
    diffLabel: 'bytes_difference_rx_minus_bidir',
  },
  vi: {
    title: 'Red team trực tiếp — NetNS veth R1–R7 & exfiltration paired',
    subtitle:
      'Các lượt NetNS veth chức năng trên ngưỡng đã ship, không patch — mọi số liệu đọc trực tiếp từ receipts_summary.json.',
    thresholdsLabel: 'Ngưỡng đã ship (receipts, không đổi):',
    honestyLabel: 'Phạm vi (receipts):',
    gridTitle: 'Kịch bản trực tiếp R1–R7 — thẻ tương tác',
    gridHint: 'Chọn một thẻ để xem bộ đếm receipts chính xác của nó.',
    selectHint: 'Kịch bản đã chọn',
    detailTitle: 'Bộ đếm receipts',
    detailHint: 'Các trường live_redteam chính xác của kịch bản đã chọn.',
    waiting: 'Đang chờ receipts_summary.json — số liệu sẽ hiện khi tải xong.',
    yes: 'có',
    no: 'không',
    bytesWord: 'B',
    dropsWord: 'gói bị drop',
    reloadsWord: 'reloads',
    serverAliveWord: 'server còn sống',
    cleanWord: 'teardown sạch',
    tailcallWord: 'tailcall_fail',
    packetRateLabel: 'tỉ lệ chặn theo gói',
    requestRateLabel: 'tỉ lệ thất bại theo request',
    explainerTitle: 'Giải thích R1 — hại theo gói so với theo request',
    requestFormulaText: (failed, requests, pct) =>
      `Theo request: requests_failed ${failed} / requests ${requests} = ${pct}`,
    packetFormulaText: (blocked, seen, pct) =>
      `Theo gói: packets_blocked ${blocked} / packets_seen ${seen} = ${pct}`,
    budgetText: (failed, requests, rate, target) =>
      `Ngân sách request (receipts): ${failed} / ${requests} request thất bại (request_failure_rate ${rate}; model_target_row_fpr ${target}).`,
    r1Name: 'Âm tính khó (hard negative)',
    r2Name: 'Flood hiện đại — khả dụng',
    r3Name: 'Bảo mật — DNS tunnel so với CDN',
    r4Name: 'Quét cổng (portscan)',
    r5Name: 'Perturbation + xoay salt',
    r6Name: 'Đổi engine GBDT ↔ MLP',
    r7Name: 'Teardown',
    tunnelWord: 'DNS tunnel bị chặn',
    cdnWord: 'CDN DNS bị chặn',
    t4Title: 'Rule-3 T4 — trial theo cặp (bidir so với rx-only)',
    t4Hint: 'Số byte đã gửi trước khi bị chặn hoặc hoàn tất theo từng cặp; di chuột hoặc focus để xem.',
    bidirWord: 'bidir',
    rxOnlyWord: 'rx-only',
    pairWord: 'Cặp',
    completedWord: 'hoàn tất',
    earlyBlockWord: 'chặn sớm',
    medianDeltaLabel: 'bytes_rx_minus_bidir · median',
    medianDeltaText: (value) => `Hiệu số median theo cặp (rx-only − bidir): ${value} B`,
    completedText: (bidirDone, bidirTotal, rxDone, rxTotal) =>
      `Hoàn tất: bidir ${bidirDone} / ${bidirTotal} · rx-only ${rxDone} / ${rxTotal}`,
    egressPktsLabel: 'egress_pkts_delta · median',
    egressBytesLabel: 'egress_bytes_delta · median',
    egressDropLabel: 'egress_drop_delta · median',
    pongText: (bidirBytes, rxBytes) =>
      `Server PONG qua TC egress: median byte egress ${bidirBytes} B khi gắn TC egress (bidir) so với ${rxBytes} B khi không gắn (rx-only).`,
    timingTitle: 'Phụ thuộc thời điểm — đọc thận trọng',
    timingText: (earlyList, equalCount, total) =>
      `Không xác định: chỉ cặp ${earlyList} dừng sớm; ${equalCount} / ${total} cặp còn lại hoàn tất với số byte giống hệt ở cả hai chế độ. Việc đánh giá periodic có kịp trước khi hoàn tất hay không quyết định kết quả, nên một lần chặn sớm không phải một khoảng cách ổn định.`,
    timingNoneText: (total) =>
      `Cả ${total} cặp đều hoàn tất với số byte giống hệt ở cả hai chế độ; đợt này không quan sát thấy chặn sớm.`,
    axisBytes: 'bytes_sent',
    pairDetailTitle: 'Chi tiết cặp',
    bytesBeforeBlockLabel: 'bidir_bytes_sent',
    bytesRxOnlyLabel: 'rx_only_bytes_sent',
    diffLabel: 'bytes_difference_rx_minus_bidir',
  },
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function digRecord(root: unknown, ...keys: string[]): Record<string, unknown> | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return isRecord(cur) ? cur : null;
}

function digNumber(root: unknown, ...keys: string[]): number | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return typeof cur === 'number' && Number.isFinite(cur) ? cur : null;
}

function digBool(root: unknown, ...keys: string[]): boolean | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return typeof cur === 'boolean' ? cur : null;
}

function digString(root: unknown, ...keys: string[]): string | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return typeof cur === 'string' && cur.length > 0 ? cur : null;
}

function digArrayLength(root: unknown, ...keys: string[]): number | null {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return null;
    cur = cur[key];
  }
  return Array.isArray(cur) ? cur.length : null;
}

function formatInt(value: number | null): string {
  return value !== null ? Math.trunc(value).toLocaleString('en-US') : '—';
}

function formatExact(value: number | null): string {
  return value !== null ? String(value) : '—';
}

function formatPct(rate: number | null): string {
  return rate !== null && Number.isFinite(rate) ? `${(rate * 100).toFixed(1)}%` : '—';
}

function rateOf(numerator: number | null, denominator: number | null): number | null {
  if (numerator === null || denominator === null || denominator <= 0) return null;
  return numerator / denominator;
}

/** Sum every numeric *tailcall_fail* field under a scenario record (live). */
function tailcallSum(rec: Record<string, unknown> | null): number | null {
  if (!rec) return null;
  let total = 0;
  let found = false;
  for (const [key, value] of Object.entries(rec)) {
    if (key.includes('tailcall_fail') && typeof value === 'number' && Number.isFinite(value)) {
      total += value;
      found = true;
    }
  }
  return found ? total : null;
}

interface LiveData {
  present: boolean;
  tau05: number | null;
  tau2: number | null;
  tau2Mlp: number | null;
  honesty: string | null;
  r1: {
    scenario: string | null;
    flowsCreated: number | null;
    pktsSeen: number | null;
    pktsParsed: number | null;
    verdictBlock: number | null;
    verdictPass: number | null;
    packetsBlocked: number | null;
    budgetSeen: number | null;
    packetBlockRate: number | null;
    requests: number | null;
    requestsFailed: number | null;
    requestsOk: number | null;
    requestFailureRate: number | null;
    modelTargetFpr: number | null;
    dnsBlocked: number | null;
    dnsSeen: number | null;
    egressPkts: number | null;
    egressDrop: number | null;
    tailcall: number | null;
  };
  r2: {
    scenario: string | null;
    verdictBlock: number | null;
    egressDrop: number | null;
    egressPkts: number | null;
    egressBytes: number | null;
    flowsCreated: number | null;
    pktsSeen: number | null;
    tier05: number | null;
    tier1: number | null;
    serverAlive: boolean | null;
    tailcall: number | null;
  };
  r3: {
    scenario: string | null;
    tunnelBlocked: number | null;
    tunnelSeen: number | null;
    tunnelRate: number | null;
    cdnBlocked: number | null;
    cdnSeen: number | null;
    cdnRate: number | null;
    rateDifference: number | null;
    bidirBlock: number | null;
    rxBlock: number | null;
    bidirEgressPkts: number | null;
    rxEgressPkts: number | null;
  };
  r4: {
    scenario: string | null;
    verdictBlock: number | null;
    flowsCreated: number | null;
    pktsSeen: number | null;
    attempts: number | null;
    refused: number | null;
    openCount: number | null;
    tailcall: number | null;
  };
  r5: {
    scenario: string | null;
    reloads: number | null;
    rotations: number | null;
    attachCalls: number | null;
    budgetOk: number | null;
    budgetFailed: number | null;
    budgetRequests: number | null;
    tailcall: number | null;
  };
  r6: {
    scenario: string | null;
    reloads: number | null;
    engineSwaps: number | null;
    attachCalls: number | null;
    flowsCreated: number | null;
    tailcall: number | null;
  };
  r7: {
    scenario: string | null;
    clean: boolean | null;
    tailcallTotal: number | null;
    netnsRemaining: number | null;
    bpffsAfter: number | null;
    detachErrors: number | null;
    teardownErrors: number | null;
  };
}

interface T4Pair {
  pairIndex: number | null;
  bidirBytes: number | null;
  rxBytes: number | null;
  diff: number | null;
}

interface T4Data {
  present: boolean;
  pairs: T4Pair[];
  medianDiff: number | null;
  bidirCompleted: number | null;
  rxCompleted: number | null;
  bidirEgressPktsMedian: number | null;
  bidirEgressBytesMedian: number | null;
  bidirEgressDropMedian: number | null;
  rxEgressPktsMedian: number | null;
  rxEgressBytesMedian: number | null;
  rxEgressDropMedian: number | null;
  note: string | null;
}

export function LiveRedTeamPanel({ lang, receipts }: LiveRedTeamPanelProps) {
  const locale: Locale = lang === 'vi' ? 'vi' : 'en';
  const t = COPY[locale];
  const shared = getCopy(locale);
  const [selected, setSelected] = useState<ScenarioId>('r3');
  const [activePairIndex, setActivePairIndex] = useState<number | null>(null);

  const live = useMemo<LiveData>(() => {
    const root = digRecord(receipts, 'live_redteam');
    const r1 = digRecord(root, 'r1');
    const r2 = digRecord(root, 'r2');
    const r3 = digRecord(root, 'r3');
    const r4 = digRecord(root, 'r4');
    const r5 = digRecord(root, 'r5');
    const r6 = digRecord(root, 'r6');
    const r7 = digRecord(root, 'r7');
    const tailBy = digRecord(r7, 'tailcall_fail_by_scenario');
    let tailTotal: number | null = null;
    if (tailBy) {
      let sum = 0;
      let seen = false;
      for (const key of Object.keys(tailBy)) {
        const part = tailcallSum(digRecord(tailBy, key));
        if (part !== null) {
          sum += part;
          seen = true;
        }
      }
      tailTotal = seen ? sum : null;
    }
    return {
      present: root !== null,
      tau05: digNumber(root, 'shipped_thresholds', 'tau_05'),
      tau2: digNumber(root, 'shipped_thresholds', 'tau_2'),
      tau2Mlp: digNumber(root, 'shipped_thresholds', 'tau_2_mlp'),
      honesty: digString(receipts, 'scope', 'netns_redteam', 'honesty'),
      r1: {
        scenario: digString(r1, 'scenario'),
        flowsCreated: digNumber(r1, 'flows_created_delta'),
        pktsSeen: digNumber(r1, 'pkts_seen_delta'),
        pktsParsed: digNumber(r1, 'pkts_parsed_delta'),
        verdictBlock: digNumber(r1, 'verdict_block_delta'),
        verdictPass: digNumber(r1, 'verdict_pass_delta'),
        packetsBlocked: digNumber(r1, 'benign_hard_negative_budget', 'packets_blocked') ?? digNumber(r1, 'verdict_block_delta'),
        budgetSeen: digNumber(r1, 'benign_hard_negative_budget', 'packets_seen') ?? digNumber(r1, 'pkts_seen_delta'),
        packetBlockRate: digNumber(r1, 'benign_hard_negative_budget', 'packet_block_rate'),
        requests: digNumber(r1, 'benign_hard_negative_budget', 'requests'),
        requestsFailed: digNumber(r1, 'benign_hard_negative_budget', 'requests_failed'),
        requestsOk: digNumber(r1, 'benign_hard_negative_budget', 'requests_ok'),
        requestFailureRate: digNumber(r1, 'benign_hard_negative_budget', 'request_failure_rate'),
        modelTargetFpr: digNumber(r1, 'benign_hard_negative_budget', 'model_target_row_fpr'),
        dnsBlocked: digNumber(r1, 'dns_packets_blocked'),
        dnsSeen: digNumber(r1, 'dns_packets_seen'),
        egressPkts: digNumber(r1, 'egress_pkts_delta'),
        egressDrop: digNumber(r1, 'egress_drop_delta'),
        tailcall: digNumber(r1, 'tailcall_fail_delta'),
      },
      r2: {
        scenario: digString(r2, 'scenario'),
        verdictBlock: digNumber(r2, 'verdict_block_delta') ?? digNumber(r2, 'stage_summary', 'verdict_block'),
        egressDrop: digNumber(r2, 'egress_drop_delta'),
        egressPkts: digNumber(r2, 'egress_pkts_delta'),
        egressBytes: digNumber(r2, 'egress_bytes_delta'),
        flowsCreated: digNumber(r2, 'flows_created_delta'),
        pktsSeen: digNumber(r2, 'pkts_seen_delta'),
        tier05: digNumber(r2, 'stage_tier05_delta'),
        tier1: digNumber(r2, 'stage_tier1_delta'),
        serverAlive: digBool(r2, 'server_process_alive') ?? digBool(r2, 'liveness', 'server_alive'),
        tailcall: digNumber(r2, 'tailcall_fail_delta'),
      },
      r3: {
        scenario: digString(r3, 'scenario'),
        tunnelBlocked: digNumber(r3, 'dns_tunnel_vs_cdn', 'tunnel', 'packets_blocked'),
        tunnelSeen: digNumber(r3, 'dns_tunnel_vs_cdn', 'tunnel', 'packets_seen'),
        tunnelRate: digNumber(r3, 'dns_tunnel_vs_cdn', 'tunnel', 'block_rate'),
        cdnBlocked: digNumber(r3, 'dns_tunnel_vs_cdn', 'cdn', 'packets_blocked'),
        cdnSeen: digNumber(r3, 'dns_tunnel_vs_cdn', 'cdn', 'packets_seen'),
        cdnRate: digNumber(r3, 'dns_tunnel_vs_cdn', 'cdn', 'block_rate'),
        rateDifference: digNumber(r3, 'dns_tunnel_vs_cdn', 'block_rate_difference_tunnel_minus_cdn'),
        bidirBlock: digNumber(r3, 'bidir_verdict_block_delta'),
        rxBlock: digNumber(r3, 'rx_only_verdict_block_delta'),
        bidirEgressPkts: digNumber(r3, 'bidir_egress_pkts_delta'),
        rxEgressPkts: digNumber(r3, 'rx_only_egress_pkts_delta'),
      },
      r4: {
        scenario: digString(r4, 'scenario'),
        verdictBlock: digNumber(r4, 'verdict_block_delta'),
        flowsCreated: digNumber(r4, 'flows_created_delta'),
        pktsSeen: digNumber(r4, 'pkts_seen_delta'),
        attempts: digNumber(r4, 'portscan', 'attempts'),
        refused: digNumber(r4, 'portscan', 'refused'),
        openCount: digNumber(r4, 'portscan', 'open'),
        tailcall: digNumber(r4, 'tailcall_fail_delta'),
      },
      r5: {
        scenario: digString(r5, 'scenario'),
        reloads: digNumber(r5, 'reloads'),
        rotations: digNumber(r5, 'rotations'),
        attachCalls: digNumber(r5, 'attach_calls'),
        budgetOk: digNumber(r5, 'benign_keepalive_during_rotation', 'ok'),
        budgetFailed: digNumber(r5, 'benign_keepalive_during_rotation', 'failed'),
        budgetRequests: digNumber(r5, 'benign_keepalive_during_rotation', 'requests'),
        tailcall: digNumber(r5, 'tailcall_fail_delta'),
      },
      r6: {
        scenario: digString(r6, 'scenario'),
        reloads: digNumber(r6, 'reloads'),
        engineSwaps: digNumber(r6, 'engine_swaps'),
        attachCalls: digNumber(r6, 'attach_calls'),
        flowsCreated: digNumber(r6, 'flows_created_delta'),
        tailcall: digNumber(r6, 'tailcall_fail_delta'),
      },
      r7: {
        scenario: digString(r7, 'scenario'),
        clean: digBool(r7, 'clean'),
        tailcallTotal: tailTotal,
        netnsRemaining: digArrayLength(r7, 'netns_remaining'),
        bpffsAfter: digArrayLength(r7, 'bpffs_og_entries_after'),
        detachErrors: digArrayLength(r7, 'detach_errors'),
        teardownErrors: digArrayLength(r7, 'teardown_errors'),
      },
    };
  }, [receipts]);

  const t4 = useMemo<T4Data>(() => {
    const root = digRecord(receipts, 't4_5trial');
    const stats = digRecord(root, 'stats');
    const pairsRaw: unknown = digRecord(stats, 'measured_difference')?.['pairs'];
    const pairs: T4Pair[] = Array.isArray(pairsRaw)
      ? pairsRaw
          .filter(isRecord)
          .map((pair) => {
            const bidirBytes = digNumber(pair, 'bidir_bytes_sent');
            const rxBytes = digNumber(pair, 'rx_only_bytes_sent');
            const stored = digNumber(pair, 'bytes_difference_rx_minus_bidir');
            return {
              pairIndex: digNumber(pair, 'pair_index'),
              bidirBytes,
              rxBytes,
              diff:
                stored ??
                (bidirBytes !== null && rxBytes !== null ? rxBytes - bidirBytes : null),
            };
          })
          .filter((pair) => pair.bidirBytes !== null && pair.rxBytes !== null)
          .sort((a, b) => (a.pairIndex ?? 0) - (b.pairIndex ?? 0))
      : [];
    const med = (mode: string, metric: string) =>
      digNumber(stats, mode, 'metrics', metric, 'median');
    return {
      present: root !== null && pairs.length > 0,
      pairs,
      medianDiff: digNumber(stats, 'measured_difference', 'bytes_rx_minus_bidir', 'median'),
      bidirCompleted: digNumber(stats, 'bidir', 'completed_count'),
      rxCompleted: digNumber(stats, 'rx_only', 'completed_count'),
      bidirEgressPktsMedian: med('bidir', 'egress_pkts_delta'),
      bidirEgressBytesMedian: med('bidir', 'egress_bytes_delta'),
      bidirEgressDropMedian: med('bidir', 'egress_drop_delta'),
      rxEgressPktsMedian: med('rx_only', 'egress_pkts_delta'),
      rxEgressBytesMedian: med('rx_only', 'egress_bytes_delta'),
      rxEgressDropMedian: med('rx_only', 'egress_drop_delta'),
      note: digString(digRecord(receipts, 'live_redteam'), 't4', 'measured_bidir_vs_rx_only', 'note'),
    };
  }, [receipts]);

  /* --- R1 packet-vs-request explainer (all values computed live) --- */
  /*
   * The receipts carry no per-flow blocked count, so no flow-level rate is
   * derived. Only the receipt-backed packet-level rate
   * (packets_blocked / packets_seen) and request-level rate
   * (requests_failed / requests, receipt field `request_failure_rate`)
   * are shown; they have different denominators and answer different
   * questions (see the qualitative disclosure above).
   */
  const packetRate = rateOf(live.r1.packetsBlocked, live.r1.budgetSeen);
  const requestRate =
    live.r1.requestFailureRate ?? rateOf(live.r1.requestsFailed, live.r1.requests);
  const requestFormula = t.requestFormulaText(
    formatInt(live.r1.requestsFailed),
    formatInt(live.r1.requests),
    formatPct(requestRate),
  );
  const packetFormula = t.packetFormulaText(
    formatInt(live.r1.packetsBlocked),
    formatInt(live.r1.budgetSeen),
    formatPct(packetRate),
  );
  const budgetLine = t.budgetText(
    formatInt(live.r1.requestsFailed),
    formatInt(live.r1.requests),
    formatExact(live.r1.requestFailureRate),
    formatExact(live.r1.modelTargetFpr),
  );

  /* --- T4 derived counts (computed from the live pairs) --- */
  const earlyPairs = t4.pairs.filter((pair) => (pair.diff ?? 0) > 0);
  const equalPairs = t4.pairs.filter((pair) => (pair.diff ?? 0) === 0);
  const earlyList = earlyPairs
    .map((pair) => (pair.pairIndex !== null ? String(pair.pairIndex) : '?'))
    .join(', ');
  const preferredPair =
    [...t4.pairs].sort((a, b) => (b.diff ?? 0) - (a.diff ?? 0))[0] ?? t4.pairs[0] ?? null;
  const activePair =
    t4.pairs.find((pair) => pair.pairIndex === activePairIndex) ?? preferredPair;
  const t4Max = t4.pairs.reduce(
    (max, pair) => Math.max(max, pair.bidirBytes ?? 0, pair.rxBytes ?? 0),
    0,
  );
  const axisMax = t4Max > 0 ? Math.ceil(t4Max / 50000) * 50000 : 1;

  /* --- Paired-bar geometry (vertical, linear bytes scale) --- */
  const T4_W = 760;
  const T4_H = 360;
  const T4_L = 56;
  const T4_R = 744;
  const T4_T = 40;
  const T4_B = T4_H - 88;
  const T4_PLOT_H = T4_B - T4_T;
  const T4_PLOT_W = T4_R - T4_L;
  const t4Y = (v: number): number =>
    T4_B - (Math.min(Math.max(v, 0), axisMax) / axisMax) * T4_PLOT_H;
  const t4GroupW = t4.pairs.length > 0 ? T4_PLOT_W / t4.pairs.length : T4_PLOT_W;
  const t4BarW = Math.max(18, Math.min(56, t4GroupW * 0.3));

  const thresholdText = `${t.thresholdsLabel} τ0.5 ${formatExact(live.tau05)} · τ2 ${formatExact(live.tau2)} · τ2-MLP ${formatExact(live.tau2Mlp)}`;

  const boolText = (value: boolean | null): string =>
    value === null ? '—' : value ? t.yes : t.no;

  interface DetailRow {
    label: string;
    value: string;
  }
  const detailRows: Record<ScenarioId, DetailRow[]> = {
    r1: [
      { label: 'flows_created_delta', value: formatInt(live.r1.flowsCreated) },
      { label: 'pkts_seen_delta', value: formatInt(live.r1.pktsSeen) },
      { label: 'pkts_parsed_delta', value: formatInt(live.r1.pktsParsed) },
      { label: 'verdict_block_delta', value: formatInt(live.r1.verdictBlock) },
      { label: 'verdict_pass_delta', value: formatInt(live.r1.verdictPass) },
      { label: t.packetRateLabel, value: `${formatInt(live.r1.packetsBlocked)} / ${formatInt(live.r1.budgetSeen)} (${formatPct(packetRate)})` },
      { label: t.requestRateLabel, value: `${formatInt(live.r1.requestsFailed)} / ${formatInt(live.r1.requests)} (${formatPct(requestRate)})` },
      { label: 'dns_packets_blocked / dns_packets_seen', value: `${formatInt(live.r1.dnsBlocked)} / ${formatInt(live.r1.dnsSeen)}` },
      { label: 'egress_pkts_delta', value: formatInt(live.r1.egressPkts) },
      { label: 'egress_drop_delta', value: formatInt(live.r1.egressDrop) },
      { label: t.tailcallWord, value: formatInt(live.r1.tailcall) },
    ],
    r2: [
      { label: 'verdict_block_delta', value: formatInt(live.r2.verdictBlock) },
      { label: 'egress_drop_delta (TC_ACT_SHOT)', value: formatInt(live.r2.egressDrop) },
      { label: 'egress_pkts_delta', value: formatInt(live.r2.egressPkts) },
      { label: 'egress_bytes_delta', value: formatInt(live.r2.egressBytes) },
      { label: 'flows_created_delta', value: formatInt(live.r2.flowsCreated) },
      { label: 'pkts_seen_delta', value: formatInt(live.r2.pktsSeen) },
      { label: 'stage_tier05_delta', value: formatInt(live.r2.tier05) },
      { label: 'stage_tier1_delta', value: formatInt(live.r2.tier1) },
      { label: t.serverAliveWord, value: boolText(live.r2.serverAlive) },
      { label: t.tailcallWord, value: formatInt(live.r2.tailcall) },
    ],
    r3: [
      { label: `${t.tunnelWord} (packets_blocked / packets_seen)`, value: `${formatInt(live.r3.tunnelBlocked)} / ${formatInt(live.r3.tunnelSeen)} (${formatPct(live.r3.tunnelRate)})` },
      { label: `${t.cdnWord} (packets_blocked / packets_seen)`, value: `${formatInt(live.r3.cdnBlocked)} / ${formatInt(live.r3.cdnSeen)} (${formatPct(live.r3.cdnRate)})` },
      { label: 'block_rate_difference_tunnel_minus_cdn', value: formatExact(live.r3.rateDifference) },
      { label: 'bidir_verdict_block_delta', value: formatInt(live.r3.bidirBlock) },
      { label: 'rx_only_verdict_block_delta', value: formatInt(live.r3.rxBlock) },
      { label: 'bidir_egress_pkts_delta', value: formatInt(live.r3.bidirEgressPkts) },
      { label: 'rx_only_egress_pkts_delta', value: formatInt(live.r3.rxEgressPkts) },
    ],
    r4: [
      { label: 'verdict_block_delta', value: formatInt(live.r4.verdictBlock) },
      { label: 'flows_created_delta', value: formatInt(live.r4.flowsCreated) },
      { label: 'pkts_seen_delta', value: formatInt(live.r4.pktsSeen) },
      { label: 'portscan.attempts', value: formatInt(live.r4.attempts) },
      { label: 'portscan.refused', value: formatInt(live.r4.refused) },
      { label: 'portscan.open', value: formatInt(live.r4.openCount) },
      { label: t.tailcallWord, value: formatInt(live.r4.tailcall) },
    ],
    r5: [
      { label: 'reloads', value: formatInt(live.r5.reloads) },
      { label: 'rotations', value: formatInt(live.r5.rotations) },
      { label: 'attach_calls', value: formatInt(live.r5.attachCalls) },
      { label: 'benign_keepalive_during_rotation (ok / failed / requests)', value: `${formatInt(live.r5.budgetOk)} / ${formatInt(live.r5.budgetFailed)} / ${formatInt(live.r5.budgetRequests)}` },
      { label: t.tailcallWord, value: formatInt(live.r5.tailcall) },
    ],
    r6: [
      { label: 'reloads', value: formatInt(live.r6.reloads) },
      { label: 'engine_swaps', value: formatInt(live.r6.engineSwaps) },
      { label: 'attach_calls', value: formatInt(live.r6.attachCalls) },
      { label: 'flows_created_delta', value: formatInt(live.r6.flowsCreated) },
      { label: t.tailcallWord, value: formatInt(live.r6.tailcall) },
    ],
    r7: [
      { label: 'clean', value: boolText(live.r7.clean) },
      { label: `${t.tailcallWord} (all scenarios, summed live)`, value: formatInt(live.r7.tailcallTotal) },
      { label: 'netns_remaining', value: formatInt(live.r7.netnsRemaining) },
      { label: 'bpffs_og_entries_after', value: formatInt(live.r7.bpffsAfter) },
      { label: 'detach_errors', value: formatInt(live.r7.detachErrors) },
      { label: 'teardown_errors', value: formatInt(live.r7.teardownErrors) },
    ],
  };

  const scenarioNames: Record<ScenarioId, string> = {
    r1: t.r1Name,
    r2: t.r2Name,
    r3: t.r3Name,
    r4: t.r4Name,
    r5: t.r5Name,
    r6: t.r6Name,
    r7: t.r7Name,
  };
  const scenarioReceipts: Record<ScenarioId, string | null> = {
    r1: live.r1.scenario,
    r2: live.r2.scenario,
    r3: live.r3.scenario,
    r4: live.r4.scenario,
    r5: live.r5.scenario,
    r6: live.r6.scenario,
    r7: live.r7.scenario,
  };
  const cardHeadline: Record<ScenarioId, string> = {
    r1: `${formatInt(live.r1.packetsBlocked)} / ${formatInt(live.r1.budgetSeen)}`,
    r2: formatInt(live.r2.verdictBlock),
    r3: `${formatInt(live.r3.tunnelBlocked)} / ${formatInt(live.r3.tunnelSeen)}`,
    r4: formatInt(live.r4.verdictBlock),
    r5: formatInt(live.r5.reloads),
    r6: formatInt(live.r6.reloads),
    r7: formatInt(live.r7.tailcallTotal),
  };
  const cardSubline: Record<ScenarioId, string> = {
    r1: `${t.packetRateLabel} ${formatPct(packetRate)} · ${t.requestRateLabel} ${formatPct(requestRate)}`,
    r2: `${t.dropsWord} · TC_ACT_SHOT ${formatInt(live.r2.egressDrop)} · ${t.serverAliveWord}: ${boolText(live.r2.serverAlive)}`,
    r3: `${t.tunnelWord} ${formatPct(live.r3.tunnelRate)} · ${t.cdnWord} ${formatInt(live.r3.cdnBlocked)} / ${formatInt(live.r3.cdnSeen)}`,
    r4: `${t.dropsWord} · flows ${formatInt(live.r4.flowsCreated)}`,
    r5: `${t.reloadsWord} · rotations ${formatInt(live.r5.rotations)}`,
    r6: `${t.reloadsWord} · engine_swaps ${formatInt(live.r6.engineSwaps)}`,
    r7: `${t.cleanWord}: ${boolText(live.r7.clean)} · ${t.tailcallWord} ${formatInt(live.r7.tailcallTotal)}`,
  };

  const cardButton = (id: ScenarioId) => {
    const isSelected = selected === id;
    return (
      <button
        key={id}
        type="button"
        aria-pressed={isSelected}
        aria-label={`${id.toUpperCase()} — ${scenarioNames[id]}: ${cardHeadline[id]}; ${cardSubline[id]}`}
        onClick={() => setSelected(id)}
        className={`w-full rounded-md border px-3 py-3 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-emerald-400/60 ${
          isSelected
            ? 'border-emerald-500/60 bg-emerald-500/10 ring-1 ring-emerald-500/40'
            : 'border-[#1F2937] bg-[#0B0F19] hover:border-slate-500/60'
        }`}
      >
        <span className="flex items-baseline justify-between gap-2">
          <span className="font-mono text-xs font-bold tracking-widest text-emerald-300 uppercase">{id}</span>
          <span className="font-mono text-[10px] break-all text-slate-500">{scenarioReceipts[id] ?? 'live_redteam'}</span>
        </span>
        <span className="mt-1 block text-[13px] leading-4 font-medium text-slate-100">{scenarioNames[id]}</span>
        <span className="mt-2 block font-mono text-xl leading-6 font-semibold text-slate-50 tabular-nums">
          {cardHeadline[id]}
        </span>
        <span className="mt-1 block font-mono text-[11px] leading-4 text-slate-400 tabular-nums">{cardSubline[id]}</span>
      </button>
    );
  };

  return (
    <section
      data-testid="live-redteam-panel"
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <ShieldCheck className="size-5 text-emerald-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{t.subtitle}</p>
        </div>
        <span className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-mono text-xs font-semibold whitespace-nowrap text-amber-200 tabular-nums">
          {thresholdText}
        </span>
      </div>

      {live.honesty ? (
        <p className="mt-3 font-mono text-[11px] leading-4 text-slate-400">
          {t.honestyLabel} {live.honesty}
        </p>
      ) : null}

      {/* ---- R1–R7 interactive card grid ---- */}
      <h3 className="mt-6 flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        <Activity className="size-4 text-emerald-400" aria-hidden="true" />
        {t.gridTitle}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-slate-400">{t.gridHint}</p>

      {!live.present ? (
        <p className="mt-3 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waiting}
        </p>
      ) : (
        <>
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4" role="group" aria-label={t.gridTitle}>
            {(['r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7'] as const).map((id) => cardButton(id))}
          </div>

          <div aria-live="polite" className="mt-3 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <h4 className="flex flex-wrap items-baseline gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.detailTitle}
              <span className="text-emerald-300 normal-case">
                {selected.toUpperCase()} · {scenarioNames[selected]}
              </span>
            </h4>
            <p className="mt-1 font-mono text-[11px] text-slate-400">{t.detailHint}</p>
            <dl className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {detailRows[selected].map((row) => (
                <div key={row.label} className="rounded border border-[#1F2937] bg-[#111827] px-2.5 py-2">
                  <dt className="font-mono text-[10px] leading-3 break-all text-slate-400">{row.label}</dt>
                  <dd className="mt-0.5 font-mono text-sm font-semibold text-slate-50 tabular-nums">{row.value}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-2 font-mono text-[10px] text-slate-500">
              {t.selectHint}: {selected.toUpperCase()}
              {scenarioReceipts[selected] ? ` · ${scenarioReceipts[selected]}` : ''}
            </p>
          </div>

          {/* ---- R1 packet-vs-request explainer (computed live) ---- */}
          <div className="mt-3 rounded-lg border border-violet-500/40 bg-violet-500/10 p-4">
            <h4 className="font-mono text-xs tracking-[0.18em] text-violet-200 uppercase">{t.explainerTitle}</h4>
            <p className="mt-2 max-w-3xl text-sm leading-5 text-violet-100/90">
              {shared.receiptsDashboard.r1FlowVsPacketNote}
            </p>
            <div className="mt-3 grid gap-2 md:grid-cols-2">
              <p className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2.5 font-mono text-sm text-slate-100 tabular-nums">
                <span className="mr-2 font-semibold text-red-300">{t.packetRateLabel}</span>
                {packetFormula}
              </p>
              <p className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2.5 font-mono text-sm text-slate-100 tabular-nums">
                <span className="mr-2 font-semibold text-violet-300">{t.requestRateLabel}</span>
                {requestFormula}
              </p>
            </div>
            <p className="mt-2 font-mono text-[11px] leading-4 text-violet-200/80 tabular-nums">{budgetLine}</p>
          </div>
        </>
      )}

      {/* ---- T4 paired trials ---- */}
      <h3 className="mt-8 flex items-center gap-2 font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
        <Zap className="size-4 text-violet-400" aria-hidden="true" />
        {t.t4Title}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-slate-400">{t.t4Hint}</p>
      <div className="mt-2 flex flex-wrap items-center gap-4 font-mono text-[11px] text-slate-300">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-emerald-500" aria-hidden="true" />
          {t.bidirWord}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-violet-500" aria-hidden="true" />
          {t.rxOnlyWord}
        </span>
        <span className="text-slate-400">{t.axisBytes}</span>
      </div>

      {!t4.present ? (
        <p className="mt-3 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waiting}
        </p>
      ) : (
        <>
          <div className="mt-3 grid gap-2 md:grid-cols-3">
            <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2.5">
              <p className="font-mono text-[10px] tracking-wide text-emerald-200/80 uppercase">{t.medianDeltaLabel}</p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-emerald-100 tabular-nums">
                {t.medianDeltaText(formatInt(t4.medianDiff))}
              </p>
            </div>
            <div className="rounded-md border border-violet-500/40 bg-violet-500/10 px-3 py-2.5">
              <p className="font-mono text-[10px] tracking-wide text-violet-200/80 uppercase">{t.completedWord}</p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-violet-100 tabular-nums">
                {t.completedText(
                  formatInt(t4.bidirCompleted),
                  formatInt(t4.pairs.length),
                  formatInt(t4.rxCompleted),
                  formatInt(t4.pairs.length),
                )}
              </p>
            </div>
            <div className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2.5">
              <p className="flex items-center gap-1.5 font-mono text-[10px] tracking-wide text-slate-400 uppercase">
                <Server className="size-3.5 text-amber-400" aria-hidden="true" />
                TC egress
              </p>
              <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100 tabular-nums">
                {t.pongText(formatInt(t4.bidirEgressBytesMedian), formatInt(t4.rxEgressBytesMedian))}
              </p>
            </div>
          </div>

          <dl className="mt-2 grid gap-2 font-mono text-xs sm:grid-cols-3">
            <div className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2">
              <dt className="text-[10px] tracking-wide text-slate-400 uppercase">{t.egressPktsLabel}</dt>
              <dd className="mt-0.5 text-slate-100 tabular-nums">
                {t.bidirWord} <span className="font-semibold">{formatInt(t4.bidirEgressPktsMedian)}</span> · {t.rxOnlyWord}{' '}
                <span className="font-semibold">{formatInt(t4.rxEgressPktsMedian)}</span>
              </dd>
            </div>
            <div className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2">
              <dt className="text-[10px] tracking-wide text-slate-400 uppercase">{t.egressBytesLabel}</dt>
              <dd className="mt-0.5 text-slate-100 tabular-nums">
                {t.bidirWord} <span className="font-semibold">{formatInt(t4.bidirEgressBytesMedian)} {t.bytesWord}</span> ·{' '}
                {t.rxOnlyWord} <span className="font-semibold">{formatInt(t4.rxEgressBytesMedian)} {t.bytesWord}</span>
              </dd>
            </div>
            <div className="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2">
              <dt className="text-[10px] tracking-wide text-slate-400 uppercase">{t.egressDropLabel}</dt>
              <dd className="mt-0.5 text-slate-100 tabular-nums">
                {t.bidirWord} <span className="font-semibold">{formatInt(t4.bidirEgressDropMedian)}</span> · {t.rxOnlyWord}{' '}
                <span className="font-semibold">{formatInt(t4.rxEgressDropMedian)}</span>
              </dd>
            </div>
          </dl>

          <div className="mt-3 overflow-x-auto rounded-lg border border-[#1F2937] bg-[#0B0F19] p-2">
            <svg
              viewBox={`0 0 ${T4_W} ${T4_H}`}
              width="100%"
              className="h-auto min-w-[640px]"
              role="img"
              aria-label={`${t.t4Title}: ${t4.pairs.map((pair) => `${t.pairWord} ${pair.pairIndex ?? '?'} ${t.bidirWord} ${formatInt(pair.bidirBytes)} ${t.bytesWord}, ${t.rxOnlyWord} ${formatInt(pair.rxBytes)} ${t.bytesWord}`).join('; ')}`}
              preserveAspectRatio="xMidYMid meet"
            >
              <title>{t.t4Title}</title>
              {[0, 0.5, 1].map((tick) => (
                <g key={`t4-tick-${tick}`}>
                  <line x1={T4_L} y1={t4Y(axisMax * tick)} x2={T4_R} y2={t4Y(axisMax * tick)} stroke="#1F2937" strokeWidth={1} />
                  <text x={T4_L - 8} y={t4Y(axisMax * tick) + 4} textAnchor="end" fontSize={10} fill="#94A3B8" fontFamily="monospace">
                    {formatInt(Math.round(axisMax * tick))}
                  </text>
                </g>
              ))}
              {t4.pairs.map((pair, i) => {
                const centre = T4_L + t4GroupW * (i + 0.5);
                const bidirTop = pair.bidirBytes !== null ? t4Y(pair.bidirBytes) : T4_B;
                const rxTop = pair.rxBytes !== null ? t4Y(pair.rxBytes) : T4_B;
                const isActive = activePair?.pairIndex === pair.pairIndex && pair.pairIndex !== null;
                const outcome = (pair.diff ?? 0) > 0 ? t.earlyBlockWord : t.completedWord;
                return (
                  <g
                    key={`pair-${pair.pairIndex ?? i}`}
                    data-pair={pair.pairIndex ?? i}
                    tabIndex={0}
                    role="img"
                    aria-label={`${t.pairWord} ${pair.pairIndex ?? '?'}: ${t.bidirWord} ${formatInt(pair.bidirBytes)} ${t.bytesWord} · ${t.rxOnlyWord} ${formatInt(pair.rxBytes)} ${t.bytesWord} · ${t.diffLabel} ${formatInt(pair.diff)} ${t.bytesWord} · ${outcome}`}
                    className="cursor-pointer outline-none"
                    onMouseEnter={() => {
                      if (pair.pairIndex !== null) setActivePairIndex(pair.pairIndex);
                    }}
                    onMouseOver={() => {
                      if (pair.pairIndex !== null) setActivePairIndex(pair.pairIndex);
                    }}
                    onFocus={() => {
                      if (pair.pairIndex !== null) setActivePairIndex(pair.pairIndex);
                    }}
                    onClick={() => {
                      if (pair.pairIndex !== null) setActivePairIndex(pair.pairIndex);
                    }}
                  >
                    <title>{`${t.pairWord} ${pair.pairIndex ?? '?'}: ${t.bidirWord} ${formatInt(pair.bidirBytes)} ${t.bytesWord} · ${t.rxOnlyWord} ${formatInt(pair.rxBytes)} ${t.bytesWord} · ${t.diffLabel} ${formatInt(pair.diff)} ${t.bytesWord} · ${outcome}`}</title>
                    <rect
                      x={centre - t4BarW - 3}
                      y={bidirTop}
                      width={t4BarW}
                      height={Math.max(0, T4_B - bidirTop)}
                      fill="#10B981"
                      fillOpacity={0.9}
                      stroke={isActive ? '#F8FAFC' : 'none'}
                      strokeWidth={isActive ? 2 : 0}
                    />
                    <rect
                      x={centre + 3}
                      y={rxTop}
                      width={t4BarW}
                      height={Math.max(0, T4_B - rxTop)}
                      fill="#8B5CF6"
                      fillOpacity={0.9}
                      stroke={isActive ? '#F8FAFC' : 'none'}
                      strokeWidth={isActive ? 2 : 0}
                    />
                    <text x={centre - t4BarW / 2 - 3} y={bidirTop - 6} textAnchor="middle" fontSize={10} fill="#34D399" fontFamily="monospace">
                      {formatInt(pair.bidirBytes)}
                    </text>
                    <text x={centre + t4BarW / 2 + 3} y={rxTop - 6} textAnchor="middle" fontSize={10} fill="#C4B5FD" fontFamily="monospace">
                      {formatInt(pair.rxBytes)}
                    </text>
                    <text x={centre} y={T4_B + 20} textAnchor="middle" fontSize={11} fill="#E5E7EB" fontFamily="monospace">
                      {`${t.pairWord} ${pair.pairIndex ?? '?'}`}
                    </text>
                    <text
                      x={centre}
                      y={T4_B + 36}
                      textAnchor="middle"
                      fontSize={10}
                      fill={(pair.diff ?? 0) > 0 ? '#FBBF24' : '#94A3B8'}
                      fontFamily="monospace"
                    >
                      {outcome}
                    </text>
                  </g>
                );
              })}
              <line x1={T4_L} y1={T4_B} x2={T4_R} y2={T4_B} stroke="#374151" strokeWidth={1.5} />
            </svg>
          </div>

          <div aria-live="polite" className="mt-3 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <h4 className="font-mono text-xs tracking-[0.18em] text-slate-300 uppercase">
              {t.pairDetailTitle}
              {activePair ? (
                <span className="ml-2 text-violet-300 normal-case">
                  {t.pairWord} {activePair.pairIndex ?? '?'}
                </span>
              ) : null}
            </h4>
            {activePair ? (
              <dl className="mt-3 grid gap-2 font-mono text-xs sm:grid-cols-3">
                <div className="rounded border border-emerald-500/30 bg-[#111827] px-2.5 py-2">
                  <dt className="text-[10px] tracking-wide break-all text-slate-400">{t.bytesBeforeBlockLabel}</dt>
                  <dd className="mt-0.5 text-base font-semibold text-emerald-200 tabular-nums">
                    {formatInt(activePair.bidirBytes)} {t.bytesWord}
                  </dd>
                </div>
                <div className="rounded border border-violet-500/30 bg-[#111827] px-2.5 py-2">
                  <dt className="text-[10px] tracking-wide break-all text-slate-400">{t.bytesRxOnlyLabel}</dt>
                  <dd className="mt-0.5 text-base font-semibold text-violet-200 tabular-nums">
                    {formatInt(activePair.rxBytes)} {t.bytesWord}
                  </dd>
                </div>
                <div className="rounded border border-[#1F2937] bg-[#111827] px-2.5 py-2">
                  <dt className="text-[10px] tracking-wide break-all text-slate-400">{t.diffLabel}</dt>
                  <dd className="mt-0.5 text-base font-semibold text-slate-50 tabular-nums">
                    {formatInt(activePair.diff)} {t.bytesWord}
                  </dd>
                </div>
              </dl>
            ) : (
              <p className="mt-2 font-mono text-xs text-slate-400">{t.waiting}</p>
            )}
          </div>

          <ul className="mt-2 space-y-1.5">
            {t4.pairs.map((pair, i) => (
              <li
                key={`pair-exact-${pair.pairIndex ?? i}`}
                data-pair={pair.pairIndex ?? i}
                tabIndex={0}
                onMouseEnter={() => {
                  if (pair.pairIndex !== null) setActivePairIndex(pair.pairIndex);
                }}
                onFocus={() => {
                  if (pair.pairIndex !== null) setActivePairIndex(pair.pairIndex);
                }}
                onClick={() => {
                  if (pair.pairIndex !== null) setActivePairIndex(pair.pairIndex);
                }}
                className={`flex flex-wrap items-baseline gap-x-3 gap-y-1 rounded-md border px-3 py-2 font-mono text-xs outline-none focus-visible:ring-2 focus-visible:ring-violet-400/60 ${
                  activePair?.pairIndex === pair.pairIndex && pair.pairIndex !== null
                    ? 'border-violet-500/50 bg-violet-500/10 text-violet-100'
                    : 'border-[#1F2937] bg-[#0B0F19] text-slate-300'
                }`}
              >
                <span className="font-semibold text-slate-100">
                  {t.pairWord} {pair.pairIndex ?? '?'}
                </span>
                <span className="tabular-nums text-emerald-300">
                  {t.bidirWord} {formatInt(pair.bidirBytes)} {t.bytesWord}
                </span>
                <span className="tabular-nums text-violet-300">
                  {t.rxOnlyWord} {formatInt(pair.rxBytes)} {t.bytesWord}
                </span>
                <span className="tabular-nums text-slate-400">
                  {t.diffLabel} {formatInt(pair.diff)} {t.bytesWord} ·{' '}
                  {(pair.diff ?? 0) > 0 ? t.earlyBlockWord : t.completedWord}
                </span>
              </li>
            ))}
          </ul>

          <div className="mt-3 flex gap-3 rounded-lg border border-amber-400/50 bg-amber-400/5 px-4 py-3">
            <Gauge className="mt-0.5 size-5 shrink-0 text-amber-300" aria-hidden="true" />
            <div>
              <p className="font-mono text-sm font-semibold text-amber-100">{t.timingTitle}</p>
              <p className="mt-1 font-mono text-xs leading-5 text-amber-200/90 tabular-nums">
                {earlyPairs.length > 0
                  ? t.timingText(earlyList, formatInt(equalPairs.length), formatInt(t4.pairs.length))
                  : t.timingNoneText(formatInt(t4.pairs.length))}
              </p>
              <p className="mt-1 font-mono text-[11px] leading-4 text-amber-200/80">
                {shared.receiptsDashboard.t4TimingNote}
              </p>
              {t4.note ? (
                <p className="mt-1 font-mono text-[11px] leading-4 text-amber-200/70">{t4.note}</p>
              ) : null}
            </div>
          </div>
        </>
      )}
    </section>
  );
}

export default LiveRedTeamPanel;
