/**
 * Typed EN/VI UI copy for the OrthoGuard-XDP web console.
 * English is the default locale. Every metric string that appears here is a
 * label or tooltip only — numeric latency/reload values are derived in
 * HeroHeader from public/data/receipts_summary.json, while parity-counter
 * values live only in web/src/receiptCounters.ts (sourced from their own
 * receipts, not that summary JSON) and are gated on receipts having loaded.
 */

export type Locale = 'en' | 'vi';

export const DEFAULT_LOCALE: Locale = 'en';
export const SUPPORTED_LOCALES: readonly Locale[] = ['en', 'vi'];

/** Frozen sample-flow ids shipped in public/data/sample_flows.json. */
export type ScenarioId =
  | 'dns_tunneling_attack'
  | 'benign_cdn_dns'
  | 'fast_multi_port_scan';

export const WSL2_SCOPE_NOTE_EN =
  'WSL2 Generic XDP + TC (Linux 6.18.58.1) — not native NIC / no Mpps claim' as const;

export interface NavCopy {
  ariaLabel: string;
  overview: string;
  cascade: string;
  scenarios: string;
  receipts: string;
  abi: string;
}

export interface QuickLaunchItemCopy {
  label: string;
  tooltip: string;
}

/**
 * Receipts Dashboard copy (Module 5). Disclosure entries are fixed label
 * text only — every figure in the dashboard itself is read live from
 * public/data/receipts_summary.json / models_v2_bundle.json at render time.
 */
export interface ReceiptsDashboardCopy {
  /** Tooltip for the `#receipts` primary-nav jump link. */
  navTooltip: string;
  /** Mandatory WSL2 generic XDP + TC scope disclosure. */
  scopeNote: string;
  /** Mandatory R1 packet-vs-request honesty disclosure (no per-flow blocked count exists). */
  r1FlowVsPacketNote: string;
  /** Mandatory T4 timing-dependent, non-deterministic honesty disclosure. */
  t4TimingNote: string;
}

export interface CopyDictionary {
  nav: NavCopy;
  receiptsDashboard: ReceiptsDashboardCopy;
  hero: {
    eyebrow: string;
    title: string;
    subtitle: string;
    scopeNote: string;
  };
  language: {
    label: string;
    toggleAria: string;
    enTooltip: string;
    viTooltip: string;
  };
  abi: {
    badge: string;
    title: string;
    description: string;
    tooltip: string;
  };
  kpis: {
    heading: string;
    sourceLoaded: string;
    sourceFallback: string;
    latencyLabel: string;
    latencyUnit: string;
    latencyHint: string;
    ratioLabel: string;
    ratioUnit: string;
    ratioHint: string;
    countersLabel: string;
    countersUnit: string;
    countersHint: string;
    reloadsLabel: string;
    reloadsUnit: string;
    reloadsHint: string;
  };
  quickLaunch: {
    heading: string;
    hint: string;
    dnsTunnel: QuickLaunchItemCopy;
    cdnDns: QuickLaunchItemCopy;
    fastPortscan: QuickLaunchItemCopy;
  };
  data: {
    loading: string;
    loaded: string;
    errorTitle: string;
    retry: string;
  };
  tiers: {
    tier05: string;
    tier1: string;
    tier2Gbdt: string;
    tier2Mlp: string;
  };
  verdicts: {
    pass: string;
    drop: string;
    escalate: string;
  };
  tooltips: {
    latency: string;
    ratio: string;
    counters: string;
    reloads: string;
    abi: string;
    scope: string;
  };
}

const en: CopyDictionary = {
  nav: {
    ariaLabel: 'Primary',
    overview: 'Overview',
    cascade: 'Cascade',
    scenarios: 'Scenarios',
    receipts: 'Receipts',
    abi: 'ABI',
  },
  receiptsDashboard: {
    navTooltip:
      'Receipts Dashboard (WSL2 Generic XDP + TC scope) — latency & verifier, robustness, live red-team and scope/provenance evidence.',
    scopeNote: WSL2_SCOPE_NOTE_EN,
    r1FlowVsPacketNote:
      'R1 honesty: the receipts carry no per-flow blocked count, so no flow-level false-positive rate (FPR) is claimed; the packet-level rate (packets_blocked / packets_seen) and the request-level rate (requests_failed / requests) have different denominators and answer different questions — a request fails if any of its packets alarms, so packet-level harm and request-level harm must not be conflated.',
    t4TimingNote:
      'T4 timing honesty: the paired bidir vs rx-only gap is timing-dependent and non-deterministic — whether the periodic evaluation lands before completion decides whether a pair stops early, so a single early block is not a stable gap.',
  },
  hero: {
    eyebrow: 'Kernel telemetry console',
    title: 'In-kernel XDP/TC telemetry, replayed step by step',
    subtitle:
      'Replay frozen sample flows through Tier-0.5, Tier-1 and the Tier-2 GBDT-MTD / TinyMLP engines with deterministic int32 scores mirrored from the shipped C oracle — no numbers are invented in the browser.',
    scopeNote: WSL2_SCOPE_NOTE_EN,
  },
  language: {
    label: 'Language',
    toggleAria: 'Language',
    enTooltip: 'English (default)',
    viTooltip: 'Tiếng Việt',
  },
  abi: {
    badge: 'ABI v2 · og_abi_v2.h',
    title: 'ABI v2',
    description: '44-byte flow key · f0–f29 · int32 scores',
    tooltip:
      'Frozen ABI v2 contract: common/og_abi_v2.h — 44-byte flow key, 30 features (f0–f29), int32 scores. Model bundle schema orthoguard-v2-web-models/1.',
  },
  kpis: {
    heading: 'Receipt-derived KPIs',
    sourceLoaded:
      'Latency medians and reloads derived from data/receipts_summary.json; parity counters are gated on load but defined in receiptCounters.ts from their source receipts.',
    sourceFallback:
      'Waiting for data/receipts_summary.json — latency/reload values appear once loaded; parity counters stay “—” until then.',
    latencyLabel: 'Tier-1 → Tier-2 GBDT median',
    latencyUnit: 'ns/pkt',
    latencyHint: 'tier1_to_t2_gbdt_mtd · median of 10 trials',
    ratioLabel: 'TinyMLP ÷ GBDT median',
    ratioUnit: '×',
    ratioHint: 'tier1_to_t2_tinymlp median ÷ GBDT-MTD median',
    countersLabel: 'Parity counters — Python–C · BPF harness · JS–C',
    countersUnit: 'verified',
    countersHint:
      'Python–C · BPF harness · JS–C — defined in receiptCounters.ts from their source receipts; shown only once receipts load.',
    reloadsLabel: 'Program reloads — rotation / engine swap',
    reloadsUnit: 'reloads',
    reloadsHint: 'MTD salt rotation + GBDT↔MLP swap (live_redteam r5+r6)',
  },
  quickLaunch: {
    heading: 'Quick launch',
    hint: 'Load a frozen sample flow into the cascade replay.',
    dnsTunnel: {
      label: 'DNS Tunnel',
      tooltip:
        'Attack: dns_tunneling_attack — long high-entropy DNS labels carrying encoded payloads.',
    },
    cdnDns: {
      label: 'CDN DNS',
      tooltip:
        'Benign: benign_cdn_dns — CDN hostnames with comparatively high-entropy names, expected to pass.',
    },
    fastPortscan: {
      label: 'Fast Portscan',
      tooltip:
        'Attack: fast_multi_port_scan — one source probing many destination ports in quick succession (f27 fanout).',
    },
  },
  data: {
    loading: 'Loading models, receipts and sample flows…',
    loaded: 'Bundle, receipts and sample flows loaded.',
    errorTitle: 'Could not load OrthoGuard data',
    retry: 'Retry',
  },
  tiers: {
    tier05: 'Tier-0.5 — early packet-shape gate',
    tier1: 'Tier-1 — single-tree leaf routing',
    tier2Gbdt: 'Tier-2 GBDT-MTD — 3 experts × 6 trees',
    tier2Mlp: 'Tier-2 TinyMLP INT8',
  },
  verdicts: {
    pass: 'PASS',
    drop: 'DROP',
    escalate: 'ESCALATE',
  },
  tooltips: {
    latency:
      'Tier-1 → Tier-2 GBDT-MTD median from receipts_summary.json latency_10trial (BPF_PROG_TEST_RUN, --bench-repeat 100000). WSL2 generic path only — not a native-NIC or Mpps claim.',
    ratio:
      'Computed ratio = TinyMLP median ÷ GBDT-MTD median, both from receipts_summary.json latency_10trial (BPF_PROG_TEST_RUN, --bench-repeat 100000).',
    counters:
      'Verified parity counters are defined once in web/src/receiptCounters.ts from their source receipts (Python–C C-parity gate, BPF harness receipt, and W1 JS-parity receipt) and are not read from the latency/reload summary JSON. HeroHeader shows them only after receipts load; until then it shows “—”.',
    reloads:
      'Program reloads are read from receipts_summary.json live_redteam r5 + r6 (salt rotation and GBDT↔MLP swap).',
    abi:
      'Frozen ABI v2 contract: common/og_abi_v2.h — 44-byte flow key, 30 features (f0–f29), int32 scores. Model bundle schema orthoguard-v2-web-models/1.',
    scope: WSL2_SCOPE_NOTE_EN,
  },
};

const vi: CopyDictionary = {
  nav: {
    ariaLabel: 'Điều hướng chính',
    overview: 'Tổng quan',
    cascade: 'Cascade',
    scenarios: 'Kịch bản',
    receipts: 'Receipts',
    abi: 'ABI',
  },
  receiptsDashboard: {
    navTooltip:
      'Bảng Receipts (phạm vi WSL2 Generic XDP + TC) — bằng chứng latency & verifier, độ bền vững, red-team trực tiếp và phạm vi/provenance.',
    scopeNote:
      'WSL2 Generic XDP + TC (Linux 6.18.58.1) — không phải native NIC / không tuyên bố Mpps',
    r1FlowVsPacketNote:
      'Trung thực R1: receipts không có số flow bị chặn theo từng flow, nên không tuyên bố tỉ lệ dương tính giả theo flow; tỉ lệ theo gói (packets_blocked / packets_seen) và tỉ lệ theo request (requests_failed / requests) có mẫu số khác nhau và trả lời hai câu hỏi khác nhau — một request thất bại nếu bất kỳ gói nào của nó báo động, nên không được đánh đồng hại theo gói với hại theo request.',
    t4TimingNote:
      'Trung thực T4 về thời điểm: khoảng cách cặp bidir so với rx-only phụ thuộc thời điểm và không xác định — việc đánh giá periodic có kịp trước khi hoàn tất hay không quyết định cặp đó có dừng sớm hay không, nên một lần chặn sớm không phải một khoảng cách ổn định.',
  },
  hero: {
    eyebrow: 'Bảng telemetry kernel',
    title: 'Telemetry XDP/TC trong kernel, phát lại từng bước',
    subtitle:
      'Phát lại các flow mẫu đã đóng băng qua Tier-0.5, Tier-1 và các engine Tier-2 GBDT-MTD / TinyMLP với điểm int32 xác định, khớp với C oracle đã ship — trình duyệt không tự bịa số.',
    scopeNote:
      'WSL2 Generic XDP + TC (Linux 6.18.58.1) — không phải native NIC / không tuyên bố Mpps',
  },
  language: {
    label: 'Ngôn ngữ',
    toggleAria: 'Ngôn ngữ',
    enTooltip: 'English (mặc định)',
    viTooltip: 'Tiếng Việt',
  },
  abi: {
    badge: 'ABI v2 · og_abi_v2.h',
    title: 'ABI v2',
    description: 'Flow key 44 byte · f0–f29 · điểm int32',
    tooltip:
      'Hợp đồng ABI v2 đã đóng băng: common/og_abi_v2.h — flow key 44 byte, 30 feature (f0–f29), điểm int32. Schema bundle mô hình orthoguard-v2-web-models/1.',
  },
  kpis: {
    heading: 'KPI từ receipts',
    sourceLoaded:
      'Median latency và reloads tính từ data/receipts_summary.json; bộ đếm parity chỉ hiện khi đã tải nhưng được định nghĩa trong receiptCounters.ts từ receipts nguồn của chúng.',
    sourceFallback:
      'Đang chờ data/receipts_summary.json — giá trị latency/reloads từ receipts sẽ hiện khi tải xong; bộ đếm parity vẫn là “—” đến lúc đó.',
    latencyLabel: 'Median Tier-1 → Tier-2 GBDT',
    latencyUnit: 'ns/pkt',
    latencyHint: 'tier1_to_t2_gbdt_mtd · median của 10 trials',
    ratioLabel: 'Median TinyMLP ÷ GBDT',
    ratioUnit: '×',
    ratioHint: 'Median tier1_to_t2_tinymlp ÷ median GBDT-MTD',
    countersLabel: 'Bộ đếm parity — Python–C · BPF harness · JS–C',
    countersUnit: 'đã kiểm chứng',
    countersHint:
      'Python–C · BPF harness · JS–C — định nghĩa trong receiptCounters.ts từ receipts nguồn; chỉ hiển thị sau khi receipts tải xong.',
    reloadsLabel: 'Reload chương trình — rotation / đổi engine',
    reloadsUnit: 'reloads',
    reloadsHint: 'Xoay salt MTD + swap GBDT↔MLP (live_redteam r5+r6)',
  },
  quickLaunch: {
    heading: 'Khởi chạy nhanh',
    hint: 'Nạp một flow mẫu đã đóng băng vào replay cascade.',
    dnsTunnel: {
      label: 'DNS Tunnel',
      tooltip:
        'Tấn công: dns_tunneling_attack — label DNS dài, entropy cao, mang payload đã mã hoá.',
    },
    cdnDns: {
      label: 'CDN DNS',
      tooltip:
        'Lành tính: benign_cdn_dns — hostname CDN có entropy tương đối cao, kỳ vọng PASS.',
    },
    fastPortscan: {
      label: 'Fast Portscan',
      tooltip:
        'Tấn công: fast_multi_port_scan — một nguồn dò nhiều cổng đích trong thời gian ngắn (f27 fanout).',
    },
  },
  data: {
    loading: 'Đang tải models, receipts và sample flows…',
    loaded: 'Đã tải bundle, receipts và sample flows.',
    errorTitle: 'Không tải được dữ liệu OrthoGuard',
    retry: 'Thử lại',
  },
  tiers: {
    tier05: 'Tier-0.5 — cổng hình dạng gói sớm',
    tier1: 'Tier-1 — định tuyến lá một cây',
    tier2Gbdt: 'Tier-2 GBDT-MTD — 3 experts × 6 trees',
    tier2Mlp: 'Tier-2 TinyMLP INT8',
  },
  verdicts: {
    pass: 'PASS',
    drop: 'DROP',
    escalate: 'ESCALATE',
  },
  tooltips: {
    latency:
      'Median Tier-1 → Tier-2 GBDT-MTD từ receipts_summary.json latency_10trial (BPF_PROG_TEST_RUN, --bench-repeat 100000). Chỉ trên đường generic WSL2 — không phải tuyên bố native-NIC hay Mpps.',
    ratio:
      'Tỷ lệ tính từ receipts_summary.json = median TinyMLP ÷ median GBDT-MTD trong latency_10trial (BPF_PROG_TEST_RUN, --bench-repeat 100000).',
    counters:
      'Bộ đếm parity đã kiểm chứng được định nghĩa một lần trong web/src/receiptCounters.ts từ receipts nguồn của chúng (cổng Python–C C-parity, receipt BPF harness, và receipt JS-parity W1), không đọc từ JSON tóm tắt latency/reloads. HeroHeader chỉ hiển thị sau khi receipts tải xong; trước đó hiển thị “—”.',
    reloads:
      'Số reload chương trình đọc từ receipts_summary.json live_redteam r5 + r6 (xoay salt và swap GBDT↔MLP).',
    abi:
      'Hợp đồng ABI v2 đã đóng băng: common/og_abi_v2.h — flow key 44 byte, 30 feature (f0–f29), điểm int32. Schema bundle mô hình orthoguard-v2-web-models/1.',
    scope:
      'WSL2 Generic XDP + TC (Linux 6.18.58.1) — không phải native NIC / không tuyên bố Mpps',
  },
};

export const copy: Record<Locale, CopyDictionary> = { en, vi };
/** Alias kept short for call sites that prefer `dictionaries[lang]`. */
export const dictionaries = copy;

export function getCopy(locale: Locale = DEFAULT_LOCALE): CopyDictionary {
  return copy[locale] ?? copy.en;
}

/** Map an arbitrary locale string (e.g. navigator.language) to a supported locale. */
export function resolveLocale(value: string | null | undefined): Locale {
  return value?.toLowerCase().startsWith('vi') ? 'vi' : 'en';
}
