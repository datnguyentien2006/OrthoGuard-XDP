/**
 * Typed EN/VI UI copy for the OrthoGuard-XDP web console.
 * English is the default locale. Metric values are derived at render time
 * from public/data/*.json; the strings here are labels, scope notes and
 * receipt-banner disclosures only.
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
export const WSL2_SCOPE_NOTE_VI =
  'WSL2 Generic XDP + TC (Linux 6.18.58.1) — không phải native NIC / không tuyên bố Mpps' as const;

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

export interface ReceiptsDashboardCopy {
  navTooltip: string;
  scopeNote: string;
  r1FlowVsPacketNote: string;
  t4TimingNote: string;
}

export interface TabsCopy {
  ariaLabel: string;
  livePipeline: string;
  randomStressLab: string;
  holdoutReplay: string;
  modelAnatomy: string;
  paperReceipts: string;
}

export interface FamilyCopy {
  title: string;
  benign: string;
  availabilityDos: string;
  confidentialityExfilC2: string;
  integrityScanAbuse: string;
}

export interface FunnelCopy {
  title: string;
  tier05Drop: string;
  tier05Pass: string;
  tier1ClearBenign: string;
  tier1ClearAttack: string;
  tier2GbdtPass: string;
  tier2GbdtDrop: string;
  tier2MlpPass: string;
  tier2MlpDrop: string;
  entryUnevaluatedPass: string;
}

export interface HistogramCopy {
  title: string;
  benign: string;
  attack: string;
  threshold: string;
  tier05: string;
  gbdtMtd: string;
  tinyMlp: string;
}

export interface SaltSweepCopy {
  title: string;
  salt: string;
  recall: string;
  fpr: string;
}

export interface HoldoutReplayCopy {
  title: string;
  summary: string;
  scopeBanner: string;
  family: FamilyCopy;
  funnel: FunnelCopy;
  histogram: HistogramCopy;
  saltSweep: SaltSweepCopy;
  disclaimer: string;
}

export interface RandomStressCopy {
  title: string;
  intro: string;
  levels: { mild: string; moderate: string; severe: string };
  generate: string;
  seedError: string;
  invariants: string;
  attacksBlocked: string;
  benignPassed: string;
  disagreements: string;
  earlyExit: string;
  routingTitle: string;
  shiftTitle: string;
  tableTitle: string;
  inspect: string;
  inspectVariant: string;
  deltas: string;
  disclaimer: string;
}

export interface ModelAnatomyCopy {
  title: string;
}

export interface CopyDictionary {
  nav: NavCopy;
  receiptsDashboard: ReceiptsDashboardCopy;
  tabs: TabsCopy;
  holdoutReplay: HoldoutReplayCopy;
  randomStress: RandomStressCopy;
  modelAnatomy: ModelAnatomyCopy;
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
      'Receipts Dashboard (WSL2 Generic XDP + TC) — latency, verifier, robustness, live red-team.',
    scopeNote: WSL2_SCOPE_NOTE_EN,
    r1FlowVsPacketNote:
      'R1 honesty: no per-flow blocked count, so no flow-level FPR claim; packet-level vs request-level rates have different denominators.',
    t4TimingNote:
      'T4 honesty: bidir vs rx-only gap is timing-dependent and non-deterministic.',
  },
  tabs: {
    ariaLabel: 'Console sections',
    livePipeline: 'Live Pipeline',
    randomStressLab: 'Random Stress Lab',
    holdoutReplay: 'Holdout Replay',
    modelAnatomy: 'Model Anatomy',
    paperReceipts: 'Paper Receipts',
  },
  holdoutReplay: {
    title: 'Holdout Replay',
    summary:
      '240 unseen held-out flows (og_modern_cia / heldout_eval): zero cherry-picking, low false-positive rate 1.4%–4.2%, 4-salt MTD stability ΔFPR = 0.000.',
    scopeBanner:
      'Scope: og_modern_cia zero-shot only — excluded from public LODO folds. Gate-2 0.610890 is distinct from R1 rescore 0.648641. Live pkt1/2/3 verdicts are deferred, awaiting pkt6+ (window_first).',
    family: {
      title: 'By family',
      benign: 'Benign',
      availabilityDos: 'Availability DoS',
      confidentialityExfilC2: 'Confidentiality exfiltration / C2',
      integrityScanAbuse: 'Integrity scan / abuse',
    },
    funnel: {
      title: 'Terminal-stage funnel',
      tier05Drop: 'Tier-0.5 DROP',
      tier05Pass: 'Tier-0.5 PASS',
      tier1ClearBenign: 'Tier-1 clear benign',
      tier1ClearAttack: 'Tier-1 clear attack',
      tier2GbdtPass: 'Tier-2 GBDT PASS',
      tier2GbdtDrop: 'Tier-2 GBDT DROP',
      tier2MlpPass: 'Tier-2 MLP PASS',
      tier2MlpDrop: 'Tier-2 MLP DROP',
      entryUnevaluatedPass: 'Deferred / Early-Stage PASS (pkt 1/2/3 awaiting pkt 6+)',
    },
    histogram: {
      title: 'Score histograms',
      benign: 'Benign',
      attack: 'Attack',
      threshold: 'Threshold τ',
      tier05: 'Tier-0.5',
      gbdtMtd: 'Tier-2 GBDT-MTD',
      tinyMlp: 'Tier-2 TinyMLP INT8',
    },
    saltSweep: {
      title: '4-salt MTD sweep',
      salt: 'Salt',
      recall: 'Recall',
      fpr: 'FPR',
    },
    disclaimer:
      'Browser replay of frozen bundle/dataset through the integer-parity TS engine; not live kernel XDP traffic; no latency/verifier/Mpps claim.',
  },
  randomStress: {
    title: 'Random Stress Lab',
    intro:
      'Generates 10 fresh protocol-valid random flows per click across 3 difficulty levels and runs the real integer-only AI model live in browser.',
    levels: {
      mild: 'Best / Clean ±5–10%',
      moderate: 'Average / Noisy Enterprise ±20–35%',
      severe: 'Worst / Stealth Evasion ±45–75%',
    },
    generate: 'Generate & Run 10 Random Flows',
    seedError: 'Enter 1–8 hex digits, e.g. 0x9e3779b9.',
    invariants: 'Invariants',
    attacksBlocked: 'Attacks Blocked',
    benignPassed: 'Benign Passed',
    disagreements: 'Tier-2 Disagreements / Verdict Flips',
    earlyExit: 'Early-tier fast path',
    routingTitle: 'Batch Outcome & Cascade Routing',
    shiftTitle: 'Before → After Score Shift & Threshold Margin',
    tableTitle: '10-Flow Batch Results',
    inspect: 'Inspect in Model Anatomy →',
    inspectVariant: 'Inspect Variant in Model Anatomy →',
    deltas: 'Top 6 mutated feature deltas',
    disclaimer:
      'Stochastic protocol-valid stress variants test robustness and do not replace paper holdout benchmarks; synthetic invariant-repaired jitter, not real-world evasion evidence; not live traffic; no latency/verifier/Mpps claim.',
  },
  modelAnatomy: {
    title: 'Model Anatomy',
  },
  hero: {
    eyebrow: 'Kernel telemetry console',
    title: 'In-kernel XDP/TC telemetry, replayed step by step',
    subtitle:
      'Frozen flows replayed through Tier-0.5/1 + Tier-2 GBDT-MTD/TinyMLP; deterministic int32 scores matching the shipped C oracle.',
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
      'ABI v2 (common/og_abi_v2.h): 44-byte flow key, f0–f29, int32; schema orthoguard-v2-web-models/1.',
  },
  kpis: {
    heading: 'Receipt-derived KPIs',
    sourceLoaded:
      'Latencies/reloads from data/receipts_summary.json; parity counters from receiptCounters.ts, shown after load.',
    sourceFallback:
      'Waiting for data/receipts_summary.json — values appear after load; counters stay “—”.',
    latencyLabel: 'Tier-1 → Tier-2 GBDT median',
    latencyUnit: 'ns/pkt',
    latencyHint: 'tier1_to_t2_gbdt_mtd · median of 10 trials',
    ratioLabel: 'TinyMLP ÷ GBDT median',
    ratioUnit: '×',
    ratioHint: 'tier1_to_t2_tinymlp median ÷ GBDT-MTD median',
    countersLabel: 'Parity counters — Python–C · BPF harness · JS–C',
    countersUnit: 'verified',
    countersHint: 'From receiptCounters.ts source receipts; shown after receipts load.',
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
        'Attack: dns_tunneling_attack — long high-entropy DNS labels with encoded payload.',
    },
    cdnDns: {
      label: 'CDN DNS',
      tooltip:
        'Benign: benign_cdn_dns — CDN names with comparatively high entropy; expected PASS.',
    },
    fastPortscan: {
      label: 'Fast Portscan',
      tooltip:
        'Attack: fast_multi_port_scan — one source probing many ports quickly (f27 fanout).',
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
      'Tier-1 → Tier-2 GBDT-MTD median from receipts_summary.json latency_10trial (BPF_PROG_TEST_RUN, --bench-repeat 100000). WSL2 generic only.',
    ratio:
      'TinyMLP median ÷ GBDT-MTD median from receipts_summary.json latency_10trial.',
    counters:
      'Parity counters from receiptCounters.ts source receipts (not the summary JSON); shown after load, else “—”.',
    reloads:
      'From receipts_summary.json live_redteam r5+r6: salt rotation + GBDT↔MLP swap.',
    abi:
      'ABI v2 (common/og_abi_v2.h): 44-byte flow key, f0–f29, int32; schema orthoguard-v2-web-models/1.',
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
      'Receipts Dashboard (WSL2 Generic XDP + TC) — latency, verifier, robustness, red-team trực tiếp.',
    scopeNote: 'WSL2 Generic XDP + TC (Linux 6.18.58.1) — không phải native NIC / không tuyên bố Mpps',
    r1FlowVsPacketNote:
      'Trung thực R1: không có số chặn theo flow nên không tuyên bố theo flow; theo gói vs theo request: mẫu số khác nhau.',
    t4TimingNote:
      'Trung thực T4: gap bidir vs rx-only phụ thuộc thời điểm, không xác định.',
  },
  tabs: {
    ariaLabel: 'Mục của console',
    livePipeline: 'Pipeline trực tiếp',
    randomStressLab: 'Lab stress ngẫu nhiên',
    holdoutReplay: 'Phát lại holdout',
    modelAnatomy: 'Giải phẫu mô hình',
    paperReceipts: 'Receipts cho bài báo',
  },
  holdoutReplay: {
    title: 'Phát lại holdout',
    summary:
      '240 luồng held-out chưa thấy (og_modern_cia / heldout_eval): zero cherry-picking, FPR thấp 1.4%–4.2%, ổn định MTD 4 salt ΔFPR = 0.000.',
    scopeBanner:
      'Phạm vi: zero-shot trên og_modern_cia — excluded from public LODO folds. Gate-2 0.610890 khác R1 rescore 0.648641. Verdict pkt1/2/3 bị hoãn so với pkt6+ (window_first).',
    family: {
      title: 'Theo họ',
      benign: 'Lành tính',
      availabilityDos: 'Availability DoS',
      confidentialityExfilC2: 'Rò rỉ dữ liệu / C2 (confidentiality)',
      integrityScanAbuse: 'Quét khám phá / lạm dụng (integrity)',
    },
    funnel: {
      title: 'Phễu giai đoạn cuối',
      tier05Drop: 'Tier-0.5 DROP',
      tier05Pass: 'Tier-0.5 PASS',
      tier1ClearBenign: 'Tier-1: rõ benign',
      tier1ClearAttack: 'Tier-1: rõ attack',
      tier2GbdtPass: 'Tier-2 GBDT PASS',
      tier2GbdtDrop: 'Tier-2 GBDT DROP',
      tier2MlpPass: 'Tier-2 MLP PASS',
      tier2MlpDrop: 'Tier-2 MLP DROP',
      entryUnevaluatedPass: 'Hoãn / PASS giai đoạn sớm (pkt 1/2/3 chờ pkt 6+)',
    },
    histogram: {
      title: 'Histogram điểm',
      benign: 'Lành tính',
      attack: 'Tấn công',
      threshold: 'Ngưỡng τ',
      tier05: 'Tier-0.5',
      gbdtMtd: 'Tier-2 GBDT-MTD',
      tinyMlp: 'Tier-2 TinyMLP INT8',
    },
    saltSweep: {
      title: 'Quét 4 salt MTD',
      salt: 'Salt',
      recall: 'Recall',
      fpr: 'FPR',
    },
    disclaimer:
      'Phát lại trên trình duyệt từ bundle/dataset đóng băng bằng engine TS tương đương số nguyên; không phải traffic XDP kernel trực tiếp; không tuyên bố latency/verifier/Mpps.',
  },
  randomStress: {
    title: 'Lab stress ngẫu nhiên',
    intro:
      'Tạo 10 luồng ngẫu nhiên hợp lệ giao thức mỗi lần bấm qua 3 mức độ khó và chạy mô hình AI số nguyên thật ngay trong trình duyệt.',
    levels: {
      mild: 'Tốt nhất / Sạch ±5–10%',
      moderate: 'Trung bình / Doanh nghiệp nhiễu ±20–35%',
      severe: 'Xấu nhất / Né tránh tàng hình ±45–75%',
    },
    generate: 'Tạo & chạy 10 luồng ngẫu nhiên',
    seedError: 'Nhập 1–8 chữ số hex, ví dụ 0x9e3779b9.',
    invariants: 'Bất biến',
    attacksBlocked: 'Tấn công bị chặn',
    benignPassed: 'Benign được cho qua',
    disagreements: 'Bất đồng Tier-2 / Đảo verdict',
    earlyExit: 'Đường nhanh tầng sớm',
    routingTitle: 'Kết quả batch & định tuyến cascade',
    shiftTitle: 'Dịch điểm trước → sau & biên ngưỡng',
    tableTitle: 'Kết quả batch 10 luồng',
    inspect: 'Xem trong Giải phẫu mô hình →',
    inspectVariant: 'Xem biến thể trong Giải phẫu mô hình →',
    deltas: 'Top 6 biến đổi đặc trưng',
    disclaimer:
      'Biến thể stress hợp lệ giao thức mang tính ngẫu nhiên để kiểm tra độ bền và không thay thế benchmark holdout trong bài báo; jitter tổng hợp đã sửa bất biến, không phải bằng chứng né tránh thực tế; không phải live traffic; không khẳng định latency/verifier/Mpps.',
  },
  modelAnatomy: {
    title: 'Giải phẫu mô hình',
  },
  hero: {
    eyebrow: 'Bảng telemetry kernel',
    title: 'Telemetry XDP/TC trong kernel, phát lại từng bước',
    subtitle:
      'Phát lại flow đóng băng qua Tier-0.5/1 + Tier-2 GBDT-MTD/TinyMLP; điểm int32 xác định khớp C oracle đã ship.',
    scopeNote: WSL2_SCOPE_NOTE_VI,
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
      'ABI v2 (common/og_abi_v2.h): flow key 44 byte, f0–f29, int32; schema orthoguard-v2-web-models/1.',
  },
  kpis: {
    heading: 'KPI từ receipts',
    sourceLoaded:
      'Latency/reloads từ data/receipts_summary.json; bộ đếm parity từ receiptCounters.ts, hiện sau khi tải.',
    sourceFallback:
      'Đang chờ data/receipts_summary.json — giá trị hiện sau khi tải; bộ đếm vẫn “—”.',
    latencyLabel: 'Median Tier-1 → Tier-2 GBDT',
    latencyUnit: 'ns/pkt',
    latencyHint: 'tier1_to_t2_gbdt_mtd · median của 10 trials',
    ratioLabel: 'Median TinyMLP ÷ GBDT',
    ratioUnit: '×',
    ratioHint: 'Median tier1_to_t2_tinymlp ÷ median GBDT-MTD',
    countersLabel: 'Bộ đếm parity — Python–C · BPF harness · JS–C',
    countersUnit: 'đã kiểm chứng',
    countersHint: 'Từ receipts nguồn trong receiptCounters.ts; hiện sau khi tải.',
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
        'Tấn công: dns_tunneling_attack — label DNS dài entropy cao, mang payload mã hoá.',
    },
    cdnDns: {
      label: 'CDN DNS',
      tooltip:
        'Lành tính: benign_cdn_dns — hostname CDN entropy tương đối cao; kỳ vọng PASS.',
    },
    fastPortscan: {
      label: 'Fast Portscan',
      tooltip:
        'Tấn công: fast_multi_port_scan — một nguồn dò nhiều cổng đích nhanh (f27 fanout).',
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
      'Median Tier-1 → Tier-2 GBDT-MTD từ receipts_summary.json latency_10trial (BPF_PROG_TEST_RUN, --bench-repeat 100000). Chỉ đường generic WSL2.',
    ratio:
      'Median TinyMLP ÷ median GBDT-MTD từ receipts_summary.json latency_10trial.',
    counters:
      'Bộ đếm parity từ receipts nguồn trong receiptCounters.ts (không phải summary JSON); “—” đến khi tải xong.',
    reloads:
      'Từ receipts_summary.json live_redteam r5+r6: xoay salt + swap GBDT↔MLP.',
    abi:
      'ABI v2 (common/og_abi_v2.h): flow key 44 byte, f0–f29, int32; schema orthoguard-v2-web-models/1.',
    scope: WSL2_SCOPE_NOTE_VI,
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
