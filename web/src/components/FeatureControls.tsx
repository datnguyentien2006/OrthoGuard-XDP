import { useEffect, useMemo, useState } from 'react';
import type { KeyboardEvent, ReactNode } from 'react';
import { ChevronDown, RotateCcw, SlidersHorizontal } from 'lucide-react';
import type { ModelsV2Bundle } from '../engine/ogTypes';
import type { Locale } from '../i18n/copy';

/**
 * Interactive f0–f29 feature editor (controlled).
 *
 * The parent owns the effective 30-feature vector; every slider / number
 * commit is reported verbatim via `onFeatureChange(index, value)` (int32
 * truncation only — the engine itself never scales or clamps). Slider
 * bounds below are a UI convenience with generous headroom over the shipped
 * sample maxima; the number fields accept any int32 and always win.
 *
 * Groups: DNS cleartext (f23/f24), cross-flow fanout (f26/f27),
 * timing & packet lengths (f0–f17), TC egress lifetime counters (f28/f29),
 * plus a collapsible all-30 view (f0–f29).
 *
 * Kernel Telemetry theme: canvas #0B0F19 · panels #111827 · borders #1F2937.
 */

export interface FeatureControlsProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  features: readonly number[] | null;
  modifiedIndices: readonly number[] | ReadonlySet<number> | null;
  onFeatureChange: (index: number, value: number) => void;
  onReset: () => void;
}

/* Fallback names/units (bundle.features order) used when bundle is absent. */
const FALLBACK_NAMES: readonly string[] = [
  'win_bytes', 'ewma_pkt_len', 'win_min_pkt_len', 'win_max_pkt_len',
  'win_pkt_len_span', 'win_small_pkt_cnt', 'win_pkts', 'win_duration_us',
  'ewma_iat_us', 'win_min_iat_us', 'win_max_iat_us', 'win_iat_span_us',
  'handshake_rtt_us', 'win_psh_cnt', 'win_ack_cnt', 'win_srv_pkts',
  'win_srv_bytes', 'win_asym_ratio_x100', 'early_pkt1_payload',
  'early_pkt2_payload', 'early_pkt3_payload', 'tls_ch_sni_len',
  'tls_ch_cipher_cnt', 'dns_qname_len', 'dns_qname_entropy_x100',
  'win_ctrl_flag_cnt', 'src_flow_rate_1s', 'src_dport_fanout_1s',
  'flow_cum_client_bytes', 'flow_cum_up_down_x100',
];
const FALLBACK_UNITS: readonly string[] = [
  'bytes', 'bytes', 'bytes', 'bytes', 'bytes', 'count', 'count',
  'microseconds', 'microseconds', 'microseconds', 'microseconds',
  'microseconds', 'microseconds', 'count', 'count', 'count', 'bytes',
  'ratio_x100', 'bytes', 'bytes', 'bytes', 'octets', 'count', 'octets',
  'entropy_x100', 'count', 'flows_per_second', 'count', 'bytes', 'ratio_x100',
];

/* Slider conveniences per feature index: { max, step }. Number fields are
   authoritative and accept any int32 (see commitText in FeatureRow). */
const FEATURE_RANGES: readonly { max: number; step: number }[] = [
  { max: 300000, step: 100 }, // f0 win_bytes
  { max: 15000, step: 10 }, // f1 ewma_pkt_len
  { max: 1500, step: 1 }, // f2 win_min_pkt_len
  { max: 65535, step: 10 }, // f3 win_max_pkt_len
  { max: 65535, step: 10 }, // f4 win_pkt_len_span
  { max: 128, step: 1 }, // f5 win_small_pkt_cnt
  { max: 4096, step: 1 }, // f6 win_pkts
  { max: 120000, step: 100 }, // f7 win_duration_us
  { max: 5000, step: 1 }, // f8 ewma_iat_us
  { max: 1000, step: 1 }, // f9 win_min_iat_us
  { max: 10000, step: 10 }, // f10 win_max_iat_us
  { max: 10000, step: 10 }, // f11 win_iat_span_us
  { max: 1000, step: 1 }, // f12 handshake_rtt_us
  { max: 256, step: 1 }, // f13 win_psh_cnt
  { max: 256, step: 1 }, // f14 win_ack_cnt
  { max: 256, step: 1 }, // f15 win_srv_pkts
  { max: 10000, step: 10 }, // f16 win_srv_bytes
  { max: 1000, step: 1 }, // f17 win_asym_ratio_x100
  { max: 65535, step: 10 }, // f18 early_pkt1_payload
  { max: 65535, step: 10 }, // f19 early_pkt2_payload
  { max: 65535, step: 10 }, // f20 early_pkt3_payload
  { max: 1024, step: 1 }, // f21 tls_ch_sni_len
  { max: 256, step: 1 }, // f22 tls_ch_cipher_cnt
  { max: 1024, step: 1 }, // f23 dns_qname_len
  { max: 1000, step: 1 }, // f24 dns_qname_entropy_x100
  { max: 256, step: 1 }, // f25 win_ctrl_flag_cnt
  { max: 10000, step: 10 }, // f26 src_flow_rate_1s
  { max: 1024, step: 1 }, // f27 src_dport_fanout_1s
  { max: 300000, step: 1000 }, // f28 flow_cum_client_bytes
  { max: 20000, step: 10 }, // f29 flow_cum_up_down_x100
];

interface ControlsCopy {
  title: string;
  hint: string;
  reset: string;
  modified: string;
  modifiedCount: (n: number) => string;
  dnsTitle: string;
  dnsHint: string;
  fanoutTitle: string;
  fanoutHint: string;
  timingTitle: string;
  timingHint: string;
  tcTitle: string;
  tcHint: string;
  allTitle: string;
  allHint: string;
  showAll: string;
  hideAll: string;
  sliderLabel: (key: string, group: string) => string;
  valueLabel: (key: string, group: string) => string;
  waitingData: string;
  int32Hint: string;
}

const COPY: Record<Locale, ControlsCopy> = {
  en: {
    title: 'Feature controls',
    hint: 'Edit f0–f29 — the cascade replays live on every commit.',
    reset: 'Reset to snapshot',
    modified: 'modified',
    modifiedCount: (n) => `${n} modified`,
    dnsTitle: 'DNS cleartext',
    dnsHint: 'f23 qname length · f24 qname entropy ×100',
    fanoutTitle: 'Cross-flow fanout',
    fanoutHint: 'f26 source flow rate (1 s) · f27 destination-port fanout (1 s)',
    timingTitle: 'Timing & packet lengths',
    timingHint: 'f0–f17 window packet lengths, inter-arrival times and flags',
    tcTitle: 'TC egress lifetime counters',
    tcHint: 'f28 cumulative client bytes · f29 cumulative up/down ×100 — updated by the clsact TC egress companion',
    allTitle: 'All features',
    allHint: 'Every feature f0–f29, including early-packet, TLS and control-flag fields',
    showAll: 'Show all 30 features',
    hideAll: 'Hide all features',
    sliderLabel: (key, group) => `${group} ${key} slider`,
    valueLabel: (key, group) => `${group} ${key} value`,
    waitingData: 'Waiting for a 30-feature vector…',
    int32Hint:
      'Slider bounds are a UI convenience only — number fields accept any int32; values feed runCascade verbatim.',
  },
  vi: {
    title: 'Điều khiển feature',
    hint: 'Sửa f0–f29 — cascade phát lại trực tiếp sau mỗi lần áp dụng.',
    reset: 'Đặt lại theo snapshot',
    modified: 'đã sửa',
    modifiedCount: (n) => `${n} đã sửa`,
    dnsTitle: 'DNS cleartext',
    dnsHint: 'f23 độ dài qname · f24 entropy qname ×100',
    fanoutTitle: 'Fan-out liên flow',
    fanoutHint: 'f26 tốc độ flow nguồn (1 s) · f27 fanout cổng đích (1 s)',
    timingTitle: 'Timing & độ dài gói',
    timingHint: 'f0–f17 độ dài gói trong cửa sổ, thời gian inter-arrival và flag',
    tcTitle: 'Bộ đếm vòng đời TC egress',
    tcHint: 'f28 tổng byte client tích luỹ · f29 tỉ lệ lên/xuống tích luỹ ×100 — được companion clsact TC egress cập nhật',
    allTitle: 'Tất cả feature',
    allHint: 'Mọi feature f0–f29, gồm early-packet, TLS và control-flag',
    showAll: 'Hiện tất cả 30 feature',
    hideAll: 'Ẩn danh sách feature',
    sliderLabel: (key, group) => `Thanh trượt ${group} ${key}`,
    valueLabel: (key, group) => `Giá trị ${group} ${key}`,
    waitingData: 'Đang chờ vector 30 feature…',
    int32Hint:
      'Giới hạn thanh trượt chỉ là tiện ích UI — ô số chấp nhận mọi int32; giá trị đưa nguyên văn vào runCascade.',
  },
};

function clampInt32(value: number): number {
  return Math.max(-2147483648, Math.min(2147483647, Math.trunc(value)));
}

interface FeatureRowProps {
  index: number;
  name: string;
  unit: string;
  value: number;
  modified: boolean;
  modifiedLabel: string;
  sliderLabel: string;
  valueLabel: string;
  idPrefix: string;
  onChange: (index: number, value: number) => void;
}

function FeatureRow({
  index,
  name,
  unit,
  value,
  modified,
  modifiedLabel,
  sliderLabel,
  valueLabel,
  idPrefix,
  onChange,
}: FeatureRowProps) {
  const [draft, setDraft] = useState<string>(String(Math.trunc(value)));

  useEffect(() => {
    setDraft(String(Math.trunc(value)));
  }, [value]);

  const range = FEATURE_RANGES[index] ?? { max: 1000, step: 1 };
  const sliderMin = value < 0 ? Math.trunc(value) : 0;
  const sliderMax = Math.max(range.max, Math.trunc(value));
  const sliderValue = Math.min(Math.max(Math.trunc(value), sliderMin), sliderMax);

  const commitText = (text: string) => {
    const trimmed = text.trim();
    if (trimmed === '' || !/^-?\d+$/.test(trimmed)) return;
    const parsed = Number(trimmed);
    if (Number.isFinite(parsed)) onChange(index, clampInt32(parsed));
  };

  const commitDraft = () => {
    commitText(draft);
    setDraft(String(Math.trunc(value)));
  };

  const onNumberKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter') {
      commitText(draft);
      event.currentTarget.blur();
    }
    if (event.key === 'Escape') {
      setDraft(String(Math.trunc(value)));
      event.currentTarget.blur();
    }
  };

  return (
    <div
      className={`rounded-md border bg-[#0B0F19] px-3 py-2.5 ${
        modified ? 'border-amber-500/50' : 'border-[#1F2937]'
      }`}
    >
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
        <label
          htmlFor={`${idPrefix}-slider-${index}`}
          className="font-mono text-xs font-semibold text-slate-100"
        >
          f{index}
        </label>
        <span className="font-mono text-xs text-slate-300">{name}</span>
        <span className="font-mono text-[10px] text-slate-400">{unit}</span>
        {modified ? (
          <span className="ml-auto inline-flex items-center gap-1 rounded-full border border-amber-500/50 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
            <span className="size-1.5 rounded-full bg-amber-400" aria-hidden="true" />
            {modifiedLabel}
          </span>
        ) : null}
      </div>
      <div className="mt-2 flex items-center gap-2">
        <input
          id={`${idPrefix}-slider-${index}`}
          type="range"
          aria-label={sliderLabel}
          min={sliderMin}
          max={sliderMax}
          step={range.step}
          value={sliderValue}
          onChange={(event) => {
            const parsed = Number(event.target.value);
            if (Number.isFinite(parsed)) onChange(index, clampInt32(parsed));
          }}
          className="min-w-0 flex-1 accent-emerald-400"
        />
        <input
          id={`${idPrefix}-num-${index}`}
          type="number"
          aria-label={valueLabel}
          step={1}
          value={draft}
          onChange={(event) => {
            setDraft(event.target.value);
            commitText(event.target.value);
          }}
          onBlur={commitDraft}
          onKeyDown={onNumberKeyDown}
          className={`w-28 shrink-0 rounded border bg-[#111827] px-2 py-1 text-right font-mono text-xs tabular-nums text-slate-100 outline-none focus:border-emerald-500/60 ${
            modified ? 'border-amber-500/60' : 'border-[#1F2937]'
          }`}
        />
      </div>
    </div>
  );
}

interface FeatureGroupProps {
  title: string;
  hint: string;
  indices: readonly number[];
  idPrefix: string;
  renderRow: (index: number, idPrefix: string) => ReactNode;
}

function FeatureGroup({ title, hint, indices, idPrefix, renderRow }: FeatureGroupProps) {
  return (
    <fieldset className="rounded-lg border border-[#1F2937] bg-[#111827] p-3">
      <legend className="px-1 font-mono text-xs font-semibold tracking-[0.14em] text-slate-200 uppercase">
        {title}
      </legend>
      <p className="-mt-1 mb-3 font-mono text-[11px] text-slate-400">{hint}</p>
      <div className="grid gap-2 sm:grid-cols-2">
        {indices.map((index) => (
          <div key={`${idPrefix}-wrap-${index}`}>{renderRow(index, idPrefix)}</div>
        ))}
      </div>
    </fieldset>
  );
}

const ALL_INDICES: readonly number[] = Array.from({ length: 30 }, (_, i) => i);
const TIMING_INDICES: readonly number[] = Array.from({ length: 18 }, (_, i) => i);

export function FeatureControls({
  lang,
  bundle,
  features,
  modifiedIndices,
  onFeatureChange,
  onReset,
}: FeatureControlsProps) {
  const t = COPY[lang] ?? COPY.en;
  const [showAll, setShowAll] = useState(false);

  const modifiedSet = useMemo<ReadonlySet<number>>(() => {
    if (!modifiedIndices) return new Set<number>();
    return modifiedIndices instanceof Set
      ? modifiedIndices
      : new Set<number>(modifiedIndices as readonly number[]);
  }, [modifiedIndices]);

  const hasFeatures = features !== null && features.length === 30;

  const featureName = (index: number): string =>
    bundle?.features[index]?.name ?? FALLBACK_NAMES[index] ?? `f${index}`;
  const featureUnit = (index: number): string =>
    bundle?.features[index]?.unit ?? FALLBACK_UNITS[index] ?? '';

  const renderRow = (index: number, idPrefix: string) => {
    const key = `f${index}`;
    return (
      <FeatureRow
        index={index}
        name={featureName(index)}
        unit={featureUnit(index)}
        value={features?.[index] ?? 0}
        modified={modifiedSet.has(index)}
        modifiedLabel={t.modified}
        sliderLabel={t.sliderLabel(key, idPrefix)}
        valueLabel={t.valueLabel(key, idPrefix)}
        idPrefix={idPrefix}
        onChange={onFeatureChange}
      />
    );
  };

  return (
    <section
      className="rounded-lg border border-[#1F2937] bg-[#111827] p-4 sm:p-6"
      aria-label={t.title}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-50">
            <SlidersHorizontal className="size-5 text-violet-400" aria-hidden="true" />
            {t.title}
          </h2>
          <p className="mt-1 max-w-xl text-sm text-slate-400">{t.hint}</p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`rounded-md border px-2.5 py-1.5 font-mono text-xs ${
              modifiedSet.size > 0
                ? 'border-amber-500/50 bg-amber-500/10 text-amber-200'
                : 'border-[#1F2937] bg-[#0B0F19] text-slate-400'
            }`}
          >
            {t.modifiedCount(modifiedSet.size)}
          </span>
          <button
            type="button"
            disabled={modifiedSet.size === 0}
            onClick={onReset}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-1.5 font-mono text-xs text-slate-200 transition-colors hover:border-emerald-500/60 hover:text-emerald-300 disabled:cursor-not-allowed disabled:opacity-35"
          >
            <RotateCcw className="size-3.5" aria-hidden="true" />
            {t.reset}
          </button>
        </div>
      </div>

      {!hasFeatures ? (
        <p className="mt-4 rounded-md border border-dashed border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center font-mono text-sm text-slate-400">
          {t.waitingData}
        </p>
      ) : (
        <div className="mt-4 space-y-4">
          <FeatureGroup
            title={t.dnsTitle}
            hint={t.dnsHint}
            indices={[23, 24]}
            idPrefix="dns"
            renderRow={renderRow}
          />
          <FeatureGroup
            title={t.fanoutTitle}
            hint={t.fanoutHint}
            indices={[26, 27]}
            idPrefix="fanout"
            renderRow={renderRow}
          />
          <FeatureGroup
            title={t.timingTitle}
            hint={t.timingHint}
            indices={TIMING_INDICES}
            idPrefix="timing"
            renderRow={renderRow}
          />
          <FeatureGroup
            title={t.tcTitle}
            hint={t.tcHint}
            indices={[28, 29]}
            idPrefix="tc"
            renderRow={renderRow}
          />

          <div className="rounded-lg border border-[#1F2937] bg-[#111827] p-3">
            <button
              type="button"
              aria-expanded={showAll}
              aria-controls="feature-all-panel"
              onClick={() => setShowAll((open) => !open)}
              className="flex w-full items-center gap-2 text-left font-mono text-xs font-semibold tracking-[0.14em] text-slate-200 uppercase"
            >
              <ChevronDown
                className={`size-4 text-slate-400 transition-transform ${showAll ? 'rotate-180' : ''}`}
                aria-hidden="true"
              />
              {t.allTitle}
              <span className="ml-auto font-mono text-[11px] font-normal tracking-normal text-slate-400 normal-case">
                {showAll ? t.hideAll : t.showAll}
              </span>
            </button>
            {showAll ? (
              <div id="feature-all-panel" className="mt-3">
                <p className="mb-3 font-mono text-[11px] text-slate-400">{t.allHint}</p>
                <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                  {ALL_INDICES.map((index) => (
                    <div key={`all-wrap-${index}`}>{renderRow(index, 'all')}</div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}

      <p className="mt-4 font-mono text-[11px] leading-4 text-slate-400">{t.int32Hint}</p>
    </section>
  );
}

export default FeatureControls;
