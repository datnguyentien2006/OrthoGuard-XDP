import { useEffect, useMemo, useState } from 'react';
import type { KeyboardEvent, ReactNode } from 'react';
import { clampInt32 } from '../engine/ogEval';
import type { ModelsV2Bundle } from '../engine/ogTypes';
import type { Locale } from '../i18n/copy';

/** f0-f29 feature editor (controlled): number fields accept any int32 and win over slider bounds. */

export interface FeatureControlsProps {
  lang: Locale;
  bundle: ModelsV2Bundle | null;
  features: readonly number[] | null;
  modifiedIndices: readonly number[] | ReadonlySet<number> | null;
  onFeatureChange: (index: number, value: number) => void;
  onReset: () => void;
  defaultCollapsed?: boolean;
}

/* Fallback names/units (bundle.features order) used when bundle is absent. */
const FALLBACK_NAMES: readonly string[] =
  'win_bytes,ewma_pkt_len,win_min_pkt_len,win_max_pkt_len,win_pkt_len_span,win_small_pkt_cnt,win_pkts,win_duration_us,ewma_iat_us,win_min_iat_us,win_max_iat_us,win_iat_span_us,handshake_rtt_us,win_psh_cnt,win_ack_cnt,win_srv_pkts,win_srv_bytes,win_asym_ratio_x100,early_pkt1_payload,early_pkt2_payload,early_pkt3_payload,tls_ch_sni_len,tls_ch_cipher_cnt,dns_qname_len,dns_qname_entropy_x100,win_ctrl_flag_cnt,src_flow_rate_1s,src_dport_fanout_1s,flow_cum_client_bytes,flow_cum_up_down_x100'.split(',');
const FALLBACK_UNITS: readonly string[] =
  'bytes,bytes,bytes,bytes,bytes,count,count,microseconds,microseconds,microseconds,microseconds,microseconds,microseconds,count,count,count,bytes,ratio_x100,bytes,bytes,bytes,octets,count,octets,entropy_x100,count,flows_per_second,count,bytes,ratio_x100'.split(',');

const FEATURE_RANGES: readonly { max: number; step: number }[] =
  [[300000,100],[15000,10],[1500,1],[65535,10],[65535,10],[128,1],[4096,1],[120000,100],[5000,1],[1000,1],[10000,10],[10000,10],[1000,1],[256,1],[256,1],[256,1],[10000,10],[1000,1],[65535,10],[65535,10],[65535,10],[1024,1],[256,1],[1024,1],[1000,1],[256,1],[10000,10],[1024,1],[300000,1000],[20000,10]].map(([max, step]) => ({ max, step }));

interface ControlsCopy {
  title: string; hint: string; reset: string; modified: string;
  modifiedCount: (n: number) => string; dnsTitle: string; dnsHint: string; fanoutTitle: string;
  fanoutHint: string; timingTitle: string; timingHint: string; tcTitle: string;
  tcHint: string; allTitle: string; allHint: string; showAll: string;
  hideAll: string; sliderLabel: (key: string, group: string) => string; valueLabel: (key: string, group: string) => string; waitingData: string;
  int32Hint: string; invalidNumber: string; expandControls: string; collapseControls: string;
}

const COPY: Record<Locale, ControlsCopy> = {
  en: {
title: 'Feature controls', hint: 'Edit f0–f29 — numeric text commits on Enter or blur; the cascade replays live on every commit.', reset: 'Reset to snapshot', modified: 'modified',
    modifiedCount: (n) => `${n} modified`,
dnsTitle: 'DNS cleartext', dnsHint: 'f23 qname length · f24 qname entropy ×100', fanoutTitle: 'Cross-flow fanout', fanoutHint: 'f26 source flow rate (1 s) · f27 destination-port fanout (1 s)', timingTitle: 'Timing & packet lengths', timingHint: 'f0–f17 window packet lengths, inter-arrival times and flags',
tcTitle: 'Lifetime counters (XDP ingress + reply path)',
    tcHint:
      'f28 cumulative client bytes — XDP ingress client lifetime bytes (og_features_v2.h) · f29 cumulative up/down ×100 — denominator fed by server reply bytes; clsact TC egress runs on server→client reply packets, updates server reply counters f15/f16/f17 and enforces TC_ACT_SHOT on replies of BLOCK flows',
allTitle: 'All features', allHint: 'Every feature f0–f29, including early-packet, TLS and control-flag fields', showAll: 'Show all 30 features', hideAll: 'Hide all features',
    sliderLabel: (key, group) => `${group} ${key} slider`,
    valueLabel: (key, group) => `${group} ${key} value`,
waitingData: 'Waiting for a 30-feature vector…',
    int32Hint:
      'Slider bounds are a UI convenience only — number fields accept any int32 and saturate to the int32 range; values feed the engine through the shared clampInt32.',
invalidNumber: 'Enter a whole number (int32).', expandControls: 'Expand feature controls', collapseControls: 'Collapse feature controls',
  },
  vi: {
title: 'Điều khiển feature', hint: 'Sửa f0–f29 — ô số áp dụng khi nhấn Enter hoặc rời ô; cascade phát lại trực tiếp sau mỗi lần áp dụng.', reset: 'Đặt lại theo snapshot', modified: 'đã sửa',
    modifiedCount: (n) => `${n} đã sửa`,
dnsTitle: 'DNS cleartext', dnsHint: 'f23 độ dài qname · f24 entropy qname ×100', fanoutTitle: 'Fan-out liên flow', fanoutHint: 'f26 tốc độ flow nguồn (1 s) · f27 fanout cổng đích (1 s)', timingTitle: 'Timing & độ dài gói', timingHint: 'f0–f17 độ dài gói trong cửa sổ, thời gian inter-arrival và flag',
tcTitle: 'Bộ đếm vòng đời (XDP ingress + đường phản hồi)',
    tcHint:
      'f28 tổng byte client tích luỹ — byte vòng đời client ở XDP ingress (og_features_v2.h) · f29 tỉ lệ lên/xuống tích luỹ ×100 — mẫu số nhận byte phản hồi server; clsact TC egress chạy trên gói phản hồi server→client, cập nhật bộ đếm phản hồi server f15/f16/f17 và bắt TC_ACT_SHOT trên phản hồi của flow BLOCK',
allTitle: 'Tất cả feature', allHint: 'Mọi feature f0–f29, gồm early-packet, TLS và control-flag', showAll: 'Hiện tất cả 30 feature', hideAll: 'Ẩn danh sách feature',
    sliderLabel: (key, group) => `Thanh trượt ${group} ${key}`,
    valueLabel: (key, group) => `Giá trị ${group} ${key}`,
waitingData: 'Đang chờ vector 30 feature…',
    int32Hint:
      'Giới hạn thanh trượt chỉ là tiện ích UI — ô số chấp nhận mọi int32 và bão hoà trong miền int32; giá trị vào engine qua clampInt32 dùng chung.',
invalidNumber: 'Nhập một số nguyên (int32).', expandControls: 'Mở rộng điều khiển feature', collapseControls: 'Thu gọn điều khiển feature',
  },
};

interface FeatureRowProps {
  index: number; name: string; unit: string; value: number;
  modified: boolean; modifiedLabel: string; sliderLabel: string; valueLabel: string;
  invalidLabel: string; idPrefix: string; onChange: (index: number, value: number) => void;
}

function FeatureRow({ index, name, unit, value, modified, modifiedLabel, sliderLabel, valueLabel, invalidLabel, idPrefix, onChange }: FeatureRowProps) {
  const [draft, setDraft] = useState<string>(String(Math.trunc(value)));
  const [invalid, setInvalid] = useState(false);

  useEffect(() => {
    setDraft(String(Math.trunc(value)));
    setInvalid(false);
  }, [value]);

  const range = FEATURE_RANGES[index] ?? { max: 1000, step: 1 };
  const sliderMin = value < 0 ? Math.trunc(value) : 0;
  const sliderMax = Math.max(range.max, Math.trunc(value));
  const sliderValue = Math.min(Math.max(Math.trunc(value), sliderMin), sliderMax);

  const commitText = (text: string): boolean => {
    const trimmed = text.trim();
    if (trimmed === '' || !/^-?\d+$/.test(trimmed)) { setInvalid(true); return false; }
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed)) { setInvalid(true); return false; }
    const clamped = clampInt32(parsed);
    setInvalid(false);
    setDraft(String(clamped));
    onChange(index, clamped);
    return true;
  };

  const commitDraft = () => { commitText(draft); };

  const onNumberKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter') {
      if (commitText(draft)) event.currentTarget.blur();
    }
    if (event.key === 'Escape') {
      setInvalid(false);
      setDraft(String(Math.trunc(value)));
      event.currentTarget.blur();
    }
  };

  return (
    <div className={`og-card px-3 py-2.5 ${modified ? 'border-og-warn-line bg-og-warn-bg' : ''}`}>
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
        <label htmlFor={`${idPrefix}-slider-${index}`} className="og-mn0 og-fw6">f{index}</label>
        <span className="og-mn0 og-mut">{name}</span>
        <span className="og-plt og-mut">{unit}</span>
        {modified ? <span className="og-pill-warn og-mn ml-auto text-[10px]"><span className="size-1.5 rounded-full bg-og-warn" aria-hidden="true" />{modifiedLabel}</span> : null}
      </div>
      <div className="mt-2 flex items-center gap-2">
        <input id={`${idPrefix}-slider-${index}`} type="range" aria-label={sliderLabel} min={sliderMin} max={sliderMax} step={range.step} value={sliderValue} onChange={(event) => { const parsed = Number(event.target.value); if (Number.isFinite(parsed)) onChange(index, clampInt32(parsed)); }} className="min-w-0 flex-1 accent-og-accent" />
        <input id={`${idPrefix}-num-${index}`} type="number" aria-label={valueLabel} step={1} value={draft} onChange={(event) => { setDraft(event.target.value); if (invalid) setInvalid(false); }} onBlur={commitDraft} onKeyDown={onNumberKeyDown} aria-invalid={invalid} className={`og-input w-28 shrink-0 px-2 py-1 text-right ${invalid ? 'og-badline' : modified ? 'border-og-warn-line' : 'border-og-line'}`} />
      </div>
      {invalid ? <p role="alert" className="mt-1 og-plt text-og-drop">{invalidLabel}</p> : null}
    </div>
  );
}

interface FeatureGroupProps { title: string; hint: string; indices: readonly number[]; idPrefix: string; renderRow: (index: number, idPrefix: string) => ReactNode; }

function FeatureGroup({ title, hint, indices, idPrefix, renderRow }: FeatureGroupProps) {
  return (
    <fieldset className="og-card p-3">
      <legend className="px-1 og-mn0 og-fw6 uppercase">{title}</legend>
      <p className="-mt-1 mb-3 og-note11">{hint}</p>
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
  defaultCollapsed = false,
}: FeatureControlsProps) {
  const t = COPY[lang] ?? COPY.en;
  const [showAll, setShowAll] = useState(false);
  const [expanded, setExpanded] = useState(!defaultCollapsed);

  const modifiedSet = useMemo<ReadonlySet<number>>(() => {
    if (!modifiedIndices) return new Set<number>();
    return modifiedIndices instanceof Set ? modifiedIndices : new Set<number>(modifiedIndices as readonly number[]);
  }, [modifiedIndices]);

  const hasFeatures = features !== null && features.length === 30;

  const featureName = (index: number): string =>
    bundle?.features[index]?.name ?? FALLBACK_NAMES[index] ?? `f${index}`;
  const featureUnit = (index: number): string =>
    bundle?.features[index]?.unit ?? FALLBACK_UNITS[index] ?? '';

  const renderRow = (index: number, idPrefix: string) => {
    const key = `f${index}`;
    return <FeatureRow index={index} name={featureName(index)} unit={featureUnit(index)} value={features?.[index] ?? 0} modified={modifiedSet.has(index)} modifiedLabel={t.modified} sliderLabel={t.sliderLabel(key, idPrefix)} valueLabel={t.valueLabel(key, idPrefix)} invalidLabel={t.invalidNumber} idPrefix={idPrefix} onChange={onFeatureChange} />;
  };

  return (
    <section className="og-card og-psec" aria-label={t.title}>
      <div className="og-hd">
        <div>
          <h2 className="og-h2x og-h2">{t.title}</h2>
          <p className="og-sub">{t.hint}</p>
        </div>
        <div className="flex items-center gap-2">
          {expanded ? <span className={`og-mn text-xs ${modifiedSet.size > 0 ? 'og-pill-warn' : 'og-pill-neutral'}`}>{t.modifiedCount(modifiedSet.size)}</span> : null}
          <button type="button" disabled={modifiedSet.size === 0} onClick={onReset} className="og-mbtn disabled:cursor-not-allowed disabled:opacity-35">{t.reset}</button>
        </div>
      </div>

      {!hasFeatures ? (
        <p className="og-waitd">{t.waitingData}</p>
      ) : (
        <div>
          <button type="button" aria-expanded={expanded} aria-controls="feature-controls-panel" onClick={() => setExpanded((open) => !open)} className="og-card og-mt4 flex w-full items-center gap-2 px-3 py-2.5 text-left og-mn0 og-fw6 uppercase hover:border-og-ink-muted focus-visible:outline-2 focus-visible:outline-og-accent">
            <span>{expanded ? t.collapseControls : t.expandControls}</span>
            {!expanded ? <span className={`og-mn ml-auto text-[11px] normal-case ${modifiedSet.size > 0 ? 'og-pill-warn' : 'og-pill-neutral'}`}>{t.modifiedCount(modifiedSet.size)}</span> : null}
          </button>
          {expanded ? (
            <div id="feature-controls-panel" className="og-mt4 space-y-4">
              {!showAll ? (
                <>
                  {[{ tt: t.dnsTitle, hh: t.dnsHint, ii: [23, 24] as readonly number[], pp: 'dns' }, { tt: t.fanoutTitle, hh: t.fanoutHint, ii: [26, 27] as readonly number[], pp: 'fanout' }, { tt: t.timingTitle, hh: t.timingHint, ii: TIMING_INDICES, pp: 'timing' }, { tt: t.tcTitle, hh: t.tcHint, ii: [28, 29] as readonly number[], pp: 'tc' }].map((g) => (
                    <FeatureGroup key={g.pp} title={g.tt} hint={g.hh} indices={g.ii} idPrefix={g.pp} renderRow={renderRow} />
                  ))}
                </>
              ) : null}

              <div className="og-card p-3">
                <button type="button" aria-expanded={showAll} aria-controls="feature-all-panel" onClick={() => setShowAll((open) => !open)} className="flex w-full items-center gap-2 text-left og-mn0 og-fw6 uppercase">
                  {t.allTitle}
                  <span className="ml-auto og-mn0 font-normal normal-case og-mut">{showAll ? t.hideAll : t.showAll}</span>
                </button>
                {showAll ? (
                  <div id="feature-all-panel" className="mt-3">
                    <p className="mb-3 og-note11">{t.allHint}</p>
                    <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">{ALL_INDICES.map((index) => <div key={`all-wrap-${index}`}>{renderRow(index, 'all')}</div>)}</div>
                  </div>
                ) : null}
              </div>
            </div>
          ) : null}
        </div>
      )}

      <p className="og-mt4 og-note11">{t.int32Hint}</p>
    </section>
  );
}

export default FeatureControls;
