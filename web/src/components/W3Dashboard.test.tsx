// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';

// Real shipped JSON artifacts — the same files public/data/ serves.
import bundleJson from '../../public/data/models_v2_bundle.json';
import receiptsJson from '../../public/data/receipts_summary.json';
import sampleFlowsJson from '../../public/data/sample_flows.json';

import type { ModelsV2Bundle, ReceiptsSummary, SampleFlowsBundle } from '../engine/ogTypes';
import App from '../App';
import { getCopy } from '../i18n/copy';
import type { Locale } from '../i18n/copy';
import {
  GATE2_TARGET_RECALL,
  MANIFEST_CORPUS_ROWS,
  MANIFEST_CORPUS_ROWS_FORMATTED,
} from '../receiptManifestCaveats';
import { HeroHeader } from './HeroHeader';
import { ReceiptsDashboard } from './ReceiptsDashboard';

const bundle = bundleJson as unknown as ModelsV2Bundle;
const receipts = receiptsJson as unknown as ReceiptsSummary;
const sampleFlows = sampleFlowsJson as unknown as SampleFlowsBundle;

const TAB_IDS = [
  'latency-verifier',
  'robustness-modern',
  'live-redteam',
  'scope-provenance',
] as const;
type TabId = (typeof TAB_IDS)[number];

const TAB_NAMES: Record<Locale, Record<TabId, RegExp>> = {
  en: {
    'latency-verifier': /Latency & Verifier/,
    'robustness-modern': /EoT, LODO & Modern Scorecard/,
    'live-redteam': /Live R1–R7 & Rule-3 T4/,
    'scope-provenance': /Scope, Limitations & Provenance/,
  },
  vi: {
    'latency-verifier': /Latency & Verifier/,
    'robustness-modern': /EoT, LODO & Scorecard hiện đại/,
    'live-redteam': /Live R1–R7 & Rule-3 T4/,
    'scope-provenance': /Phạm vi, Giới hạn & Provenance/,
  },
};

afterEach(() => {
  cleanup();
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function dig(root: unknown, ...keys: string[]): unknown {
  let cur: unknown = root;
  for (const key of keys) {
    if (!isRecord(cur)) return undefined;
    cur = cur[key];
  }
  return cur;
}

function renderDashboard(lang: Locale = 'en') {
  return render(<ReceiptsDashboard lang={lang} receipts={receipts} bundle={bundle} />);
}

function activateTab(lang: Locale, id: TabId): HTMLElement {
  fireEvent.click(screen.getByRole('tab', { name: TAB_NAMES[lang][id] }));
  const panel = document.getElementById(`receipts-panel-${id}`);
  if (!panel) throw new Error(`missing tab panel ${id}`);
  return panel;
}

function panelText(panel: HTMLElement): string {
  return panel.textContent ?? '';
}

function dashboardText(container: HTMLElement): string {
  return container.textContent ?? '';
}

/** Honest preconditions: the exact figures asserted below come from the shipped JSON. */
function expectJsonPreconditions(): void {
  const gbdtMedian = dig(receipts, 'latency_10trial', 'stats', 'tier1_to_t2_gbdt_mtd', 'median');
  const mlpMedian = dig(receipts, 'latency_10trial', 'stats', 'tier1_to_t2_tinymlp', 'median');
  expect(gbdtMedian).toBe(202.5);
  expect(mlpMedian).toBe(1206.0);
  expect(((mlpMedian as number) / (gbdtMedian as number)).toFixed(2)).toBe('5.96');

  const programs = dig(receipts, 'verifier', 'programs') as Array<{
    name: string;
    verified_insns: number;
  }>;
  expect(programs.find((p) => p.name.includes('gbdt'))?.verified_insns).toBe(4614);
  expect(programs.find((p) => p.name.toLowerCase().includes('mlp'))?.verified_insns).toBe(32361);

  expect(dig(receipts, 'live_redteam', 'r3', 'dns_tunnel_vs_cdn', 'tunnel', 'packets_blocked')).toBe(24);
  expect(dig(receipts, 'live_redteam', 'r3', 'dns_tunnel_vs_cdn', 'tunnel', 'packets_seen')).toBe(24);
  expect(dig(receipts, 'live_redteam', 'r2', 'verdict_block_delta')).toBe(8109);

  const pairs = dig(receipts, 't4_5trial', 'stats', 'measured_difference', 'pairs') as Array<{
    pair_index: number;
    bidir_bytes_sent: number;
    rx_only_bytes_sent: number;
  }>;
  const pair3 = pairs.find((p) => p.pair_index === 3);
  expect(pair3?.bidir_bytes_sent).toBe(16534);
  expect(pair3?.rx_only_bytes_sent).toBe(268990);

  expect(dig(receipts, 'eot_salt_aware', 'B2', 'eps_frac')).toBe(0.15);
  expect(dig(receipts, 'eot_salt_aware', 'B2', 'chaff_max')).toBe(2);
  expect(dig(receipts, 'eot_salt_aware', 'B4', 'eps_frac')).toBe(0.35);
  expect(dig(receipts, 'eot_salt_aware', 'B4', 'chaff_max')).toBe(6);
  // GBDT salt-unaware series value that must change across the B2/B4 toggle.
  expect(
    dig(receipts, 'eot_salt_aware', 'B2', 'models', 'og_v2_gbdt_mtd', 'salt_unaware', 'det_rate_adv_at_thr'),
  ).toBe(0.875);
  expect(
    dig(receipts, 'eot_salt_aware', 'B4', 'models', 'og_v2_gbdt_mtd', 'salt_unaware', 'det_rate_adv_at_thr'),
  ).toBe(0.87);
  expect(dig(receipts, 'modern_scorecard', 'populated_scenarios')).toBe(22);

  // R1 receipt-backed packet- and request-level sources (the receipts carry
  // no per-flow blocked count, so no flow-level rate is ever derived).
  expect(dig(receipts, 'live_redteam', 'r1', 'benign_hard_negative_budget', 'packets_blocked')).toBe(16);
  expect(dig(receipts, 'live_redteam', 'r1', 'benign_hard_negative_budget', 'packets_seen')).toBe(73);
  expect(dig(receipts, 'live_redteam', 'r1', 'benign_hard_negative_budget', 'packet_block_rate')).toBe(0.219178);
  expect(dig(receipts, 'live_redteam', 'r1', 'benign_hard_negative_budget', 'requests')).toBe(13);
  expect(dig(receipts, 'live_redteam', 'r1', 'benign_hard_negative_budget', 'requests_failed')).toBe(2);
  expect(dig(receipts, 'live_redteam', 'r1', 'benign_hard_negative_budget', 'request_failure_rate')).toBe(0.1538);

  // Manifest-caveat derived sources (ReceiptsDashboard Tab 4).
  expect(
    dig(receipts, 'modern_scorecard', 'tier1_holdout_metrics', 'gate1_eligible_stage34', 'offload_benign'),
  ).toBe(0.166667);
  expect(
    dig(receipts, 'modern_scorecard', 'tier1_holdout_metrics', 'gate1_eligible_stage34', 'attack_escape'),
  ).toBe(6.8e-5);
  expect(
    dig(
      receipts,
      'modern_scorecard',
      'tier1_holdout_metrics',
      'all_stage_benign_share',
      'all_stage_benign_share',
    ),
  ).toBe(0.001621);
  expect(dig(receipts, 'cascade_headline', 'recall')).toBe(0.648641);
}

describe('W3 ReceiptsDashboard (jsdom, @testing-library/react, real JSON)', () => {
  it('typed receiptsDashboard copy carries EN/VI scope, R1 flow-vs-packet and T4 disclosures', () => {
    const en = getCopy('en').receiptsDashboard;
    expect(en.scopeNote).toContain('WSL2');
    expect(en.scopeNote).toContain('XDP + TC');
    expect(en.scopeNote).toContain('not native NIC');
    expect(en.scopeNote).toContain('no Mpps claim');
    expect(en.r1FlowVsPacketNote).toMatch(/flow-level/);
    expect(en.r1FlowVsPacketNote).toMatch(/packet-level/);
    expect(en.r1FlowVsPacketNote).toMatch(/request-level/);
    expect(en.r1FlowVsPacketNote).toMatch(/no per-flow blocked count/);
    expect(en.r1FlowVsPacketNote).toContain('different denominators');
    expect(en.t4TimingNote).toMatch(/timing-dependent/);
    expect(en.t4TimingNote).toMatch(/non-deterministic/);
    expect(en.navTooltip).toContain('Receipts Dashboard');
    expect(en.navTooltip).toContain('WSL2');

    const vi = getCopy('vi').receiptsDashboard;
    expect(vi.scopeNote).toContain('WSL2');
    expect(vi.scopeNote).toContain('XDP + TC');
    expect(vi.scopeNote).toContain('không phải native NIC');
    expect(vi.scopeNote).toContain('không tuyên bố Mpps');
    expect(vi.r1FlowVsPacketNote).toMatch(/theo flow/);
    expect(vi.r1FlowVsPacketNote).toMatch(/theo gói/);
    expect(vi.r1FlowVsPacketNote).toMatch(/theo request/);
    expect(vi.r1FlowVsPacketNote).toContain('mẫu số khác nhau');
    expect(vi.t4TimingNote).toMatch(/phụ thuộc thời điểm/);
    expect(vi.t4TimingNote).toMatch(/không xác định/);
    expect(vi.navTooltip).toContain('WSL2');
  });

  it('HeroHeader keeps the #receipts nav jump link with its tooltip (EN + VI)', () => {
    for (const lang of ['en', 'vi'] as const) {
      const { unmount } = render(<HeroHeader lang={lang} receipts={receipts} />);
      const link = document.querySelector<HTMLAnchorElement>('a[href="#receipts"]');
      if (!link) throw new Error(`missing #receipts nav link (${lang})`);
      expect(link.textContent?.trim()).toBe(getCopy(lang).nav.receipts);
      expect(link.getAttribute('title')).toBe(getCopy(lang).receiptsDashboard.navTooltip);
      unmount();
    }
  });

  it('all 4 tabs render cleanly in EN and VI (real receipts + bundle)', () => {
    expectJsonPreconditions();

    for (const lang of ['en', 'vi'] as const) {
      const { container } = renderDashboard(lang);
      expect(screen.getByTestId('receipts-dashboard')).toBeTruthy();
      expect(screen.getAllByRole('tab')).toHaveLength(4);

      for (const id of TAB_IDS) {
        const panel = activateTab(lang, id);
        expect(panel.hidden).toBe(false);
        const tab = screen.getByRole('tab', { name: TAB_NAMES[lang][id] });
        expect(tab.getAttribute('aria-selected')).toBe('true');
        expect(tab.getAttribute('aria-controls')).toBe(`receipts-panel-${id}`);
        // Inactive panels stay hidden while the active one is shown.
        for (const other of TAB_IDS) {
          if (other === id) continue;
          expect(document.getElementById(`receipts-panel-${other}`)?.hidden).toBe(true);
        }
      }

      // Tab 4 is backed by the real bundle ABI digest + provenance paths.
      const scopePanel = activateTab(lang, 'scope-provenance');
      expect(within(scopePanel).getByTestId('abi-sha256').textContent).toBe(bundle.source.abi_sha256);
      expect(panelText(scopePanel)).toContain('docs/receipts/v2/phase5/latency-10trial-stats.json');
      expect(dashboardText(container)).not.toContain('Waiting for receipts_summary.json');
      cleanup();
    }
  });

  it('Tab 1 shows exact latency/verifier figures: 202.5, 1,206.0, 5.96, 4,614, 32,361', () => {
    renderDashboard('en');
    const panel = activateTab('en', 'latency-verifier');
    const text = panelText(panel);

    expect(within(panel).getByTestId('latency-verifier-panel')).toBeTruthy();
    expect(text).toContain('202.5');
    expect(text).toContain('1,206.0');
    expect(text).toContain('5.96');
    expect(text).toContain('4,614');
    expect(text).toContain('32,361');
    // Headline ratios are computed from the same prop values.
    expect(text).toContain('(1,206.0 ÷ 202.5 ns/pkt)');
    expect(text).toContain('32,361 ÷ 4,614');
  });

  it('Tab 2: EoT B2/B4 toggle switches the exact receipt budget, Modern All/Benign/Attacks filter', () => {
    renderDashboard('en');
    const panel = activateTab('en', 'robustness-modern');
    expect(within(panel).getByTestId('robustness-modern-panel')).toBeTruthy();

    // EoT defaults to B2 (eps_frac 0.15, chaff_max 2) straight from the JSON.
    const b2 = within(panel).getByRole('button', { name: 'B2' });
    const b4 = within(panel).getByRole('button', { name: 'B4' });
    expect(b2.getAttribute('aria-pressed')).toBe('true');
    expect(b4.getAttribute('aria-pressed')).toBe('false');
    expect(panelText(panel)).toContain('eps_frac 0.15 · chaff_max 2 · n_candidates 5');
    expect(panelText(panel)).toContain('Exact receipt values — B2');

    // GBDT salt-unaware series value under B2 is exactly 0.875 (scoped to its
    // own exact-values row — other series also carry 0.875 under B4).
    const saltUnawareRow = () =>
      panel.querySelector('li[data-series="og_v2_gbdt_mtd.salt_unaware"]');
    const b2SaltUnaware = saltUnawareRow();
    if (!b2SaltUnaware) throw new Error('missing B2 salt_unaware exact row');
    expect(b2SaltUnaware.textContent ?? '').toContain('det_rate_adv_at_thr 0.875');
    expect(b2SaltUnaware.textContent ?? '').toContain('(87.50%)');

    fireEvent.click(b4);

    // Same series must switch to the B4 receipt value 0.87 (not 0.875).
    const b4SaltUnaware = saltUnawareRow();
    if (!b4SaltUnaware) throw new Error('missing B4 salt_unaware exact row');
    expect(b4SaltUnaware.textContent ?? '').toContain('det_rate_adv_at_thr 0.87');
    expect(b4SaltUnaware.textContent ?? '').not.toContain('0.875');
    expect(b4SaltUnaware.textContent ?? '').toContain('(87.00%)');
    expect(b4.getAttribute('aria-pressed')).toBe('true');
    expect(b2.getAttribute('aria-pressed')).toBe('false');
    expect(panelText(panel)).toContain('eps_frac 0.35 · chaff_max 6 · n_candidates 5');
    expect(panelText(panel)).toContain('Exact receipt values — B4');
    expect(panelText(panel)).not.toContain('eps_frac 0.15 · chaff_max 2');

    // Back to B2 restores the B2 budget.
    fireEvent.click(b2);
    expect(panelText(panel)).toContain('eps_frac 0.15 · chaff_max 2 · n_candidates 5');

    // Modern scorecard filters over the 22 populated scenarios (6 benign / 16 attacks).
    const scenarioCount = () => panel.querySelectorAll('[data-scenario]').length;
    expect(scenarioCount()).toBe(22);
    expect(panelText(panel)).toContain('Showing 22 of 22');

    // Regression: the default-selected All filter keeps the base og-seg
    // layout/padding class alongside og-seg-on; unselected filters keep og-seg.
    const allFilterButton = within(panel).getByRole('button', { name: 'All' });
    const benignFilterButton = within(panel).getByRole('button', { name: 'Benign' });
    expect(allFilterButton.classList.contains('og-seg')).toBe(true);
    expect(allFilterButton.classList.contains('og-seg-on')).toBe(true);
    expect(benignFilterButton.classList.contains('og-seg')).toBe(true);
    expect(benignFilterButton.classList.contains('og-seg-on')).toBe(false);

    fireEvent.click(within(panel).getByRole('button', { name: 'Benign' }));
    expect(scenarioCount()).toBe(6);
    expect(panelText(panel)).toContain('Showing 6 of 22');
    expect(panel.querySelector('[data-scenario="dns_tunnel_vs_cdn.cdn_dns_e2e_fpr"]')).toBeTruthy();
    expect(panel.querySelector('[data-scenario="dns_tunnel_vs_cdn.tunnel_e2e_rate"]')).toBeNull();

    fireEvent.click(within(panel).getByRole('button', { name: 'Attacks' }));
    expect(scenarioCount()).toBe(16);
    expect(panelText(panel)).toContain('Showing 16 of 22');
    expect(panel.querySelector('[data-scenario="dns_tunnel_vs_cdn.tunnel_e2e_rate"]')).toBeTruthy();
    expect(panel.querySelector('[data-scenario="dns_tunnel_vs_cdn.cdn_dns_e2e_fpr"]')).toBeNull();

    fireEvent.click(within(panel).getByRole('button', { name: 'All' }));
    expect(scenarioCount()).toBe(22);
    expect(panelText(panel)).toContain('Showing 22 of 22');
  });

  it('Tab 3 shows exact live figures: 24 / 24, 8,109, 16,534, 268,990', () => {
    renderDashboard('en');
    const panel = activateTab('en', 'live-redteam');
    expect(within(panel).getByTestId('live-redteam-panel')).toBeTruthy();

    // R3 is selected by default: DNS tunnel blocked 24 / 24.
    expect(panelText(panel)).toContain('24 / 24');

    // R2 card + detail: verdict_block_delta 8,109.
    fireEvent.click(within(panel).getByRole('button', { name: /R2 — Modern flood availability/ }));
    expect(panelText(panel)).toContain('8,109');

    // T4 paired trials: pair 3 bidir stopped at 16,534 B; completions are 268,990 B.
    expect(panelText(panel)).toContain('16,534');
    expect(panelText(panel)).toContain('268,990');
    expect(panelText(panel)).toContain('Pair 3');
  });

  it('scope / R1 / T4 honesty disclosures render in EN', () => {
    renderDashboard('en');

    // Tab 1: canonical WSL2 scope note + verbatim latency honesty from the JSON.
    let text = panelText(activateTab('en', 'latency-verifier'));
    expect(text).toContain('WSL2 Generic XDP + TC (Linux 6.18.58.1)');
    expect(text).toContain('not native NIC / no Mpps claim');
    expect(text).toContain('BPF_PROG_TEST_RUN kernel durations on the generic XDP/TC path under WSL2');
    expect(text).toContain('NOT native-XDP hardware, line-rate, or Mpps');

    // Tab 3: NetNS scope honesty, R1 packet-vs-request explainer, T4 timing disclosure.
    text = panelText(activateTab('en', 'live-redteam'));
    expect(text).toContain('generic XDP ingress + clsact TC egress under WSL2');
    expect(text).toContain('no native-XDP, Mpps or latency claim');
    expect(text).toContain('R1 explainer — packet-level vs request-level harm');
    expect(text).toContain('Packet-level: packets_blocked 16 / packets_seen 73 = 21.9%');
    expect(text).toContain('Request-level: requests_failed 2 / requests 13 = 15.4%');
    expect(text).toContain('request_failure_rate 0.1538');
    // No flow-level numeric is derived (receipts have no per-flow blocked count).
    expect(text).not.toContain('1 / 26');
    expect(text).not.toContain('Flow-level:');
    expect(text).not.toContain('flow block rate');
    expect(text).not.toContain('3.8%');
    // Typed i18n disclosures consumed verbatim by LiveRedTeamPanel.
    expect(text).toContain(getCopy('en').receiptsDashboard.r1FlowVsPacketNote);
    expect(text).toContain(getCopy('en').receiptsDashboard.t4TimingNote);
    expect(text).toContain('Timing-dependent — read with care');
    expect(text).toMatch(/Non-deterministic: only pair\(s\) 3 stopped early/);
    expect(text).toContain('the other 4 of 5 pairs completed with identical bytes in both modes');

    // Tab 4: manifest scope caveat reuses the typed i18n scope note.
    text = panelText(activateTab('en', 'scope-provenance'));
    expect(text).toContain(getCopy('en').receiptsDashboard.scopeNote);
  });

  it('scope / R1 / T4 honesty disclosures render in VI', () => {
    renderDashboard('vi');

    let text = panelText(activateTab('vi', 'latency-verifier'));
    expect(text).toContain('WSL2 Generic XDP + TC (Linux 6.18.58.1)');
    expect(text).toContain('không phải native NIC / không tuyên bố Mpps');

    text = panelText(activateTab('vi', 'live-redteam'));
    expect(text).toContain('generic XDP ingress + clsact TC egress under WSL2');
    expect(text).toContain('Giải thích R1 — hại theo gói so với theo request');
    expect(text).toContain('Theo gói: packets_blocked 16 / packets_seen 73 = 21.9%');
    expect(text).toContain('Theo request: requests_failed 2 / requests 13 = 15.4%');
    expect(text).toContain('request_failure_rate 0.1538');
    // No flow-level numeric is derived (receipts have no per-flow blocked count).
    expect(text).not.toContain('1 / 26');
    expect(text).not.toContain('tỉ lệ chặn theo flow');
    expect(text).not.toContain('3.8%');
    // Typed i18n disclosures consumed verbatim by LiveRedTeamPanel (VI).
    expect(text).toContain(getCopy('vi').receiptsDashboard.r1FlowVsPacketNote);
    expect(text).toContain(getCopy('vi').receiptsDashboard.t4TimingNote);
    expect(text).toContain('Phụ thuộc thời điểm — đọc thận trọng');
    expect(text).toMatch(/Không xác định: chỉ cặp 3 dừng sớm/);
    expect(text).toContain('4 / 5 cặp còn lại hoàn tất với số byte giống hệt ở cả hai chế độ');

    text = panelText(activateTab('vi', 'scope-provenance'));
    expect(text).toContain(getCopy('vi').receiptsDashboard.scopeNote);
  });

  it('null receipts render placeholders and bake in no derived caveat figures', () => {
    const { container } = render(
      <ReceiptsDashboard lang="en" receipts={null} bundle={null} />,
    );
    expect(screen.getByTestId('receipts-dashboard')).toBeTruthy();
    expect(screen.getAllByRole('tab')).toHaveLength(4);

    // Tab 1 shows the waiting placeholder instead of latency figures.
    const latencyPanel = activateTab('en', 'latency-verifier');
    expect(panelText(latencyPanel)).toContain('Waiting for receipts_summary.json');

    // Tab 4: ABI digest is a placeholder and no derived figure is baked in.
    const scopePanel = activateTab('en', 'scope-provenance');
    expect(within(scopePanel).getByTestId('abi-sha256').textContent?.trim()).toBe('—');

    const text = dashboardText(container);
    expect(text).toContain('Waiting for receipts_summary.json');
    expect(text).not.toContain('16.67%');
    expect(text).not.toContain('6.8e-5');
    expect(text).not.toContain('0.648641');
    expect(text).not.toContain('0.00136');
    // Verified manifest constants (and nothing else) still render.
    expect(text).toContain(MANIFEST_CORPUS_ROWS_FORMATTED);
    expect(text).toContain('0.65');
  });

  it('tablist Arrow / Home / End keyboard navigation moves selection and focus', () => {
    renderDashboard('en');
    const tab = (id: TabId) => screen.getByRole('tab', { name: TAB_NAMES.en[id] });
    const expectSelected = (id: TabId) => {
      expect(tab(id).getAttribute('aria-selected')).toBe('true');
      expect(document.getElementById(`receipts-panel-${id}`)?.hidden).toBe(false);
      expect(document.activeElement).toBe(tab(id));
    };

    fireEvent.keyDown(tab('latency-verifier'), { key: 'ArrowRight' });
    expectSelected('robustness-modern');

    fireEvent.keyDown(tab('robustness-modern'), { key: 'ArrowRight' });
    expectSelected('live-redteam');

    fireEvent.keyDown(tab('live-redteam'), { key: 'ArrowLeft' });
    expectSelected('robustness-modern');

    fireEvent.keyDown(tab('robustness-modern'), { key: 'End' });
    expectSelected('scope-provenance');

    fireEvent.keyDown(tab('scope-provenance'), { key: 'Home' });
    expectSelected('latency-verifier');

    // ArrowLeft wraps from the first tab to the last.
    fireEvent.keyDown(tab('latency-verifier'), { key: 'ArrowLeft' });
    expectSelected('scope-provenance');
  });

  it('Tab 4 caveats derive offload/escape/all-stage/recall/gap from receipts; corpus/target from verified constants', () => {
    expectJsonPreconditions();
    expect(MANIFEST_CORPUS_ROWS).toBe(1021190);
    expect(MANIFEST_CORPUS_ROWS_FORMATTED).toBe('1,021,190');
    expect(GATE2_TARGET_RECALL).toBe(0.65);

    const offload = dig(
      receipts,
      'modern_scorecard',
      'tier1_holdout_metrics',
      'gate1_eligible_stage34',
      'offload_benign',
    ) as number;
    const allStage = dig(
      receipts,
      'modern_scorecard',
      'tier1_holdout_metrics',
      'all_stage_benign_share',
      'all_stage_benign_share',
    ) as number;
    const recall = dig(receipts, 'cascade_headline', 'recall') as number;
    const gate2Recall = dig(receipts, 'quality_gates', 'gates', 'gate2_cascade_recall', 'recall') as number;
    const gate2Target = dig(receipts, 'quality_gates', 'gates', 'gate2_cascade_recall', 'target') as number;
    const gate2Verdict = dig(receipts, 'quality_gates', 'gates', 'gate2_cascade_recall', 'verdict') as string;
    expect(`${(offload * 100).toFixed(2)}%`).toBe('16.67%');
    expect(`${(allStage * 100).toFixed(2)}%`).toBe('0.16%');
    expect(gate2Recall).toBe(0.61089);
    expect(gate2Target).toBe(0.65);
    expect(gate2Verdict).toBe('FAIL');
    expect((gate2Target - gate2Recall).toFixed(5)).toBe('0.03911');
    expect(recall).toBe(0.648641);
    expect((GATE2_TARGET_RECALL - recall).toFixed(5)).toBe('0.00136');

    for (const lang of ['en', 'vi'] as const) {
      renderDashboard(lang);
      const text = panelText(activateTab(lang, 'scope-provenance'));
      expect(text).toContain(getCopy(lang).receiptsDashboard.scopeNote);
      expect(text).toContain(MANIFEST_CORPUS_ROWS_FORMATTED);
      expect(text).toContain('16.67%');
      expect(text).toContain('6.8e-5');
      expect(text).toContain('0.16%');
      expect(text).toContain('0.648641');
      expect(text).toContain('0.65');
      expect(text).toContain('0.610890');
      expect(text).toContain('FAIL');
      expect(text).toContain('0.03911');
      expect(text).toContain('docs/receipts/v2/phase4a2/phase2-full-run-eval.json');
      expect(text).toContain('docs/receipts/v2/phase4c/phase2-errata-rescore.json');
      expect(text).toContain(
        lang === 'en' ? 'not the Gate-2 evaluation value' : 'không phải giá trị đánh giá Gate-2',
      );
      cleanup();
    }
  });

  it('App mounts ReceiptsDashboard inside #receipts and drops the inline table + W3-coming footer note', () => {
    render(<App initialData={{ models: bundle, receipts, sampleFlows }} />);

    const wrapper = document.getElementById('receipts');
    if (!wrapper) throw new Error('missing #receipts wrapper');
    expect(within(wrapper).getByTestId('receipts-dashboard')).toBeTruthy();

    const bodyText = document.body.textContent ?? '';
    expect(bodyText).not.toContain('Phase W3 Receipts Dashboard — next');
    expect(bodyText).not.toContain('Receipts — verifier programs');
    expect(bodyText).not.toContain('No verifier receipts loaded.');

    const navLink = document.querySelector<HTMLAnchorElement>('a[href="#receipts"]');
    if (!navLink) throw new Error('missing #receipts nav link in App');
    expect(navLink.getAttribute('title')).toBe(getCopy('en').receiptsDashboard.navTooltip);
  });
});
