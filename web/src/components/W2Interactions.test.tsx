// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

// Real shipped JSON artifacts — the same files public/data/ serves.
import bundleJson from '../../public/data/models_v2_bundle.json';
import receiptsJson from '../../public/data/receipts_summary.json';
import sampleFlowsJson from '../../public/data/sample_flows.json';

import type {
  ModelsV2Bundle,
  ReceiptsSummary,
  SampleFlow,
  SampleFlowsBundle,
} from '../engine/ogTypes';
import App, { ErrorBoundary } from '../App';

const bundle = bundleJson as unknown as ModelsV2Bundle;
const receipts = receiptsJson as unknown as ReceiptsSummary;
const sampleFlows = sampleFlowsJson as unknown as SampleFlowsBundle;

const SALT_ZERO_HEX = '0x00000000';
const SALT_ROTATED_HEX = '0x3c6ef372';

function must<T>(value: T | undefined, label: string): T {
  if (value === undefined) throw new Error(`missing ${label}`);
  return value;
}

function flowById(id: string): SampleFlow {
  return must(
    sampleFlows.flows.find((f) => f.id === id),
    `flow ${id}`,
  );
}

function renderApp() {
  return render(<App initialData={{models:bundle,receipts,sampleFlows}} />);
}

/** App mounts one tab panel at a time; the sandbox lives in Model Anatomy. */
function clickTab(tabId: 'pipeline' | 'random-lab' | 'holdout-replay' | 'anatomy' | 'receipts'): void {
  fireEvent.click(screen.getByTestId(`tab-${tabId}`));
}

/** Hero quick-launch buttons carry data-scenario-id (unique vs the Pipeline scenario cards). */
function quickLaunchButton(scenarioId: string): HTMLButtonElement {
  const button = document.querySelector<HTMLButtonElement>(
    `[data-scenario-id="${scenarioId}"]`,
  );
  if (!button) throw new Error(`missing quick-launch button ${scenarioId}`);
  return button;
}

function sectionByAriaLabel(label: string): HTMLElement {
  const section = document.querySelector<HTMLElement>(
    `section[aria-label="${label}"]`,
  );
  if (!section) throw new Error(`missing section ${label}`);
  return section;
}

function sandboxSection(): HTMLElement {
  return sectionByAriaLabel('MTD epoch-salt sandbox');
}

function engineArenaSection(): HTMLElement {
  return sectionByAriaLabel('Engine arena — GBDT-MTD vs TinyMLP INT8');
}

function customSaltInput(): HTMLInputElement {
  return screen.getByLabelText(/Custom salt \(hex\)/) as HTMLInputElement;
}

/** Text of the sandbox "current salt" <dd> (hex + decimal in parentheses). */
function currentSaltText(): string {
  const label = within(sandboxSection()).getAllByText('current salt')[0];
  const dd = label?.parentElement?.querySelector('dd');
  if (!dd) throw new Error('missing current salt value');
  return dd.textContent ?? '';
}

function expectReloadsZero(section: HTMLElement): void {
  expect(section.textContent ?? '').toMatch(/0reloads/);
}

function expectVerdict(verdict: 'XDP_PASS' | 'XDP_DROP'): void {
  const opposite = verdict === 'XDP_PASS' ? 'XDP_DROP' : 'XDP_PASS';
  expect(screen.getAllByText(verdict).length).toBeGreaterThan(0);
  expect(screen.queryByText(opposite)).toBeNull();
}

beforeAll(() => {
  // jsdom does not implement scrollIntoView; HeroHeader calls it on quick launch.
  Element.prototype.scrollIntoView = () => undefined;
});

afterEach(() => {
  cleanup();
  document.documentElement.lang = 'en';
});

describe('W2 interactions (jsdom, real App + real JSON)', () => {
  it('initial render lands on the DNS Tunnel last snapshot with XDP_DROP', async () => {
    const tunnel = flowById('dns_tunneling_attack');
    const last = must(
      tunnel.snapshots[tunnel.snapshots.length - 1],
      'dns_tunneling_attack last snapshot',
    );
    // Shipped C-oracle expectation for the initial (salt 0, GBDT slot) state.
    expect(
      last.oracle.cascade_by_salt[SALT_ZERO_HEX]?.gbdt.verdict,
    ).toBe('XDP_DROP');

    renderApp();

    await waitFor(() => expectVerdict('XDP_DROP'));
    expect(quickLaunchButton('dns_tunneling_attack').getAttribute('aria-pressed')).toBe(
      'true',
    );
    expect(sectionByAriaLabel('Cascade pipeline').textContent ?? '').toContain(
      'dns_tunneling_attack',
    );
  });

  it('quick-launch: CDN DNS -> XDP_PASS, Fast Portscan -> XDP_PASS (honest oracle), DNS Tunnel -> XDP_DROP', async () => {
    // Honest preconditions from the shipped oracle: CDN first snapshot passes;
    // the Fast Portscan flow's only snapshot also passes under the GBDT slot
    // at salt 0 (its oracle cascade verdict is XDP_PASS), so the UI must
    // show XDP_PASS for it rather than an assumed DROP.
    const cdnFirst = must(flowById('benign_cdn_dns').snapshots[0], 'benign_cdn_dns first snapshot');
    expect(cdnFirst.oracle.cascade_by_salt[SALT_ZERO_HEX]?.gbdt.verdict).toBe('XDP_PASS');
    const scanFirst = must(
      flowById('fast_multi_port_scan').snapshots[0],
      'fast_multi_port_scan first snapshot',
    );
    expect(scanFirst.oracle.cascade_by_salt[SALT_ZERO_HEX]?.gbdt.verdict).toBe('XDP_PASS');

    renderApp();
    await waitFor(() => expectVerdict('XDP_DROP'));

    fireEvent.click(quickLaunchButton('benign_cdn_dns'));
    await waitFor(() => expectVerdict('XDP_PASS'));
    expect(quickLaunchButton('benign_cdn_dns').getAttribute('aria-pressed')).toBe('true');

    fireEvent.click(quickLaunchButton('fast_multi_port_scan'));
    await waitFor(() => expectVerdict('XDP_PASS'));
    expect(quickLaunchButton('fast_multi_port_scan').getAttribute('aria-pressed')).toBe('true');

    fireEvent.click(quickLaunchButton('dns_tunneling_attack'));
    await waitFor(() => expectVerdict('XDP_DROP'));
    expect(quickLaunchButton('dns_tunneling_attack').getAttribute('aria-pressed')).toBe('true');
  });

  it('Rotate Epoch Salt: 0 -> 0x3c6ef372 (primary shifts, 0 reloads) -> random; custom valid/invalid hex', async () => {
    const tunnel = flowById('dns_tunneling_attack');
    const last = must(
      tunnel.snapshots[tunnel.snapshots.length - 1],
      'dns_tunneling_attack last snapshot',
    );
    const primaryAtZero = must(
      last.oracle.gbdt_mtd_by_salt[SALT_ZERO_HEX],
      'gbdt oracle at salt 0',
    ).primary_expert;
    const primaryAtRotated = must(
      last.oracle.gbdt_mtd_by_salt[SALT_ROTATED_HEX],
      'gbdt oracle at rotated salt',
    ).primary_expert;
    expect(primaryAtRotated).not.toBe(primaryAtZero);

    renderApp();
    clickTab('anatomy');
    const rotateButton = screen.getByRole('button', { name: /Rotate Epoch Salt/ });

    await waitFor(() => {
      expect(customSaltInput().value).toBe(SALT_ZERO_HEX);
      expect(within(sandboxSection()).getByText('unchanged')).toBeTruthy();
    });
    expectReloadsZero(sandboxSection());

    // First rotation: 0 -> 0x3c6ef372. Existing flow keeps its pinned
    // creation-time expert (flow-sticky); a NEW flow shifts to the rotated one.
    fireEvent.click(rotateButton);
    await waitFor(() => {
      expect(customSaltInput().value).toBe(SALT_ROTATED_HEX);
      expect(currentSaltText()).toContain(SALT_ROTATED_HEX);
      const sandbox = sandboxSection();
      expect(within(sandbox).getByText('shifted')).toBeTruthy();
      expect(within(sandbox).getByText(/expert_id FIXED at creation/)).toBeTruthy();
      expect(within(sandbox).getByText(/Existing flow — Flow-Sticky/)).toBeTruthy();
      expect(within(sandbox).getByText(/New flow after salt rotation/)).toBeTruthy();
      expect(sandbox.textContent ?? '').toContain(`E${primaryAtZero}`);
      expect(
        within(sandbox).getByText((_content, element) =>
          element?.tagName === 'SPAN'
            ? (element.textContent ?? '').startsWith(`after E${primaryAtRotated}`)
            : false,
        ),
      ).toBeTruthy();
      expect(within(sandbox).getByText(/pinned expert_id/)).toBeTruthy();
    });
    expectReloadsZero(sandboxSection());

    // Second rotation: a random u32 distinct from both shipped salts.
    fireEvent.click(rotateButton);
    await waitFor(() => {
      const value = customSaltInput().value;
      expect(value).toMatch(/^0x[0-9a-f]{8}$/);
      expect(value).not.toBe(SALT_ZERO_HEX);
      expect(value).not.toBe(SALT_ROTATED_HEX);
    });
    const randomSalt = customSaltInput().value;
    expect(currentSaltText()).toContain(randomSalt);

    // Custom valid hex applies.
    fireEvent.change(customSaltInput(), { target: { value: '0xdeadbeef' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply salt/ }));
    await waitFor(() => {
      expect(currentSaltText()).toContain('0xdeadbeef');
      expect(customSaltInput().value).toBe('0xdeadbeef');
    });
    expect(screen.queryByText(/Enter 1–8 hex digits/)).toBeNull();

    // Custom invalid hex is rejected and the current salt is unchanged.
    fireEvent.change(customSaltInput(), { target: { value: '0xZZ' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply salt/ }));
    await waitFor(() => {
      expect(screen.getByText(/Enter 1–8 hex digits/)).toBeTruthy();
    });
    expect(customSaltInput().getAttribute('aria-invalid')).toBe('true');
    expect(currentSaltText()).toContain('0xdeadbeef');
  });

  it('TinyMLP slot click activates the MLP engine, offline oracle terminates at tier2_mlp, 0 reloads', async () => {
    renderApp();

    const gbdtButton = () =>
      within(engineArenaSection()).getByRole('button', { name: /GBDT-MTD/ });
    const mlpButton = () =>
      within(engineArenaSection()).getByRole('button', { name: /TinyMLP INT8/ });

    await waitFor(() => {
      expect(gbdtButton().getAttribute('aria-pressed')).toBe('true');
      expect(mlpButton().getAttribute('aria-pressed')).toBe('false');
    });

    // DNS Tunnel snap 2 (pkt 2): live kernel path is entry_cached_drop after
    // snap 1 dropped at Tier-0.5; switch to the offline full-cascade oracle to
    // inspect the ungated Tier-2 MLP terminal and swap the active slot.
    fireEvent.click(screen.getByRole('button', { name: 'Next snapshot' }));
    fireEvent.click(
      screen.getByRole('button', { name: 'Offline Full-Cascade Oracle (og_eval_v2)' }),
    );
    fireEvent.click(mlpButton());

    await waitFor(() => {
      expect(mlpButton().getAttribute('aria-pressed')).toBe('true');
      expect(gbdtButton().getAttribute('aria-pressed')).toBe('false');
      expect(within(mlpButton()).getByText('ACTIVE')).toBeTruthy();
    });

    const pipeline = sectionByAriaLabel('Cascade pipeline');
    await waitFor(() => {
      expect(pipeline.getAttribute('data-eval-mode')).toBe('offline_full_cascade');
      expect(within(pipeline).getByText('tier2_mlp')).toBeTruthy();
      expectVerdict('XDP_PASS');
    });
    expectReloadsZero(engineArenaSection());
    clickTab('anatomy');
    expectReloadsZero(sandboxSection());
  });

  it('feature edit increments the override/modified counts and Reset clears them', async () => {
    const tunnel = flowById('dns_tunneling_attack');
    const last = must(
      tunnel.snapshots[tunnel.snapshots.length - 1],
      'dns_tunneling_attack last snapshot',
    );
    const originalF23 = must(last.features[23], 'f23 of last tunnel snapshot');
    const editedF23 = originalF23 + 1;

    renderApp();
    fireEvent.click(await screen.findByRole('button', { name: /Expand feature controls/ }));
    const f23Input = (await screen.findByLabelText('dns f23 value')) as HTMLInputElement;

    await waitFor(() => {
      expect(Number(f23Input.value)).toBe(originalF23);
      expect(screen.getByText('0 modified')).toBeTruthy();
      expect(screen.getByText('No overrides')).toBeTruthy();
    });

    fireEvent.change(f23Input, { target: { value: String(editedF23) } });
    // Numeric text commits on Enter (or blur), not per keystroke.
    fireEvent.keyDown(f23Input, { key: 'Enter' });

    await waitFor(() => {
      expect(Number(f23Input.value)).toBe(editedF23);
      expect(screen.getByText('1 modified')).toBeTruthy();
      expect(screen.getByText('1 override')).toBeTruthy();
    });

    const resetButton = screen.getByRole('button', { name: /Reset to snapshot/ });
    expect((resetButton as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(resetButton);

    await waitFor(() => {
      expect(Number(f23Input.value)).toBe(originalF23);
      expect(screen.getByText('0 modified')).toBeTruthy();
      expect(screen.getByText('No overrides')).toBeTruthy();
    });
    expect(
      (screen.getByRole('button', { name: /Reset to snapshot/ }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });

  it('EN/VI toggle changes visible copy and document.documentElement.lang', async () => {
    renderApp();

    await waitFor(() => {
      expect(document.documentElement.lang).toBe('en');
      expect(screen.getByText('Cascade pipeline')).toBeTruthy();
      expect(screen.getByText('Quick launch')).toBeTruthy();
    });

    fireEvent.click(screen.getByText('VI'));

    await waitFor(() => {
      expect(document.documentElement.lang).toBe('vi');
      expect(screen.getByText('Pipeline cascade')).toBeTruthy();
      expect(screen.getByText('Khởi chạy nhanh')).toBeTruthy();
      expect(screen.queryByText('Cascade pipeline')).toBeNull();
      expect(screen.queryByText('Quick launch')).toBeNull();
    });

    fireEvent.click(screen.getByText('EN'));

    await waitFor(() => {
      expect(document.documentElement.lang).toBe('en');
      expect(screen.getByText('Cascade pipeline')).toBeTruthy();
      expect(screen.queryByText('Pipeline cascade')).toBeNull();
    });
  });

  it('MTD sandbox keep-alive rows are present for every benign_http_keepalive snapshot', async () => {
    const keepalive = flowById('benign_http_keepalive');
    expect(keepalive.snapshots.length).toBeGreaterThan(0);

    renderApp();
    clickTab('anatomy');

    const sandbox = sandboxSection();
    const heading = within(sandbox).getByText(/Benign HTTP keep-alive check/);
    const panel = heading.parentElement;
    if (!panel) throw new Error('missing keep-alive panel');

    await waitFor(() => {
      const rows = Array.from(panel.querySelectorAll('ul > li'));
      expect(rows.length).toBe(keepalive.snapshots.length);
    });

    const rows = Array.from(panel.querySelectorAll('ul > li'));
    keepalive.snapshots.forEach((snap, i) => {
      const row = must(rows[i], `keepalive row ${i}`);
      const expectedVerdict = must(
        snap.oracle.gbdt_mtd_by_salt[SALT_ZERO_HEX],
        `keepalive gbdt oracle ${snap.label}`,
      ).verdict;
      expect(row.textContent ?? '').toContain(snap.label);
      expect(row.textContent ?? '').toContain(expectedVerdict);
      expect(row.textContent ?? '').toContain(`${snap.pkt_idx}`);
    });
  });

  it('ErrorBoundary shows the honest localized fallback on a render error', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const Boom = () => {
      throw new Error('simulated engine failure');
    };
    render(
      <ErrorBoundary lang="vi">
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole('alert').textContent ?? '').toContain('Đã xảy ra lỗi');
    expect(screen.getByRole('alert').textContent ?? '').toContain('simulated engine failure');
    spy.mockRestore();
  });
});
