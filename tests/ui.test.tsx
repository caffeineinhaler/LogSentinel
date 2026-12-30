// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { App } from '../src/ui/App.tsx';
import { HighlightSnippet } from '../src/ui/components/HighlightSnippet.tsx';

beforeAll(() => {
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
  if (!HTMLDialogElement.prototype.showModal) {
    HTMLDialogElement.prototype.showModal = function showModal() {
      this.setAttribute('open', '');
    };
  }
  if (!HTMLDialogElement.prototype.close) {
    HTMLDialogElement.prototype.close = function close() {
      this.removeAttribute('open');
    };
  }
  if (!Element.prototype.scrollIntoView) {
    Element.prototype.scrollIntoView = () => {};
  }
});

afterEach(() => {
  cleanup();
  localStorage.clear();
  delete document.documentElement.dataset.scheme;
  delete document.documentElement.dataset.palette;
});

describe('LogSentinel UI interactions, 3-view workspace, themes & XSS safety', () => {
  it('renders untrusted XSS payloads strictly as text inside <mark> without script injection', () => {
    const payload = 'GET /search?q=<script>alert(1)</script> HTTP/1.1';
    const { container } = render(
      <HighlightSnippet text={payload} highlight="<script>" />
    );
    expect(container.querySelector('script')).toBeNull();
    const mark = container.querySelector('mark');
    expect(mark).not.toBeNull();
    expect(mark?.textContent).toBe('<script>');
  });

  it('navigates Overview -> Investigate -> Respond & History, Guided vs SOC view, mitigation tabs & self-lockout', async () => {
    const user = userEvent.setup();
    render(<App />);

    // Overview shows Hero Verdict & Compromise Suspected KPI
    expect(screen.getByText('Compromise Suspected')).toBeInTheDocument();
    const overviewBtn = screen.getByRole('button', { name: /^Overview$/i });
    expect(overviewBtn).toHaveAttribute('aria-current', 'page');

    // Clicking KPI Crit chip drills directly into Investigate view filtered to critical
    const critChip = screen.getByRole('button', { name: /3 Crit/i });
    await user.click(critChip);
    expect(screen.getByRole('button', { name: /Investigate/i })).toHaveAttribute('aria-current', 'page');
    expect(screen.getByText(/Showing 3 of 26 findings/i)).toBeInTheDocument();
    // Guided View displays calm Fix: line
    expect(screen.getAllByText(/^Fix:/i).length).toBeGreaterThan(0);

    // Clear Investigation filters and toggle SOC Technical view
    await user.click(screen.getByRole('button', { name: /Show All Findings/i }));
    await user.click(screen.getByRole('button', { name: 'SOC Technical' }));
    expect(screen.getByText('Evidence & Payload')).toBeInTheDocument();

    // Open Respond & History tab, inspect Fail2Ban + Cloudflare WAF + Self-Lockout Checker
    await user.click(screen.getByRole('button', { name: /Respond & History/i }));
    expect(screen.getByRole('button', { name: /Respond & History/i })).toHaveAttribute('aria-current', 'page');

    const fail2banTab = screen.getByRole('tab', { name: 'Fail2Ban' });
    await user.click(fail2banTab);
    expect(fail2banTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/Undo a temporary ban early/i)).toBeInTheDocument();

    const cloudflareTab = screen.getByRole('tab', { name: 'Cloudflare WAF' });
    await user.click(cloudflareTab);
    expect(cloudflareTab).toHaveAttribute('aria-selected', 'true');

    const safeScriptTab = screen.getByRole('tab', { name: 'Safe Fix Script (.sh)' });
    await user.click(safeScriptTab);
    expect(safeScriptTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/Interactive Safe Remediation Script/i)).toBeInTheDocument();

    // Save 2 runs to History and compare deltas cleanly
    await user.click(screen.getByRole('button', { name: /Save Current Run/i }));
    await user.click(overviewBtn);
    await user.click(screen.getByRole('button', { name: /Healthy Traffic Baseline/i }));
    expect(await screen.findByText('Clean Baseline')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Respond & History/i }));
    await user.click(screen.getByRole('button', { name: /Save Current Run/i }));
    const compareBoxes = await screen.findAllByRole('checkbox', {
      name: /Select .* saved run for comparison/i,
    });
    expect(compareBoxes.length).toBeGreaterThanOrEqual(2);
    await user.click(compareBoxes[0]);
    await user.click(compareBoxes[1]);
    expect(await screen.findByText(/Run Comparison:/i)).toBeInTheDocument();

    // Clean baseline also shows clean empty firewall notice
    expect(screen.getByText(/No firewall block rules needed right now/i)).toBeInTheDocument();

    // Export dropdown opens cleanly with SARIF & Redacted options
    const exportBtn = screen.getByRole('button', { name: /^Export$/i });
    await user.click(exportBtn);
    expect(screen.getByText(/SARIF v2\.1 Security Report/i)).toBeInTheDocument();
    expect(screen.getByText(/Redacted Safe Log \(\.log\)/i)).toBeInTheDocument();
    await user.keyboard('{Escape}');
  });

  it('switches open-source color palettes and Light/Dark/System modes', async () => {
    const user = userEvent.setup();
    render(<App />);

    const themeBtn = screen.getByRole('button', { name: /Appearance settings/i });
    await user.click(themeBtn);

    await user.click(screen.getByRole('button', { name: /Catppuccin/i }));
    expect(document.documentElement.dataset.palette).toBe('catppuccin');

    await user.click(screen.getByRole('button', { name: /^Dark$/i }));
    expect(document.documentElement.dataset.scheme).toBe('dark');

    await user.click(screen.getByRole('button', { name: /Nord/i }));
    expect(document.documentElement.dataset.palette).toBe('nord');

    await user.click(screen.getByRole('button', { name: /System/i }));
    expect(document.documentElement.dataset.scheme).toBeUndefined();

    await user.keyboard('{Escape}');
    expect(screen.queryByRole('group', { name: /Open-source color palettes/i })).not.toBeInTheDocument();
  });

  it('supports inline toggletips, 3-step triage checklist, Kill-Chain Dossier, and 5-step multi-tab tour', async () => {
    const user = userEvent.setup();
    render(<App />);

    const verdictHelp = screen.getByRole('button', { name: /How Posture Verdict is determined/i });
    await user.click(verdictHelp);
    expect(screen.getByRole('tooltip')).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();

    const checklistBoxes = screen
      .getByText(/Your 3-Step Action Checklist/i)
      .closest('.triage-checklist')!
      .querySelectorAll('input[type="checkbox"]');
    await user.click(checklistBoxes[0]);
    expect(screen.getByText('1 / 3 completed')).toBeInTheDocument();

    // Open Attacker Kill-Chain Dossier modal for top flagged IP
    const dossierBtns = screen.getAllByRole('button', { name: /Kill-Chain/i });
    await user.click(dossierBtns[0]);
    expect(await screen.findByText(/Attacker Kill-Chain/i)).toBeInTheDocument();
    await user.keyboard('{Escape}');

    // 5-step interactive tour spans Overview -> Investigate -> Respond & History
    await user.click(screen.getByRole('button', { name: 'Take 30s Tour' }));
    expect(screen.getByText('Tour Step 1 of 5')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    expect(screen.getByText('Tour Step 4 of 5')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Investigate/i })).toHaveAttribute('aria-current', 'page');
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    expect(screen.getByText('Tour Step 5 of 5')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Respond & History/i })).toHaveAttribute('aria-current', 'page');
    await user.click(screen.getByRole('button', { name: 'Finish Tour' }));
    expect(screen.queryByText(/Tour Step/i)).not.toBeInTheDocument();

    // Quick Command Palette via button searches & navigates cleanly
    await user.click(screen.getByRole('button', { name: /Open quick command palette/i }));
    const cmdSearch = screen.getByPlaceholderText(/Type a command, view, scenario/i);
    await user.type(cmdSearch, 'Catppuccin');
    await user.click(screen.getByRole('option', { name: /Apply Palette: Catppuccin/i }));
    expect(document.documentElement.dataset.palette).toBe('catppuccin');
  });
});
