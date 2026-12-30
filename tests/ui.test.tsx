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
});

describe('LogSentinel UI interactions & XSS safety', () => {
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

  it('switches scenarios, source tabs, Export menu, clickable KPI filter, and mitigation tabs', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(screen.getByText('Compromise Suspected')).toBeInTheDocument();

    // Clickable KPI chip filters findings table directly to critical
    const critChip = screen.getByRole('button', { name: /3 Crit/i });
    await user.click(critChip);
    expect(critChip).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText(/Showing 3 of 26 findings/i)).toBeInTheDocument();
    await user.click(critChip);

    // Export dropdown opens cleanly
    const exportBtn = screen.getByRole('button', { name: /Export/i });
    await user.click(exportBtn);
    expect(screen.getByText(/Markdown Incident Brief/i)).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByText(/Markdown Incident Brief/i)).not.toBeInTheDocument();

    // Source tabs switch between Upload Log File and Paste Logs
    await user.click(screen.getByRole('tab', { name: 'Upload Log File' }));
    expect(screen.getByText(/Where to grab a real log file in 5 seconds/i)).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: 'Try Demo Scenarios' }));
    await user.click(screen.getByRole('button', { name: /Healthy Traffic Baseline/i }));
    expect(await screen.findByText('Clean Baseline')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Cloud SSRF & UFW Sweep/i }));
    const ssrfMatches = await screen.findAllByText(/SSRF \/ Cloud Metadata Endpoint Probe/i);
    expect(ssrfMatches.length).toBeGreaterThan(0);

    const fail2banTab = screen.getByRole('tab', { name: 'Fail2Ban' });
    await user.click(fail2banTab);
    expect(fail2banTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/Undo a temporary ban early/i)).toBeInTheDocument();
  });

  it('supports inline toggletips, 3-step triage checklist, and 4-step interactive tour', async () => {
    const user = userEvent.setup();
    render(<App />);

    // Toggletip opens and dismisses on Escape
    const verdictHelp = screen.getByRole('button', { name: /How Posture Verdict is determined/i });
    await user.click(verdictHelp);
    expect(screen.getByRole('tooltip')).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();

    // Triage checklist tracks step completion
    const checklistBoxes = screen
      .getByText(/Your 3-Step Action Checklist/i)
      .closest('.triage-checklist')!
      .querySelectorAll('input[type="checkbox"]');
    await user.click(checklistBoxes[0]);
    expect(screen.getByText('1 / 3 completed')).toBeInTheDocument();

    // 4-step interactive tour walks through steps 1 -> 4
    await user.click(screen.getByRole('button', { name: 'Take 30s Tour' }));
    expect(screen.getByText('Tour Step 1 of 4')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    expect(screen.getByText('Tour Step 2 of 4')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    expect(screen.getByText('Tour Step 4 of 4')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Finish Tour' }));
    expect(screen.queryByText(/Tour Step/i)).not.toBeInTheDocument();
  });

  it('allowlists an IP from the leaderboard and opens Parameters regex sandbox', async () => {
    const user = userEvent.setup();
    render(<App />);

    const allowButtons = screen.getAllByRole('button', { name: 'Allowlist' });
    await user.click(allowButtons[0]);
    const updatedUnallow = await screen.findAllByRole('button', { name: 'Unallowlist' });
    expect(updatedUnallow).toHaveLength(2);

    await user.click(screen.getByRole('button', { name: /Parameters/i }));
    const patternInput = screen.getByLabelText(/Regex Pattern/i);
    await user.type(patternInput, '__schema');
    expect(await screen.findByText(/Matched "__schema"/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Apply & Re-Analyze/i }));
    expect(screen.getByText(/Applied updated detection parameters/i)).toBeInTheDocument();
  });
});
