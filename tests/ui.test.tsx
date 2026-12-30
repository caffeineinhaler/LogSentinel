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

describe('LogSentinel UI interactions, themes & XSS safety', () => {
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

  it('switches scenarios, Guided vs SOC view, calm Clean state, Export menu, and mitigation tabs', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(screen.getByText('Compromise Suspected')).toBeInTheDocument();
    // Guided View displays calm Fix: line without dense MITRE tags
    expect(screen.getAllByText(/^Fix:/i).length).toBeGreaterThan(0);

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

    // Healthy Traffic Baseline shows calm clean state without empty firewall code clutter
    await user.click(screen.getByRole('button', { name: /Healthy Traffic Baseline/i }));
    expect(await screen.findByText('Clean Baseline')).toBeInTheDocument();
    expect(screen.getByText(/Everything looks clean/i)).toBeInTheDocument();
    expect(screen.getByText(/No firewall block rules needed right now/i)).toBeInTheDocument();

    // Cloud SSRF & UFW Sweep shows MITRE tags when switched to SOC Technical view
    await user.click(screen.getByRole('button', { name: /Cloud SSRF & UFW Sweep/i }));
    await user.click(screen.getByRole('button', { name: 'SOC Technical' }));
    expect(screen.getByText('Evidence & Payload')).toBeInTheDocument();

    const fail2banTab = screen.getByRole('tab', { name: 'Fail2Ban' });
    await user.click(fail2banTab);
    expect(fail2banTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/Undo a temporary ban early/i)).toBeInTheDocument();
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

  it('supports inline toggletips, 3-step triage checklist, and 4-step interactive tour', async () => {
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

    await user.click(screen.getByRole('button', { name: 'Take 30s Tour' }));
    expect(screen.getByText('Tour Step 1 of 4')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    await user.click(screen.getByRole('button', { name: 'Next Step' }));
    expect(screen.getByText('Tour Step 4 of 4')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Finish Tour' }));
    expect(screen.queryByText(/Tour Step/i)).not.toBeInTheDocument();
  });
});
