// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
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
  window.scrollTo = () => {};
});

afterEach(() => {
  cleanup();
  localStorage.clear();
  window.history.replaceState(null, '', '/');
  delete document.documentElement.dataset.scheme;
  delete document.documentElement.dataset.palette;
});

describe('LogSentinel multi-page real-time UI, zero-fake-stats boot & XSS safety', () => {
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

  it('boots cleanly in honest Standby without fake threats and supports multi-page URL workflows', async () => {
    const user = userEvent.setup();
    render(<App />);

    // Honest default state: zero fake default breach stats
    expect(screen.getByText('Ready for telemetry.')).toBeInTheDocument();
    expect(screen.getByText('Standby')).toBeInTheDocument();

    const nav = within(screen.getByRole('navigation', { name: /Primary pages/i }));
    expect(nav.getByRole('link', { name: /^Overview$/i })).toHaveAttribute('aria-current', 'page');

    // Navigate to /live & stream real log events cleanly
    await user.click(nav.getByRole('link', { name: /Live/i }));
    expect(window.location.pathname).toBe('/live');
    expect(screen.getByText(/Real-Time Telemetry & System Monitor/i)).toBeInTheDocument();

    const liveInput = screen.getByLabelText(/Stream Live Line\(s\) to Engine/i);
    await user.click(liveInput);
    await user.paste(
      '198.51.100.77 - - [30/Dec/2026:10:00:01 +0000] "GET /api/users?id=1%27%20UNION%20SELECT%201-- HTTP/1.1" 500 220 "-" "sqlmap/1.8"'
    );
    await user.click(screen.getByRole('button', { name: /Push Live Event\(s\)/i }));

    // Navigate to /threats & decode payload inside Forensics Workbench
    await user.click(nav.getByRole('link', { name: /Threats/i }));
    expect(window.location.pathname).toBe('/threats');
    expect(screen.getByText(/Showing 2 of 2/i)).toBeInTheDocument();
    await user.click(screen.getAllByRole('button', { name: /Decode payload at line/i })[0]!);
    expect(screen.getByText(/Multi-Pass URL Unescaped/i)).toBeInTheDocument();

    // Navigate to /intel & inspect Actor Matrix and Extracted IOCs
    await user.click(nav.getByRole('link', { name: /Intel/i }));
    expect(window.location.pathname).toBe('/intel');
    expect(screen.getByText(/IP, IOC & Threat Intelligence/i)).toBeInTheDocument();
    expect(screen.getAllByText('198.51.100.77').length).toBeGreaterThanOrEqual(2);

    // Navigate to /firewall, switch mitigation tabs, and verify STIX + Saved Scans diff
    await user.click(nav.getByRole('link', { name: /Firewall/i }));
    expect(window.location.pathname).toBe('/firewall');
    const fail2banTab = screen.getByRole('tab', { name: 'Fail2Ban' });
    await user.click(fail2banTab);
    expect(fail2banTab).toHaveAttribute('aria-selected', 'true');
    await user.click(screen.getByRole('button', { name: /^Save Run$/i }));

    // Load an explicit Test Fixture on /overview and save a 2nd snapshot to test Diff Comparison
    await user.click(nav.getByRole('link', { name: /^Overview$/i }));
    expect(window.location.pathname).toBe('/');
    await user.click(screen.getByRole('tab', { name: /Test Fixtures/i }));
    await user.click(screen.getByRole('button', { name: /Healthy Traffic Baseline/i }));
    expect(await screen.findByText('No active threats found.')).toBeInTheDocument();

    await user.click(nav.getByRole('link', { name: /Firewall/i }));
    await user.click(screen.getByRole('button', { name: /^Save Run$/i }));
    const compareBoxes = await screen.findAllByRole('checkbox', {
      name: /Select .* saved run for comparison/i,
    });
    expect(compareBoxes.length).toBeGreaterThanOrEqual(2);
    await user.click(compareBoxes[0]);
    await user.click(compareBoxes[1]);
    expect(await screen.findByText(/Run Comparison:/i)).toBeInTheDocument();

    // Navigate to /rules & test live regex corpus workbench
    await user.click(nav.getByRole('link', { name: /Rules/i }));
    expect(window.location.pathname).toBe('/rules');
    expect(screen.getByText(/Detection Engineering & Engine Config/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /GraphQL Introspection Probe/i }));
    expect(screen.getByText(/Corpus hits:/i)).toBeInTheDocument();

    // Export dropdown includes STIX 2.1, SARIF, Redacted Logs
    await user.click(screen.getByRole('button', { name: /^Export$/i }));
    const exportMenu = within(screen.getByLabelText(/Export report options/i));
    expect(exportMenu.getByText(/STIX 2.1 IOC Bundle/i)).toBeInTheDocument();
    expect(exportMenu.getByText(/SARIF Report/i)).toBeInTheDocument();
    await user.keyboard('{Escape}');
  });

  it('switches themes and Cmd+K Quick Search palette cleanly across pages', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: /Appearance settings/i }));
    await user.click(screen.getByRole('button', { name: /Catppuccin/i }));
    expect(document.documentElement.dataset.palette).toBe('catppuccin');
    await user.click(screen.getByRole('button', { name: /^Dark$/i }));
    expect(document.documentElement.dataset.scheme).toBe('dark');
    await user.keyboard('{Escape}');

    await user.click(screen.getByRole('button', { name: /Search commands/i }));
    const cmdSearch = screen.getByPlaceholderText(/Type a command, view, scenario/i);
    await user.type(cmdSearch, 'Intel');
    await user.click(screen.getByRole('option', { name: /Intel — IP, OSINT & IOC Profiler/i }));
    expect(window.location.pathname).toBe('/intel');
  });
});
