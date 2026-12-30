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

  it('switches between attack scenarios, baseline verdict, view modes, and mitigation tabs', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(screen.getByText('Compromise Suspected')).toBeInTheDocument();
    expect(screen.getByText(/Possible SSH Account Takeover/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Healthy Traffic Baseline/i }));
    expect(await screen.findByText('Clean Baseline')).toBeInTheDocument();
    expect(screen.getByText(/No malicious behavior detected/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Cloud SSRF & UFW Sweep/i }));
    const ssrfMatches = await screen.findAllByText(/SSRF \/ Cloud Metadata Endpoint Probe/i);
    expect(ssrfMatches.length).toBeGreaterThan(0);

    const fail2banTab = screen.getByRole('tab', { name: 'Fail2Ban' });
    await user.click(fail2banTab);
    expect(fail2banTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/\[sshd\]/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'SOC Technical' }));
    expect(screen.getByText('Evidence & Payload')).toBeInTheDocument();
  });

  it('allowlists an IP from the leaderboard and excludes it from active threats', async () => {
    const user = userEvent.setup();
    render(<App />);

    // 127.0.0.1 is allowlisted by default (1 Unallowlist button initially)
    const initialUnallow = screen.getAllByRole('button', { name: 'Unallowlist' });
    expect(initialUnallow).toHaveLength(1);

    const allowButtons = screen.getAllByRole('button', { name: 'Allowlist' });
    expect(allowButtons.length).toBeGreaterThan(0);

    await user.click(allowButtons[0]);
    const updatedUnallow = await screen.findAllByRole('button', { name: 'Unallowlist' });
    expect(updatedUnallow).toHaveLength(2);
    expect(screen.getByText(/Added .* to trusted allowlist/i)).toBeInTheDocument();
  });

  it('opens Parameters dialog, previews live regex sandbox match, and saves starter rule', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: /Parameters & Rules/i }));
    expect(screen.getByText(/Detection Parameters & Custom Rules/i)).toBeInTheDocument();

    // Test live regex sandbox with "__schema" against preloaded GraphQL sandbox line
    const patternInput = screen.getByLabelText(/Regex Pattern/i);
    await user.type(patternInput, '__schema');
    expect(await screen.findByText(/Matched "__schema"/i)).toBeInTheDocument();

    // Click starter template and Apply
    await user.click(screen.getByRole('button', { name: /\+ Exposed Profiling \/ Debug Route/i }));
    await user.click(screen.getByRole('button', { name: /Apply & Re-Analyze/i }));

    expect(screen.getByText(/Applied updated detection parameters/i)).toBeInTheDocument();
  });
});
