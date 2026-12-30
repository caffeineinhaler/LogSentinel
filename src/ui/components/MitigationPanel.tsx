import { useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { generateMitigations } from '../../engine/mitigate.ts';
import type { IpSummary, MitigationFormat } from '../../engine/types.ts';
import { CopyIcon, DownloadIcon } from './Icons.tsx';
import { Toggletip } from './Toggletip.tsx';

interface MitigationPanelProps {
  ipSummaries: IpSummary[];
  bantimeSec: number;
  onStatusAnnounce: (msg: string) => void;
}

const FORMAT_TABS: Array<{
  id: MitigationFormat;
  label: string;
  ext: string;
  explain: string;
  undoHint: string;
}> = [
  {
    id: 'ufw',
    label: 'UFW Firewall',
    ext: 'sh',
    explain: 'UFW (Uncomplicated Firewall) blocks offending IPs at your Linux server firewall before they reach SSH or Nginx.',
    undoHint: 'Undo any accidental block: sudo ufw delete deny from <IP> to any',
  },
  {
    id: 'fail2ban',
    label: 'Fail2Ban',
    ext: 'local',
    explain: 'Fail2Ban automatically bans IPs temporarily for the configured duration and unbans them when the timer expires.',
    undoHint: 'Undo a temporary ban early: sudo fail2ban-client set sshd unbanip <IP>',
  },
  {
    id: 'nginx',
    label: 'Nginx Deny',
    ext: 'conf',
    explain: 'Drop-in Nginx config file that immediately returns 403 Forbidden for flagged attacker IPs at the web proxy.',
    undoHint: 'Undo: remove the "deny <IP>;" line and run "sudo nginx -s reload"',
  },
  {
    id: 'iptables',
    label: 'iptables',
    ext: 'sh',
    explain: 'Direct Linux kernel netfilter rules dropping all incoming packets from flagged IPs immediately.',
    undoHint: 'Undo: sudo iptables -D INPUT -s <IP> -j DROP',
  },
  {
    id: 'json',
    label: 'Blocklist JSON',
    ext: 'json',
    explain: 'Structured JSON export ready for Cloudflare WAF rules, SIEM webhooks, or automation scripts.',
    undoHint: 'Review IPs in the JSON blocklist before importing into edge WAF rules.',
  },
];

export function MitigationPanel({
  ipSummaries,
  bantimeSec,
  onStatusAnnounce,
}: MitigationPanelProps) {
  const headingId = useId();
  const baseId = useId();
  const [activeFormat, setActiveFormat] = useState<MitigationFormat>('ufw');
  const [copied, setCopied] = useState(false);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const output = useMemo(
    () => generateMitigations(ipSummaries, activeFormat, bantimeSec),
    [ipSummaries, activeFormat, bantimeSec]
  );

  const activeTabMeta = FORMAT_TABS.find((t) => t.id === activeFormat) ?? FORMAT_TABS[0];
  const recommendedCount = ipSummaries.filter(
    (s) => !s.allowlisted && s.recommendedBan
  ).length;

  const handleTabKeyDown = (idx: number, e: KeyboardEvent<HTMLButtonElement>) => {
    let nextIdx = idx;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % FORMAT_TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + FORMAT_TABS.length) % FORMAT_TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = FORMAT_TABS.length - 1;
    else return;

    e.preventDefault();
    const nextTab = FORMAT_TABS[nextIdx];
    setActiveFormat(nextTab.id);
    const btn = tabRefs.current[nextIdx];
    btn?.focus();
    btn?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(output);
      setCopied(true);
      onStatusAnnounce(`Copied ${activeTabMeta.label} mitigation rules to clipboard.`);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      onStatusAnnounce('Clipboard unavailable; select and copy the code block manually.');
    }
  };

  const handleDownload = () => {
    const blob = new Blob([output], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `logsentinel-blocklist.${activeTabMeta.ext}`;
    a.click();
    URL.revokeObjectURL(url);
    onStatusAnnounce(`Downloaded logsentinel-blocklist.${activeTabMeta.ext}`);
  };

  return (
    <section
      className="panel isolated-section"
      data-tour="mitigation"
      aria-labelledby={headingId}
    >
      <div className="panel-header">
        <div>
          <div className="kpi-label-row" style={{ gap: '0.4rem' }}>
            <h2 id={headingId}>4. Actionable Mitigation Generator</h2>
            <Toggletip label="About generated firewall rules">
              Every IP is validated against strict IPv4/IPv6 syntax before rules are generated, and allowlisted IPs are automatically excluded so trusted hosts are never blocked.
            </Toggletip>
          </div>
          <p className="panel-subtitle">
            Strict IP-validated defensive rules excluding allowlisted hosts. Ready to copy or export.
          </p>
        </div>

        <div className="no-print" style={{ display: 'flex', gap: '0.5rem' }}>
          <button type="button" className="btn btn-sm" onClick={handleCopy}>
            <CopyIcon />
            <span>{copied ? 'Copied!' : 'Copy Rules'}</span>
          </button>
          <button type="button" className="btn btn-sm btn-primary" onClick={handleDownload}>
            <DownloadIcon />
            <span>Download .{activeTabMeta.ext}</span>
          </button>
        </div>
      </div>

      <div className="tablist" role="tablist" aria-label="Mitigation export formats">
        {FORMAT_TABS.map((tab, idx) => {
          const isSelected = tab.id === activeFormat;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              id={`${baseId}-tab-${tab.id}`}
              type="button"
              role="tab"
              className="tab-btn"
              aria-selected={isSelected}
              tabIndex={isSelected ? 0 : -1}
              onClick={() => setActiveFormat(tab.id)}
              onKeyDown={(e) => handleTabKeyDown(idx, e)}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {recommendedCount === 0 ? (
        <div className="clean-state-box">
          <strong>No firewall block rules needed right now</strong>
          <p style={{ margin: '0.2rem 0 0', fontSize: '0.84rem', color: 'var(--ink-secondary)' }}>
            No external IP exceeded your Auto-Ban Risk Score threshold. Lower Auto-Ban Score in
            Parameters if you want stricter blocking.
          </p>
        </div>
      ) : (
        <>
          <div className="safety-callout">
            <div>
              <strong>Before You Run:</strong> {activeTabMeta.explain} Make sure your own SSH/admin IP is
              in the Allowlist so you don&apos;t lock yourself out.
            </div>
            <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--ink-secondary)' }}>
              {activeTabMeta.undoHint}
            </div>
          </div>

          <div
            role="tabpanel"
            aria-labelledby={`${baseId}-tab-${activeFormat}`}
            tabIndex={0}
          >
            <pre className="code-block">{output}</pre>
          </div>
        </>
      )}
    </section>
  );
}
