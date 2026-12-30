import { useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { checkSelfLockout, generateMitigations } from '../../engine/mitigate.ts';
import type { IpSummary, MitigationFormat } from '../../engine/types.ts';
import { CopyIcon, DownloadIcon } from './Icons.tsx';
import { Toggletip } from './Toggletip.tsx';

interface MitigationPanelProps {
  ipSummaries: IpSummary[];
  allowlistIps: string[];
  bantimeSec: number;
  onAllowlistIp: (ip: string) => void;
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
    id: 'cloudflare',
    label: 'Cloudflare WAF',
    ext: 'txt',
    explain: 'Cloudflare Custom WAF rule expression blocking malicious IPs at the CDN edge before traffic reaches your origin server.',
    undoHint: 'Undo: disable or remove the Custom WAF rule in Cloudflare Security -> WAF.',
  },
  {
    id: 'nginx',
    label: 'Nginx Deny',
    ext: 'conf',
    explain: 'Drop-in Nginx config file that immediately returns 403 Forbidden for flagged attacker IPs at the web proxy.',
    undoHint: 'Undo: remove the "deny <IP>;" line and run "sudo nginx -s reload"',
  },
  {
    id: 'htaccess',
    label: 'Apache .htaccess',
    ext: 'htaccess',
    explain: 'Apache 2.4 <RequireAll> directives blocking offending IPs directly in your site directory.',
    undoHint: 'Undo: remove the corresponding "Require not ip <IP>" line.',
  },
  {
    id: 'remediate_sh',
    label: 'Safe Fix Script (.sh)',
    ext: 'remediate.sh',
    explain: 'Executable Bash script with --dry-run mode and [y/N] interactive confirmation prompt before blocking.',
    undoHint: 'Download and run the companion Rollback Script (.sh) tab to revert all rules cleanly.',
  },
  {
    id: 'rollback_sh',
    label: 'Rollback (.sh)',
    ext: 'rollback.sh',
    explain: 'One-command Bash script that safely removes all LogSentinel UFW deny rules if anything is blocked by mistake.',
    undoHint: 'Safe to run repeatedly — skips IPs that are not currently blocked.',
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
    explain: 'Structured JSON export ready for edge WAF APIs, SIEM webhooks, or automation scripts.',
    undoHint: 'Review IPs in the JSON blocklist before importing into automated pipelines.',
  },
];

export function MitigationPanel({
  ipSummaries,
  allowlistIps,
  bantimeSec,
  onAllowlistIp,
  onStatusAnnounce,
}: MitigationPanelProps) {
  const headingId = useId();
  const baseId = useId();
  const selfCheckId = useId();
  const [activeFormat, setActiveFormat] = useState<MitigationFormat>('ufw');
  const [selfIp, setSelfIp] = useState('');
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

  const selfCheck = useMemo(
    () => (selfIp.trim() ? checkSelfLockout(ipSummaries, selfIp, allowlistIps) : null),
    [ipSummaries, selfIp, allowlistIps]
  );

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
            <h2 id={headingId}>Firewall &amp; WAF Mitigation Studio</h2>
            <Toggletip label="About generated firewall rules">
              Every IP is validated against strict IPv4/IPv6 syntax before rules are generated, and allowlisted IPs are automatically excluded so trusted hosts are never blocked.
            </Toggletip>
          </div>
          <p className="panel-subtitle">
            Strict IP-validated blocklists across UFW, Fail2Ban, Cloudflare WAF, Nginx, Apache, and iptables.
          </p>
        </div>

        {recommendedCount > 0 && (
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
        )}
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
          {/* Self-Lockout IP Safety Checker */}
          <div className="self-check-bar no-print">
            <label htmlFor={selfCheckId} style={{ fontSize: '0.8rem', fontWeight: 600 }}>
              Is my own IP safe?
            </label>
            <input
              id={selfCheckId}
              type="text"
              className="filter-input mono"
              style={{ flex: '1 1 200px', minBlockSize: '32px' }}
              placeholder="Enter your SSH/admin IP (e.g. 203.0.113.15) to verify…"
              value={selfIp}
              onChange={(e) => setSelfIp(e.target.value)}
            />
            {selfCheck && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                <span
                  className={
                    selfCheck.status === 'would_block'
                      ? 'sev-pill sev-critical'
                      : selfCheck.valid
                        ? 'allowlist-tag'
                        : 'scope-tag'
                  }
                >
                  {selfCheck.message}
                </span>
                {selfCheck.status === 'would_block' && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onAllowlistIp(selfIp.trim())}
                  >
                    Allowlist My IP
                  </button>
                )}
              </div>
            )}
          </div>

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
