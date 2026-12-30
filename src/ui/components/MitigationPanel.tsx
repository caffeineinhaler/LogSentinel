import { useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { generateMitigations } from '../../engine/mitigate.ts';
import type { IpSummary, MitigationFormat } from '../../engine/types.ts';
import { CopyIcon, DownloadIcon } from './Icons.tsx';

interface MitigationPanelProps {
  ipSummaries: IpSummary[];
  bantimeSec: number;
  onStatusAnnounce: (msg: string) => void;
}

const FORMAT_TABS: Array<{ id: MitigationFormat; label: string; ext: string }> = [
  { id: 'ufw', label: 'UFW Firewall', ext: 'sh' },
  { id: 'fail2ban', label: 'Fail2Ban', ext: 'local' },
  { id: 'nginx', label: 'Nginx Deny', ext: 'conf' },
  { id: 'iptables', label: 'iptables', ext: 'sh' },
  { id: 'json', label: 'Blocklist JSON', ext: 'json' },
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
    <section className="panel isolated-section" aria-labelledby={headingId}>
      <div className="panel-header">
        <div>
          <h2 id={headingId}>Actionable Mitigation Generator</h2>
          <p className="panel-subtitle">
            Strict IP-validated defensive rules excluding allowlisted hosts. Ready to copy or export.
          </p>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem' }}>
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

      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-${activeFormat}`}
        tabIndex={0}
      >
        <pre className="code-block">{output}</pre>
      </div>
    </section>
  );
}
