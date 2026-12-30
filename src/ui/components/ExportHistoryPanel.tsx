import { useId, useMemo, useState } from 'react';
import { generateWebhookAlertPayload } from '../../engine/reportExport.ts';
import type { AnalysisReport } from '../../engine/types.ts';
import type { HistoryEntry } from '../../storage/historyDb.ts';
import { CopyIcon, DownloadIcon } from './Icons.tsx';

interface ExportHistoryPanelProps {
  report: AnalysisReport;
  sourceLabel: string;
  history: HistoryEntry[];
  onSaveHistory: () => void;
  onDeleteHistory: (id: string) => void;
  onClearHistory: () => void;
  onDownloadMarkdown: () => void;
  onDownloadSarif: () => void;
  onDownloadStix?: () => void;
  onDownloadRedacted: () => void;
  onDownloadJson: () => void;
  onPrintPdf: () => void;
  onStatusAnnounce: (msg: string) => void;
}

export function ExportHistoryPanel({
  report,
  sourceLabel,
  history,
  onSaveHistory,
  onDeleteHistory,
  onClearHistory,
  onDownloadMarkdown,
  onDownloadSarif,
  onDownloadStix,
  onDownloadRedacted,
  onDownloadJson,
  onPrintPdf,
  onStatusAnnounce,
}: ExportHistoryPanelProps) {
  const historyHeadingId = useId();
  const exportHeadingId = useId();
  const [showWebhook, setShowWebhook] = useState(false);
  const [compareIds, setCompareIds] = useState<string[]>([]);

  const toggleCompare = (id: string) => {
    setCompareIds((prev) => {
      if (prev.includes(id)) return prev.filter((item) => item !== id);
      if (prev.length >= 2) return [prev[1], id];
      return [...prev, id];
    });
  };

  const diffPair = useMemo(() => {
    const selected = compareIds
      .map((id) => history.find((h) => h.id === id))
      .filter((x): x is HistoryEntry => Boolean(x));
    if (selected.length !== 2) return null;
    // Older run -> Newer run chronologically
    const [a, b] = selected[0].savedAtIso <= selected[1].savedAtIso ? [selected[0], selected[1]] : [selected[1], selected[0]];
    const resolvedIps = a.topIps.filter((ip) => !b.topIps.includes(ip));
    const newIps = b.topIps.filter((ip) => !a.topIps.includes(ip));
    return {
      older: a,
      newer: b,
      threatDelta: b.totalThreats - a.totalThreats,
      urgentDelta: b.urgentCount - a.urgentCount,
      banDelta: b.recommendedBans - a.recommendedBans,
      resolvedIps,
      newIps,
    };
  }, [compareIds, history]);

  const webhookPayload = useMemo(
    () => generateWebhookAlertPayload(report, sourceLabel),
    [report, sourceLabel]
  );

  const handleCopyWebhook = async () => {
    try {
      await navigator.clipboard.writeText(webhookPayload);
      onStatusAnnounce('Copied Slack/Discord webhook JSON payload.');
    } catch {
      onStatusAnnounce('Clipboard unavailable; copy the webhook JSON manually.');
    }
  };

  return (
    <div className="analytics-grid respond-export-grid">
      {/* Local IndexedDB Incident History */}
      <section className="panel isolated-section" aria-labelledby={historyHeadingId}>
        <div className="panel-header">
          <div>
            <h2 id={historyHeadingId}>Saved Scans</h2>
            <p className="panel-subtitle">Compare runs locally in your browser.</p>
          </div>
          <div className="header-actions no-print">
            <button type="button" className="btn btn-sm btn-primary" onClick={onSaveHistory}>
              Save Run
            </button>
            {history.length > 0 && (
              <button type="button" className="btn btn-sm btn-ghost" onClick={onClearHistory}>
                Clear
              </button>
            )}
          </div>
        </div>

        {history.length === 0 ? (
          <p className="panel-subtitle">
            Click <strong>Save Run</strong> to store a baseline.
          </p>
        ) : (
          <div className="table-wrapper" style={{ maxBlockSize: '300px' }}>
            <table className="history-table">
              <caption className="visually-hidden">Saved analysis history</caption>
              <thead>
                <tr>
                  <th scope="col">Compare</th>
                  <th scope="col">Saved</th>
                  <th scope="col">Source</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Threats</th>
                  <th scope="col">Bans</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => {
                  const checked = compareIds.includes(item.id);
                  return (
                  <tr key={item.id}>
                    <td>
                      <input
                        type="checkbox"
                        checked={checked}
                        aria-label={`Select ${item.sourceLabel} saved run for comparison`}
                        onChange={() => toggleCompare(item.id)}
                      />
                    </td>
                    <th scope="row" className="tabular" style={{ fontSize: '0.75rem' }}>
                      {new Date(item.savedAtIso).toLocaleString()}
                    </th>
                    <td>{item.sourceLabel}</td>
                    <td>
                      <span className={`verdict-pill verdict-${item.verdict}`} style={{ fontSize: '0.72rem' }}>
                        {item.verdict.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="tabular">{item.totalThreats}</td>
                    <td className="tabular">{item.recommendedBans}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() => onDeleteHistory(item.id)}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {history.length >= 2 && (
          <p className="panel-subtitle" style={{ marginBlockStart: '0.6rem' }}>
            Tip: Check any 2 saved runs above to diff before vs. after remediation.
          </p>
        )}

        {diffPair && (
          <div className="history-diff-card" role="region" aria-label="Comparison between two saved runs">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
              <strong style={{ fontSize: '0.84rem' }}>
                Run Comparison: {diffPair.older.sourceLabel} &rarr; {diffPair.newer.sourceLabel}
              </strong>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => setCompareIds([])}
              >
                Clear Compare
              </button>
            </div>
            <div className="snapshot-delta-bar" style={{ marginBlockEnd: 0 }}>
              <span className="tabular">
                Threats: {diffPair.older.totalThreats} &rarr; {diffPair.newer.totalThreats} (
                {diffPair.threatDelta >= 0 ? `+${diffPair.threatDelta}` : diffPair.threatDelta})
              </span>
              <span className="tabular">
                Urgent: {diffPair.older.urgentCount} &rarr; {diffPair.newer.urgentCount} (
                {diffPair.urgentDelta >= 0 ? `+${diffPair.urgentDelta}` : diffPair.urgentDelta})
              </span>
              <span className="tabular">
                Bans: {diffPair.older.recommendedBans} &rarr; {diffPair.newer.recommendedBans} (
                {diffPair.banDelta >= 0 ? `+${diffPair.banDelta}` : diffPair.banDelta})
              </span>
            </div>
            {(diffPair.resolvedIps.length > 0 || diffPair.newIps.length > 0) && (
              <div style={{ fontSize: '0.78rem', color: 'var(--ink-secondary)' }}>
                {diffPair.resolvedIps.length > 0 && (
                  <span>Resolved IPs: <span className="mono">{diffPair.resolvedIps.join(', ')}</span> &middot; </span>
                )}
                {diffPair.newIps.length > 0 && (
                  <span>New Top IPs: <span className="mono">{diffPair.newIps.join(', ')}</span></span>
                )}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Standards Exports, Privacy Redaction & Webhook Alert Preview */}
      <section className="panel isolated-section" aria-labelledby={exportHeadingId}>
        <div className="panel-header">
          <div>
            <h2 id={exportHeadingId}>Export Reports</h2>
            <p className="panel-subtitle">Shareable summaries and privacy-safe logs.</p>
          </div>
        </div>

        <div className="export-grid">
          {onDownloadStix && (
            <button type="button" className="btn" onClick={onDownloadStix}>
              <DownloadIcon />
              <span>STIX 2.1 IOCs (.stix.json)</span>
            </button>
          )}
          <button type="button" className="btn" onClick={onDownloadMarkdown}>
            <DownloadIcon />
            <span>Markdown Brief (.md)</span>
          </button>
          <button type="button" className="btn" onClick={onPrintPdf}>
            <span>Print / Save PDF</span>
          </button>
          <button type="button" className="btn" onClick={onDownloadSarif}>
            <DownloadIcon />
            <span>SARIF v2.1 (.sarif)</span>
          </button>
          <button type="button" className="btn" onClick={onDownloadRedacted}>
            <DownloadIcon />
            <span>Redacted Safe Log</span>
          </button>
          <button type="button" className="btn" onClick={onDownloadJson}>
            <DownloadIcon />
            <span>Full JSON Report</span>
          </button>
          <button
            type="button"
            className="btn"
            aria-expanded={showWebhook}
            onClick={() => setShowWebhook((v) => !v)}
          >
            <span>{showWebhook ? 'Hide Webhook Alert' : 'Webhook Alert JSON'}</span>
          </button>
        </div>

        {showWebhook && (
          <div style={{ marginBlockStart: '0.85rem', display: 'grid', gap: '0.45rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong style={{ fontSize: '0.8rem' }}>Slack / Discord Webhook Payload</strong>
              <button type="button" className="btn btn-sm" onClick={() => void handleCopyWebhook()}>
                <CopyIcon />
                <span>Copy JSON</span>
              </button>
            </div>
            <pre className="code-block" style={{ maxBlockSize: '210px' }}>
              {webhookPayload}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}
