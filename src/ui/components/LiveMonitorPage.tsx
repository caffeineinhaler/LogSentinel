import { useId, useMemo, useState } from 'react';
import type { IpSummary } from '../../engine/types.ts';
import type {
  HostTelemetrySnapshot,
  LiveFeedEntry,
  LiveRateStats,
} from '../../worker/liveClient.ts';

interface LiveMonitorPageProps {
  agentConnected: boolean;
  agentUrlLabel: string;
  customStreamStatus: string | null;
  streamPaused: boolean;
  watchingFileName: string | null;
  rateStats: LiveRateStats;
  recentEntries: LiveFeedEntry[];
  telemetry: HostTelemetrySnapshot | null;
  ipSummaries: IpSummary[];
  onConnectAgent: (customOrigin?: string) => Promise<void>;
  onDisconnectStreams: () => void;
  onTogglePause: () => void;
  onClearStream: () => Promise<void>;
  onStartLiveFileWatch: () => void;
  onConnectCustomStream: (url: string, kind: 'sse' | 'ws') => void;
  onIngestLiveLines: (source: string, rawText: string) => Promise<void>;
  onInspectIp: (ip: string) => void;
}

export function LiveMonitorPage({
  agentConnected,
  agentUrlLabel,
  customStreamStatus,
  streamPaused,
  watchingFileName,
  rateStats,
  recentEntries,
  telemetry,
  ipSummaries,
  onConnectAgent,
  onDisconnectStreams,
  onTogglePause,
  onClearStream,
  onStartLiveFileWatch,
  onConnectCustomStream,
  onIngestLiveLines,
  onInspectIp,
}: LiveMonitorPageProps) {
  const headingId = useId();
  const streamInputId = useId();
  const injectInputId = useId();

  const [agentOriginInput, setAgentOriginInput] = useState('http://127.0.0.1:4174');
  const [remoteStreamUrl, setRemoteStreamUrl] = useState('');
  const [remoteKind, setRemoteKind] = useState<'sse' | 'ws'>('sse');
  const [injectText, setInjectText] = useState('');
  const [feedFilter, setFeedFilter] = useState('');
  const [threatsOnly, setThreatsOnly] = useState(false);
  const [socketFilter, setSocketFilter] = useState<'all' | 'established' | 'listen' | 'external'>('all');
  const [busyAction, setBusyAction] = useState(false);

  const flaggedIpSet = useMemo(() => {
    const map = new Map<string, IpSummary>();
    for (const s of ipSummaries) {
      if (!s.allowlisted && s.threatCount > 0) map.set(s.ip, s);
    }
    return map;
  }, [ipSummaries]);

  const filteredEntries = useMemo(() => {
    const q = feedFilter.trim().toLowerCase();
    return recentEntries.filter((entry) => {
      if (threatsOnly && !entry.matchedRuleName) return false;
      if (!q) return true;
      return (
        entry.line.toLowerCase().includes(q) ||
        entry.source.toLowerCase().includes(q) ||
        (entry.matchedRuleName?.toLowerCase().includes(q) ?? false) ||
        (entry.sourceIp?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [recentEntries, feedFilter, threatsOnly]);

  const filteredSockets = useMemo(() => {
    const sockets = telemetry?.sockets ?? [];
    if (socketFilter === 'established') return sockets.filter((s) => s.state === 'ESTABLISHED');
    if (socketFilter === 'listen') return sockets.filter((s) => s.state === 'LISTEN');
    if (socketFilter === 'external') return sockets.filter((s) => s.isExternalPeer);
    return sockets;
  }, [telemetry?.sockets, socketFilter]);

  const maxBucketEvents = useMemo(
    () => Math.max(1, ...rateStats.buckets60s.map((b) => b.events)),
    [rateStats.buckets60s]
  );

  const handleManualIngest = async () => {
    if (!injectText.trim()) return;
    setBusyAction(true);
    try {
      await onIngestLiveLines('manual-sensor.log', injectText);
      setInjectText('');
    } finally {
      setBusyAction(false);
    }
  };

  return (
    <div className="app-main apple-flow">
      <section className="panel" aria-labelledby={headingId}>
        <div className="panel-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <h2 id={headingId}>Real-Time Telemetry &amp; System Monitor</h2>
              {agentConnected ? (
                <span className="allowlist-tag">Live Agent Connected</span>
              ) : customStreamStatus ? (
                <span className="scope-tag">{customStreamStatus}</span>
              ) : watchingFileName ? (
                <span className="allowlist-tag">Watching {watchingFileName}</span>
              ) : (
                <span className="scope-tag">Standby</span>
              )}
            </div>
            <p className="panel-subtitle">
              {agentConnected
                ? `Streaming genuine events & kernel telemetry from ${agentUrlLabel}.`
                : 'Connect a local LogSentinel collector, tail a file, or subscribe to an SSE/WebSocket feed.'}
            </p>
          </div>

          <div className="btn-row no-print">
            <button type="button" className="btn btn-sm" onClick={onTogglePause}>
              {streamPaused ? 'Resume Stream' : 'Pause Stream'}
            </button>
            <button type="button" className="btn btn-sm" onClick={onStartLiveFileWatch}>
              Watch Local File
            </button>
            {(agentConnected || customStreamStatus || recentEntries.length > 0) && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => void onClearStream()}
              >
                Clear Buffer
              </button>
            )}
          </div>
        </div>

        {/* Authentic Ingest Rate Strip (computed strictly from actual arrival timestamps) */}
        <div className="kpi-grid apple-stats-strip" style={{ marginBlockEnd: '1rem' }}>
          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Live Event Rate</span>
            <span className="kpi-value tabular">{rateStats.epsCurrent.toFixed(1)} eps</span>
            <span className="kpi-meta tabular">
              10s avg: {rateStats.eps10s.toFixed(1)} &middot; Peak: {rateStats.epsPeak.toFixed(1)}
            </span>
          </article>

          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Streamed Lines</span>
            <span className="kpi-value tabular">
              {rateStats.totalReceivedLines.toLocaleString()}
            </span>
            <span className="kpi-meta tabular">
              Buffered feed: {recentEntries.length} events
            </span>
          </article>

          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Host CPU &amp; RAM</span>
            <span className="kpi-value tabular">
              {telemetry ? `${telemetry.loadAvg[0].toFixed(2)} load` : '—'}
            </span>
            <span className="kpi-meta tabular">
              {telemetry
                ? `RAM ${telemetry.memUsedMb}/${telemetry.memTotalMb} MB (${telemetry.memUsedPct}%)`
                : 'Requires local agent'}
            </span>
          </article>

          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Kernel Sockets</span>
            <span className="kpi-value tabular">
              {telemetry ? telemetry.sockets.length : '—'}
            </span>
            <span className="kpi-meta tabular">
              {telemetry
                ? `${telemetry.listeningCount} listen · ${telemetry.externalPeerCount} external`
                : '/proc/net unavailable'}
            </span>
          </article>
        </div>

        {/* Rolling 60s Live Arrival Bar Graph */}
        <div className="live-velocity-wrap" role="img" aria-label="60-second real-time event arrival velocity">
          <div className="live-velocity-head">
            <span>Last 60 Seconds Arrival Rate (2s buckets)</span>
            <span className="tabular">
              Max bucket: {maxBucketEvents} events
            </span>
          </div>
          <div className="live-velocity-bars">
            {rateStats.buckets60s.map((b, i) => {
              const pct = Math.round((b.events / maxBucketEvents) * 100);
              const isThreat = b.threats > 0;
              return (
                <div
                  key={i}
                  className="live-vbar-slot"
                  title={`${b.label}: ${b.events} events (${b.threats} threats)`}
                >
                  <div
                    className={`live-vbar ${isThreat ? 'is-threat' : ''}`}
                    style={{ blockSize: `${Math.max(4, pct)}%` }}
                  />
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Connection & Real-Time Stream Endpoints */}
      <div className="analytics-grid">
        <section className="panel" aria-label="Collector & external stream connections">
          <div className="panel-header">
            <div>
              <h2>Live Collectors &amp; Endpoints</h2>
              <p className="panel-subtitle">
                Connect standalone agent (`npm run agent`) or remote SSE / WebSocket stream.
              </p>
            </div>
            {agentConnected && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={onDisconnectStreams}
              >
                Disconnect
              </button>
            )}
          </div>

          <div style={{ display: 'grid', gap: '0.8rem' }}>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              <label htmlFor={streamInputId} className="visually-hidden">
                Local collector agent URL
              </label>
              <input
                id={streamInputId}
                type="url"
                className="text-input mono"
                style={{ flex: '1 1 200px' }}
                value={agentOriginInput}
                onChange={(e) => setAgentOriginInput(e.target.value)}
                placeholder="http://127.0.0.1:4174"
              />
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void onConnectAgent(agentOriginInput)}
              >
                Connect Agent
              </button>
            </div>

            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              <select
                className="select-input"
                aria-label="Stream protocol"
                value={remoteKind}
                onChange={(e) => setRemoteKind(e.target.value as 'sse' | 'ws')}
              >
                <option value="sse">SSE (EventSource)</option>
                <option value="ws">WebSocket (ws/wss)</option>
              </select>
              <input
                type="url"
                className="text-input mono"
                style={{ flex: '1 1 180px' }}
                value={remoteStreamUrl}
                onChange={(e) => setRemoteStreamUrl(e.target.value)}
                placeholder={remoteKind === 'sse' ? 'https://host/events' : 'wss://host/logs'}
                aria-label="Custom SSE or WebSocket stream URL"
              />
              <button
                type="button"
                className="btn btn-sm"
                disabled={!remoteStreamUrl.trim()}
                onClick={() => onConnectCustomStream(remoteStreamUrl.trim(), remoteKind)}
              >
                Subscribe
              </button>
            </div>

            <div className="info-callout">
              <strong>Live HTTP Log Shipper:</strong> Stream external apps via{' '}
              <code className="mono">
                curl -X POST {agentUrlLabel || 'http://127.0.0.1:4174'}/api/ingest -H &quot;Content-Type: text/plain&quot; --data-binary @/var/log/nginx/access.log
              </code>
            </div>

            <div style={{ display: 'grid', gap: '0.45rem' }}>
              <label htmlFor={injectInputId} style={{ fontSize: '0.78rem', fontWeight: 600 }}>
                Stream Live Line(s) to Engine
              </label>
              <textarea
                id={injectInputId}
                className="text-input mono"
                rows={2}
                value={injectText}
                onChange={(e) => setInjectText(e.target.value)}
                placeholder="Paste real Nginx/SSH/UFW log line(s) and click Push to test real-time correlation..."
              />
              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busyAction || !injectText.trim()}
                  onClick={() => void handleManualIngest()}
                >
                  {busyAction ? 'Streaming…' : 'Push Live Event(s)'}
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* Honest Host Source Probes */}
        <section className="panel" aria-label="Host telemetry source audit">
          <div className="panel-header">
            <div>
              <h2>Host Source Health Audit</h2>
              <p className="panel-subtitle">
                {telemetry
                  ? `${telemetry.hostname} · Linux ${telemetry.kernelRelease} (${telemetry.arch})`
                  : 'Connect host agent to inspect live journald & kernel sources.'}
              </p>
            </div>
          </div>

          {!telemetry ? (
            <p className="panel-subtitle">
              Run locally with <code className="mono">npm run dev</code>,{' '}
              <code className="mono">npm run preview</code>, or{' '}
              <code className="mono">npm run agent</code> for native Linux telemetry.
            </p>
          ) : (
            <div style={{ display: 'grid', gap: '0.55rem' }}>
              {telemetry.sourceProbes.map((probe) => (
                <div key={probe.id} className="probe-row">
                  <div>
                    <strong style={{ fontSize: '0.82rem' }}>{probe.label}</strong>
                    <div className="panel-subtitle">{probe.detail}</div>
                  </div>
                  <span
                    className={
                      probe.status === 'streaming'
                        ? 'allowlist-tag'
                        : probe.status === 'available'
                          ? 'sev-pill sev-low'
                          : probe.status === 'permission_denied'
                            ? 'sev-pill sev-high'
                            : 'scope-tag'
                    }
                  >
                    {probe.status.replace('_', ' ')}
                  </span>
                </div>
              ))}
              {telemetry.activeUsers.length > 0 && (
                <div className="info-callout">
                  <strong>Logged-in Sessions (`who`):</strong> {telemetry.activeUsers.join(' · ')}
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Real-Time Incoming Event Tail */}
      <section className="panel" aria-label="Live parsed event feed">
        <div className="panel-header">
          <div>
            <h2>Live Event Stream</h2>
            <p className="panel-subtitle">
              Showing {filteredEntries.length} most recent real arrivals.
            </p>
          </div>
          <div className="btn-row">
            <input
              type="search"
              className="text-input"
              style={{ inlineSize: '210px' }}
              value={feedFilter}
              onChange={(e) => setFeedFilter(e.target.value)}
              placeholder="Filter live feed…"
              aria-label="Filter live events"
            />
            <label className="checkbox-pill">
              <input
                type="checkbox"
                checked={threatsOnly}
                onChange={(e) => setThreatsOnly(e.target.checked)}
              />
              <span>Threats only</span>
            </label>
          </div>
        </div>

        {filteredEntries.length === 0 ? (
          <p className="panel-subtitle">
            {recentEntries.length === 0
              ? 'No events in live stream buffer yet. Events appear automatically as systemd-journald, watched files, or HTTP ingest lines arrive.'
              : 'No live entries match your current filter.'}
          </p>
        ) : (
          <div className="table-wrapper" style={{ maxBlockSize: '360px' }}>
            <table className="history-table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Source</th>
                  <th scope="col">Status</th>
                  <th scope="col">Raw / Decoded Event</th>
                </tr>
              </thead>
              <tbody>
                {filteredEntries.slice(0, 80).map((entry) => (
                  <tr key={entry.id}>
                    <td className="tabular" style={{ whiteSpace: 'nowrap' }}>
                      {entry.receivedAtIso.slice(11, 19)}
                    </td>
                    <td>
                      <span className="scope-tag mono">{entry.source}</span>
                    </td>
                    <td>
                      {entry.matchedRuleName ? (
                        <span className={`sev-pill sev-${entry.matchedSeverity ?? 'medium'}`}>
                          {entry.matchedRuleName}
                        </span>
                      ) : (
                        <span className="scope-tag">Observed</span>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: '0.75rem', overflowWrap: 'anywhere' }}>
                      {entry.line}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Real Kernel Socket Table & Top Processes */}
      {telemetry && (
        <div className="analytics-grid">
          <section className="panel" aria-label="Linux kernel socket table">
            <div className="panel-header">
              <div>
                <h2>Kernel Sockets (`/proc/net`)</h2>
                <p className="panel-subtitle">
                  Live kernel TCP/UDP socket states cross-referenced against threat findings.
                </p>
              </div>
              <select
                className="select-input"
                aria-label="Filter socket state"
                value={socketFilter}
                onChange={(e) =>
                  setSocketFilter(
                    e.target.value as 'all' | 'established' | 'listen' | 'external'
                  )
                }
              >
                <option value="all">All ({telemetry.sockets.length})</option>
                <option value="established">Established ({telemetry.establishedCount})</option>
                <option value="listen">Listening ({telemetry.listeningCount})</option>
                <option value="external">External Peers ({telemetry.externalPeerCount})</option>
              </select>
            </div>

            <div className="table-wrapper" style={{ maxBlockSize: '340px' }}>
              <table className="history-table">
                <thead>
                  <tr>
                    <th scope="col">Proto</th>
                    <th scope="col">Local Address</th>
                    <th scope="col">Remote Peer</th>
                    <th scope="col">State</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredSockets.slice(0, 60).map((s, idx) => {
                    const matchedPeer = s.isExternalPeer ? flaggedIpSet.get(s.remoteIp) : undefined;
                    return (
                      <tr key={`${s.proto}-${s.inode}-${idx}`}>
                        <td className="mono">{s.proto.toUpperCase()}</td>
                        <td className="mono tabular">
                          {s.localIp}:{s.localPort}
                        </td>
                        <td className="mono tabular">
                          {s.isExternalPeer ? (
                            <button
                              type="button"
                              className="ip-address-btn"
                              onClick={() => onInspectIp(s.remoteIp)}
                            >
                              {s.remoteIp}:{s.remotePort}
                            </button>
                          ) : (
                            `${s.remoteIp}:${s.remotePort}`
                          )}
                          {matchedPeer && (
                            <span className="sev-pill sev-critical" style={{ marginInlineStart: '0.4rem' }}>
                              Flagged Peer
                            </span>
                          )}
                        </td>
                        <td>
                          <span className="scope-tag">{s.state}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel" aria-label="Running host processes">
            <div className="panel-header">
              <div>
                <h2>Active Host Processes (`ps`)</h2>
                <p className="panel-subtitle">Top CPU processes sampled directly from host kernel.</p>
              </div>
            </div>

            <div className="table-wrapper" style={{ maxBlockSize: '340px' }}>
              <table className="history-table">
                <thead>
                  <tr>
                    <th scope="col">PID</th>
                    <th scope="col">User</th>
                    <th scope="col">CPU%</th>
                    <th scope="col">Mem%</th>
                    <th scope="col">Command</th>
                  </tr>
                </thead>
                <tbody>
                  {telemetry.topProcesses.map((proc) => (
                    <tr key={proc.pid}>
                      <td className="mono tabular">{proc.pid}</td>
                      <td className="mono">{proc.user}</td>
                      <td className="tabular">{proc.cpuPct.toFixed(1)}%</td>
                      <td className="tabular">{proc.memPct.toFixed(1)}%</td>
                      <td className="mono">{proc.command}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
