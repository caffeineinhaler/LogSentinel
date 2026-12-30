import { useId, useMemo, useState } from 'react';
import { buildIpDossier } from '../../engine/analyzer.ts';
import { extractIndicators } from '../../engine/forensics.ts';
import {
  fetchLiveIpIntelligence,
  getCachedLiveIntel,
  type LiveIpIntelRecord,
} from '../../engine/liveIntel.ts';
import type { AnalysisReport, LogSourceInput } from '../../engine/types.ts';

interface IntelPageProps {
  report: AnalysisReport;
  sources?: LogSourceInput[];
  agentBaseUrl: string | null;
  onToggleAllowlist: (ip: string) => void;
  onJumpToIpThreats: (ip: string) => void;
  onDownloadStix: () => void;
  onStatusAnnounce: (msg: string) => void;
}

export function IntelPage({
  report,
  sources,
  agentBaseUrl,
  onToggleAllowlist,
  onJumpToIpThreats,
  onDownloadStix,
  onStatusAnnounce,
}: IntelPageProps) {
  const headingId = useId();
  const [selectedIp, setSelectedIp] = useState<string>(
    report.ipSummaries[0]?.ip ?? ''
  );
  const [intelMap, setIntelMap] = useState<Record<string, LiveIpIntelRecord>>({});
  const [enrichingIp, setEnrichingIp] = useState<string | null>(null);
  const [iocTab, setIocTab] = useState<'paths' | 'ua' | 'secrets'>('paths');

  const indicators = useMemo(() => extractIndicators(report, sources), [report, sources]);
  const activeIp = selectedIp || indicators.ips[0]?.ip || '';

  const activeSummary = useMemo(
    () => report.ipSummaries.find((s) => s.ip === activeIp) ?? null,
    [report.ipSummaries, activeIp]
  );

  const activeDossier = useMemo(
    () => (activeIp ? buildIpDossier(report.findings, activeIp) : []),
    [report.findings, activeIp]
  );

  const liveRecord = activeIp ? intelMap[activeIp] ?? getCachedLiveIntel(activeIp) : undefined;

  const handleEnrichIp = async (ip: string) => {
    setEnrichingIp(ip);
    try {
      const rec = await fetchLiveIpIntelligence(ip, agentBaseUrl);
      setIntelMap((prev) => ({ ...prev, [ip]: rec }));
      onStatusAnnounce(`Enriched live OSINT for ${ip}.`);
    } catch (err) {
      onStatusAnnounce(err instanceof Error ? err.message : 'OSINT lookup failed.');
    } finally {
      setEnrichingIp(null);
    }
  };

  const handleEnrichTopPublic = async () => {
    const targets = indicators.ips
      .filter((i) => i.ipScope === 'public')
      .slice(0, 4);
    if (targets.length === 0) {
      onStatusAnnounce('No public routable IPs available for OSINT lookup.');
      return;
    }
    for (const target of targets) {
      await handleEnrichIp(target.ip);
    }
  };

  return (
    <div className="app-main apple-flow">
      <section className="panel" aria-labelledby={headingId}>
        <div className="panel-header">
          <div>
            <h2 id={headingId}>IP, IOC &amp; Threat Intelligence</h2>
            <p className="panel-subtitle">
              Real extracted indicators plus opt-in Shodan InternetDB, RDAP ASN, and reverse DNS lookups.
            </p>
          </div>
          <div className="btn-row no-print">
            <button
              type="button"
              className="btn btn-sm"
              onClick={onDownloadStix}
              disabled={report.summary.totalThreats === 0}
            >
              Export STIX 2.1
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={enrichingIp !== null || indicators.ips.length === 0}
              onClick={() => void handleEnrichTopPublic()}
            >
              {enrichingIp ? `Querying ${enrichingIp}…` : 'Enrich Top Public IPs'}
            </button>
          </div>
        </div>

        <div className="kpi-grid apple-stats-strip">
          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Source IPs</span>
            <span className="kpi-value tabular">{indicators.ips.length}</span>
            <span className="kpi-meta tabular">
              {indicators.ips.filter((i) => i.recommendedBan).length} ban recommended
            </span>
          </article>
          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Attacked Endpoints</span>
            <span className="kpi-value tabular">{indicators.paths.length}</span>
            <span className="kpi-meta">Unique targeted paths</span>
          </article>
          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Scanner User-Agents</span>
            <span className="kpi-value tabular">
              {indicators.userAgents.filter((u) => u.flagged).length}
            </span>
            <span className="kpi-meta tabular">{indicators.userAgents.length} total observed</span>
          </article>
          <article className="kpi-card apple-stat-card">
            <span className="kpi-label">Leaked Secret Hints</span>
            <span className="kpi-value tabular">{indicators.secretHints.length}</span>
            <span className="kpi-meta">Redacted automatically</span>
          </article>
        </div>
      </section>

      {indicators.ips.length === 0 ? (
        <section className="panel">
          <p className="panel-subtitle">
            No source IPs extracted yet. Connect live telemetry or upload logs on Overview / Live to inspect threat entities.
          </p>
        </section>
      ) : (
        <div className="analytics-grid">
          <section className="panel" aria-label="Source IP directory">
            <div className="panel-header">
              <div>
                <h2>Actor Matrix</h2>
                <p className="panel-subtitle">Select an IP to inspect cross-service kill chain or query live OSINT.</p>
              </div>
            </div>

            <div className="table-wrapper" style={{ maxBlockSize: '420px' }}>
              <table className="history-table">
                <thead>
                  <tr>
                    <th scope="col">Source IP</th>
                    <th scope="col">Offline Scope</th>
                    <th scope="col">Score</th>
                    <th scope="col">Services</th>
                    <th scope="col">OSINT</th>
                  </tr>
                </thead>
                <tbody>
                  {indicators.ips.slice(0, 60).map((item) => {
                    const cached = intelMap[item.ip] ?? getCachedLiveIntel(item.ip);
                    const isSelected = activeIp === item.ip;
                    return (
                      <tr
                        key={item.ip}
                        style={isSelected ? { background: 'var(--accent-tint)' } : undefined}
                      >
                        <td>
                          <button
                            type="button"
                            className="ip-address-btn"
                            onClick={() => setSelectedIp(item.ip)}
                          >
                            {item.ip}
                          </button>
                        </td>
                        <td>
                          <span className="scope-tag">{item.ipIntel}</span>
                        </td>
                        <td className="tabular">
                          {item.allowlisted ? (
                            <span className="allowlist-tag">Trusted</span>
                          ) : (
                            <span className={`sev-pill sev-${item.maxSeverity}`}>
                              {item.riskScore}
                            </span>
                          )}
                        </td>
                        <td>{item.sourceFiles.length}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            disabled={enrichingIp === item.ip}
                            onClick={() => {
                              setSelectedIp(item.ip);
                              void handleEnrichIp(item.ip);
                            }}
                          >
                            {cached
                              ? cached.rdap.name ?? cached.shodan.ports.slice(0, 3).join(',') ?? 'Checked'
                              : enrichingIp === item.ip
                                ? '…'
                                : 'Lookup'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel" aria-label="Selected entity intelligence profile">
            <div className="panel-header">
              <div>
                <h2 className="mono">{activeIp || 'Select IP'}</h2>
                <p className="panel-subtitle">
                  {activeSummary
                    ? `${activeSummary.threatCount} threats · ${activeSummary.totalEvents} events · ${activeSummary.ipScope}`
                    : 'Entity details'}
                </p>
              </div>
              {activeSummary && (
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={enrichingIp === activeIp}
                    onClick={() => void handleEnrichIp(activeIp)}
                  >
                    {enrichingIp === activeIp ? 'Querying OSINT…' : 'Query Live OSINT'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onJumpToIpThreats(activeIp)}
                  >
                    View Threats
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() => onToggleAllowlist(activeIp)}
                  >
                    {activeSummary.allowlisted ? 'Unblock' : 'Trust IP'}
                  </button>
                </div>
              )}
            </div>

            {liveRecord ? (
              <div className="intel-card-grid" style={{ marginBlockEnd: '1rem' }}>
                <div className="intel-kv">
                  <strong>Provenance</strong>
                  <span>{liveRecord.provenance.replace('_', ' ')} ({liveRecord.fetchedAtIso.slice(11, 19)} UTC)</span>
                </div>
                <div className="intel-kv">
                  <strong>RDAP ASN / Network</strong>
                  <span>
                    {liveRecord.rdap.status === 'ok'
                      ? `${liveRecord.rdap.name ?? 'Network'} (${liveRecord.rdap.country ?? '??'}) · ${liveRecord.rdap.cidr ?? ''}`
                      : liveRecord.rdap.detail ?? 'Unavailable'}
                  </span>
                </div>
                <div className="intel-kv">
                  <strong>Reverse DNS (PTR)</strong>
                  <span className="mono">
                    {liveRecord.ptrHostnames.length > 0
                      ? liveRecord.ptrHostnames.join(', ')
                      : liveRecord.isPrivateOrReserved
                        ? 'Private scope'
                        : 'No PTR record'}
                  </span>
                </div>
                <div className="intel-kv">
                  <strong>Shodan InternetDB Ports &amp; CVEs</strong>
                  <span>
                    {liveRecord.shodan.status === 'ok' ? (
                      <>
                        Ports: {liveRecord.shodan.ports.join(', ') || 'none'}
                        {liveRecord.shodan.vulns.length > 0 &&
                          ` · CVEs: ${liveRecord.shodan.vulns.slice(0, 6).join(', ')}`}
                        {liveRecord.shodan.tags.length > 0 &&
                          ` · Tags: ${liveRecord.shodan.tags.join(', ')}`}
                      </>
                    ) : (
                      liveRecord.shodan.detail ?? 'Unavailable'
                    )}
                  </span>
                </div>
              </div>
            ) : (
              <p className="panel-subtitle" style={{ marginBlockEnd: '1rem' }}>
                Click <strong>Query Live OSINT</strong> to fetch real RDAP ASN allocation, reverse DNS PTR, and Shodan InternetDB ports/CVEs for public IPs (internal RFC ranges stay offline).
              </p>
            )}

            <strong style={{ fontSize: '0.82rem' }}>
              Cross-Service Kill-Chain Timeline ({activeDossier.length} detections)
            </strong>
            <ol className="killchain-list" style={{ marginBlockStart: '0.55rem', maxBlockSize: '250px', overflowY: 'auto' }}>
              {activeDossier.slice(0, 30).map((f) => (
                <li key={f.id} className={`killchain-item narrative-${f.severity}`}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem' }}>
                    <strong>{f.ruleName}</strong>
                    <span className="scope-tag mono">{f.sourceFile} · L{f.lineNumber}</span>
                  </div>
                  <span style={{ fontSize: '0.78rem', color: 'var(--ink-secondary)' }}>
                    {f.timestampIso} &middot; {f.mitreId} &middot; {f.evidence}
                  </span>
                </li>
              ))}
            </ol>
          </section>
        </div>
      )}

      {/* Additional Extracted Indicators */}
      <section className="panel" aria-label="Extracted path, user-agent, and credential IOCs">
        <div className="panel-header">
          <div>
            <h2>Extracted Behavioral IOCs</h2>
            <p className="panel-subtitle">Observed URIs, scanner signatures, and redacted credential leaks.</p>
          </div>
          <div className="segmented-control" role="group" aria-label="IOC category">
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={iocTab === 'paths'}
              onClick={() => setIocTab('paths')}
            >
              Paths ({indicators.paths.length})
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={iocTab === 'ua'}
              onClick={() => setIocTab('ua')}
            >
              User-Agents ({indicators.userAgents.length})
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={iocTab === 'secrets'}
              onClick={() => setIocTab('secrets')}
            >
              Secret Leaks ({indicators.secretHints.length})
            </button>
          </div>
        </div>

        {iocTab === 'paths' && (
          <div className="table-wrapper" style={{ maxBlockSize: '280px' }}>
            <table className="history-table ioc-table">
              <thead>
                <tr>
                  <th scope="col" style={{ inlineSize: '96px' }}>Severity</th>
                  <th scope="col" style={{ inlineSize: '64px' }}>Hits</th>
                  <th scope="col" style={{ inlineSize: '105px' }}>Statuses</th>
                  <th scope="col">Target URI / Payload Path</th>
                </tr>
              </thead>
              <tbody>
                {indicators.paths.map((p) => (
                  <tr key={p.path}>
                    <td>
                      <span className={`sev-pill sev-${p.maxSeverity}`}>{p.maxSeverity}</span>
                    </td>
                    <td className="tabular">{p.hits}</td>
                    <td className="mono">{p.statuses.join(', ') || '—'}</td>
                    <td className="mono" style={{ overflowWrap: 'anywhere' }}>{p.path}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {iocTab === 'ua' && (
          <div className="table-wrapper" style={{ maxBlockSize: '280px' }}>
            <table className="history-table ioc-table">
              <thead>
                <tr>
                  <th scope="col" style={{ inlineSize: '96px' }}>Class</th>
                  <th scope="col" style={{ inlineSize: '78px' }}>Requests</th>
                  <th scope="col" style={{ inlineSize: '150px' }}>Source IPs</th>
                  <th scope="col">User-Agent String</th>
                </tr>
              </thead>
              <tbody>
                {indicators.userAgents.map((u) => (
                  <tr key={u.userAgent}>
                    <td>
                      <span className={u.flagged ? 'sev-pill sev-high' : 'scope-tag'}>
                        {u.flagged ? 'Scanner' : 'Client'}
                      </span>
                    </td>
                    <td className="tabular">{u.count}</td>
                    <td className="mono">{u.sourceIps.slice(0, 3).join(', ')}</td>
                    <td className="mono" style={{ overflowWrap: 'anywhere' }}>{u.userAgent}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {iocTab === 'secrets' && (
          <div className="table-wrapper" style={{ maxBlockSize: '280px' }}>
            <table className="history-table ioc-table">
              <thead>
                <tr>
                  <th scope="col" style={{ inlineSize: '150px' }}>Location</th>
                  <th scope="col" style={{ inlineSize: '130px' }}>Source IP</th>
                  <th scope="col">Redacted Evidence</th>
                </tr>
              </thead>
              <tbody>
                {indicators.secretHints.map((s, idx) => (
                  <tr key={`${s.sourceFile}-${s.lineNumber}-${idx}`}>
                    <td className="mono">{s.sourceFile}:L{s.lineNumber}</td>
                    <td className="mono">{s.sourceIp}</td>
                    <td className="mono" style={{ overflowWrap: 'anywhere' }}>{s.redactedLine}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
