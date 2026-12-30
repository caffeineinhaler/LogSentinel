import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { isUrgentFinding } from '../../engine/analyzer.ts';
import {
  ALL_CATEGORIES,
  CATEGORY_DISPLAY_NAMES,
  IP_SCOPE_LABEL,
} from '../../engine/config.ts';
import type {
  Finding,
  ImpactTag,
  Severity,
  ThreatCategory,
  TimelineBucket,
  UnparsedLineSample,
} from '../../engine/types.ts';
import type { ViewMode } from './HeaderBar.tsx';
import { HighlightSnippet } from './HighlightSnippet.tsx';
import { SortArrowIcon } from './Icons.tsx';
import { Toggletip } from './Toggletip.tsx';

interface FindingsTableProps {
  findings: Finding[];
  truncatedFindings: boolean;
  viewMode: ViewMode;
  activeBucket: TimelineBucket | null;
  onClearBucket: () => void;
  malformedLines: number;
  unparsedSamples: UnparsedLineSample[];
  sourceFiles: string[];
  urgentOnly: boolean;
  onUrgentOnlyChange: (urgent: boolean) => void;
  ipFilter: string;
  onIpFilterChange: (ip: string) => void;
  severityFilter: 'all' | Severity;
  onSeverityFilterChange: (sev: 'all' | Severity) => void;
  onToggleAllowlist: (ip: string) => void;
  onSuppressPath: (path: string) => void;
  onSuppressRule: (ruleId: string) => void;
  onInspectIpDossier: (ip: string) => void;
  onOpenFormatMapper: () => void;
  onStatusAnnounce: (msg: string) => void;
}

type SortKey = 'line' | 'severity' | 'ip' | 'rule' | 'count';
type SortDirection = 'ascending' | 'descending';

const SEVERITY_ORDER: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function formatImpactLabel(tag: ImpactTag, httpStatus?: number): string | null {
  switch (tag) {
    case 'potential_hit':
      return `HTTP ${httpStatus ?? 200} · Potential Hit`;
    case 'server_error':
      return `HTTP ${httpStatus ?? 500} · Server Error`;
    case 'blocked':
      return httpStatus ? `HTTP ${httpStatus} · Blocked` : 'Blocked at Edge';
    case 'auth_compromised':
      return 'Login Succeeded After Brute-Force';
    case 'auth_failed':
      return 'Authentication Rejected';
    default:
      return null;
  }
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

export function FindingsTable({
  findings,
  truncatedFindings,
  viewMode,
  activeBucket,
  onClearBucket,
  malformedLines,
  unparsedSamples,
  sourceFiles,
  urgentOnly,
  onUrgentOnlyChange,
  ipFilter,
  onIpFilterChange,
  severityFilter,
  onSeverityFilterChange,
  onToggleAllowlist,
  onSuppressPath,
  onSuppressRule,
  onInspectIpDossier,
  onOpenFormatMapper,
  onStatusAnnounce,
}: FindingsTableProps) {
  const headingId = useId();
  const searchId = useId();
  const sevSelectId = useId();
  const catSelectId = useId();
  const fileSelectId = useId();
  const urgentId = useId();
  const allowId = useId();
  const dialogHeadingId = useId();
  const unparsedHeadingId = useId();

  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | ThreatCategory>('all');
  const [sourceFileFilter, setSourceFileFilter] = useState<string>('all');
  const [showAllowlisted, setShowAllowlisted] = useState(false);

  const [sortKey, setSortKey] = useState<SortKey>('severity');
  const [sortDir, setSortDir] = useState<SortDirection>('descending');

  const [inspectedFinding, setInspectedFinding] = useState<Finding | null>(null);
  const [unparsedOpen, setUnparsedOpen] = useState(false);
  const inspectDialogRef = useRef<HTMLDialogElement>(null);
  const unparsedDialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = inspectDialogRef.current;
    if (!dialog) return;
    if (inspectedFinding && !dialog.open) {
      dialog.showModal();
    } else if (!inspectedFinding && dialog.open) {
      dialog.close();
    }
  }, [inspectedFinding]);

  useEffect(() => {
    const dialog = unparsedDialogRef.current;
    if (!dialog) return;
    if (unparsedOpen && !dialog.open) {
      dialog.showModal();
    } else if (!unparsedOpen && dialog.open) {
      dialog.close();
    }
  }, [unparsedOpen]);

  const filteredAndSorted = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const filtered = findings.filter((f) => {
      if (!showAllowlisted && f.allowlisted) return false;
      if (urgentOnly && !isUrgentFinding(f)) return false;
      if (sourceFileFilter !== 'all' && f.sourceFile !== sourceFileFilter) return false;
      if (ipFilter && f.sourceIp !== ipFilter) return false;
      if (activeBucket) {
        if (
          f.timestampMs === null ||
          f.timestampMs < activeBucket.bucketStartMs ||
          f.timestampMs >= activeBucket.bucketEndMs
        ) {
          return false;
        }
      }
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (needle) {
        const hay =
          `${f.sourceIp} ${f.sourceFile ?? ''} ${f.ruleName} ${f.ruleId} ${f.mitreId} ${f.plainSummary} ${f.evidence} ${f.rawSnippet}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });

    const factor = sortDir === 'ascending' ? 1 : -1;
    return filtered.sort((a, b) => {
      let cmp = 0;
      switch (sortKey) {
        case 'line':
          cmp = a.lineNumber - b.lineNumber;
          break;
        case 'severity':
          cmp = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
          break;
        case 'ip':
          cmp = collator.compare(a.sourceIp, b.sourceIp);
          break;
        case 'rule':
          cmp = collator.compare(a.ruleName, b.ruleName);
          break;
        case 'count':
          cmp = a.eventCount - b.eventCount;
          break;
      }
      if (cmp !== 0) return cmp * factor;
      return a.lineNumber - b.lineNumber;
    });
  }, [
    findings,
    showAllowlisted,
    urgentOnly,
    sourceFileFilter,
    ipFilter,
    activeBucket,
    severityFilter,
    categoryFilter,
    search,
    sortKey,
    sortDir,
  ]);

  const handleSort = (key: SortKey, label: string) => {
    const nextDir: SortDirection =
      sortKey === key && sortDir === 'ascending' ? 'descending' : 'ascending';
    setSortKey(key);
    setSortDir(nextDir);
    onStatusAnnounce(`Sorted findings by ${label}, ${nextDir}, ${filteredAndSorted.length} rows`);
  };

  const hasActiveFilters =
    Boolean(ipFilter) ||
    Boolean(activeBucket) ||
    Boolean(search) ||
    urgentOnly ||
    sourceFileFilter !== 'all' ||
    severityFilter !== 'all' ||
    categoryFilter !== 'all';

  return (
    <section
      id="findings-section"
      data-tour="findings"
      className="panel isolated-section"
      aria-labelledby={headingId}
    >
      <div className="panel-header">
        <div>
          <div className="kpi-label-row" style={{ gap: '0.4rem' }}>
            <h2 id={headingId}>Threat Findings Explorer</h2>
            <Toggletip label="About MITRE ATT&CK and IP badges">
              MITRE tags (like T1110 or T1190) classify the attacker technique. IP Scope distinguishes Public Internet traffic from Private LAN or Loopback traffic.
            </Toggletip>
          </div>
          <p className="panel-subtitle tabular">
            Showing {filteredAndSorted.length.toLocaleString()} of{' '}
            {findings.length.toLocaleString()} findings
            {truncatedFindings ? ' (capped by Max Findings parameter)' : ''}
            {ipFilter ? ` · IP ${ipFilter}` : ''}
            {activeBucket ? ` · Window ${activeBucket.label} UTC` : ''}
          </p>
        </div>

        <div className="header-actions no-print">
          {unparsedSamples.length > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={onOpenFormatMapper}
            >
              Visual Format Mapper
            </button>
          )}
          {malformedLines > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setUnparsedOpen(true)}
            >
              Inspect {malformedLines} Unparsed Line{malformedLines > 1 ? 's' : ''}
            </button>
          )}
          {hasActiveFilters && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                onIpFilterChange('');
                onClearBucket();
                setSearch('');
                onUrgentOnlyChange(false);
                setSourceFileFilter('all');
                onSeverityFilterChange('all');
                setCategoryFilter('all');
              }}
            >
              Reset Filters
            </button>
          )}
        </div>
      </div>

      <div className="filters-bar">
        <label htmlFor={searchId} className="visually-hidden">
          Search findings by IP, rule, MITRE ID, or payload
        </label>
        <input
          id={searchId}
          type="search"
          className="filter-input"
          placeholder="Search IP, rule, MITRE ID, plain explanation, or payload…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />

        <label htmlFor={sevSelectId} className="visually-hidden">
          Filter by severity
        </label>
        <select
          id={sevSelectId}
          className="filter-select"
          value={severityFilter}
          onChange={(e) => onSeverityFilterChange(e.target.value as 'all' | Severity)}
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <label htmlFor={catSelectId} className="visually-hidden">
          Filter by category
        </label>
        <select
          id={catSelectId}
          className="filter-select"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value as 'all' | ThreatCategory)}
        >
          <option value="all">All Categories</option>
          {ALL_CATEGORIES.map((cat) => (
            <option key={cat} value={cat}>
              {CATEGORY_DISPLAY_NAMES[cat]}
            </option>
          ))}
        </select>

        {sourceFiles.length > 1 && (
          <>
            <label htmlFor={fileSelectId} className="visually-hidden">
              Filter by source log file
            </label>
            <select
              id={fileSelectId}
              className="filter-select"
              value={sourceFileFilter}
              onChange={(e) => setSourceFileFilter(e.target.value)}
            >
              <option value="all">All Files ({sourceFiles.length})</option>
              {sourceFiles.map((file) => (
                <option key={file} value={file}>
                  {file}
                </option>
              ))}
            </select>
          </>
        )}

        <label htmlFor={urgentId} className="checkbox-card" style={{ padding: '0.4rem 0.65rem' }}>
          <input
            id={urgentId}
            type="checkbox"
            checked={urgentOnly}
            onChange={(e) => onUrgentOnlyChange(e.target.checked)}
          />
          <span>Urgent only</span>
        </label>

        <label htmlFor={allowId} className="checkbox-card" style={{ padding: '0.4rem 0.65rem' }}>
          <input
            id={allowId}
            type="checkbox"
            checked={showAllowlisted}
            onChange={(e) => setShowAllowlisted(e.target.checked)}
          />
          <span>Show allowlisted</span>
        </label>
      </div>

      {findings.length === 0 ? (
        <div className="clean-state-box">
          <strong>Everything looks clean</strong>
          <p style={{ margin: '0.2rem 0 0', fontSize: '0.84rem', color: 'var(--ink-secondary)' }}>
            No suspicious patterns or attack bursts matched your active thresholds.
          </p>
        </div>
      ) : filteredAndSorted.length === 0 ? (
        <p className="panel-subtitle" style={{ paddingBlock: '1rem' }}>
          No findings match your current filters.
        </p>
      ) : (
        <div
          tabIndex={0}
          role="region"
          aria-labelledby={headingId}
          className="table-wrapper"
        >
          <table className="findings-table">
            <caption className="visually-hidden">
              Detected security findings sorted by {sortKey} {sortDir}
            </caption>
            <thead>
              <tr>
                <th scope="col" aria-sort={sortKey === 'line' ? sortDir : undefined}>
                  <button
                    type="button"
                    className="sort-btn"
                    aria-description="Sortable"
                    onClick={() => handleSort('line', 'Line')}
                  >
                    <span>Line</span>
                    <SortArrowIcon className="sort-icon" />
                  </button>
                </th>
                <th scope="col" aria-sort={sortKey === 'severity' ? sortDir : undefined}>
                  <button
                    type="button"
                    className="sort-btn"
                    aria-description="Sortable"
                    onClick={() => handleSort('severity', 'Severity')}
                  >
                    <span>Severity</span>
                    <SortArrowIcon className="sort-icon" />
                  </button>
                </th>
                <th scope="col" aria-sort={sortKey === 'ip' ? sortDir : undefined}>
                  <button
                    type="button"
                    className="sort-btn"
                    aria-description="Sortable"
                    onClick={() => handleSort('ip', 'Source IP')}
                  >
                    <span>Source IP</span>
                    <SortArrowIcon className="sort-icon" />
                  </button>
                </th>
                <th scope="col" aria-sort={sortKey === 'rule' ? sortDir : undefined}>
                  <button
                    type="button"
                    className="sort-btn"
                    aria-description="Sortable"
                    onClick={() => handleSort('rule', 'Rule & Category')}
                  >
                    <span>Rule &amp; Category</span>
                    <SortArrowIcon className="sort-icon" />
                  </button>
                </th>
                <th scope="col">
                  {viewMode === 'guided' ? 'What Happened & Log Evidence' : 'Evidence & Payload'}
                </th>
                <th scope="col" aria-sort={sortKey === 'count' ? sortDir : undefined}>
                  <button
                    type="button"
                    className="sort-btn"
                    aria-description="Sortable"
                    onClick={() => handleSort('count', 'Events')}
                  >
                    <span>Events</span>
                    <SortArrowIcon className="sort-icon" />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredAndSorted.slice(0, 250).map((f) => {
                const impactLabel = formatImpactLabel(f.impactTag, f.httpStatus);
                return (
                  <tr key={f.id}>
                    <th scope="row" className="tabular">
                      L{f.lineNumber}
                      {f.endLineNumber && f.endLineNumber !== f.lineNumber
                        ? `–${f.endLineNumber}`
                        : ''}
                    </th>
                    <td>
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '0.35rem' }}>
                <span className={`sev-pill sev-${f.severity}`}>
                  {f.severity}
                </span>
                {f.allowlisted && <span className="allowlist-tag">Allowed</span>}
              </div>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost mono"
                        style={{ padding: '0.1rem 0.25rem', textAlign: 'start' }}
                        onClick={() => onInspectIpDossier(f.sourceIp)}
                        title="Open Kill-Chain Dossier for this IP"
                      >
                        {f.sourceIp}
                      </button>
                      <div className="meta-badges">
                        {viewMode === 'soc' && (
                          <span className="scope-tag">{IP_SCOPE_LABEL[f.ipScope]}</span>
                        )}
                        {f.sourceFile && sourceFiles.length > 1 && (
                          <span className="scope-tag mono">{f.sourceFile}</span>
                        )}
                      </div>
                    </td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{f.ruleName}</div>
                      <div className="meta-badges">
                        {viewMode === 'guided' ? (
                          <span className="scope-tag">
                            {CATEGORY_DISPLAY_NAMES[f.category]}
                          </span>
                        ) : (
                          <>
                            <span className="mitre-tag" title={f.mitreName}>
                              {f.mitreId} &middot; {CATEGORY_DISPLAY_NAMES[f.category]}
                            </span>
                            <span className="scope-tag mono">
                              {f.ruleId} (+{f.score})
                            </span>
                          </>
                        )}
                      </div>
                    </td>
                    <td className="evidence-cell">
                      <div>{viewMode === 'guided' ? f.plainSummary : f.evidence}</div>
                      {viewMode === 'guided' && (
                        <div className="fix-hint-line">
                          <strong>Fix:</strong> {f.remediation}
                        </div>
                      )}
                      {impactLabel && (
                        <div className="meta-badges">
                          <span className={`impact-tag impact-${f.impactTag}`}>
                            {impactLabel}
                          </span>
                        </div>
                      )}
                      <div
                        className="mono"
                        style={{
                          fontSize: '0.73rem',
                          color: 'var(--ink-muted)',
                          marginBlockStart: '0.25rem',
                        }}
                      >
                        <HighlightSnippet text={f.rawSnippet} highlight={f.matchedText} />
                      </div>
                    </td>
                    <td className="tabular">
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                        <span>{f.eventCount}</span>
                        <button
                          type="button"
                          className="btn btn-sm no-print"
                          onClick={() => setInspectedFinding(f)}
                          aria-label={`Inspect finding at line ${f.lineNumber}`}
                        >
                          Inspect
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {filteredAndSorted.length > 250 && (
        <p className="panel-subtitle" style={{ marginBlockStart: '0.6rem' }}>
          Rendering top 250 rows in table for smooth 60 FPS scrolling. Use search/filters or Export JSON for full details.
        </p>
      )}

      {/* Raw Event Inspector Dialog */}
      <dialog
        ref={inspectDialogRef}
        className="app-dialog"
        aria-labelledby={dialogHeadingId}
        onCancel={(e) => {
          e.preventDefault();
          setInspectedFinding(null);
        }}
        onClick={(e) => {
          if (e.target === inspectDialogRef.current) {
            setInspectedFinding(null);
          }
        }}
      >
        {inspectedFinding && (
          <div className="dialog-shell">
            <div className="dialog-head">
              <div>
                <h1 id={dialogHeadingId}>{inspectedFinding.ruleName}</h1>
                <p className="panel-subtitle mono">
                  {inspectedFinding.ruleId} &middot; {inspectedFinding.mitreId} (
                  {inspectedFinding.mitreName}) &middot; Line {inspectedFinding.lineNumber}
                  {inspectedFinding.endLineNumber
                    ? `–${inspectedFinding.endLineNumber}`
                    : ''}{' '}
                  &middot; {inspectedFinding.timestampIso}
                </p>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setInspectedFinding(null)}
              >
                Close
              </button>
            </div>

            <div className="dialog-body">
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', alignItems: 'center' }}>
                <span className={`sev-pill sev-${inspectedFinding.severity}`}>
                  {inspectedFinding.severity} (Score +{inspectedFinding.score})
                </span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {inspectedFinding.sourceIp}
                </span>
                <span className="scope-tag">{IP_SCOPE_LABEL[inspectedFinding.ipScope]}</span>
                {inspectedFinding.allowlisted && (
                  <span className="allowlist-tag">Allowlisted</span>
                )}
              </div>

              <div>
                <strong>Plain-English Summary</strong>
                <p style={{ margin: '0.25rem 0 0', fontSize: '0.88rem' }}>
                  {inspectedFinding.plainSummary}
                </p>
              </div>

              <div>
                <strong>Technical Match Evidence</strong>
                <p style={{ margin: '0.25rem 0 0', fontSize: '0.85rem', color: 'var(--ink-secondary)' }}>
                  {inspectedFinding.evidence} &mdash; {inspectedFinding.description}
                </p>
              </div>

              <div>
                <strong>Recommended Remediation</strong>
                <p style={{ margin: '0.25rem 0 0', fontSize: '0.88rem', color: 'var(--ink-secondary)' }}>
                  {inspectedFinding.remediation}
                </p>
              </div>

              <div>
                <strong>Raw Log Snippet (Matched Token Highlighted)</strong>
                <pre
                  className="code-block"
                  style={{ marginBlockStart: '0.35rem', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}
                >
                  <HighlightSnippet
                    text={inspectedFinding.rawSnippet}
                    highlight={inspectedFinding.matchedText}
                  />
                </pre>
              </div>
            </div>

            <div className="dialog-foot">
              {inspectedFinding.sourceIp !== 'local' && (
                <>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      const ip = inspectedFinding.sourceIp;
                      setInspectedFinding(null);
                      onInspectIpDossier(ip);
                    }}
                  >
                    Open Kill-Chain
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      onToggleAllowlist(inspectedFinding.sourceIp);
                      setInspectedFinding(null);
                    }}
                  >
                    {inspectedFinding.allowlisted ? 'Remove from Allowlist' : 'Allowlist Source IP'}
                  </button>
                </>
              )}
              {inspectedFinding.requestPath && (
                <button
                  type="button"
                  className="btn"
                  onClick={() => {
                    onSuppressPath(inspectedFinding.requestPath!);
                    setInspectedFinding(null);
                  }}
                >
                  Ignore Path
                </button>
              )}
              <button
                type="button"
                className="btn"
                onClick={() => {
                  onSuppressRule(inspectedFinding.ruleId);
                  setInspectedFinding(null);
                }}
              >
                Mute Rule ({inspectedFinding.ruleId})
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setInspectedFinding(null)}
              >
                Done
              </button>
            </div>
          </div>
        )}
      </dialog>

      {/* Unparsed Log Lines Troubleshooting Helper */}
      <dialog
        ref={unparsedDialogRef}
        className="app-dialog"
        aria-labelledby={unparsedHeadingId}
        onCancel={(e) => {
          e.preventDefault();
          setUnparsedOpen(false);
        }}
        onClick={(e) => {
          if (e.target === unparsedDialogRef.current) setUnparsedOpen(false);
        }}
      >
        <div className="dialog-shell">
          <div className="dialog-head">
            <div>
              <h1 id={unparsedHeadingId}>Unparsed Log Lines ({malformedLines})</h1>
              <p className="panel-subtitle">
                Lines that did not match Nginx/Apache, OpenSSH auth.log, UFW, or JSONL patterns.
              </p>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => setUnparsedOpen(false)}>
              Close
            </button>
          </div>
          <div className="dialog-body">
            <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--ink-secondary)' }}>
              Tip: If your logs use a custom format, open <strong>Parameters &amp; Rules</strong> to
              switch the Parser Format or add a custom regex rule targeting the <strong>Full Log Line</strong>.
            </p>
            <pre className="code-block" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
              {unparsedSamples.map((s) => `L${s.lineNumber}: ${s.text}`).join('\n') ||
                'No sample lines captured.'}
            </pre>
          </div>
          <div className="dialog-foot">
            {unparsedSamples.length > 0 && (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setUnparsedOpen(false);
                  onOpenFormatMapper();
                }}
              >
                Launch Visual Format Mapper
              </button>
            )}
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setUnparsedOpen(false)}
            >
              Close
            </button>
          </div>
        </div>
      </dialog>
    </section>
  );
}
