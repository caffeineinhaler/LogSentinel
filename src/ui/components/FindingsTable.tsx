import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { ALL_CATEGORIES } from '../../engine/config.ts';
import type { Finding, Severity, ThreatCategory } from '../../engine/types.ts';
import { SortArrowIcon } from './Icons.tsx';

interface FindingsTableProps {
  findings: Finding[];
  truncatedFindings: boolean;
  ipFilter: string;
  onIpFilterChange: (ip: string) => void;
  onToggleAllowlist: (ip: string) => void;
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

const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  ssh_bruteforce: 'SSH Brute-Force',
  credential_stuffing: 'Credential Stuffing',
  sqli: 'SQL Injection',
  path_traversal: 'Path Traversal',
  xss_probe: 'XSS Probe',
  command_injection: 'Command Injection',
  scanner_probe: 'Scanner / Recon',
  rate_burst: 'Rate Burst',
  privilege_escalation: 'Privilege Escalation',
  custom_rule: 'Custom Rule',
};

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

export function FindingsTable({
  findings,
  truncatedFindings,
  ipFilter,
  onIpFilterChange,
  onToggleAllowlist,
  onStatusAnnounce,
}: FindingsTableProps) {
  const headingId = useId();
  const searchId = useId();
  const sevSelectId = useId();
  const catSelectId = useId();
  const allowId = useId();
  const dialogHeadingId = useId();

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | ThreatCategory>('all');
  const [showAllowlisted, setShowAllowlisted] = useState(false);

  const [sortKey, setSortKey] = useState<SortKey>('severity');
  const [sortDir, setSortDir] = useState<SortDirection>('descending');

  const [inspectedFinding, setInspectedFinding] = useState<Finding | null>(null);
  const inspectDialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = inspectDialogRef.current;
    if (!dialog) return;
    if (inspectedFinding && !dialog.open) {
      dialog.showModal();
    } else if (!inspectedFinding && dialog.open) {
      dialog.close();
    }
  }, [inspectedFinding]);

  const filteredAndSorted = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const filtered = findings.filter((f) => {
      if (!showAllowlisted && f.allowlisted) return false;
      if (ipFilter && f.sourceIp !== ipFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (needle) {
        const hay = `${f.sourceIp} ${f.ruleName} ${f.ruleId} ${f.evidence} ${f.rawSnippet}`.toLowerCase();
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
    ipFilter,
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

  return (
    <section className="panel isolated-section" aria-labelledby={headingId}>
      <div className="panel-header">
        <div>
          <h2 id={headingId}>Threat Findings Explorer</h2>
          <p className="panel-subtitle tabular">
            Showing {filteredAndSorted.length.toLocaleString()} of{' '}
            {findings.length.toLocaleString()} findings
            {truncatedFindings ? ' (capped by Max Findings parameter)' : ''}
            {ipFilter ? ` · Filtered to IP ${ipFilter}` : ''}
          </p>
        </div>

        {(ipFilter || search || severityFilter !== 'all' || categoryFilter !== 'all') && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              onIpFilterChange('');
              setSearch('');
              setSeverityFilter('all');
              setCategoryFilter('all');
            }}
          >
            Reset Filters
          </button>
        )}
      </div>

      <div className="filters-bar">
        <label htmlFor={searchId} className="visually-hidden">
          Search findings by IP, rule, or payload
        </label>
        <input
          id={searchId}
          type="search"
          className="filter-input"
          placeholder="Filter by IP, rule, path, or raw log snippet…"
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
          onChange={(e) => setSeverityFilter(e.target.value as 'all' | Severity)}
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
              {CATEGORY_LABELS[cat]}
            </option>
          ))}
        </select>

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

      {filteredAndSorted.length === 0 ? (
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
                <th
                  scope="col"
                  aria-sort={sortKey === 'line' ? sortDir : undefined}
                >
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
                <th
                  scope="col"
                  aria-sort={sortKey === 'severity' ? sortDir : undefined}
                >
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
                <th
                  scope="col"
                  aria-sort={sortKey === 'ip' ? sortDir : undefined}
                >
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
                <th
                  scope="col"
                  aria-sort={sortKey === 'rule' ? sortDir : undefined}
                >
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
                <th scope="col">Evidence</th>
                <th
                  scope="col"
                  aria-sort={sortKey === 'count' ? sortDir : undefined}
                >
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
              {filteredAndSorted.slice(0, 250).map((f) => (
                <tr key={f.id}>
                  <th scope="row" className="tabular">
                    L{f.lineNumber}
                    {f.endLineNumber && f.endLineNumber !== f.lineNumber
                      ? `–${f.endLineNumber}`
                      : ''}
                  </th>
                  <td>
                    <span className={`sev-pill sev-${f.severity}`}>
                      {f.severity}
                    </span>
                    {f.allowlisted && (
                      <span className="allowlist-tag" style={{ marginInlineStart: '0.35rem' }}>
                        Allowed
                      </span>
                    )}
                  </td>
                  <td className="mono">{f.sourceIp}</td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{f.ruleName}</div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--ink-secondary)' }}>
                      {f.ruleId} &middot; {CATEGORY_LABELS[f.category]}
                    </div>
                  </td>
                  <td className="evidence-cell">
                    <div>{f.evidence}</div>
                    <div
                      className="mono"
                      style={{
                        fontSize: '0.73rem',
                        color: 'var(--ink-muted)',
                        marginBlockStart: '0.2rem',
                      }}
                    >
                      {f.rawSnippet}
                    </div>
                  </td>
                  <td className="tabular">
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                      <span>{f.eventCount}</span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setInspectedFinding(f)}
                        aria-label={`Inspect finding at line ${f.lineNumber}`}
                      >
                        Inspect
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {filteredAndSorted.length > 250 && (
        <p className="panel-subtitle" style={{ marginBlockStart: '0.6rem' }}>
          Rendering top 250 rows in table for smooth 60 FPS scrolling. Use search/filters or Export JSON for full details.
        </p>
      )}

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
                  {inspectedFinding.ruleId} &middot; Line {inspectedFinding.lineNumber}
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
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', alignItems: 'center' }}>
                <span className={`sev-pill sev-${inspectedFinding.severity}`}>
                  {inspectedFinding.severity} (Score +{inspectedFinding.score})
                </span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  IP: {inspectedFinding.sourceIp}
                </span>
                {inspectedFinding.allowlisted && (
                  <span className="allowlist-tag">Allowlisted</span>
                )}
              </div>

              <div>
                <strong>Evidence</strong>
                <p style={{ margin: '0.25rem 0 0', fontSize: '0.88rem' }}>
                  {inspectedFinding.evidence}
                </p>
              </div>

              <div>
                <strong>Why This Matters</strong>
                <p style={{ margin: '0.25rem 0 0', fontSize: '0.88rem', color: 'var(--ink-secondary)' }}>
                  {inspectedFinding.description}
                </p>
              </div>

              <div>
                <strong>Recommended Remediation</strong>
                <p style={{ margin: '0.25rem 0 0', fontSize: '0.88rem', color: 'var(--ink-secondary)' }}>
                  {inspectedFinding.remediation}
                </p>
              </div>

              <div>
                <strong>Raw Log Snippet</strong>
                <pre className="code-block" style={{ marginBlockStart: '0.35rem', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {inspectedFinding.rawSnippet}
                </pre>
              </div>
            </div>

            <div className="dialog-foot">
              {inspectedFinding.sourceIp !== 'local' && (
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
              )}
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
    </section>
  );
}
