import type { AnalysisSummary, Severity, Verdict } from '../../engine/types.ts';

interface SummaryMetricsProps {
  summary: AnalysisSummary;
  analyzing: boolean;
  liveConnected?: boolean;
  liveEps?: number | null;
  activeSeverity: 'all' | Severity;
  onSelectSeverity: (sev: 'all' | Severity) => void;
}

const VERDICT_LABEL: Record<Verdict, string> = {
  clean: 'Clean',
  suspicious: 'Low Risk',
  under_attack: 'Under Attack',
  compromise_suspected: 'Breach Suspected',
};

const FORMAT_LABEL: Record<AnalysisSummary['detectedFormat'], string> = {
  nginx: 'Nginx / Apache',
  ssh_auth: 'OpenSSH',
  ufw: 'UFW Firewall',
  jsonl: 'JSON Lines',
  cloudflare: 'Cloudflare',
  aws_alb: 'AWS ALB',
  caddy: 'Caddy',
  apache_error: 'Apache Error',
  journald: 'systemd',
  custom_mapper: 'Custom Map',
  mixed: 'Multi-Source',
  unknown: 'Unknown Format',
};

export function SummaryMetrics({
  summary,
  analyzing,
  liveConnected = false,
  liveEps = null,
  activeSeverity,
  onSelectSeverity,
}: SummaryMetricsProps) {
  const isStandby = summary.totalLines === 0 && !liveConnected;
  const sevChips: Array<{ sev: Severity; label: string; count: number }> = [
    { sev: 'critical', label: 'Crit', count: summary.criticalCount },
    { sev: 'high', label: 'High', count: summary.highCount },
    { sev: 'medium', label: 'Med', count: summary.mediumCount },
    { sev: 'low', label: 'Low', count: summary.lowCount },
  ];

  return (
    <section aria-label="Analysis summary" className="kpi-grid apple-stats-strip">
      <article className="kpi-card apple-stat-card">
        <span className="kpi-label">Status</span>
        <span className={isStandby ? 'scope-tag' : `verdict-pill verdict-${summary.verdict}`}>
          {isStandby ? 'Standby' : VERDICT_LABEL[summary.verdict]}
        </span>
        <span className="kpi-meta tabular">
          {isStandby
            ? 'No logs loaded yet'
            : `${FORMAT_LABEL[summary.detectedFormat]} · ${summary.parsedLines.toLocaleString()} lines`}
        </span>
      </article>

      <article className="kpi-card apple-stat-card">
        <span className="kpi-label">Threats Found</span>
        <span className="kpi-value tabular">{summary.totalThreats.toLocaleString()}</span>
        <div className="kpi-filter-chips" role="group" aria-label="Filter by severity">
          {sevChips.map((chip) => {
            const pressed = activeSeverity === chip.sev;
            return (
              <button
                key={chip.sev}
                type="button"
                className={`kpi-chip sev-${chip.sev}`}
                aria-pressed={pressed}
                onClick={() => onSelectSeverity(pressed ? 'all' : chip.sev)}
              >
                {chip.count} {chip.label}
              </button>
            );
          })}
        </div>
      </article>

      <article className="kpi-card apple-stat-card">
        <span className="kpi-label">IPs to Block</span>
        <span className="kpi-value tabular">
          {summary.recommendedBans}
          <small style={{ fontSize: '0.88rem', fontWeight: 500, color: 'var(--ink-secondary)' }}>
            {' '}
            / {summary.uniqueIps}
          </small>
        </span>
        <span className="kpi-meta tabular">
          {summary.flaggedIps} flagged &middot; {summary.allowlistedEvents} safe
        </span>
      </article>

      <article className="kpi-card apple-stat-card">
        <span className="kpi-label">{liveConnected ? 'Live Stream' : 'Scan Time'}</span>
        <span className="kpi-value tabular">
          {liveConnected && liveEps !== null
            ? `${liveEps.toFixed(1)} eps`
            : analyzing
              ? 'Scanning…'
              : isStandby
                ? 'Idle'
                : `${summary.durationMs} ms`}
        </span>
        <span className="kpi-meta">
          {liveConnected ? 'Real-time collector active' : 'Private local analysis'}
        </span>
      </article>
    </section>
  );
}
