import type { AnalysisSummary, Severity, Verdict } from '../../engine/types.ts';
import { Toggletip } from './Toggletip.tsx';

interface SummaryMetricsProps {
  summary: AnalysisSummary;
  analyzing: boolean;
  activeSeverity: 'all' | Severity;
  onSelectSeverity: (sev: 'all' | Severity) => void;
}

const VERDICT_LABEL: Record<Verdict, string> = {
  clean: 'Clean Baseline',
  suspicious: 'Suspicious Probes',
  under_attack: 'Active Attack Detected',
  compromise_suspected: 'Compromise Suspected',
};

const FORMAT_LABEL: Record<AnalysisSummary['detectedFormat'], string> = {
  nginx: 'Nginx / Apache HTTP',
  ssh_auth: 'OpenSSH / auth.log',
  ufw: 'UFW Firewall Log',
  jsonl: 'Structured JSONL',
  cloudflare: 'Cloudflare Logpush',
  aws_alb: 'AWS ALB Access Log',
  caddy: 'Caddy JSON Log',
  apache_error: 'Apache Error Log',
  journald: 'systemd journald',
  custom_mapper: 'Custom Token Map',
  mixed: 'Mixed (Multi-Source)',
  unknown: 'Unrecognized Format',
};

export function SummaryMetrics({
  summary,
  analyzing,
  activeSeverity,
  onSelectSeverity,
}: SummaryMetricsProps) {
  const throughput =
    summary.durationMs > 0
      ? Math.round((summary.parsedLines / summary.durationMs) * 1000)
      : summary.parsedLines;

  const sevChips: Array<{ sev: Severity; label: string; count: number }> = [
    { sev: 'critical', label: 'Crit', count: summary.criticalCount },
    { sev: 'high', label: 'High', count: summary.highCount },
    { sev: 'medium', label: 'Med', count: summary.mediumCount },
    { sev: 'low', label: 'Low', count: summary.lowCount },
  ];

  return (
    <section aria-label="Security analysis summary" className="kpi-grid">
      <article className="kpi-card">
        <div className="kpi-label-row">
          <span className="kpi-label">Posture Verdict</span>
          <Toggletip label="How Posture Verdict is determined">
            Clean means no alerts; Suspicious means isolated scans; Active Attack means multiple or critical exploits; Compromise Suspected means failed logins were followed by a successful login.
          </Toggletip>
        </div>
        <span className={`verdict-pill verdict-${summary.verdict}`}>
          {VERDICT_LABEL[summary.verdict]}
        </span>
        <span className="kpi-meta tabular">
          {FORMAT_LABEL[summary.detectedFormat]} &middot; {summary.parsedLines.toLocaleString()} /{' '}
          {summary.totalLines.toLocaleString()} lines
        </span>
      </article>

      <article className="kpi-card">
        <div className="kpi-label-row">
          <span className="kpi-label">Active Threats (Click to Inspect)</span>
          <Toggletip label="How threat severity works">
            Critical/High alerts highlight urgent risks (like SQLi returning HTTP 200/500 or SSH brute force). Click any severity chip to jump directly to matching findings.
          </Toggletip>
        </div>
        <span className="kpi-value tabular">{summary.totalThreats.toLocaleString()}</span>
        <div className="kpi-filter-chips" role="group" aria-label="Quick severity filter">
          {sevChips.map((chip) => {
            const pressed = activeSeverity === chip.sev;
            return (
              <button
                key={chip.sev}
                type="button"
                className={`kpi-chip sev-${chip.sev}`}
                aria-pressed={pressed}
                onClick={() => onSelectSeverity(pressed ? 'all' : chip.sev)}
                title={`Filter findings to ${chip.sev} severity`}
              >
                {chip.count} {chip.label}
              </button>
            );
          })}
        </div>
      </article>

      <article className="kpi-card">
        <div className="kpi-label-row">
          <span className="kpi-label">Flagged Sources</span>
          <Toggletip label="About Flagged Sources and Auto-Ban Score">
            Each source IP gets a weighted Risk Score from its detected behaviors. IPs reaching your Auto-Ban Score (excluding trusted allowlisted IPs) appear in the firewall blocklist.
          </Toggletip>
        </div>
        <span className="kpi-value tabular">
          {summary.flaggedIps}{' '}
          <small style={{ fontSize: '0.85rem', fontWeight: 500 }}>/ {summary.uniqueIps} IPs</small>
        </span>
        <span className="kpi-meta tabular">
          {summary.recommendedBans} exceed ban threshold &middot; {summary.allowlistedEvents}{' '}
          allowlisted
        </span>
      </article>

      <article className="kpi-card">
        <div className="kpi-label-row">
          <span className="kpi-label">Engine Throughput</span>
        </div>
        <span className="kpi-value tabular">
          {analyzing ? 'Running…' : `${summary.durationMs} ms`}
        </span>
        <span className="kpi-meta tabular">
          ~{throughput.toLocaleString()} lines/sec (Web Worker)
        </span>
      </article>
    </section>
  );
}
