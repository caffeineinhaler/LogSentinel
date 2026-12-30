import type { AnalysisSummary, Verdict } from '../../engine/types.ts';

interface SummaryMetricsProps {
  summary: AnalysisSummary;
  analyzing: boolean;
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
  mixed: 'Mixed (Multi-Source)',
  unknown: 'Unrecognized Format',
};

export function SummaryMetrics({ summary, analyzing }: SummaryMetricsProps) {
  const throughput =
    summary.durationMs > 0
      ? Math.round((summary.parsedLines / summary.durationMs) * 1000)
      : summary.parsedLines;

  return (
    <section aria-label="Security analysis summary" className="kpi-grid">
      <article className="kpi-card">
        <span className="kpi-label">Posture Verdict</span>
        <span className={`verdict-pill verdict-${summary.verdict}`}>
          {VERDICT_LABEL[summary.verdict]}
        </span>
        <span className="kpi-meta tabular">
          {FORMAT_LABEL[summary.detectedFormat]} &middot; {summary.parsedLines.toLocaleString()} /{' '}
          {summary.totalLines.toLocaleString()} lines parsed
        </span>
      </article>

      <article className="kpi-card">
        <span className="kpi-label">Active Threats</span>
        <span className="kpi-value tabular">{summary.totalThreats.toLocaleString()}</span>
        <span className="kpi-meta tabular">
          {summary.criticalCount} Crit &middot; {summary.highCount} High &middot;{' '}
          {summary.mediumCount} Med &middot; {summary.lowCount} Low
        </span>
      </article>

      <article className="kpi-card">
        <span className="kpi-label">Flagged Sources</span>
        <span className="kpi-value tabular">
          {summary.flaggedIps} <small style={{ fontSize: '0.85rem', fontWeight: 500 }}>/ {summary.uniqueIps} IPs</small>
        </span>
        <span className="kpi-meta tabular">
          {summary.recommendedBans} exceed ban threshold &middot; {summary.allowlistedEvents}{' '}
          allowlisted events
        </span>
      </article>

      <article className="kpi-card">
        <span className="kpi-label">Engine Throughput</span>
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
