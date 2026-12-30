import { generateMitigations } from './mitigate.ts';
import type { AnalysisReport } from './types.ts';

/**
 * Produces a formatted Markdown Executive Security Incident Report suitable
 * for GitHub issues, post-mortems, or challenge submissions.
 */
export function generateMarkdownReport(
  report: AnalysisReport,
  sourceLabel = 'Log Stream'
): string {
  const { summary, narrative, ipSummaries, findings } = report;
  const lines: string[] = [];

  lines.push(`# LogSentinel Incident Report — ${sourceLabel}`);
  lines.push('');
  lines.push(`- **Generated:** ${new Date().toISOString()}`);
  lines.push(`- **Posture Verdict:** \`${summary.verdict.toUpperCase()}\``);
  lines.push(`- **Detected Format:** \`${summary.detectedFormat}\``);
  lines.push(
    `- **Scope:** ${summary.parsedLines} / ${summary.totalLines} lines parsed in ${summary.durationMs} ms`
  );
  lines.push(
    `- **Threats:** ${summary.totalThreats} (Critical: ${summary.criticalCount}, High: ${summary.highCount}, Medium: ${summary.mediumCount}, Low: ${summary.lowCount})`
  );
  lines.push('');

  lines.push('## Executive Narrative');
  lines.push('');
  for (const point of narrative) {
    lines.push(`- **[${point.severity.toUpperCase()}] ${point.title}** — ${point.detail}`);
    lines.push(`  - *Recommended Action:* ${point.action}`);
  }
  lines.push('');

  const flaggedIps = ipSummaries.filter((s) => !s.allowlisted && s.threatCount > 0).slice(0, 15);
  if (flaggedIps.length > 0) {
    lines.push('## Top Flagged Source IPs');
    lines.push('');
    lines.push('| IP Address | Risk Score | Max Severity | Threats | Ban Recommended |');
    lines.push('| :--- | ---: | :--- | ---: | :--- |');
    for (const ip of flaggedIps) {
      lines.push(
        `| \`${ip.ip}\` | ${ip.riskScore} | ${ip.maxSeverity.toUpperCase()} | ${ip.threatCount} | ${ip.recommendedBan ? 'Yes' : 'No'} |`
      );
    }
    lines.push('');
  }

  const activeFindings = findings.filter((f) => !f.allowlisted).slice(0, 20);
  if (activeFindings.length > 0) {
    lines.push('## Key Findings (Top 20)');
    lines.push('');
    for (const f of activeFindings) {
      lines.push(
        `- **L${f.lineNumber} [${f.severity.toUpperCase()}] ${f.ruleName}** (\`${f.sourceIp}\`, ${f.mitreId}): ${f.plainSummary}`
      );
    }
    lines.push('');
  }

  lines.push('## Recommended UFW Firewall Rules');
  lines.push('');
  lines.push('```sh');
  lines.push(generateMitigations(ipSummaries, 'ufw', report.configUsed.bantimeSec));
  lines.push('```');

  return lines.join('\n');
}
