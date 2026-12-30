import { isValidIpLiteral } from './config.ts';
import { generateMitigations } from './mitigate.ts';
import type { AnalysisReport, Severity } from './types.ts';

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

function mapSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Exports standard SARIF v2.1.0 security scan JSON compatible with GitHub Security / SIEM tools.
 */
export function generateSarifReport(report: AnalysisReport): string {
  const active = report.findings.filter((f) => !f.allowlisted);
  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      fullDescription: { text: string };
      help: { text: string };
      properties: { tags: string[] };
    }
  >();

  for (const f of active) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleName,
        shortDescription: { text: f.ruleName },
        fullDescription: { text: f.description },
        help: { text: f.remediation },
        properties: { tags: ['security', f.category, f.mitreId] },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'LogSentinel',
            version: '1.0.0',
            informationUri: 'https://github.com/logsentinel',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: active.slice(0, 500).map((f) => ({
          ruleId: f.ruleId,
          level: mapSarifLevel(f.severity),
          message: {
            text: `[${f.sourceIp}] ${f.plainSummary} (${f.evidence})`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.sourceFile || 'server.log' },
                region: {
                  startLine: Math.max(1, f.lineNumber),
                  endLine: Math.max(f.lineNumber, f.endLineNumber ?? f.lineNumber),
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

/**
 * Generates a Slack/Discord-compatible webhook alert payload preview.
 */
export function generateWebhookAlertPayload(
  report: AnalysisReport,
  sourceLabel = 'LogSentinel'
): string {
  const s = report.summary;
  const topIps = report.ipSummaries
    .filter((i) => !i.allowlisted && i.threatCount > 0)
    .slice(0, 5)
    .map((i) => `• \`${i.ip}\` (Score ${i.riskScore}, ${i.threatCount} threats)`);

  const payload = {
    username: 'LogSentinel Mini-SIEM',
    text: `*[${s.verdict.toUpperCase()}]* Security Alert on *${sourceLabel}*`,
    attachments: [
      {
        color:
          s.verdict === 'compromise_suspected' || s.criticalCount > 0
            ? '#d70015'
            : s.totalThreats > 0
              ? '#b84b00'
              : '#157a3c',
        title: report.narrative[0]?.title ?? 'Log Analysis Complete',
        text: report.narrative[0]?.detail ?? '',
        fields: [
          { title: 'Active Threats', value: String(s.totalThreats), short: true },
          { title: 'Critical / High', value: `${s.criticalCount} / ${s.highCount}`, short: true },
          { title: 'Recommended Bans', value: String(s.recommendedBans), short: true },
          { title: 'Lines Parsed', value: `${s.parsedLines} (${s.durationMs}ms)`, short: true },
          ...(topIps.length > 0
            ? [{ title: 'Top Offending IPs', value: topIps.join('\n'), short: false }]
            : []),
        ],
      },
    ],
  };

  return JSON.stringify(payload, null, 2);
}

const IPV4_GLOBAL_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const SECRET_QUERY_RE = /([?&](?:password|passwd|api_key|token|secret)=)(?!\[REDACTED_)([^&\s"']+)/gi;
const JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?\b/g;
const CLOUD_KEY_RE = /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,})\b/g;

/**
 * Redacts non-loopback IP addresses and sensitive tokens/passwords so users can safely
 * share sample logs without exposing real user IPs or credentials.
 */
export function redactLogText(rawText: string): string {
  const ipMap = new Map<string, string>();
  let ipCounter = 1;

  let output = rawText.replace(IPV4_GLOBAL_RE, (candidate) => {
    if (!isValidIpLiteral(candidate)) return candidate;
    if (candidate === '127.0.0.1' || candidate === '0.0.0.0') return candidate;
    let alias = ipMap.get(candidate);
    if (!alias) {
      alias = `[REDACTED_IP_${ipCounter++}]`;
      ipMap.set(candidate, alias);
    }
    return alias;
  });

  output = output.replace(JWT_TOKEN_RE, '[REDACTED_JWT]');
  output = output.replace(CLOUD_KEY_RE, '[REDACTED_KEY]');
  output = output.replace(SECRET_QUERY_RE, '$1[REDACTED_SECRET]');
  return output;
}
