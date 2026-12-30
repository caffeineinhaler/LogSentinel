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

function stableStixUuid(kind: string, seed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  const input = `${kind}:${seed}`;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
  }
  const hex =
    h1.toString(16).padStart(8, '0') +
    h2.toString(16).padStart(8, '0') +
    ((h1 ^ 0xa5a5a5a5) >>> 0).toString(16).padStart(8, '0') +
    ((h2 ^ 0x5a5a5a5a) >>> 0).toString(16).padStart(8, '0');
  return `${kind}--${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Generates an OASIS STIX 2.1 Threat Intelligence Bundle containing Indicator,
 * Attack-Pattern (MITRE ATT&CK), and Relationship SDOs for sharing across SIEM/SOAR tools.
 */
export function generateStixBundle(
  report: AnalysisReport,
  sourceLabel = 'LogSentinel Sensor'
): string {
  const nowIso = new Date().toISOString();
  const sensorIdentityId = stableStixUuid('identity', 'logsentinel-sensor');
  const objects: Array<Record<string, unknown>> = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: sensorIdentityId,
      created: nowIso,
      modified: nowIso,
      name: `LogSentinel Threat Sensor (${sourceLabel})`,
      identity_class: 'system',
    },
  ];

  const attackPatterns = new Map<string, string>();
  for (const f of report.findings) {
    if (f.allowlisted || !f.mitreId || f.mitreId === 'CUSTOM') continue;
    if (!attackPatterns.has(f.mitreId)) {
      const apId = stableStixUuid('attack-pattern', f.mitreId);
      attackPatterns.set(f.mitreId, apId);
      const mitrePath = f.mitreId.replace('.', '/');
      objects.push({
        type: 'attack-pattern',
        spec_version: '2.1',
        id: apId,
        created: nowIso,
        modified: nowIso,
        name: `${f.mitreId}: ${f.mitreName}`,
        description: f.description,
        external_references: [
          {
            source_name: 'mitre-attack',
            external_id: f.mitreId,
            url: `https://attack.mitre.org/techniques/${mitrePath}/`,
          },
        ],
      });
    }
  }

  for (const ipSum of report.ipSummaries) {
    if (ipSum.allowlisted || ipSum.threatCount === 0 || ipSum.ip === 'local') continue;
    const isV6 = ipSum.ip.includes(':');
    const indId = stableStixUuid('indicator', ipSum.ip);
    const validFrom =
      ipSum.firstSeenIso && ipSum.firstSeenIso !== 'Unknown' ? ipSum.firstSeenIso : nowIso;
    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indId,
      created: nowIso,
      modified: nowIso,
      created_by_ref: sensorIdentityId,
      name: `Hostile Source IP ${ipSum.ip} (Score ${ipSum.riskScore})`,
      description: `Observed ${ipSum.threatCount} findings (${ipSum.categories.join(', ')}) across ${(ipSum.sourceFiles ?? ['stream.log']).join(', ')}.`,
      indicator_types: [ipSum.recommendedBan ? 'malicious-activity' : 'anomalous-activity'],
      pattern: isV6
        ? `[ipv6-addr:value = '${ipSum.ip}']`
        : `[ipv4-addr:value = '${ipSum.ip}']`,
      pattern_type: 'stix',
      valid_from: validFrom,
      confidence: Math.min(100, Math.round(45 + ipSum.riskScore * 0.45)),
    });

    const relatedFindings = report.findings.filter(
      (f) => f.sourceIp === ipSum.ip && !f.allowlisted && attackPatterns.has(f.mitreId)
    );
    const linkedMitres = new Set<string>();
    for (const f of relatedFindings) {
      if (linkedMitres.has(f.mitreId)) continue;
      linkedMitres.add(f.mitreId);
      const apId = attackPatterns.get(f.mitreId)!;
      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: stableStixUuid('relationship', `${indId}->${apId}`),
        created: nowIso,
        modified: nowIso,
        relationship_type: 'indicates',
        source_ref: indId,
        target_ref: apId,
      });
    }
  }

  const bundle = {
    type: 'bundle',
    id: stableStixUuid('bundle', `${sourceLabel}:${report.summary.totalThreats}:${report.summary.parsedLines}`),
    objects,
  };

  return JSON.stringify(bundle, null, 2);
}
