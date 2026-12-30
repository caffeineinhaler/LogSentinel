import { readFileSync } from 'node:fs';
import { analyzeLogs } from '../src/engine/analyzer.ts';
import { CONFIG_PRESETS, type ConfigPresetId } from '../src/engine/config.ts';
import { generateMitigations } from '../src/engine/mitigate.ts';
import { generateMarkdownReport } from '../src/engine/reportExport.ts';
import type { AnalysisConfig, LogFormat, MitigationFormat } from '../src/engine/types.ts';

function printHelp(): void {
  console.log(`LogSentinel CLI — Fast Auth, Firewall & Web Log Threat Detector

Usage:
  npm run cli -- <logfile> [options]
  cat /var/log/auth.log | npm run cli -- [options]

Options:
  --format <auto|nginx|ssh_auth|ufw|jsonl>  Log parser mode (default: auto)
  --preset <balanced|strict|relaxed>        Threshold preset (default: balanced)
  --threshold <number>                      SSH brute-force attempt threshold
  --window <seconds>                        SSH brute-force sliding window (sec)
  --allow <ip1,ip2,...>                     Comma-separated allowlist IPs/CIDRs
  --mitigate <ufw|fail2ban|nginx|iptables|json>
                                            Print generated mitigation rules
  --markdown                                Print Executive Markdown Incident Report
  --json                                    Output full JSON analysis report
  --fail-on-threat                          Exit with code 2 if active threats found
  -h, --help                                Show help
`);
}

function readStdin(): string {
  return readFileSync(0, 'utf8');
}

function main(): void {
  const args = process.argv.slice(2);
  let filePath: string | null = null;
  let format: LogFormat = 'auto';
  let preset: ConfigPresetId = 'balanced';
  let threshold: number | undefined;
  let windowSec: number | undefined;
  let allowIps: string[] | undefined;
  let mitigateFormat: MitigationFormat | null = null;
  let jsonOutput = false;
  let markdownOutput = false;
  let failOnThreat = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '-h' || arg === '--help') {
      printHelp();
      return;
    } else if (arg === '--format' && args[i + 1]) {
      format = args[++i] as LogFormat;
    } else if (arg === '--preset' && args[i + 1]) {
      const candidate = args[++i] as ConfigPresetId;
      if (candidate in CONFIG_PRESETS) preset = candidate;
    } else if (arg === '--threshold' && args[i + 1]) {
      threshold = Number(args[++i]);
    } else if (arg === '--window' && args[i + 1]) {
      windowSec = Number(args[++i]);
    } else if (arg === '--allow' && args[i + 1]) {
      allowIps = args[++i].split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg === '--mitigate' && args[i + 1]) {
      mitigateFormat = args[++i] as MitigationFormat;
    } else if (arg === '--json') {
      jsonOutput = true;
    } else if (arg === '--markdown') {
      markdownOutput = true;
    } else if (arg === '--fail-on-threat') {
      failOnThreat = true;
    } else if (!arg.startsWith('-') && !filePath) {
      filePath = arg;
    }
  }

  let rawText = '';
  if (filePath) {
    rawText = readFileSync(filePath, 'utf8');
  } else if (!process.stdin.isTTY) {
    rawText = readStdin();
  } else {
    printHelp();
    process.exitCode = 1;
    return;
  }

  const config: Partial<AnalysisConfig> = {
    ...CONFIG_PRESETS[preset].overrides,
    format,
  };
  if (threshold !== undefined && Number.isFinite(threshold)) {
    config.bruteForceThreshold = threshold;
  }
  if (windowSec !== undefined && Number.isFinite(windowSec)) {
    config.bruteForceWindowSec = windowSec;
  }
  if (allowIps !== undefined) {
    config.allowlistIps = allowIps;
  }

  const report = analyzeLogs(rawText, config);

  if (jsonOutput) {
    console.log(JSON.stringify(report, null, 2));
  } else if (markdownOutput) {
    console.log(generateMarkdownReport(report, filePath ?? 'stdin'));
  } else {
    const s = report.summary;
    console.log(
      `LogSentinel Report | Verdict: ${s.verdict.toUpperCase()} | Format: ${s.detectedFormat} | Analyzed ${s.parsedLines}/${s.totalLines} lines in ${s.durationMs}ms`
    );
    console.log(
      `Threats: ${s.totalThreats} (Critical: ${s.criticalCount}, High: ${s.highCount}, Medium: ${s.mediumCount}, Low: ${s.lowCount}) | Flagged IPs: ${s.flaggedIps} | Recommended Bans: ${s.recommendedBans}`
    );

    if (report.findings.length > 0) {
      console.log('\nTop Findings:');
      for (const f of report.findings.slice(0, 15)) {
        const tag = f.allowlisted ? '[ALLOWLISTED]' : `[${f.severity.toUpperCase()}]`;
        console.log(
          `  ${tag} L${f.lineNumber} | ${f.sourceIp} | ${f.ruleName} (${f.mitreId}) — ${f.plainSummary}`
        );
      }
    }

    if (mitigateFormat) {
      console.log('\nGenerated Mitigation Rules:\n');
      console.log(
        generateMitigations(report.ipSummaries, mitigateFormat, report.configUsed.bantimeSec)
      );
    }
  }

  if (failOnThreat && report.summary.totalThreats > 0) {
    process.exitCode = 2;
  }
}

main();
