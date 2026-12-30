import { openSync, readFileSync, readSync, closeSync, statSync, watchFile, unwatchFile } from 'node:fs';
import { basename } from 'node:path';
import { analyzeLogSources } from '../src/engine/analyzer.ts';
import { CONFIG_PRESETS, type ConfigPresetId } from '../src/engine/config.ts';
import { generateMitigations } from '../src/engine/mitigate.ts';
import {
  generateMarkdownReport,
  generateSarifReport,
  redactLogText,
} from '../src/engine/reportExport.ts';
import type {
  AnalysisConfig,
  LogFormat,
  LogSourceInput,
  MitigationFormat,
} from '../src/engine/types.ts';

function printHelp(): void {
  console.log(`LogSentinel CLI — Fast Auth, Firewall & Web Log Threat Detector

Usage:
  npm run cli -- <logfile1> [logfile2 ...] [options]
  cat /var/log/auth.log | npm run cli -- [options]

Options:
  --format <auto|nginx|ssh_auth|ufw|cloudflare|aws_alb|caddy|apache_error|journald|jsonl>
  --preset <balanced|strict|relaxed>        Threshold preset (default: balanced)
  --threshold <number>                      SSH brute-force attempt threshold
  --window <seconds>                        SSH brute-force sliding window (sec)
  --allow <ip1,ip2,...>                     Comma-separated allowlist IPs/CIDRs
  --mitigate <ufw|fail2ban|cloudflare|nginx|htaccess|remediate_sh|rollback_sh|iptables|json>
                                            Print generated mitigation rules
  --markdown                                Print Executive Markdown Incident Report
  --sarif                                   Print SARIF v2.1.0 security report
  --json                                    Output full JSON analysis report
  --redact                                  Redact IPs & secrets from logs and exit
  --watch                                   Tail a log file continuously for live alerts
  --fail-on-threat                          Exit with code 2 if active threats found
  -h, --help                                Show help
`);
}

function readStdin(): string {
  return readFileSync(0, 'utf8');
}

function runWatchMode(filePath: string, config: Partial<AnalysisConfig>): void {
  let offset = 0;
  try {
    offset = statSync(filePath).size;
  } catch (err) {
    console.error(`Cannot watch "${filePath}":`, (err as Error).message);
    process.exitCode = 1;
    return;
  }

  console.log(`[LogSentinel Watch] Tailing ${filePath} (press Ctrl+C to stop)...`);
  let buffer = '';

  const poll = () => {
    try {
      const size = statSync(filePath).size;
      if (size < offset) offset = 0; // log rotated
      if (size === offset) return;

      const delta = size - offset;
      const fd = openSync(filePath, 'r');
      const buf = Buffer.alloc(delta);
      readSync(fd, buf, 0, delta, offset);
      closeSync(fd);
      offset = size;

      buffer += buf.toString('utf8');
      const lastNewline = buffer.lastIndexOf('\n');
      if (lastNewline === -1) return;

      const completeChunk = buffer.slice(0, lastNewline + 1);
      buffer = buffer.slice(lastNewline + 1);

      const report = analyzeLogSources(
        [{ name: basename(filePath), content: completeChunk }],
        config
      );
      for (const f of report.findings) {
        if (f.allowlisted) continue;
        console.log(
          `[${new Date().toISOString()}] [${f.severity.toUpperCase()}] ${f.sourceIp} | ${f.ruleName} — ${f.plainSummary}`
        );
      }
    } catch {
      // Ignore transient rotation read glitches
    }
  };

  watchFile(filePath, { interval: 750 }, poll);
  process.on('SIGINT', () => {
    unwatchFile(filePath, poll);
    process.exit(0);
  });
}

function main(): void {
  const args = process.argv.slice(2);
  const filePaths: string[] = [];
  let format: LogFormat = 'auto';
  let preset: ConfigPresetId = 'balanced';
  let threshold: number | undefined;
  let windowSec: number | undefined;
  let allowIps: string[] | undefined;
  let mitigateFormat: MitigationFormat | null = null;
  let jsonOutput = false;
  let markdownOutput = false;
  let sarifOutput = false;
  let redactOutput = false;
  let watchMode = false;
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
    } else if (arg === '--sarif') {
      sarifOutput = true;
    } else if (arg === '--redact') {
      redactOutput = true;
    } else if (arg === '--watch') {
      watchMode = true;
    } else if (arg === '--fail-on-threat') {
      failOnThreat = true;
    } else if (!arg.startsWith('-')) {
      filePaths.push(arg);
    }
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

  if (watchMode) {
    if (filePaths.length === 0) {
      console.error('--watch requires a file path.');
      process.exitCode = 1;
      return;
    }
    runWatchMode(filePaths[0], config);
    return;
  }

  const sources: LogSourceInput[] = [];
  if (filePaths.length > 0) {
    for (const fp of filePaths) {
      sources.push({ name: basename(fp), content: readFileSync(fp, 'utf8') });
    }
  } else if (!process.stdin.isTTY) {
    sources.push({ name: 'stdin', content: readStdin() });
  } else {
    printHelp();
    process.exitCode = 1;
    return;
  }

  if (redactOutput) {
    console.log(redactLogText(sources.map((s) => s.content).join('\n')));
    return;
  }

  const report = analyzeLogSources(sources, config);

  if (jsonOutput) {
    console.log(JSON.stringify(report, null, 2));
  } else if (sarifOutput) {
    console.log(generateSarifReport(report));
  } else if (markdownOutput) {
    console.log(generateMarkdownReport(report, sources.map((s) => s.name).join(' + ')));
  } else {
    const s = report.summary;
    console.log(
      `LogSentinel Report | Verdict: ${s.verdict.toUpperCase()} | Format: ${s.detectedFormat} | Analyzed ${s.parsedLines}/${s.totalLines} lines in ${s.durationMs}ms`
    );
    console.log(
      `Threats: ${s.totalThreats} (Urgent: ${s.urgentCount}, Crit: ${s.criticalCount}, High: ${s.highCount}, Med: ${s.mediumCount}, Low: ${s.lowCount}) | Flagged IPs: ${s.flaggedIps} | Recommended Bans: ${s.recommendedBans}`
    );

    if (report.findings.length > 0) {
      console.log('\nTop Findings:');
      for (const f of report.findings.slice(0, 15)) {
        const tag = f.allowlisted ? '[ALLOWLISTED]' : `[${f.severity.toUpperCase()}]`;
        console.log(
          `  ${tag} ${f.sourceFile}:L${f.lineNumber} | ${f.sourceIp} | ${f.ruleName} (${f.mitreId}) — ${f.plainSummary}`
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
