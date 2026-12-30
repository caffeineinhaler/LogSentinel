import { ALL_CATEGORIES, classifyIpScope, isIpAllowed, normalizeConfig } from './config.ts';
import { correlateEvents, detectCrossServicePivots } from './correlate.ts';
import { classifyIpIntelligence } from './ipIntel.ts';
import { parseLogSources } from './parser.ts';
import { evaluateEventRules } from './rules.ts';
import type {
  AnalysisConfig,
  AnalysisReport,
  Finding,
  IpSummary,
  LogEvent,
  LogSourceInput,
  NarrativePoint,
  Severity,
  ThreatCategory,
  TimelineBucket,
  Verdict,
} from './types.ts';

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function formatBucketLabel(ms: number, spanMs: number): string {
  const d = new Date(ms);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  if (spanMs >= 36 * 3600_000) {
    const month = String(d.getUTCMonth() + 1).padStart(2, '0');
    const day = String(d.getUTCDate()).padStart(2, '0');
    return `${month}-${day} ${hh}:${mm}`;
  }
  if (spanMs < 15 * 60_000) {
    return `${hh}:${mm}:${ss}`;
  }
  return `${hh}:${mm}`;
}

function buildTimeline(events: LogEvent[], findings: Finding[]): TimelineBucket[] {
  const timedEvents = events.filter((e) => e.timestampMs !== null);
  if (timedEvents.length === 0) return [];

  let minMs = Infinity;
  let maxMs = -Infinity;
  for (const ev of timedEvents) {
    const t = ev.timestampMs!;
    if (t < minMs) minMs = t;
    if (t > maxMs) maxMs = t;
  }

  const spanMs = Math.max(1000, maxMs - minMs);
  const bucketCount =
    timedEvents.length === 1 || spanMs <= 1000
      ? 1
      : Math.min(20, Math.max(6, Math.ceil(spanMs / 60_000)));
  const bucketSize = Math.max(1, Math.ceil((spanMs + 1) / bucketCount));

  const buckets: TimelineBucket[] = Array.from({ length: bucketCount }, (_, idx) => {
    const startMs = minMs + idx * bucketSize;
    return {
      bucketStartMs: startMs,
      bucketEndMs: startMs + bucketSize,
      label: formatBucketLabel(startMs, spanMs),
      totalEvents: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      totalThreats: 0,
    };
  });

  for (const ev of timedEvents) {
    const idx = Math.min(
      bucketCount - 1,
      Math.max(0, Math.floor((ev.timestampMs! - minMs) / bucketSize))
    );
    buckets[idx].totalEvents++;
  }

  for (const f of findings) {
    if (f.allowlisted || f.timestampMs === null) continue;
    const idx = Math.min(
      bucketCount - 1,
      Math.max(0, Math.floor((f.timestampMs - minMs) / bucketSize))
    );
    buckets[idx][f.severity]++;
    buckets[idx].totalThreats++;
  }

  return buckets;
}

function buildIpSummaries(
  events: LogEvent[],
  findings: Finding[],
  config: AnalysisConfig
): IpSummary[] {
  interface MutableIpState {
    ip: string;
    totalEvents: number;
    threatCount: number;
    rawRuleCounts: Map<string, number>;
    riskScore: number;
    maxSeverity: Severity;
    categories: Set<ThreatCategory>;
    sourceFiles: Set<string>;
    firstMs: number | null;
    lastMs: number | null;
    firstIso: string;
    lastIso: string;
    allowlisted: boolean;
  }

  const map = new Map<string, MutableIpState>();

  for (const ev of events) {
    const ip = ev.sourceIp || 'local';
    let state = map.get(ip);
    if (!state) {
      state = {
        ip,
        totalEvents: 0,
        threatCount: 0,
        rawRuleCounts: new Map(),
        riskScore: 0,
        maxSeverity: 'low',
        categories: new Set(),
        sourceFiles: new Set(),
        firstMs: ev.timestampMs,
        lastMs: ev.timestampMs,
        firstIso: ev.timestampIso,
        lastIso: ev.timestampIso,
        allowlisted: isIpAllowed(ip, config.allowlistIps),
      };
      map.set(ip, state);
    }

    state.totalEvents++;
    if (ev.sourceFile) state.sourceFiles.add(ev.sourceFile);
    if (ev.timestampMs !== null) {
      if (state.firstMs === null || ev.timestampMs < state.firstMs) {
        state.firstMs = ev.timestampMs;
        state.firstIso = ev.timestampIso;
      }
      if (state.lastMs === null || ev.timestampMs > state.lastMs) {
        state.lastMs = ev.timestampMs;
        state.lastIso = ev.timestampIso;
      }
    }
  }

  for (const f of findings) {
    const state = map.get(f.sourceIp);
    if (!state) continue;
    state.threatCount++;
    state.categories.add(f.category);
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[state.maxSeverity]) {
      state.maxSeverity = f.severity;
    }

    const hits = (state.rawRuleCounts.get(f.ruleId) ?? 0) + 1;
    state.rawRuleCounts.set(f.ruleId, hits);
    const weightFactor = hits === 1 ? 1 : hits <= 3 ? 0.5 : 0.2;
    state.riskScore += Math.round(f.score * weightFactor);
  }

  const summaries: IpSummary[] = [];
  for (const st of map.values()) {
    if (st.threatCount === 0 && st.ip === 'local') continue;
    const cappedScore = Math.min(500, st.riskScore);
    summaries.push({
      ip: st.ip,
      ipScope: classifyIpScope(st.ip),
      ipIntel: classifyIpIntelligence(st.ip).label,
      totalEvents: st.totalEvents,
      threatCount: st.threatCount,
      riskScore: cappedScore,
      maxSeverity: st.maxSeverity,
      categories: Array.from(st.categories),
      sourceFiles: Array.from(st.sourceFiles),
      firstSeenIso: st.firstIso,
      lastSeenIso: st.lastIso,
      allowlisted: st.allowlisted,
      recommendedBan:
        !st.allowlisted && st.ip !== 'local' && cappedScore >= config.autoBanScore,
    });
  }

  summaries.sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    if (b.threatCount !== a.threatCount) return b.threatCount - a.threatCount;
    return b.totalEvents - a.totalEvents;
  });

  return summaries;
}

function computeVerdict(
  activeFindings: Finding[],
  flaggedIps: number,
  compromiseDetected: boolean
): Verdict {
  if (compromiseDetected) return 'compromise_suspected';
  const criticalCount = activeFindings.filter((f) => f.severity === 'critical').length;
  if (criticalCount > 0 || flaggedIps >= 3 || activeFindings.length >= 10) {
    return 'under_attack';
  }
  if (activeFindings.length > 0) return 'suspicious';
  return 'clean';
}

function buildIncidentNarrative(
  activeFindings: Finding[],
  ipSummaries: IpSummary[],
  compromiseDetected: boolean,
  allowlistedEvents: number
): NarrativePoint[] {
  if (activeFindings.length === 0) {
    return [
      {
        severity: 'clean',
        title: 'No malicious behavior detected',
        detail:
          allowlistedEvents > 0
            ? `All parsed requests matched normal baseline behavior (${allowlistedEvents} events came from allowlisted trusted hosts).`
            : 'All parsed log events fell below configured threat thresholds with no exploit payloads detected.',
        action: 'No immediate firewall or credential action required.',
      },
    ];
  }

  const points: NarrativePoint[] = [];

  if (compromiseDetected) {
    const comp = activeFindings.find((f) => f.impactTag === 'auth_compromised');
    if (comp) {
      points.push({
        severity: 'critical',
        title: `Possible SSH Account Takeover from ${comp.sourceIp}`,
        detail: comp.plainSummary,
        action:
          'Rotate the targeted account password/SSH keys, check active sessions (`who` / `last`), and ban the IP.',
      });
    }
  }

  const pivot = activeFindings.find((f) => f.category === 'cross_service_pivot');
  if (pivot) {
    points.push({
      severity: 'critical',
      title: `Cross-Service Attack Campaign (${pivot.sourceIp})`,
      detail: pivot.plainSummary,
      action: pivot.remediation,
    });
  }

  const secretLeaks = activeFindings.filter((f) => f.category === 'secret_leak');
  if (secretLeaks.length > 0) {
    points.push({
      severity: 'high',
      title: `${secretLeaks.length} Secret / Token Leak${secretLeaks.length > 1 ? 's' : ''} Logged`,
      detail: secretLeaks[0].plainSummary,
      action: secretLeaks[0].remediation,
    });
  }

  const backendHits = activeFindings.filter(
    (f) => f.impactTag === 'potential_hit' || f.impactTag === 'server_error'
  );
  if (backendHits.length > 0) {
    const topHit = backendHits[0];
    const ips = Array.from(new Set(backendHits.map((f) => f.sourceIp)));
    points.push({
      severity: 'critical',
      title: `${backendHits.length} Web Exploit Payload${backendHits.length > 1 ? 's' : ''} Reached Application`,
      detail: `Payloads from ${ips.slice(0, 3).join(', ')} triggered HTTP ${topHit.httpStatus ?? '200/500'} responses (e.g., ${topHit.ruleName}).`,
      action:
        'Prioritize inspecting application logs around these timestamps before noisy 404 scans.',
    });
  }

  const bfFindings = activeFindings.filter(
    (f) =>
      (f.category === 'ssh_bruteforce' || f.category === 'credential_stuffing') &&
      f.impactTag !== 'auth_compromised'
  );
  if (bfFindings.length > 0) {
    const ips = Array.from(new Set(bfFindings.map((f) => f.sourceIp)));
    points.push({
      severity: 'high',
      title: `Automated Authentication Guessing (${ips.length} source${ips.length > 1 ? 's' : ''})`,
      detail: `Blocked password-guessing and multi-user credential stuffing bursts originating from ${ips.slice(0, 3).join(', ')}.`,
      action: 'Apply the generated Fail2Ban or UFW rules and enforce key-only SSH login.',
    });
  }

  const reconOrBlocked = activeFindings.filter(
    (f) => f.category === 'scanner_probe' || f.impactTag === 'blocked'
  );
  const banCandidates = ipSummaries.filter((s) => s.recommendedBan);
  if (reconOrBlocked.length > 0 || banCandidates.length > 0) {
    points.push({
      severity: banCandidates.length > 0 ? 'medium' : 'low',
      title:
        banCandidates.length > 0
          ? `${banCandidates.length} IP${banCandidates.length > 1 ? 's' : ''} Recommended for Edge Blocking`
          : 'Automated Vulnerability & Directory Scanning Observed',
      detail: `${reconOrBlocked.length} automated probes and blocked payloads were logged across ${ipSummaries.filter((i) => !i.allowlisted && i.threatCount > 0).length} external sources.`,
      action:
        banCandidates.length > 0
          ? 'Copy or download the ready-to-run UFW, Fail2Ban, or Cloudflare blocklist.'
          : 'Keep monitoring or lower Auto-Ban Score in Parameters if you want stricter blocking.',
    });
  }

  return points.slice(0, 4);
}

export function isUrgentFinding(f: Finding): boolean {
  return (
    !f.allowlisted &&
    (f.severity === 'critical' ||
      f.impactTag === 'potential_hit' ||
      f.impactTag === 'server_error' ||
      f.impactTag === 'auth_compromised' ||
      f.impactTag === 'secret_exposed' ||
      f.category === 'cross_service_pivot')
  );
}

/**
 * Reconstructs a chronological Kill-Chain story for a single attacker IP.
 */
export function buildIpDossier(findings: Finding[], ip: string): Finding[] {
  return findings
    .filter((f) => f.sourceIp === ip)
    .sort((a, b) => {
      if (a.timestampMs !== null && b.timestampMs !== null && a.timestampMs !== b.timestampMs) {
        return a.timestampMs - b.timestampMs;
      }
      return a.lineNumber - b.lineNumber;
    });
}

export function analyzeLogSources(
  sources: LogSourceInput[],
  partialConfig?: Partial<AnalysisConfig>,
  referenceYear?: number
): AnalysisReport {
  const start = performance.now();
  const config = normalizeConfig(partialConfig);
  const warnings: string[] = [];

  const parsed = parseLogSources(
    sources,
    config.format,
    config.maxInputBytes,
    referenceYear,
    config.customMapping
  );

  if (parsed.truncatedBytes) {
    warnings.push(
      `Input exceeded ${(config.maxInputBytes / (1024 * 1024)).toFixed(1)} MB limit and was safely truncated.`
    );
  }
  if (parsed.malformedLines > 0 && parsed.parsedLines === 0) {
    warnings.push(
      'No log lines matched built-in formats. Use the Visual Format Mapper in Investigate or adjust Parser Format.'
    );
  }

  const ruleResult = evaluateEventRules(parsed.events, config);
  const corrResult = correlateEvents(parsed.events, config);
  const baseFindings = [...corrResult.findings, ...ruleResult.findings];
  const pivotFindings = detectCrossServicePivots(baseFindings, parsed.events, config);

  warnings.push(...ruleResult.warnings, ...corrResult.warnings);

  const allFindings = [...pivotFindings, ...baseFindings];
  allFindings.sort((a, b) => {
    if (a.allowlisted !== b.allowlisted) return a.allowlisted ? 1 : -1;
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.lineNumber - b.lineNumber;
  });

  const activeFindings = allFindings.filter((f) => !f.allowlisted);
  const allowlistedEvents = parsed.events.filter((e) =>
    isIpAllowed(e.sourceIp, config.allowlistIps)
  ).length;

  const categoryCounts: Record<ThreatCategory, number> = {
    ssh_bruteforce: 0,
    credential_stuffing: 0,
    sqli: 0,
    path_traversal: 0,
    xss_probe: 0,
    command_injection: 0,
    ssrf_probe: 0,
    secret_leak: 0,
    idor_enumeration: 0,
    auth_anomaly: 0,
    cross_service_pivot: 0,
    scanner_probe: 0,
    rate_burst: 0,
    statistical_anomaly: 0,
    privilege_escalation: 0,
    custom_rule: 0,
  };
  for (const cat of ALL_CATEGORIES) {
    categoryCounts[cat] = 0;
  }

  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let urgentCount = 0;

  for (const f of activeFindings) {
    categoryCounts[f.category]++;
    if (f.severity === 'critical') criticalCount++;
    else if (f.severity === 'high') highCount++;
    else if (f.severity === 'medium') mediumCount++;
    else lowCount++;
    if (isUrgentFinding(f)) urgentCount++;
  }

  const ipSummaries = buildIpSummaries(parsed.events, allFindings, config);
  const timeline = buildTimeline(parsed.events, allFindings);

  const flaggedIps = ipSummaries.filter((ip) => !ip.allowlisted && ip.threatCount > 0).length;
  const recommendedBans = ipSummaries.filter((ip) => ip.recommendedBan).length;
  const uniqueIps = new Set(parsed.events.map((e) => e.sourceIp).filter((ip) => ip !== 'local')).size;

  const truncatedFindings = allFindings.length > config.maxFindings;
  const findings = truncatedFindings
    ? allFindings.slice(0, config.maxFindings)
    : allFindings;

  const verdict = computeVerdict(activeFindings, flaggedIps, corrResult.compromiseDetected);
  const narrative = buildIncidentNarrative(
    activeFindings,
    ipSummaries,
    corrResult.compromiseDetected,
    allowlistedEvents
  );
  const durationMs = Math.max(0.1, Number((performance.now() - start).toFixed(2)));

  return {
    summary: {
      totalLines: parsed.totalLines,
      parsedLines: parsed.parsedLines,
      malformedLines: parsed.malformedLines,
      allowlistedEvents,
      totalThreats: activeFindings.length,
      urgentCount,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      uniqueIps,
      flaggedIps,
      recommendedBans,
      durationMs,
      detectedFormat: parsed.detectedFormat,
      sourceFiles: parsed.sourceFiles,
      truncatedFindings,
      verdict,
    },
    narrative,
    findings,
    ipSummaries,
    timeline,
    unparsedSamples: parsed.unparsedSamples,
    categoryCounts,
    configUsed: config,
    warnings,
  };
}

export function analyzeLogs(
  rawText: string,
  partialConfig?: Partial<AnalysisConfig>,
  referenceYear?: number
): AnalysisReport {
  return analyzeLogSources(
    [{ name: 'input.log', content: rawText }],
    partialConfig,
    referenceYear
  );
}
