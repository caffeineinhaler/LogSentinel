import { classifyIpScope, isIpAllowed } from './config.ts';
import type { AnalysisConfig, Finding, LogEvent } from './types.ts';

interface IpBucket {
  ip: string;
  events: LogEvent[];
}

function groupEventsByIp(events: LogEvent[]): IpBucket[] {
  const map = new Map<string, LogEvent[]>();
  for (const ev of events) {
    if (!ev.sourceIp || ev.sourceIp === 'local') continue;
    let list = map.get(ev.sourceIp);
    if (!list) {
      list = [];
      map.set(ev.sourceIp, list);
    }
    list.push(ev);
  }
  const buckets: IpBucket[] = [];
  for (const [ip, list] of map.entries()) {
    list.sort((a, b) => {
      if (a.timestampMs !== null && b.timestampMs !== null && a.timestampMs !== b.timestampMs) {
        return a.timestampMs - b.timestampMs;
      }
      return a.lineNumber - b.lineNumber;
    });
    buckets.push({ ip, events: list });
  }
  return buckets;
}

/**
 * Runs O(N) two-pointer sliding-window correlation across grouped per-IP event streams.
 */
export function correlateEvents(
  events: LogEvent[],
  config: AnalysisConfig
): { findings: Finding[]; warnings: string[]; compromiseDetected: boolean } {
  const buckets = groupEventsByIp(events);
  const findings: Finding[] = [];
  const warnings: string[] = [];
  let compromiseDetected = false;
  let seq = 1;

  const missingTsCount = events.filter((e) => e.timestampMs === null).length;
  if (missingTsCount > 0 && missingTsCount === events.length && events.length > 0) {
    warnings.push(
      'No parseable timestamps found; time-window correlation rules were skipped.'
    );
  }

  for (const { ip, events: ipEvents } of buckets) {
    const allowlisted = isIpAllowed(ip, config.allowlistIps);
    const ipScope = classifyIpScope(ip);

    // 1. SSH / Auth Brute-Force
    const authFailEvents = ipEvents.filter(
      (e) =>
        e.timestampMs !== null &&
        (e.sshOutcome === 'failed' || e.sshOutcome === 'invalid_user')
    );
    const authAcceptedEvents = ipEvents.filter(
      (e) => e.timestampMs !== null && e.sshOutcome === 'accepted'
    );

    if (config.enabledRules.ssh_bruteforce && authFailEvents.length >= config.bruteForceThreshold) {
      const windowMs = config.bruteForceWindowSec * 1000;
      let left = 0;
      let activeBurst: {
        startEvent: LogEvent;
        endEvent: LogEvent;
        maxWindowCount: number;
        totalAttempts: number;
        usernames: Set<string>;
      } | null = null;

      const flushBruteForceBurst = () => {
        if (!activeBurst) return;
        const burstEndMs = activeBurst.endEvent.timestampMs!;
        const burstStartMs = activeBurst.startEvent.timestampMs!;
        const matchedAccept = authAcceptedEvents.find(
          (acc) =>
            acc.timestampMs !== null &&
            acc.timestampMs >= burstStartMs &&
            acc.timestampMs <= burstEndMs + windowMs * 5
        );
        const followedByAccept = Boolean(matchedAccept);
        if (followedByAccept && !allowlisted) {
          compromiseDetected = true;
        }
        const severity = followedByAccept
          ? 'critical'
          : activeBurst.totalAttempts >= config.bruteForceThreshold * 2
            ? 'critical'
            : 'high';
        const spanSec = Math.max(1, Math.round((burstEndMs - burstStartMs) / 1000));
        const userList = Array.from(activeBurst.usernames).slice(0, 5).join(', ');
        findings.push({
          id: `CORR-BF-${seq++}`,
          lineNumber: activeBurst.startEvent.lineNumber,
          endLineNumber: activeBurst.endEvent.lineNumber,
          timestampMs: activeBurst.startEvent.timestampMs,
          timestampIso: activeBurst.startEvent.timestampIso,
          sourceIp: ip,
          ipScope,
          category: 'ssh_bruteforce',
          ruleId: 'CORR-SSH-001',
          ruleName: followedByAccept
            ? 'SSH Brute-Force Followed by Login Success'
            : 'SSH Authentication Brute-Force Burst',
          mitreId: 'T1110.001',
          mitreName: 'Brute Force: Password Guessing',
          severity,
          score: config.severityWeights[severity] + (followedByAccept ? 20 : 0),
          evidence: `${activeBurst.totalAttempts} failed logins in ${spanSec}s (peak ${activeBurst.maxWindowCount}/${config.bruteForceWindowSec}s${userList ? `; targets: ${userList}` : ''})`,
          plainSummary: followedByAccept
            ? `IP ${ip} guessed passwords ${activeBurst.totalAttempts} times and then successfully logged in as "${matchedAccept?.username ?? 'user'}" — likely account takeover.`
            : `IP ${ip} rapidly guessed SSH passwords ${activeBurst.totalAttempts} times within ${spanSec} seconds.`,
          description: followedByAccept
            ? 'High-velocity failed SSH login attempts were followed by an accepted login from the same IP—possible credential compromise.'
            : `Source exceeded ${config.bruteForceThreshold} failed authentication attempts within ${config.bruteForceWindowSec}s.`,
          remediation: followedByAccept
            ? 'Immediately terminate active sessions for the accepted user, rotate SSH keys/passwords, and ban source IP.'
            : 'Block source IP via Fail2Ban/UFW, disable SSH password auth, and enforce key-only login.',
          matchedText: ip,
          impactTag: followedByAccept ? 'auth_compromised' : 'auth_failed',
          eventCount: activeBurst.totalAttempts,
          rawSnippet: activeBurst.endEvent.rawLine,
          allowlisted,
        });
        activeBurst = null;
      };

      for (let right = 0; right < authFailEvents.length; right++) {
        const cur = authFailEvents[right];
        const curMs = cur.timestampMs!;
        while (curMs - authFailEvents[left].timestampMs! > windowMs) {
          left++;
        }
        const windowCount = right - left + 1;
        if (windowCount >= config.bruteForceThreshold) {
          if (
            activeBurst &&
            curMs - activeBurst.endEvent.timestampMs! <= windowMs
          ) {
            activeBurst.endEvent = cur;
            activeBurst.maxWindowCount = Math.max(activeBurst.maxWindowCount, windowCount);
            activeBurst.totalAttempts++;
            if (cur.username) activeBurst.usernames.add(cur.username);
          } else {
            flushBruteForceBurst();
            const usernames = new Set<string>();
            for (let k = left; k <= right; k++) {
              const u = authFailEvents[k].username;
              if (u) usernames.add(u);
            }
            activeBurst = {
              startEvent: authFailEvents[left],
              endEvent: cur,
              maxWindowCount: windowCount,
              totalAttempts: windowCount,
              usernames,
            };
          }
        } else if (
          activeBurst &&
          curMs - activeBurst.endEvent.timestampMs! > windowMs
        ) {
          flushBruteForceBurst();
        }
      }
      flushBruteForceBurst();
    }

    // 2. Credential Stuffing
    if (
      config.enabledRules.credential_stuffing &&
      authFailEvents.length >= config.credentialStuffingUniqueUsers
    ) {
      const windowMs = config.bruteForceWindowSec * 1000;
      let left = 0;
      const userCounts = new Map<string, number>();
      let bestEvent: LogEvent | null = null;
      let bestUsers: string[] = [];

      for (let right = 0; right < authFailEvents.length; right++) {
        const cur = authFailEvents[right];
        const curMs = cur.timestampMs!;
        if (cur.username) {
          userCounts.set(cur.username, (userCounts.get(cur.username) ?? 0) + 1);
        }
        while (curMs - authFailEvents[left].timestampMs! > windowMs) {
          const leftUser = authFailEvents[left].username;
          if (leftUser) {
            const c = (userCounts.get(leftUser) ?? 1) - 1;
            if (c <= 0) userCounts.delete(leftUser);
            else userCounts.set(leftUser, c);
          }
          left++;
        }
        if (userCounts.size >= config.credentialStuffingUniqueUsers && userCounts.size > bestUsers.length) {
          bestUsers = Array.from(userCounts.keys());
          bestEvent = cur;
        }
      }

      if (bestEvent && bestUsers.length >= config.credentialStuffingUniqueUsers) {
        findings.push({
          id: `CORR-CS-${seq++}`,
          lineNumber: authFailEvents[0].lineNumber,
          endLineNumber: bestEvent.lineNumber,
          timestampMs: authFailEvents[0].timestampMs,
          timestampIso: authFailEvents[0].timestampIso,
          sourceIp: ip,
          ipScope,
          category: 'credential_stuffing',
          ruleId: 'CORR-SSH-002',
          ruleName: 'Multi-Account Credential Stuffing / Enumeration',
          mitreId: 'T1110.004',
          mitreName: 'Brute Force: Credential Stuffing',
          severity: 'high',
          score: config.severityWeights.high,
          evidence: `Targeted ${bestUsers.length} distinct usernames (${bestUsers.slice(0, 6).join(', ')}${bestUsers.length > 6 ? ', …' : ''}) within ${config.bruteForceWindowSec}s`,
          plainSummary: `Automated bot from ${ip} tested passwords across ${bestUsers.length} different user accounts (${bestUsers.slice(0, 3).join(', ')}…).`,
          description:
            'Single source systematically probed multiple distinct user accounts, indicative of dictionary or credential-stuffing automation.',
          remediation:
            'Enforce rate limiting per source IP, disable root/password SSH login, and audit listed accounts.',
          matchedText: bestEvent.username ?? ip,
          impactTag: 'auth_failed',
          eventCount: authFailEvents.length,
          rawSnippet: bestEvent.rawLine,
          allowlisted,
        });
      }
    }

    // 3. HTTP Rate Burst / Micro-DDoS
    const httpTimedEvents = ipEvents.filter(
      (e) => e.timestampMs !== null && (e.format === 'nginx' || e.method !== undefined)
    );
    if (config.enabledRules.rate_burst && httpTimedEvents.length >= config.burstThreshold) {
      const windowMs = config.burstWindowSec * 1000;
      let left = 0;
      let maxWindow = 0;
      let peakStart: LogEvent | null = null;
      let peakEnd: LogEvent | null = null;

      for (let right = 0; right < httpTimedEvents.length; right++) {
        const cur = httpTimedEvents[right];
        const curMs = cur.timestampMs!;
        while (curMs - httpTimedEvents[left].timestampMs! > windowMs) {
          left++;
        }
        const count = right - left + 1;
        if (count >= config.burstThreshold && count > maxWindow) {
          maxWindow = count;
          peakStart = httpTimedEvents[left];
          peakEnd = cur;
        }
      }

      if (peakStart && peakEnd && maxWindow >= config.burstThreshold) {
        const severity = maxWindow >= config.burstThreshold * 2 ? 'high' : 'medium';
        findings.push({
          id: `CORR-BURST-${seq++}`,
          lineNumber: peakStart.lineNumber,
          endLineNumber: peakEnd.lineNumber,
          timestampMs: peakStart.timestampMs,
          timestampIso: peakStart.timestampIso,
          sourceIp: ip,
          ipScope,
          category: 'rate_burst',
          ruleId: 'CORR-HTTP-001',
          ruleName: 'HTTP Request Rate Burst / Flood',
          mitreId: 'T1498',
          mitreName: 'Network Denial of Service',
          severity,
          score: config.severityWeights[severity],
          evidence: `${maxWindow} requests within ${config.burstWindowSec}s (threshold: ${config.burstThreshold})`,
          plainSummary: `IP ${ip} sent a flood of ${maxWindow} HTTP requests in under ${config.burstWindowSec} seconds.`,
          description:
            'Abnormal short-window request spike from a single IP consistent with aggressive scraping, fuzzing, or L7 DoS.',
          remediation:
            'Apply Nginx limit_req_zone or edge WAF rate-limiting rules for bursty clients.',
          matchedText: ip,
          impactTag: 'observed',
          eventCount: maxWindow,
          rawSnippet: peakEnd.rawLine,
          allowlisted,
        });
      }
    }

    // 4. Web Directory / 404 Recon Burst
    const recon4xxEvents = httpTimedEvents.filter(
      (e) => e.status === 404 || e.status === 403 || e.status === 401
    );
    if (
      config.enabledRules.scanner_probe &&
      recon4xxEvents.length >= config.scanner404Threshold
    ) {
      const windowMs = config.scannerWindowSec * 1000;
      let left = 0;
      const pathCounts = new Map<string, number>();
      let bestStart: LogEvent | null = null;
      let bestEnd: LogEvent | null = null;
      let maxDistinct = 0;

      for (let right = 0; right < recon4xxEvents.length; right++) {
        const cur = recon4xxEvents[right];
        const curMs = cur.timestampMs!;
        const p = cur.path ?? '/';
        pathCounts.set(p, (pathCounts.get(p) ?? 0) + 1);

        while (curMs - recon4xxEvents[left].timestampMs! > windowMs) {
          const lp = recon4xxEvents[left].path ?? '/';
          const c = (pathCounts.get(lp) ?? 1) - 1;
          if (c <= 0) pathCounts.delete(lp);
          else pathCounts.set(lp, c);
          left++;
        }

        if (pathCounts.size >= config.scanner404Threshold && pathCounts.size > maxDistinct) {
          maxDistinct = pathCounts.size;
          bestStart = recon4xxEvents[left];
          bestEnd = cur;
        }
      }

      if (bestStart && bestEnd && maxDistinct >= config.scanner404Threshold) {
        findings.push({
          id: `CORR-SCAN-${seq++}`,
          lineNumber: bestStart.lineNumber,
          endLineNumber: bestEnd.lineNumber,
          timestampMs: bestStart.timestampMs,
          timestampIso: bestStart.timestampIso,
          sourceIp: ip,
          ipScope,
          category: 'scanner_probe',
          ruleId: 'CORR-HTTP-002',
          ruleName: 'Directory Fuzzing / 4xx Enumeration Burst',
          mitreId: 'T1595.003',
          mitreName: 'Active Scanning: Wordlist Scanning',
          severity: 'medium',
          score: config.severityWeights.medium,
          evidence: `${maxDistinct} distinct 401/403/404 paths probed in ${config.scannerWindowSec}s`,
          plainSummary: `Automated crawler from ${ip} hunted for hidden files across ${maxDistinct} missing URLs.`,
          description:
            'Rapid enumeration of missing or forbidden routes indicative of directory brute-forcing (Gobuster/DirBuster/Nuclei).',
          remediation:
            'Enable Fail2Ban nginx-botsearch filter or return rate-limited 429 responses on repeated 404 bursts.',
          matchedText: bestEnd.path ?? ip,
          impactTag: 'blocked',
          eventCount: recon4xxEvents.length,
          rawSnippet: bestEnd.rawLine,
          allowlisted,
        });
      }
    }

    // 5. UFW Firewall Port Sweep Detection
    const ufwEvents = ipEvents.filter(
      (e) => e.format === 'ufw' && e.timestampMs !== null && e.dstPort !== undefined
    );
    const ufwPortThreshold = Math.max(4, Math.min(config.scanner404Threshold, 10));
    if (config.enabledRules.scanner_probe && ufwEvents.length >= ufwPortThreshold) {
      const windowMs = config.scannerWindowSec * 1000;
      let left = 0;
      const portCounts = new Map<number, number>();
      let bestStart: LogEvent | null = null;
      let bestEnd: LogEvent | null = null;
      let maxPorts = 0;

      for (let right = 0; right < ufwEvents.length; right++) {
        const cur = ufwEvents[right];
        const curMs = cur.timestampMs!;
        const dpt = cur.dstPort!;
        portCounts.set(dpt, (portCounts.get(dpt) ?? 0) + 1);

        while (curMs - ufwEvents[left].timestampMs! > windowMs) {
          const ldpt = ufwEvents[left].dstPort!;
          const c = (portCounts.get(ldpt) ?? 1) - 1;
          if (c <= 0) portCounts.delete(ldpt);
          else portCounts.set(ldpt, c);
          left++;
        }

        if (portCounts.size >= ufwPortThreshold && portCounts.size > maxPorts) {
          maxPorts = portCounts.size;
          bestStart = ufwEvents[left];
          bestEnd = cur;
        }
      }

      if (bestStart && bestEnd && maxPorts >= ufwPortThreshold) {
        const severity = maxPorts >= ufwPortThreshold * 2 ? 'high' : 'medium';
        findings.push({
          id: `CORR-UFW-${seq++}`,
          lineNumber: bestStart.lineNumber,
          endLineNumber: bestEnd.lineNumber,
          timestampMs: bestStart.timestampMs,
          timestampIso: bestStart.timestampIso,
          sourceIp: ip,
          ipScope,
          category: 'scanner_probe',
          ruleId: 'CORR-UFW-001',
          ruleName: 'Firewall Port Sweep / Service Discovery',
          mitreId: 'T1046',
          mitreName: 'Network Service Discovery',
          severity,
          score: config.severityWeights[severity],
          evidence: `UFW blocked probes across ${maxPorts} distinct ports in ${config.scannerWindowSec}s`,
          plainSummary: `Host ${ip} scanned ${maxPorts} different network ports blocked by the UFW firewall.`,
          description:
            'Repeated UFW block events across distinct destination ports indicate Nmap/Masscan port reconnaissance.',
          remediation:
            'Drop source IP upstream or in UFW before connection tracking tables fill.',
          matchedText: `SRC=${ip}`,
          impactTag: 'blocked',
          eventCount: ufwEvents.length,
          rawSnippet: bestEnd.rawLine,
          allowlisted,
        });
      }
    }
  }

  return { findings, warnings, compromiseDetected };
}
