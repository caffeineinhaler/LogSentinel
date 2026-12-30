import { isIpAllowed } from './config.ts';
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
    // Sort chronologically so sliding windows work even on slightly out-of-order logs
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

    // 1. SSH / Auth Brute-Force & Credential Stuffing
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
        const followedByAccept = authAcceptedEvents.some(
          (acc) =>
            acc.timestampMs !== null &&
            acc.timestampMs >= burstStartMs &&
            acc.timestampMs <= burstEndMs + windowMs * 5
        );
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
          category: 'ssh_bruteforce',
          ruleId: 'CORR-SSH-001',
          ruleName: followedByAccept
            ? 'SSH Brute-Force Followed by Login Success'
            : 'SSH Authentication Brute-Force Burst',
          severity,
          score: config.severityWeights[severity],
          evidence: `${activeBurst.totalAttempts} failed logins in ${spanSec}s (peak ${activeBurst.maxWindowCount}/${config.bruteForceWindowSec}s${userList ? `; targets: ${userList}` : ''})`,
          description: followedByAccept
            ? 'High-velocity failed SSH login attempts were followed by an accepted login from the same IP—possible credential compromise.'
            : `Source exceeded ${config.bruteForceThreshold} failed authentication attempts within ${config.bruteForceWindowSec}s.`,
          remediation: followedByAccept
            ? 'Immediately terminate active sessions for the accepted user, rotate SSH keys/passwords, and ban source IP.'
            : 'Block source IP via Fail2Ban/UFW, disable SSH password auth, and enforce key-only login.',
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

    // 2. Credential Stuffing (multiple distinct usernames targeted from one IP)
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
          category: 'credential_stuffing',
          ruleId: 'CORR-SSH-002',
          ruleName: 'Multi-Account Credential Stuffing / Enumeration',
          severity: 'high',
          score: config.severityWeights.high,
          evidence: `Targeted ${bestUsers.length} distinct usernames (${bestUsers.slice(0, 6).join(', ')}${bestUsers.length > 6 ? ', …' : ''}) within ${config.bruteForceWindowSec}s`,
          description:
            'Single source systematically probed multiple distinct user accounts, indicative of dictionary or credential-stuffing automation.',
          remediation:
            'Enforce rate limiting per source IP, disable root/password SSH login, and audit listed accounts.',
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
          category: 'rate_burst',
          ruleId: 'CORR-HTTP-001',
          ruleName: 'HTTP Request Rate Burst / Flood',
          severity,
          score: config.severityWeights[severity],
          evidence: `${maxWindow} requests within ${config.burstWindowSec}s (threshold: ${config.burstThreshold})`,
          description:
            'Abnormal short-window request spike from a single IP consistent with aggressive scraping, fuzzing, or L7 DoS.',
          remediation:
            'Apply Nginx limit_req_zone or edge WAF rate-limiting rules for bursty clients.',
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
          category: 'scanner_probe',
          ruleId: 'CORR-HTTP-002',
          ruleName: 'Directory Fuzzing / 4xx Enumeration Burst',
          severity: 'medium',
          score: config.severityWeights.medium,
          evidence: `${maxDistinct} distinct 401/403/404 paths probed in ${config.scannerWindowSec}s`,
          description:
            'Rapid enumeration of missing or forbidden routes indicative of directory brute-forcing (Gobuster/DirBuster/Nuclei).',
          remediation:
            'Enable Fail2Ban nginx-botsearch filter or return rate-limited 429 responses on repeated 404 bursts.',
          eventCount: recon4xxEvents.length,
          rawSnippet: bestEnd.rawLine,
          allowlisted,
        });
      }
    }
  }

  return { findings, warnings, compromiseDetected };
}
