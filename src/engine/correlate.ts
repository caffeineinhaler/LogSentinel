import { classifyIpScope, isIpAllowed, isPathSuppressed } from './config.ts';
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

const NUMERIC_SEGMENT_RE = /^(.*\/)(\d+)(\/.*|$)/;

export function correlateEvents(
  events: LogEvent[],
  config: AnalysisConfig
): { findings: Finding[]; warnings: string[]; compromiseDetected: boolean } {
  const buckets = groupEventsByIp(events);
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const suppressedSet = new Set(config.suppressedRuleIds);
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

    if (
      config.enabledRules.ssh_bruteforce &&
      !suppressedSet.has('CORR-SSH-001') &&
      authFailEvents.length >= config.bruteForceThreshold
    ) {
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
          sourceFile: activeBurst.startEvent.sourceFile,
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
          if (activeBurst && curMs - activeBurst.endEvent.timestampMs! <= windowMs) {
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
        } else if (activeBurst && curMs - activeBurst.endEvent.timestampMs! > windowMs) {
          flushBruteForceBurst();
        }
      }
      flushBruteForceBurst();
    }

    // 2. Credential Stuffing
    if (
      config.enabledRules.credential_stuffing &&
      !suppressedSet.has('CORR-SSH-002') &&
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
        if (
          userCounts.size >= config.credentialStuffingUniqueUsers &&
          userCounts.size > bestUsers.length
        ) {
          bestUsers = Array.from(userCounts.keys());
          bestEvent = cur;
        }
      }

      if (bestEvent && bestUsers.length >= config.credentialStuffingUniqueUsers) {
        findings.push({
          id: `CORR-CS-${seq++}`,
          lineNumber: authFailEvents[0].lineNumber,
          endLineNumber: bestEvent.lineNumber,
          sourceFile: bestEvent.sourceFile,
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

    // 3. Suspicious Auth Success Anomaly (root password login)
    if (config.enabledRules.auth_anomaly && !suppressedSet.has('CORR-AUTH-001')) {
      for (const acc of authAcceptedEvents) {
        if (acc.username === 'root' && acc.authMethod === 'password') {
          findings.push({
            id: `CORR-AUTH-${seq++}`,
            lineNumber: acc.lineNumber,
            sourceFile: acc.sourceFile,
            timestampMs: acc.timestampMs,
            timestampIso: acc.timestampIso,
            sourceIp: ip,
            ipScope,
            category: 'auth_anomaly',
            ruleId: 'CORR-AUTH-001',
            ruleName: 'Root Password SSH Login Accepted',
            mitreId: 'T1078',
            mitreName: 'Valid Accounts',
            severity: 'high',
            score: config.severityWeights.high,
            evidence: `Accepted password authentication for root from ${ip}`,
            plainSummary: `Direct superuser ("root") SSH login succeeded using a password from ${ip} instead of an SSH key.`,
            description:
              'Direct root password logins widen brute-force and credential-theft blast radius.',
            remediation:
              'Set "PermitRootLogin prohibit-password" or "no" in /etc/ssh/sshd_config and verify authorized sessions.',
            matchedText: 'root',
            impactTag: 'observed',
            eventCount: 1,
            rawSnippet: acc.rawLine,
            allowlisted,
          });
        }
      }
    }

    // 4. HTTP Rate Burst / Micro-DDoS
    const httpTimedEvents = ipEvents.filter(
      (e) =>
        e.timestampMs !== null &&
        e.method !== undefined &&
        !isPathSuppressed(e.path, config.suppressedPaths)
    );
    if (
      config.enabledRules.rate_burst &&
      !suppressedSet.has('CORR-HTTP-001') &&
      httpTimedEvents.length >= config.burstThreshold
    ) {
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
          sourceFile: peakStart.sourceFile,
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

    // 5. Web Directory / 404 Recon Burst
    const recon4xxEvents = httpTimedEvents.filter(
      (e) => e.status === 404 || e.status === 403 || e.status === 401
    );
    if (
      config.enabledRules.scanner_probe &&
      !suppressedSet.has('CORR-HTTP-002') &&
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
          sourceFile: bestStart.sourceFile,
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

    // 6. IDOR / Sequential Numeric Resource Enumeration
    if (
      config.enabledRules.idor_enumeration &&
      !suppressedSet.has('CORR-IDOR-001') &&
      httpTimedEvents.length >= config.idorThreshold
    ) {
      const routeGroups = new Map<string, Array<{ ev: LogEvent; numId: number }>>();
      for (const ev of httpTimedEvents) {
        const cleanPath = (ev.path ?? '').split('?')[0];
        const m = NUMERIC_SEGMENT_RE.exec(cleanPath);
        if (!m) continue;
        const tpl = `${m[1]}{id}${m[3]}`;
        const numId = Number(m[2]);
        if (!Number.isSafeInteger(numId)) continue;
        const list = routeGroups.get(tpl) ?? [];
        list.push({ ev, numId });
        routeGroups.set(tpl, list);
      }

      for (const [tpl, entries] of routeGroups.entries()) {
        const uniqueIds = Array.from(new Set(entries.map((x) => x.numId))).sort((a, b) => a - b);
        if (uniqueIds.length < config.idorThreshold) continue;

        let maxSeqRun = 1;
        let curRun = 1;
        for (let k = 1; k < uniqueIds.length; k++) {
          if (uniqueIds[k] - uniqueIds[k - 1] <= 3) {
            curRun++;
            maxSeqRun = Math.max(maxSeqRun, curRun);
          } else {
            curRun = 1;
          }
        }

        if (maxSeqRun >= config.idorThreshold) {
          const firstEv = entries[0].ev;
          const lastEv = entries[entries.length - 1].ev;
          findings.push({
            id: `CORR-IDOR-${seq++}`,
            lineNumber: firstEv.lineNumber,
            endLineNumber: lastEv.lineNumber,
            sourceFile: firstEv.sourceFile,
            timestampMs: firstEv.timestampMs,
            timestampIso: firstEv.timestampIso,
            sourceIp: ip,
            ipScope,
            category: 'idor_enumeration',
            ruleId: 'CORR-IDOR-001',
            ruleName: 'Sequential ID Scraping / Possible IDOR Probe',
            mitreId: 'T1087',
            mitreName: 'Object / Account Enumeration (BOLA)',
            severity: 'high',
            score: config.severityWeights.high,
            evidence: `Enumerated ${uniqueIds.length} sequential IDs (${uniqueIds[0]}..${uniqueIds[uniqueIds.length - 1]}) on ${tpl}`,
            plainSummary: `IP ${ip} walked through ${uniqueIds.length} sequential ID numbers on "${tpl}", which often indicates scraping or IDOR/authorization probing.`,
            description:
              'Automated iteration over sequential numeric object IDs suggests broken object-level authorization (BOLA/IDOR) probing or bulk scraping.',
            remediation:
              'Enforce per-object ownership checks on the backend, prefer UUIDs over sequential IDs, and rate-limit enumeration.',
            matchedText: lastEv.path ?? tpl,
            requestPath: tpl,
            impactTag: lastEv.status && lastEv.status < 300 ? 'potential_hit' : 'observed',
            eventCount: entries.length,
            rawSnippet: lastEv.rawLine,
            allowlisted,
          });
        }
      }
    }

    // 7. UFW Firewall Port Sweep Detection
    const ufwEvents = ipEvents.filter(
      (e) =>
        (e.format === 'ufw' || (e.format === 'journald' && e.dstPort !== undefined)) &&
        e.timestampMs !== null &&
        e.dstPort !== undefined
    );
    const ufwPortThreshold = Math.max(4, Math.min(config.scanner404Threshold, 10));
    if (
      config.enabledRules.scanner_probe &&
      !suppressedSet.has('CORR-UFW-001') &&
      ufwEvents.length >= ufwPortThreshold
    ) {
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
          sourceFile: bestStart.sourceFile,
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
          evidence: `Firewall blocked probes across ${maxPorts} distinct ports in ${config.scannerWindowSec}s`,
          plainSummary: `Host ${ip} scanned ${maxPorts} different network ports blocked by the firewall.`,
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

    // 8. Statistical Zero-Day Anomaly Detection (High-Entropy Payloads & 5xx Crash Spikes)
    if (config.enabledRules.statistical_anomaly) {
      if (!suppressedSet.has('ANOM-001')) {
        for (const ev of httpTimedEvents) {
          const targetPath = ev.decodedPath || ev.path || '';
          if (targetPath.length < 160) continue;
          const ent = shannonEntropy(targetPath);
          if (ent < 4.5) continue;

          const sev: 'medium' | 'high' =
            ev.status !== undefined && (ev.status >= 500 || (ev.status >= 200 && ev.status < 300))
              ? 'high'
              : 'medium';
          findings.push({
            id: `ANOM-ENT-${seq++}`,
            lineNumber: ev.lineNumber,
            sourceFile: ev.sourceFile,
            timestampMs: ev.timestampMs,
            timestampIso: ev.timestampIso,
            sourceIp: ip,
            ipScope,
            category: 'statistical_anomaly',
            ruleId: 'ANOM-001',
            ruleName: 'High-Entropy Oversized Zero-Day Payload',
            mitreId: 'T1027',
            mitreName: 'Obfuscated Files or Information',
            severity: sev,
            score: Math.round(config.severityWeights[sev] * 0.9),
            evidence: `URI length ${targetPath.length} chars, Shannon entropy ${ent.toFixed(2)} bits/char`,
            plainSummary: `IP ${ip} sent an unusually long, heavily scrambled request (${targetPath.length} characters) that resembles obfuscated exploit code or encoded fuzzing.`,
            description:
              'Statistical anomaly: request path/query entropy and byte length exceed normal REST/navigation traffic baselines without relying on fixed signatures.',
            remediation:
              'Inspect the full payload for serialized objects, encoded shellcode, or parameter pollution, and enforce strict request-size caps.',
            matchedText: targetPath.slice(0, 48),
            requestPath: ev.path,
            httpStatus: ev.status,
            impactTag: sev === 'high' ? 'potential_hit' : 'observed',
            eventCount: 1,
            rawSnippet: ev.rawLine.slice(0, 240),
            allowlisted,
          });
          break; // one representative high-entropy anomaly per IP burst
        }
      }

      const error5xxEvents = httpTimedEvents.filter(
        (e) => e.status !== undefined && e.status >= 500
      );
      if (!suppressedSet.has('ANOM-002') && error5xxEvents.length >= 4) {
        const windowMs = Math.max(config.burstWindowSec, 60) * 1000;
        let left = 0;
        let max5xx = 0;
        let peakStart: LogEvent | null = null;
        let peakEnd: LogEvent | null = null;

        for (let right = 0; right < error5xxEvents.length; right++) {
          const cur = error5xxEvents[right];
          const curMs = cur.timestampMs!;
          while (curMs - error5xxEvents[left].timestampMs! > windowMs) {
            left++;
          }
          const spanCount = right - left + 1;
          if (spanCount >= 4 && spanCount > max5xx) {
            max5xx = spanCount;
            peakStart = error5xxEvents[left];
            peakEnd = cur;
          }
        }

        if (peakStart && peakEnd && max5xx >= 4) {
          findings.push({
            id: `ANOM-5XX-${seq++}`,
            lineNumber: peakStart.lineNumber,
            endLineNumber: peakEnd.lineNumber,
            sourceFile: peakStart.sourceFile,
            timestampMs: peakStart.timestampMs,
            timestampIso: peakStart.timestampIso,
            sourceIp: ip,
            ipScope,
            category: 'statistical_anomaly',
            ruleId: 'ANOM-002',
            ruleName: 'Statistical 5xx Server Crash Spike',
            mitreId: 'T1499',
            mitreName: 'Endpoint Denial of Service / Blind Fuzzing',
            severity: 'high',
            score: config.severityWeights.high,
            evidence: `${max5xx} HTTP 5xx server failures triggered inside ${Math.max(config.burstWindowSec, 60)}s`,
            plainSummary: `Requests from ${ip} crashed server endpoints ${max5xx} times in rapid succession — strong sign of blind bug hunting or zero-day fuzzing.`,
            description:
              'Statistical burst of HTTP 5xx internal server errors isolated to a single source IP indicates unhandled exceptions induced by anomalous input.',
            remediation:
              'Check backend stack traces around these timestamps and rate-limit or block offending IPs.',
            matchedText: peakEnd.path ?? String(peakEnd.status ?? 500),
            requestPath: peakEnd.path,
            httpStatus: peakEnd.status,
            impactTag: 'server_error',
            eventCount: max5xx,
            rawSnippet: peakEnd.rawLine.slice(0, 240),
            allowlisted,
          });
        }
      }
    }
  }

  return { findings, warnings, compromiseDetected };
}

function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Cross-correlates findings from the same attacker IP across multiple services/files
 * (e.g., Web access logs + SSH auth.log + UFW firewall logs).
 */
export function detectCrossServicePivots(
  existingFindings: Finding[],
  events: LogEvent[],
  config: AnalysisConfig
): Finding[] {
  if (!config.enabledRules.cross_service_pivot) return [];
  if (config.suppressedRuleIds.includes('CORR-PIVOT-001')) return [];

  const eventFormatByIp = new Map<string, Set<string>>();
  for (const ev of events) {
    if (!ev.sourceIp || ev.sourceIp === 'local') continue;
    const set = eventFormatByIp.get(ev.sourceIp) ?? new Set<string>();
    set.add(ev.format);
    eventFormatByIp.set(ev.sourceIp, set);
  }

  const findingsByIp = new Map<string, Finding[]>();
  for (const f of existingFindings) {
    if (f.allowlisted || f.sourceIp === 'local') continue;
    const list = findingsByIp.get(f.sourceIp) ?? [];
    list.push(f);
    findingsByIp.set(f.sourceIp, list);
  }

  const pivotFindings: Finding[] = [];
  let seq = 1;

  for (const [ip, list] of findingsByIp.entries()) {
    const distinctFiles = new Set(list.map((f) => f.sourceFile));
    const distinctCategories = new Set(list.map((f) => f.category));
    const serviceFamily = new Set<string>();
    for (const f of list) {
      if (f.category === 'ssh_bruteforce' || f.category === 'credential_stuffing' || f.category === 'privilege_escalation' || f.category === 'auth_anomaly') {
        serviceFamily.add('SSH / Auth');
      } else if (f.ruleId === 'CORR-UFW-001') {
        serviceFamily.add('Firewall');
      } else {
        serviceFamily.add('Web / App');
      }
    }

    if (serviceFamily.size >= 2 || (distinctFiles.size >= 2 && distinctCategories.size >= 2)) {
      const sorted = [...list].sort((a, b) => a.lineNumber - b.lineNumber);
      const first = sorted[0];
      const servicesStr = Array.from(serviceFamily).join(' + ');
      pivotFindings.push({
        id: `CORR-PIVOT-${seq++}`,
        lineNumber: first.lineNumber,
        sourceFile: Array.from(distinctFiles).join(', '),
        timestampMs: first.timestampMs,
        timestampIso: first.timestampIso,
        sourceIp: ip,
        ipScope: first.ipScope,
        category: 'cross_service_pivot',
        ruleId: 'CORR-PIVOT-001',
        ruleName: 'Multi-Vector Cross-Service Attack Campaign',
        mitreId: 'T1190+T1110',
        mitreName: 'Multi-Surface Intrusion Attempt',
        severity: 'critical',
        score: config.severityWeights.critical,
        evidence: `${ip} triggered ${list.length} alerts across ${servicesStr}`,
        plainSummary: `Coordinated attack: ${ip} attacked multiple layers (${servicesStr}) during the same session.`,
        description:
          'Single attacker IP launched threats across multiple distinct infrastructure surfaces or log files.',
        remediation:
          'Block the IP at your edge/cloud firewall (Cloudflare or UFW) so all services are protected simultaneously.',
        matchedText: ip,
        impactTag: 'observed',
        eventCount: list.length,
        rawSnippet: first.rawSnippet,
        allowlisted: false,
      });
    }
  }

  return pivotFindings;
}
