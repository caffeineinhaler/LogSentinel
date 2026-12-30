import { describe, expect, it } from 'vitest';
import { analyzeLogs, analyzeLogSources, buildIpDossier } from '../src/engine/analyzer.ts';
import { isIpAllowed } from '../src/engine/config.ts';
import { classifyIpIntelligence } from '../src/engine/ipIntel.ts';

describe('sliding-window correlation & allowlist logic', () => {
  it('triggers SSH brute-force when attempts fall within sliding window, but not when spaced outside it', () => {
    // 5 failures within 20 seconds -> triggers bruteForceThreshold=5, window=60s
    const burstLogs = [
      'Dec 30 10:00:00 host sshd[1]: Failed password for root from 45.155.205.91 port 1001 ssh2',
      'Dec 30 10:00:05 host sshd[1]: Failed password for root from 45.155.205.91 port 1002 ssh2',
      'Dec 30 10:00:10 host sshd[1]: Failed password for root from 45.155.205.91 port 1003 ssh2',
      'Dec 30 10:00:15 host sshd[1]: Failed password for root from 45.155.205.91 port 1004 ssh2',
      'Dec 30 10:00:20 host sshd[1]: Failed password for root from 45.155.205.91 port 1005 ssh2',
    ].join('\n');

    const burstReport = analyzeLogs(burstLogs, {
      bruteForceThreshold: 5,
      bruteForceWindowSec: 60,
    });
    expect(burstReport.findings.some((f) => f.category === 'ssh_bruteforce')).toBe(true);

    // 5 failures spaced 25 seconds apart (total span 100s) -> at most 3 in any 60s window
    const spacedLogs = [
      'Dec 30 10:00:00 host sshd[1]: Failed password for root from 45.155.205.91 port 1001 ssh2',
      'Dec 30 10:00:25 host sshd[1]: Failed password for root from 45.155.205.91 port 1002 ssh2',
      'Dec 30 10:00:50 host sshd[1]: Failed password for root from 45.155.205.91 port 1003 ssh2',
      'Dec 30 10:01:15 host sshd[1]: Failed password for root from 45.155.205.91 port 1004 ssh2',
      'Dec 30 10:01:40 host sshd[1]: Failed password for root from 45.155.205.91 port 1005 ssh2',
    ].join('\n');

    const spacedReport = analyzeLogs(spacedLogs, {
      bruteForceThreshold: 5,
      bruteForceWindowSec: 60,
    });
    expect(spacedReport.findings.some((f) => f.category === 'ssh_bruteforce')).toBe(false);
    expect(spacedReport.summary.verdict).toBe('clean');
  });

  it('escalates verdict to compromise_suspected when brute-force burst is followed by login success', () => {
    const logs = [
      'Dec 30 10:00:01 host sshd[1]: Failed password for deploy from 45.155.205.91 port 2001 ssh2',
      'Dec 30 10:00:03 host sshd[1]: Failed password for deploy from 45.155.205.91 port 2002 ssh2',
      'Dec 30 10:00:05 host sshd[1]: Failed password for deploy from 45.155.205.91 port 2003 ssh2',
      'Dec 30 10:00:07 host sshd[1]: Failed password for deploy from 45.155.205.91 port 2004 ssh2',
      'Dec 30 10:00:09 host sshd[1]: Failed password for deploy from 45.155.205.91 port 2005 ssh2',
      'Dec 30 10:00:12 host sshd[1]: Accepted password for deploy from 45.155.205.91 port 2006 ssh2',
    ].join('\n');

    const report = analyzeLogs(logs, { bruteForceThreshold: 5, bruteForceWindowSec: 60 });
    expect(report.summary.verdict).toBe('compromise_suspected');
    expect(report.findings[0].severity).toBe('critical');
    expect(report.findings[0].ruleName).toContain('Login Success');
  });

  it('detects credential stuffing across distinct usernames and distinct-path 404 fuzzing', () => {
    const logs = [
      'Dec 30 12:00:01 host sshd[9]: Failed password for invalid user admin from 203.0.113.55 port 1 ssh2',
      'Dec 30 12:00:02 host sshd[9]: Failed password for invalid user ubuntu from 203.0.113.55 port 2 ssh2',
      'Dec 30 12:00:03 host sshd[9]: Failed password for invalid user postgres from 203.0.113.55 port 3 ssh2',
      'Dec 30 12:00:04 host sshd[9]: Failed password for root from 203.0.113.55 port 4 ssh2',
      // Distinct 404 scanner burst
      '185.220.101.44 - - [30/Dec/2026:12:00:01 +0000] "GET /a HTTP/1.1" 404 100 "-" "curl"',
      '185.220.101.44 - - [30/Dec/2026:12:00:02 +0000] "GET /b HTTP/1.1" 404 100 "-" "curl"',
      '185.220.101.44 - - [30/Dec/2026:12:00:03 +0000] "GET /c HTTP/1.1" 404 100 "-" "curl"',
      '185.220.101.44 - - [30/Dec/2026:12:00:04 +0000] "GET /d HTTP/1.1" 403 100 "-" "curl"',
      // Repeated identical 404 should NOT count as 4 distinct paths
      '198.51.100.88 - - [30/Dec/2026:12:00:01 +0000] "GET /favicon.ico HTTP/1.1" 404 100 "-" "Mozilla"',
      '198.51.100.88 - - [30/Dec/2026:12:00:02 +0000] "GET /favicon.ico HTTP/1.1" 404 100 "-" "Mozilla"',
      '198.51.100.88 - - [30/Dec/2026:12:00:03 +0000] "GET /favicon.ico HTTP/1.1" 404 100 "-" "Mozilla"',
      '198.51.100.88 - - [30/Dec/2026:12:00:04 +0000] "GET /favicon.ico HTTP/1.1" 404 100 "-" "Mozilla"',
    ].join('\n');

    const report = analyzeLogs(logs, {
      credentialStuffingUniqueUsers: 4,
      scanner404Threshold: 4,
    });
    expect(report.findings.some((f) => f.category === 'credential_stuffing')).toBe(true);
    expect(
      report.findings.some(
        (f) => f.sourceIp === '185.220.101.44' && f.category === 'scanner_probe'
      )
    ).toBe(true);
    expect(
      report.findings.some((f) => f.sourceIp === '198.51.100.88')
    ).toBe(false);
  });

  it('respects exact IP and IPv4 CIDR allowlists', () => {
    expect(isIpAllowed('10.24.8.15', ['10.0.0.0/8'])).toBe(true);
    expect(isIpAllowed('192.168.1.50', ['10.0.0.0/8'])).toBe(false);

    const logs =
      '10.24.8.15 - - [30/Dec/2026:12:00:01 +0000] "GET /.env HTTP/1.1" 404 100 "-" "curl"';
    const report = analyzeLogs(logs, { allowlistIps: ['10.0.0.0/8'] });
    expect(report.summary.totalThreats).toBe(0);
    expect(report.summary.recommendedBans).toBe(0);
    expect(report.findings[0].allowlisted).toBe(true);
  });

  it('detects UFW firewall port sweeps across distinct destination ports', () => {
    const ufw = [22, 80, 443, 3306, 5432, 6379]
      .map(
        (port, idx) =>
          `Dec 30 16:01:0${idx} fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.134.26.188 DST=10.0.2.15 PROTO=TCP SPT=50000 DPT=${port}`
      )
      .join('\n');

    const report = analyzeLogs(ufw, { scanner404Threshold: 5 });
    expect(report.findings.some((f) => f.ruleId === 'CORR-UFW-001')).toBe(true);
    expect(report.findings[0].mitreId).toBe('T1046');
  });

  it('detects sequential IDOR scraping, direct root password login, and multi-file cross-service pivots', () => {
    const idorLines = [101, 102, 103, 104, 105].map(
      (id, idx) =>
        `198.51.100.70 - - [30/Dec/2026:12:10:0${idx} +0000] "GET /api/invoices/${id} HTTP/1.1" 200 410 "-" "python-requests/2.31"`
    );
    const pivotReport = analyzeLogSources(
      [
        {
          name: 'access.log',
          content: [
            ...idorLines,
            '198.51.100.70 - - [30/Dec/2026:12:10:20 +0000] "GET /.env HTTP/1.1" 404 120 "-" "python-requests/2.31"',
          ].join('\n'),
        },
        {
          name: 'auth.log',
          content:
            'Dec 30 12:11:00 web1 sshd[44]: Accepted password for root from 198.51.100.70 port 41022 ssh2',
        },
      ],
      { idorThreshold: 5 }
    );

    expect(pivotReport.findings.some((f) => f.ruleId === 'CORR-IDOR-001')).toBe(true);
    expect(pivotReport.findings.some((f) => f.ruleId === 'CORR-AUTH-001')).toBe(true);
    expect(pivotReport.findings.some((f) => f.ruleId === 'CORR-PIVOT-001')).toBe(true);

    const dossier = buildIpDossier(pivotReport.findings, '198.51.100.70');
    expect(dossier.length).toBeGreaterThanOrEqual(4);
    const services = new Set(dossier.map((d) => d.sourceFile));
    expect(services.has('access.log')).toBe(true);
    expect(services.has('auth.log')).toBe(true);
  });

  it('detects zero-day high-entropy oversized payloads, 5xx crash spikes, and offline ASN/Tor intelligence', () => {
    expect(classifyIpIntelligence('185.220.101.44').category).toBe('tor_exit');
    expect(classifyIpIntelligence('104.16.12.5').category).toBe('cdn_edge');
    expect(classifyIpIntelligence('3.5.140.2').category).toBe('cloud_hosting');
    expect(classifyIpIntelligence('127.0.0.1').category).toBe('loopback');

    // High-entropy random payload (> 200 chars, ~5.8 bits/char entropy) with 5xx crash burst
    const alph = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-.!~*';
    const highEntropyBlob = Array.from(
      { length: 210 },
      (_, i) => alph[(i * 7 + ((i * i) % 19)) % alph.length]
    ).join('');
    const zeroDayLogs = [
      `185.220.101.44 - - [30/Dec/2026:14:00:01 +0000] "POST /api/import?blob=${highEntropyBlob} HTTP/1.1" 500 200 "-" "Go-http-client/2.0"`,
      '185.220.101.44 - - [30/Dec/2026:14:00:02 +0000] "POST /api/import?step=2 HTTP/1.1" 502 200 "-" "Go-http-client/2.0"',
      '185.220.101.44 - - [30/Dec/2026:14:00:03 +0000] "POST /api/import?step=3 HTTP/1.1" 500 200 "-" "Go-http-client/2.0"',
      '185.220.101.44 - - [30/Dec/2026:14:00:04 +0000] "POST /api/import?step=4 HTTP/1.1" 503 200 "-" "Go-http-client/2.0"',
    ].join('\n');

    const report = analyzeLogs(zeroDayLogs);
    expect(report.findings.some((f) => f.ruleId === 'ANOM-001')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'ANOM-002')).toBe(true);
    expect(report.ipSummaries[0].ipIntel).toBe('Tor Exit Relay');
  });
});
