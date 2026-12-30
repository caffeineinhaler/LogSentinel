import { describe, expect, it } from 'vitest';
import { isValidIpLiteral } from '../src/engine/config.ts';
import { checkSelfLockout, generateMitigations } from '../src/engine/mitigate.ts';
import type { IpSummary } from '../src/engine/types.ts';

describe('mitigation rule generator & IP sanitization', () => {
  it('validates IPv4/IPv6 literals strictly and rejects shell/config injection payloads', () => {
    expect(isValidIpLiteral('185.220.101.44')).toBe(true);
    expect(isValidIpLiteral('2001:db8::1')).toBe(true);
    expect(isValidIpLiteral('185.220.101.44; rm -rf /')).toBe(false);
    expect(isValidIpLiteral('1.2.3.4\nallow all')).toBe(false);
    expect(isValidIpLiteral('999.10.10.1')).toBe(false);
  });

  it('excludes allowlisted and crafted IPs while generating UFW, Fail2Ban, Nginx, and JSON rules', () => {
    const summaries: IpSummary[] = [
      {
        ip: '185.220.101.44',
        totalEvents: 25,
        threatCount: 4,
        riskScore: 110,
        maxSeverity: 'critical',
        categories: ['sqli', 'path_traversal'],
        firstSeenIso: '2026-12-30T10:00:00.000Z',
        lastSeenIso: '2026-12-30T10:02:00.000Z',
        allowlisted: false,
        recommendedBan: true,
      },
      {
        ip: '127.0.0.1',
        totalEvents: 10,
        threatCount: 1,
        riskScore: 60,
        maxSeverity: 'high',
        categories: ['scanner_probe'],
        firstSeenIso: '2026-12-30T10:00:00.000Z',
        lastSeenIso: '2026-12-30T10:01:00.000Z',
        allowlisted: true,
        recommendedBan: false,
      },
      {
        ip: '1.2.3.4; id',
        totalEvents: 5,
        threatCount: 2,
        riskScore: 95,
        maxSeverity: 'critical',
        categories: ['command_injection'],
        firstSeenIso: '2026-12-30T10:00:00.000Z',
        lastSeenIso: '2026-12-30T10:01:00.000Z',
        allowlisted: false,
        recommendedBan: true,
      },
    ];

    const ufw = generateMitigations(summaries, 'ufw');
    expect(ufw).toContain('sudo ufw insert 1 deny from 185.220.101.44 to any');
    expect(ufw).not.toContain('127.0.0.1');
    expect(ufw).not.toContain('; id');

    const fail2ban = generateMitigations(summaries, 'fail2ban', 7200);
    expect(fail2ban).toContain('bantime = 7200');
    expect(fail2ban).toContain('sudo fail2ban-client set sshd banip 185.220.101.44');

    const nginx = generateMitigations(summaries, 'nginx');
    expect(nginx).toContain('deny 185.220.101.44;');

    const cloudflare = generateMitigations(summaries, 'cloudflare');
    expect(cloudflare).toContain('ip.src in {185.220.101.44}');

    const htaccess = generateMitigations(summaries, 'htaccess');
    expect(htaccess).toContain('Require not ip 185.220.101.44');

    const json = JSON.parse(generateMitigations(summaries, 'json'));
    expect(json.totalBlockedIps).toBe(1);
    expect(json.blocklist[0].ip).toBe('185.220.101.44');

    const selfWarning = checkSelfLockout(summaries, '185.220.101.44');
    expect(selfWarning.valid).toBe(true);
    expect(selfWarning.status).toBe('would_block');

    const safeCheck = checkSelfLockout(summaries, '127.0.0.1', ['127.0.0.1']);
    expect(safeCheck.valid).toBe(true);
    expect(safeCheck.status).toBe('allowlisted');

    const remediate = generateMitigations(summaries, 'remediate_sh');
    expect(remediate).toContain('#!/usr/bin/env bash');
    expect(remediate).toContain('--dry-run');
    expect(remediate).toContain('sudo ufw insert 1 deny from 185.220.101.44');

    const rollback = generateMitigations(summaries, 'rollback_sh');
    expect(rollback).toContain('sudo ufw delete deny from 185.220.101.44 to any');
  });
});
