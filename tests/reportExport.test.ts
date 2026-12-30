import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '../src/engine/analyzer.ts';
import { classifyIpScope } from '../src/engine/config.ts';
import { decodePayloadForensics, extractIndicators } from '../src/engine/forensics.ts';
import {
  generateMarkdownReport,
  generateSarifReport,
  generateStixBundle,
  generateWebhookAlertPayload,
  redactLogText,
} from '../src/engine/reportExport.ts';

describe('incident narrative, IP scope & markdown export', () => {
  it('classifies private, loopback, documentation, and public IP scopes offline', () => {
    expect(classifyIpScope('127.0.0.1')).toBe('loopback');
    expect(classifyIpScope('10.20.30.40')).toBe('private_lan');
    expect(classifyIpScope('192.168.1.1')).toBe('private_lan');
    expect(classifyIpScope('203.0.113.15')).toBe('documentation');
    expect(classifyIpScope('185.220.101.44')).toBe('public');
  });

  it('builds plain-English narrative points and exports valid Markdown report', () => {
    const logs = [
      '185.220.101.44 - - [30/Dec/2026:10:00:01 +0000] "GET /api/users?id=1%27%20UNION%20SELECT%201,2-- HTTP/1.1" 500 300 "-" "sqlmap/1.8"',
      '185.220.101.44 - - [30/Dec/2026:10:00:02 +0000] "GET /.env HTTP/1.1" 404 120 "-" "sqlmap/1.8"',
    ].join('\n');

    const report = analyzeLogs(logs);
    expect(report.narrative.length).toBeGreaterThan(0);
    expect(report.narrative[0].title).toContain('Reached Application');

    const md = generateMarkdownReport(report, 'Production Test');
    expect(md).toContain('# LogSentinel Incident Report — Production Test');
    expect(md).toContain('## Executive Narrative');
    expect(md).toContain('185.220.101.44');
    expect(md).toContain('sudo ufw insert 1 deny from 185.220.101.44');

    const sarif = JSON.parse(generateSarifReport(report));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);

    const webhook = JSON.parse(generateWebhookAlertPayload(report, 'Production Test'));
    expect(webhook.text).toContain('Production Test');
    expect(webhook.attachments[0].fields.length).toBeGreaterThanOrEqual(4);

    const redacted = redactLogText(
      '185.220.101.44 - - [30/Dec/2026:10:00:01 +0000] "GET /login?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abc123456&password=hunter2 HTTP/1.1" 200 10'
    );
    expect(redacted).not.toContain('185.220.101.44');
    expect(redacted).not.toContain('hunter2');
    expect(redacted).toContain('[REDACTED_JWT]');

    // STIX 2.1 IOC Bundle verification
    const stix = JSON.parse(generateStixBundle(report, 'Production Test')) as {
      type: string;
      objects: Array<{ type: string; pattern?: string }>;
    };
    expect(stix.type).toBe('bundle');
    expect(stix.objects.some((o) => o.type === 'identity')).toBe(true);
    expect(
      stix.objects.some((o) => o.type === 'indicator' && o.pattern?.includes('185.220.101.44'))
    ).toBe(true);
    expect(stix.objects.some((o) => o.type === 'attack-pattern')).toBe(true);

    const extracted = extractIndicators(report);
    expect(extracted.ips.length).toBeGreaterThan(0);
    expect(extracted.paths.some((p) => p.path.includes('.env'))).toBe(true);
  });

  it('decodes multi-pass URL, Base64, JWT claims, and computes Shannon entropy accurately', () => {
    const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).replace(/=/g, '');
    const claims = btoa(JSON.stringify({ sub: 'admin', role: 'superuser' })).replace(/=/g, '');
    const encodedCmd = btoa('/bin/sh -c whoami');
    const payload = `/api/proxy?next=%252e%252e%252f%252e%252e%252fetc%252fpasswd&cmd=${encodedCmd}&jwt=${header}.${claims}.sig123456`;

    const decoded = decodePayloadForensics(payload);
    expect(decoded.urlDecoded).toContain('../../etc/passwd');
    expect(decoded.base64Matches.some((b) => b.decoded === '/bin/sh -c whoami')).toBe(true);
    expect(decoded.jwt?.claims.role).toBe('superuser');
    expect(decoded.entropyBitsPerChar).toBeGreaterThan(4.0);
    expect(decoded.suspiciousIndicators).toContain('Shell Execution Primitive');
  });
});
