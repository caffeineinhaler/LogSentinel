import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '../src/engine/analyzer.ts';
import { classifyIpScope } from '../src/engine/config.ts';
import {
  generateMarkdownReport,
  generateSarifReport,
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
  });
});
