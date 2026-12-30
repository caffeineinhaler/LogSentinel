import { describe, expect, it } from 'vitest';
import { parseLogs, parseLogSources, safeMultiDecode } from '../src/engine/parser.ts';

describe('safeMultiDecode', () => {
  it('recursively decodes double- and triple-encoded traversal sequences', () => {
    const encoded = '/static/%252e%252e%252f%252e%252e%252fetc/passwd';
    expect(safeMultiDecode(encoded)).toBe('/static/../../etc/passwd');
  });

  it('handles malformed percent sequences gracefully without throwing', () => {
    const malformed = '/search?q=100%ZZ%2e%2e%2fbad%';
    const decoded = safeMultiDecode(malformed);
    expect(decoded).toContain('../bad%');
  });
});

describe('parseLogs', () => {
  it('parses mixed Nginx, OpenSSH classic/ISO syslog, and JSONL formats in auto mode', () => {
    const mixed = [
      '203.0.113.15 - - [30/Dec/2026:10:00:01 +0000] "GET /api/items?page=1 HTTP/1.1" 200 412 "-" "Mozilla/5.0"',
      'Dec 30 10:01:02 web1 sshd[410]: Failed password for invalid user admin from 45.155.205.91 port 51422 ssh2',
      '2026-12-30T10:02:05Z web1 sshd[415]: Accepted publickey for ops from 10.0.1.5 port 55210 ssh2',
      '{"timestamp":"2026-12-30T10:03:00Z","ip":"198.51.100.77","method":"GET","path":"/.env","status":404,"user_agent":"nuclei/3.1"}',
    ].join('\n');

    const res = parseLogs(mixed, 'auto', 1024 * 1024, 2026);
    expect(res.detectedFormat).toBe('mixed');
    expect(res.parsedLines).toBe(4);
    expect(res.malformedLines).toBe(0);
    expect(res.events[0].format).toBe('nginx');
    expect(res.events[1].sshOutcome).toBe('failed');
    expect(res.events[1].username).toBe('admin');
    expect(res.events[2].sshOutcome).toBe('accepted');
    expect(res.events[3].format).toBe('jsonl');
    expect(res.events[3].status).toBe(404);
  });

  it('counts malformed lines and rejects spoofed non-IP strings without crashing', () => {
    const dirty = [
      'not a valid log line at all',
      '185.220.101.44;rm -rf / - - [30/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 10 "-" "curl"',
      '198.51.100.10 - - [30/Dec/2026:10:00:02 +0000] "GET /ok HTTP/1.1" 200 10 "-" "curl"',
    ].join('\n');

    const res = parseLogs(dirty, 'auto');
    expect(res.totalLines).toBe(3);
    expect(res.parsedLines).toBe(1);
    expect(res.malformedLines).toBe(2);
    expect(res.unparsedSamples).toHaveLength(2);
    expect(res.unparsedSamples[0].lineNumber).toBe(1);
    expect(res.events[0].sourceIp).toBe('198.51.100.10');
  });

  it('parses Linux UFW firewall block logs with source IP and destination port', () => {
    const ufw = [
      'Dec 30 16:01:01 edge kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.134.26.188 DST=10.0.2.15 LEN=44 PROTO=TCP SPT=49102 DPT=22 WINDOW=1024',
      'Dec 30 16:01:02 edge kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.134.26.188 DST=10.0.2.15 LEN=44 PROTO=TCP SPT=49103 DPT=3306 WINDOW=1024',
    ].join('\n');

    const res = parseLogs(ufw, 'auto', 1024 * 1024, 2026);
    expect(res.detectedFormat).toBe('ufw');
    expect(res.parsedLines).toBe(2);
    expect(res.events[0].sourceIp).toBe('45.134.26.188');
    expect(res.events[0].dstPort).toBe(22);
    expect(res.events[1].dstPort).toBe(3306);
  });

  it('enforces maxInputBytes truncation safely', () => {
    const line =
      '198.51.100.10 - - [30/Dec/2026:10:00:02 +0000] "GET /ok HTTP/1.1" 200 10 "-" "curl"\n';
    const big = line.repeat(30);
    const res = parseLogs(big, 'nginx', 250);
    expect(res.truncatedBytes).toBe(true);
    expect(res.parsedLines).toBeLessThan(5);
  });

  it('parses Cloudflare Logpush, AWS ALB, Caddy JSON, Apache error, and journald formats', () => {
    const cloudflare = JSON.stringify({
      ClientIP: '198.51.100.40',
      EdgeStartTimestamp: '2026-12-30T11:00:00Z',
      ClientRequestMethod: 'GET',
      ClientRequestURI: '/api/orders/101',
      EdgeResponseStatus: 200,
      ClientRequestUserAgent: 'Mozilla/5.0',
    });
    const awsAlb =
      'https 2026-12-30T11:01:00.000000Z app/prod/123 198.51.100.41:43210 10.0.1.8:80 0.001 0.012 0.000 500 500 200 512 "GET https://api.example.com:443/api/users?id=1\' HTTP/1.1" "sqlmap/1.8" ECDHE TLSv1.3';
    const caddy = JSON.stringify({
      ts: 1798628500,
      request: {
        remote_ip: '198.51.100.42',
        method: 'TRACE',
        uri: '/debug',
        headers: { 'User-Agent': ['curl/8.5'] },
      },
      status: 200,
    });
    const apacheErr =
      '[Wed Dec 30 11:02:00.123456 2026] [php:error] [pid 101] [client 198.51.100.43:55110] PHP Fatal error: Uncaught Exception in /var/www/index.php';
    const journald = JSON.stringify({
      __REALTIME_TIMESTAMP: '1798628580000000',
      MESSAGE: 'Failed password for root from 45.155.205.91 port 40111 ssh2',
      SYSLOG_IDENTIFIER: 'sshd',
    });

    expect(parseLogs(cloudflare, 'cloudflare').events[0].format).toBe('cloudflare');
    expect(parseLogs(awsAlb, 'aws_alb').events[0].status).toBe(500);
    expect(parseLogs(caddy, 'caddy').events[0].method).toBe('TRACE');
    expect(parseLogs(apacheErr, 'apache_error').events[0].sourceIp).toBe('198.51.100.43');
    expect(parseLogs(journald, 'journald').events[0].sshOutcome).toBe('failed');
  });

  it('tracks sourceFile across multi-file parseLogSources and parses custom_mapper columns', () => {
    const multi = parseLogSources(
      [
        {
          name: 'custom-gateway.log',
          content: '2026-12-30T11:05:00Z | 198.51.100.90 | POST | /admin/export | 403',
        },
        {
          name: 'auth.log',
          content:
            'Dec 30 11:06:00 bastion sshd[99]: Failed password for admin from 198.51.100.90 port 1002 ssh2',
        },
      ],
      'auto'
    );
    expect(multi.sourceFiles).toContain('auth.log');

    const mapped = parseLogs(
      '2026-12-30T11:05:00Z 198.51.100.90 /secret/dump 403',
      'custom_mapper',
      1024 * 1024,
      2026,
      {
        delimiter: 'whitespace',
        timestampIndex: 0,
        ipIndex: 1,
        pathIndex: 2,
        statusIndex: 3,
        userIndex: null,
        messageIndex: null,
      }
    );
    expect(mapped.parsedLines).toBe(1);
    expect(mapped.events[0].sourceIp).toBe('198.51.100.90');
    expect(mapped.events[0].path).toBe('/secret/dump');
    expect(mapped.events[0].status).toBe(403);
  });
});
