import { describe, expect, it } from 'vitest';
import { parseLogs, safeMultiDecode } from '../src/engine/parser.ts';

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
});
