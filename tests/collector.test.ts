import http from 'node:http';
import os from 'node:os';
import { afterEach, describe, expect, it } from 'vitest';
import { decodeProcHexIpPort, parseProcNetTable } from '../server/hostTelemetry.ts';
import { LiveTelemetryCollector } from '../server/liveCollector.ts';

describe('Linux kernel /proc/net socket decoder & LiveTelemetryCollector', () => {
  const collectors: LiveTelemetryCollector[] = [];

  afterEach(() => {
    for (const c of collectors) c.stop();
    collectors.length = 0;
  });

  it('decodes /proc/net/tcp little-endian addresses, ports, states, and external peers accurately', () => {
    if (os.endianness() !== 'LE') return;

    const sampleProcTcp = [
      '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode',
      '   0: 0100007F:104E 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345',
      '   1: 0A01000A:B400 2C65DCB9:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 98765',
    ].join('\n');

    const decoded = decodeProcHexIpPort('2C65DCB9:01BB', false);
    expect(decoded).toEqual({ ip: '185.220.101.44', port: 443 });

    const sockets = parseProcNetTable(sampleProcTcp, 'tcp');
    expect(sockets).toHaveLength(2);
    expect(sockets[0].state).toBe('LISTEN');
    expect(sockets[0].localIp).toBe('127.0.0.1');
    expect(sockets[0].localPort).toBe(4174);
    expect(sockets[0].isExternalPeer).toBe(false);

    expect(sockets[1].state).toBe('ESTABLISHED');
    expect(sockets[1].localIp).toBe('10.0.1.10');
    expect(sockets[1].remoteIp).toBe('185.220.101.44');
    expect(sockets[1].remotePort).toBe(443);
    expect(sockets[1].isExternalPeer).toBe(true);
  });

  it('ingests live log batches, tracks real arrival EPS stats, correlates threats, and serves HTTP APIs', async () => {
    const collector = new LiveTelemetryCollector({
      enableJournald: false,
      discoverSystemLogs: false,
    });
    collectors.push(collector);
    await collector.start();

    // Start ephemeral HTTP listener on 127.0.0.1:0
    const server = http.createServer((req, res) => {
      void collector.handleHttpRequest(req, res, () => {
        res.statusCode = 404;
        res.end();
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      server.close();
      throw new Error('Failed to bind ephemeral test port');
    }

    const base = `http://127.0.0.1:${addr.port}`;
    try {
      const healthRes = await fetch(`${base}/api/health`);
      expect(healthRes.status).toBe(200);
      const health = (await healthRes.json()) as { ok: boolean; service: string };
      expect(health.ok).toBe(true);
      expect(health.service).toBe('logsentinel-live-agent');

      const logPayload = [
        '198.51.100.77 - - [30/Dec/2026:10:00:01 +0000] "GET /api/users?id=1%27%20UNION%20SELECT%201-- HTTP/1.1" 500 220 "-" "sqlmap/1.8"',
        'Dec 30 10:01:00 srv sshd[12]: Failed password for root from 45.155.205.91 port 41001 ssh2',
        'Dec 30 10:01:02 srv sshd[12]: Failed password for root from 45.155.205.91 port 41002 ssh2',
        'Dec 30 10:01:03 srv sshd[12]: Failed password for root from 45.155.205.91 port 41003 ssh2',
        'Dec 30 10:01:04 srv sshd[12]: Failed password for root from 45.155.205.91 port 41004 ssh2',
        'Dec 30 10:01:05 srv sshd[12]: Failed password for root from 45.155.205.91 port 41005 ssh2',
        'Dec 30 10:01:08 srv sshd[12]: Accepted password for deploy from 45.155.205.91 port 41006 ssh2',
      ].join('\n');

      const ingestRes = await fetch(`${base}/api/ingest?source=live-edge.log`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: logPayload,
      });
      expect(ingestRes.status).toBe(200);
      const ingestJson = (await ingestRes.json()) as { ingested: number; threatsTriggered: number };
      expect(ingestJson.ingested).toBe(7);
      expect(ingestJson.threatsTriggered).toBeGreaterThanOrEqual(1);

      const snapRes = await fetch(`${base}/api/snapshot`);
      expect(snapRes.status).toBe(200);
      const snap = (await snapRes.json()) as {
        connected: boolean;
        rateStats: { totalReceivedLines: number };
        report: { summary: { verdict: string; totalThreats: number } };
      };
      expect(snap.connected).toBe(true);
      expect(snap.rateStats.totalReceivedLines).toBe(7);
      expect(snap.report.summary.verdict).toBe('compromise_suspected');
      expect(snap.report.summary.totalThreats).toBeGreaterThanOrEqual(2);

      // Private IP intel check skips external lookup cleanly
      const privIntelRes = await fetch(`${base}/api/intel/192.168.1.10`);
      expect(privIntelRes.status).toBe(200);
      const privIntel = (await privIntelRes.json()) as {
        isPrivateOrReserved: boolean;
        shodan: { status: string };
      };
      expect(privIntel.isPrivateOrReserved).toBe(true);
      expect(privIntel.shodan.status).toBe('skipped_private');

      const clearRes = await fetch(`${base}/api/clear`, { method: 'POST' });
      expect(clearRes.status).toBe(200);
      expect(collector.getSnapshot().report.summary.totalLines).toBe(0);
    } finally {
      server.close();
    }
  });
});
