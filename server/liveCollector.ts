import { spawn, type ChildProcess } from 'node:child_process';
import { promises as dns } from 'node:dns';
import {
  closeSync,
  openSync,
  readSync,
  statSync,
  unwatchFile,
  watchFile,
} from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { basename } from 'node:path';
import { analyzeLogSources } from '../src/engine/analyzer.ts';
import { classifyIpScope, isValidIpLiteral, normalizeConfig } from '../src/engine/config.ts';
import { classifyIpIntelligence } from '../src/engine/ipIntel.ts';
import type {
  AnalysisConfig,
  AnalysisReport,
  LogSourceInput,
} from '../src/engine/types.ts';
import {
  captureHostTelemetry,
  probeHostLogSources,
  type HostSourceProbe,
  type HostTelemetrySnapshot,
} from './hostTelemetry.ts';

export interface LiveFeedEntry {
  id: number;
  receivedAtIso: string;
  source: string;
  line: string;
  matchedRuleName?: string;
  matchedSeverity?: string;
  sourceIp?: string;
}

export interface EpsBucket {
  secOffset: number;
  label: string;
  events: number;
  threats: number;
}

export interface LiveRateStats {
  epsCurrent: number;
  eps10s: number;
  epsPeak: number;
  totalReceivedLines: number;
  buckets60s: EpsBucket[];
}

export interface LiveAgentSnapshot {
  connected: true;
  startedAtIso: string;
  sourceLabel: string;
  sources: LogSourceInput[];
  recentEntries: LiveFeedEntry[];
  rateStats: LiveRateStats;
  telemetry: HostTelemetrySnapshot | null;
  report: AnalysisReport;
}

export interface LiveOsintResponse {
  ip: string;
  fetchedAtIso: string;
  offlineScope: string;
  offlineIntel: string;
  isPrivateOrReserved: boolean;
  ptrHostnames: string[];
  shodan: {
    status: 'ok' | 'not_found' | 'skipped_private' | 'unavailable';
    ports: number[];
    cpes: string[];
    hostnames: string[];
    tags: string[];
    vulns: string[];
    detail?: string;
  };
  rdap: {
    status: 'ok' | 'skipped_private' | 'unavailable';
    name?: string;
    country?: string;
    cidr?: string;
    handle?: string;
    detail?: string;
  };
}

const MAX_LINES_PER_SOURCE = 2000;
const MAX_FEED_ENTRIES = 120;
const MAX_INGEST_BYTES = 1024 * 1024;

export class LiveTelemetryCollector {
  private readonly startedAtIso = new Date().toISOString();
  private readonly watchFiles: string[];
  private readonly enableJournald: boolean;
  private readonly discoverSystemLogs: boolean;
  private sourceBuffers = new Map<string, string[]>();
  private recentEntries: LiveFeedEntry[] = [];
  private arrivalMs: Array<{ ts: number; threat: boolean }> = [];
  private epsPeak = 0;
  private totalReceivedLines = 0;
  private entrySeq = 1;
  private config: AnalysisConfig = normalizeConfig({});
  private lastReport: AnalysisReport;
  private sourceProbes: HostSourceProbe[] = [];
  private lastTelemetry: HostTelemetrySnapshot | null = null;
  private clients = new Set<ServerResponse>();
  private intelCache = new Map<string, { expiresMs: number; value: LiveOsintResponse }>();

  private journalProc: ChildProcess | null = null;
  private watchedPathsActive: string[] = [];
  private telemetryTimer: ReturnType<typeof setInterval> | null = null;
  private analyzeTimer: ReturnType<typeof setTimeout> | null = null;
  private reportDirty = false;
  private started = false;

  constructor(
    options: {
      watchFiles?: string[];
      enableJournald?: boolean;
      discoverSystemLogs?: boolean;
    } = {}
  ) {
    this.watchFiles = options.watchFiles ?? [];
    this.enableJournald = options.enableJournald ?? true;
    this.discoverSystemLogs = options.discoverSystemLogs ?? true;
    this.lastReport = analyzeLogSources([], this.config);
  }

  async start(): Promise<void> {
    if (this.started) return;
    this.started = true;

    this.sourceProbes = await probeHostLogSources(this.watchFiles);

    if (this.enableJournald) {
      this.startJournalStream();
    }

    for (const fileProbe of this.sourceProbes) {
      if (
        fileProbe.kind === 'file' &&
        fileProbe.status === 'available' &&
        (this.watchFiles.includes(fileProbe.id) ||
          (this.discoverSystemLogs &&
            (fileProbe.id.includes('auth.log') ||
              fileProbe.id.includes('ufw.log') ||
              fileProbe.id.includes('syslog') ||
              fileProbe.id.includes('nginx'))))
      ) {
        this.startFileTail(fileProbe.id);
        fileProbe.status = 'streaming';
      }
    }

    for (const explicit of this.watchFiles) {
      if (!this.watchedPathsActive.includes(explicit)) {
        this.startFileTail(explicit);
      }
    }

    await this.refreshTelemetry();
    this.telemetryTimer = setInterval(() => {
      void this.refreshTelemetry().then(() => {
        this.broadcast('telemetry', {
          telemetry: this.lastTelemetry,
          rateStats: this.computeRateStats(),
        });
      });
    }, 2500);
  }

  stop(): void {
    this.started = false;
    if (this.telemetryTimer) {
      clearInterval(this.telemetryTimer);
      this.telemetryTimer = null;
    }
    if (this.analyzeTimer) {
      clearTimeout(this.analyzeTimer);
      this.analyzeTimer = null;
    }
    if (this.journalProc) {
      this.journalProc.kill('SIGTERM');
      this.journalProc = null;
    }
    for (const filePath of this.watchedPathsActive) {
      try {
        unwatchFile(filePath);
      } catch {
        // Ignore cleanup errors
      }
    }
    this.watchedPathsActive = [];
    for (const res of this.clients) {
      try {
        res.end();
      } catch {
        // Ignore
      }
    }
    this.clients.clear();
  }

  private startJournalStream(): void {
    const jProbe = this.sourceProbes.find((p) => p.id === 'journalctl');
    if (!jProbe || jProbe.status === 'permission_denied') return;

    try {
      const proc = spawn('journalctl', ['-n', '80', '-f', '--no-pager', '-o', 'json'], {
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      this.journalProc = proc;

      let pending = '';
      proc.stdout.on('data', (chunk: Buffer) => {
        pending += chunk.toString('utf8');
        const nl = pending.lastIndexOf('\n');
        if (nl === -1) return;
        const complete = pending.slice(0, nl);
        pending = pending.slice(nl + 1);
        const lines = complete
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        if (lines.length > 0) {
          this.ingestLines('systemd-journald', lines);
        }
      });

      proc.on('error', () => {
        if (jProbe) jProbe.status = 'permission_denied';
      });
    } catch {
      // Non-fatal if journalctl fails
    }
  }

  private startFileTail(filePath: string): void {
    try {
      const stat = statSync(filePath);
      const initialSliceBytes = Math.min(stat.size, 64 * 1024);
      let offset = Math.max(0, stat.size - initialSliceBytes);
      let partial = '';

      const readDelta = () => {
        try {
          const curStat = statSync(filePath);
          if (curStat.size < offset) {
            offset = 0;
            partial = '';
          }
          if (curStat.size === offset) return;

          const delta = Math.min(curStat.size - offset, MAX_INGEST_BYTES);
          const fd = openSync(filePath, 'r');
          const buf = Buffer.alloc(delta);
          readSync(fd, buf, 0, delta, offset);
          closeSync(fd);
          offset += delta;

          partial += buf.toString('utf8');
          const nl = partial.lastIndexOf('\n');
          if (nl === -1) return;
          const chunk = partial.slice(0, nl);
          partial = partial.slice(nl + 1);
          const lines = chunk
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
          if (lines.length > 0) {
            this.ingestLines(basename(filePath), lines);
          }
        } catch {
          // Ignore rotation glitches
        }
      };

      readDelta();
      watchFile(filePath, { interval: 750 }, readDelta);
      this.watchedPathsActive.push(filePath);
    } catch {
      // File disappeared or unreadable
    }
  }

  private async refreshTelemetry(): Promise<void> {
    this.lastTelemetry = await captureHostTelemetry(this.sourceProbes);
  }

  ingestLines(sourceName: string, rawLines: string[]): { ingested: number; threatsTriggered: number } {
    const cleanSource = (sourceName || 'live-ingest.log').replace(/[^a-zA-Z0-9._-]/g, '_');
    const lines = rawLines
      .map((l) => l.trim())
      .filter((l) => l.length > 0)
      .slice(-MAX_LINES_PER_SOURCE);

    if (lines.length === 0) return { ingested: 0, threatsTriggered: 0 };

    const existing = this.sourceBuffers.get(cleanSource) ?? [];
    const combined = existing.concat(lines);
    if (combined.length > MAX_LINES_PER_SOURCE) {
      combined.splice(0, combined.length - MAX_LINES_PER_SOURCE);
    }
    this.sourceBuffers.set(cleanSource, combined);

    // Quick per-line evaluation for live feed annotations & accurate threat arrival timestamps
    const deltaReport = analyzeLogSources([{ name: cleanSource, content: lines.join('\n') }], this.config);
    const findingsByLine = new Map<number, (typeof deltaReport.findings)[number]>();
    for (const f of deltaReport.findings) {
      if (!findingsByLine.has(f.lineNumber)) {
        findingsByLine.set(f.lineNumber, f);
      }
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const newEntries: LiveFeedEntry[] = [];
    let threatsTriggered = 0;

    lines.forEach((line, idx) => {
      const hit = findingsByLine.get(idx + 1);
      if (hit) threatsTriggered++;
      this.totalReceivedLines++;
      this.arrivalMs.push({ ts: nowMs, threat: Boolean(hit) });

      newEntries.push({
        id: this.entrySeq++,
        receivedAtIso: nowIso,
        source: cleanSource,
        line: this.formatDisplayLine(line, cleanSource),
        matchedRuleName: hit?.ruleName,
        matchedSeverity: hit?.severity,
        sourceIp: hit?.sourceIp,
      });
    });

    // Keep sliding 65s arrival history
    const cutoff = nowMs - 65_000;
    if (this.arrivalMs.length > 4000 || (this.arrivalMs[0]?.ts ?? nowMs) < cutoff) {
      this.arrivalMs = this.arrivalMs.filter((item) => item.ts >= cutoff);
    }

    this.recentEntries.unshift(...newEntries.reverse());
    if (this.recentEntries.length > MAX_FEED_ENTRIES) {
      this.recentEntries.length = MAX_FEED_ENTRIES;
    }

    this.reportDirty = true;
    this.scheduleFullRecompute();
    this.broadcast('events', {
      entries: newEntries.slice(0, 40),
      rateStats: this.computeRateStats(),
    });

    return { ingested: lines.length, threatsTriggered };
  }

  private formatDisplayLine(line: string, source: string): string {
    if (source === 'systemd-journald' && line.startsWith('{')) {
      try {
        const obj = JSON.parse(line) as Record<string, unknown>;
        const ident = String(obj.SYSLOG_IDENTIFIER ?? obj._COMM ?? 'kernel');
        const msg = String(obj.MESSAGE ?? '');
        const tsUs = Number(obj.__REALTIME_TIMESTAMP ?? 0);
        const ts =
          Number.isFinite(tsUs) && tsUs > 0
            ? new Date(Math.round(tsUs / 1000)).toISOString()
            : '';
        return `${ts} ${ident}: ${msg}`.trim();
      } catch {
        // Fallback raw
      }
    }
    return line;
  }

  private scheduleFullRecompute(): void {
    if (this.analyzeTimer) return;
    this.analyzeTimer = setTimeout(() => {
      this.analyzeTimer = null;
      this.recomputeReport();
      this.broadcast('snapshot', this.getSnapshot());
    }, 120);
  }

  private recomputeReport(): void {
    this.reportDirty = false;
    const sources = this.getSourcesArray();
    this.lastReport = analyzeLogSources(sources, this.config);
  }

  setConfig(nextConfig: Partial<AnalysisConfig>): AnalysisConfig {
    this.config = normalizeConfig(nextConfig);
    this.recomputeReport();
    this.broadcast('snapshot', this.getSnapshot());
    return this.config;
  }

  clearBuffers(): void {
    this.sourceBuffers.clear();
    this.recentEntries = [];
    this.arrivalMs = [];
    this.epsPeak = 0;
    this.totalReceivedLines = 0;
    this.recomputeReport();
    this.broadcast('snapshot', this.getSnapshot());
  }

  getSourcesArray(): LogSourceInput[] {
    return Array.from(this.sourceBuffers.entries()).map(([name, lines]) => ({
      name,
      content: lines.join('\n'),
    }));
  }

  computeRateStats(): LiveRateStats {
    const nowMs = Date.now();
    const cutoff60 = nowMs - 60_000;
    const recent60 = this.arrivalMs.filter((a) => a.ts >= cutoff60);
    this.arrivalMs = recent60;

    let count2s = 0;
    let count10s = 0;
    const buckets: EpsBucket[] = Array.from({ length: 30 }, (_, idx) => {
      const secFromNow = (29 - idx) * 2;
      return {
        secOffset: -secFromNow,
        label: secFromNow === 0 ? 'now' : `-${secFromNow}s`,
        events: 0,
        threats: 0,
      };
    });

    for (const item of recent60) {
      const ageMs = nowMs - item.ts;
      if (ageMs <= 2000) count2s++;
      if (ageMs <= 10_000) count10s++;
      const bucketFromEnd = Math.floor(ageMs / 2000);
      if (bucketFromEnd >= 0 && bucketFromEnd < 30) {
        const idx = 29 - bucketFromEnd;
        buckets[idx].events++;
        if (item.threat) buckets[idx].threats++;
      }
    }

    const epsCurrent = Math.round((count2s / 2) * 10) / 10;
    const eps10s = Math.round((count10s / 10) * 10) / 10;
    if (epsCurrent > this.epsPeak) this.epsPeak = epsCurrent;

    return {
      epsCurrent,
      eps10s,
      epsPeak: this.epsPeak,
      totalReceivedLines: this.totalReceivedLines,
      buckets60s: buckets,
    };
  }

  getSnapshot(): LiveAgentSnapshot {
    if (this.reportDirty) {
      if (this.analyzeTimer) {
        clearTimeout(this.analyzeTimer);
        this.analyzeTimer = null;
      }
      this.recomputeReport();
    }
    const sourceNames = Array.from(this.sourceBuffers.keys());
    return {
      connected: true,
      startedAtIso: this.startedAtIso,
      sourceLabel:
        sourceNames.length > 0
          ? `Live Host Stream (${sourceNames.join(', ')})`
          : 'Live Host Agent Connected (Awaiting Events)',
      sources: this.getSourcesArray(),
      recentEntries: this.recentEntries,
      rateStats: this.computeRateStats(),
      telemetry: this.lastTelemetry,
      report: this.lastReport,
    };
  }

  async lookupLiveIntel(ip: string): Promise<LiveOsintResponse> {
    const scope = classifyIpScope(ip);
    const offlineIntel = classifyIpIntelligence(ip).label;
    const isPrivateOrReserved = scope !== 'public';

    if (isPrivateOrReserved) {
      return {
        ip,
        fetchedAtIso: new Date().toISOString(),
        offlineScope: scope,
        offlineIntel,
        isPrivateOrReserved: true,
        ptrHostnames: [],
        shodan: {
          status: 'skipped_private',
          ports: [],
          cpes: [],
          hostnames: [],
          tags: [],
          vulns: [],
          detail: 'Skipped external lookup for non-public / RFC-reserved address',
        },
        rdap: {
          status: 'skipped_private',
          detail: 'Non-public address scope resolved offline',
        },
      };
    }

    const cached = this.intelCache.get(ip);
    if (cached && cached.expiresMs > Date.now()) {
      return cached.value;
    }

    const [ptrRes, shodanRes, rdapRes] = await Promise.allSettled([
      dns.reverse(ip),
      fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
        signal: AbortSignal.timeout(4000),
      }),
      fetch(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
        signal: AbortSignal.timeout(4500),
      }),
    ]);

    const ptrHostnames = ptrRes.status === 'fulfilled' ? ptrRes.value.slice(0, 6) : [];

    let shodan: LiveOsintResponse['shodan'] = {
      status: 'unavailable',
      ports: [],
      cpes: [],
      hostnames: [],
      tags: [],
      vulns: [],
      detail: 'Shodan InternetDB unreachable or timed out',
    };
    if (shodanRes.status === 'fulfilled') {
      if (shodanRes.value.status === 404) {
        shodan = {
          status: 'not_found',
          ports: [],
          cpes: [],
          hostnames: [],
          tags: [],
          vulns: [],
          detail: 'No open ports or CVEs recorded in Shodan InternetDB',
        };
      } else if (shodanRes.value.ok) {
        const data = (await shodanRes.value.json()) as Record<string, unknown>;
        shodan = {
          status: 'ok',
          ports: Array.isArray(data.ports) ? data.ports.map(Number) : [],
          cpes: Array.isArray(data.cpes) ? data.cpes.map(String) : [],
          hostnames: Array.isArray(data.hostnames) ? data.hostnames.map(String) : [],
          tags: Array.isArray(data.tags) ? data.tags.map(String) : [],
          vulns: Array.isArray(data.vulns) ? data.vulns.map(String) : [],
        };
      }
    }

    let rdap: LiveOsintResponse['rdap'] = {
      status: 'unavailable',
      detail: 'RDAP registry lookup unreachable or timed out',
    };
    if (rdapRes.status === 'fulfilled' && rdapRes.value.ok) {
      const data = (await rdapRes.value.json()) as Record<string, unknown>;
      rdap = {
        status: 'ok',
        name: typeof data.name === 'string' ? data.name : undefined,
        country: typeof data.country === 'string' ? data.country : undefined,
        cidr:
          typeof data.startAddress === 'string' && typeof data.endAddress === 'string'
            ? `${data.startAddress} - ${data.endAddress}`
            : undefined,
        handle: typeof data.handle === 'string' ? data.handle : undefined,
      };
    }

    const result: LiveOsintResponse = {
      ip,
      fetchedAtIso: new Date().toISOString(),
      offlineScope: scope,
      offlineIntel,
      isPrivateOrReserved: false,
      ptrHostnames,
      shodan,
      rdap,
    };

    this.intelCache.set(ip, { expiresMs: Date.now() + 15 * 60_000, value: result });
    return result;
  }

  private broadcast(eventName: string, payload: unknown): void {
    if (this.clients.size === 0) return;
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      try {
        client.write(frame);
      } catch {
        this.clients.delete(client);
      }
    }
  }

  async handleHttpRequest(
    req: IncomingMessage,
    res: ServerResponse,
    next?: () => void
  ): Promise<boolean> {
    const rawUrl = req.url ?? '/';
    const url = new URL(rawUrl, 'http://127.0.0.1');
    const path = url.pathname;

    // Normalize optional BASE_URL prefix (e.g., /LogSentinel/api/health -> /api/health)
    const apiIdx = path.indexOf('/api/');
    if (apiIdx === -1) {
      next?.();
      return false;
    }
    const apiPath = path.slice(apiIdx);

    res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') {
      res.statusCode = 204;
      res.end();
      return true;
    }

    if (apiPath === '/api/health' && req.method === 'GET') {
      sendJson(res, 200, {
        ok: true,
        service: 'logsentinel-live-agent',
        startedAtIso: this.startedAtIso,
        sourceCount: this.sourceBuffers.size,
        totalReceivedLines: this.totalReceivedLines,
      });
      return true;
    }

    if (apiPath === '/api/snapshot' && req.method === 'GET') {
      await this.refreshTelemetry();
      sendJson(res, 200, this.getSnapshot());
      return true;
    }

    if (apiPath === '/api/telemetry' && req.method === 'GET') {
      await this.refreshTelemetry();
      sendJson(res, 200, {
        telemetry: this.lastTelemetry,
        rateStats: this.computeRateStats(),
      });
      return true;
    }

    if (apiPath === '/api/stream' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });
      res.write(': connected to LogSentinel live stream\n\n');
      this.clients.add(res);
      await this.refreshTelemetry();
      res.write(`event: snapshot\ndata: ${JSON.stringify(this.getSnapshot())}\n\n`);

      const keepAlive = setInterval(() => {
        try {
          res.write(`event: ping\ndata: ${Date.now()}\n\n`);
        } catch {
          clearInterval(keepAlive);
          this.clients.delete(res);
        }
      }, 15_000);

      req.on('close', () => {
        clearInterval(keepAlive);
        this.clients.delete(res);
      });
      return true;
    }

    if (apiPath === '/api/ingest' && req.method === 'POST') {
      const body = await readRequestBody(req, MAX_INGEST_BYTES);
      if (body === null) {
        sendJson(res, 413, { error: 'Payload exceeds 1 MB limit' });
        return true;
      }

      let sourceName = url.searchParams.get('source') ?? 'http-ingest.log';
      let lines: string[] = [];
      const contentType = req.headers['content-type'] ?? '';

      if (contentType.includes('application/json')) {
        try {
          const parsed = JSON.parse(body) as { source?: string; line?: string; lines?: string[] };
          if (parsed.source) sourceName = parsed.source;
          if (Array.isArray(parsed.lines)) {
            lines = parsed.lines.map(String);
          } else if (typeof parsed.line === 'string') {
            lines = parsed.line.split(/\r?\n/);
          }
        } catch {
          sendJson(res, 400, { error: 'Invalid JSON payload' });
          return true;
        }
      } else {
        lines = body.split(/\r?\n/);
      }

      const result = this.ingestLines(sourceName, lines);
      sendJson(res, 200, { ok: true, ...result });
      return true;
    }

    if (apiPath === '/api/config' && req.method === 'POST') {
      const body = await readRequestBody(req, 256 * 1024);
      if (!body) {
        sendJson(res, 400, { error: 'Missing config payload' });
        return true;
      }
      try {
        const parsed = JSON.parse(body) as Partial<AnalysisConfig>;
        const applied = this.setConfig(parsed);
        sendJson(res, 200, { ok: true, config: applied });
      } catch {
        sendJson(res, 400, { error: 'Invalid config JSON' });
      }
      return true;
    }

    if (apiPath === '/api/clear' && req.method === 'POST') {
      this.clearBuffers();
      sendJson(res, 200, { ok: true });
      return true;
    }

    if (apiPath.startsWith('/api/intel/') && req.method === 'GET') {
      const targetIp = decodeURIComponent(apiPath.slice('/api/intel/'.length)).trim();
      if (!isValidIpLiteral(targetIp)) {
        sendJson(res, 400, { error: 'Invalid IPv4 or IPv6 literal' });
        return true;
      }
      const intel = await this.lookupLiveIntel(targetIp);
      sendJson(res, 200, intel);
      return true;
    }

    sendJson(res, 404, { error: 'Not found' });
    return true;
  }
}

function sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(data));
}

function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<string | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let rejected = false;

    req.on('data', (chunk: Buffer) => {
      if (rejected) return;
      total += chunk.length;
      if (total > maxBytes) {
        rejected = true;
        resolve(null);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (rejected) return;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', () => {
      resolve(null);
    });
  });
}
