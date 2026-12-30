import type { AnalysisConfig, AnalysisReport, LogSourceInput } from '../engine/types.ts';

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

export interface KernelSocketEntry {
  proto: 'tcp' | 'tcp6' | 'udp' | 'udp6';
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  state: string;
  uid: number;
  inode: string;
  isExternalPeer: boolean;
}

export interface HostProcessEntry {
  pid: number;
  ppid: number;
  user: string;
  cpuPct: number;
  memPct: number;
  command: string;
}

export interface HostSourceProbe {
  id: string;
  label: string;
  kind: 'journald' | 'file' | 'proc' | 'ingest';
  status: 'streaming' | 'available' | 'permission_denied' | 'missing';
  detail: string;
}

export interface HostTelemetrySnapshot {
  capturedAtIso: string;
  hostname: string;
  platform: string;
  arch: string;
  kernelRelease: string;
  uptimeSec: number;
  cpuModel: string;
  cpuCount: number;
  loadAvg: [number, number, number];
  memTotalMb: number;
  memUsedMb: number;
  memUsedPct: number;
  interfaces: Array<{ name: string; address: string; family: string }>;
  sockets: KernelSocketEntry[];
  listeningCount: number;
  establishedCount: number;
  externalPeerCount: number;
  activeUsers: string[];
  topProcesses: HostProcessEntry[];
  sourceProbes: HostSourceProbe[];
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

function buildSameOriginApiUrl(path: string): string {
  const base = import.meta.env.BASE_URL || '/';
  const prefix = base.endsWith('/') ? base.slice(0, -1) : base;
  return `${prefix}${path}`;
}

export function isLocalhostOrigin(): boolean {
  if (typeof window === 'undefined') return false;
  const h = window.location.hostname;
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
}

export async function probeLiveAgentHealth(customOrigin?: string): Promise<{
  available: boolean;
  baseUrl: string | null;
}> {
  const url = customOrigin
    ? `${customOrigin.replace(/\/$/, '')}/api/health`
    : buildSameOriginApiUrl('/api/health');

  try {
    const resp = await fetch(url, { signal: AbortSignal.timeout(1500) });
    if (!resp.ok) return { available: false, baseUrl: null };
    const ct = resp.headers.get('content-type') ?? '';
    if (!ct.includes('application/json')) return { available: false, baseUrl: null };
    const data = (await resp.json()) as { ok?: boolean; service?: string };
    if (data.ok && data.service === 'logsentinel-live-agent') {
      return { available: true, baseUrl: customOrigin ? customOrigin.replace(/\/$/, '') : '' };
    }
    return { available: false, baseUrl: null };
  } catch {
    return { available: false, baseUrl: null };
  }
}

export function buildAgentEndpoint(agentBaseUrl: string, apiPath: string): string {
  if (!agentBaseUrl) return buildSameOriginApiUrl(apiPath);
  return `${agentBaseUrl.replace(/\/$/, '')}${apiPath}`;
}

export async function pushAgentConfig(
  agentBaseUrl: string,
  config: AnalysisConfig
): Promise<void> {
  await fetch(buildAgentEndpoint(agentBaseUrl, '/api/config'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(config),
  });
}

export async function ingestToAgent(
  agentBaseUrl: string,
  source: string,
  text: string
): Promise<{ ingested: number; threatsTriggered: number }> {
  const resp = await fetch(
    buildAgentEndpoint(agentBaseUrl, `/api/ingest?source=${encodeURIComponent(source)}`),
    {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: text,
    }
  );
  if (!resp.ok) {
    throw new Error(`Ingest HTTP ${resp.status}`);
  }
  return (await resp.json()) as { ingested: number; threatsTriggered: number };
}

export async function clearAgentBuffers(agentBaseUrl: string): Promise<void> {
  await fetch(buildAgentEndpoint(agentBaseUrl, '/api/clear'), {
    method: 'POST',
  });
}
