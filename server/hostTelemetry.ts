import { execFile } from 'node:child_process';
import { accessSync, constants, readFileSync } from 'node:fs';
import os from 'node:os';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export type KernelProto = 'tcp' | 'tcp6' | 'udp' | 'udp6';

export interface KernelSocketEntry {
  proto: KernelProto;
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

export interface HostNetworkIface {
  name: string;
  address: string;
  family: string;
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
  interfaces: HostNetworkIface[];
  sockets: KernelSocketEntry[];
  listeningCount: number;
  establishedCount: number;
  externalPeerCount: number;
  activeUsers: string[];
  topProcesses: HostProcessEntry[];
  sourceProbes: HostSourceProbe[];
}

const TCP_STATES: Record<string, string> = {
  '01': 'ESTABLISHED',
  '02': 'SYN_SENT',
  '03': 'SYN_RECV',
  '04': 'FIN_WAIT1',
  '05': 'FIN_WAIT2',
  '06': 'TIME_WAIT',
  '07': 'CLOSE',
  '08': 'CLOSE_WAIT',
  '09': 'LAST_ACK',
  '0A': 'LISTEN',
  '0B': 'CLOSING',
  '0C': 'NEW_SYN_RECV',
};

export function decodeProcHexIpPort(
  hexPair: string,
  isV6: boolean
): { ip: string; port: number } {
  const [hexIp, hexPort] = hexPair.split(':');
  const port = Number.parseInt(hexPort ?? '0', 16) || 0;
  if (!hexIp) return { ip: '0.0.0.0', port };

  if (!isV6 && hexIp.length === 8) {
    // /proc/net/tcp uses host-order 32-bit hex (little-endian on x86_64/arm64)
    const b3 = Number.parseInt(hexIp.slice(0, 2), 16);
    const b2 = Number.parseInt(hexIp.slice(2, 4), 16);
    const b1 = Number.parseInt(hexIp.slice(4, 6), 16);
    const b0 = Number.parseInt(hexIp.slice(6, 8), 16);
    if (os.endianness() === 'LE') {
      return { ip: `${b0}.${b1}.${b2}.${b3}`, port };
    }
    return { ip: `${b3}.${b2}.${b1}.${b0}`, port };
  }

  if (hexIp.length === 32) {
    // Check IPv4-mapped IPv6 (0000000000000000FFFF0000xxxxxxxx in LE)
    if (
      hexIp.slice(0, 16) === '0000000000000000' &&
      (hexIp.slice(16, 24).toUpperCase() === 'FFFF0000' ||
        hexIp.slice(16, 24).toUpperCase() === '0000FFFF')
    ) {
      const v4hex = hexIp.slice(24, 32);
      const b3 = Number.parseInt(v4hex.slice(0, 2), 16);
      const b2 = Number.parseInt(v4hex.slice(2, 4), 16);
      const b1 = Number.parseInt(v4hex.slice(4, 6), 16);
      const b0 = Number.parseInt(v4hex.slice(6, 8), 16);
      const mapped =
        os.endianness() === 'LE'
          ? `${b0}.${b1}.${b2}.${b3}`
          : `${b3}.${b2}.${b1}.${b0}`;
      return { ip: mapped, port };
    }

    if (hexIp === '00000000000000000000000000000000') {
      return { ip: '::', port };
    }
    if (
      hexIp === '00000000000000000000000001000000' ||
      hexIp === '00000000000000000000000000000001'
    ) {
      return { ip: '::1', port };
    }

    // Reorder bytes within each 32-bit LE word cleanly
    const words: string[] = [];
    const le = os.endianness() === 'LE';
    for (let w = 0; w < 32; w += 8) {
      const chunk = hexIp.slice(w, w + 8);
      if (le) {
        words.push(chunk.slice(6, 8) + chunk.slice(4, 6));
        words.push(chunk.slice(2, 4) + chunk.slice(0, 2));
      } else {
        words.push(chunk.slice(0, 4));
        words.push(chunk.slice(4, 8));
      }
    }
    return {
      ip: words.map((grp) => grp.replace(/^0+/, '') || '0').join(':'),
      port,
    };
  }

  return { ip: hexIp, port };
}

function isExternalIpAddress(ip: string): boolean {
  if (!ip) return false;
  if (
    ip === '0.0.0.0' ||
    ip === '::' ||
    ip === '::1' ||
    ip.startsWith('127.') ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    ip.startsWith('fe80:') ||
    ip.startsWith('fc') ||
    ip.startsWith('fd')
  ) {
    return false;
  }
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1]);
    if (second >= 16 && second <= 31) return false;
  }
  return true;
}

export function parseProcNetTable(raw: string, proto: KernelProto): KernelSocketEntry[] {
  const isV6 = proto === 'tcp6' || proto === 'udp6';
  const lines = raw.split(/\r?\n/);
  const out: KernelSocketEntry[] = [];

  for (let i = 1; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length < 10) continue;

    const local = decodeProcHexIpPort(cols[1], isV6);
    const remote = decodeProcHexIpPort(cols[2], isV6);
    const stateCode = cols[3].toUpperCase();
    const state =
      TCP_STATES[stateCode] ?? (proto.startsWith('udp') ? `UDP_${stateCode}` : stateCode);
    const uid = Number.parseInt(cols[7] ?? '0', 10) || 0;
    const inode = cols[9] ?? '0';

    out.push({
      proto,
      localIp: local.ip,
      localPort: local.port,
      remoteIp: remote.ip,
      remotePort: remote.port,
      state,
      uid,
      inode,
      isExternalPeer: remote.port > 0 && isExternalIpAddress(remote.ip),
    });
  }

  return out;
}

export function readKernelSockets(): KernelSocketEntry[] {
  const files: Array<{ path: string; proto: KernelProto }> = [
    { path: '/proc/net/tcp', proto: 'tcp' },
    { path: '/proc/net/tcp6', proto: 'tcp6' },
    { path: '/proc/net/udp', proto: 'udp' },
    { path: '/proc/net/udp6', proto: 'udp6' },
  ];

  const sockets: KernelSocketEntry[] = [];
  for (const f of files) {
    try {
      const content = readFileSync(f.path, 'utf8');
      sockets.push(...parseProcNetTable(content, f.proto));
    } catch {
      // Non-Linux or restricted proc entry
    }
  }

  sockets.sort((a, b) => {
    const aActive = a.state === 'ESTABLISHED' ? 2 : a.state === 'LISTEN' ? 1 : 0;
    const bActive = b.state === 'ESTABLISHED' ? 2 : b.state === 'LISTEN' ? 1 : 0;
    if (bActive !== aActive) return bActive - aActive;
    if (a.isExternalPeer !== b.isExternalPeer) return a.isExternalPeer ? -1 : 1;
    return a.localPort - b.localPort;
  });

  return sockets;
}

function readAccurateMemStats(): { totalMb: number; usedMb: number; pct: number } {
  const totalBytes = os.totalmem();
  const totalMb = Math.round(totalBytes / (1024 * 1024));
  let availBytes = os.freemem();

  try {
    const meminfo = readFileSync('/proc/meminfo', 'utf8');
    const match = /^MemAvailable:\s+(\d+)\s+kB/m.exec(meminfo);
    if (match) {
      availBytes = Number(match[1]) * 1024;
    }
  } catch {
    // Fallback to os.freemem()
  }

  const usedBytes = Math.max(0, totalBytes - availBytes);
  const usedMb = Math.round(usedBytes / (1024 * 1024));
  const pct = totalMb > 0 ? Math.round((usedMb / totalMb) * 1000) / 10 : 0;
  return { totalMb, usedMb, pct };
}

function checkReadableFileProbe(path: string, label: string): HostSourceProbe {
  try {
    accessSync(path, constants.F_OK);
  } catch {
    return {
      id: path,
      label,
      kind: 'file',
      status: 'missing',
      detail: `${path} not present on this host`,
    };
  }
  try {
    accessSync(path, constants.R_OK);
    return {
      id: path,
      label,
      kind: 'file',
      status: 'available',
      detail: `${path} readable for real-time byte-offset tailing`,
    };
  } catch {
    return {
      id: path,
      label,
      kind: 'file',
      status: 'permission_denied',
      detail: `${path} exists but requires root/adm read permission`,
    };
  }
}

export async function probeHostLogSources(watchedFiles: string[] = []): Promise<HostSourceProbe[]> {
  const probes: HostSourceProbe[] = [
    {
      id: 'proc-net',
      label: '/proc/net/{tcp,udp}',
      kind: 'proc',
      status: 'streaming',
      detail: 'Direct Linux kernel socket table polling',
    },
    {
      id: 'http-ingest',
      label: 'HTTP Ingest (/api/ingest)',
      kind: 'ingest',
      status: 'streaming',
      detail: 'Accepts real-time raw/JSONL log lines from apps, Nginx, or curl',
    },
  ];

  try {
    await execFileAsync('journalctl', ['-n', '1', '--no-pager', '-o', 'json'], {
      timeout: 1200,
    });
    probes.push({
      id: 'journalctl',
      label: 'systemd-journald (journalctl)',
      kind: 'journald',
      status: 'streaming',
      detail: 'Streaming live kernel, UFW, SSH & systemd events via journalctl -f',
    });
  } catch {
    probes.push({
      id: 'journalctl',
      label: 'systemd-journald (journalctl)',
      kind: 'journald',
      status: 'permission_denied',
      detail: 'journalctl unavailable or restricted for current user',
    });
  }

  const candidatePaths = [
    { path: '/var/log/auth.log', label: 'OpenSSH auth.log' },
    { path: '/var/log/syslog', label: 'System syslog' },
    { path: '/var/log/ufw.log', label: 'UFW Firewall log' },
    { path: '/var/log/nginx/access.log', label: 'Nginx access.log' },
    { path: '/var/log/nginx/error.log', label: 'Nginx error.log' },
    ...watchedFiles.map((path) => ({ path, label: path })),
  ];

  const seen = new Set<string>();
  for (const c of candidatePaths) {
    if (seen.has(c.path)) continue;
    seen.add(c.path);
    probes.push(checkReadableFileProbe(c.path, c.label));
  }

  return probes;
}

async function readActiveUsers(): Promise<string[]> {
  try {
    const { stdout } = await execFileAsync('who', [], { timeout: 1000 });
    return stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 12);
  } catch {
    return [];
  }
}

async function readTopProcesses(): Promise<HostProcessEntry[]> {
  try {
    const { stdout } = await execFileAsync(
      'ps',
      ['-eo', 'pid=,ppid=,user=,%cpu=,%mem=,comm=', '--sort=-%cpu'],
      { timeout: 1200 }
    );
    const list: HostProcessEntry[] = [];
    for (const raw of stdout.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 6) continue;
      list.push({
        pid: Number(parts[0]) || 0,
        ppid: Number(parts[1]) || 0,
        user: parts[2],
        cpuPct: Number(parts[3]) || 0,
        memPct: Number(parts[4]) || 0,
        command: parts.slice(5).join(' '),
      });
      if (list.length >= 20) break;
    }
    return list;
  } catch {
    return [];
  }
}

export async function captureHostTelemetry(
  sourceProbes: HostSourceProbe[]
): Promise<HostTelemetrySnapshot> {
  const cpus = os.cpus();
  const load = os.loadavg() as [number, number, number];
  const mem = readAccurateMemStats();
  const netIfaces = os.networkInterfaces();
  const interfaces: HostNetworkIface[] = [];

  for (const [name, addrs] of Object.entries(netIfaces)) {
    if (!addrs) continue;
    for (const addr of addrs) {
      if (addr.internal) continue;
      interfaces.push({
        name,
        address: addr.address,
        family: addr.family,
      });
    }
  }

  const sockets = readKernelSockets();
  const [activeUsers, topProcesses] = await Promise.all([
    readActiveUsers(),
    readTopProcesses(),
  ]);

  let listeningCount = 0;
  let establishedCount = 0;
  let externalPeerCount = 0;
  for (const s of sockets) {
    if (s.state === 'LISTEN') listeningCount++;
    if (s.state === 'ESTABLISHED') establishedCount++;
    if (s.isExternalPeer) externalPeerCount++;
  }

  return {
    capturedAtIso: new Date().toISOString(),
    hostname: os.hostname(),
    platform: os.platform(),
    arch: os.arch(),
    kernelRelease: os.release(),
    uptimeSec: Math.round(os.uptime()),
    cpuModel: cpus[0]?.model ?? 'Unknown CPU',
    cpuCount: cpus.length || 1,
    loadAvg: [
      Math.round(load[0] * 100) / 100,
      Math.round(load[1] * 100) / 100,
      Math.round(load[2] * 100) / 100,
    ],
    memTotalMb: mem.totalMb,
    memUsedMb: mem.usedMb,
    memUsedPct: mem.pct,
    interfaces,
    sockets: sockets.slice(0, 120),
    listeningCount,
    establishedCount,
    externalPeerCount,
    activeUsers,
    topProcesses,
    sourceProbes,
  };
}
