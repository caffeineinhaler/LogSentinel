import type {
  AnalysisConfig,
  CustomFormatMapping,
  CustomRule,
  IpScope,
  Severity,
  ThreatCategory,
} from './types.ts';

export const ALL_CATEGORIES: ThreatCategory[] = [
  'ssh_bruteforce',
  'credential_stuffing',
  'sqli',
  'path_traversal',
  'xss_probe',
  'command_injection',
  'ssrf_probe',
  'secret_leak',
  'idor_enumeration',
  'auth_anomaly',
  'cross_service_pivot',
  'scanner_probe',
  'rate_burst',
  'statistical_anomaly',
  'privilege_escalation',
  'custom_rule',
];

export const CATEGORY_DISPLAY_NAMES: Record<ThreatCategory, string> = {
  ssh_bruteforce: 'SSH Brute-Force',
  credential_stuffing: 'Credential Stuffing',
  sqli: 'SQL Injection',
  path_traversal: 'Path Traversal / LFI',
  xss_probe: 'XSS Probe',
  command_injection: 'Command Injection / RCE',
  ssrf_probe: 'SSRF / Cloud Metadata',
  secret_leak: 'Secret / Token Leak',
  idor_enumeration: 'IDOR Scraping',
  auth_anomaly: 'Auth Anomaly',
  cross_service_pivot: 'Cross-Service Attack',
  scanner_probe: 'Scanners & Recon',
  rate_burst: 'HTTP Rate Burst',
  statistical_anomaly: 'Zero-Day Anomaly',
  privilege_escalation: 'Privilege Escalation',
  custom_rule: 'Custom Rule',
};

export const DEFAULT_ENABLED_RULES: Record<ThreatCategory, boolean> = {
  ssh_bruteforce: true,
  credential_stuffing: true,
  sqli: true,
  path_traversal: true,
  xss_probe: true,
  command_injection: true,
  ssrf_probe: true,
  secret_leak: true,
  idor_enumeration: true,
  auth_anomaly: true,
  cross_service_pivot: true,
  scanner_probe: true,
  rate_burst: true,
  statistical_anomaly: true,
  privilege_escalation: true,
  custom_rule: true,
};

export const DEFAULT_SEVERITY_WEIGHTS: Record<Severity, number> = {
  low: 8,
  medium: 18,
  high: 35,
  critical: 60,
};

export const DEFAULT_CONFIG: AnalysisConfig = {
  format: 'auto',
  bruteForceThreshold: 5,
  bruteForceWindowSec: 60,
  credentialStuffingUniqueUsers: 4,
  burstThreshold: 30,
  burstWindowSec: 10,
  scanner404Threshold: 8,
  scannerWindowSec: 60,
  idorThreshold: 6,
  autoBanScore: 50,
  bantimeSec: 3600,
  maxInputBytes: 50 * 1024 * 1024,
  maxFindings: 2500,
  allowlistIps: ['127.0.0.1', '::1'],
  suppressedPaths: [],
  suppressedRuleIds: [],
  severityWeights: { ...DEFAULT_SEVERITY_WEIGHTS },
  enabledRules: { ...DEFAULT_ENABLED_RULES },
  customRules: [],
};

export type ConfigPresetId = 'balanced' | 'strict' | 'relaxed';

export interface ConfigPreset {
  id: ConfigPresetId;
  label: string;
  description: string;
  overrides: Partial<AnalysisConfig>;
}

export const CONFIG_PRESETS: Record<ConfigPresetId, ConfigPreset> = {
  balanced: {
    id: 'balanced',
    label: 'Balanced Production',
    description: 'Recommended thresholds for standard web servers and SSH bastions.',
    overrides: {
      bruteForceThreshold: 5,
      bruteForceWindowSec: 60,
      credentialStuffingUniqueUsers: 4,
      burstThreshold: 30,
      burstWindowSec: 10,
      scanner404Threshold: 8,
      scannerWindowSec: 60,
      idorThreshold: 6,
      autoBanScore: 50,
      bantimeSec: 3600,
    },
  },
  strict: {
    id: 'strict',
    label: 'Strict Zero-Trust',
    description: 'Low-tolerance thresholds for sensitive admin gateways and private APIs.',
    overrides: {
      bruteForceThreshold: 3,
      bruteForceWindowSec: 120,
      credentialStuffingUniqueUsers: 3,
      burstThreshold: 15,
      burstWindowSec: 10,
      scanner404Threshold: 4,
      scannerWindowSec: 120,
      idorThreshold: 4,
      autoBanScore: 30,
      bantimeSec: 86400,
    },
  },
  relaxed: {
    id: 'relaxed',
    label: 'High-Traffic Tolerant',
    description: 'Wider burst limits for NATed campuses, CDNs, or noisy staging servers.',
    overrides: {
      bruteForceThreshold: 10,
      bruteForceWindowSec: 60,
      credentialStuffingUniqueUsers: 6,
      burstThreshold: 80,
      burstWindowSec: 10,
      scanner404Threshold: 20,
      scannerWindowSec: 60,
      idorThreshold: 12,
      autoBanScore: 75,
      bantimeSec: 1800,
    },
  },
};

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

function sanitizeCustomRule(rule: CustomRule): CustomRule {
  const validSeverity: Severity =
    rule.severity === 'low' ||
    rule.severity === 'medium' ||
    rule.severity === 'high' ||
    rule.severity === 'critical'
      ? rule.severity
      : 'medium';
  const validTarget =
    rule.target === 'path' ||
    rule.target === 'raw' ||
    rule.target === 'userAgent' ||
    rule.target === 'message'
      ? rule.target
      : 'raw';

  return {
    id: String(rule.id || 'custom-rule').slice(0, 64),
    name: String(rule.name || 'Custom Rule').slice(0, 80),
    severity: validSeverity,
    score: clampInt(rule.score, DEFAULT_SEVERITY_WEIGHTS[validSeverity], 1, 100),
    pattern: String(rule.pattern ?? '').slice(0, 200),
    caseInsensitive: Boolean(rule.caseInsensitive),
    target: validTarget,
    enabled: Boolean(rule.enabled),
    description: String(rule.description ?? 'User-defined detection signature.').slice(0, 240),
  };
}

function sanitizeCustomMapping(m?: CustomFormatMapping): CustomFormatMapping | undefined {
  if (!m || typeof m !== 'object') return undefined;
  const delim =
    m.delimiter === 'whitespace' ||
    m.delimiter === 'comma' ||
    m.delimiter === 'tab' ||
    m.delimiter === 'pipe'
      ? m.delimiter
      : 'whitespace';
  if (typeof m.ipIndex !== 'number' || m.ipIndex < 0 || m.ipIndex > 64) return undefined;
  const clampOpt = (v: number | null) =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 64 ? Math.round(v) : null;
  return {
    delimiter: delim,
    ipIndex: Math.round(m.ipIndex),
    timestampIndex: clampOpt(m.timestampIndex),
    pathIndex: clampOpt(m.pathIndex),
    statusIndex: clampOpt(m.statusIndex),
    userIndex: clampOpt(m.userIndex),
    messageIndex: clampOpt(m.messageIndex),
  };
}

const VALID_FORMATS = new Set([
  'auto',
  'nginx',
  'ssh_auth',
  'ufw',
  'jsonl',
  'cloudflare',
  'aws_alb',
  'caddy',
  'apache_error',
  'journald',
  'custom_mapper',
]);

/**
 * Merges partial configuration with safe bounded defaults.
 */
export function normalizeConfig(partial?: Partial<AnalysisConfig>): AnalysisConfig {
  const input = partial ?? {};
  const format =
    typeof input.format === 'string' && VALID_FORMATS.has(input.format)
      ? input.format
      : DEFAULT_CONFIG.format;

  const allowlistRaw = Array.isArray(input.allowlistIps)
    ? input.allowlistIps
    : DEFAULT_CONFIG.allowlistIps;
  const allowlistIps = Array.from(
    new Set(
      allowlistRaw
        .map((entry) => String(entry).trim())
        .filter((entry) => entry.length > 0 && (isValidIpLiteral(entry) || isValidIpv4Cidr(entry)))
    )
  );

  const suppressedPaths = Array.isArray(input.suppressedPaths)
    ? Array.from(
        new Set(
          input.suppressedPaths
            .map((p) => String(p).trim())
            .filter((p) => p.length > 0 && p.length <= 200)
        )
      )
    : [];

  const suppressedRuleIds = Array.isArray(input.suppressedRuleIds)
    ? Array.from(
        new Set(
          input.suppressedRuleIds
            .map((r) => String(r).trim())
            .filter((r) => r.length > 0 && r.length <= 64)
        )
      )
    : [];

  const severityWeights: Record<Severity, number> = {
    low: clampInt(input.severityWeights?.low, DEFAULT_SEVERITY_WEIGHTS.low, 1, 100),
    medium: clampInt(input.severityWeights?.medium, DEFAULT_SEVERITY_WEIGHTS.medium, 1, 100),
    high: clampInt(input.severityWeights?.high, DEFAULT_SEVERITY_WEIGHTS.high, 1, 100),
    critical: clampInt(input.severityWeights?.critical, DEFAULT_SEVERITY_WEIGHTS.critical, 1, 100),
  };

  const enabledRules: Record<ThreatCategory, boolean> = { ...DEFAULT_ENABLED_RULES };
  if (input.enabledRules && typeof input.enabledRules === 'object') {
    for (const cat of ALL_CATEGORIES) {
      if (typeof input.enabledRules[cat] === 'boolean') {
        enabledRules[cat] = input.enabledRules[cat];
      }
    }
  }

  const customRules = Array.isArray(input.customRules)
    ? input.customRules.slice(0, 25).map(sanitizeCustomRule)
    : [];

  return {
    format,
    bruteForceThreshold: clampInt(input.bruteForceThreshold, DEFAULT_CONFIG.bruteForceThreshold, 2, 500),
    bruteForceWindowSec: clampInt(input.bruteForceWindowSec, DEFAULT_CONFIG.bruteForceWindowSec, 5, 86400),
    credentialStuffingUniqueUsers: clampInt(
      input.credentialStuffingUniqueUsers,
      DEFAULT_CONFIG.credentialStuffingUniqueUsers,
      2,
      200
    ),
    burstThreshold: clampInt(input.burstThreshold, DEFAULT_CONFIG.burstThreshold, 3, 10000),
    burstWindowSec: clampInt(input.burstWindowSec, DEFAULT_CONFIG.burstWindowSec, 1, 3600),
    scanner404Threshold: clampInt(input.scanner404Threshold, DEFAULT_CONFIG.scanner404Threshold, 2, 1000),
    scannerWindowSec: clampInt(input.scannerWindowSec, DEFAULT_CONFIG.scannerWindowSec, 5, 86400),
    idorThreshold: clampInt(input.idorThreshold, DEFAULT_CONFIG.idorThreshold, 3, 500),
    autoBanScore: clampInt(input.autoBanScore, DEFAULT_CONFIG.autoBanScore, 1, 500),
    bantimeSec: clampInt(input.bantimeSec, DEFAULT_CONFIG.bantimeSec, 60, 2592000),
    maxInputBytes: clampInt(input.maxInputBytes, DEFAULT_CONFIG.maxInputBytes, 1024, 100 * 1024 * 1024),
    maxFindings: clampInt(input.maxFindings, DEFAULT_CONFIG.maxFindings, 50, 20000),
    allowlistIps,
    suppressedPaths,
    suppressedRuleIds,
    severityWeights,
    enabledRules,
    customRules,
    customMapping: sanitizeCustomMapping(input.customMapping),
  };
}

export function isValidIpLiteral(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 45) return false;
  if (/[^0-9a-fA-F.:]/.test(trimmed)) return false;

  if (trimmed.includes('.')) {
    const parts = trimmed.split('.');
    if (parts.length !== 4) return false;
    return parts.every((octet) => {
      if (!/^\d{1,3}$/.test(octet)) return false;
      if (octet.length > 1 && octet.startsWith('0')) return false;
      const n = Number(octet);
      return n >= 0 && n <= 255;
    });
  }

  if (!trimmed.includes(':')) return false;
  const doubleColonParts = trimmed.split('::');
  if (doubleColonParts.length > 2) return false;
  const groups = trimmed.split(':').filter((g) => g.length > 0);
  if (doubleColonParts.length === 1 && groups.length !== 8) return false;
  if (doubleColonParts.length === 2 && groups.length > 7) return false;
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

function ipv4ToUint32(ip: string): number | null {
  if (!ip.includes('.') || !isValidIpLiteral(ip)) return null;
  const parts = ip.split('.').map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

export function isValidIpv4Cidr(cidr: string): boolean {
  const slashIdx = cidr.indexOf('/');
  if (slashIdx === -1) return false;
  const ipPart = cidr.slice(0, slashIdx).trim();
  const prefixPart = cidr.slice(slashIdx + 1).trim();
  if (!/^\d{1,2}$/.test(prefixPart)) return false;
  const prefix = Number(prefixPart);
  if (prefix < 0 || prefix > 32) return false;
  return ipv4ToUint32(ipPart) !== null;
}

export function isIpAllowed(ip: string, allowlist: string[]): boolean {
  const normalizedIp = ip.trim().toLowerCase();
  if (!normalizedIp) return false;

  const ipUint = ipv4ToUint32(normalizedIp);

  for (const rawEntry of allowlist) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;

    if (!entry.includes('/')) {
      if (normalizedIp === entry) return true;
      continue;
    }

    if (ipUint === null || !isValidIpv4Cidr(entry)) continue;
    const [netIp, prefixStr] = entry.split('/');
    const netUint = ipv4ToUint32(netIp);
    if (netUint === null) continue;
    const prefix = Number(prefixStr);
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    if ((ipUint & mask) === (netUint & mask)) {
      return true;
    }
  }

  return false;
}

export function isPathSuppressed(path: string | undefined, suppressedPaths: string[]): boolean {
  if (!path || suppressedPaths.length === 0) return false;
  const clean = path.split('?')[0].toLowerCase();
  return suppressedPaths.some((prefix) => {
    const p = prefix.trim().toLowerCase();
    return p.length > 0 && clean.startsWith(p);
  });
}

export function classifyIpScope(ip: string): IpScope {
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed || trimmed === 'local') return 'local';

  if (trimmed === '::1') return 'loopback';
  if (trimmed.startsWith('fe80:') || trimmed.startsWith('fc') || trimmed.startsWith('fd')) {
    return 'private_lan';
  }
  if (trimmed.startsWith('2001:db8:')) return 'documentation';

  if (trimmed.includes('.')) {
    if (isIpAllowed(trimmed, ['127.0.0.0/8'])) return 'loopback';
    if (isIpAllowed(trimmed, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'])) {
      return 'private_lan';
    }
    if (isIpAllowed(trimmed, ['100.64.0.0/10'])) return 'cgnat';
    if (isIpAllowed(trimmed, ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'])) {
      return 'documentation';
    }
  }

  return 'public';
}

export const IP_SCOPE_LABEL: Record<IpScope, string> = {
  public: 'Public Internet',
  private_lan: 'Private LAN',
  loopback: 'Loopback',
  cgnat: 'Carrier NAT',
  documentation: 'Test/Doc Range',
  local: 'Local Host',
};
