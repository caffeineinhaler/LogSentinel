import { parseLogSources, safeMultiDecode } from './parser.ts';
import { redactLogText } from './reportExport.ts';
import type { AnalysisReport, ImpactTag, LogSourceInput, Severity, ThreatCategory } from './types.ts';

export interface DecodedPayloadAnalysis {
  original: string;
  byteLength: number;
  entropyBitsPerChar: number;
  urlDecoded: string;
  unescaped: string;
  base64Matches: Array<{ encoded: string; decoded: string }>;
  jwt: {
    header: Record<string, unknown>;
    claims: Record<string, unknown>;
    signaturePresent: boolean;
  } | null;
  suspiciousIndicators: string[];
}

export interface ExtractedIpIoc {
  ip: string;
  riskScore: number;
  maxSeverity: Severity;
  threatCount: number;
  eventCount: number;
  ipScope: string;
  ipIntel: string;
  mitreIds: string[];
  categories: ThreatCategory[];
  sourceFiles: string[];
  recommendedBan: boolean;
  allowlisted: boolean;
}

export interface ExtractedPathIoc {
  path: string;
  hits: number;
  maxSeverity: Severity;
  statuses: number[];
  impactTags: ImpactTag[];
  categories: ThreatCategory[];
}

export interface ExtractedUaIoc {
  userAgent: string;
  count: number;
  sourceIps: string[];
  flagged: boolean;
}

export interface ExtractedSecretHint {
  ruleId: string;
  sourceFile: string;
  lineNumber: number;
  sourceIp: string;
  redactedLine: string;
}

export interface ExtractedIndicatorsReport {
  ips: ExtractedIpIoc[];
  paths: ExtractedPathIoc[];
  userAgents: ExtractedUaIoc[];
  secretHints: ExtractedSecretHint[];
}

export function computeShannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

function unescapeHexUnicodeAndHtml(input: string): string {
  return input
    .replace(/\\x([0-9A-Fa-f]{2})/g, (_, h) => {
      const code = Number.parseInt(h, 16);
      return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : _;
    })
    .replace(/\\u([0-9A-Fa-f]{4})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/&#x([0-9A-Fa-f]+);/gi, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(Number(d)))
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&');
}

function tryDecodeBase64Utf8(segment: string): string | null {
  const clean = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = clean.padEnd(clean.length + ((4 - (clean.length % 4)) % 4), '=');
  try {
    const bin = atob(padded);
    if (!bin) return null;
    let printable = 0;
    for (let i = 0; i < bin.length; i++) {
      const c = bin.charCodeAt(i);
      if ((c >= 0x20 && c <= 0x7e) || c === 9 || c === 10 || c === 13) printable++;
    }
    if (printable / bin.length < 0.8) return null;
    const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

function tryParseJwt(input: string): DecodedPayloadAnalysis['jwt'] {
  const m = /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?\b/.exec(input);
  if (!m) return null;
  const parts = m[0].split('.');
  const hText = tryDecodeBase64Utf8(parts[0]);
  const cText = tryDecodeBase64Utf8(parts[1]);
  if (!hText || !cText) return null;
  try {
    const header = JSON.parse(hText) as Record<string, unknown>;
    const claims = JSON.parse(cText) as Record<string, unknown>;
    return {
      header,
      claims,
      signaturePresent: Boolean(parts[2] && parts[2].length > 0),
    };
  } catch {
    return null;
  }
}

const B64_CANDIDATE_RE = /\b[A-Za-z0-9+/_-]{16,}={0,2}\b/g;

export function decodePayloadForensics(rawInput: string): DecodedPayloadAnalysis {
  const urlDecoded = safeMultiDecode(rawInput, 4);
  const unescaped = unescapeHexUnicodeAndHtml(urlDecoded);
  const jwt = tryParseJwt(unescaped);

  const base64Matches: Array<{ encoded: string; decoded: string }> = [];
  const seen = new Set<string>();
  const scanSource = `${rawInput}\n${urlDecoded}`;
  for (const match of scanSource.matchAll(B64_CANDIDATE_RE)) {
    const token = match[0];
    if (seen.has(token) || token.length > 512) continue;
    seen.add(token);
    const decoded = tryDecodeBase64Utf8(token);
    if (decoded && decoded !== token && /[a-zA-Z{/<=(]/.test(decoded)) {
      base64Matches.push({ encoded: token, decoded });
      if (base64Matches.length >= 6) break;
    }
  }

  const combinedLower = `${unescaped} ${base64Matches.map((b) => b.decoded).join(' ')}`.toLowerCase();
  const indicators: string[] = [];
  if (/\$\{jndi:/.test(combinedLower)) indicators.push('JNDI / Log4Shell Lookup');
  if (/(?:\.\.[/\\]|\/etc\/passwd|\/\.env)/.test(combinedLower)) {
    indicators.push('Directory Traversal / Secret Probe');
  }
  if (/(?:union\s+select|information_schema|waitfor\s+delay|sleep\()/.test(combinedLower)) {
    indicators.push('SQL Injection Syntax');
  }
  if (/(?:<script|onerror\s*=|javascript:)/.test(combinedLower)) {
    indicators.push('Reflected XSS Vector');
  }
  if (/(?:169\.254\.169\.254|metadata\.google\.internal)/.test(combinedLower)) {
    indicators.push('Cloud IMDS SSRF Target');
  }
  if (/(?:\/bin\/sh|\/bin\/bash|whoami|wget\s|curl\s)/.test(combinedLower)) {
    indicators.push('Shell Execution Primitive');
  }
  if (jwt) {
    indicators.push('Embedded JWT Bearer Token');
  }

  return {
    original: rawInput,
    byteLength: new TextEncoder().encode(rawInput).byteLength,
    entropyBitsPerChar: computeShannonEntropy(rawInput),
    urlDecoded,
    unescaped,
    base64Matches,
    jwt,
    suspiciousIndicators: indicators,
  };
}

export async function sha256Hex(text: string): Promise<string> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    return 'unavailable';
  }
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

const SEV_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function extractIndicators(
  report: AnalysisReport,
  sources?: LogSourceInput[]
): ExtractedIndicatorsReport {
  const ipFindingsMap = new Map<string, Set<string>>();
  const pathMap = new Map<
    string,
    {
      hits: number;
      maxSeverity: Severity;
      statuses: Set<number>;
      impactTags: Set<ImpactTag>;
      categories: Set<ThreatCategory>;
    }
  >();
  const uaMap = new Map<string, { count: number; ips: Set<string>; flagged: boolean }>();
  const secretHints: ExtractedSecretHint[] = [];

  const recordUserAgent = (uaRaw: string, ip: string) => {
    const ua = uaRaw.trim().slice(0, 160);
    if (!ua || ua === '-') return;
    let u = uaMap.get(ua);
    if (!u) {
      u = {
        count: 0,
        ips: new Set(),
        flagged: /(?:sqlmap|nikto|nuclei|gobuster|ffuf|masscan|nmap|hydra|acunetix|zgrab|wpscan|dirbuster|nessus|openvas)/i.test(
          ua
        ),
      };
      uaMap.set(ua, u);
    }
    u.count++;
    if (ip && ip !== 'local') u.ips.add(ip);
  };

  if (sources && sources.length > 0) {
    const parsed = parseLogSources(sources, report.configUsed.format, report.configUsed.maxInputBytes);
    for (const ev of parsed.events) {
      if (ev.userAgent) recordUserAgent(ev.userAgent, ev.sourceIp);
    }
  }

  for (const f of report.findings) {
    let mitreSet = ipFindingsMap.get(f.sourceIp);
    if (!mitreSet) {
      mitreSet = new Set();
      ipFindingsMap.set(f.sourceIp, mitreSet);
    }
    mitreSet.add(f.mitreId);

    if (f.requestPath) {
      const cleanPath = f.requestPath.slice(0, 180);
      let pEntry = pathMap.get(cleanPath);
      if (!pEntry) {
        pEntry = {
          hits: 0,
          maxSeverity: f.severity,
          statuses: new Set(),
          impactTags: new Set(),
          categories: new Set(),
        };
        pathMap.set(cleanPath, pEntry);
      }
      pEntry.hits += f.eventCount;
      if (SEV_ORDER[f.severity] > SEV_ORDER[pEntry.maxSeverity]) {
        pEntry.maxSeverity = f.severity;
      }
      if (typeof f.httpStatus === 'number') pEntry.statuses.add(f.httpStatus);
      pEntry.impactTags.add(f.impactTag);
      pEntry.categories.add(f.category);
    }

    if (!sources || sources.length === 0) {
      const uaEvidence = /^Matched "([^"]+)" in userAgent$/.exec(f.evidence);
      if (uaEvidence?.[1]) {
        recordUserAgent(uaEvidence[1], f.sourceIp);
      } else {
        const uaMatch = /"([^"]+)"\s*$/.exec(f.rawSnippet);
        if (uaMatch?.[1]) recordUserAgent(uaMatch[1], f.sourceIp);
      }
    }

    if (f.category === 'secret_leak' && !f.allowlisted) {
      secretHints.push({
        ruleId: f.ruleId,
        sourceFile: f.sourceFile,
        lineNumber: f.lineNumber,
        sourceIp: f.sourceIp,
        redactedLine: redactLogText(f.rawSnippet),
      });
    }
  }

  const ips: ExtractedIpIoc[] = report.ipSummaries.map((s) => ({
    ip: s.ip,
    riskScore: s.riskScore,
    maxSeverity: s.maxSeverity,
    threatCount: s.threatCount,
    eventCount: s.totalEvents,
    ipScope: s.ipScope ?? 'public',
    ipIntel: s.ipIntel ?? 'Public Network',
    mitreIds: Array.from(ipFindingsMap.get(s.ip) ?? []),
    categories: s.categories,
    sourceFiles: s.sourceFiles ?? [],
    recommendedBan: s.recommendedBan,
    allowlisted: s.allowlisted,
  }));

  const paths: ExtractedPathIoc[] = Array.from(pathMap.entries())
    .map(([path, v]) => ({
      path,
      hits: v.hits,
      maxSeverity: v.maxSeverity,
      statuses: Array.from(v.statuses),
      impactTags: Array.from(v.impactTags),
      categories: Array.from(v.categories),
    }))
    .sort((a, b) => SEV_ORDER[b.maxSeverity] - SEV_ORDER[a.maxSeverity] || b.hits - a.hits)
    .slice(0, 80);

  const userAgents: ExtractedUaIoc[] = Array.from(uaMap.entries())
    .map(([userAgent, v]) => ({
      userAgent,
      count: v.count,
      sourceIps: Array.from(v.ips),
      flagged: v.flagged,
    }))
    .sort((a, b) => Number(b.flagged) - Number(a.flagged) || b.count - a.count)
    .slice(0, 40);

  return {
    ips,
    paths,
    userAgents,
    secretHints: secretHints.slice(0, 40),
  };
}
