import { isValidIpLiteral } from './config.ts';
import type {
  CustomFormatMapping,
  LogEvent,
  LogFormat,
  LogSourceInput,
  ParsedLogFormat,
  SshOutcome,
  UnparsedLineSample,
} from './types.ts';

const MONTHS: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

const NGINX_LINE_RE =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP\/[0-9.]+)?"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/;

const SYSLOG_CLASSIC_RE =
  /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+\S+\s+([^\s:[]+)(?:\[\d+\])?:\s+(.*)$/;

const SYSLOG_ISO_RE =
  /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\S+\s+([^\s:[]+)(?:\[\d+\])?:\s+(.*)$/;

const NGINX_DATE_RE =
  /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4}|UTC|GMT)$/;

const AWS_ALB_RE =
  /^(?:http|https|h2|ws|wss)\s+(\S+)\s+\S+\s+([0-9a-fA-F.:[\]]+?):(\d+)\s+\S+\s+[\d.-]+\s+[\d.-]+\s+[\d.-]+\s+(\d{3})\s+\S+\s+\d+\s+\d+\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP\/[0-9.]+)?"\s+"([^"]*)"/;

const APACHE_ERROR_RE =
  /^\[(?:[A-Z][a-z]{2}\s+)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s+(\d{4})\]\s+\[([^\]]+)\](?:\s+\[pid\s+\d+[^\]]*\])?(?:\s+\[client\s+([0-9a-fA-F.:[\]]+?)(?::\d+)?\])?\s+(.*)$/;

const UFW_SRC_RE = /\bSRC=([0-9a-fA-F.:]+)\b/;
const UFW_DPT_RE = /\bDPT=(\d+)\b/;
const UFW_PROTO_RE = /\bPROTO=([A-Za-z0-9]+)\b/;

const IP_EXTRACT_RE = /\bfrom\s+([0-9a-fA-F.:]+)\b/;
const RHOST_EXTRACT_RE = /\brhost=([0-9a-fA-F.:]+)\b/;
const SSH_FAILED_USER_RE = /Failed (?:password|publickey) for (?:invalid user )?([^\s]+)\s+from/i;
const SSH_INVALID_USER_RE = /Invalid user\s+([^\s]+)\s+from/i;
const SSH_ACCEPTED_USER_RE =
  /Accepted\s+(password|publickey|keyboard-interactive)\s+for\s+([^\s]+)\s+from/i;
const SUDO_USER_RE = /\buser=([^\s;]+)/i;

export function safeMultiDecode(input: string, maxPasses = 3): string {
  let current = input;
  for (let i = 0; i < maxPasses; i++) {
    if (!current.includes('%')) break;
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      const partial = current.replace(/%([0-9A-Fa-f]{2})/g, (match, hex) => {
        const code = Number.parseInt(hex, 16);
        return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : match;
      });
      if (partial === current) break;
      current = partial;
    }
  }
  return current;
}

function stripIpBrackets(ip: string): string {
  return ip.replace(/^\[|\]$/g, '');
}

function parseNginxTimestamp(raw: string): number | null {
  const m = NGINX_DATE_RE.exec(raw.trim());
  if (!m) {
    const parsed = Date.parse(raw);
    return Number.isNaN(parsed) ? null : parsed;
  }
  const day = Number(m[1]);
  const month = MONTHS[m[2]];
  const year = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const tz = m[7];

  if (month === undefined) return null;
  let utcMs = Date.UTC(year, month, day, hour, minute, second);
  if (tz !== 'UTC' && tz !== 'GMT') {
    const sign = tz.startsWith('-') ? -1 : 1;
    const tzHours = Number(tz.slice(1, 3));
    const tzMinutes = Number(tz.slice(3, 5));
    const offsetMs = sign * (tzHours * 60 + tzMinutes) * 60_000;
    utcMs -= offsetMs;
  }
  return utcMs;
}

function parseSyslogClassicTimestamp(
  monthStr: string,
  dayStr: string,
  hourStr: string,
  minStr: string,
  secStr: string,
  referenceYear: number
): number | null {
  const month = MONTHS[monthStr];
  if (month === undefined) return null;
  return Date.UTC(
    referenceYear,
    month,
    Number(dayStr),
    Number(hourStr),
    Number(minStr),
    Number(secStr)
  );
}

function formatTimestampIso(tsMs: number | null): string {
  if (tsMs === null || !Number.isFinite(tsMs)) return 'Unknown';
  return new Date(tsMs).toISOString();
}

function parseTimestampAny(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    if (raw > 1e15) return Math.round(raw / 1000); // microseconds (journald)
    return raw < 1e12 ? Math.round(raw * 1000) : Math.round(raw);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^\d{10,16}$/.test(trimmed)) {
      return parseTimestampAny(Number(trimmed));
    }
    const parsed = Date.parse(trimmed);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

function extractPathFromUrl(urlOrPath: string): string {
  if (urlOrPath.startsWith('http://') || urlOrPath.startsWith('https://')) {
    try {
      const u = new URL(urlOrPath);
      return `${u.pathname}${u.search}`;
    } catch {
      return urlOrPath;
    }
  }
  return urlOrPath;
}

function parseNginxLine(line: string, lineNumber: number, sourceFile: string): LogEvent | null {
  const m = NGINX_LINE_RE.exec(line);
  if (!m) return null;

  const candidateIp = m[1];
  if (!isValidIpLiteral(candidateIp)) return null;

  const tsMs = parseNginxTimestamp(m[2]);
  const method = m[3];
  const path = extractPathFromUrl(m[4]);
  const status = Number(m[5]);
  const bytes = m[6] === '-' ? 0 : Number(m[6]);
  const userAgent = m[8] ?? '';

  return {
    lineNumber,
    sourceFile,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp: candidateIp,
    format: 'nginx',
    method,
    path,
    decodedPath: safeMultiDecode(path),
    status,
    bytes: Number.isFinite(bytes) ? bytes : 0,
    userAgent,
    rawLine: line,
  };
}

function parseAwsAlbLine(line: string, lineNumber: number, sourceFile: string): LogEvent | null {
  const m = AWS_ALB_RE.exec(line);
  if (!m) return null;
  const candidateIp = stripIpBrackets(m[2]);
  if (!isValidIpLiteral(candidateIp)) return null;

  const tsMs = parseTimestampAny(m[1]);
  const status = Number(m[4]);
  const method = m[5];
  const path = extractPathFromUrl(m[6]);
  const userAgent = m[7] ?? '';

  return {
    lineNumber,
    sourceFile,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp: candidateIp,
    format: 'aws_alb',
    method,
    path,
    decodedPath: safeMultiDecode(path),
    status,
    userAgent,
    rawLine: line,
  };
}

function parseApacheErrorLine(line: string, lineNumber: number, sourceFile: string): LogEvent | null {
  const m = APACHE_ERROR_RE.exec(line);
  if (!m) return null;
  const tsMs = parseSyslogClassicTimestamp(m[1], m[2], m[3], m[4], m[5], Number(m[6]));
  const rawIp = m[8] ? stripIpBrackets(m[8]) : '';
  const sourceIp = isValidIpLiteral(rawIp) ? rawIp : 'local';
  const message = m[9];

  return {
    lineNumber,
    sourceFile,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp,
    format: 'apache_error',
    message,
    rawLine: line,
  };
}

function extractSyslogHeader(
  line: string,
  referenceYear: number
): { tsMs: number | null; proc: string; message: string } | null {
  const isoMatch = SYSLOG_ISO_RE.exec(line);
  if (isoMatch) {
    const parsed = Date.parse(isoMatch[1]);
    return {
      tsMs: Number.isNaN(parsed) ? null : parsed,
      proc: isoMatch[2],
      message: isoMatch[3],
    };
  }
  const classicMatch = SYSLOG_CLASSIC_RE.exec(line);
  if (!classicMatch) return null;
  return {
    tsMs: parseSyslogClassicTimestamp(
      classicMatch[1],
      classicMatch[2],
      classicMatch[3],
      classicMatch[4],
      classicMatch[5],
      referenceYear
    ),
    proc: classicMatch[6],
    message: classicMatch[7],
  };
}

function parseUfwLine(
  line: string,
  lineNumber: number,
  referenceYear: number,
  sourceFile: string
): LogEvent | null {
  if (!line.includes('[UFW ')) return null;

  let tsMs: number | null = null;
  let message = line;

  const header = extractSyslogHeader(line, referenceYear);
  if (header) {
    tsMs = header.tsMs;
    message = header.message;
  }

  const srcMatch = UFW_SRC_RE.exec(message);
  if (!srcMatch || !isValidIpLiteral(srcMatch[1])) return null;

  const dptMatch = UFW_DPT_RE.exec(message);
  const protoMatch = UFW_PROTO_RE.exec(message);
  const dstPort = dptMatch ? Number(dptMatch[1]) : undefined;
  const proto = protoMatch?.[1];

  return {
    lineNumber,
    sourceFile,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp: srcMatch[1],
    format: 'ufw',
    dstPort,
    proto,
    message,
    rawLine: line,
  };
}

function interpretSshMessage(
  proc: string,
  message: string
): {
  sourceIp: string;
  sshOutcome?: SshOutcome;
  username?: string;
  authMethod?: string;
} {
  const ipMatch = IP_EXTRACT_RE.exec(message) ?? RHOST_EXTRACT_RE.exec(message);
  const candidateIp = ipMatch?.[1] ?? '';
  const sourceIp = isValidIpLiteral(candidateIp) ? candidateIp : 'local';

  let sshOutcome: SshOutcome | undefined;
  let username: string | undefined;
  let authMethod: string | undefined;

  const failedMatch = SSH_FAILED_USER_RE.exec(message);
  if (failedMatch) {
    sshOutcome = 'failed';
    username = failedMatch[1];
  } else if (/Invalid user/i.test(message)) {
    sshOutcome = 'invalid_user';
    username = SSH_INVALID_USER_RE.exec(message)?.[1];
  } else {
    const acceptedMatch = SSH_ACCEPTED_USER_RE.exec(message);
    if (acceptedMatch) {
      sshOutcome = 'accepted';
      authMethod = acceptedMatch[1].toLowerCase();
      username = acceptedMatch[2];
    } else if (
      proc.toLowerCase().includes('sudo') ||
      /authentication failure|NOT in sudoers|incorrect password attempts/i.test(message)
    ) {
      sshOutcome = 'sudo_fail';
      username = SUDO_USER_RE.exec(message)?.[1];
    } else if (/Connection closed|Disconnected from/i.test(message)) {
      sshOutcome = 'disconnect';
    }
  }

  return { sourceIp, sshOutcome, username, authMethod };
}

function parseSshLine(
  line: string,
  lineNumber: number,
  referenceYear: number,
  sourceFile: string
): LogEvent | null {
  if (line.includes('[UFW ')) return null;

  const header = extractSyslogHeader(line, referenceYear);
  if (!header) return null;

  const { tsMs, proc, message } = header;
  const { sourceIp, sshOutcome, username, authMethod } = interpretSshMessage(proc, message);

  if (!sshOutcome && sourceIp === 'local' && !/sshd|sudo|pam_unix|su/i.test(proc)) {
    return null;
  }

  return {
    lineNumber,
    sourceFile,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp,
    format: 'ssh_auth',
    username,
    authMethod,
    sshOutcome,
    message,
    rawLine: line,
  };
}

function parseJsonStructuredLine(
  line: string,
  lineNumber: number,
  sourceFile: string,
  forcedFormat?: 'jsonl' | 'cloudflare' | 'caddy' | 'journald'
): LogEvent | null {
  if (!line.startsWith('{')) return null;
  let obj: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(line);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    obj = parsed as Record<string, unknown>;
  } catch {
    return null;
  }

  // 1. Cloudflare HTTP / Edge Logpush JSON
  if (
    forcedFormat === 'cloudflare' ||
    ('ClientIP' in obj && ('ClientRequestURI' in obj || 'EdgeResponseStatus' in obj))
  ) {
    const rawIp = String(obj.ClientIP ?? '').trim();
    if (!isValidIpLiteral(rawIp)) return null;
    const tsMs = parseTimestampAny(obj.EdgeStartTimestamp ?? obj.Timestamp);
    const path = typeof obj.ClientRequestURI === 'string' ? obj.ClientRequestURI : '/';
    const status =
      typeof obj.EdgeResponseStatus === 'number' ? obj.EdgeResponseStatus : undefined;
    const method =
      typeof obj.ClientRequestMethod === 'string'
        ? obj.ClientRequestMethod.toUpperCase()
        : undefined;
    const userAgent =
      typeof obj.ClientRequestUserAgent === 'string' ? obj.ClientRequestUserAgent : '';

    return {
      lineNumber,
      sourceFile,
      timestampMs: tsMs,
      timestampIso: formatTimestampIso(tsMs),
      sourceIp: rawIp,
      format: 'cloudflare',
      method,
      path,
      decodedPath: safeMultiDecode(path),
      status,
      userAgent,
      rawLine: line,
    };
  }

  // 2. Caddy Structured JSON Access Log
  if (
    forcedFormat === 'caddy' ||
    (obj.request && typeof obj.request === 'object' && !Array.isArray(obj.request))
  ) {
    const req = (obj.request ?? {}) as Record<string, unknown>;
    const rawIp = String(req.client_ip ?? req.remote_ip ?? '').split(':')[0].trim();
    if (!isValidIpLiteral(rawIp)) return null;
    const tsMs = parseTimestampAny(obj.ts ?? obj.time);
    const path = typeof req.uri === 'string' ? req.uri : '/';
    const method = typeof req.method === 'string' ? req.method.toUpperCase() : undefined;
    const status = typeof obj.status === 'number' ? obj.status : undefined;
    const headers = req.headers as Record<string, unknown> | undefined;
    const uaVal = headers?.['User-Agent'];
    const userAgent = Array.isArray(uaVal)
      ? String(uaVal[0] ?? '')
      : typeof uaVal === 'string'
        ? uaVal
        : '';

    return {
      lineNumber,
      sourceFile,
      timestampMs: tsMs,
      timestampIso: formatTimestampIso(tsMs),
      sourceIp: rawIp,
      format: 'caddy',
      method,
      path,
      decodedPath: safeMultiDecode(path),
      status,
      userAgent,
      rawLine: line,
    };
  }

  // 3. Systemd journalctl JSON (`journalctl -o json`)
  if (
    forcedFormat === 'journald' ||
    ('MESSAGE' in obj && ('__REALTIME_TIMESTAMP' in obj || '_COMM' in obj || 'SYSLOG_IDENTIFIER' in obj))
  ) {
    const message = String(obj.MESSAGE ?? '');
    const proc = String(obj.SYSLOG_IDENTIFIER ?? obj._COMM ?? 'journald');
    const tsMs = parseTimestampAny(obj.__REALTIME_TIMESTAMP ?? obj._SOURCE_REALTIME_TIMESTAMP);

    if (message.includes('[UFW ')) {
      const srcMatch = UFW_SRC_RE.exec(message);
      if (!srcMatch || !isValidIpLiteral(srcMatch[1])) return null;
      return {
        lineNumber,
        sourceFile,
        timestampMs: tsMs,
        timestampIso: formatTimestampIso(tsMs),
        sourceIp: srcMatch[1],
        format: 'journald',
        dstPort: UFW_DPT_RE.exec(message) ? Number(UFW_DPT_RE.exec(message)![1]) : undefined,
        proto: UFW_PROTO_RE.exec(message)?.[1],
        message,
        rawLine: line,
      };
    }

    const sshInfo = interpretSshMessage(proc, message);
    return {
      lineNumber,
      sourceFile,
      timestampMs: tsMs,
      timestampIso: formatTimestampIso(tsMs),
      sourceIp: sshInfo.sourceIp,
      format: 'journald',
      username: sshInfo.username,
      authMethod: sshInfo.authMethod,
      sshOutcome: sshInfo.sshOutcome,
      message,
      rawLine: line,
    };
  }

  // 4. Generic JSONL
  const rawIp = String(obj.ip ?? obj.client_ip ?? obj.remote_addr ?? obj.sourceIp ?? '').trim();
  const sourceIp = isValidIpLiteral(rawIp) ? rawIp : 'local';
  const tsMs = parseTimestampAny(obj.timestamp ?? obj.time ?? obj.ts ?? obj['@timestamp']);

  const path =
    typeof obj.path === 'string'
      ? obj.path
      : typeof obj.url === 'string'
        ? obj.url
        : typeof obj.uri === 'string'
          ? obj.uri
          : undefined;

  const statusVal = obj.status ?? obj.status_code ?? obj.statusCode;
  const status =
    typeof statusVal === 'number' && Number.isFinite(statusVal)
      ? statusVal
      : typeof statusVal === 'string' && /^\d{3}$/.test(statusVal)
        ? Number(statusVal)
        : undefined;

  const method = typeof obj.method === 'string' ? obj.method.toUpperCase() : undefined;
  const userAgent =
    typeof obj.user_agent === 'string'
      ? obj.user_agent
      : typeof obj.userAgent === 'string'
        ? obj.userAgent
        : typeof obj.ua === 'string'
          ? obj.ua
          : undefined;
  const username =
    typeof obj.username === 'string'
      ? obj.username
      : typeof obj.user === 'string'
        ? obj.user
        : undefined;
  const message =
    typeof obj.message === 'string'
      ? obj.message
      : typeof obj.msg === 'string'
        ? obj.msg
        : typeof obj.event === 'string'
          ? obj.event
          : undefined;

  let sshOutcome: SshOutcome | undefined;
  const outcomeRaw = String(obj.outcome ?? obj.event ?? message ?? '').toLowerCase();
  if (outcomeRaw.includes('failed') || outcomeRaw.includes('auth_fail')) {
    sshOutcome = 'failed';
  } else if (outcomeRaw.includes('invalid user')) {
    sshOutcome = 'invalid_user';
  } else if (outcomeRaw.includes('sudo') || outcomeRaw.includes('privilege')) {
    sshOutcome = 'sudo_fail';
  } else if (outcomeRaw.includes('accepted')) {
    sshOutcome = 'accepted';
  }

  if (sourceIp === 'local' && !path && !message && !sshOutcome) {
    return null;
  }

  return {
    lineNumber,
    sourceFile,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp,
    format: 'jsonl',
    method,
    path,
    decodedPath: path ? safeMultiDecode(path) : undefined,
    status,
    userAgent,
    username,
    sshOutcome,
    message,
    rawLine: line,
  };
}

export function splitLineTokens(
  line: string,
  delimiter: CustomFormatMapping['delimiter']
): string[] {
  if (delimiter === 'comma') return line.split(',').map((t) => t.trim());
  if (delimiter === 'tab') return line.split('\t').map((t) => t.trim());
  if (delimiter === 'pipe') return line.split('|').map((t) => t.trim());
  return line.trim().split(/\s+/);
}

function parseCustomMappedLine(
  line: string,
  lineNumber: number,
  sourceFile: string,
  mapping?: CustomFormatMapping
): LogEvent | null {
  if (!mapping) return null;
  const tokens = splitLineTokens(line, mapping.delimiter);
  const rawIp = stripIpBrackets((tokens[mapping.ipIndex] ?? '').replace(/:\d+$/, ''));
  if (!isValidIpLiteral(rawIp)) return null;

  const tsMs =
    mapping.timestampIndex !== null ? parseTimestampAny(tokens[mapping.timestampIndex]) : null;
  const path = mapping.pathIndex !== null ? tokens[mapping.pathIndex] : undefined;
  const statusStr = mapping.statusIndex !== null ? tokens[mapping.statusIndex] : undefined;
  const status = statusStr && /^\d{3}$/.test(statusStr) ? Number(statusStr) : undefined;
  const username = mapping.userIndex !== null ? tokens[mapping.userIndex] : undefined;
  const message =
    mapping.messageIndex !== null
      ? tokens.slice(mapping.messageIndex).join(' ')
      : line;

  return {
    lineNumber,
    sourceFile,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp: rawIp,
    format: 'custom_mapper',
    path,
    decodedPath: path ? safeMultiDecode(path) : undefined,
    status,
    username,
    message,
    rawLine: line,
  };
}

export interface ParseResult {
  events: LogEvent[];
  totalLines: number;
  parsedLines: number;
  malformedLines: number;
  unparsedSamples: UnparsedLineSample[];
  detectedFormat: ParsedLogFormat | 'mixed' | 'unknown';
  sourceFiles: string[];
  truncatedBytes: boolean;
}

export function parseLogSources(
  sources: LogSourceInput[],
  format: LogFormat = 'auto',
  maxInputBytes = 50 * 1024 * 1024,
  referenceYear = new Date().getUTCFullYear(),
  customMapping?: CustomFormatMapping
): ParseResult {
  const events: LogEvent[] = [];
  const unparsedSamples: UnparsedLineSample[] = [];
  const formatCounts: Record<ParsedLogFormat, number> = {
    nginx: 0,
    ssh_auth: 0,
    ufw: 0,
    jsonl: 0,
    cloudflare: 0,
    aws_alb: 0,
    caddy: 0,
    apache_error: 0,
    journald: 0,
    custom_mapper: 0,
  };

  let totalBytes = 0;
  let truncatedBytes = false;
  let totalLines = 0;
  let malformedLines = 0;
  const sourceFiles: string[] = [];

  for (const src of sources) {
    const fileName = src.name || 'stream.log';
    sourceFiles.push(fileName);

    let text = src.content;
    if (totalBytes + text.length > maxInputBytes) {
      const remaining = Math.max(0, maxInputBytes - totalBytes);
      text = text.slice(0, remaining);
      truncatedBytes = true;
    }
    totalBytes += text.length;

    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i].trim();
      if (!rawLine) continue;

      totalLines++;
      const lineNumber = i + 1;
      let parsed: LogEvent | null = null;

      if (format === 'nginx') {
        parsed = parseNginxLine(rawLine, lineNumber, fileName);
      } else if (format === 'ssh_auth') {
        parsed = parseSshLine(rawLine, lineNumber, referenceYear, fileName);
      } else if (format === 'ufw') {
        parsed = parseUfwLine(rawLine, lineNumber, referenceYear, fileName);
      } else if (format === 'jsonl') {
        parsed = parseJsonStructuredLine(rawLine, lineNumber, fileName, 'jsonl');
      } else if (format === 'cloudflare') {
        parsed = parseJsonStructuredLine(rawLine, lineNumber, fileName, 'cloudflare');
      } else if (format === 'caddy') {
        parsed = parseJsonStructuredLine(rawLine, lineNumber, fileName, 'caddy');
      } else if (format === 'journald') {
        parsed = parseJsonStructuredLine(rawLine, lineNumber, fileName, 'journald');
      } else if (format === 'aws_alb') {
        parsed = parseAwsAlbLine(rawLine, lineNumber, fileName);
      } else if (format === 'apache_error') {
        parsed = parseApacheErrorLine(rawLine, lineNumber, fileName);
      } else if (format === 'custom_mapper') {
        parsed = parseCustomMappedLine(rawLine, lineNumber, fileName, customMapping);
      } else {
        parsed =
          (rawLine.startsWith('{')
            ? parseJsonStructuredLine(rawLine, lineNumber, fileName)
            : null) ??
          parseNginxLine(rawLine, lineNumber, fileName) ??
          parseAwsAlbLine(rawLine, lineNumber, fileName) ??
          parseApacheErrorLine(rawLine, lineNumber, fileName) ??
          parseUfwLine(rawLine, lineNumber, referenceYear, fileName) ??
          parseSshLine(rawLine, lineNumber, referenceYear, fileName) ??
          parseCustomMappedLine(rawLine, lineNumber, fileName, customMapping);
      }

      if (parsed) {
        events.push(parsed);
        formatCounts[parsed.format]++;
      } else {
        malformedLines++;
        if (unparsedSamples.length < 15) {
          unparsedSamples.push({
            lineNumber,
            sourceFile: fileName,
            text: rawLine.length <= 200 ? rawLine : `${rawLine.slice(0, 200)}…`,
          });
        }
      }
    }

    if (truncatedBytes) break;
  }

  const activeFormats = (Object.keys(formatCounts) as ParsedLogFormat[]).filter(
    (fmt) => formatCounts[fmt] > 0
  );
  const detectedFormat: ParsedLogFormat | 'mixed' | 'unknown' =
    activeFormats.length === 0
      ? 'unknown'
      : activeFormats.length === 1
        ? activeFormats[0]
        : 'mixed';

  return {
    events,
    totalLines,
    parsedLines: events.length,
    malformedLines,
    unparsedSamples,
    detectedFormat,
    sourceFiles,
    truncatedBytes,
  };
}

export function parseLogs(
  rawText: string,
  format: LogFormat = 'auto',
  maxInputBytes = 50 * 1024 * 1024,
  referenceYear = new Date().getUTCFullYear(),
  customMapping?: CustomFormatMapping
): ParseResult {
  return parseLogSources(
    [{ name: 'input.log', content: rawText }],
    format,
    maxInputBytes,
    referenceYear,
    customMapping
  );
}
