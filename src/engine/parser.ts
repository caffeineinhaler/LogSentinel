import { isValidIpLiteral } from './config.ts';
import type {
  LogEvent,
  LogFormat,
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

const UFW_SRC_RE = /\bSRC=([0-9a-fA-F.:]+)\b/;
const UFW_DPT_RE = /\bDPT=(\d+)\b/;
const UFW_PROTO_RE = /\bPROTO=([A-Za-z0-9]+)\b/;

const IP_EXTRACT_RE = /\bfrom\s+([0-9a-fA-F.:]+)\b/;
const RHOST_EXTRACT_RE = /\brhost=([0-9a-fA-F.:]+)\b/;
const SSH_FAILED_USER_RE = /Failed (?:password|publickey) for (?:invalid user )?([^\s]+)\s+from/i;
const SSH_INVALID_USER_RE = /Invalid user\s+([^\s]+)\s+from/i;
const SSH_ACCEPTED_USER_RE = /Accepted (?:password|publickey|keyboard-interactive) for ([^\s]+)\s+from/i;
const SUDO_USER_RE = /\buser=([^\s;]+)/i;

/**
 * Decodes URL-encoded strings up to `maxPasses` times to catch multi-encoded
 * payloads (e.g., `%252e%252e%252f` -> `../`) without throwing on malformed escapes.
 */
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

function parseNginxLine(line: string, lineNumber: number): LogEvent | null {
  const m = NGINX_LINE_RE.exec(line);
  if (!m) return null;

  const candidateIp = m[1];
  if (!isValidIpLiteral(candidateIp)) return null;

  const tsMs = parseNginxTimestamp(m[2]);
  const method = m[3];
  const path = m[4];
  const status = Number(m[5]);
  const bytes = m[6] === '-' ? 0 : Number(m[6]);
  const userAgent = m[8] ?? '';

  return {
    lineNumber,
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
  referenceYear: number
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

function parseSshLine(
  line: string,
  lineNumber: number,
  referenceYear: number
): LogEvent | null {
  if (line.includes('[UFW ')) return null;

  const header = extractSyslogHeader(line, referenceYear);
  if (!header) return null;

  const { tsMs, proc, message } = header;
  const ipMatch = IP_EXTRACT_RE.exec(message) ?? RHOST_EXTRACT_RE.exec(message);
  const candidateIp = ipMatch?.[1] ?? '';
  const sourceIp = isValidIpLiteral(candidateIp) ? candidateIp : 'local';

  let sshOutcome: SshOutcome | undefined;
  let username: string | undefined;

  const failedMatch = SSH_FAILED_USER_RE.exec(message);
  if (failedMatch) {
    sshOutcome = 'failed';
    username = failedMatch[1];
  } else if (/Invalid user/i.test(message)) {
    sshOutcome = 'invalid_user';
    username = SSH_INVALID_USER_RE.exec(message)?.[1];
  } else if (/Accepted /i.test(message)) {
    sshOutcome = 'accepted';
    username = SSH_ACCEPTED_USER_RE.exec(message)?.[1];
  } else if (
    proc.toLowerCase().includes('sudo') ||
    /authentication failure|NOT in sudoers|incorrect password attempts/i.test(message)
  ) {
    sshOutcome = 'sudo_fail';
    username = SUDO_USER_RE.exec(message)?.[1];
  } else if (/Connection closed|Disconnected from/i.test(message)) {
    sshOutcome = 'disconnect';
  }

  if (!sshOutcome && sourceIp === 'local' && !/sshd|sudo|pam_unix|su/i.test(proc)) {
    return null;
  }

  return {
    lineNumber,
    timestampMs: tsMs,
    timestampIso: formatTimestampIso(tsMs),
    sourceIp,
    format: 'ssh_auth',
    username,
    sshOutcome,
    message,
    rawLine: line,
  };
}

function parseJsonLine(line: string, lineNumber: number): LogEvent | null {
  if (!line.startsWith('{')) return null;
  let obj: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(line);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    obj = parsed as Record<string, unknown>;
  } catch {
    return null;
  }

  const rawIp = String(obj.ip ?? obj.client_ip ?? obj.remote_addr ?? obj.sourceIp ?? '').trim();
  const sourceIp = isValidIpLiteral(rawIp) ? rawIp : 'local';

  const rawTs = obj.timestamp ?? obj.time ?? obj.ts ?? obj['@timestamp'];
  let tsMs: number | null = null;
  if (typeof rawTs === 'number' && Number.isFinite(rawTs)) {
    tsMs = rawTs < 1e12 ? rawTs * 1000 : rawTs;
  } else if (typeof rawTs === 'string') {
    const parsedTs = Date.parse(rawTs);
    tsMs = Number.isNaN(parsedTs) ? null : parsedTs;
  }

  const path = typeof obj.path === 'string'
    ? obj.path
    : typeof obj.url === 'string'
      ? obj.url
      : typeof obj.uri === 'string'
        ? obj.uri
        : undefined;

  const statusVal = obj.status ?? obj.status_code ?? obj.statusCode;
  const status = typeof statusVal === 'number' && Number.isFinite(statusVal)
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

export interface ParseResult {
  events: LogEvent[];
  totalLines: number;
  parsedLines: number;
  malformedLines: number;
  unparsedSamples: UnparsedLineSample[];
  detectedFormat: ParsedLogFormat | 'mixed' | 'unknown';
  truncatedBytes: boolean;
}

/**
 * Parses raw server/auth/firewall log text into normalized `LogEvent` records.
 */
export function parseLogs(
  rawText: string,
  format: LogFormat = 'auto',
  maxInputBytes = 50 * 1024 * 1024,
  referenceYear = new Date().getUTCFullYear()
): ParseResult {
  let text = rawText;
  let truncatedBytes = false;
  if (text.length > maxInputBytes) {
    text = text.slice(0, maxInputBytes);
    truncatedBytes = true;
  }

  const lines = text.split(/\r?\n/);
  const events: LogEvent[] = [];
  const unparsedSamples: UnparsedLineSample[] = [];
  const formatCounts: Record<ParsedLogFormat, number> = {
    nginx: 0,
    ssh_auth: 0,
    jsonl: 0,
    ufw: 0,
  };

  let totalLines = 0;
  let malformedLines = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i].trim();
    if (!rawLine) continue;

    totalLines++;
    const lineNumber = i + 1;
    let parsed: LogEvent | null = null;

    if (format === 'nginx') {
      parsed = parseNginxLine(rawLine, lineNumber);
    } else if (format === 'ssh_auth') {
      parsed = parseSshLine(rawLine, lineNumber, referenceYear);
    } else if (format === 'jsonl') {
      parsed = parseJsonLine(rawLine, lineNumber);
    } else if (format === 'ufw') {
      parsed = parseUfwLine(rawLine, lineNumber, referenceYear);
    } else {
      parsed =
        (rawLine.startsWith('{') ? parseJsonLine(rawLine, lineNumber) : null) ??
        parseNginxLine(rawLine, lineNumber) ??
        parseUfwLine(rawLine, lineNumber, referenceYear) ??
        parseSshLine(rawLine, lineNumber, referenceYear);
    }

    if (parsed) {
      events.push(parsed);
      formatCounts[parsed.format]++;
    } else {
      malformedLines++;
      if (unparsedSamples.length < 15) {
        unparsedSamples.push({
          lineNumber,
          text: rawLine.length <= 200 ? rawLine : `${rawLine.slice(0, 200)}…`,
        });
      }
    }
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
    truncatedBytes,
  };
}
