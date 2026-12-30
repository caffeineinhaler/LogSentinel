export type LogFormat = 'auto' | 'nginx' | 'ssh_auth' | 'jsonl';

export type ParsedLogFormat = 'nginx' | 'ssh_auth' | 'jsonl';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type ThreatCategory =
  | 'ssh_bruteforce'
  | 'credential_stuffing'
  | 'sqli'
  | 'path_traversal'
  | 'xss_probe'
  | 'command_injection'
  | 'scanner_probe'
  | 'rate_burst'
  | 'privilege_escalation'
  | 'custom_rule';

export type MitigationFormat = 'ufw' | 'fail2ban' | 'nginx' | 'iptables' | 'json';

export type CustomRuleTarget = 'path' | 'raw' | 'userAgent' | 'message';

export interface CustomRule {
  id: string;
  name: string;
  severity: Severity;
  score: number;
  pattern: string;
  caseInsensitive: boolean;
  target: CustomRuleTarget;
  enabled: boolean;
  description: string;
}

export interface AnalysisConfig {
  format: LogFormat;
  bruteForceThreshold: number;
  bruteForceWindowSec: number;
  credentialStuffingUniqueUsers: number;
  burstThreshold: number;
  burstWindowSec: number;
  scanner404Threshold: number;
  scannerWindowSec: number;
  autoBanScore: number;
  bantimeSec: number;
  maxInputBytes: number;
  maxFindings: number;
  allowlistIps: string[];
  severityWeights: Record<Severity, number>;
  enabledRules: Record<ThreatCategory, boolean>;
  customRules: CustomRule[];
}

export type SshOutcome =
  | 'failed'
  | 'invalid_user'
  | 'accepted'
  | 'sudo_fail'
  | 'disconnect';

export interface LogEvent {
  lineNumber: number;
  timestampMs: number | null;
  timestampIso: string;
  sourceIp: string;
  format: ParsedLogFormat;
  method?: string;
  path?: string;
  decodedPath?: string;
  status?: number;
  bytes?: number;
  userAgent?: string;
  username?: string;
  sshOutcome?: SshOutcome;
  message?: string;
  rawLine: string;
}

export interface Finding {
  id: string;
  lineNumber: number;
  endLineNumber?: number;
  timestampMs: number | null;
  timestampIso: string;
  sourceIp: string;
  category: ThreatCategory;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  score: number;
  evidence: string;
  description: string;
  remediation: string;
  eventCount: number;
  rawSnippet: string;
  allowlisted: boolean;
}

export interface IpSummary {
  ip: string;
  totalEvents: number;
  threatCount: number;
  riskScore: number;
  maxSeverity: Severity;
  categories: ThreatCategory[];
  firstSeenIso: string;
  lastSeenIso: string;
  allowlisted: boolean;
  recommendedBan: boolean;
}

export interface TimelineBucket {
  bucketStartMs: number;
  label: string;
  totalEvents: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  totalThreats: number;
}

export type Verdict =
  | 'clean'
  | 'suspicious'
  | 'compromise_suspected'
  | 'under_attack';

export interface AnalysisSummary {
  totalLines: number;
  parsedLines: number;
  malformedLines: number;
  allowlistedEvents: number;
  totalThreats: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  uniqueIps: number;
  flaggedIps: number;
  recommendedBans: number;
  durationMs: number;
  detectedFormat: ParsedLogFormat | 'mixed' | 'unknown';
  truncatedFindings: boolean;
  verdict: Verdict;
}

export interface AnalysisReport {
  summary: AnalysisSummary;
  findings: Finding[];
  ipSummaries: IpSummary[];
  timeline: TimelineBucket[];
  categoryCounts: Record<ThreatCategory, number>;
  configUsed: AnalysisConfig;
  warnings: string[];
}
