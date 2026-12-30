export type LogFormat =
  | 'auto'
  | 'nginx'
  | 'ssh_auth'
  | 'ufw'
  | 'jsonl'
  | 'cloudflare'
  | 'aws_alb'
  | 'caddy'
  | 'apache_error'
  | 'journald'
  | 'custom_mapper';

export type ParsedLogFormat =
  | 'nginx'
  | 'ssh_auth'
  | 'ufw'
  | 'jsonl'
  | 'cloudflare'
  | 'aws_alb'
  | 'caddy'
  | 'apache_error'
  | 'journald'
  | 'custom_mapper';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type ThreatCategory =
  | 'ssh_bruteforce'
  | 'credential_stuffing'
  | 'sqli'
  | 'path_traversal'
  | 'xss_probe'
  | 'command_injection'
  | 'ssrf_probe'
  | 'secret_leak'
  | 'idor_enumeration'
  | 'auth_anomaly'
  | 'cross_service_pivot'
  | 'scanner_probe'
  | 'rate_burst'
  | 'statistical_anomaly'
  | 'privilege_escalation'
  | 'custom_rule';

export type MitigationFormat =
  | 'ufw'
  | 'fail2ban'
  | 'cloudflare'
  | 'nginx'
  | 'htaccess'
  | 'iptables'
  | 'remediate_sh'
  | 'rollback_sh'
  | 'json';

export type CustomRuleTarget = 'path' | 'raw' | 'userAgent' | 'message';

export type IpScope =
  | 'loopback'
  | 'private_lan'
  | 'cgnat'
  | 'documentation'
  | 'public'
  | 'local';

export type ImpactTag =
  | 'blocked'
  | 'server_error'
  | 'potential_hit'
  | 'auth_compromised'
  | 'auth_failed'
  | 'secret_exposed'
  | 'observed';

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

export interface CustomFormatMapping {
  delimiter: 'whitespace' | 'comma' | 'tab' | 'pipe';
  ipIndex: number;
  timestampIndex: number | null;
  pathIndex: number | null;
  statusIndex: number | null;
  userIndex: number | null;
  messageIndex: number | null;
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
  idorThreshold: number;
  autoBanScore: number;
  bantimeSec: number;
  maxInputBytes: number;
  maxFindings: number;
  allowlistIps: string[];
  suppressedPaths: string[];
  suppressedRuleIds: string[];
  severityWeights: Record<Severity, number>;
  enabledRules: Record<ThreatCategory, boolean>;
  customRules: CustomRule[];
  customMapping?: CustomFormatMapping;
}

export type SshOutcome =
  | 'failed'
  | 'invalid_user'
  | 'accepted'
  | 'sudo_fail'
  | 'disconnect';

export interface LogSourceInput {
  name: string;
  content: string;
}

export interface LogEvent {
  lineNumber: number;
  sourceFile: string;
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
  authMethod?: string;
  sshOutcome?: SshOutcome;
  dstPort?: number;
  proto?: string;
  message?: string;
  rawLine: string;
}

export interface Finding {
  id: string;
  lineNumber: number;
  endLineNumber?: number;
  sourceFile: string;
  timestampMs: number | null;
  timestampIso: string;
  sourceIp: string;
  ipScope: IpScope;
  category: ThreatCategory;
  ruleId: string;
  ruleName: string;
  mitreId: string;
  mitreName: string;
  severity: Severity;
  score: number;
  evidence: string;
  plainSummary: string;
  description: string;
  remediation: string;
  matchedText?: string;
  requestPath?: string;
  httpStatus?: number;
  impactTag: ImpactTag;
  eventCount: number;
  rawSnippet: string;
  allowlisted: boolean;
}

export interface IpSummary {
  ip: string;
  ipScope?: IpScope;
  ipIntel?: string;
  totalEvents: number;
  threatCount: number;
  riskScore: number;
  maxSeverity: Severity;
  categories: ThreatCategory[];
  sourceFiles?: string[];
  firstSeenIso: string;
  lastSeenIso: string;
  allowlisted: boolean;
  recommendedBan: boolean;
}

export interface TimelineBucket {
  bucketStartMs: number;
  bucketEndMs: number;
  label: string;
  totalEvents: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  totalThreats: number;
}

export interface UnparsedLineSample {
  lineNumber: number;
  sourceFile: string;
  text: string;
}

export interface NarrativePoint {
  severity: Severity | 'clean';
  title: string;
  detail: string;
  action: string;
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
  urgentCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  uniqueIps: number;
  flaggedIps: number;
  recommendedBans: number;
  durationMs: number;
  detectedFormat: ParsedLogFormat | 'mixed' | 'unknown';
  sourceFiles: string[];
  truncatedFindings: boolean;
  verdict: Verdict;
}

export interface AnalysisReport {
  summary: AnalysisSummary;
  narrative: NarrativePoint[];
  findings: Finding[];
  ipSummaries: IpSummary[];
  timeline: TimelineBucket[];
  unparsedSamples: UnparsedLineSample[];
  categoryCounts: Record<ThreatCategory, number>;
  configUsed: AnalysisConfig;
  warnings: string[];
}
