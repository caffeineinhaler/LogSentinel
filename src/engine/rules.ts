import { classifyIpScope, isIpAllowed, isPathSuppressed } from './config.ts';
import type {
  AnalysisConfig,
  CustomRule,
  Finding,
  ImpactTag,
  LogEvent,
  Severity,
  ThreatCategory,
} from './types.ts';

export interface DetectionRule {
  id: string;
  name: string;
  category: ThreatCategory;
  severity: Severity;
  mitreId: string;
  mitreName: string;
  pattern: RegExp;
  target: 'path' | 'userAgent' | 'message' | 'raw' | 'method';
  plainSummary: string;
  description: string;
  remediation: string;
}

export const BUILTIN_RULES: DetectionRule[] = [
  {
    id: 'LFI-001',
    name: 'Path Traversal & Sensitive File Probe',
    category: 'path_traversal',
    severity: 'high',
    mitreId: 'T1552',
    mitreName: 'Unsecured Credentials',
    pattern:
      /(?:\.\.[/\\]|\/etc\/(?:passwd|shadow|hosts|group)|\/proc\/self\/environ|win\.ini|boot\.ini|\/\.env(?:\b|$)|\/\.git\/(?:config|head)|\.htaccess)/i,
    target: 'path',
    plainSummary:
      'Tried to escape the web folder or read secret server files such as .env credentials or /etc/passwd.',
    description:
      'Attempt to traverse directories or read sensitive configuration, credential, or VCS files.',
    remediation:
      'Canonicalize paths server-side, disable dotfile serving in Nginx/CDN, and block ".." segments.',
  },
  {
    id: 'SQLI-001',
    name: 'SQL Injection Probe (UNION / Boolean / Timing)',
    category: 'sqli',
    severity: 'critical',
    mitreId: 'T1190',
    mitreName: 'Exploit Public-Facing Application',
    pattern:
      /(?:\bunion\s+(?:all\s+)?select\b|(?:'|")\s*or\s+(?:'|")?\d+(?:'|")?\s*=\s*(?:'|")?\d+|\b(?:sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|\binformation_schema\b|\bxp_cmdshell\b|;\s*drop\s+table\b)/i,
    target: 'path',
    plainSummary:
      'Injected database commands into a URL parameter to dump records or manipulate SQL queries.',
    description:
      'Query string or URI carries SQL injection syntax attempting data exfiltration or blind timing.',
    remediation:
      'Enforce parameterized/prepared SQL statements everywhere and reject SQL keywords in WAF.',
  },
  {
    id: 'RCE-001',
    name: 'Command Injection / JNDI RCE Attempt',
    category: 'command_injection',
    severity: 'critical',
    mitreId: 'T1059',
    mitreName: 'Command & Scripting Interpreter',
    pattern:
      /(?:\$\{jndi:(?:ldap|rmi|dns):|;\s*(?:cat|id|whoami|uname|wget|curl)\b|\|\s*(?:cat|id|whoami|sh|bash)\b|`(?:id|whoami|uname|cat\s+)`|\$\((?:curl|wget|id|whoami)\b|\/bin\/(?:ba)?sh\b|cmd\.exe)/i,
    target: 'path',
    plainSummary:
      'Tried to trick the server into executing terminal shell commands or remote Log4Shell lookups.',
    description:
      'Payload attempts OS command execution or Log4Shell JNDI lookup injection.',
    remediation:
      'Never pass request input to shell subprocesses; validate against strict allowlists and isolate host.',
  },
  {
    id: 'SSRF-001',
    name: 'SSRF / Cloud Metadata Endpoint Probe',
    category: 'ssrf_probe',
    severity: 'critical',
    mitreId: 'T1552.005',
    mitreName: 'Cloud Instance Metadata API',
    pattern:
      /(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|file:\/\/\/|gopher:\/\/|dict:\/\/|https?:\/\/(?:127\.0\.0\.1|localhost|0\.0\.0\.0)(?::\d+)?)/i,
    target: 'path',
    plainSummary:
      'Attempted Server-Side Request Forgery (SSRF) to steal cloud instance credentials or probe internal localhost services.',
    description:
      'URL parameter embeds cloud metadata IPs, localhost URLs, or internal URI schemes.',
    remediation:
      'Enforce IMDSv2 on cloud VMs, block outbound requests to link-local/private IPs, and allowlist target domains.',
  },
  {
    id: 'SEC-001',
    name: 'Credential or API Secret Exposed in Logs',
    category: 'secret_leak',
    severity: 'high',
    mitreId: 'T1552.001',
    mitreName: 'Credentials In Files / Logs',
    pattern:
      /(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|[?&](?:password|passwd|api_key|token|secret)=[^&\s]{4,})/i,
    target: 'raw',
    plainSummary:
      'Sensitive token, API key, JWT, or password appeared inside logged traffic where anyone reading logs can see it.',
    description:
      'Access or application log line contains an exposed credential, token, or secret parameter.',
    remediation:
      'Move secrets from URL query parameters into Authorization headers or POST bodies, scrub logs, and rotate the exposed secret.',
  },
  {
    id: 'XSS-001',
    name: 'Reflected XSS Probe',
    category: 'xss_probe',
    severity: 'medium',
    mitreId: 'T1189',
    mitreName: 'Drive-by Compromise',
    pattern:
      /(?:<script\b|javascript:|on(?:error|load|mouseover|focus)\s*=|<svg\b[^>]*on|<img\b[^>]*onerror|document\.cookie)/i,
    target: 'path',
    plainSummary:
      'Sent browser JavaScript inside a URL to test whether the page executes attacker scripts (XSS).',
    description:
      'Request injects script tags or event handlers commonly used for reflected XSS probing.',
    remediation:
      'Contextual output encoding, strict Content-Security-Policy (no unsafe-inline), and HttpOnly cookies.',
  },
  {
    id: 'METH-001',
    name: 'Dangerous or Legacy HTTP Method',
    category: 'scanner_probe',
    severity: 'low',
    mitreId: 'T1595',
    mitreName: 'Active Scanning',
    pattern: /^(?:TRACE|TRACK|CONNECT|PROPFIND|DEBUG)$/i,
    target: 'method',
    plainSummary:
      'Sent a rare HTTP method (such as TRACE or CONNECT) typically used for proxy tunneling or diagnostic probing.',
    description:
      'HTTP request used non-standard or deprecated diagnostic/proxy verb.',
    remediation:
      'Reject TRACE/TRACK/CONNECT methods at the web server or load balancer.',
  },
  {
    id: 'SCAN-001',
    name: 'Automated Vulnerability Scanner User-Agent',
    category: 'scanner_probe',
    severity: 'medium',
    mitreId: 'T1595.002',
    mitreName: 'Vulnerability Scanning',
    pattern:
      /\b(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|ffuf|nuclei|wpscan|acunetix|zgrab|nessus|openvas)\b/i,
    target: 'userAgent',
    plainSummary:
      'Used an automated security scanner tool instead of a normal web browser to probe for weaknesses.',
    description:
      'HTTP User-Agent explicitly matches a known offensive reconnaissance or fuzzing scanner.',
    remediation:
      'Rate-limit or block scanner User-Agents at the edge while preserving legitimate monitoring bots.',
  },
  {
    id: 'SCAN-002',
    name: 'High-Risk Admin / CMS Endpoint Recon',
    category: 'scanner_probe',
    severity: 'low',
    mitreId: 'T1595.003',
    mitreName: 'Wordlist Scanning',
    pattern:
      /^\/(?:wp-login\.php|xmlrpc\.php|wp-admin|phpmyadmin|pma|adminer\.php|actuator\/(?:env|heapdump)|cgi-bin\/|solr\/admin|vendor\/phpunit)/i,
    target: 'path',
    plainSummary:
      'Checked whether common admin panels or debug dashboards exist on this server.',
    description:
      'Automated probe targeting common unhardened admin panels, PHP tools, or Spring Actuator endpoints.',
    remediation:
      'Return 404/403 at edge proxy and restrict admin endpoints to VPN or allowlisted IPs.',
  },
  {
    id: 'PRIV-001',
    name: 'Privilege Escalation / Sudo Failure',
    category: 'privilege_escalation',
    severity: 'high',
    mitreId: 'T1548',
    mitreName: 'Abuse Elevation Control',
    pattern:
      /(?:user NOT in sudoers|3 incorrect password attempts|pam_unix\(sudo:auth\):\s*authentication failure|su:\s*FAILED SU)/i,
    target: 'message',
    plainSummary:
      'A user account tried and failed to elevate privileges to administrator (root) using sudo.',
    description:
      'Repeated sudo authentication failures or unauthorized privilege escalation attempt.',
    remediation:
      'Audit sudoers membership, review compromised service accounts, and inspect active sessions.',
  },
];

export const STARTER_CUSTOM_RULE_TEMPLATES: CustomRule[] = [
  {
    id: 'TPL-GRAPHQL',
    name: 'GraphQL Introspection Probe',
    severity: 'medium',
    score: 18,
    pattern: '__schema|IntrospectionQuery',
    caseInsensitive: true,
    target: 'path',
    enabled: true,
    description: 'Detects GraphQL schema introspection queries probing API structure.',
  },
  {
    id: 'TPL-DEBUG',
    name: 'Exposed Profiling / Debug Route',
    severity: 'high',
    score: 35,
    pattern: '/debug/pprof|/debug/vars|/__debug__',
    caseInsensitive: true,
    target: 'path',
    enabled: true,
    description: 'Flags requests probing internal Go/Python/Node profiling endpoints.',
  },
  {
    id: 'TPL-BACKUP',
    name: 'Database Dump / Archive Probe',
    severity: 'high',
    score: 35,
    pattern: '\\.(?:sql|bak|tar\\.gz|zip)$',
    caseInsensitive: true,
    target: 'path',
    enabled: true,
    description: 'Catches probes searching for accidentally exposed backup archives.',
  },
];

const UNSAFE_REGEX_HINT_RE = /\([^)]*[+*][^)]*\)[+*{]/;

export interface CompiledCustomRule {
  rule: CustomRule;
  regex: RegExp;
}

export interface CustomRuleCompileResult {
  compiled: CompiledCustomRule[];
  warnings: string[];
}

export function compileCustomRules(customRules: CustomRule[]): CustomRuleCompileResult {
  const compiled: CompiledCustomRule[] = [];
  const warnings: string[] = [];

  for (const rule of customRules) {
    if (!rule.enabled) continue;
    const pattern = rule.pattern.trim();
    if (!pattern) {
      warnings.push(`Skipped custom rule "${rule.name}": empty pattern.`);
      continue;
    }
    if (pattern.length > 200) {
      warnings.push(`Skipped custom rule "${rule.name}": pattern exceeds 200 character safety limit.`);
      continue;
    }
    if (UNSAFE_REGEX_HINT_RE.test(pattern)) {
      warnings.push(
        `Skipped custom rule "${rule.name}": nested quantifiers are blocked to prevent ReDoS.`
      );
      continue;
    }
    try {
      const regex = new RegExp(pattern, rule.caseInsensitive ? 'i' : '');
      compiled.push({ rule, regex });
    } catch {
      warnings.push(`Skipped custom rule "${rule.name}": invalid regular expression syntax.`);
    }
  }

  return { compiled, warnings };
}

function getTargetText(event: LogEvent, target: DetectionRule['target']): string {
  switch (target) {
    case 'path':
      return event.decodedPath ?? event.path ?? '';
    case 'userAgent':
      return event.userAgent ?? '';
    case 'message':
      return event.message ?? event.rawLine;
    case 'method':
      return event.method ?? '';
    case 'raw':
      return event.decodedPath ? `${event.rawLine} ${event.decodedPath}` : event.rawLine;
  }
}

function truncateSnippet(raw: string, maxLen = 240): string {
  return raw.length <= maxLen ? raw : `${raw.slice(0, maxLen)}…`;
}

function escalateSeverity(sev: Severity): Severity {
  if (sev === 'low') return 'medium';
  if (sev === 'medium') return 'high';
  return 'critical';
}

function evaluateHttpOutcome(
  event: LogEvent,
  baseSeverity: Severity,
  baseScore: number,
  category: ThreatCategory,
  basePlain: string
): { severity: Severity; score: number; impactTag: ImpactTag; plainSummary: string } {
  if (category === 'secret_leak') {
    return {
      severity: baseSeverity,
      score: baseScore,
      impactTag: 'secret_exposed',
      plainSummary: basePlain,
    };
  }

  const status = event.status;
  if (status === undefined) {
    return {
      severity: baseSeverity,
      score: baseScore,
      impactTag: 'observed',
      plainSummary: basePlain,
    };
  }

  const isExploitCategory =
    category === 'sqli' ||
    category === 'path_traversal' ||
    category === 'command_injection' ||
    category === 'ssrf_probe' ||
    category === 'xss_probe' ||
    category === 'custom_rule';

  if (status >= 200 && status < 300) {
    if (isExploitCategory) {
      return {
        severity: escalateSeverity(baseSeverity),
        score: baseScore + 15,
        impactTag: 'potential_hit',
        plainSummary: `${basePlain} Server returned HTTP ${status} OK — verify the payload did not succeed.`,
      };
    }
    return {
      severity: baseSeverity,
      score: baseScore,
      impactTag: 'observed',
      plainSummary: basePlain,
    };
  }

  if (status >= 500) {
    if (isExploitCategory) {
      return {
        severity: escalateSeverity(baseSeverity),
        score: baseScore + 12,
        impactTag: 'server_error',
        plainSummary: `${basePlain} Triggered HTTP ${status} Server Error — possible backend exception or blind injection.`,
      };
    }
    return {
      severity: baseSeverity,
      score: baseScore,
      impactTag: 'server_error',
      plainSummary: basePlain,
    };
  }

  if (status === 401 || status === 403 || status === 404 || status === 429) {
    return {
      severity: baseSeverity,
      score: baseScore,
      impactTag: 'blocked',
      plainSummary: `${basePlain} Rejected with HTTP ${status}, indicating probing without apparent entry.`,
    };
  }

  return {
    severity: baseSeverity,
    score: baseScore,
    impactTag: 'observed',
    plainSummary: basePlain,
  };
}

export function evaluateEventRules(
  events: LogEvent[],
  config: AnalysisConfig
): { findings: Finding[]; warnings: string[] } {
  const { compiled: compiledCustom, warnings } = compileCustomRules(config.customRules);
  const suppressedSet = new Set(config.suppressedRuleIds);
  const findings: Finding[] = [];
  let seq = 1;

  for (const event of events) {
    const suppressedByPath = isPathSuppressed(event.path, config.suppressedPaths);
    const allowlisted = isIpAllowed(event.sourceIp, config.allowlistIps) || suppressedByPath;
    const ipScope = classifyIpScope(event.sourceIp);

    for (const rule of BUILTIN_RULES) {
      if (!config.enabledRules[rule.category]) continue;
      if (suppressedSet.has(rule.id)) continue;
      const targetText = getTargetText(event, rule.target);
      if (!targetText) continue;

      const match = rule.pattern.exec(targetText);
      if (!match) continue;

      const outcome = evaluateHttpOutcome(
        event,
        rule.severity,
        config.severityWeights[rule.severity],
        rule.category,
        rule.plainSummary
      );

      findings.push({
        id: `F-${event.lineNumber}-${seq++}`,
        lineNumber: event.lineNumber,
        sourceFile: event.sourceFile,
        timestampMs: event.timestampMs,
        timestampIso: event.timestampIso,
        sourceIp: event.sourceIp,
        ipScope,
        category: rule.category,
        ruleId: rule.id,
        ruleName: rule.name,
        mitreId: rule.mitreId,
        mitreName: rule.mitreName,
        severity: outcome.severity,
        score: outcome.score,
        evidence: `Matched "${match[0]}" in ${rule.target}`,
        plainSummary: outcome.plainSummary,
        description: rule.description,
        remediation: rule.remediation,
        matchedText: match[0],
        requestPath: event.path,
        httpStatus: event.status,
        impactTag: outcome.impactTag,
        eventCount: 1,
        rawSnippet: truncateSnippet(event.rawLine),
        allowlisted,
      });
    }

    if (config.enabledRules.custom_rule) {
      for (const { rule, regex } of compiledCustom) {
        if (suppressedSet.has(rule.id)) continue;
        const targetText = getTargetText(event, rule.target);
        if (!targetText) continue;
        const match = regex.exec(targetText);
        if (!match) continue;

        const outcome = evaluateHttpOutcome(
          event,
          rule.severity,
          rule.score,
          'custom_rule',
          rule.description || `Matched custom signature "${rule.name}".`
        );

        findings.push({
          id: `C-${event.lineNumber}-${seq++}`,
          lineNumber: event.lineNumber,
          sourceFile: event.sourceFile,
          timestampMs: event.timestampMs,
          timestampIso: event.timestampIso,
          sourceIp: event.sourceIp,
          ipScope,
          category: 'custom_rule',
          ruleId: rule.id,
          ruleName: rule.name,
          mitreId: 'CUSTOM',
          mitreName: 'User Rule',
          severity: outcome.severity,
          score: outcome.score,
          evidence: `Matched "${match[0]}" in ${rule.target}`,
          plainSummary: outcome.plainSummary,
          description: rule.description,
          remediation: 'Review custom rule match and adjust allowlist or WAF policy if unexpected.',
          matchedText: match[0],
          requestPath: event.path,
          httpStatus: event.status,
          impactTag: outcome.impactTag,
          eventCount: 1,
          rawSnippet: truncateSnippet(event.rawLine),
          allowlisted,
        });
      }
    }
  }

  return { findings, warnings };
}
