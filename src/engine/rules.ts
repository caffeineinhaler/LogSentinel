import { isIpAllowed } from './config.ts';
import type {
  AnalysisConfig,
  CustomRule,
  Finding,
  LogEvent,
  Severity,
  ThreatCategory,
} from './types.ts';

export interface DetectionRule {
  id: string;
  name: string;
  category: ThreatCategory;
  severity: Severity;
  pattern: RegExp;
  target: 'path' | 'userAgent' | 'message' | 'raw';
  description: string;
  remediation: string;
}

/**
 * ReDoS-safe built-in security rules (linear-time patterns, no catastrophic backtracking).
 * Runs against recursively URL-decoded request paths to defeat double/triple encoding bypasses.
 */
export const BUILTIN_RULES: DetectionRule[] = [
  {
    id: 'LFI-001',
    name: 'Path Traversal & Sensitive File Probe',
    category: 'path_traversal',
    severity: 'high',
    pattern:
      /(?:\.\.[/\\]|\/etc\/(?:passwd|shadow|hosts|group)|\/proc\/self\/environ|win\.ini|boot\.ini|\/\.env(?:\b|$)|\/\.git\/(?:config|head)|\.htaccess)/i,
    target: 'path',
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
    pattern:
      /(?:\bunion\s+(?:all\s+)?select\b|(?:'|")\s*or\s+(?:'|")?\d+(?:'|")?\s*=\s*(?:'|")?\d+|\b(?:sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|\binformation_schema\b|\bxp_cmdshell\b|;\s*drop\s+table\b)/i,
    target: 'path',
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
    pattern:
      /(?:\$\{jndi:(?:ldap|rmi|dns):|;\s*(?:cat|id|whoami|uname|wget|curl)\b|\|\s*(?:cat|id|whoami|sh|bash)\b|`(?:id|whoami|uname|cat\s+)`|\$\((?:curl|wget|id|whoami)\b|\/bin\/(?:ba)?sh\b|cmd\.exe)/i,
    target: 'path',
    description:
      'Payload attempts OS command execution or Log4Shell JNDI lookup injection.',
    remediation:
      'Never pass request input to shell subprocesses; validate against strict allowlists and isolate host.',
  },
  {
    id: 'XSS-001',
    name: 'Reflected XSS Probe',
    category: 'xss_probe',
    severity: 'medium',
    pattern:
      /(?:<script\b|javascript:|on(?:error|load|mouseover|focus)\s*=|<svg\b[^>]*on|<img\b[^>]*onerror|document\.cookie)/i,
    target: 'path',
    description:
      'Request injects script tags or event handlers commonly used for reflected XSS probing.',
    remediation:
      'Contextual output encoding, strict Content-Security-Policy (no unsafe-inline), and HttpOnly cookies.',
  },
  {
    id: 'SCAN-001',
    name: 'Automated Vulnerability Scanner User-Agent',
    category: 'scanner_probe',
    severity: 'medium',
    pattern:
      /\b(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|ffuf|nuclei|wpscan|acunetix|zgrab|nessus|openvas)\b/i,
    target: 'userAgent',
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
    pattern:
      /^\/(?:wp-login\.php|xmlrpc\.php|wp-admin|phpmyadmin|pma|adminer\.php|actuator\/(?:env|heapdump)|cgi-bin\/|solr\/admin|vendor\/phpunit)/i,
    target: 'path',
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
    pattern:
      /(?:user NOT in sudoers|3 incorrect password attempts|pam_unix\(sudo:auth\):\s*authentication failure|su:\s*FAILED SU)/i,
    target: 'message',
    description:
      'Repeated sudo authentication failures or unauthorized privilege escalation attempt.',
    remediation:
      'Audit sudoers membership, review compromised service accounts, and inspect active sessions.',
  },
];

// Reject nested quantifiers or overly complex expressions to guard against ReDoS in custom rules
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
    case 'raw':
      return event.decodedPath ? `${event.rawLine} ${event.decodedPath}` : event.rawLine;
  }
}

function truncateSnippet(raw: string, maxLen = 220): string {
  return raw.length <= maxLen ? raw : `${raw.slice(0, maxLen)}…`;
}

/**
 * Evaluates stateless line-level rules (built-in + validated custom rules) on each parsed event.
 */
export function evaluateEventRules(
  events: LogEvent[],
  config: AnalysisConfig
): { findings: Finding[]; warnings: string[] } {
  const { compiled: compiledCustom, warnings } = compileCustomRules(config.customRules);
  const findings: Finding[] = [];
  let seq = 1;

  for (const event of events) {
    const allowlisted = isIpAllowed(event.sourceIp, config.allowlistIps);

    for (const rule of BUILTIN_RULES) {
      if (!config.enabledRules[rule.category]) continue;
      const targetText = getTargetText(event, rule.target);
      if (!targetText) continue;

      const match = rule.pattern.exec(targetText);
      if (!match) continue;

      findings.push({
        id: `F-${event.lineNumber}-${seq++}`,
        lineNumber: event.lineNumber,
        timestampMs: event.timestampMs,
        timestampIso: event.timestampIso,
        sourceIp: event.sourceIp,
        category: rule.category,
        ruleId: rule.id,
        ruleName: rule.name,
        severity: rule.severity,
        score: config.severityWeights[rule.severity],
        evidence: `Matched "${match[0]}" in ${rule.target}`,
        description: rule.description,
        remediation: rule.remediation,
        eventCount: 1,
        rawSnippet: truncateSnippet(event.rawLine),
        allowlisted,
      });
    }

    if (config.enabledRules.custom_rule) {
      for (const { rule, regex } of compiledCustom) {
        const targetText = getTargetText(event, rule.target);
        if (!targetText) continue;
        const match = regex.exec(targetText);
        if (!match) continue;

        findings.push({
          id: `C-${event.lineNumber}-${seq++}`,
          lineNumber: event.lineNumber,
          timestampMs: event.timestampMs,
          timestampIso: event.timestampIso,
          sourceIp: event.sourceIp,
          category: 'custom_rule',
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          score: rule.score,
          evidence: `Matched "${match[0]}" in ${rule.target}`,
          description: rule.description,
          remediation: 'Review custom rule match and adjust allowlist or WAF policy if unexpected.',
          eventCount: 1,
          rawSnippet: truncateSnippet(event.rawLine),
          allowlisted,
        });
      }
    }
  }

  return { findings, warnings };
}
