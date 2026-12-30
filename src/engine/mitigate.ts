import { isIpAllowed, isValidIpLiteral } from './config.ts';
import type { IpSummary, MitigationFormat } from './types.ts';

function safeCommentText(input: string): string {
  return input.replace(/[^a-zA-Z0-9_.,:/\- ]/g, '').slice(0, 80);
}

export interface SelfLockoutCheckResult {
  valid: boolean;
  status: 'safe' | 'allowlisted' | 'would_block';
  message: string;
}

/**
 * Checks whether a user-entered admin IP would be blocked by generated rules.
 */
export function checkSelfLockout(
  ipSummaries: IpSummary[],
  userIp: string,
  allowlistIps: string[] = []
): SelfLockoutCheckResult {
  const ip = userIp.trim();
  if (!isValidIpLiteral(ip)) {
    return {
      valid: false,
      status: 'safe',
      message: 'Enter a valid IPv4 or IPv6 address to test against the blocklist.',
    };
  }
  if (isIpAllowed(ip, allowlistIps)) {
    return {
      valid: true,
      status: 'allowlisted',
      message: `${ip} is already in your trusted Allowlist and will never be blocked.`,
    };
  }
  const hit = ipSummaries.find((s) => s.ip === ip && s.recommendedBan && !s.allowlisted);
  if (hit) {
    return {
      valid: true,
      status: 'would_block',
      message: `Warning: ${ip} is in the recommended blocklist (score ${hit.riskScore}). Allowlist it before running firewall commands!`,
    };
  }
  return {
    valid: true,
    status: 'safe',
    message: `Safe: ${ip} does not appear in any generated block rule.`,
  };
}

/**
 * Generates copy-pasteable defensive mitigation rules for flagged IPs.
 * Every IP is strictly re-validated via `isValidIpLiteral`.
 */
export function generateMitigations(
  ipSummaries: IpSummary[],
  format: MitigationFormat,
  bantimeSec = 3600
): string {
  const targets = ipSummaries.filter(
    (item) => !item.allowlisted && item.recommendedBan && isValidIpLiteral(item.ip)
  );

  if (format === 'json') {
    return JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        bantimeSec,
        totalBlockedIps: targets.length,
        blocklist: targets.map((t) => ({
          ip: t.ip,
          riskScore: t.riskScore,
          maxSeverity: t.maxSeverity,
          threatCount: t.threatCount,
          categories: t.categories,
          firstSeen: t.firstSeenIso,
          lastSeen: t.lastSeenIso,
        })),
      },
      null,
      2
    );
  }

  if (targets.length === 0) {
    return `# No IPs currently exceed the auto-ban threshold.\n# Adjust "Auto-Ban Score" in Parameters to tune sensitivity.`;
  }

  const lines: string[] = [];

  if (format === 'cloudflare') {
    lines.push('# LogSentinel — Cloudflare Custom WAF Block Expression');
    lines.push('# Security -> WAF -> Custom rules -> Edit expression (Action: Block)');
    lines.push('');
    const ipList = targets.map((t) => t.ip).join(' ');
    lines.push(`(ip.src in {${ipList}})`);
    return lines.join('\n');
  }

  if (format === 'htaccess') {
    lines.push('# LogSentinel — Apache .htaccess Block Directives');
    lines.push('<RequireAll>');
    lines.push('  Require all granted');
    for (const target of targets) {
      lines.push(`  Require not ip ${target.ip}`);
    }
    lines.push('</RequireAll>');
    return lines.join('\n');
  }

  if (format === 'remediate_sh') {
    lines.push('#!/usr/bin/env bash');
    lines.push('# LogSentinel Interactive Safe Remediation Script');
    lines.push('# Usage: sudo bash logsentinel-remediate.sh [--dry-run]');
    lines.push('set -euo pipefail');
    lines.push('');
    lines.push('DRY_RUN=0');
    lines.push('if [[ "${1:-}" == "--dry-run" ]]; then');
    lines.push('  DRY_RUN=1');
    lines.push('  echo "[Dry Run] Showing firewall commands without executing them."');
    lines.push('fi');
    lines.push('');
    lines.push(`echo "Blocking ${targets.length} verified malicious IP(s) via UFW..."`);
    lines.push('if [[ $DRY_RUN -eq 0 ]]; then');
    lines.push('  read -r -p "Proceed with applying these firewall rules? [y/N] " REPLY');
    lines.push('  if [[ ! "${REPLY:-}" =~ ^[Yy]$ ]]; then');
    lines.push('    echo "Cancelled. Zero rules modified."');
    lines.push('    exit 0');
    lines.push('  fi');
    lines.push('fi');
    lines.push('');
    for (const target of targets) {
      const cats = safeCommentText(target.categories.join(', '));
      lines.push(
        `if [[ $DRY_RUN -eq 1 ]]; then echo "sudo ufw insert 1 deny from ${target.ip} to any comment \\"LogSentinel [${cats}]\\""; else sudo ufw insert 1 deny from ${target.ip} to any comment "LogSentinel [${cats}]"; fi`
      );
    }
    lines.push('');
    lines.push('echo "Done. Save rollback.sh in case you ever need to undo these rules."');
    return lines.join('\n');
  }

  if (format === 'rollback_sh') {
    lines.push('#!/usr/bin/env bash');
    lines.push('# LogSentinel Emergency Rollback Script (Removes all LogSentinel blocks cleanly)');
    lines.push('set -euo pipefail');
    lines.push('');
    for (const target of targets) {
      lines.push(`sudo ufw delete deny from ${target.ip} to any || true`);
    }
    lines.push('echo "Rollback complete."');
    return lines.join('\n');
  }

  if (format === 'ufw') {
    lines.push('# LogSentinel — UFW Firewall Block Commands');
    lines.push('# Review each IP before applying to production hosts.');
    lines.push('');
    for (const target of targets) {
      const cats = safeCommentText(target.categories.join(', '));
      lines.push(
        `sudo ufw insert 1 deny from ${target.ip} to any comment "LogSentinel score:${target.riskScore} [${cats}]"`
      );
    }
    return lines.join('\n');
  }

  if (format === 'fail2ban') {
    lines.push('# LogSentinel — Fail2Ban Jail Configuration & Immediate Ban Commands');
    lines.push('# Place jail config in /etc/fail2ban/jail.d/logsentinel.local');
    lines.push('');
    lines.push('[sshd]');
    lines.push('enabled = true');
    lines.push(`bantime = ${Math.max(60, Math.round(bantimeSec))}`);
    lines.push('findtime = 60');
    lines.push('maxretry = 5');
    lines.push('');
    lines.push('# Immediate bans for flagged hosts:');
    for (const target of targets) {
      lines.push(`sudo fail2ban-client set sshd banip ${target.ip}`);
    }
    return lines.join('\n');
  }

  if (format === 'nginx') {
    lines.push('# LogSentinel — Nginx IP Blocklist');
    lines.push('# Save as /etc/nginx/conf.d/logsentinel-blocklist.conf and reload Nginx.');
    lines.push('');
    for (const target of targets) {
      const cats = safeCommentText(target.categories.join(', '));
      lines.push(`deny ${target.ip}; # score:${target.riskScore} (${cats})`);
    }
    lines.push('allow all;');
    return lines.join('\n');
  }

  lines.push('# LogSentinel — iptables Immediate Drop Rules');
  lines.push('');
  for (const target of targets) {
    const cats = safeCommentText(target.categories.join(',')).slice(0, 40);
    lines.push(
      `sudo iptables -I INPUT 1 -s ${target.ip} -j DROP -m comment --comment "LogSentinel:${cats}"`
    );
  }
  return lines.join('\n');
}
