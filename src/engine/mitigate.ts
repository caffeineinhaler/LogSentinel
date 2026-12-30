import { isValidIpLiteral } from './config.ts';
import type { IpSummary, MitigationFormat } from './types.ts';

function safeCommentText(input: string): string {
  return input.replace(/[^a-zA-Z0-9_.,:/\- ]/g, '').slice(0, 80);
}

/**
 * Generates copy-pasteable defensive mitigation rules for flagged IPs.
 * Every IP is strictly re-validated via `isValidIpLiteral` so crafted log entries
 * can never inject shell metacharacters or config directives.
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

  // iptables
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
