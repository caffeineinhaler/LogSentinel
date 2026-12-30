import { useEffect, useId, useRef, useState } from 'react';
import {
  ALL_CATEGORIES,
  CONFIG_PRESETS,
  DEFAULT_CONFIG,
  normalizeConfig,
  type ConfigPresetId,
} from '../../engine/config.ts';
import { compileCustomRules } from '../../engine/rules.ts';
import type {
  AnalysisConfig,
  CustomRule,
  CustomRuleTarget,
  LogFormat,
  Severity,
  ThreatCategory,
} from '../../engine/types.ts';

interface ParametersDialogProps {
  open: boolean;
  config: AnalysisConfig;
  onClose: () => void;
  onApply: (next: AnalysisConfig) => void;
  onCopyShareLink: (cfg: AnalysisConfig) => void;
}

const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  ssh_bruteforce: 'SSH Brute-Force',
  credential_stuffing: 'Credential Stuffing',
  sqli: 'SQL Injection',
  path_traversal: 'Path Traversal / LFI',
  xss_probe: 'Reflected XSS Probes',
  command_injection: 'Command Injection / JNDI',
  scanner_probe: 'Scanners & 404 Recon',
  rate_burst: 'HTTP Rate Burst',
  privilege_escalation: 'Sudo / Privilege Escalation',
  custom_rule: 'Custom User Rules',
};

export function ParametersDialog({
  open,
  config,
  onClose,
  onApply,
  onCopyShareLink,
}: ParametersDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const headingId = useId();
  const baseId = useId();

  const [draft, setDraft] = useState<AnalysisConfig>(config);
  const [allowlistText, setAllowlistText] = useState(config.allowlistIps.join(', '));
  const [newRuleName, setNewRuleName] = useState('');
  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRuleSeverity, setNewRuleSeverity] = useState<Severity>('high');
  const [newRuleTarget, setNewRuleTarget] = useState<CustomRuleTarget>('path');
  const [ruleError, setRuleError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setDraft(config);
      setAllowlistText(config.allowlistIps.join(', '));
      setRuleError(null);
      dialogRef.current?.showModal();
    } else if (dialogRef.current?.open) {
      dialogRef.current.close();
    }
  }, [open, config]);

  const applyPreset = (presetId: ConfigPresetId) => {
    const preset = CONFIG_PRESETS[presetId];
    setDraft((prev) => normalizeConfig({ ...prev, ...preset.overrides }));
  };

  const commitDraft = (nextDraft = draft): AnalysisConfig => {
    const allowlistIps = allowlistText
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    return normalizeConfig({ ...nextDraft, allowlistIps });
  };

  const handleAddCustomRule = () => {
    const candidate: CustomRule = {
      id: `USR-${String(draft.customRules.length + 1).padStart(3, '0')}`,
      name: newRuleName.trim() || 'Custom Pattern Match',
      severity: newRuleSeverity,
      score: draft.severityWeights[newRuleSeverity],
      pattern: newRulePattern.trim(),
      caseInsensitive: true,
      target: newRuleTarget,
      enabled: true,
      description: 'User-defined custom regex detection signature.',
    };

    const check = compileCustomRules([candidate]);
    if (check.warnings.length > 0 || check.compiled.length === 0) {
      setRuleError(check.warnings[0] ?? 'Invalid rule pattern.');
      return;
    }

    setRuleError(null);
    setDraft((prev) => ({
      ...prev,
      customRules: [...prev.customRules, candidate],
    }));
    setNewRuleName('');
    setNewRulePattern('');
  };

  const handleExportConfig = () => {
    const normalized = commitDraft();
    const blob = new Blob([JSON.stringify(normalized, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'logsentinel.config.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      aria-labelledby={headingId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
    >
      <div className="dialog-shell">
        <div className="dialog-head">
          <div>
            <h1 id={headingId}>Detection Parameters &amp; Custom Rules</h1>
            <p className="panel-subtitle">
              Tune thresholds, allowlists, rule toggles, or author custom regex signatures.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="dialog-body">
          {/* Quick Presets */}
          <div>
            <h2 style={{ margin: '0 0 0.5rem', fontSize: '0.9rem' }}>Security Presets</h2>
            <div className="sample-strip">
              {(Object.keys(CONFIG_PRESETS) as ConfigPresetId[]).map((pid) => {
                const p = CONFIG_PRESETS[pid];
                return (
                  <button
                    key={pid}
                    type="button"
                    className="btn btn-sm"
                    onClick={() => applyPreset(pid)}
                    title={p.description}
                  >
                    {p.label}
                  </button>
                );
              })}
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => {
                  setDraft(DEFAULT_CONFIG);
                  setAllowlistText(DEFAULT_CONFIG.allowlistIps.join(', '));
                }}
              >
                Reset Defaults
              </button>
            </div>
          </div>

          {/* Numeric Threshold Parameters */}
          <div>
            <h2 style={{ margin: '0 0 0.6rem', fontSize: '0.9rem' }}>
              Correlation &amp; Engine Thresholds
            </h2>
            <div className="param-grid">
              <div className="field-group">
                <label htmlFor={`${baseId}-format`}>Log Parser Format</label>
                <select
                  id={`${baseId}-format`}
                  className="filter-select"
                  value={draft.format}
                  onChange={(e) =>
                    setDraft({ ...draft, format: e.target.value as LogFormat })
                  }
                >
                  <option value="auto">Auto-Detect (Nginx + SSH + JSONL)</option>
                  <option value="nginx">Nginx / Apache Combined</option>
                  <option value="ssh_auth">OpenSSH / syslog auth.log</option>
                  <option value="jsonl">Structured JSON Lines</option>
                </select>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-bf-thresh`}>SSH Brute-Force Threshold</label>
                <input
                  id={`${baseId}-bf-thresh`}
                  type="number"
                  min={2}
                  max={500}
                  className="filter-input"
                  value={draft.bruteForceThreshold}
                  onChange={(e) =>
                    setDraft({ ...draft, bruteForceThreshold: Number(e.target.value) })
                  }
                />
                <span className="field-hint">Failed logins before alert</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-bf-win`}>Brute-Force Window (sec)</label>
                <input
                  id={`${baseId}-bf-win`}
                  type="number"
                  min={5}
                  max={86400}
                  className="filter-input"
                  value={draft.bruteForceWindowSec}
                  onChange={(e) =>
                    setDraft({ ...draft, bruteForceWindowSec: Number(e.target.value) })
                  }
                />
                <span className="field-hint">Sliding correlation interval</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-stuff`}>Credential Stuffing Users</label>
                <input
                  id={`${baseId}-stuff`}
                  type="number"
                  min={2}
                  max={200}
                  className="filter-input"
                  value={draft.credentialStuffingUniqueUsers}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      credentialStuffingUniqueUsers: Number(e.target.value),
                    })
                  }
                />
                <span className="field-hint">Distinct usernames from one IP</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-burst`}>HTTP Burst Rate Threshold</label>
                <input
                  id={`${baseId}-burst`}
                  type="number"
                  min={3}
                  max={10000}
                  className="filter-input"
                  value={draft.burstThreshold}
                  onChange={(e) =>
                    setDraft({ ...draft, burstThreshold: Number(e.target.value) })
                  }
                />
                <span className="field-hint">
                  Requests within {draft.burstWindowSec}s window
                </span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-burst-win`}>HTTP Burst Window (sec)</label>
                <input
                  id={`${baseId}-burst-win`}
                  type="number"
                  min={1}
                  max={3600}
                  className="filter-input"
                  value={draft.burstWindowSec}
                  onChange={(e) =>
                    setDraft({ ...draft, burstWindowSec: Number(e.target.value) })
                  }
                />
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-404`}>4xx Scanner Paths Threshold</label>
                <input
                  id={`${baseId}-404`}
                  type="number"
                  min={2}
                  max={1000}
                  className="filter-input"
                  value={draft.scanner404Threshold}
                  onChange={(e) =>
                    setDraft({ ...draft, scanner404Threshold: Number(e.target.value) })
                  }
                />
                <span className="field-hint">Distinct 401/403/404 URIs</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-ban`}>Auto-Ban Risk Score</label>
                <input
                  id={`${baseId}-ban`}
                  type="number"
                  min={1}
                  max={500}
                  className="filter-input"
                  value={draft.autoBanScore}
                  onChange={(e) =>
                    setDraft({ ...draft, autoBanScore: Number(e.target.value) })
                  }
                />
                <span className="field-hint">Minimum score for mitigation rules</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-bantime`}>Fail2Ban Duration (sec)</label>
                <input
                  id={`${baseId}-bantime`}
                  type="number"
                  min={60}
                  max={2592000}
                  className="filter-input"
                  value={draft.bantimeSec}
                  onChange={(e) =>
                    setDraft({ ...draft, bantimeSec: Number(e.target.value) })
                  }
                />
              </div>
            </div>
          </div>

          {/* Allowlist */}
          <div className="field-group">
            <label htmlFor={`${baseId}-allowlist`}>
              Trusted IP / IPv4 CIDR Allowlist (comma or newline separated)
            </label>
            <input
              id={`${baseId}-allowlist`}
              type="text"
              className="filter-input mono"
              value={allowlistText}
              onChange={(e) => setAllowlistText(e.target.value)}
              placeholder="127.0.0.1, ::1, 10.0.0.0/8"
            />
            <span className="field-hint">
              Allowlisted sources remain visible when toggled, never enter mitigation blocklists.
            </span>
          </div>

          {/* Rule Category Toggles */}
          <div>
            <h2 style={{ margin: '0 0 0.5rem', fontSize: '0.9rem' }}>
              Active Rule Categories
            </h2>
            <div className="rules-toggle-grid">
              {ALL_CATEGORIES.map((cat) => (
                <label key={cat} className="checkbox-card">
                  <input
                    type="checkbox"
                    checked={draft.enabledRules[cat]}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        enabledRules: {
                          ...draft.enabledRules,
                          [cat]: e.target.checked,
                        },
                      })
                    }
                  />
                  <span>{CATEGORY_LABELS[cat]}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Custom User Rules Builder */}
          <div>
            <h2 style={{ margin: '0 0 0.5rem', fontSize: '0.9rem' }}>
              Custom Detection Rules ({draft.customRules.length})
            </h2>
            <div
              style={{
                display: 'grid',
                gap: '0.6rem',
                padding: '0.75rem',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-hairline)',
                background: 'var(--bg-elevated)',
              }}
            >
              <div className="param-grid">
                <div className="field-group">
                  <label htmlFor={`${baseId}-cr-name`}>Rule Name</label>
                  <input
                    id={`${baseId}-cr-name`}
                    type="text"
                    className="filter-input"
                    placeholder="e.g., Internal Token Leak Probe"
                    value={newRuleName}
                    onChange={(e) => setNewRuleName(e.target.value)}
                  />
                </div>
                <div className="field-group">
                  <label htmlFor={`${baseId}-cr-pat`}>Regex Pattern (ReDoS-checked)</label>
                  <input
                    id={`${baseId}-cr-pat`}
                    type="text"
                    className="filter-input mono"
                    placeholder="e.g., /debug/vars|internal-secret"
                    value={newRulePattern}
                    onChange={(e) => setNewRulePattern(e.target.value)}
                  />
                </div>
                <div className="field-group">
                  <label htmlFor={`${baseId}-cr-target`}>Target Field</label>
                  <select
                    id={`${baseId}-cr-target`}
                    className="filter-select"
                    value={newRuleTarget}
                    onChange={(e) => setNewRuleTarget(e.target.value as CustomRuleTarget)}
                  >
                    <option value="path">Decoded URL Path</option>
                    <option value="userAgent">User-Agent</option>
                    <option value="message">Syslog / Message</option>
                    <option value="raw">Full Log Line</option>
                  </select>
                </div>
                <div className="field-group">
                  <label htmlFor={`${baseId}-cr-sev`}>Severity</label>
                  <select
                    id={`${baseId}-cr-sev`}
                    className="filter-select"
                    value={newRuleSeverity}
                    onChange={(e) => setNewRuleSeverity(e.target.value as Severity)}
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
              </div>

              {ruleError && (
                <div role="alert" className="warning-banner">
                  {ruleError}
                </div>
              )}

              <div>
                <button type="button" className="btn btn-sm" onClick={handleAddCustomRule}>
                  + Add Custom Rule
                </button>
              </div>

              {draft.customRules.length > 0 && (
                <ul className="ip-list" style={{ maxBlockSize: '140px' }}>
                  {draft.customRules.map((r) => (
                    <li key={r.id} className="ip-row" style={{ padding: '0.45rem 0.65rem' }}>
                      <div className="ip-row-top">
                        <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem' }}>
                          <input
                            type="checkbox"
                            checked={r.enabled}
                            onChange={(e) =>
                              setDraft({
                                ...draft,
                                customRules: draft.customRules.map((cr) =>
                                  cr.id === r.id ? { ...cr, enabled: e.target.checked } : cr
                                ),
                              })
                            }
                          />
                          <strong>{r.name}</strong>
                          <span className={`sev-pill sev-${r.severity}`}>{r.severity}</span>
                        </label>
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          onClick={() =>
                            setDraft({
                              ...draft,
                              customRules: draft.customRules.filter((cr) => cr.id !== r.id),
                            })
                          }
                        >
                          Remove
                        </button>
                      </div>
                      <div className="mono" style={{ fontSize: '0.73rem', color: 'var(--ink-secondary)' }}>
                        /{r.pattern}/ ({r.target})
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>

        <div className="dialog-foot">
          <button
            type="button"
            className="btn"
            onClick={() => onCopyShareLink(commitDraft())}
          >
            Copy Shareable Config URL
          </button>
          <button type="button" className="btn" onClick={handleExportConfig}>
            Export Config JSON
          </button>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              onApply(commitDraft());
              onClose();
            }}
          >
            Apply &amp; Re-Analyze
          </button>
        </div>
      </div>
    </dialog>
  );
}
