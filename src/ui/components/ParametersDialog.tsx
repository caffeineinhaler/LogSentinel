import { useEffect, useId, useMemo, useRef, useState, type CSSProperties } from 'react';
import { analyzeLogSources } from '../../engine/analyzer.ts';
import {
  ALL_CATEGORIES,
  CATEGORY_DISPLAY_NAMES,
  CONFIG_PRESETS,
  DEFAULT_CONFIG,
  normalizeConfig,
  type ConfigPresetId,
} from '../../engine/config.ts';
import {
  compileCustomRules,
  STARTER_CUSTOM_RULE_TEMPLATES,
} from '../../engine/rules.ts';
import type {
  AnalysisConfig,
  CustomRule,
  CustomRuleTarget,
  LogFormat,
  LogSourceInput,
  Severity,
} from '../../engine/types.ts';
import { HighlightSnippet } from './HighlightSnippet.tsx';

interface ParametersDialogProps {
  open: boolean;
  config: AnalysisConfig;
  sources: LogSourceInput[];
  currentThreats: number;
  currentBans: number;
  onClose: () => void;
  onApply: (next: AnalysisConfig) => void;
  onCopyShareLink: (cfg: AnalysisConfig) => void;
}

function sliderProgressStyle(val: number, min: number, max: number): CSSProperties {
  const pct = max > min ? Math.min(100, Math.max(0, ((val - min) / (max - min)) * 100)) : 0;
  return { '--slider-progress': `${pct.toFixed(1)}%` } as CSSProperties;
}

export function ParametersDialog({
  open,
  config,
  sources,
  currentThreats,
  currentBans,
  onClose,
  onApply,
  onCopyShareLink,
}: ParametersDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const headingId = useId();
  const baseId = useId();

  const [draft, setDraft] = useState<AnalysisConfig>(config);
  const [allowlistText, setAllowlistText] = useState(config.allowlistIps.join(', '));
  const [suppressedPathsText, setSuppressedPathsText] = useState(
    config.suppressedPaths.join(', ')
  );
  const [suppressedRulesText, setSuppressedRulesText] = useState(
    config.suppressedRuleIds.join(', ')
  );
  const [newRuleName, setNewRuleName] = useState('');
  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRuleSeverity, setNewRuleSeverity] = useState<Severity>('high');
  const [newRuleTarget, setNewRuleTarget] = useState<CustomRuleTarget>('path');
  const [sandboxInput, setSandboxInput] = useState(
    '203.0.113.99 - - [30/Dec/2026:10:00:00 +0000] "GET /graphql?query=__schema HTTP/1.1" 200 412 "-" "curl/8.5"'
  );
  const [ruleError, setRuleError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setDraft(config);
      setAllowlistText(config.allowlistIps.join(', '));
      setSuppressedPathsText(config.suppressedPaths.join(', '));
      setSuppressedRulesText(config.suppressedRuleIds.join(', '));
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
    const splitList = (text: string) =>
      text
        .split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
    return normalizeConfig({
      ...nextDraft,
      allowlistIps: splitList(allowlistText),
      suppressedPaths: splitList(suppressedPathsText),
      suppressedRuleIds: splitList(suppressedRulesText),
    });
  };

  const totalSourceChars = useMemo(
    () => sources.reduce((sum, s) => sum + s.content.length, 0),
    [sources]
  );

  // Live impact preview for fast feedback before hitting Apply (capped to 250 KB for instant UI)
  const impactPreview = useMemo(() => {
    if (!open || totalSourceChars > 250_000) return null;
    const candidate = commitDraft(draft);
    const res = analyzeLogSources(sources, candidate);
    return {
      threats: res.summary.totalThreats,
      bans: res.summary.recommendedBans,
    };
  }, [open, sources, totalSourceChars, draft, allowlistText, suppressedPathsText, suppressedRulesText]);

  // Live regex sandbox tester for custom pattern authoring
  const sandboxResult = useMemo(() => {
    const pat = newRulePattern.trim();
    if (!pat) return { status: 'empty' as const, matched: null, message: 'Enter a regex pattern above to test it.' };
    const candidate: CustomRule = {
      id: 'SANDBOX',
      name: newRuleName.trim() || 'Sandbox',
      severity: newRuleSeverity,
      score: 20,
      pattern: pat,
      caseInsensitive: true,
      target: newRuleTarget,
      enabled: true,
      description: '',
    };
    const check = compileCustomRules([candidate]);
    if (check.warnings.length > 0 || check.compiled.length === 0) {
      return {
        status: 'error' as const,
        matched: null,
        message: check.warnings[0] ?? 'Invalid regular expression.',
      };
    }
    const match = check.compiled[0].regex.exec(sandboxInput);
    return {
      status: match ? ('hit' as const) : ('miss' as const),
      matched: match?.[0] ?? null,
      message: match ? `Matched "${match[0]}"` : 'Pattern is valid & ReDoS-safe, no match on test line.',
    };
  }, [newRuleName, newRulePattern, newRuleSeverity, newRuleTarget, sandboxInput]);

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

  const handleAddTemplate = (tpl: CustomRule) => {
    setDraft((prev) => {
      if (prev.customRules.some((r) => r.pattern === tpl.pattern)) return prev;
      return {
        ...prev,
        customRules: [
          ...prev.customRules,
          { ...tpl, id: `USR-${String(prev.customRules.length + 1).padStart(3, '0')}` },
        ],
      };
    });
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
              Tune sensitivity with live impact preview or test custom regex rules safely.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="dialog-body">
          {impactPreview && (
            <div className="snapshot-delta-bar" style={{ marginBlockEnd: 0 }}>
              <span>
                <strong>Live Preview</strong> on active logs:
              </span>
              <span className="tabular">
                Threats: {currentThreats} &rarr; <strong>{impactPreview.threats}</strong> &middot;
                Auto-Bans: {currentBans} &rarr; <strong>{impactPreview.bans}</strong>
              </span>
            </div>
          )}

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
                  setSuppressedPathsText('');
                  setSuppressedRulesText('');
                }}
              >
                Reset Defaults
              </button>
            </div>
          </div>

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
                  <option value="auto">
                    Auto-Detect (Nginx, Cloudflare, ALB, Caddy, SSH, UFW, journald, JSONL)
                  </option>
                  <option value="nginx">Nginx / Apache Combined</option>
                  <option value="cloudflare">Cloudflare Logpush JSON</option>
                  <option value="aws_alb">AWS ALB Access Log</option>
                  <option value="caddy">Caddy Structured JSON</option>
                  <option value="ssh_auth">OpenSSH / syslog auth.log</option>
                  <option value="ufw">UFW Firewall Kernel Log</option>
                  <option value="apache_error">Apache Error Log</option>
                  <option value="journald">systemd / journald Logs</option>
                  <option value="jsonl">Generic Structured JSON Lines</option>
                  <option value="custom_mapper">Custom Visual Token Mapping</option>
                </select>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-bf-thresh`}>SSH Brute-Force Threshold</label>
                <div className="slider-row">
                  <input
                    type="range"
                    min={2}
                    max={25}
                    className="param-slider"
                    aria-label="SSH Brute-Force Threshold slider"
                    aria-valuetext={`${draft.bruteForceThreshold} failed attempts`}
                    style={sliderProgressStyle(draft.bruteForceThreshold, 2, 25)}
                    value={Math.min(25, draft.bruteForceThreshold)}
                    onChange={(e) =>
                      setDraft({ ...draft, bruteForceThreshold: Number(e.target.value) })
                    }
                  />
                  <input
                    id={`${baseId}-bf-thresh`}
                    type="number"
                    min={2}
                    max={500}
                    className="filter-input tabular"
                    value={draft.bruteForceThreshold}
                    onChange={(e) =>
                      setDraft({ ...draft, bruteForceThreshold: Number(e.target.value) })
                    }
                  />
                </div>
                <span className="field-hint">
                  Flags an IP after <strong>{draft.bruteForceThreshold}</strong> failed logins inside{' '}
                  {draft.bruteForceWindowSec}s.
                </span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-bf-win`}>Brute-Force Window (sec)</label>
                <div className="slider-row">
                  <input
                    type="range"
                    min={10}
                    max={300}
                    step={5}
                    className="param-slider"
                    aria-label="Brute-Force Window slider"
                    aria-valuetext={`${draft.bruteForceWindowSec} seconds`}
                    style={sliderProgressStyle(draft.bruteForceWindowSec, 10, 300)}
                    value={Math.min(300, draft.bruteForceWindowSec)}
                    onChange={(e) =>
                      setDraft({ ...draft, bruteForceWindowSec: Number(e.target.value) })
                    }
                  />
                  <input
                    id={`${baseId}-bf-win`}
                    type="number"
                    min={5}
                    max={86400}
                    className="filter-input tabular"
                    value={draft.bruteForceWindowSec}
                    onChange={(e) =>
                      setDraft({ ...draft, bruteForceWindowSec: Number(e.target.value) })
                    }
                  />
                </div>
                <span className="field-hint">Sliding time window for login bursts</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-stuff`}>Credential Stuffing Users</label>
                <input
                  id={`${baseId}-stuff`}
                  type="number"
                  min={2}
                  max={200}
                  className="filter-input tabular"
                  value={draft.credentialStuffingUniqueUsers}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      credentialStuffingUniqueUsers: Number(e.target.value),
                    })
                  }
                />
                <span className="field-hint">Distinct usernames probed by one IP</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-burst`}>HTTP Burst Rate Threshold</label>
                <div className="slider-row">
                  <input
                    type="range"
                    min={5}
                    max={150}
                    step={5}
                    className="param-slider"
                    aria-label="HTTP Burst Rate slider"
                    aria-valuetext={`${draft.burstThreshold} requests`}
                    style={sliderProgressStyle(draft.burstThreshold, 5, 150)}
                    value={Math.min(150, draft.burstThreshold)}
                    onChange={(e) =>
                      setDraft({ ...draft, burstThreshold: Number(e.target.value) })
                    }
                  />
                  <input
                    id={`${baseId}-burst`}
                    type="number"
                    min={3}
                    max={10000}
                    className="filter-input tabular"
                    value={draft.burstThreshold}
                    onChange={(e) =>
                      setDraft({ ...draft, burstThreshold: Number(e.target.value) })
                    }
                  />
                </div>
                <span className="field-hint">
                  Flags flood above <strong>{draft.burstThreshold}</strong> requests in{' '}
                  {draft.burstWindowSec}s.
                </span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-404`}>4xx Scanner Paths Threshold</label>
                <input
                  id={`${baseId}-404`}
                  type="number"
                  min={2}
                  max={1000}
                  className="filter-input tabular"
                  value={draft.scanner404Threshold}
                  onChange={(e) =>
                    setDraft({ ...draft, scanner404Threshold: Number(e.target.value) })
                  }
                />
                <span className="field-hint">Distinct 401/403/404 URIs or UFW ports</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-ban`}>Auto-Ban Risk Score</label>
                <div className="slider-row">
                  <input
                    type="range"
                    min={10}
                    max={150}
                    step={5}
                    className="param-slider"
                    aria-label="Auto-Ban Risk Score slider"
                    aria-valuetext={`Score ${draft.autoBanScore}`}
                    style={sliderProgressStyle(draft.autoBanScore, 10, 150)}
                    value={Math.min(150, draft.autoBanScore)}
                    onChange={(e) =>
                      setDraft({ ...draft, autoBanScore: Number(e.target.value) })
                    }
                  />
                  <input
                    id={`${baseId}-ban`}
                    type="number"
                    min={1}
                    max={500}
                    className="filter-input tabular"
                    value={draft.autoBanScore}
                    onChange={(e) =>
                      setDraft({ ...draft, autoBanScore: Number(e.target.value) })
                    }
                  />
                </div>
                <span className="field-hint">Minimum IP score for firewall export</span>
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-bantime`}>Fail2Ban Duration (sec)</label>
                <input
                  id={`${baseId}-bantime`}
                  type="number"
                  min={60}
                  max={2592000}
                  className="filter-input tabular"
                  value={draft.bantimeSec}
                  onChange={(e) =>
                    setDraft({ ...draft, bantimeSec: Number(e.target.value) })
                  }
                />
              </div>

              <div className="field-group">
                <label htmlFor={`${baseId}-idor`}>IDOR Enumeration Threshold</label>
                <input
                  id={`${baseId}-idor`}
                  type="number"
                  min={2}
                  max={500}
                  className="filter-input tabular"
                  value={draft.idorThreshold}
                  onChange={(e) =>
                    setDraft({ ...draft, idorThreshold: Number(e.target.value) })
                  }
                />
                <span className="field-hint">
                  Sequential object IDs scraped by one IP inside burst window.
                </span>
              </div>
            </div>
          </div>

          <div className="param-grid">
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
                Allowlisted sources stay excluded from active threats and firewall blocklists.
              </span>
            </div>

            <div className="field-group">
              <label htmlFor={`${baseId}-supp-paths`}>
                Suppressed Paths (false-positive allowlist)
              </label>
              <input
                id={`${baseId}-supp-paths`}
                type="text"
                className="filter-input mono"
                value={suppressedPathsText}
                onChange={(e) => setSuppressedPathsText(e.target.value)}
                placeholder="/healthcheck, /api/internal/metrics"
              />
              <span className="field-hint">
                URL path prefixes ignored by signature rules.
              </span>
            </div>

            <div className="field-group">
              <label htmlFor={`${baseId}-supp-rules`}>
                Muted Rule IDs (comma separated)
              </label>
              <input
                id={`${baseId}-supp-rules`}
                type="text"
                className="filter-input mono"
                value={suppressedRulesText}
                onChange={(e) => setSuppressedRulesText(e.target.value)}
                placeholder="RECON-001, METH-001"
              />
              <span className="field-hint">
                Specific rule IDs muted across all files.
              </span>
            </div>
          </div>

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
                  <span>{CATEGORY_DISPLAY_NAMES[cat]}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Custom User Rules + Starter Templates + Live Regex Sandbox */}
          <div>
            <h2 style={{ margin: '0 0 0.5rem', fontSize: '0.9rem' }}>
              Custom Detection Rules &amp; Live Tester ({draft.customRules.length})
            </h2>
            <div
              style={{
                display: 'grid',
                gap: '0.7rem',
                padding: '0.85rem',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-hairline)',
                background: 'var(--bg-elevated)',
              }}
            >
              <div className="sample-strip" role="group" aria-label="Starter custom rule templates">
                <span style={{ fontSize: '0.76rem', color: 'var(--ink-secondary)', fontWeight: 600 }}>
                  Starter Templates:
                </span>
                {STARTER_CUSTOM_RULE_TEMPLATES.map((tpl) => (
                  <button
                    key={tpl.id}
                    type="button"
                    className="btn btn-sm"
                    onClick={() => handleAddTemplate(tpl)}
                    title={tpl.description}
                  >
                    + {tpl.name}
                  </button>
                ))}
              </div>

              <div className="param-grid">
                <div className="field-group">
                  <label htmlFor={`${baseId}-cr-name`}>Rule Name</label>
                  <input
                    id={`${baseId}-cr-name`}
                    type="text"
                    className="filter-input"
                    placeholder="e.g., GraphQL Schema Probe"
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
                    placeholder="e.g., __schema|IntrospectionQuery"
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

              {/* Live Sandbox Input */}
              <div className="field-group">
                <label htmlFor={`${baseId}-cr-sandbox`}>
                  Live Pattern Sandbox (Test Line)
                </label>
                <input
                  id={`${baseId}-cr-sandbox`}
                  type="text"
                  className="filter-input mono"
                  value={sandboxInput}
                  onChange={(e) => setSandboxInput(e.target.value)}
                />
                <div style={{ fontSize: '0.78rem', marginBlockStart: '0.25rem' }}>
                  <span
                    className={
                      sandboxResult.status === 'hit'
                        ? 'allowlist-tag'
                        : sandboxResult.status === 'error'
                          ? 'sev-pill sev-critical'
                          : 'scope-tag'
                    }
                  >
                    {sandboxResult.message}
                  </span>
                  {sandboxResult.matched && (
                    <div className="mono" style={{ fontSize: '0.74rem', marginBlockStart: '0.3rem' }}>
                      <HighlightSnippet text={sandboxInput} highlight={sandboxResult.matched} />
                    </div>
                  )}
                </div>
              </div>

              {ruleError && (
                <div role="alert" className="warning-banner">
                  {ruleError}
                </div>
              )}

              <div>
                <button type="button" className="btn btn-sm" onClick={handleAddCustomRule}>
                  + Save Custom Rule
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
