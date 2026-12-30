import { useId, useMemo, useState, type CSSProperties } from 'react';
import { analyzeLogSources } from '../../engine/analyzer.ts';
import {
  ALL_CATEGORIES,
  CATEGORY_DISPLAY_NAMES,
  CONFIG_PRESETS,
  DEFAULT_CONFIG,
  normalizeConfig,
  type ConfigPresetId,
} from '../../engine/config.ts';
import { splitLineTokens } from '../../engine/parser.ts';
import {
  compileCustomRules,
  STARTER_CUSTOM_RULE_TEMPLATES,
} from '../../engine/rules.ts';
import type {
  AnalysisConfig,
  CustomFormatMapping,
  CustomRule,
  CustomRuleTarget,
  LogFormat,
  LogSourceInput,
  Severity,
  UnparsedLineSample,
} from '../../engine/types.ts';
import { HighlightSnippet } from './HighlightSnippet.tsx';

interface RulesPageProps {
  config: AnalysisConfig;
  sources: LogSourceInput[];
  unparsedSample: UnparsedLineSample | null;
  currentThreats: number;
  currentBans: number;
  onApplyConfig: (next: AnalysisConfig) => void;
  onCopyShareLink: (cfg: AnalysisConfig) => void;
  onStatusAnnounce: (msg: string) => void;
}

type FieldRole = 'ip' | 'timestamp' | 'path' | 'status' | 'user' | 'message';

function sliderStyle(val: number, min: number, max: number): CSSProperties {
  const pct = max > min ? Math.min(100, Math.max(0, ((val - min) / (max - min)) * 100)) : 0;
  return { '--slider-progress': `${pct.toFixed(1)}%` } as CSSProperties;
}

export function RulesPage({
  config,
  sources,
  unparsedSample,
  currentThreats,
  currentBans,
  onApplyConfig,
  onCopyShareLink,
  onStatusAnnounce,
}: RulesPageProps) {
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

  // Custom Signature Studio
  const [newRuleName, setNewRuleName] = useState('');
  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRuleSeverity, setNewRuleSeverity] = useState<Severity>('high');
  const [newRuleTarget, setNewRuleTarget] = useState<CustomRuleTarget>('path');
  const [sandboxInput, setSandboxInput] = useState(
    '203.0.113.99 - - [30/Dec/2026:10:00:00 +0000] "GET /graphql?query=__schema HTTP/1.1" 200 412 "-" "curl/8.5"'
  );
  const [ruleError, setRuleError] = useState<string | null>(null);

  // Visual Format Mapper
  const [delimiter, setDelimiter] = useState<CustomFormatMapping['delimiter']>(
    config.customMapping?.delimiter ?? 'whitespace'
  );
  const [activeRole, setActiveRole] = useState<FieldRole>('ip');
  const [mapping, setMapping] = useState<CustomFormatMapping>(
    config.customMapping ?? {
      delimiter: 'whitespace',
      ipIndex: 0,
      timestampIndex: null,
      pathIndex: null,
      statusIndex: null,
      userIndex: null,
      messageIndex: null,
    }
  );
  const [mapperLineInput, setMapperLineInput] = useState(
    unparsedSample?.text ?? '2026-12-30T10:15:00Z | 185.220.101.44 | /api/.env | 404 | alice'
  );

  const commitDraft = (nextDraft = draft): AnalysisConfig =>
    normalizeConfig({
      ...nextDraft,
      allowlistIps: allowlistText.split(',').map((s) => s.trim()).filter(Boolean),
      suppressedPaths: suppressedPathsText.split(',').map((s) => s.trim()).filter(Boolean),
      suppressedRuleIds: suppressedRulesText.split(',').map((s) => s.trim()).filter(Boolean),
    });

  const livePreview = useMemo(() => {
    const merged = commitDraft(draft);
    if (sources.length === 0) {
      return { totalThreats: 0, recommendedBans: 0 };
    }
    const r = analyzeLogSources(sources, merged);
    return {
      totalThreats: r.summary.totalThreats,
      recommendedBans: r.summary.recommendedBans,
    };
  }, [draft, allowlistText, suppressedPathsText, suppressedRulesText, sources]);

  const regexValidation = useMemo(() => {
    if (!newRulePattern.trim()) return { valid: true as const, match: null as string | null, corpusHits: 0, elapsedMs: 0 };
    const { compiled, warnings } = compileCustomRules([
      {
        id: 'TEST',
        name: newRuleName || 'Preview Rule',
        severity: newRuleSeverity,
        score: 40,
        pattern: newRulePattern,
        caseInsensitive: true,
        target: newRuleTarget,
        enabled: true,
        description: '',
      },
    ]);
    if (warnings.length > 0 || compiled.length === 0) {
      return { valid: false as const, error: warnings[0] ?? 'Invalid regular expression' };
    }
    const rx = compiled[0].regex;
    const match = rx.exec(sandboxInput)?.[0] ?? null;

    // Live corpus test against ALL ingested lines right now
    const t0 = performance.now();
    let corpusHits = 0;
    for (const s of sources) {
      for (const line of s.content.split(/\r?\n/)) {
        if (!line) continue;
        rx.lastIndex = 0;
        if (rx.test(line)) corpusHits++;
      }
    }
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return { valid: true as const, match, corpusHits, elapsedMs };
  }, [newRulePattern, newRuleName, newRuleSeverity, newRuleTarget, sandboxInput, sources]);

  const applyPreset = (id: ConfigPresetId) => {
    setDraft((prev) => normalizeConfig({ ...prev, ...CONFIG_PRESETS[id].overrides }));
  };

  const handleAddCustomRule = () => {
    setRuleError(null);
    if (!newRuleName.trim() || !newRulePattern.trim()) {
      setRuleError('Provide both a rule name and regex pattern.');
      return;
    }
    if (!regexValidation.valid) {
      setRuleError(regexValidation.error);
      return;
    }
    const created: CustomRule = {
      id: `CUSTOM-${Date.now().toString(36).toUpperCase().slice(-4)}`,
      name: newRuleName.trim(),
      severity: newRuleSeverity,
      score:
        newRuleSeverity === 'critical'
          ? 70
          : newRuleSeverity === 'high'
            ? 50
            : newRuleSeverity === 'medium'
              ? 30
              : 15,
      pattern: newRulePattern.trim(),
      caseInsensitive: true,
      target: newRuleTarget,
      enabled: true,
      description: `Custom signature on ${newRuleTarget}`,
    };
    const next = commitDraft({ ...draft, customRules: [...draft.customRules, created] });
    setDraft(next);
    onApplyConfig(next);
    setNewRuleName('');
    setNewRulePattern('');
    onStatusAnnounce(`Added rule "${created.name}".`);
  };

  const tokens = useMemo(
    () => splitLineTokens(mapperLineInput, delimiter),
    [mapperLineInput, delimiter]
  );

  const assignToken = (idx: number) => {
    setMapping((prev) => {
      const next = { ...prev, delimiter };
      if (activeRole === 'ip') next.ipIndex = idx;
      else if (activeRole === 'timestamp') next.timestampIndex = idx;
      else if (activeRole === 'path') next.pathIndex = idx;
      else if (activeRole === 'status') next.statusIndex = idx;
      else if (activeRole === 'user') next.userIndex = idx;
      else if (activeRole === 'message') next.messageIndex = idx;
      return next;
    });
  };

  const roleForIndex = (idx: number): string[] => {
    const labels: string[] = [];
    if (mapping.ipIndex === idx) labels.push('IP');
    if (mapping.timestampIndex === idx) labels.push('Time');
    if (mapping.pathIndex === idx) labels.push('Path');
    if (mapping.statusIndex === idx) labels.push('Status');
    if (mapping.userIndex === idx) labels.push('User');
    if (mapping.messageIndex === idx) labels.push('Msg');
    return labels;
  };

  return (
    <div className="app-main apple-flow">
      <section className="panel" aria-labelledby={headingId}>
        <div className="panel-header">
          <div>
            <h2 id={headingId}>Detection Engineering &amp; Engine Config</h2>
            <p className="panel-subtitle">
              Tune correlation thresholds, write ReDoS-safe signatures, map unknown schemas, and manage allowlists.
            </p>
          </div>
          <div className="btn-row">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onCopyShareLink(commitDraft())}
            >
              Copy Config URL
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => {
                setDraft(DEFAULT_CONFIG);
                setAllowlistText(DEFAULT_CONFIG.allowlistIps.join(', '));
                setSuppressedPathsText('');
                setSuppressedRulesText('');
                onApplyConfig(DEFAULT_CONFIG);
                onStatusAnnounce('Reset detection engine to balanced defaults.');
              }}
            >
              Reset Defaults
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => {
                const next = commitDraft();
                onApplyConfig(next);
                onStatusAnnounce('Applied detection settings across live and batch engines.');
              }}
            >
              Apply Engine Config
            </button>
          </div>
        </div>

        <div className="preview-banner">
          <span>
            Current Policy: <strong>{currentThreats} threats</strong> &middot;{' '}
            <strong>{currentBans} bans</strong>
          </span>
          <span>
            Draft Projection: <strong>{livePreview.totalThreats} threats</strong> &middot;{' '}
            <strong>{livePreview.recommendedBans} bans</strong>
          </span>
        </div>

        <div className="preset-grid" style={{ marginBlockStart: '1rem' }}>
          {(Object.keys(CONFIG_PRESETS) as ConfigPresetId[]).map((id) => {
            const p = CONFIG_PRESETS[id];
            return (
              <button
                key={id}
                type="button"
                className="preset-card"
                onClick={() => applyPreset(id)}
              >
                <strong>{p.label}</strong>
                <span>{p.description}</span>
              </button>
            );
          })}
        </div>
      </section>

      <div className="analytics-grid">
        {/* Correlation Thresholds */}
        <section className="panel" aria-label="Correlation threshold parameters">
          <div className="panel-header">
            <div>
              <h2>Correlation Thresholds</h2>
              <p className="panel-subtitle">Sliding-window sensitivity &amp; parser mode.</p>
            </div>
          </div>

          <div className="param-section">
            <label htmlFor={`${baseId}-format`}>Log Parser Mode</label>
            <select
              id={`${baseId}-format`}
              className="select-input"
              value={draft.format}
              onChange={(e) => setDraft((p) => ({ ...p, format: e.target.value as LogFormat }))}
            >
              <option value="auto">Auto-detect All Formats</option>
              <option value="nginx">Nginx / Apache Combined</option>
              <option value="ssh_auth">OpenSSH / Linux Auth</option>
              <option value="ufw">UFW Kernel Firewall</option>
              <option value="cloudflare">Cloudflare Logpush JSON</option>
              <option value="aws_alb">AWS ALB Access Log</option>
              <option value="caddy">Caddy Structured JSON</option>
              <option value="journald">systemd journald JSON</option>
              <option value="jsonl">Generic JSONL</option>
              <option value="custom_mapper">Custom Mapped Columns</option>
            </select>

            <div className="param-field">
              <div className="param-field-head">
                <label htmlFor={`${baseId}-bf-thresh`}>SSH Brute-Force Threshold</label>
                <span className="tabular">{draft.bruteForceThreshold} fails</span>
              </div>
              <input
                id={`${baseId}-bf-thresh`}
                type="range"
                className="param-slider"
                min={2}
                max={30}
                value={draft.bruteForceThreshold}
                style={sliderStyle(draft.bruteForceThreshold, 2, 30)}
                onChange={(e) => setDraft((p) => ({ ...p, bruteForceThreshold: Number(e.target.value) }))}
              />
            </div>

            <div className="param-field">
              <div className="param-field-head">
                <label htmlFor={`${baseId}-bf-win`}>Brute-Force Window</label>
                <span className="tabular">{draft.bruteForceWindowSec}s</span>
              </div>
              <input
                id={`${baseId}-bf-win`}
                type="range"
                className="param-slider"
                min={30}
                max={600}
                step={30}
                value={draft.bruteForceWindowSec}
                style={sliderStyle(draft.bruteForceWindowSec, 30, 600)}
                onChange={(e) => setDraft((p) => ({ ...p, bruteForceWindowSec: Number(e.target.value) }))}
              />
            </div>

            <div className="param-field">
              <div className="param-field-head">
                <label htmlFor={`${baseId}-idor`}>Sequential IDOR Enumeration Threshold</label>
                <span className="tabular">{draft.idorThreshold} IDs</span>
              </div>
              <input
                id={`${baseId}-idor`}
                type="range"
                className="param-slider"
                min={3}
                max={40}
                value={draft.idorThreshold}
                style={sliderStyle(draft.idorThreshold, 3, 40)}
                onChange={(e) => setDraft((p) => ({ ...p, idorThreshold: Number(e.target.value) }))}
              />
            </div>

            <div className="param-field">
              <div className="param-field-head">
                <label htmlFor={`${baseId}-ban`}>Auto-Ban Risk Score Cutoff</label>
                <span className="tabular">{draft.autoBanScore} pts</span>
              </div>
              <input
                id={`${baseId}-ban`}
                type="range"
                className="param-slider"
                min={20}
                max={200}
                step={5}
                value={draft.autoBanScore}
                style={sliderStyle(draft.autoBanScore, 20, 200)}
                onChange={(e) => setDraft((p) => ({ ...p, autoBanScore: Number(e.target.value) }))}
              />
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', marginBlockStart: '0.35rem' }}>
              {ALL_CATEGORIES.map((cat) => (
                <label key={cat} className="checkbox-pill">
                  <input
                    type="checkbox"
                    checked={draft.enabledRules[cat]}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        enabledRules: { ...p.enabledRules, [cat]: e.target.checked },
                      }))
                    }
                  />
                  <span>{CATEGORY_DISPLAY_NAMES[cat]}</span>
                </label>
              ))}
            </div>
          </div>
        </section>

        {/* Allowlist & Suppression Policy */}
        <section className="panel" aria-label="Allowlists and suppression rules">
          <div className="panel-header">
            <div>
              <h2>Allowlists &amp; Exclusions</h2>
              <p className="panel-subtitle">Comma-separated trusted CIDRs, noisy URIs, or rule IDs.</p>
            </div>
          </div>

          <div className="param-section">
            <label htmlFor={`${baseId}-allow`}>Trusted IPs &amp; CIDRs</label>
            <textarea
              id={`${baseId}-allow`}
              className="text-input mono"
              rows={2}
              value={allowlistText}
              onChange={(e) => setAllowlistText(e.target.value)}
            />

            <label htmlFor={`${baseId}-paths`}>Suppressed URI Prefixes</label>
            <input
              id={`${baseId}-paths`}
              type="text"
              className="text-input mono"
              value={suppressedPathsText}
              onChange={(e) => setSuppressedPathsText(e.target.value)}
              placeholder="/healthz, /metrics"
            />

            <label htmlFor={`${baseId}-rules`}>Muted Rule IDs</label>
            <input
              id={`${baseId}-rules`}
              type="text"
              className="text-input mono"
              value={suppressedRulesText}
              onChange={(e) => setSuppressedRulesText(e.target.value)}
              placeholder="METH-001, SCAN-002"
            />
          </div>
        </section>
      </div>

      {/* Live Custom Regex Rule Workbench & Corpus Tester */}
      <section className="panel" aria-label="Custom signature workbench">
        <div className="panel-header">
          <div>
            <h2>Custom Signature Workbench</h2>
            <p className="panel-subtitle">
              Author custom signatures tested against loaded log corpora with nested-quantifier ReDoS protection.
            </p>
          </div>
        </div>

        <div className="sample-strip" style={{ marginBlockEnd: '0.85rem' }}>
          {STARTER_CUSTOM_RULE_TEMPLATES.map((tpl) => (
            <button
              key={tpl.id}
              type="button"
              className="sample-chip"
              onClick={() => {
                setNewRuleName(tpl.name);
                setNewRulePattern(tpl.pattern);
                setNewRuleSeverity(tpl.severity);
                setNewRuleTarget(tpl.target);
                setRuleError(null);
              }}
            >
              + {tpl.name}
            </button>
          ))}
        </div>

        <div style={{ display: 'grid', gap: '0.65rem' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
            <input
              type="text"
              className="text-input"
              style={{ flex: '1 1 200px' }}
              value={newRuleName}
              onChange={(e) => setNewRuleName(e.target.value)}
              placeholder="Signature Name (e.g., GraphQL Introspection)"
              aria-label="Custom rule name"
            />
            <select
              className="select-input"
              value={newRuleSeverity}
              onChange={(e) => setNewRuleSeverity(e.target.value as Severity)}
              aria-label="Custom rule severity"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              className="select-input"
              value={newRuleTarget}
              onChange={(e) => setNewRuleTarget(e.target.value as CustomRuleTarget)}
              aria-label="Custom rule target field"
            >
              <option value="path">URI / Path</option>
              <option value="userAgent">User-Agent</option>
              <option value="message">Syslog Message</option>
              <option value="raw">Raw Line</option>
            </select>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <input
              type="text"
              className="text-input mono"
              style={{ flex: '1 1 320px' }}
              value={newRulePattern}
              onChange={(e) => setNewRulePattern(e.target.value)}
              placeholder="Regex Pattern (e.g. __schema|/v2/debug)"
              aria-label="Custom regex pattern"
            />
            <button type="button" className="btn btn-primary btn-sm" onClick={handleAddCustomRule}>
              Save &amp; Enable Signature
            </button>
          </div>

          {ruleError && (
            <p className="sev-pill sev-critical" role="alert">
              {ruleError}
            </p>
          )}

          <div className="info-callout">
            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.4rem', marginBlockEnd: '0.35rem' }}>
              <strong>Live Regex Sandbox</strong>
              <span className="tabular">
                {regexValidation.valid
                  ? `Corpus hits: ${regexValidation.corpusHits} lines in ${regexValidation.elapsedMs} ms`
                  : `Invalid: ${regexValidation.error}`}
              </span>
            </div>
            <input
              type="text"
              className="text-input mono"
              value={sandboxInput}
              onChange={(e) => setSandboxInput(e.target.value)}
              aria-label="Sandbox test string"
            />
            {regexValidation.valid && regexValidation.match && (
              <div style={{ marginBlockStart: '0.4rem' }} className="mono">
                Match: <HighlightSnippet text={sandboxInput} highlight={regexValidation.match} />
              </div>
            )}
          </div>

          {draft.customRules.length > 0 && (
            <div style={{ display: 'grid', gap: '0.45rem' }}>
              {draft.customRules.map((cr) => (
                <div key={cr.id} className="probe-row">
                  <div>
                    <strong>{cr.name}</strong>{' '}
                    <span className={`sev-pill sev-${cr.severity}`}>{cr.severity}</span>{' '}
                    <span className="scope-tag mono">/{cr.pattern}/ on {cr.target}</span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() => {
                      const next = commitDraft({
                        ...draft,
                        customRules: draft.customRules.filter((r) => r.id !== cr.id),
                      });
                      setDraft(next);
                      onApplyConfig(next);
                    }}
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Visual Zero-Regex Log Schema Mapper */}
      <section className="panel" aria-label="Visual format mapper">
        <div className="panel-header">
          <div>
            <h2>Visual Schema Mapper (Proprietary Logs)</h2>
            <p className="panel-subtitle">
              Map arbitrary delimiter columns to IP, Timestamp, Path, Status, or User without regex.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={() => {
              const next = commitDraft({
                ...draft,
                format: 'custom_mapper',
                customMapping: { ...mapping, delimiter },
              });
              setDraft(next);
              onApplyConfig(next);
              onStatusAnnounce('Applied custom schema mapping.');
            }}
          >
            Activate Column Map
          </button>
        </div>

        <div style={{ display: 'grid', gap: '0.75rem' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
            <select
              className="select-input"
              aria-label="Column delimiter"
              value={delimiter}
              onChange={(e) => setDelimiter(e.target.value as CustomFormatMapping['delimiter'])}
            >
              <option value="whitespace">Whitespace</option>
              <option value="pipe">Pipe (|)</option>
              <option value="comma">Comma (,)</option>
              <option value="tab">Tab</option>
            </select>
            <input
              type="text"
              className="text-input mono"
              style={{ flex: '1 1 320px' }}
              value={mapperLineInput}
              onChange={(e) => setMapperLineInput(e.target.value)}
              aria-label="Sample unparsed log line"
            />
          </div>

          <div className="sample-strip" role="group" aria-label="Active field role">
            {(
              [
                ['ip', 'Source IP (Required)'],
                ['timestamp', 'Timestamp'],
                ['path', 'Path'],
                ['status', 'HTTP Status'],
                ['user', 'Username'],
                ['message', 'Message'],
              ] as Array<[FieldRole, string]>
            ).map(([role, label]) => (
              <button
                key={role}
                type="button"
                className="sample-chip"
                aria-pressed={activeRole === role}
                onClick={() => setActiveRole(role)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="sample-strip">
            {tokens.map((tok, idx) => {
              const assigned = roleForIndex(idx);
              return (
                <button
                  key={`${idx}-${tok}`}
                  type="button"
                  className="sample-chip"
                  aria-pressed={assigned.length > 0}
                  onClick={() => assignToken(idx)}
                >
                  <span className="tabular">[{idx}]</span>
                  <span className="mono">{tok}</span>
                  {assigned.length > 0 && <span className="allowlist-tag">{assigned.join('+')}</span>}
                </button>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
