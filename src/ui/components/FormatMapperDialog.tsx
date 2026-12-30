import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { splitLineTokens } from '../../engine/parser.ts';
import type { CustomFormatMapping, UnparsedLineSample } from '../../engine/types.ts';

interface FormatMapperDialogProps {
  open: boolean;
  sampleLine: UnparsedLineSample | null;
  existingMapping?: CustomFormatMapping;
  onClose: () => void;
  onApply: (mapping: CustomFormatMapping) => void;
}

type FieldRole = 'ip' | 'timestamp' | 'path' | 'status' | 'user' | 'message';

export function FormatMapperDialog({
  open,
  sampleLine,
  existingMapping,
  onClose,
  onApply,
}: FormatMapperDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const headingId = useId();
  const baseId = useId();

  const [delimiter, setDelimiter] = useState<CustomFormatMapping['delimiter']>(
    existingMapping?.delimiter ?? 'whitespace'
  );
  const [activeRole, setActiveRole] = useState<FieldRole>('ip');
  const [mapping, setMapping] = useState<CustomFormatMapping>(
    existingMapping ?? {
      delimiter: 'whitespace',
      ipIndex: 0,
      timestampIndex: null,
      pathIndex: null,
      statusIndex: null,
      userIndex: null,
      messageIndex: null,
    }
  );

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      if (existingMapping) {
        setDelimiter(existingMapping.delimiter);
        setMapping(existingMapping);
      }
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open, existingMapping]);

  const rawText =
    sampleLine?.text ?? '2026-12-30T10:15:00Z | 185.220.101.44 | /api/.env | 404 | alice';

  const tokens = useMemo(
    () => splitLineTokens(rawText, delimiter),
    [rawText, delimiter]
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
    <dialog
      ref={ref}
      className="app-dialog"
      aria-labelledby={headingId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
    >
      <div className="dialog-shell">
        <div className="dialog-head">
          <div>
            <h1 id={headingId}>Visual Log Format Mapper (No Regex Needed)</h1>
            <p className="panel-subtitle">
              Pick a field role, then click the matching token from your sample line below.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="dialog-body">
          <div className="param-grid">
            <div className="field-group">
              <label htmlFor={`${baseId}-delim`}>Column Delimiter</label>
              <select
                id={`${baseId}-delim`}
                className="filter-select"
                value={delimiter}
                onChange={(e) => {
                  const d = e.target.value as CustomFormatMapping['delimiter'];
                  setDelimiter(d);
                  setMapping((prev) => ({ ...prev, delimiter: d }));
                }}
              >
                <option value="whitespace">Spaces / Whitespace</option>
                <option value="comma">Comma (CSV)</option>
                <option value="tab">Tab (TSV)</option>
                <option value="pipe">Pipe ( | )</option>
              </select>
            </div>

            <div className="field-group">
              <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--ink-secondary)' }}>
                1. Pick Field to Assign
              </span>
              <div className="sample-strip">
                {(
                  [
                    ['ip', 'Source IP (Required)'],
                    ['timestamp', 'Timestamp'],
                    ['path', 'Path / URL'],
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
            </div>
          </div>

          <div>
            <strong style={{ fontSize: '0.84rem' }}>
              2. Click Token for &ldquo;{activeRole.toUpperCase()}&rdquo;
            </strong>
            <div className="sample-strip" style={{ marginBlockStart: '0.5rem' }}>
              {tokens.map((tok, idx) => {
                const tags = roleForIndex(idx);
                return (
                  <button
                    key={idx}
                    type="button"
                    className="sample-chip mono"
                    aria-pressed={tags.length > 0}
                    onClick={() => assignToken(idx)}
                  >
                    <span className="chip-tag">#{idx}</span>
                    <span>{tok || '(empty)'}</span>
                    {tags.length > 0 && (
                      <span className="allowlist-tag">{tags.join('+')}</span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="clean-state-box" style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-elevated)' }}>
            <strong style={{ fontSize: '0.82rem' }}>Live Parsed Preview</strong>
            <div className="mono" style={{ fontSize: '0.78rem', marginBlockStart: '0.35rem' }}>
              IP: {tokens[mapping.ipIndex] ?? '—'} &middot; Time:{' '}
              {mapping.timestampIndex !== null ? tokens[mapping.timestampIndex] ?? '—' : 'Optional'} &middot; Path:{' '}
              {mapping.pathIndex !== null ? tokens[mapping.pathIndex] ?? '—' : 'Optional'} &middot; Status:{' '}
              {mapping.statusIndex !== null ? tokens[mapping.statusIndex] ?? '—' : 'Optional'}
            </div>
          </div>
        </div>

        <div className="dialog-foot">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              onApply({ ...mapping, delimiter });
              onClose();
            }}
          >
            Apply Mapping &amp; Parse Logs
          </button>
        </div>
      </div>
    </dialog>
  );
}
