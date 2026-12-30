import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';

export interface CommandPaletteAction {
  id: string;
  group: string;
  label: string;
  hint?: string;
  keywords: string;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  actions: CommandPaletteAction[];
  onClose: () => void;
}

export function CommandPalette({ open, actions, onClose }: CommandPaletteProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const headingId = useId();
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open) {
      setQuery('');
      setSelectedIdx(0);
      if (!dialog.open) dialog.showModal();
      setTimeout(() => inputRef.current?.focus(), 10);
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter((a) =>
      `${a.group} ${a.label} ${a.keywords}`.toLowerCase().includes(q)
    );
  }, [actions, query]);

  useEffect(() => {
    setSelectedIdx(0);
  }, [query]);

  const runAction = (action: CommandPaletteAction) => {
    onClose();
    action.run();
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLDialogElement>) => {
    if (filtered.length === 0) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIdx((i) => (i + 1) % filtered.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIdx((i) => (i - 1 + filtered.length) % filtered.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const target = filtered[selectedIdx];
      if (target) runAction(target);
    }
  };

  return (
    <dialog
      ref={ref}
      className="app-dialog command-dialog"
      aria-labelledby={headingId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
      onKeyDown={handleKeyDown}
    >
      <div className="dialog-shell">
        <div className="dialog-head" style={{ padding: '0.85rem 1.1rem' }}>
          <h1 id={headingId} className="visually-hidden">
            Quick Command Palette
          </h1>
          <input
            ref={inputRef}
            type="search"
            className="filter-input command-search"
            placeholder="Type a command, view, scenario, theme, or export…"
            aria-label="Search quick commands"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            Esc
          </button>
        </div>

        <div className="dialog-body" style={{ padding: '0.55rem 0.75rem 0.85rem', gap: '0.35rem' }}>
          {filtered.length === 0 ? (
            <p className="panel-subtitle" style={{ padding: '1rem', textAlign: 'center' }}>
              No matching commands found.
            </p>
          ) : (
            <div role="listbox" aria-label="Available commands" className="command-list">
              {filtered.map((item, idx) => {
                const isSelected = idx === selectedIdx;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className="command-item"
                    onMouseEnter={() => setSelectedIdx(idx)}
                    onClick={() => runAction(item)}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', minInlineSize: 0 }}>
                      <span className="scope-tag">{item.group}</span>
                      <span style={{ fontWeight: 600 }}>{item.label}</span>
                    </div>
                    {item.hint && (
                      <span className="mono" style={{ fontSize: '0.73rem', color: 'var(--ink-muted)' }}>
                        {item.hint}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </dialog>
  );
}
