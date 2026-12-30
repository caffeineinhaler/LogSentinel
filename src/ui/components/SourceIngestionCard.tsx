import { useId, useRef, useState, type ChangeEvent, type DragEvent, type KeyboardEvent } from 'react';
import { SAMPLE_DATASETS } from '../../data/samples.ts';
import type { AnalysisConfig, LogSourceInput } from '../../engine/types.ts';
import { CopyIcon, UploadIcon } from './Icons.tsx';

export type SourceTab = 'upload' | 'paste' | 'fixtures';

interface SourceIngestionCardProps {
  activeSampleId: string;
  sourceLabel: string;
  sources: LogSourceInput[];
  config: AnalysisConfig;
  isDragging: boolean;
  streamProgress: number | null;
  watchingFileName?: string | null;
  liveConnected?: boolean;
  warnings: string[];
  onSelectSample: (id: string) => void;
  onRawChange: (text: string) => void;
  onFilesSelected: (files: File[]) => void;
  onStartLiveWatch?: () => void;
  onStopLiveWatch?: () => void;
  onOpenLiveMonitor?: () => void;
  onDragState: (dragging: boolean) => void;
  onStatusAnnounce: (msg: string) => void;
}

const LOG_COMMANDS = [
  {
    label: 'SSH Auth Log',
    cmd: 'sudo tail -n 500 /var/log/auth.log > auth-sample.log',
  },
  {
    label: 'Nginx Access Log',
    cmd: 'sudo tail -n 1000 /var/log/nginx/access.log > nginx-sample.log',
  },
  {
    label: 'UFW Firewall',
    cmd: 'sudo grep "UFW BLOCK" /var/log/syslog | tail -n 500 > ufw-sample.log',
  },
];

const SOURCE_TABS: Array<{ id: SourceTab; label: string }> = [
  { id: 'upload', label: 'Files & Live' },
  { id: 'paste', label: 'Paste Logs' },
  { id: 'fixtures', label: 'Test Fixtures' },
];

export function SourceIngestionCard({
  activeSampleId,
  sourceLabel,
  sources,
  isDragging,
  streamProgress,
  watchingFileName,
  liveConnected,
  warnings,
  onSelectSample,
  onRawChange,
  onFilesSelected,
  onStartLiveWatch,
  onStopLiveWatch,
  onOpenLiveMonitor,
  onDragState,
  onStatusAnnounce,
}: SourceIngestionCardProps) {
  const baseId = useId();
  const fileInputId = useId();
  const rawInputId = useId();
  const streamProgressId = useId();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const [activeTab, setActiveTab] = useState<SourceTab>('upload');
  const [copiedCmdIdx, setCopiedCmdIdx] = useState<number | null>(null);

  const combinedRawText = sources.map((s) => s.content).join('\n');

  const handleTabKeyDown = (idx: number, e: KeyboardEvent<HTMLButtonElement>) => {
    let nextIdx = idx;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % SOURCE_TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + SOURCE_TABS.length) % SOURCE_TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = SOURCE_TABS.length - 1;
    else return;
    e.preventDefault();
    setActiveTab(SOURCE_TABS[nextIdx].id);
    tabRefs.current[nextIdx]?.focus();
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    if (files.length > 0) onFilesSelected(files);
    e.target.value = '';
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    onDragState(false);
    const files = Array.from(e.dataTransfer.files ?? []);
    if (files.length > 0) onFilesSelected(files);
  };

  const handleCopyCmd = async (cmd: string, idx: number) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmdIdx(idx);
      onStatusAnnounce('Copied command.');
      setTimeout(() => setCopiedCmdIdx(null), 1600);
    } catch {
      onStatusAnnounce('Copy manually.');
    }
  };

  return (
    <section
      className="panel source-panel apple-source-panel"
      data-tour="source"
      aria-label="Log source selector"
    >
      <div className="panel-header" style={{ marginBlockEnd: 0 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
          <h2>Log Source</h2>
          <span className="panel-subtitle">
            {sourceLabel}
            {watchingFileName && (
              <>
                {' '}&middot;{' '}
                <span className="watch-pill">Watching {watchingFileName}</span>
              </>
            )}
          </span>
        </div>

        <div className="segmented-control" role="tablist" aria-label="Log source modes">
          {SOURCE_TABS.map((tab, idx) => {
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                id={`${baseId}-src-tab-${tab.id}`}
                type="button"
                role="tab"
                className="segmented-btn"
                aria-selected={isSelected}
                tabIndex={isSelected ? 0 : -1}
                onClick={() => setActiveTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(idx, e)}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {activeTab === 'fixtures' && (
        <div role="tabpanel" aria-labelledby={`${baseId}-src-tab-fixtures`} tabIndex={0} className="source-tab-body">
          <p className="panel-subtitle" style={{ marginBlockEnd: '0.55rem' }}>
            Offline validation corpora for reproducible testing (labeled separately from live host streams).
          </p>
          <div className="sample-strip" role="group" aria-label="Offline validation fixtures">
            {SAMPLE_DATASETS.map((sample) => (
              <button
                key={sample.id}
                type="button"
                className="sample-chip"
                aria-pressed={activeSampleId === sample.id}
                onClick={() => onSelectSample(sample.id)}
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'upload' && (
        <div role="tabpanel" aria-labelledby={`${baseId}-src-tab-upload`} tabIndex={0} className="source-tab-body">
          {onOpenLiveMonitor && (
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBlockEnd: '0.65rem' }}>
              <span className="panel-subtitle">
                {liveConnected
                  ? 'Connected to live host collector stream.'
                  : 'Drop `.log` / `.json` / `.log.gz` files here or stream real host logs via Live Monitor.'}
              </span>
              <button type="button" className="btn btn-sm" onClick={onOpenLiveMonitor}>
                {liveConnected ? 'Open Live Monitor ›' : 'Connect Live Stream ›'}
              </button>
            </div>
          )}
          <div
            className={`dropzone${isDragging ? ' is-dragging' : ''}`}
            onDragOver={(e) => {
              e.preventDefault();
              onDragState(true);
            }}
            onDragLeave={() => onDragState(false)}
            onDrop={handleDrop}
          >
            <div className="dropzone-info">
              <UploadIcon />
              <div style={{ minInlineSize: 0 }}>
                <div style={{ fontSize: '0.88rem', fontWeight: 600 }}>
                  Drop <span className="mono">.log</span> or <span className="mono">.log.gz</span> files here
                </div>
                <div className="panel-subtitle">
                  Analyzed locally in your browser &middot; zero uploads
                </div>
              </div>
            </div>

            <div className="dropzone-actions">
              <input
                ref={fileInputRef}
                id={fileInputId}
                type="file"
                multiple
                accept=".log,.txt,.jsonl,.json,.gz,text/plain,application/gzip"
                className="visually-hidden"
                onChange={handleFileChange}
              />
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => fileInputRef.current?.click()}
              >
                Choose File(s)
              </button>
              {watchingFileName ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={onStopLiveWatch}
                >
                  Stop Watch
                </button>
              ) : (
                onStartLiveWatch && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={onStartLiveWatch}
                  >
                    Watch Live File
                  </button>
                )
              )}
            </div>
          </div>

          <details className="helper-details">
            <summary>How to export logs from your server</summary>
            <div className="helper-commands">
              {LOG_COMMANDS.map((item, idx) => (
                <div key={item.label} className="helper-cmd-row">
                  <div>
                    <div style={{ fontSize: '0.78rem', fontWeight: 600 }}>{item.label}</div>
                    <code className="mono" style={{ fontSize: '0.73rem', color: 'var(--ink-secondary)' }}>
                      {item.cmd}
                    </code>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void handleCopyCmd(item.cmd, idx)}
                  >
                    <CopyIcon />
                    <span>{copiedCmdIdx === idx ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              ))}
            </div>
          </details>
        </div>
      )}

      {activeTab === 'paste' && (
        <div role="tabpanel" aria-labelledby={`${baseId}-src-tab-paste`} tabIndex={0} className="source-tab-body">
          <div className="field-group">
            <label htmlFor={rawInputId}>Paste raw server log lines</label>
            <textarea
              id={rawInputId}
              className="raw-editor-area"
              value={combinedRawText}
              onChange={(e) => onRawChange(e.target.value)}
              spellCheck={false}
              placeholder="Paste Nginx, Cloudflare JSON, OpenSSH, or UFW log lines..."
            />
          </div>
        </div>
      )}

      {streamProgress !== null && (
        <div className="stream-progress-wrap">
          <label htmlFor={streamProgressId} className="panel-subtitle tabular">
            Reading files ({streamProgress}%)…
          </label>
          <progress
            id={streamProgressId}
            className="stream-progress"
            max={100}
            value={streamProgress}
          />
        </div>
      )}

      {warnings.length > 0 && (
        <div role="alert" className="warning-banner">
          {warnings.map((w, i) => (
            <div key={i}>{w}</div>
          ))}
        </div>
      )}
    </section>
  );
}
