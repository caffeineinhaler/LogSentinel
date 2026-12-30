import { useId, useRef, useState, type ChangeEvent, type DragEvent, type KeyboardEvent } from 'react';
import { SAMPLE_DATASETS } from '../../data/samples.ts';
import type { AnalysisConfig, LogSourceInput } from '../../engine/types.ts';
import { CopyIcon, UploadIcon } from './Icons.tsx';

export type SourceTab = 'demo' | 'upload' | 'paste';

interface SourceIngestionCardProps {
  activeSampleId: string;
  sourceLabel: string;
  sources: LogSourceInput[];
  config: AnalysisConfig;
  isDragging: boolean;
  streamProgress: number | null;
  watchingFileName?: string | null;
  warnings: string[];
  onSelectSample: (id: string) => void;
  onRunBenchmark: () => void;
  onRawChange: (text: string) => void;
  onFilesSelected: (files: File[]) => void;
  onStartLiveWatch?: () => void;
  onStopLiveWatch?: () => void;
  onDragState: (dragging: boolean) => void;
  onOpenParams: () => void;
  onStatusAnnounce: (msg: string) => void;
}

const LOG_COMMANDS = [
  {
    label: 'Ubuntu / Debian SSH auth.log',
    cmd: 'sudo tail -n 500 /var/log/auth.log > auth-sample.log',
  },
  {
    label: 'Nginx HTTP Access Log',
    cmd: 'sudo tail -n 1000 /var/log/nginx/access.log > nginx-sample.log',
  },
  {
    label: 'UFW Firewall Blocks',
    cmd: 'sudo grep "UFW BLOCK" /var/log/syslog | tail -n 500 > ufw-sample.log',
  },
];

const QUICK_SAMPLE_LINES = [
  {
    label: '+ Nginx SQLi Line',
    line: '198.51.100.77 - - [30/Dec/2026:10:02:10 +0000] "GET /api/users?id=1%27%20UNION%20SELECT%201,2-- HTTP/1.1" 500 512 "-" "sqlmap/1.8.2"',
  },
  {
    label: '+ SSH Fail Line',
    line: 'Dec 30 10:03:01 prod-bastion sshd[4210]: Failed password for invalid user admin from 45.155.205.91 port 51402 ssh2',
  },
  {
    label: '+ UFW Block Line',
    line: 'Dec 30 16:01:01 cloud-edge kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.134.26.188 DST=10.0.2.15 LEN=44 PROTO=TCP SPT=49102 DPT=22 WINDOW=1024',
  },
];

const SOURCE_TABS: Array<{ id: SourceTab; label: string }> = [
  { id: 'demo', label: 'Try Demo Scenarios' },
  { id: 'upload', label: 'Upload Logs (.log / .gz)' },
  { id: 'paste', label: 'Paste Logs' },
];

export function SourceIngestionCard({
  activeSampleId,
  sourceLabel,
  sources,
  config,
  isDragging,
  streamProgress,
  watchingFileName,
  warnings,
  onSelectSample,
  onRunBenchmark,
  onRawChange,
  onFilesSelected,
  onStartLiveWatch,
  onStopLiveWatch,
  onDragState,
  onOpenParams,
  onStatusAnnounce,
}: SourceIngestionCardProps) {
  const baseId = useId();
  const fileInputId = useId();
  const rawInputId = useId();
  const streamProgressId = useId();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const [activeTab, setActiveTab] = useState<SourceTab>('demo');
  const [copiedCmdIdx, setCopiedCmdIdx] = useState<number | null>(null);

  const activeSample = SAMPLE_DATASETS.find((s) => s.id === activeSampleId);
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
      onStatusAnnounce('Copied server log extraction command.');
      setTimeout(() => setCopiedCmdIdx(null), 1600);
    } catch {
      onStatusAnnounce('Clipboard unavailable; copy the command manually.');
    }
  };

  return (
    <section
      className="panel source-panel"
      data-tour="source"
      aria-label="Log input and sample datasets"
    >
      <div className="panel-header" style={{ marginBlockEnd: 0 }}>
        <div>
          <h2>Load Server Logs or Explore a Scenario</h2>
          <p className="panel-subtitle">
            Active: <strong>{sourceLabel}</strong>
            {sources.length > 1 && ` (${sources.length} files correlated together)`} &middot;{' '}
            <span className="privacy-pill">Offline in Browser &middot; 0 Bytes Uploaded</span>
            {watchingFileName && (
              <>
                {' '}&middot;{' '}
                <span className="watch-pill">Live Watching: {watchingFileName}</span>
              </>
            )}
          </p>
        </div>

        <button type="button" className="btn btn-sm" onClick={onOpenParams}>
          Policy: SSH &ge;{config.bruteForceThreshold} / {config.bruteForceWindowSec}s &middot; Tune
        </button>
      </div>

      <div className="tablist" role="tablist" aria-label="Log source modes">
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
              className="tab-btn"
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

      {activeTab === 'demo' && (
        <div role="tabpanel" aria-labelledby={`${baseId}-src-tab-demo`} tabIndex={0} className="source-tab-body">
          <div className="sample-strip" role="group" aria-label="Sample attack datasets">
            {SAMPLE_DATASETS.map((sample) => (
              <button
                key={sample.id}
                type="button"
                className="sample-chip"
                aria-pressed={activeSampleId === sample.id}
                onClick={() => onSelectSample(sample.id)}
              >
                <span>{sample.label}</span>
                <span className="chip-tag">{sample.badge}</span>
              </button>
            ))}
            <button
              type="button"
              className="sample-chip"
              aria-pressed={activeSampleId === 'benchmark'}
              onClick={onRunBenchmark}
            >
              <span>Benchmark (5,000 lines)</span>
              <span className="chip-tag">Speed</span>
            </button>
          </div>
          {activeSample && (
            <p className="panel-subtitle" style={{ marginBlockStart: '0.2rem' }}>
              {activeSample.description}
            </p>
          )}
        </div>
      )}

      {activeTab === 'upload' && (
        <div role="tabpanel" aria-labelledby={`${baseId}-src-tab-upload`} tabIndex={0} className="source-tab-body">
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
                <div style={{ fontSize: '0.86rem', fontWeight: 600 }}>
                  Drop one or multiple logs (Nginx, SSH, UFW, Cloudflare, AWS ALB, Caddy, or <span className="mono">.log.gz</span>)
                </div>
                <div className="panel-subtitle">
                  Multi-file drops automatically cross-correlate attackers moving from web to SSH or firewall.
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
                  Stop Live Watch
                </button>
              ) : (
                onStartLiveWatch && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={onStartLiveWatch}
                    title="Tail a local log file live every 2s (Chromium File System Access API)"
                  >
                    Watch Live File
                  </button>
                )
              )}
            </div>
          </div>

          <details className="helper-details">
            <summary>New to server logs? Where to grab a real log file in 5 seconds</summary>
            <div className="helper-commands">
              {LOG_COMMANDS.map((item, idx) => (
                <div key={item.label} className="helper-cmd-row">
                  <div>
                    <div style={{ fontSize: '0.77rem', fontWeight: 600 }}>{item.label}</div>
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
                    <span>{copiedCmdIdx === idx ? 'Copied!' : 'Copy'}</span>
                  </button>
                </div>
              ))}
            </div>
          </details>
        </div>
      )}

      {activeTab === 'paste' && (
        <div role="tabpanel" aria-labelledby={`${baseId}-src-tab-paste`} tabIndex={0} className="source-tab-body">
          <div className="sample-strip" style={{ marginBlockEnd: '0.35rem' }}>
            <span style={{ fontSize: '0.76rem', color: 'var(--ink-secondary)', fontWeight: 600 }}>
              Insert example line:
            </span>
            {QUICK_SAMPLE_LINES.map((ex) => (
              <button
                key={ex.label}
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  onRawChange(combinedRawText.trim() ? `${combinedRawText.trim()}\n${ex.line}` : ex.line)
                }
              >
                {ex.label}
              </button>
            ))}
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => onRawChange('')}
            >
              Clear Text
            </button>
          </div>
          <div className="field-group">
            <label htmlFor={rawInputId}>
              Paste raw log lines (re-analyzes automatically as you type)
            </label>
            <textarea
              id={rawInputId}
              className="raw-editor-area"
              value={combinedRawText}
              onChange={(e) => onRawChange(e.target.value)}
              spellCheck={false}
              placeholder="Paste Nginx, Cloudflare JSON, AWS ALB, Caddy, Apache Error, SSH auth.log, UFW blocks, or journalctl JSON..."
            />
          </div>
        </div>
      )}

      {streamProgress !== null && (
        <div className="stream-progress-wrap">
          <label htmlFor={streamProgressId} className="panel-subtitle tabular">
            Streaming &amp; decompressing log file(s) ({streamProgress}%)…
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
