import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
} from 'react';
import { generateStressLog, SAMPLE_DATASETS } from '../data/samples.ts';
import { analyzeLogs } from '../engine/analyzer.ts';
import { DEFAULT_CONFIG, normalizeConfig } from '../engine/config.ts';
import type { AnalysisConfig, AnalysisReport } from '../engine/types.ts';
import { LogAnalyzerClient } from '../worker/client.ts';
import { FindingsTable } from './components/FindingsTable.tsx';
import { HeaderBar } from './components/HeaderBar.tsx';
import { UploadIcon } from './components/Icons.tsx';
import { IpLeaderboard } from './components/IpLeaderboard.tsx';
import { MitigationPanel } from './components/MitigationPanel.tsx';
import { ParametersDialog } from './components/ParametersDialog.tsx';
import { SummaryMetrics } from './components/SummaryMetrics.tsx';
import { TimelineChart } from './components/TimelineChart.tsx';

const CONFIG_STORAGE_KEY = 'logsentinel-config-v1';

function loadInitialConfig(): AnalysisConfig {
  try {
    const params = new URLSearchParams(window.location.search);
    const encoded = params.get('cfg');
    if (encoded) {
      const json = decodeURIComponent(escape(atob(encoded)));
      const parsed = JSON.parse(json) as Partial<AnalysisConfig>;
      return normalizeConfig(parsed);
    }
  } catch {
    // Ignore malformed query param
  }
  try {
    const stored = localStorage.getItem(CONFIG_STORAGE_KEY);
    if (stored) {
      return normalizeConfig(JSON.parse(stored) as Partial<AnalysisConfig>);
    }
  } catch {
    // Ignore storage errors
  }
  return DEFAULT_CONFIG;
}

function countCustomModifications(cfg: AnalysisConfig): number {
  let count = 0;
  if (cfg.format !== DEFAULT_CONFIG.format) count++;
  if (cfg.bruteForceThreshold !== DEFAULT_CONFIG.bruteForceThreshold) count++;
  if (cfg.bruteForceWindowSec !== DEFAULT_CONFIG.bruteForceWindowSec) count++;
  if (cfg.credentialStuffingUniqueUsers !== DEFAULT_CONFIG.credentialStuffingUniqueUsers) count++;
  if (cfg.burstThreshold !== DEFAULT_CONFIG.burstThreshold) count++;
  if (cfg.burstWindowSec !== DEFAULT_CONFIG.burstWindowSec) count++;
  if (cfg.scanner404Threshold !== DEFAULT_CONFIG.scanner404Threshold) count++;
  if (cfg.autoBanScore !== DEFAULT_CONFIG.autoBanScore) count++;
  if (cfg.bantimeSec !== DEFAULT_CONFIG.bantimeSec) count++;
  if (cfg.allowlistIps.join(',') !== DEFAULT_CONFIG.allowlistIps.join(',')) count++;
  if (cfg.customRules.length > 0) count += cfg.customRules.length;
  for (const key of Object.keys(DEFAULT_CONFIG.enabledRules) as Array<
    keyof typeof DEFAULT_CONFIG.enabledRules
  >) {
    if (cfg.enabledRules[key] !== DEFAULT_CONFIG.enabledRules[key]) count++;
  }
  return count;
}

export function App() {
  const fileInputId = useId();
  const rawInputId = useId();

  const [config, setConfig] = useState<AnalysisConfig>(() => loadInitialConfig());
  const [activeSampleId, setActiveSampleId] = useState<string>(SAMPLE_DATASETS[0].id);
  const [sourceLabel, setSourceLabel] = useState<string>(SAMPLE_DATASETS[0].label);
  const [rawLogs, setRawLogs] = useState<string>(SAMPLE_DATASETS[0].logs);
  const [report, setReport] = useState<AnalysisReport>(() =>
    analyzeLogs(SAMPLE_DATASETS[0].logs, loadInitialConfig())
  );
  const [analyzing, setAnalyzing] = useState(false);
  const [showRawEditor, setShowRawEditor] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [paramsOpen, setParamsOpen] = useState(false);
  const [ipFilter, setIpFilter] = useState('');
  const [statusMessage, setStatusMessage] = useState('');

  const clientRef = useRef<LogAnalyzerClient | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const client = new LogAnalyzerClient();
    clientRef.current = client;
    return () => {
      client.dispose();
      clientRef.current = null;
    };
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(CONFIG_STORAGE_KEY, JSON.stringify(config));
    } catch {
      // Non-fatal if storage disabled
    }
  }, [config]);

  useEffect(() => {
    let active = true;
    const client = clientRef.current;
    if (!client) return;

    setAnalyzing(true);
    client
      .analyze(rawLogs, config)
      .then(({ report: nextReport, stale }) => {
        if (!active || stale) return;
        setReport(nextReport);
        setAnalyzing(false);
      })
      .catch(() => {
        if (!active) return;
        setReport(analyzeLogs(rawLogs, config));
        setAnalyzing(false);
      });

    return () => {
      active = false;
    };
  }, [rawLogs, config]);

  const customParamCount = useMemo(() => countCustomModifications(config), [config]);

  const handleSelectSample = (sampleId: string) => {
    const found = SAMPLE_DATASETS.find((s) => s.id === sampleId);
    if (!found) return;
    setActiveSampleId(found.id);
    setSourceLabel(found.label);
    setIpFilter('');
    setRawLogs(found.logs);
    setStatusMessage(`Loaded ${found.label} dataset.`);
  };

  const handleRunStressBenchmark = () => {
    const generated = generateStressLog(5000);
    setActiveSampleId('benchmark');
    setSourceLabel('5,000-Line Stress Benchmark');
    setIpFilter('');
    setRawLogs(generated);
    setStatusMessage('Running 5,000-line stress benchmark in Web Worker.');
  };

  const ingestFile = useCallback(async (file: File) => {
    if (file.size > 15 * 1024 * 1024) {
      setStatusMessage('File exceeds 15 MB limit; reading first 10 MB.');
    }
    const slice = file.slice(0, 10 * 1024 * 1024);
    const text = await slice.text();
    setActiveSampleId('custom-file');
    setSourceLabel(file.name);
    setIpFilter('');
    setRawLogs(text);
    setStatusMessage(`Loaded ${file.name} for analysis.`);
  }, []);

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void ingestFile(file);
    e.target.value = '';
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void ingestFile(file);
  };

  const handleToggleAllowlist = (ip: string) => {
    setConfig((prev) => {
      const exists = prev.allowlistIps.includes(ip);
      const nextList = exists
        ? prev.allowlistIps.filter((entry) => entry !== ip)
        : [...prev.allowlistIps, ip];
      setStatusMessage(
        exists ? `Removed ${ip} from allowlist.` : `Added ${ip} to trusted allowlist.`
      );
      return normalizeConfig({ ...prev, allowlistIps: nextList });
    });
  };

  const handleDownloadReport = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'logsentinel-report.json';
    a.click();
    URL.revokeObjectURL(url);
    setStatusMessage('Downloaded JSON analysis report.');
  };

  const handleCopyShareLink = async (cfg: AnalysisConfig) => {
    try {
      const json = JSON.stringify(cfg);
      const encoded = btoa(unescape(encodeURIComponent(json)));
      const url = new URL(window.location.href);
      url.searchParams.set('cfg', encoded);
      await navigator.clipboard.writeText(url.toString());
      setStatusMessage('Copied shareable parameter link to clipboard.');
    } catch {
      setStatusMessage('Unable to copy link; export JSON config instead.');
    }
  };

  return (
    <>
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      {/* Centralized polite status live region */}
      <div role="status" aria-live="polite" className="visually-hidden">
        {statusMessage}
      </div>

      <HeaderBar
        customParamCount={customParamCount}
        onOpenParams={() => setParamsOpen(true)}
        onDownloadReport={handleDownloadReport}
      />

      <main id="main-content" className="app-main" tabIndex={-1}>
        {/* Log Ingestion & Sample Selector */}
        <section className="panel source-panel" aria-label="Log input and sample datasets">
          <div className="panel-header" style={{ marginBlockEnd: 0 }}>
            <div>
              <h2>Log Stream Source</h2>
              <p className="panel-subtitle">
                100% client-side analysis &mdash; logs never leave your browser. Active:{' '}
                <strong>{sourceLabel}</strong>
              </p>
            </div>

            <div className="header-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={handleRunStressBenchmark}
              >
                Benchmark (5,000 lines)
              </button>
              <button
                type="button"
                className="btn btn-sm"
                aria-expanded={showRawEditor}
                onClick={() => setShowRawEditor((v) => !v)}
              >
                {showRawEditor ? 'Hide Raw Editor' : 'Paste / Edit Logs'}
              </button>
            </div>
          </div>

          <div className="sample-strip" role="group" aria-label="Sample attack datasets">
            {SAMPLE_DATASETS.map((sample) => (
              <button
                key={sample.id}
                type="button"
                className="sample-chip"
                aria-pressed={activeSampleId === sample.id}
                onClick={() => handleSelectSample(sample.id)}
                title={sample.description}
              >
                <span>{sample.label}</span>
                <span className="chip-tag">{sample.badge}</span>
              </button>
            ))}
          </div>

          <div
            className={`dropzone${isDragging ? ' is-dragging' : ''}`}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
          >
            <div className="dropzone-info">
              <UploadIcon />
              <div style={{ minInlineSize: 0 }}>
                <div style={{ fontSize: '0.85rem', fontWeight: 600 }}>
                  Drop Nginx, Apache, SSH <span className="mono">auth.log</span>, or JSONL files here
                </div>
                <div className="panel-subtitle mono" style={{ fontSize: '0.75rem' }}>
                  Active Policy: SSH &ge;{config.bruteForceThreshold} in {config.bruteForceWindowSec}s
                  &middot; Burst &ge;{config.burstThreshold}/{config.burstWindowSec}s &middot;
                  Auto-Ban &ge;{config.autoBanScore}
                </div>
              </div>
            </div>

            <div className="dropzone-actions">
              <input
                ref={fileInputRef}
                id={fileInputId}
                type="file"
                accept=".log,.txt,.jsonl,.json,text/plain"
                className="visually-hidden"
                onChange={handleFileChange}
              />
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => fileInputRef.current?.click()}
              >
                Upload Log File
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setParamsOpen(true)}
              >
                Tune Parameters
              </button>
            </div>
          </div>

          {showRawEditor && (
            <div className="field-group">
              <label htmlFor={rawInputId}>
                Paste or edit raw log lines (re-analyzes automatically in Web Worker)
              </label>
              <textarea
                id={rawInputId}
                className="raw-editor-area"
                value={rawLogs}
                onChange={(e) => {
                  setActiveSampleId('custom-paste');
                  setSourceLabel('Custom Pasted Log');
                  setRawLogs(e.target.value);
                }}
                spellCheck={false}
              />
            </div>
          )}

          {report.warnings.length > 0 && (
            <div role="alert" className="warning-banner">
              {report.warnings.map((w, i) => (
                <div key={i}>{w}</div>
              ))}
            </div>
          )}
        </section>

        {/* Summary KPI Cards */}
        <SummaryMetrics summary={report.summary} analyzing={analyzing} />

        {/* Analytics Timeline + IP Risk Leaderboard */}
        <div className="analytics-grid">
          <TimelineChart timeline={report.timeline} />
          <IpLeaderboard
            ipSummaries={report.ipSummaries}
            autoBanScore={config.autoBanScore}
            selectedIp={ipFilter}
            onSelectIp={setIpFilter}
            onToggleAllowlist={handleToggleAllowlist}
          />
        </div>

        {/* Sortable & Filterable Threat Findings Table */}
        <FindingsTable
          findings={report.findings}
          truncatedFindings={report.summary.truncatedFindings}
          ipFilter={ipFilter}
          onIpFilterChange={setIpFilter}
          onToggleAllowlist={handleToggleAllowlist}
          onStatusAnnounce={setStatusMessage}
        />

        {/* Mitigation Rules Generator */}
        <MitigationPanel
          ipSummaries={report.ipSummaries}
          bantimeSec={config.bantimeSec}
          onStatusAnnounce={setStatusMessage}
        />
      </main>

      <footer className="app-footer">
        <span>
          <strong>LogSentinel</strong> &mdash; Client-side Web Worker + Node CLI Mini-SIEM. Zero telemetry, zero external uploads.
        </span>
        <span className="mono">
          Supports Nginx/Apache &middot; OpenSSH auth.log &middot; JSONL
        </span>
      </footer>

      <ParametersDialog
        open={paramsOpen}
        config={config}
        onClose={() => setParamsOpen(false)}
        onApply={(next) => {
          setConfig(next);
          setStatusMessage('Applied updated detection parameters.');
        }}
        onCopyShareLink={(cfg) => void handleCopyShareLink(cfg)}
      />
    </>
  );
}
