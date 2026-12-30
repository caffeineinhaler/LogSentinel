import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { SAMPLE_DATASETS, generateStressLog } from '../data/samples.ts';
import { analyzeLogs } from '../engine/analyzer.ts';
import { DEFAULT_CONFIG, normalizeConfig } from '../engine/config.ts';
import { generateMarkdownReport } from '../engine/reportExport.ts';
import type { AnalysisConfig, AnalysisReport, Severity, TimelineBucket } from '../engine/types.ts';
import { LogAnalyzerClient, readFileWithProgress } from '../worker/client.ts';
import { FindingsTable } from './components/FindingsTable.tsx';
import { HeaderBar, type ViewMode } from './components/HeaderBar.tsx';
import { IncidentNarrative, type AnalysisSnapshot } from './components/IncidentNarrative.tsx';
import { IpLeaderboard } from './components/IpLeaderboard.tsx';
import { MitigationPanel } from './components/MitigationPanel.tsx';
import { ParametersDialog } from './components/ParametersDialog.tsx';
import { SourceIngestionCard } from './components/SourceIngestionCard.tsx';
import { SummaryMetrics } from './components/SummaryMetrics.tsx';
import { TimelineChart } from './components/TimelineChart.tsx';
import { TourOverlay } from './components/TourOverlay.tsx';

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
  const [config, setConfig] = useState<AnalysisConfig>(() => loadInitialConfig());
  const [viewMode, setViewMode] = useState<ViewMode>('guided');
  const [activeSampleId, setActiveSampleId] = useState<string>(SAMPLE_DATASETS[0].id);
  const [sourceLabel, setSourceLabel] = useState<string>(SAMPLE_DATASETS[0].label);
  const [rawLogs, setRawLogs] = useState<string>(SAMPLE_DATASETS[0].logs);
  const [report, setReport] = useState<AnalysisReport>(() =>
    analyzeLogs(SAMPLE_DATASETS[0].logs, loadInitialConfig())
  );
  const [analyzing, setAnalyzing] = useState(false);
  const [streamProgress, setStreamProgress] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [paramsOpen, setParamsOpen] = useState(false);
  const [tourStep, setTourStep] = useState<number | null>(null);
  const [ipFilter, setIpFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [selectedBucket, setSelectedBucket] = useState<TimelineBucket | null>(null);
  const [snapshot, setSnapshot] = useState<AnalysisSnapshot | null>(null);
  const [statusMessage, setStatusMessage] = useState('');

  const clientRef = useRef<LogAnalyzerClient | null>(null);
  const readAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const client = new LogAnalyzerClient();
    clientRef.current = client;
    return () => {
      readAbortRef.current?.abort();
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
    readAbortRef.current?.abort();
    setStreamProgress(null);
    const found = SAMPLE_DATASETS.find((s) => s.id === sampleId);
    if (!found) return;
    setActiveSampleId(found.id);
    setSourceLabel(found.label);
    setIpFilter('');
    setSeverityFilter('all');
    setSelectedBucket(null);
    setRawLogs(found.logs);
    setStatusMessage(`Loaded ${found.label} dataset.`);
  };

  const handleRunStressBenchmark = () => {
    readAbortRef.current?.abort();
    setStreamProgress(null);
    const generated = generateStressLog(5000);
    setActiveSampleId('benchmark');
    setSourceLabel('5,000-Line Stress Benchmark');
    setIpFilter('');
    setSeverityFilter('all');
    setSelectedBucket(null);
    setRawLogs(generated);
    setStatusMessage('Running 5,000-line stress benchmark in Web Worker.');
  };

  const ingestFile = useCallback(
    async (file: File) => {
      readAbortRef.current?.abort();
      const controller = new AbortController();
      readAbortRef.current = controller;
      setStreamProgress(0);

      try {
        const { text, truncated } = await readFileWithProgress(
          file,
          config.maxInputBytes,
          (pct) => setStreamProgress(pct),
          controller.signal
        );
        if (controller.signal.aborted) return;
        setActiveSampleId('custom-file');
        setSourceLabel(file.name);
        setIpFilter('');
        setSeverityFilter('all');
        setSelectedBucket(null);
        setRawLogs(text);
        setStatusMessage(
          truncated
            ? `Loaded first ${(config.maxInputBytes / (1024 * 1024)).toFixed(0)} MB of ${file.name}.`
            : `Loaded ${file.name} for analysis.`
        );
      } catch (err) {
        if ((err as Error)?.name !== 'AbortError') {
          setStatusMessage(`Failed to read ${file.name}.`);
        }
      } finally {
        if (readAbortRef.current === controller) {
          setStreamProgress(null);
        }
      }
    },
    [config.maxInputBytes]
  );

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

  const handleDownloadMarkdown = () => {
    const md = generateMarkdownReport(report, sourceLabel);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'logsentinel-incident-brief.md';
    a.click();
    URL.revokeObjectURL(url);
    setStatusMessage('Downloaded Executive Markdown incident brief.');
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

      <div role="status" aria-live="polite" className="visually-hidden">
        {statusMessage}
      </div>

      <HeaderBar
        viewMode={viewMode}
        onViewModeChange={setViewMode}
        customParamCount={customParamCount}
        onOpenParams={() => setParamsOpen(true)}
        onStartTour={() => setTourStep(0)}
        onDownloadMarkdown={handleDownloadMarkdown}
        onDownloadReport={handleDownloadReport}
        onPrintPdf={() => window.print()}
      />

      <main id="main-content" className="app-main" tabIndex={-1}>
        <SourceIngestionCard
          activeSampleId={activeSampleId}
          sourceLabel={sourceLabel}
          rawLogs={rawLogs}
          config={config}
          isDragging={isDragging}
          streamProgress={streamProgress}
          warnings={report.warnings}
          onSelectSample={handleSelectSample}
          onRunBenchmark={handleRunStressBenchmark}
          onRawChange={(text) => {
            setActiveSampleId('custom-paste');
            setSourceLabel('Custom Pasted Log');
            setSelectedBucket(null);
            setRawLogs(text);
          }}
          onFileSelected={(file) => void ingestFile(file)}
          onDragState={setIsDragging}
          onOpenParams={() => setParamsOpen(true)}
          onStatusAnnounce={setStatusMessage}
        />

        <SummaryMetrics
          summary={report.summary}
          analyzing={analyzing}
          activeSeverity={severityFilter}
          onSelectSeverity={(sev) => {
            setSeverityFilter(sev);
            setStatusMessage(
              sev === 'all' ? 'Showing all threat severities.' : `Filtered findings to ${sev} severity.`
            );
          }}
        />

        <IncidentNarrative
          narrative={report.narrative}
          currentSummary={report.summary}
          sourceKey={`${activeSampleId}-${sourceLabel}`}
          snapshot={snapshot}
          onSaveSnapshot={() => {
            setSnapshot({
              label: sourceLabel,
              summary: report.summary,
              savedAt: new Date().toLocaleTimeString(),
            });
            setStatusMessage('Saved baseline snapshot for comparison.');
          }}
          onClearSnapshot={() => {
            setSnapshot(null);
            setStatusMessage('Cleared baseline snapshot.');
          }}
        />

        <div className="analytics-grid">
          <TimelineChart
            timeline={report.timeline}
            selectedBucket={selectedBucket}
            onSelectBucket={(b) => {
              setSelectedBucket(b);
              setStatusMessage(
                b
                  ? `Filtered findings to time window ${b.label} UTC.`
                  : 'Cleared time window filter.'
              );
            }}
          />
          <IpLeaderboard
            ipSummaries={report.ipSummaries}
            autoBanScore={config.autoBanScore}
            selectedIp={ipFilter}
            onSelectIp={setIpFilter}
            onToggleAllowlist={handleToggleAllowlist}
          />
        </div>

        <FindingsTable
          findings={report.findings}
          truncatedFindings={report.summary.truncatedFindings}
          viewMode={viewMode}
          activeBucket={selectedBucket}
          onClearBucket={() => setSelectedBucket(null)}
          malformedLines={report.summary.malformedLines}
          unparsedSamples={report.unparsedSamples}
          ipFilter={ipFilter}
          onIpFilterChange={setIpFilter}
          severityFilter={severityFilter}
          onSeverityFilterChange={setSeverityFilter}
          onToggleAllowlist={handleToggleAllowlist}
          onStatusAnnounce={setStatusMessage}
        />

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
          Supports Nginx/Apache &middot; OpenSSH auth.log &middot; UFW Firewall &middot; JSONL
        </span>
      </footer>

      <ParametersDialog
        open={paramsOpen}
        config={config}
        rawLogs={rawLogs}
        currentThreats={report.summary.totalThreats}
        currentBans={report.summary.recommendedBans}
        onClose={() => setParamsOpen(false)}
        onApply={(next) => {
          setConfig(next);
          setStatusMessage('Applied updated detection parameters.');
        }}
        onCopyShareLink={(cfg) => void handleCopyShareLink(cfg)}
      />

      <TourOverlay stepIndex={tourStep} onStepChange={setTourStep} />
    </>
  );
}
