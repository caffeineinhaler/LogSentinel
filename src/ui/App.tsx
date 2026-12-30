import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { SAMPLE_DATASETS, generateStressLog } from '../data/samples.ts';
import { analyzeLogSources } from '../engine/analyzer.ts';
import { DEFAULT_CONFIG, normalizeConfig } from '../engine/config.ts';
import {
  generateMarkdownReport,
  generateSarifReport,
  redactLogText,
} from '../engine/reportExport.ts';
import type {
  AnalysisConfig,
  AnalysisReport,
  CustomFormatMapping,
  IpSummary,
  LogSourceInput,
  Severity,
  TimelineBucket,
  Verdict,
} from '../engine/types.ts';
import {
  clearHistoryEntries,
  createHistoryEntry,
  deleteHistoryEntry,
  listHistoryEntries,
  saveHistoryEntry,
  type HistoryEntry,
} from '../storage/historyDb.ts';
import {
  LogAnalyzerClient,
  readMultipleFilesWithProgress,
} from '../worker/client.ts';
import { ExportHistoryPanel } from './components/ExportHistoryPanel.tsx';
import {
  CommandPalette,
  type CommandPaletteAction,
} from './components/CommandPalette.tsx';
import { FindingsTable } from './components/FindingsTable.tsx';
import { FormatMapperDialog } from './components/FormatMapperDialog.tsx';
import {
  HeaderBar,
  type ViewMode,
  type WorkspaceTab,
} from './components/HeaderBar.tsx';
import {
  IncidentNarrative,
  type AnalysisSnapshot,
} from './components/IncidentNarrative.tsx';
import { IpDossierDialog } from './components/IpDossierDialog.tsx';
import { IpLeaderboard } from './components/IpLeaderboard.tsx';
import { MitigationPanel } from './components/MitigationPanel.tsx';
import { ParametersDialog } from './components/ParametersDialog.tsx';
import { SourceIngestionCard } from './components/SourceIngestionCard.tsx';
import { SummaryMetrics } from './components/SummaryMetrics.tsx';
import { TimelineChart } from './components/TimelineChart.tsx';
import { OPEN_SOURCE_PALETTES, setGlobalAppearance } from './components/ThemeToggle.tsx';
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
  if (cfg.idorThreshold !== DEFAULT_CONFIG.idorThreshold) count++;
  if (cfg.autoBanScore !== DEFAULT_CONFIG.autoBanScore) count++;
  if (cfg.bantimeSec !== DEFAULT_CONFIG.bantimeSec) count++;
  if (cfg.allowlistIps.join(',') !== DEFAULT_CONFIG.allowlistIps.join(',')) count++;
  if (cfg.suppressedPaths.length > 0) count += cfg.suppressedPaths.length;
  if (cfg.suppressedRuleIds.length > 0) count += cfg.suppressedRuleIds.length;
  if (cfg.customMapping) count++;
  if (cfg.customRules.length > 0) count += cfg.customRules.length;
  for (const key of Object.keys(DEFAULT_CONFIG.enabledRules) as Array<
    keyof typeof DEFAULT_CONFIG.enabledRules
  >) {
    if (cfg.enabledRules[key] !== DEFAULT_CONFIG.enabledRules[key]) count++;
  }
  return count;
}

const VERDICT_HEADLINE: Record<Verdict, string> = {
  clean: 'Everything looks quiet — zero active threats detected.',
  suspicious: 'Automated probing spotted — low immediate impact.',
  under_attack: 'Active attack probes detected — review and contain offending IPs.',
  compromise_suspected: 'Account compromise suspected — block attacking IPs and rotate keys.',
};

function triggerDownload(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function App() {
  const [config, setConfig] = useState<AnalysisConfig>(() => loadInitialConfig());
  const [workspaceTab, setWorkspaceTab] = useState<WorkspaceTab>('overview');
  const [viewMode, setViewMode] = useState<ViewMode>('guided');
  const [activeSampleId, setActiveSampleId] = useState<string>(SAMPLE_DATASETS[0].id);
  const [sourceLabel, setSourceLabel] = useState<string>(SAMPLE_DATASETS[0].label);
  const [sources, setSources] = useState<LogSourceInput[]>(SAMPLE_DATASETS[0].sources);
  const [report, setReport] = useState<AnalysisReport>(() =>
    analyzeLogSources(SAMPLE_DATASETS[0].sources, loadInitialConfig())
  );
  const [analyzing, setAnalyzing] = useState(false);
  const [streamProgress, setStreamProgress] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [paramsOpen, setParamsOpen] = useState(false);
  const [mapperOpen, setMapperOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [tourStep, setTourStep] = useState<number | null>(null);
  const [dossierIp, setDossierIp] = useState<IpSummary | null>(null);
  const [watchingFileName, setWatchingFileName] = useState<string | null>(null);

  const [urgentOnly, setUrgentOnly] = useState(false);
  const [ipFilter, setIpFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [selectedBucket, setSelectedBucket] = useState<TimelineBucket | null>(null);
  const [snapshot, setSnapshot] = useState<AnalysisSnapshot | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [statusMessage, setStatusMessage] = useState('');

  const clientRef = useRef<LogAnalyzerClient | null>(null);
  const readAbortRef = useRef<AbortController | null>(null);
  const watchTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const stopLiveWatch = useCallback(() => {
    if (watchTimerRef.current !== null) {
      clearInterval(watchTimerRef.current);
      watchTimerRef.current = null;
    }
    setWatchingFileName(null);
  }, []);

  useEffect(() => {
    const client = new LogAnalyzerClient();
    clientRef.current = client;
    void listHistoryEntries()
      .then((entries) => setHistory(entries))
      .catch(() => {
        // Non-fatal if IndexedDB unavailable
      });

    const handleGlobalKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', handleGlobalKey);

    return () => {
      window.removeEventListener('keydown', handleGlobalKey);
      stopLiveWatch();
      readAbortRef.current?.abort();
      client.dispose();
      clientRef.current = null;
    };
  }, [stopLiveWatch]);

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
      .analyzeSources(sources, config)
      .then(({ report: nextReport, stale }) => {
        if (!active || stale) return;
        setReport(nextReport);
        setAnalyzing(false);
      })
      .catch(() => {
        if (!active) return;
        setReport(analyzeLogSources(sources, config));
        setAnalyzing(false);
      });

    return () => {
      active = false;
    };
  }, [sources, config]);

  const customParamCount = useMemo(() => countCustomModifications(config), [config]);

  const clearInvestigationFilters = () => {
    setUrgentOnly(false);
    setIpFilter('');
    setSeverityFilter('all');
    setSelectedBucket(null);
  };

  const handleSelectSample = (sampleId: string) => {
    stopLiveWatch();
    readAbortRef.current?.abort();
    setStreamProgress(null);
    const found = SAMPLE_DATASETS.find((s) => s.id === sampleId);
    if (!found) return;
    setActiveSampleId(found.id);
    setSourceLabel(found.label);
    clearInvestigationFilters();
    setSources(found.sources);
    setStatusMessage(`Loaded ${found.label} dataset.`);
  };

  const handleRunStressBenchmark = () => {
    stopLiveWatch();
    readAbortRef.current?.abort();
    setStreamProgress(null);
    const generated = generateStressLog(5000);
    setActiveSampleId('benchmark');
    setSourceLabel('5,000-Line Stress Benchmark');
    clearInvestigationFilters();
    setSources([{ name: 'benchmark-5k.log', content: generated }]);
    setStatusMessage('Running 5,000-line stress benchmark in Web Worker.');
  };

  const startLiveWatch = useCallback(async () => {
    type FileHandleLike = {
      name: string;
      getFile: () => Promise<File>;
    };
    const picker = (
      window as unknown as {
        showOpenFilePicker?: (opts?: { multiple?: boolean }) => Promise<FileHandleLike[]>;
      }
    ).showOpenFilePicker;

    if (typeof picker !== 'function') {
      setStatusMessage(
        'Live Watch requires Chromium File System Access API (Chrome/Edge). Use Choose File(s) or CLI --watch.'
      );
      return;
    }

    try {
      const [handle] = await picker({ multiple: false });
      if (!handle) return;
      stopLiveWatch();

      let lastSize = -1;
      let lastMod = -1;

      const pollFile = async () => {
        try {
          const file = await handle.getFile();
          if (file.size === lastSize && file.lastModified === lastMod) return;
          lastSize = file.size;
          lastMod = file.lastModified;
          const { sources: updatedSources } = await readMultipleFilesWithProgress(
            [file],
            config.maxInputBytes,
            () => {}
          );
          setActiveSampleId('live-watch');
          setSourceLabel(`Live Watch: ${file.name}`);
          setSources(updatedSources);
        } catch {
          // Ignore transient read error during log rotation
        }
      };

      await pollFile();
      setWatchingFileName(handle.name);
      setStatusMessage(`Live watching ${handle.name} every 2s.`);
      watchTimerRef.current = setInterval(() => void pollFile(), 2000);
    } catch {
      // User cancelled picker
    }
  }, [config.maxInputBytes, stopLiveWatch]);

  const ingestFiles = useCallback(
    async (files: File[]) => {
      if (files.length === 0) return;
      readAbortRef.current?.abort();
      const controller = new AbortController();
      readAbortRef.current = controller;
      setStreamProgress(0);

      try {
        const { sources: nextSources, truncated } = await readMultipleFilesWithProgress(
          files,
          config.maxInputBytes,
          (pct) => setStreamProgress(pct),
          controller.signal
        );
        if (controller.signal.aborted) return;
        setActiveSampleId('custom-file');
        const label =
          files.length === 1 ? files[0].name : `${files.length} files (${files[0].name}…)`;
        setSourceLabel(label);
        clearInvestigationFilters();
        setSources(nextSources);
        setStatusMessage(
          truncated
            ? `Loaded first ${(config.maxInputBytes / (1024 * 1024)).toFixed(0)} MB across ${files.length} file(s).`
            : `Loaded ${label} for analysis.`
        );
      } catch (err) {
        if ((err as Error)?.name !== 'AbortError') {
          const msg = err instanceof Error ? err.message : 'Failed to read selected file(s).';
          setStatusMessage(msg);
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

  const handleSuppressPath = (rawPath: string) => {
    const cleanPrefix = rawPath.split('?')[0].trim() || rawPath.trim();
    if (!cleanPrefix) return;
    setConfig((prev) => {
      if (prev.suppressedPaths.includes(cleanPrefix)) return prev;
      setStatusMessage(`Muted false-positive path prefix ${cleanPrefix}.`);
      return normalizeConfig({
        ...prev,
        suppressedPaths: [...prev.suppressedPaths, cleanPrefix],
      });
    });
  };

  const handleSuppressRule = (ruleId: string) => {
    setConfig((prev) => {
      if (prev.suppressedRuleIds.includes(ruleId)) return prev;
      setStatusMessage(`Muted rule ${ruleId} across this workspace.`);
      return normalizeConfig({
        ...prev,
        suppressedRuleIds: [...prev.suppressedRuleIds, ruleId],
      });
    });
  };

  const handleApplyCustomMapping = (mapping: CustomFormatMapping) => {
    setConfig((prev) =>
      normalizeConfig({
        ...prev,
        format: 'custom_mapper',
        customMapping: mapping,
      })
    );
    setMapperOpen(false);
    setStatusMessage('Applied custom column mapping and switched parser to custom_mapper.');
  };

  const handleInspectIpDossier = (ip: string) => {
    const match = report.ipSummaries.find((item) => item.ip === ip) ?? null;
    setDossierIp(match);
  };

  const handleDownloadReport = () => {
    triggerDownload(
      JSON.stringify(report, null, 2),
      'logsentinel-report.json',
      'application/json;charset=utf-8'
    );
    setStatusMessage('Downloaded JSON analysis report.');
  };

  const handleDownloadMarkdown = () => {
    triggerDownload(
      generateMarkdownReport(report, sourceLabel),
      'logsentinel-incident-brief.md',
      'text/markdown;charset=utf-8'
    );
    setStatusMessage('Downloaded Executive Markdown incident brief.');
  };

  const handleDownloadSarif = () => {
    triggerDownload(
      generateSarifReport(report),
      'logsentinel-report.sarif.json',
      'application/sarif+json;charset=utf-8'
    );
    setStatusMessage('Downloaded SARIF v2.1 security report.');
  };

  const handleDownloadRedacted = () => {
    const combined = sources
      .map((s) => (sources.length > 1 ? `=== ${s.name} ===\n${s.content}` : s.content))
      .join('\n\n');
    const redacted = redactLogText(combined);
    triggerDownload(
      redacted,
      'logsentinel-redacted.log',
      'text/plain;charset=utf-8'
    );
    setStatusMessage('Downloaded privacy-redacted log copy.');
  };

  const handleSaveHistory = async () => {
    const entry = createHistoryEntry(report, sourceLabel);
    const updated = await saveHistoryEntry(entry);
    setHistory(updated);
    setStatusMessage(`Saved analysis snapshot for ${sourceLabel} to history.`);
  };

  const handleDeleteHistory = async (id: string) => {
    const updated = await deleteHistoryEntry(id);
    setHistory(updated);
    setStatusMessage('Removed entry from analysis history.');
  };

  const handleClearHistory = async () => {
    const updated = await clearHistoryEntries();
    setHistory(updated);
    setStatusMessage('Cleared local analysis history.');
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

  const paletteActions = useMemo<CommandPaletteAction[]>(() => {
    const base: CommandPaletteAction[] = [
      {
        id: 'nav-overview',
        group: 'Navigate',
        label: 'Go to Overview',
        hint: 'View',
        keywords: 'home summary hero verdict',
        run: () => setWorkspaceTab('overview'),
      },
      {
        id: 'nav-investigate',
        group: 'Navigate',
        label: `Go to Investigate (${report.summary.totalThreats})`,
        hint: 'Findings',
        keywords: 'table filter rules search',
        run: () => setWorkspaceTab('investigate'),
      },
      {
        id: 'nav-urgent',
        group: 'Navigate',
        label: `Review Urgent Findings (${report.summary.urgentCount})`,
        hint: 'Critical',
        keywords: 'urgent priority triage',
        run: () => {
          setUrgentOnly(true);
          setWorkspaceTab('investigate');
        },
      },
      {
        id: 'nav-respond',
        group: 'Navigate',
        label: `Go to Respond & History (${report.summary.recommendedBans} bans)`,
        hint: 'Firewall',
        keywords: 'ufw fail2ban cloudflare export history',
        run: () => setWorkspaceTab('respond'),
      },
      {
        id: 'mode-toggle',
        group: 'View',
        label: viewMode === 'guided' ? 'Switch to SOC Technical View' : 'Switch to Guided View',
        hint: 'Detail',
        keywords: 'mitre technical beginner plain',
        run: () => setViewMode((v) => (v === 'guided' ? 'soc' : 'guided')),
      },
      {
        id: 'open-params',
        group: 'Tools',
        label: 'Open Detection Parameters & Custom Rules',
        hint: 'Config',
        keywords: 'threshold preset allowlist regex suppress',
        run: () => setParamsOpen(true),
      },
      {
        id: 'open-mapper',
        group: 'Tools',
        label: 'Launch Visual Log Format Mapper',
        hint: 'Parser',
        keywords: 'columns tokens custom format',
        run: () => setMapperOpen(true),
      },
      {
        id: 'start-tour',
        group: 'Tools',
        label: 'Start 30s Interactive Guided Tour',
        hint: 'Help',
        keywords: 'onboarding walkthrough tutorial',
        run: () => setTourStep(0),
      },
      {
        id: 'save-history',
        group: 'History',
        label: 'Save Current Analysis Run to History',
        hint: 'IndexedDB',
        keywords: 'snapshot compare trend',
        run: () => void handleSaveHistory(),
      },
      {
        id: 'export-sarif',
        group: 'Export',
        label: 'Download SARIF v2.1 Report (.sarif.json)',
        hint: 'SARIF',
        keywords: 'github security siem export',
        run: handleDownloadSarif,
      },
      {
        id: 'export-redacted',
        group: 'Export',
        label: 'Download Privacy-Redacted Log (.log)',
        hint: 'Privacy',
        keywords: 'anonymize scrub ip secret token',
        run: handleDownloadRedacted,
      },
      {
        id: 'scheme-dark',
        group: 'Theme',
        label: 'Switch Color Mode: Dark',
        hint: 'Dark',
        keywords: 'appearance night mode',
        run: () => setGlobalAppearance('dark', undefined),
      },
      {
        id: 'scheme-light',
        group: 'Theme',
        label: 'Switch Color Mode: Light',
        hint: 'Light',
        keywords: 'appearance day mode',
        run: () => setGlobalAppearance('light', undefined),
      },
    ];

    for (const s of SAMPLE_DATASETS) {
      base.push({
        id: `sample-${s.id}`,
        group: 'Scenario',
        label: `Load Scenario: ${s.label}`,
        hint: s.badge,
        keywords: `demo sample ${s.label} ${s.description}`,
        run: () => {
          handleSelectSample(s.id);
          setWorkspaceTab('overview');
        },
      });
    }

    for (const p of OPEN_SOURCE_PALETTES) {
      base.push({
        id: `palette-${p.id}`,
        group: 'Palette',
        label: `Apply Palette: ${p.name}`,
        hint: p.subtitle,
        keywords: `theme color palette ${p.name} ${p.subtitle}`,
        run: () => setGlobalAppearance(undefined, p.id),
      });
    }

    return base;
  }, [report.summary.totalThreats, report.summary.urgentCount, report.summary.recommendedBans, viewMode]);

  const topAttacker = useMemo(
    () => report.ipSummaries.find((s) => !s.allowlisted && s.threatCount > 0) ?? null,
    [report.ipSummaries]
  );

  const heroTitleId = 'hero-verdict-heading';

  return (
    <>
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      <div role="status" aria-live="polite" className="visually-hidden">
        {statusMessage}
      </div>

      <HeaderBar
        workspaceTab={workspaceTab}
        onWorkspaceTabChange={setWorkspaceTab}
        threatCount={report.summary.totalThreats}
        banCount={report.summary.recommendedBans}
        viewMode={viewMode}
        onViewModeChange={setViewMode}
        customParamCount={customParamCount}
        onOpenParams={() => setParamsOpen(true)}
        onOpenCommandPalette={() => setCommandOpen(true)}
        onStartTour={() => setTourStep(0)}
        onDownloadMarkdown={handleDownloadMarkdown}
        onDownloadSarif={handleDownloadSarif}
        onDownloadRedacted={handleDownloadRedacted}
        onDownloadReport={handleDownloadReport}
        onPrintPdf={() => window.print()}
      />

      <main id="main-content" className="app-main" tabIndex={-1}>
        {workspaceTab === 'overview' && (
          <>
            <section
              className={`panel hero-verdict hero-verdict--${report.summary.verdict}`}
              aria-labelledby={heroTitleId}
            >
              <div className="hero-verdict-copy">
                <div className="hero-verdict-eyebrow">
                  <span className={`verdict-pill verdict-${report.summary.verdict}`}>
                    {report.summary.verdict.replace('_', ' ')}
                  </span>
                  <span className="tabular hero-verdict-meta">
                    {sourceLabel} &middot; {report.summary.parsedLines.toLocaleString()} parsed lines
                    {report.summary.sourceFiles.length > 1
                      ? ` across ${report.summary.sourceFiles.length} files`
                      : ''}
                  </span>
                </div>
                <h2 id={heroTitleId} className="hero-verdict-title">
                  {VERDICT_HEADLINE[report.summary.verdict]}
                </h2>
                <p className="hero-verdict-sub">
                  {report.summary.totalThreats === 0
                    ? 'No malicious patterns or burst anomalies crossed your detection thresholds. Save a clean baseline or switch formats anytime.'
                    : `${report.summary.totalThreats.toLocaleString()} total findings (${report.summary.urgentCount.toLocaleString()} urgent, ${report.summary.recommendedBans} auto-ban candidates)${
                        topAttacker
                          ? `. Highest risk source is ${topAttacker.ip} (score ${topAttacker.riskScore}).`
                          : '.'
                      }`}
                </p>
              </div>

              <div className="hero-verdict-actions no-print">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    setUrgentOnly(report.summary.urgentCount > 0);
                    setWorkspaceTab('investigate');
                  }}
                >
                  {report.summary.urgentCount > 0
                    ? `Review ${report.summary.urgentCount} Urgent Findings`
                    : `Explore Findings (${report.summary.totalThreats})`}
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setWorkspaceTab('respond')}
                >
                  Firewall &amp; Exports ({report.summary.recommendedBans})
                </button>
                {report.unparsedSamples.length > 0 && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setMapperOpen(true)}
                  >
                    Visual Format Mapper
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => void handleSaveHistory()}
                >
                  Save Snapshot
                </button>
              </div>
            </section>

            <SourceIngestionCard
              activeSampleId={activeSampleId}
              sourceLabel={sourceLabel}
              sources={sources}
              config={config}
              isDragging={isDragging}
              streamProgress={streamProgress}
              watchingFileName={watchingFileName}
              warnings={report.warnings}
              onSelectSample={handleSelectSample}
              onRunBenchmark={handleRunStressBenchmark}
              onRawChange={(text) => {
                stopLiveWatch();
                setActiveSampleId('custom-paste');
                setSourceLabel('Custom Pasted Log');
                clearInvestigationFilters();
                setSources([{ name: 'pasted.log', content: text }]);
              }}
              onFilesSelected={(files) => {
                stopLiveWatch();
                void ingestFiles(files);
              }}
              onStartLiveWatch={() => void startLiveWatch()}
              onStopLiveWatch={stopLiveWatch}
              onDragState={setIsDragging}
              onOpenParams={() => setParamsOpen(true)}
              onStatusAnnounce={setStatusMessage}
            />

            <SummaryMetrics
              summary={report.summary}
              analyzing={analyzing}
              activeSeverity={severityFilter}
              onSelectSeverity={(sev) => {
                setUrgentOnly(false);
                setSeverityFilter(sev);
                if (sev !== 'all') {
                  setWorkspaceTab('investigate');
                  setStatusMessage(`Filtered Investigate view to ${sev} severity.`);
                } else {
                  setStatusMessage('Showing all threat severities.');
                }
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
                  setUrgentOnly(false);
                  if (b) {
                    setWorkspaceTab('investigate');
                    setStatusMessage(`Filtered Investigate view to ${b.label} UTC.`);
                  } else {
                    setStatusMessage('Cleared time window filter.');
                  }
                }}
              />
              <IpLeaderboard
                ipSummaries={report.ipSummaries}
                autoBanScore={config.autoBanScore}
                selectedIp={ipFilter}
                onSelectIp={(ip) => {
                  setIpFilter(ip);
                  setUrgentOnly(false);
                  if (ip) {
                    setWorkspaceTab('investigate');
                    setStatusMessage(`Filtered Investigate view to source IP ${ip}.`);
                  }
                }}
                onOpenDossier={(summary) => setDossierIp(summary)}
                onToggleAllowlist={handleToggleAllowlist}
              />
            </div>
          </>
        )}

        {workspaceTab === 'investigate' && (
          <>
            {(urgentOnly ||
              Boolean(ipFilter) ||
              severityFilter !== 'all' ||
              Boolean(selectedBucket) ||
              config.suppressedPaths.length > 0 ||
              config.suppressedRuleIds.length > 0) && (
              <div className="focus-banner no-print" role="region" aria-label="Active workspace filters">
                <div className="sample-strip">
                  <span style={{ fontSize: '0.82rem', fontWeight: 600 }}>Active Scope:</span>
                  {urgentOnly && <span className="sev-pill sev-critical">Urgent Hits Only</span>}
                  {severityFilter !== 'all' && (
                    <span className={`sev-pill sev-${severityFilter}`}>
                      Severity: {severityFilter}
                    </span>
                  )}
                  {ipFilter && <span className="scope-tag mono">IP: {ipFilter}</span>}
                  {selectedBucket && (
                    <span className="scope-tag tabular">Window: {selectedBucket.label} UTC</span>
                  )}
                  {config.suppressedPaths.length > 0 && (
                    <span className="allowlist-tag">
                      {config.suppressedPaths.length} Muted Path(s)
                    </span>
                  )}
                  {config.suppressedRuleIds.length > 0 && (
                    <span className="allowlist-tag">
                      {config.suppressedRuleIds.length} Muted Rule(s)
                    </span>
                  )}
                </div>
                <div className="header-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      clearInvestigationFilters();
                      setStatusMessage('Cleared Investigate view filters.');
                    }}
                  >
                    Show All Findings
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() => setWorkspaceTab('overview')}
                  >
                    &larr; Overview
                  </button>
                </div>
              </div>
            )}

            <FindingsTable
              findings={report.findings}
              truncatedFindings={report.summary.truncatedFindings}
              viewMode={viewMode}
              activeBucket={selectedBucket}
              onClearBucket={() => setSelectedBucket(null)}
              malformedLines={report.summary.malformedLines}
              unparsedSamples={report.unparsedSamples}
              sourceFiles={report.summary.sourceFiles}
              urgentOnly={urgentOnly}
              onUrgentOnlyChange={setUrgentOnly}
              ipFilter={ipFilter}
              onIpFilterChange={setIpFilter}
              severityFilter={severityFilter}
              onSeverityFilterChange={setSeverityFilter}
              onToggleAllowlist={handleToggleAllowlist}
              onSuppressPath={handleSuppressPath}
              onSuppressRule={handleSuppressRule}
              onInspectIpDossier={handleInspectIpDossier}
              onOpenFormatMapper={() => setMapperOpen(true)}
              onStatusAnnounce={setStatusMessage}
            />
          </>
        )}

        {workspaceTab === 'respond' && (
          <div className="respond-stack">
            <MitigationPanel
              ipSummaries={report.ipSummaries}
              allowlistIps={config.allowlistIps}
              bantimeSec={config.bantimeSec}
              onAllowlistIp={handleToggleAllowlist}
              onStatusAnnounce={setStatusMessage}
            />

            <ExportHistoryPanel
              report={report}
              sourceLabel={sourceLabel}
              history={history}
              onSaveHistory={() => void handleSaveHistory()}
              onDeleteHistory={(id) => void handleDeleteHistory(id)}
              onClearHistory={() => void handleClearHistory()}
              onDownloadMarkdown={handleDownloadMarkdown}
              onDownloadSarif={handleDownloadSarif}
              onDownloadRedacted={handleDownloadRedacted}
              onDownloadJson={handleDownloadReport}
              onPrintPdf={() => window.print()}
              onStatusAnnounce={setStatusMessage}
            />
          </div>
        )}
      </main>

      <footer className="app-footer">
        <span>
          <strong>LogSentinel</strong> &mdash; Offline Web Worker + Node CLI Mini-SIEM. Zero telemetry, zero external uploads.
        </span>
        <span className="mono">
          Nginx &middot; Cloudflare &middot; AWS ALB &middot; Caddy &middot; OpenSSH &middot; UFW &middot; journald &middot; JSONL
        </span>
      </footer>

      <ParametersDialog
        open={paramsOpen}
        config={config}
        sources={sources}
        currentThreats={report.summary.totalThreats}
        currentBans={report.summary.recommendedBans}
        onClose={() => setParamsOpen(false)}
        onApply={(next) => {
          setConfig(next);
          setStatusMessage('Applied updated detection parameters.');
        }}
        onCopyShareLink={(cfg) => void handleCopyShareLink(cfg)}
      />

      <FormatMapperDialog
        open={mapperOpen}
        sampleLine={report.unparsedSamples[0] ?? null}
        existingMapping={config.customMapping}
        onClose={() => setMapperOpen(false)}
        onApply={handleApplyCustomMapping}
      />

      <IpDossierDialog
        ipSummary={dossierIp}
        allFindings={report.findings}
        onClose={() => setDossierIp(null)}
        onToggleAllowlist={handleToggleAllowlist}
      />

      <TourOverlay
        stepIndex={tourStep}
        onStepChange={setTourStep}
        onEnsureTab={setWorkspaceTab}
      />

      <CommandPalette
        open={commandOpen}
        actions={paletteActions}
        onClose={() => setCommandOpen(false)}
      />
    </>
  );
}
