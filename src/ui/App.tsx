import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { SAMPLE_DATASETS } from '../data/samples.ts';
import { analyzeLogSources } from '../engine/analyzer.ts';
import { DEFAULT_CONFIG, normalizeConfig } from '../engine/config.ts';
import {
  generateMarkdownReport,
  generateSarifReport,
  generateStixBundle,
  redactLogText,
} from '../engine/reportExport.ts';
import type {
  AnalysisConfig,
  AnalysisReport,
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
import {
  buildAgentEndpoint,
  clearAgentBuffers,
  ingestToAgent,
  isLocalhostOrigin,
  probeLiveAgentHealth,
  pushAgentConfig,
  type HostTelemetrySnapshot,
  type LiveAgentSnapshot,
  type LiveFeedEntry,
  type LiveRateStats,
} from '../worker/liveClient.ts';
import {
  CommandPalette,
  type CommandPaletteAction,
} from './components/CommandPalette.tsx';
import { ExportHistoryPanel } from './components/ExportHistoryPanel.tsx';
import { FindingsTable } from './components/FindingsTable.tsx';
import { HeaderBar } from './components/HeaderBar.tsx';
import { IntelPage } from './components/IntelPage.tsx';
import { IpDossierDialog } from './components/IpDossierDialog.tsx';
import { IpLeaderboard } from './components/IpLeaderboard.tsx';
import { LiveMonitorPage } from './components/LiveMonitorPage.tsx';
import { MitigationPanel } from './components/MitigationPanel.tsx';
import { PayloadWorkbench } from './components/PayloadWorkbench.tsx';
import { RulesPage } from './components/RulesPage.tsx';
import { SourceIngestionCard } from './components/SourceIngestionCard.tsx';
import { SummaryMetrics } from './components/SummaryMetrics.tsx';
import { OPEN_SOURCE_PALETTES, setGlobalAppearance } from './components/ThemeToggle.tsx';
import { TimelineChart } from './components/TimelineChart.tsx';
import {
  APP_ROUTES,
  pushRouteHistory,
  resolveRouteFromLocation,
  type AppRoute,
} from './router.ts';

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

function emptyRateStats(): LiveRateStats {
  return {
    epsCurrent: 0,
    eps10s: 0,
    epsPeak: 0,
    totalReceivedLines: 0,
    buckets60s: Array.from({ length: 30 }, (_, idx) => {
      const secFromNow = (29 - idx) * 2;
      return {
        secOffset: -secFromNow,
        label: secFromNow === 0 ? 'now' : `-${secFromNow}s`,
        events: 0,
        threats: 0,
      };
    }),
  };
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
  clean: 'No active threats found.',
  suspicious: 'Minor probing observed.',
  under_attack: 'Active attack detected.',
  compromise_suspected: 'Account breach detected.',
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
  const [activeRoute, setActiveRoute] = useState<AppRoute>(() => resolveRouteFromLocation());
  const [activeSampleId, setActiveSampleId] = useState<string>('');
  const [sourceLabel, setSourceLabel] = useState<string>('Awaiting telemetry stream or log file');
  const [sources, setSources] = useState<LogSourceInput[]>([]);
  const [report, setReport] = useState<AnalysisReport>(() =>
    analyzeLogSources([], loadInitialConfig())
  );
  const [analyzing, setAnalyzing] = useState(false);
  const [streamProgress, setStreamProgress] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [dossierIp, setDossierIp] = useState<IpSummary | null>(null);
  const [decoderPayload, setDecoderPayload] = useState<string>('');

  // Real-time stream & collector state (zero fake metrics)
  const [agentBaseUrl, setAgentBaseUrl] = useState<string | null>(null);
  const [customStreamStatus, setCustomStreamStatus] = useState<string | null>(null);
  const [streamPaused, setStreamPaused] = useState(false);
  const [watchingFileName, setWatchingFileName] = useState<string | null>(null);
  const [recentEntries, setRecentEntries] = useState<LiveFeedEntry[]>([]);
  const [rateStats, setRateStats] = useState<LiveRateStats>(() => emptyRateStats());
  const [telemetry, setTelemetry] = useState<HostTelemetrySnapshot | null>(null);

  // Filters & History
  const [urgentOnly, setUrgentOnly] = useState(false);
  const [ipFilter, setIpFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [selectedBucket, setSelectedBucket] = useState<TimelineBucket | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [statusMessage, setStatusMessage] = useState('');

  const mainRef = useRef<HTMLElement>(null);
  const clientRef = useRef<LogAnalyzerClient | null>(null);
  const readAbortRef = useRef<AbortController | null>(null);
  const watchTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const eventSourceRef = useRef<EventSource | null>(null);
  const webSocketRef = useRef<WebSocket | null>(null);
  const pausedRef = useRef(false);
  const customLinesRef = useRef<string[]>([]);

  useEffect(() => {
    pausedRef.current = streamPaused;
  }, [streamPaused]);

  const navigate = useCallback((nextRoute: AppRoute, skipPush = false) => {
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    const apply = () => {
      if (!skipPush) {
        pushRouteHistory(nextRoute);
        window.scrollTo?.({ top: 0, behavior: 'instant' as ScrollBehavior });
      }
      setActiveRoute(nextRoute);
    };

    if (
      !prefersReduced &&
      typeof document !== 'undefined' &&
      'startViewTransition' in document
    ) {
      const vt = (
        document as unknown as {
          startViewTransition: (cb: () => void) => { finished: Promise<void> };
        }
      ).startViewTransition(apply);
      vt.finished.finally(() => {
        mainRef.current?.focus();
      });
    } else {
      apply();
    }
  }, []);

  const stopLiveWatch = useCallback(() => {
    if (watchTimerRef.current !== null) {
      clearInterval(watchTimerRef.current);
      watchTimerRef.current = null;
    }
    setWatchingFileName(null);
  }, []);

  const disconnectRemoteStreams = useCallback(() => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    if (webSocketRef.current) {
      webSocketRef.current.close();
      webSocketRef.current = null;
    }
    setAgentBaseUrl(null);
    setCustomStreamStatus(null);
  }, []);

  const applyAgentSnapshot = useCallback((snap: LiveAgentSnapshot) => {
    if (pausedRef.current) return;
    setActiveSampleId('live-agent');
    setSourceLabel(snap.sourceLabel);
    setSources(snap.sources);
    setRecentEntries(snap.recentEntries);
    setRateStats(snap.rateStats);
    setTelemetry(snap.telemetry);
    setReport(snap.report);
  }, []);

  const connectHostAgent = useCallback(
    async (customOrigin?: string) => {
      disconnectRemoteStreams();
      const probe = await probeLiveAgentHealth(customOrigin);
      if (!probe.available || probe.baseUrl === null) {
        setStatusMessage('Collector agent not reachable at that URL.');
        return;
      }

      const baseUrl = probe.baseUrl;
      setAgentBaseUrl(baseUrl);
      const streamUrl = buildAgentEndpoint(baseUrl, '/api/stream');

      try {
        const es = new EventSource(streamUrl);
        eventSourceRef.current = es;

        es.addEventListener('snapshot', (e) => {
          const snap = JSON.parse((e as MessageEvent<string>).data) as LiveAgentSnapshot;
          applyAgentSnapshot(snap);
        });

        es.addEventListener('telemetry', (e) => {
          if (pausedRef.current) return;
          const payload = JSON.parse((e as MessageEvent<string>).data) as {
            telemetry: HostTelemetrySnapshot | null;
            rateStats: LiveRateStats;
          };
          setTelemetry(payload.telemetry);
          setRateStats(payload.rateStats);
        });

        es.addEventListener('events', (e) => {
          if (pausedRef.current) return;
          const payload = JSON.parse((e as MessageEvent<string>).data) as {
            entries: LiveFeedEntry[];
            rateStats: LiveRateStats;
          };
          setRateStats(payload.rateStats);
          setRecentEntries((prev) => [...payload.entries, ...prev].slice(0, 120));
        });

        es.onerror = () => {
          setStatusMessage('Live agent connection interrupted — retrying automatically.');
        };

        // Sync initial rules config immediately
        void pushAgentConfig(baseUrl, config);
        setStatusMessage('Connected to real-time host collector.');
      } catch {
        setStatusMessage('Failed to open live SSE stream.');
      }
    },
    [applyAgentSnapshot, config, disconnectRemoteStreams]
  );

  const connectCustomStream = useCallback(
    (url: string, kind: 'sse' | 'ws') => {
      disconnectRemoteStreams();
      stopLiveWatch();
      customLinesRef.current = [];
      setActiveSampleId('custom-stream');
      setSourceLabel(`Live ${kind.toUpperCase()} (${url})`);

      const pushLine = (rawLine: string) => {
        if (pausedRef.current) return;
        const lines = rawLine
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        if (lines.length === 0) return;

        customLinesRef.current = customLinesRef.current.concat(lines).slice(-2500);
        setSources([{ name: `${kind}-stream.log`, content: customLinesRef.current.join('\n') }]);

        const nowIso = new Date().toISOString();
        const feed: LiveFeedEntry[] = lines.map((line, i) => ({
          id: Date.now() + i,
          receivedAtIso: nowIso,
          source: `${kind}-stream`,
          line,
        }));
        setRecentEntries((prev) => [...feed, ...prev].slice(0, 120));
      };

      if (kind === 'sse') {
        const es = new EventSource(url);
        eventSourceRef.current = es;
        setCustomStreamStatus(`SSE: ${url}`);
        es.onmessage = (ev) => pushLine(String(ev.data ?? ''));
        es.onerror = () => setCustomStreamStatus(`SSE Reconnecting: ${url}`);
      } else {
        const ws = new WebSocket(url);
        webSocketRef.current = ws;
        setCustomStreamStatus(`WS Connecting: ${url}`);
        ws.onopen = () => setCustomStreamStatus(`WS Connected: ${url}`);
        ws.onmessage = (ev) => pushLine(String(ev.data ?? ''));
        ws.onclose = () => setCustomStreamStatus(`WS Closed: ${url}`);
      }
    },
    [disconnectRemoteStreams, stopLiveWatch]
  );

  useEffect(() => {
    const meta = APP_ROUTES.find((r) => r.id === activeRoute);
    if (meta) document.title = meta.title;
  }, [activeRoute]);

  useEffect(() => {
    const client = new LogAnalyzerClient();
    clientRef.current = client;

    void listHistoryEntries()
      .then((entries) => setHistory(entries))
      .catch(() => {
        // Non-fatal
      });

    // Only auto-probe same-origin collector when running locally (avoids static 404 console spam)
    if (isLocalhostOrigin()) {
      void probeLiveAgentHealth().then((probe) => {
        if (probe.available) {
          void connectHostAgent();
        }
      });
    }

    const handlePopState = () => {
      navigate(resolveRouteFromLocation(), true);
    };

    const handleGlobalKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen((v) => !v);
      }
    };

    window.addEventListener('popstate', handlePopState);
    window.addEventListener('keydown', handleGlobalKey);

    return () => {
      window.removeEventListener('popstate', handlePopState);
      window.removeEventListener('keydown', handleGlobalKey);
      stopLiveWatch();
      disconnectRemoteStreams();
      readAbortRef.current?.abort();
      client.dispose();
      clientRef.current = null;
    };
    // Run once on mount cleanly
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(CONFIG_STORAGE_KEY, JSON.stringify(config));
    } catch {
      // Non-fatal
    }
    if (agentBaseUrl !== null) {
      void pushAgentConfig(agentBaseUrl, config);
    }
  }, [config, agentBaseUrl]);

  useEffect(() => {
    // When live agent streams, snapshots already deliver correlated report cleanly;
    // still run worker when local files/fixtures/pasted logs change!
    if (activeSampleId === 'live-agent' && agentBaseUrl !== null) return;
    let active = true;
    const client = clientRef.current;
    if (!client) return;

    if (sources.length === 0) {
      setReport(analyzeLogSources([], config));
      setAnalyzing(false);
      return;
    }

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
  }, [sources, config, activeSampleId, agentBaseUrl]);

  const customParamCount = useMemo(() => countCustomModifications(config), [config]);

  const clearInvestigationFilters = () => {
    setUrgentOnly(false);
    setIpFilter('');
    setSeverityFilter('all');
    setSelectedBucket(null);
  };

  const handleSelectSample = (sampleId: string) => {
    stopLiveWatch();
    disconnectRemoteStreams();
    readAbortRef.current?.abort();
    setStreamProgress(null);
    const found = SAMPLE_DATASETS.find((s) => s.id === sampleId);
    if (!found) return;
    setActiveSampleId(found.id);
    setSourceLabel(`Fixture: ${found.label}`);
    clearInvestigationFilters();
    setSources(found.sources);
    setRecentEntries([]);
    setRateStats(emptyRateStats());
    setStatusMessage(`Loaded offline test fixture ${found.label}.`);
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
        'Watch File requires Chromium File System Access API. Drop files or use Local Agent instead.'
      );
      return;
    }

    try {
      const [handle] = await picker({ multiple: false });
      if (!handle) return;
      stopLiveWatch();
      disconnectRemoteStreams();

      let lastSize = -1;
      let lastMod = -1;

      const pollFile = async () => {
        try {
          const file = await handle.getFile();
          if (file.size === lastSize && file.lastModified === lastMod) return;
          const prevSize = lastSize;
          lastSize = file.size;
          lastMod = file.lastModified;

          const { sources: updatedSources } = await readMultipleFilesWithProgress(
            [file],
            config.maxInputBytes,
            () => {}
          );
          setActiveSampleId('live-watch');
          setSourceLabel(`Watching: ${file.name}`);
          setSources(updatedSources);

          const lines = updatedSources[0]?.content.split(/\r?\n/).filter(Boolean) ?? [];
          const tail = prevSize >= 0 ? lines.slice(-25) : lines.slice(-40);
          const nowIso = new Date().toISOString();
          setRecentEntries((prev) =>
            [
              ...tail.reverse().map((line, i) => ({
                id: Date.now() + i,
                receivedAtIso: nowIso,
                source: file.name,
                line,
              })),
              ...prev,
            ].slice(0, 120)
          );
        } catch {
          // Ignore rotation read error
        }
      };

      await pollFile();
      setWatchingFileName(handle.name);
      setStatusMessage(`Watching ${handle.name} in real time.`);
      watchTimerRef.current = setInterval(() => void pollFile(), 1500);
    } catch {
      // Cancelled
    }
  }, [config.maxInputBytes, disconnectRemoteStreams, stopLiveWatch]);

  const ingestFiles = useCallback(
    async (files: File[]) => {
      if (files.length === 0) return;
      disconnectRemoteStreams();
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
          truncated ? `Loaded first part of ${label}.` : `Analyzed ${label}.`
        );
      } catch (err) {
        if ((err as Error)?.name !== 'AbortError') {
          setStatusMessage(err instanceof Error ? err.message : 'Failed to read file.');
        }
      } finally {
        if (readAbortRef.current === controller) {
          setStreamProgress(null);
        }
      }
    },
    [config.maxInputBytes, disconnectRemoteStreams]
  );

  const handleToggleAllowlist = (ip: string) => {
    setConfig((prev) => {
      const exists = prev.allowlistIps.includes(ip);
      const nextList = exists
        ? prev.allowlistIps.filter((entry) => entry !== ip)
        : [...prev.allowlistIps, ip];
      setStatusMessage(exists ? `Removed ${ip} from trusted list.` : `Trusted ${ip}.`);
      return normalizeConfig({ ...prev, allowlistIps: nextList });
    });
  };

  const handleSuppressPath = (rawPath: string) => {
    const cleanPrefix = rawPath.split('?')[0].trim() || rawPath.trim();
    if (!cleanPrefix) return;
    setConfig((prev) => {
      if (prev.suppressedPaths.includes(cleanPrefix)) return prev;
      setStatusMessage(`Muted path ${cleanPrefix}.`);
      return normalizeConfig({
        ...prev,
        suppressedPaths: [...prev.suppressedPaths, cleanPrefix],
      });
    });
  };

  const handleSuppressRule = (ruleId: string) => {
    setConfig((prev) => {
      if (prev.suppressedRuleIds.includes(ruleId)) return prev;
      setStatusMessage(`Muted rule ${ruleId}.`);
      return normalizeConfig({
        ...prev,
        suppressedRuleIds: [...prev.suppressedRuleIds, ruleId],
      });
    });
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
    setStatusMessage('Downloaded JSON report.');
  };

  const handleDownloadMarkdown = () => {
    triggerDownload(
      generateMarkdownReport(report, sourceLabel),
      'logsentinel-incident-brief.md',
      'text/markdown;charset=utf-8'
    );
    setStatusMessage('Downloaded Markdown report.');
  };

  const handleDownloadSarif = () => {
    triggerDownload(
      generateSarifReport(report),
      'logsentinel-report.sarif.json',
      'application/sarif+json;charset=utf-8'
    );
    setStatusMessage('Downloaded SARIF report.');
  };

  const handleDownloadStix = () => {
    triggerDownload(
      generateStixBundle(report, sourceLabel),
      'logsentinel-iocs.stix.json',
      'application/stix+json;charset=utf-8'
    );
    setStatusMessage('Downloaded STIX 2.1 IOC Bundle.');
  };

  const handleDownloadRedacted = () => {
    const combined = sources
      .map((s) => (sources.length > 1 ? `=== ${s.name} ===\n${s.content}` : s.content))
      .join('\n\n');
    triggerDownload(redactLogText(combined), 'logsentinel-redacted.log', 'text/plain;charset=utf-8');
    setStatusMessage('Downloaded redacted logs.');
  };

  const handleSaveHistory = async () => {
    const entry = createHistoryEntry(report, sourceLabel);
    const updated = await saveHistoryEntry(entry);
    setHistory(updated);
    setStatusMessage(`Saved snapshot for ${sourceLabel}.`);
  };

  const handleDeleteHistory = async (id: string) => {
    const updated = await deleteHistoryEntry(id);
    setHistory(updated);
    setStatusMessage('Removed snapshot.');
  };

  const handleClearHistory = async () => {
    const updated = await clearHistoryEntries();
    setHistory(updated);
    setStatusMessage('Cleared history.');
  };

  const handleCopyShareLink = async (cfg: AnalysisConfig) => {
    try {
      const json = JSON.stringify(cfg);
      const encoded = btoa(unescape(encodeURIComponent(json)));
      const url = new URL(window.location.href);
      url.searchParams.set('cfg', encoded);
      await navigator.clipboard.writeText(url.toString());
      setStatusMessage('Copied share link.');
    } catch {
      setStatusMessage('Export JSON config instead.');
    }
  };

  const handleIngestLiveLines = async (src: string, rawText: string) => {
    if (agentBaseUrl !== null) {
      const res = await ingestToAgent(agentBaseUrl, src, rawText);
      setStatusMessage(`Streamed ${res.ingested} lines (${res.threatsTriggered} threats matched).`);
      return;
    }
    const existing = sources[0]?.content ? `${sources[0].content}\n` : '';
    const updatedContent = `${existing}${rawText}`;
    setActiveSampleId('manual-live');
    setSourceLabel('Local Session Stream');
    setSources([{ name: src, content: updatedContent }]);
    const nowIso = new Date().toISOString();
    const lines = rawText.split(/\r?\n/).filter(Boolean);
    setRecentEntries((prev) =>
      [
        ...lines.map((line, i) => ({
          id: Date.now() + i,
          receivedAtIso: nowIso,
          source: src,
          line,
        })),
        ...prev,
      ].slice(0, 120)
    );
    setStatusMessage(`Injected ${lines.length} local event(s).`);
  };

  const handleClearAllStreams = async () => {
    stopLiveWatch();
    if (agentBaseUrl !== null) {
      await clearAgentBuffers(agentBaseUrl);
    } else {
      customLinesRef.current = [];
      setSources([]);
      setRecentEntries([]);
      setRateStats(emptyRateStats());
      setActiveSampleId('');
      setSourceLabel('Awaiting telemetry stream or log file');
    }
    setStatusMessage('Cleared stream buffers.');
  };

  const paletteActions = useMemo<CommandPaletteAction[]>(() => {
    const base: CommandPaletteAction[] = [
      {
        id: 'nav-overview',
        group: 'Pages',
        label: 'Overview — System Command Center',
        keywords: 'home summary hero',
        run: () => navigate('overview'),
      },
      {
        id: 'nav-live',
        group: 'Pages',
        label: 'Live — Real-Time Monitor & Kernel Sockets',
        keywords: 'live tail stream journald sockets proc cpu',
        run: () => navigate('live'),
      },
      {
        id: 'nav-threats',
        group: 'Pages',
        label: `Threats — Hunter & Payload Decoder (${report.summary.totalThreats})`,
        keywords: 'findings investigate search decoder base64 jwt',
        run: () => navigate('threats'),
      },
      {
        id: 'nav-intel',
        group: 'Pages',
        label: 'Intel — IP, OSINT & IOC Profiler',
        keywords: 'shodan rdap cve asn ioc intel',
        run: () => navigate('intel'),
      },
      {
        id: 'nav-firewall',
        group: 'Pages',
        label: `Firewall — Block Rules & STIX Export (${report.summary.recommendedBans})`,
        keywords: 'ufw fail2ban cloudflare stix sarif history',
        run: () => navigate('firewall'),
      },
      {
        id: 'nav-rules',
        group: 'Pages',
        label: 'Rules — Detection Engineering & Schema Mapper',
        keywords: 'threshold regex custom rules mapper',
        run: () => navigate('rules'),
      },
      {
        id: 'save-history',
        group: 'Save',
        label: 'Save Snapshot to History',
        keywords: 'compare baseline history',
        run: () => void handleSaveHistory(),
      },
      {
        id: 'export-stix',
        group: 'Export',
        label: 'Download STIX 2.1 IOC Bundle',
        keywords: 'stix ioc threat intelligence',
        run: handleDownloadStix,
      },
      {
        id: 'export-sarif',
        group: 'Export',
        label: 'Download SARIF Report',
        keywords: 'sarif github security',
        run: handleDownloadSarif,
      },
      {
        id: 'export-redacted',
        group: 'Export',
        label: 'Download Redacted Logs',
        keywords: 'privacy redact mask',
        run: handleDownloadRedacted,
      },
      {
        id: 'scheme-dark',
        group: 'Theme',
        label: 'Dark Appearance',
        keywords: 'dark night mode',
        run: () => setGlobalAppearance('dark', undefined),
      },
      {
        id: 'scheme-light',
        group: 'Theme',
        label: 'Light Appearance',
        keywords: 'light day mode',
        run: () => setGlobalAppearance('light', undefined),
      },
    ];

    for (const s of SAMPLE_DATASETS) {
      base.push({
        id: `sample-${s.id}`,
        group: 'Fixture',
        label: `Load Offline Fixture: ${s.label}`,
        keywords: `fixture benchmark ${s.label}`,
        run: () => {
          handleSelectSample(s.id);
          navigate('overview');
        },
      });
    }

    for (const p of OPEN_SOURCE_PALETTES) {
      base.push({
        id: `palette-${p.id}`,
        group: 'Palette',
        label: `Palette: ${p.name}`,
        keywords: `theme color ${p.name}`,
        run: () => setGlobalAppearance(undefined, p.id),
      });
    }

    return base;
  }, [
    report.summary.totalThreats,
    report.summary.recommendedBans,
    navigate,
  ]);

  const liveConnected =
    agentBaseUrl !== null || customStreamStatus !== null || watchingFileName !== null;
  const isStandby = report.summary.totalLines === 0 && !liveConnected;
  const topLead = report.narrative[0];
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
        activeRoute={activeRoute}
        onNavigate={navigate}
        threatCount={report.summary.totalThreats}
        banCount={report.summary.recommendedBans}
        customParamCount={customParamCount}
        liveConnected={liveConnected}
        onOpenCommandPalette={() => setCommandOpen(true)}
        onDownloadMarkdown={handleDownloadMarkdown}
        onDownloadSarif={handleDownloadSarif}
        onDownloadStix={handleDownloadStix}
        onDownloadRedacted={handleDownloadRedacted}
        onDownloadReport={handleDownloadReport}
        onPrintPdf={() => window.print()}
      />

      <main ref={mainRef} id="main-content" className="apple-stage" tabIndex={-1}>
        {activeRoute === 'overview' && (
          <div className="app-main apple-flow">
            <section className="apple-hero" aria-labelledby={heroTitleId}>
              <p className="apple-eyebrow">
                {isStandby ? (
                  <span className="scope-tag">Standby &middot; Zero Telemetry Loaded</span>
                ) : (
                  <span className={`verdict-pill verdict-${report.summary.verdict}`}>
                    {liveConnected ? 'Live Stream · ' : ''}
                    {report.summary.verdict.replace('_', ' ')}
                  </span>
                )}
              </p>
              <h2 id={heroTitleId} className="apple-hero-title">
                {isStandby ? 'Ready for telemetry.' : VERDICT_HEADLINE[report.summary.verdict]}
              </h2>
              <p className="apple-hero-sub">
                {isStandby
                  ? 'Connect a live system collector, stream a local log file, or drop server logs to correlate in real time.'
                  : report.summary.totalThreats === 0
                    ? `${report.summary.parsedLines.toLocaleString()} real lines correlated with zero active alerts.`
                    : `${report.summary.totalThreats.toLocaleString()} threats found (${report.summary.urgentCount.toLocaleString()} urgent) across ${report.summary.parsedLines.toLocaleString()} parsed lines.`}
              </p>
              <div className="apple-hero-actions no-print">
                {isStandby ? (
                  <>
                    <button
                      type="button"
                      className="btn apple-pill-primary"
                      onClick={() => navigate('live')}
                    >
                      Open Live Monitor
                    </button>
                    <button
                      type="button"
                      className="btn apple-link-action"
                      onClick={() => navigate('rules')}
                    >
                      Configure Engine &rsaquo;
                    </button>
                  </>
                ) : (
                  <>
                    <button
                      type="button"
                      className="btn apple-pill-primary"
                      onClick={() => {
                        setUrgentOnly(report.summary.urgentCount > 0);
                        navigate('threats');
                      }}
                    >
                      {report.summary.urgentCount > 0
                        ? `See ${report.summary.urgentCount} Urgent Threats`
                        : `Inspect ${report.summary.totalThreats} Findings`}
                    </button>
                    <button
                      type="button"
                      className="btn apple-link-action"
                      onClick={() => navigate('intel')}
                    >
                      IP &amp; OSINT Intel &rsaquo;
                    </button>
                    <button
                      type="button"
                      className="btn apple-link-action"
                      onClick={() => navigate('firewall')}
                    >
                      Firewall ({report.summary.recommendedBans}) &rsaquo;
                    </button>
                  </>
                )}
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
              liveConnected={liveConnected}
              warnings={report.warnings}
              onSelectSample={handleSelectSample}
              onRawChange={(text) => {
                stopLiveWatch();
                disconnectRemoteStreams();
                setActiveSampleId('custom-paste');
                setSourceLabel('Pasted Text');
                clearInvestigationFilters();
                setSources(text.trim() ? [{ name: 'pasted.log', content: text }] : []);
              }}
              onFilesSelected={(files) => {
                stopLiveWatch();
                void ingestFiles(files);
              }}
              onStartLiveWatch={() => void startLiveWatch()}
              onStopLiveWatch={stopLiveWatch}
              onOpenLiveMonitor={() => navigate('live')}
              onDragState={setIsDragging}
              onStatusAnnounce={setStatusMessage}
            />

            <SummaryMetrics
              summary={report.summary}
              analyzing={analyzing}
              liveConnected={liveConnected}
              liveEps={agentBaseUrl !== null ? rateStats.epsCurrent : null}
              activeSeverity={severityFilter}
              onSelectSeverity={(sev) => {
                setUrgentOnly(false);
                setSeverityFilter(sev);
                if (sev !== 'all') {
                  navigate('threats');
                }
              }}
            />

            {report.summary.totalThreats > 0 && topLead && (
              <div className="apple-next-strip no-print" role="region" aria-label="Recommended next step">
                <div>
                  <strong>Next:</strong> {topLead.action}
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void handleSaveHistory()}
                >
                  Save Snapshot
                </button>
              </div>
            )}

            <div className="analytics-grid">
              <TimelineChart
                timeline={report.timeline}
                selectedBucket={selectedBucket}
                onSelectBucket={(b) => {
                  setSelectedBucket(b);
                  setUrgentOnly(false);
                  if (b) {
                    navigate('threats');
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
                    navigate('threats');
                  }
                }}
                onOpenDossier={(summary) => setDossierIp(summary)}
                onToggleAllowlist={handleToggleAllowlist}
              />
            </div>
          </div>
        )}

        {activeRoute === 'live' && (
          <LiveMonitorPage
            agentConnected={agentBaseUrl !== null}
            agentUrlLabel={agentBaseUrl || window.location.origin}
            customStreamStatus={customStreamStatus}
            streamPaused={streamPaused}
            watchingFileName={watchingFileName}
            rateStats={rateStats}
            recentEntries={recentEntries}
            telemetry={telemetry}
            ipSummaries={report.ipSummaries}
            onConnectAgent={connectHostAgent}
            onDisconnectStreams={disconnectRemoteStreams}
            onTogglePause={() => setStreamPaused((v) => !v)}
            onClearStream={handleClearAllStreams}
            onStartLiveFileWatch={() => void startLiveWatch()}
            onConnectCustomStream={connectCustomStream}
            onIngestLiveLines={handleIngestLiveLines}
            onInspectIp={(ip) => {
              handleInspectIpDossier(ip);
            }}
          />
        )}

        {activeRoute === 'threats' && (
          <div className="app-main apple-flow">
            {(urgentOnly ||
              Boolean(ipFilter) ||
              severityFilter !== 'all' ||
              Boolean(selectedBucket) ||
              config.suppressedPaths.length > 0 ||
              config.suppressedRuleIds.length > 0) && (
              <div className="focus-banner no-print" role="region" aria-label="Active filters">
                <div className="sample-strip">
                  {urgentOnly && <span className="sev-pill sev-critical">Urgent</span>}
                  {severityFilter !== 'all' && (
                    <span className={`sev-pill sev-${severityFilter}`}>{severityFilter}</span>
                  )}
                  {ipFilter && <span className="scope-tag mono">{ipFilter}</span>}
                  {selectedBucket && (
                    <span className="scope-tag tabular">{selectedBucket.label} UTC</span>
                  )}
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={clearInvestigationFilters}
                >
                  Clear Filters
                </button>
              </div>
            )}

            <FindingsTable
              findings={report.findings}
              truncatedFindings={report.summary.truncatedFindings}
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
              onDecodePayload={(payload) => {
                setDecoderPayload(payload);
                setStatusMessage('Loaded payload into Forensics Decoder below.');
              }}
              onOpenFormatMapper={() => navigate('rules')}
              onStatusAnnounce={setStatusMessage}
            />

            <PayloadWorkbench
              inputText={decoderPayload}
              onChangeInput={setDecoderPayload}
            />
          </div>
        )}

        {activeRoute === 'intel' && (
          <IntelPage
            report={report}
            sources={sources}
            agentBaseUrl={agentBaseUrl}
            onToggleAllowlist={handleToggleAllowlist}
            onJumpToIpThreats={(ip) => {
              setIpFilter(ip);
              setUrgentOnly(false);
              navigate('threats');
            }}
            onDownloadStix={handleDownloadStix}
            onStatusAnnounce={setStatusMessage}
          />
        )}

        {activeRoute === 'firewall' && (
          <div className="app-main apple-flow">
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
              onDownloadStix={handleDownloadStix}
              onDownloadRedacted={handleDownloadRedacted}
              onDownloadJson={handleDownloadReport}
              onPrintPdf={() => window.print()}
              onStatusAnnounce={setStatusMessage}
            />
          </div>
        )}

        {activeRoute === 'rules' && (
          <RulesPage
            config={config}
            sources={sources}
            unparsedSample={report.unparsedSamples[0] ?? null}
            currentThreats={report.summary.totalThreats}
            currentBans={report.summary.recommendedBans}
            onApplyConfig={(next) => {
              setConfig(next);
            }}
            onCopyShareLink={(cfg) => void handleCopyShareLink(cfg)}
            onStatusAnnounce={setStatusMessage}
          />
        )}
      </main>

      <footer className="apple-footer no-print">
        <div className="apple-footer-inner">
          <span>
            LogSentinel &mdash; Real-time client &amp; local-agent threat analysis. Zero third-party uploads.
          </span>
          <div className="apple-footer-links">
            <a
              href="https://github.com/caffeineinhaler/LogSentinel"
              target="_blank"
              rel="noreferrer"
            >
              GitHub
            </a>
            <span>&middot;</span>
            <button type="button" onClick={() => navigate('rules')}>
              Detection Rules
            </button>
            <span>&middot;</span>
            <button type="button" onClick={() => setCommandOpen(true)}>
              Quick Search
            </button>
          </div>
        </div>
      </footer>

      <IpDossierDialog
        ipSummary={dossierIp}
        allFindings={report.findings}
        onClose={() => setDossierIp(null)}
        onToggleAllowlist={handleToggleAllowlist}
      />

      <CommandPalette
        open={commandOpen}
        actions={paletteActions}
        onClose={() => setCommandOpen(false)}
      />
    </>
  );
}
