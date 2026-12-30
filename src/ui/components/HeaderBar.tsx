import { useEffect, useId, useRef, useState, type MouseEvent } from 'react';
import { APP_ROUTES, hrefForRoute, type AppRoute } from '../router.ts';
import { DownloadIcon, ShieldIcon } from './Icons.tsx';
import { ThemeToggle } from './ThemeToggle.tsx';

export type WorkspaceTab = 'overview' | 'investigate' | 'respond';

interface HeaderBarProps {
  activeRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
  threatCount: number;
  banCount: number;
  customParamCount: number;
  liveConnected: boolean;
  onOpenCommandPalette?: () => void;
  onDownloadMarkdown: () => void;
  onDownloadSarif: () => void;
  onDownloadStix: () => void;
  onDownloadRedacted: () => void;
  onDownloadReport: () => void;
  onPrintPdf: () => void;
}

export function HeaderBar({
  activeRoute,
  onNavigate,
  threatCount,
  banCount,
  customParamCount,
  liveConnected,
  onOpenCommandPalette,
  onDownloadMarkdown,
  onDownloadSarif,
  onDownloadStix,
  onDownloadRedacted,
  onDownloadReport,
  onPrintPdf,
}: HeaderBarProps) {
  const [exportOpen, setExportOpen] = useState(false);
  const exportWrapRef = useRef<HTMLDivElement>(null);
  const exportBtnRef = useRef<HTMLButtonElement>(null);
  const exportMenuId = useId();

  useEffect(() => {
    if (!exportOpen) return;
    const handleOutside = (e: PointerEvent) => {
      if (exportWrapRef.current && !exportWrapRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setExportOpen(false);
        exportBtnRef.current?.focus();
      }
    };
    document.addEventListener('pointerdown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('pointerdown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [exportOpen]);

  const handleLinkClick = (e: MouseEvent<HTMLAnchorElement>, route: AppRoute) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    onNavigate(route);
  };

  return (
    <header className="app-header">
      <div className="app-header-inner">
        <div className="brand-nav-group">
          <a
            href={hrefForRoute('overview')}
            className="brand brand-link"
            onClick={(e) => handleLinkClick(e, 'overview')}
          >
            <div className="brand-mark">
              <ShieldIcon />
            </div>
            <div className="brand-text">
              <h1>LogSentinel</h1>
            </div>
          </a>

          <nav className="workspace-nav no-print" aria-label="Primary pages">
            {APP_ROUTES.map((route) => {
              const isCurrent = activeRoute === route.id;
              return (
                <a
                  key={route.id}
                  href={hrefForRoute(route.id)}
                  className="workspace-link"
                  aria-current={isCurrent ? 'page' : undefined}
                  onClick={(e) => handleLinkClick(e, route.id)}
                >
                  {route.id === 'live' && liveConnected && (
                    <span className="live-dot" aria-label="Live stream connected" />
                  )}
                  <span>{route.label}</span>
                  {route.id === 'threats' && threatCount > 0 && (
                    <span className="nav-count tabular">{threatCount}</span>
                  )}
                  {route.id === 'firewall' && banCount > 0 && (
                    <span className="nav-count tabular">{banCount}</span>
                  )}
                  {route.id === 'rules' && customParamCount > 0 && (
                    <span className="nav-count tabular">{customParamCount}</span>
                  )}
                </a>
              );
            })}
          </nav>
        </div>

        <div className="header-actions no-print">
          {onOpenCommandPalette && (
            <button
              type="button"
              className="btn btn-sm btn-ghost mono"
              aria-label="Search commands (Ctrl+K or Cmd+K)"
              title="Quick Search (Cmd+K / Ctrl+K)"
              onClick={onOpenCommandPalette}
            >
              &#8984;K
            </button>
          )}

          <div ref={exportWrapRef} className="dropdown-wrap">
            <button
              ref={exportBtnRef}
              type="button"
              className="btn btn-sm btn-ghost"
              aria-expanded={exportOpen}
              aria-controls={exportMenuId}
              onClick={() => setExportOpen((v) => !v)}
            >
              <DownloadIcon />
              <span>Export</span>
            </button>

            {exportOpen && (
              <div
                id={exportMenuId}
                className="dropdown-panel"
                aria-label="Export report options"
              >
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadStix();
                  }}
                >
                  <strong>STIX 2.1 IOC Bundle (.stix.json)</strong>
                  <span>Threat indicators &amp; MITRE relationships</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadSarif();
                  }}
                >
                  <strong>SARIF Report (.sarif)</strong>
                  <span>GitHub Security &amp; SIEM format</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadMarkdown();
                  }}
                >
                  <strong>Markdown Report (.md)</strong>
                  <span>Executive brief and firewall rules</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadRedacted();
                  }}
                >
                  <strong>Redacted Logs (.log)</strong>
                  <span>Strips public IPs &amp; secrets</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadReport();
                  }}
                >
                  <strong>Full Report (.json)</strong>
                  <span>Complete telemetry snapshot</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onPrintPdf();
                  }}
                >
                  <strong>Save as PDF</strong>
                  <span>Print-ready assessment brief</span>
                </button>
              </div>
            )}
          </div>

          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
