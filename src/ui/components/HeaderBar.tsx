import { useEffect, useId, useRef, useState } from 'react';
import { DownloadIcon, ShieldIcon, SlidersIcon } from './Icons.tsx';
import { ThemeToggle } from './ThemeToggle.tsx';

export type ViewMode = 'guided' | 'soc';
export type WorkspaceTab = 'overview' | 'investigate' | 'respond';

interface HeaderBarProps {
  workspaceTab: WorkspaceTab;
  onWorkspaceTabChange: (tab: WorkspaceTab) => void;
  threatCount: number;
  banCount: number;
  viewMode: ViewMode;
  onViewModeChange: (mode: ViewMode) => void;
  customParamCount: number;
  onOpenParams: () => void;
  onOpenCommandPalette?: () => void;
  onStartTour: () => void;
  onDownloadMarkdown: () => void;
  onDownloadSarif: () => void;
  onDownloadRedacted: () => void;
  onDownloadReport: () => void;
  onPrintPdf: () => void;
}

export function HeaderBar({
  workspaceTab,
  onWorkspaceTabChange,
  threatCount,
  banCount,
  viewMode,
  onViewModeChange,
  customParamCount,
  onOpenParams,
  onOpenCommandPalette,
  onStartTour,
  onDownloadMarkdown,
  onDownloadSarif,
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

  return (
    <header className="app-header">
      <div className="app-header-inner">
        <div className="brand-nav-group">
          <div className="brand">
            <div className="brand-mark">
              <ShieldIcon />
            </div>
            <div className="brand-text">
              <h1>LogSentinel</h1>
              <p>Security Log Studio</p>
            </div>
          </div>

          <nav className="workspace-nav no-print" aria-label="Workspace views">
            <button
              type="button"
              className="workspace-link"
              aria-current={workspaceTab === 'overview' ? 'page' : undefined}
              onClick={() => onWorkspaceTabChange('overview')}
            >
              Overview
            </button>
            <button
              type="button"
              className="workspace-link"
              aria-current={workspaceTab === 'investigate' ? 'page' : undefined}
              onClick={() => onWorkspaceTabChange('investigate')}
            >
              <span>Investigate</span>
              {threatCount > 0 && <span className="nav-count tabular">{threatCount}</span>}
            </button>
            <button
              type="button"
              className="workspace-link"
              aria-current={workspaceTab === 'respond' ? 'page' : undefined}
              onClick={() => onWorkspaceTabChange('respond')}
            >
              <span>Respond &amp; History</span>
              {banCount > 0 && <span className="nav-count tabular">{banCount}</span>}
            </button>
          </nav>
        </div>

        <div className="header-actions no-print">
          <div className="segmented-control" role="group" aria-label="Explanation detail level">
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={viewMode === 'guided'}
              onClick={() => onViewModeChange('guided')}
            >
              Guided View
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={viewMode === 'soc'}
              onClick={() => onViewModeChange('soc')}
            >
              SOC Technical
            </button>
          </div>

          <button type="button" className="btn btn-sm" onClick={onStartTour}>
            Take 30s Tour
          </button>

          {onOpenCommandPalette && (
            <button
              type="button"
              className="btn btn-sm mono"
              aria-label="Open quick command palette (Ctrl+K or Cmd+K)"
              title="Quick Command Palette (Cmd+K / Ctrl+K)"
              onClick={onOpenCommandPalette}
            >
              &#8984;K
            </button>
          )}

          <button type="button" className="btn btn-sm" onClick={onOpenParams}>
            <SlidersIcon />
            <span>Parameters</span>
            {customParamCount > 0 && (
              <span className="badge-dot" aria-label={`${customParamCount} customized settings`}>
                {customParamCount}
              </span>
            )}
          </button>

          <div ref={exportWrapRef} className="dropdown-wrap">
            <button
              ref={exportBtnRef}
              type="button"
              className="btn btn-sm"
              aria-expanded={exportOpen}
              aria-controls={exportMenuId}
              onClick={() => setExportOpen((v) => !v)}
            >
              <DownloadIcon />
              <span>Export</span>
              <span aria-hidden="true" style={{ fontSize: '0.7em' }}>
                &#9662;
              </span>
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
                    onDownloadMarkdown();
                  }}
                >
                  <strong>Markdown Incident Brief (.md)</strong>
                  <span>Human-readable summary + firewall rules</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onPrintPdf();
                  }}
                >
                  <strong>Print / Save as PDF</strong>
                  <span>Clean report layout without UI clutter</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadSarif();
                  }}
                >
                  <strong>SARIF v2.1 Security Report (.sarif)</strong>
                  <span>Standard GitHub / SIEM scan format</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadRedacted();
                  }}
                >
                  <strong>Redacted Safe Log (.log)</strong>
                  <span>Anonymizes public IPs &amp; secret tokens</span>
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadReport();
                  }}
                >
                  <strong>Full Raw JSON Report (.json)</strong>
                  <span>Complete structured findings &amp; metrics</span>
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
