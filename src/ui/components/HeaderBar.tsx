import { DownloadIcon, ShieldIcon, SlidersIcon } from './Icons.tsx';
import { ThemeToggle } from './ThemeToggle.tsx';

export type ViewMode = 'guided' | 'soc';

interface HeaderBarProps {
  viewMode: ViewMode;
  onViewModeChange: (mode: ViewMode) => void;
  customParamCount: number;
  onOpenParams: () => void;
  onOpenHowItWorks: () => void;
  onDownloadMarkdown: () => void;
  onDownloadReport: () => void;
  onPrintPdf: () => void;
}

export function HeaderBar({
  viewMode,
  onViewModeChange,
  customParamCount,
  onOpenParams,
  onOpenHowItWorks,
  onDownloadMarkdown,
  onDownloadReport,
  onPrintPdf,
}: HeaderBarProps) {
  return (
    <header className="app-header">
      <div className="app-header-inner">
        <div className="brand">
          <div className="brand-mark">
            <ShieldIcon />
          </div>
          <div className="brand-text">
            <h1>LogSentinel</h1>
            <p>Private Client-Side Mini-SIEM &amp; Threat Correlator</p>
          </div>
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

          <button type="button" className="btn btn-sm" onClick={onOpenHowItWorks}>
            How It Works
          </button>

          <button type="button" className="btn btn-sm" onClick={onOpenParams}>
            <SlidersIcon />
            <span>Parameters &amp; Rules</span>
            {customParamCount > 0 && (
              <span className="badge-dot" aria-label={`${customParamCount} customized settings`}>
                {customParamCount}
              </span>
            )}
          </button>

          <button type="button" className="btn btn-sm" onClick={onDownloadMarkdown}>
            <DownloadIcon />
            <span>Brief .md</span>
          </button>

          <button type="button" className="btn btn-sm" onClick={onPrintPdf}>
            <span>Print / PDF</span>
          </button>

          <button type="button" className="btn btn-sm" onClick={onDownloadReport}>
            <DownloadIcon />
            <span>JSON</span>
          </button>

          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
