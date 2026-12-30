import { DownloadIcon, ShieldIcon, SlidersIcon } from './Icons.tsx';
import { ThemeToggle } from './ThemeToggle.tsx';

interface HeaderBarProps {
  customParamCount: number;
  onOpenParams: () => void;
  onDownloadReport: () => void;
}

export function HeaderBar({
  customParamCount,
  onOpenParams,
  onDownloadReport,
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

        <div className="header-actions">
          <button type="button" className="btn" onClick={onOpenParams}>
            <SlidersIcon />
            <span>Parameters &amp; Rules</span>
            {customParamCount > 0 && (
              <span className="badge-dot" aria-label={`${customParamCount} customized settings`}>
                {customParamCount}
              </span>
            )}
          </button>

          <button type="button" className="btn" onClick={onDownloadReport}>
            <DownloadIcon />
            <span>Export JSON</span>
          </button>

          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
