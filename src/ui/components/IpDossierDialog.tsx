import { useEffect, useId, useMemo, useRef } from 'react';
import { buildIpDossier } from '../../engine/analyzer.ts';
import { CATEGORY_DISPLAY_NAMES, IP_SCOPE_LABEL } from '../../engine/config.ts';
import type { Finding, IpSummary } from '../../engine/types.ts';
import { HighlightSnippet } from './HighlightSnippet.tsx';

interface IpDossierDialogProps {
  ipSummary: IpSummary | null;
  allFindings: Finding[];
  onClose: () => void;
  onToggleAllowlist: (ip: string) => void;
}

export function IpDossierDialog({
  ipSummary,
  allFindings,
  onClose,
  onToggleAllowlist,
}: IpDossierDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const headingId = useId();

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (ipSummary && !dialog.open) dialog.showModal();
    else if (!ipSummary && dialog.open) dialog.close();
  }, [ipSummary]);

  const timelineSteps = useMemo(
    () => (ipSummary ? buildIpDossier(allFindings, ipSummary.ip) : []),
    [ipSummary, allFindings]
  );

  return (
    <dialog
      ref={ref}
      className="app-dialog"
      aria-labelledby={headingId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
    >
      {ipSummary && (
        <div className="dialog-shell">
          <div className="dialog-head">
            <div>
              <h1 id={headingId} className="mono">
                Attacker Kill-Chain Dossier: {ipSummary.ip}
              </h1>
              <p className="panel-subtitle">
                {ipSummary.ipIntel ?? (ipSummary.ipScope ? IP_SCOPE_LABEL[ipSummary.ipScope] : 'Public')} &middot;{' '}
                {ipSummary.threatCount} detections across {ipSummary.totalEvents} events &middot;
                First seen {ipSummary.firstSeenIso}
              </p>
            </div>
            <button type="button" className="btn btn-sm" onClick={onClose}>
              Close
            </button>
          </div>

          <div className="dialog-body">
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', alignItems: 'center' }}>
              <span className={`sev-pill sev-${ipSummary.maxSeverity}`}>
                Risk Score {ipSummary.riskScore}
              </span>
              {ipSummary.allowlisted ? (
                <span className="allowlist-tag">Allowlisted</span>
              ) : ipSummary.recommendedBan ? (
                <span className="impact-tag impact-potential_hit">Auto-Ban Recommended</span>
              ) : null}
              {ipSummary.sourceFiles?.map((sf) => (
                <span key={sf} className="scope-tag mono">
                  {sf}
                </span>
              ))}
            </div>

            {timelineSteps.length === 0 ? (
              <p className="panel-subtitle">No individual detections logged for this IP.</p>
            ) : (
              <ol className="killchain-list">
                {timelineSteps.map((step) => (
                  <li key={step.id} className={`killchain-item narrative-${step.severity}`}>
                    <div className="killchain-head">
                      <span className={`sev-pill sev-${step.severity}`}>{step.severity}</span>
                      <strong>{step.ruleName}</strong>
                      <span className="scope-tag">{CATEGORY_DISPLAY_NAMES[step.category]}</span>
                      <span className="mono" style={{ fontSize: '0.73rem', color: 'var(--ink-muted)' }}>
                        {step.sourceFile}:L{step.lineNumber} &middot; {step.timestampIso}
                      </span>
                    </div>
                    <p style={{ margin: '0.3rem 0', fontSize: '0.84rem' }}>{step.plainSummary}</p>
                    <div className="mono" style={{ fontSize: '0.73rem', color: 'var(--ink-secondary)', overflowWrap: 'anywhere' }}>
                      <HighlightSnippet text={step.rawSnippet} highlight={step.matchedText} />
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </div>

          <div className="dialog-foot">
            <button
              type="button"
              className="btn"
              onClick={() => {
                onToggleAllowlist(ipSummary.ip);
                onClose();
              }}
            >
              {ipSummary.allowlisted ? 'Remove from Allowlist' : 'Allowlist This IP'}
            </button>
            <button type="button" className="btn btn-primary" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      )}
    </dialog>
  );
}
