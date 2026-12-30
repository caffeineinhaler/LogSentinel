import { useId } from 'react';
import type { AnalysisSummary, NarrativePoint } from '../../engine/types.ts';

export interface AnalysisSnapshot {
  label: string;
  summary: AnalysisSummary;
  savedAt: string;
}

interface IncidentNarrativeProps {
  narrative: NarrativePoint[];
  currentSummary: AnalysisSummary;
  snapshot: AnalysisSnapshot | null;
  onSaveSnapshot: () => void;
  onClearSnapshot: () => void;
}

export function IncidentNarrative({
  narrative,
  currentSummary,
  snapshot,
  onSaveSnapshot,
  onClearSnapshot,
}: IncidentNarrativeProps) {
  const headingId = useId();

  const deltaThreats = snapshot
    ? currentSummary.totalThreats - snapshot.summary.totalThreats
    : 0;
  const deltaBans = snapshot
    ? currentSummary.recommendedBans - snapshot.summary.recommendedBans
    : 0;

  return (
    <section className="panel isolated-section" aria-labelledby={headingId}>
      <div className="panel-header">
        <div>
          <h2 id={headingId}>What Happened (Plain-English Brief)</h2>
          <p className="panel-subtitle">
            Automated incident summary translated into clear priorities and concrete next steps.
          </p>
        </div>

        <div className="header-actions no-print">
          <button
            type="button"
            className="btn btn-sm"
            onClick={onSaveSnapshot}
            title="Save current threat totals to compare after changing logs or parameters"
          >
            {snapshot ? 'Update Baseline Snapshot' : 'Save Snapshot to Compare'}
          </button>
          {snapshot && (
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={onClearSnapshot}
            >
              Clear Baseline
            </button>
          )}
        </div>
      </div>

      {snapshot && (
        <div className="snapshot-delta-bar" role="status">
          <span>
            Comparing against <strong>{snapshot.label}</strong> ({snapshot.savedAt}):
          </span>
          <span className="tabular">
            Threats{' '}
            <strong>
              {deltaThreats > 0 ? `+${deltaThreats}` : deltaThreats}
            </strong>{' '}
            ({snapshot.summary.totalThreats} &rarr; {currentSummary.totalThreats})
            &middot; Auto-Bans{' '}
            <strong>
              {deltaBans > 0 ? `+${deltaBans}` : deltaBans}
            </strong>{' '}
            ({snapshot.summary.recommendedBans} &rarr; {currentSummary.recommendedBans})
          </span>
        </div>
      )}

      <div className="narrative-grid">
        {narrative.map((point, idx) => (
          <article
            key={idx}
            className={`narrative-card narrative-${point.severity}`}
          >
            <div className="narrative-top">
              <span
                className={
                  point.severity === 'clean'
                    ? 'allowlist-tag'
                    : `sev-pill sev-${point.severity}`
                }
              >
                {point.severity}
              </span>
              <h3>{point.title}</h3>
            </div>
            <p className="narrative-detail">{point.detail}</p>
            <p className="narrative-action">
              <strong>Next step:</strong> {point.action}
            </p>
          </article>
        ))}
      </div>
    </section>
  );
}
