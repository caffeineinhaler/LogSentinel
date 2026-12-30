import { useEffect, useId, useState } from 'react';
import type { AnalysisSummary, NarrativePoint } from '../../engine/types.ts';

export interface AnalysisSnapshot {
  label: string;
  summary: AnalysisSummary;
  savedAt: string;
}

interface IncidentNarrativeProps {
  narrative: NarrativePoint[];
  currentSummary: AnalysisSummary;
  sourceKey: string;
  snapshot: AnalysisSnapshot | null;
  onSaveSnapshot: () => void;
  onClearSnapshot: () => void;
}

export function IncidentNarrative({
  narrative,
  currentSummary,
  sourceKey,
  snapshot,
  onSaveSnapshot,
  onClearSnapshot,
}: IncidentNarrativeProps) {
  const headingId = useId();
  const [checkedSteps, setCheckedSteps] = useState<boolean[]>([false, false, false]);

  useEffect(() => {
    setCheckedSteps([false, false, false]);
  }, [sourceKey]);

  const deltaThreats = snapshot
    ? currentSummary.totalThreats - snapshot.summary.totalThreats
    : 0;
  const deltaBans = snapshot
    ? currentSummary.recommendedBans - snapshot.summary.recommendedBans
    : 0;

  const checklistItems =
    currentSummary.totalThreats === 0
      ? [
          'Confirm the detected log format matches your log source.',
          'Optionally lower thresholds in Parameters to test stricter policies.',
          'Export a clean baseline JSON or Markdown brief if needed.',
        ]
      : [
          'Check if any flagged IP belongs to you or your team (click "Allowlist" if safe).',
          currentSummary.verdict === 'compromise_suspected'
            ? 'Rotate passwords/SSH keys for the compromised account immediately.'
            : 'Inspect Critical or HTTP 200/500 findings first to rule out backend impact.',
          'Copy or download UFW / Fail2Ban block rules below to block repeat attackers.',
        ];

  const toggleStep = (idx: number) => {
    setCheckedSteps((prev) => prev.map((v, i) => (i === idx ? !v : v)));
  };

  return (
    <section
      className="panel isolated-section"
      data-tour="narrative"
      aria-labelledby={headingId}
    >
      <div className="panel-header">
        <div>
          <h2 id={headingId}>2. What Happened (Plain-English Brief)</h2>
          <p className="panel-subtitle">
            Automated incident story translated into plain English and concrete next steps.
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
            <strong>{deltaThreats > 0 ? `+${deltaThreats}` : deltaThreats}</strong> (
            {snapshot.summary.totalThreats} &rarr; {currentSummary.totalThreats}) &middot;
            Auto-Bans <strong>{deltaBans > 0 ? `+${deltaBans}` : deltaBans}</strong> (
            {snapshot.summary.recommendedBans} &rarr; {currentSummary.recommendedBans})
          </span>
        </div>
      )}

      <div className="narrative-grid">
        {narrative.map((point, idx) => (
          <article key={idx} className={`narrative-card narrative-${point.severity}`}>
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

      <div className="triage-checklist no-print">
        <div className="triage-head">
          <strong>Your 3-Step Action Checklist</strong>
          <span className="tabular">
            {checkedSteps.filter(Boolean).length} / 3 completed
          </span>
        </div>
        <div className="triage-items">
          {checklistItems.map((text, idx) => (
            <label key={idx} className="triage-item">
              <input
                type="checkbox"
                checked={checkedSteps[idx]}
                onChange={() => toggleStep(idx)}
              />
              <span className={checkedSteps[idx] ? 'triage-done' : undefined}>{text}</span>
            </label>
          ))}
        </div>
      </div>
    </section>
  );
}
