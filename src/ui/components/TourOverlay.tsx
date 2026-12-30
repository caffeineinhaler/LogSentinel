import { useEffect, useId, useRef } from 'react';

export interface TourStep {
  targetAttr: string;
  title: string;
  description: string;
}

export const TOUR_STEPS: TourStep[] = [
  {
    targetAttr: 'source',
    title: '1. Load Logs or Pick a Demo Scenario',
    description:
      'Start with a built-in attack scenario, drop up to 50 MB of your own Nginx/SSH/UFW logs (processed 100% offline in your browser), or paste raw lines.',
  },
  {
    targetAttr: 'narrative',
    title: '2. Read the Plain-English Brief & Checklist',
    description:
      'No security background required: LogSentinel summarizes what happened, highlights which steps to take first, and lets you compare snapshots.',
  },
  {
    targetAttr: 'timeline',
    title: '3. Click Any Spike or Severity Chip to Filter',
    description:
      'Click any bar on the timeline or any severity chip in the summary cards to filter the Findings Explorer down to the exact moment and events.',
  },
  {
    targetAttr: 'mitigation',
    title: '4. Copy Safe Firewall Rules (With Undo)',
    description:
      'Export verified UFW, Fail2Ban, Nginx, or iptables block rules—complete with IP-injection validation, allowlist exclusions, and clear undo commands.',
  },
];

interface TourOverlayProps {
  stepIndex: number | null;
  onStepChange: (idx: number | null) => void;
}

export function TourOverlay({ stepIndex, onStepChange }: TourOverlayProps) {
  const titleId = useId();
  const nextBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    document
      .querySelectorAll('.tour-highlight')
      .forEach((el) => el.classList.remove('tour-highlight'));

    if (stepIndex === null) return;
    const step = TOUR_STEPS[stepIndex];
    if (!step) return;

    const target = document.querySelector(`[data-tour="${step.targetAttr}"]`);
    if (target instanceof HTMLElement) {
      target.classList.add('tour-highlight');
      target.scrollIntoView?.({
        behavior: window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
          ? 'auto'
          : 'smooth',
        block: 'center',
      });
    }

    nextBtnRef.current?.focus();

    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onStepChange(null);
    };
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('keydown', handleEsc);
      target?.classList.remove('tour-highlight');
    };
  }, [stepIndex, onStepChange]);

  if (stepIndex === null) return null;
  const step = TOUR_STEPS[stepIndex];
  if (!step) return null;

  const isFirst = stepIndex === 0;
  const isLast = stepIndex === TOUR_STEPS.length - 1;

  return (
    <aside
      role="dialog"
      aria-modal="false"
      aria-labelledby={titleId}
      className="tour-card no-print"
    >
      <div className="tour-card-head">
        <span className="allowlist-tag tabular">
          Tour Step {stepIndex + 1} of {TOUR_STEPS.length}
        </span>
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          onClick={() => onStepChange(null)}
        >
          Close
        </button>
      </div>
      <h2 id={titleId} style={{ margin: 0, fontSize: '0.96rem' }}>
        {step.title}
      </h2>
      <p style={{ margin: 0, fontSize: '0.83rem', color: 'var(--ink-secondary)' }}>
        {step.description}
      </p>
      <div className="tour-card-actions">
        <button
          type="button"
          className="btn btn-sm"
          disabled={isFirst}
          onClick={() => onStepChange(Math.max(0, stepIndex - 1))}
        >
          Back
        </button>
        <button
          ref={nextBtnRef}
          type="button"
          className="btn btn-sm btn-primary"
          onClick={() => onStepChange(isLast ? null : stepIndex + 1)}
        >
          {isLast ? 'Finish Tour' : 'Next Step'}
        </button>
      </div>
    </aside>
  );
}
