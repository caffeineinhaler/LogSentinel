import { useEffect, useId, useRef } from 'react';
import type { WorkspaceTab } from './HeaderBar.tsx';

export interface TourStep {
  targetAttr: string;
  targetTab: WorkspaceTab;
  title: string;
  description: string;
}

export const TOUR_STEPS: TourStep[] = [
  {
    targetAttr: 'source',
    targetTab: 'overview',
    title: '1. Load Logs, Multi-File Drops, or .gz Archives',
    description:
      'Pick a built-in breach scenario, drop multiple Nginx/Cloudflare/ALB/SSH logs (even .log.gz), or paste raw lines — analyzed 100% offline in your browser.',
  },
  {
    targetAttr: 'narrative',
    targetTab: 'overview',
    title: '2. Read the Hero Verdict & Plain-English Story',
    description:
      'Start on Overview for a calm executive summary, prioritized response checklist, and live comparison snapshots before diving into raw rows.',
  },
  {
    targetAttr: 'timeline',
    targetTab: 'overview',
    title: '3. Click Spikes or Inspect Attacker Kill-Chains',
    description:
      'Click any timeline bar to jump directly to Findings during that burst, or open an attacker IP Kill-Chain dossier to trace multi-service pivots.',
  },
  {
    targetAttr: 'findings',
    targetTab: 'investigate',
    title: '4. Filter Urgency, Mute Noise, or Map Unknown Logs',
    description:
      'Use Investigate to isolate Urgent-only hits, filter across uploaded files, mute false-positive paths, or launch the zero-regex Visual Format Mapper.',
  },
  {
    targetAttr: 'mitigation',
    targetTab: 'respond',
    title: '5. Verify Safe Blocking, Check Self-IP & Export SARIF',
    description:
      'Switch to Respond & History to copy UFW/Fail2Ban/Cloudflare rules, test whether your own IP would be blocked, review history, and export SARIF/Markdown/Redacted bundles.',
  },
];

interface TourOverlayProps {
  stepIndex: number | null;
  onStepChange: (idx: number | null) => void;
  onEnsureTab?: (tab: WorkspaceTab) => void;
}

export function TourOverlay({ stepIndex, onStepChange, onEnsureTab }: TourOverlayProps) {
  const titleId = useId();
  const nextBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    document
      .querySelectorAll('.tour-highlight')
      .forEach((el) => el.classList.remove('tour-highlight'));

    if (stepIndex === null) return;
    const step = TOUR_STEPS[stepIndex];
    if (!step) return;

    onEnsureTab?.(step.targetTab);

    let activeTarget: HTMLElement | null = null;
    const timer = setTimeout(() => {
      const target = document.querySelector(`[data-tour="${step.targetAttr}"]`);
      if (target instanceof HTMLElement) {
        activeTarget = target;
        target.classList.add('tour-highlight');
        target.scrollIntoView?.({
          behavior: window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
            ? 'auto'
            : 'smooth',
          block: 'center',
        });
      }
    }, 24);

    nextBtnRef.current?.focus();

    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onStepChange(null);
    };
    document.addEventListener('keydown', handleEsc);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('keydown', handleEsc);
      activeTarget?.classList.remove('tour-highlight');
    };
  }, [stepIndex, onStepChange, onEnsureTab]);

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
