import { useEffect, useId, useRef, useState } from 'react';

interface ToggletipProps {
  label: string;
  children: string;
}

/**
 * Accessible "?" toggletip button (works identically via click, tap, Enter, Space, and Escape).
 */
export function Toggletip({ label, children }: ToggletipProps) {
  const [open, setOpen] = useState(false);
  const [alignEnd, setAlignEnd] = useState(false);
  const tipId = useId();
  const wrapRef = useRef<HTMLSpanElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;

    const handleDocClick = (e: PointerEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        btnRef.current?.focus();
      }
    };

    document.addEventListener('pointerdown', handleDocClick);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('pointerdown', handleDocClick);
      document.removeEventListener('keydown', handleKey);
    };
  }, [open]);

  const handleToggle = () => {
    if (!open && btnRef.current) {
      const rect = btnRef.current.getBoundingClientRect();
      setAlignEnd(rect.left + 290 > window.innerWidth);
    }
    setOpen((v) => !v);
  };

  return (
    <span ref={wrapRef} className="toggletip-wrap no-print">
      <button
        ref={btnRef}
        type="button"
        className="toggletip-btn"
        aria-label={label}
        aria-expanded={open}
        aria-controls={tipId}
        onClick={handleToggle}
      >
        ?
      </button>
      {open && (
        <span
          id={tipId}
          role="tooltip"
          className={`toggletip-bubble${alignEnd ? ' toggletip-end' : ''}`}
        >
          {children}
        </span>
      )}
    </span>
  );
}
