import { useEffect, useState } from 'react';
import { MoonIcon, SunIcon } from './Icons.tsx';

const STORAGE_KEY = 'logsentinel-color-scheme';

type SchemeOverride = 'light' | 'dark' | null;

function readStoredScheme(): SchemeOverride {
  try {
    const val = localStorage.getItem(STORAGE_KEY);
    return val === 'light' || val === 'dark' ? val : null;
  } catch {
    return null;
  }
}

function getSystemDark(): boolean {
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function applyScheme(override: SchemeOverride): void {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute('content', override ?? 'light dark');
  }
  if (override) {
    document.documentElement.dataset.scheme = override;
  } else {
    delete document.documentElement.dataset.scheme;
  }
}

export function ThemeToggle() {
  const [override, setOverride] = useState<SchemeOverride>(() => readStoredScheme());
  const [systemDark, setSystemDark] = useState<boolean>(() => getSystemDark());

  useEffect(() => {
    applyScheme(override);
  }, [override]);

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq) return;

    const handleMediaChange = (e: MediaQueryListEvent) => {
      // Do NOT erase stored user override when OS preference shifts to match it
      setSystemDark(e.matches);
    };
    mq.addEventListener('change', handleMediaChange);

    const handleStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY) {
        setOverride(readStoredScheme());
      }
    };
    window.addEventListener('storage', handleStorage);

    return () => {
      mq.removeEventListener('change', handleMediaChange);
      window.removeEventListener('storage', handleStorage);
    };
  }, []);

  const renderedDark = override ? override === 'dark' : systemDark;
  const targetScheme: 'light' | 'dark' = renderedDark ? 'light' : 'dark';
  const systemScheme: 'light' | 'dark' = systemDark ? 'dark' : 'light';

  const handleToggle = () => {
    const nextOverride: SchemeOverride = targetScheme === systemScheme ? null : targetScheme;
    try {
      if (nextOverride) {
        localStorage.setItem(STORAGE_KEY, nextOverride);
      } else {
        localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // Continue applying in-memory even if storage is blocked
    }
    setOverride(nextOverride);
  };

  return (
    <button
      type="button"
      className="btn"
      onClick={handleToggle}
      aria-label={`Switch to ${targetScheme} theme`}
      title={override ? `Theme pinned to ${override} (click to switch)` : `Following system (${systemScheme})`}
    >
      {renderedDark ? <SunIcon /> : <MoonIcon />}
      <span>{renderedDark ? 'Light' : 'Dark'}</span>
    </button>
  );
}
