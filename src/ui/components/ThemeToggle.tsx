import { useEffect, useId, useRef, useState } from 'react';
import { MoonIcon, SunIcon } from './Icons.tsx';

const SCHEME_KEY = 'logsentinel-color-scheme';
const PALETTE_KEY = 'logsentinel-palette-v1';

export type SchemeMode = 'system' | 'light' | 'dark';
export type PaletteId =
  | 'cupertino'
  | 'github'
  | 'catppuccin'
  | 'nord'
  | 'tokyo-night'
  | 'rose-pine';

export interface PaletteMeta {
  id: PaletteId;
  name: string;
  subtitle: string;
  lightSwatches: [string, string, string];
  darkSwatches: [string, string, string];
}

export const OPEN_SOURCE_PALETTES: PaletteMeta[] = [
  {
    id: 'cupertino',
    name: 'Apple Light/Dark',
    subtitle: 'Clean neutral default',
    lightSwatches: ['#ffffff', '#f5f5f7', '#0071e3'],
    darkSwatches: ['#000000', '#161617', '#2997ff'],
  },
  {
    id: 'github',
    name: 'GitHub',
    subtitle: 'Primer Light & Dark',
    lightSwatches: ['#f6f8fa', '#ffffff', '#0969da'],
    darkSwatches: ['#0d1117', '#161b22', '#4493f8'],
  },
  {
    id: 'catppuccin',
    name: 'Catppuccin',
    subtitle: 'Latte & Mocha',
    lightSwatches: ['#eff1f5', '#ffffff', '#1e66f5'],
    darkSwatches: ['#11111b', '#1e1e2e', '#89b4fa'],
  },
  {
    id: 'nord',
    name: 'Nord',
    subtitle: 'Snow & Polar Night',
    lightSwatches: ['#eceff4', '#f8fafc', '#2e6da4'],
    darkSwatches: ['#242933', '#2e3440', '#88c0d0'],
  },
  {
    id: 'tokyo-night',
    name: 'Tokyo Night',
    subtitle: 'Day & Night',
    lightSwatches: ['#e6e7ed', '#f7f8fa', '#2959aa'],
    darkSwatches: ['#16161e', '#1f2335', '#7aa2f7'],
  },
  {
    id: 'rose-pine',
    name: 'Rosé Pine',
    subtitle: 'Dawn & Main',
    lightSwatches: ['#faf4ed', '#fffaf3', '#286983'],
    darkSwatches: ['#191724', '#211e30', '#9ccfd8'],
  },
];

function readStoredScheme(): SchemeMode {
  try {
    const val = localStorage.getItem(SCHEME_KEY);
    return val === 'light' || val === 'dark' ? val : 'system';
  } catch {
    return 'system';
  }
}

function readStoredPalette(): PaletteId {
  try {
    const val = localStorage.getItem(PALETTE_KEY) as PaletteId | null;
    if (val && OPEN_SOURCE_PALETTES.some((p) => p.id === val)) return val;
  } catch {
    // Ignore storage failures
  }
  return 'cupertino';
}

function getSystemDark(): boolean {
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function applyAppearance(mode: SchemeMode, palette: PaletteId): void {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute('content', mode === 'system' ? 'light dark' : mode);
  }
  if (mode === 'system') {
    delete document.documentElement.dataset.scheme;
  } else {
    document.documentElement.dataset.scheme = mode;
  }
  if (palette === 'cupertino') {
    delete document.documentElement.dataset.palette;
  } else {
    document.documentElement.dataset.palette = palette;
  }
}

export function setGlobalAppearance(
  nextMode?: SchemeMode,
  nextPalette?: PaletteId
): void {
  try {
    if (nextMode !== undefined) {
      if (nextMode === 'system') localStorage.removeItem(SCHEME_KEY);
      else localStorage.setItem(SCHEME_KEY, nextMode);
    }
    if (nextPalette !== undefined) {
      if (nextPalette === 'cupertino') localStorage.removeItem(PALETTE_KEY);
      else localStorage.setItem(PALETTE_KEY, nextPalette);
    }
  } catch {
    // Non-fatal
  }
  applyAppearance(nextMode ?? readStoredScheme(), nextPalette ?? readStoredPalette());
  window.dispatchEvent(new Event('logsentinel:appearance-sync'));
}

export function ThemeToggle() {
  const [mode, setMode] = useState<SchemeMode>(() => readStoredScheme());
  const [palette, setPalette] = useState<PaletteId>(() => readStoredPalette());
  const [systemDark, setSystemDark] = useState<boolean>(() => getSystemDark());
  const [open, setOpen] = useState(false);

  const panelId = useId();
  const wrapRef = useRef<HTMLDivElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    applyAppearance(mode, palette);
  }, [mode, palette]);

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq) return;

    const handleMediaChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', handleMediaChange);

    const handleStorage = (e: StorageEvent) => {
      if (e.key === SCHEME_KEY) setMode(readStoredScheme());
      if (e.key === PALETTE_KEY) setPalette(readStoredPalette());
    };
    const handleSync = () => {
      setMode(readStoredScheme());
      setPalette(readStoredPalette());
    };
    window.addEventListener('storage', handleStorage);
    window.addEventListener('logsentinel:appearance-sync', handleSync);

    return () => {
      mq.removeEventListener('change', handleMediaChange);
      window.removeEventListener('storage', handleStorage);
      window.removeEventListener('logsentinel:appearance-sync', handleSync);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: PointerEvent) => {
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
    document.addEventListener('pointerdown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('pointerdown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [open]);

  const renderedDark = mode === 'system' ? systemDark : mode === 'dark';
  const activePalette =
    OPEN_SOURCE_PALETTES.find((p) => p.id === palette) ?? OPEN_SOURCE_PALETTES[0];

  const handleSelectMode = (nextMode: SchemeMode) => {
    try {
      if (nextMode === 'system') localStorage.removeItem(SCHEME_KEY);
      else localStorage.setItem(SCHEME_KEY, nextMode);
    } catch {
      // Non-fatal
    }
    setMode(nextMode);
  };

  const handleSelectPalette = (nextPalette: PaletteId) => {
    try {
      if (nextPalette === 'cupertino') localStorage.removeItem(PALETTE_KEY);
      else localStorage.setItem(PALETTE_KEY, nextPalette);
    } catch {
      // Non-fatal
    }
    setPalette(nextPalette);
  };

  return (
    <div ref={wrapRef} className="dropdown-wrap">
      <button
        ref={btnRef}
        type="button"
        className="btn btn-sm"
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={`Appearance settings (${activePalette.name}, ${renderedDark ? 'dark' : 'light'} mode)`}
        onClick={() => setOpen((v) => !v)}
      >
        {renderedDark ? <MoonIcon /> : <SunIcon />}
        <span>Theme</span>
        <span aria-hidden="true" style={{ fontSize: '0.7em' }}>
          &#9662;
        </span>
      </button>

      {open && (
        <div
          id={panelId}
          className="dropdown-panel theme-popover"
          aria-label="Theme and color mode"
        >
          <div className="theme-section-title">Color Mode</div>
          <div className="segmented-control" role="group" aria-label="Color mode">
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={mode === 'system'}
              onClick={() => handleSelectMode('system')}
            >
              System ({systemDark ? 'Dark' : 'Light'})
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={mode === 'light'}
              onClick={() => handleSelectMode('light')}
            >
              Light
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={mode === 'dark'}
              onClick={() => handleSelectMode('dark')}
            >
              Dark
            </button>
          </div>

          <div className="theme-section-title" style={{ marginBlockStart: '0.35rem' }}>
            Open-Source Palette
          </div>
          <div className="palette-grid" role="group" aria-label="Open-source color palettes">
            {OPEN_SOURCE_PALETTES.map((item) => {
              const swatches = renderedDark ? item.darkSwatches : item.lightSwatches;
              const selected = item.id === palette;
              return (
                <button
                  key={item.id}
                  type="button"
                  className="palette-card"
                  aria-pressed={selected}
                  onClick={() => handleSelectPalette(item.id)}
                >
                  <div className="palette-swatches" aria-hidden="true">
                    {swatches.map((hex, i) => (
                      <span
                        key={i}
                        className="palette-dot"
                        style={{ backgroundColor: hex }}
                      />
                    ))}
                  </div>
                  <div className="palette-meta">
                    <strong>{item.name}</strong>
                    <span>{item.subtitle}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
