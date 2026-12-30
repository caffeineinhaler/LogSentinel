import type { AnalysisReport, Verdict } from '../engine/types.ts';

export interface HistoryEntry {
  id: string;
  savedAtIso: string;
  sourceLabel: string;
  verdict: Verdict;
  totalLines: number;
  parsedLines: number;
  totalThreats: number;
  urgentCount: number;
  criticalCount: number;
  recommendedBans: number;
  topIps: string[];
}

const DB_NAME = 'logsentinel-history-db';
const STORE_NAME = 'analyses';
const FALLBACK_KEY = 'logsentinel-history-fallback-v1';

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB'));
  });
}

function readFallback(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(FALLBACK_KEY);
    return raw ? (JSON.parse(raw) as HistoryEntry[]) : [];
  } catch {
    return [];
  }
}

function writeFallback(entries: HistoryEntry[]): void {
  try {
    localStorage.setItem(FALLBACK_KEY, JSON.stringify(entries.slice(0, 30)));
  } catch {
    // Ignore storage quota errors
  }
}

export function createHistoryEntry(
  report: AnalysisReport,
  sourceLabel: string
): HistoryEntry {
  const s = report.summary;
  const topIps = report.ipSummaries
    .filter((i) => !i.allowlisted && i.threatCount > 0)
    .slice(0, 3)
    .map((i) => i.ip);

  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    savedAtIso: new Date().toISOString(),
    sourceLabel,
    verdict: s.verdict,
    totalLines: s.totalLines,
    parsedLines: s.parsedLines,
    totalThreats: s.totalThreats,
    urgentCount: s.urgentCount,
    criticalCount: s.criticalCount,
    recommendedBans: s.recommendedBans,
    topIps,
  };
}

export async function listHistoryEntries(): Promise<HistoryEntry[]> {
  try {
    const db = await openDb();
    return await new Promise<HistoryEntry[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).getAll();
      req.onsuccess = () => {
        const items = (req.result as HistoryEntry[]).sort((a, b) =>
          b.savedAtIso.localeCompare(a.savedAtIso)
        );
        resolve(items.slice(0, 30));
      };
      req.onerror = () => reject(req.error);
    });
  } catch {
    return readFallback();
  }
}

export async function saveHistoryEntry(entry: HistoryEntry): Promise<HistoryEntry[]> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).put(entry);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    return await listHistoryEntries();
  } catch {
    const next = [entry, ...readFallback()].slice(0, 30);
    writeFallback(next);
    return next;
  }
}

export async function deleteHistoryEntry(id: string): Promise<HistoryEntry[]> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    return await listHistoryEntries();
  } catch {
    const next = readFallback().filter((e) => e.id !== id);
    writeFallback(next);
    return next;
  }
}

export async function clearHistoryEntries(): Promise<HistoryEntry[]> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    return [];
  } catch {
    writeFallback([]);
    return [];
  }
}
