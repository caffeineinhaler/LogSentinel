import { analyzeLogs } from '../engine/analyzer.ts';
import type { AnalysisConfig, AnalysisReport } from '../engine/types.ts';
import type { WorkerRequest, WorkerResponse } from './analyzer.worker.ts';

export interface StreamReadResult {
  text: string;
  truncated: boolean;
}

/**
 * Progressively reads a File up to `maxBytes` via ReadableStream when supported,
 * reporting percentage progress and supporting AbortSignal cancellation.
 */
export async function readFileWithProgress(
  file: File,
  maxBytes: number,
  onProgress: (pct: number) => void,
  signal?: AbortSignal
): Promise<StreamReadResult> {
  const targetTotal = Math.min(file.size, maxBytes);
  const truncated = file.size > maxBytes;
  const sliced = file.slice(0, targetTotal);

  if (typeof sliced.stream !== 'function') {
    onProgress(50);
    const text = await sliced.text();
    onProgress(100);
    return { text, truncated };
  }

  const reader = sliced.stream().getReader();
  const decoder = new TextDecoder('utf-8', { fatal: false });
  const chunks: string[] = [];
  let loaded = 0;

  try {
    while (true) {
      if (signal?.aborted) {
        await reader.cancel();
        throw new DOMException('Aborted', 'AbortError');
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        loaded += value.byteLength;
        chunks.push(decoder.decode(value, { stream: true }));
        const pct = targetTotal > 0 ? Math.min(99, Math.round((loaded / targetTotal) * 100)) : 99;
        onProgress(pct);
      }
    }
    const tail = decoder.decode();
    if (tail) chunks.push(tail);
    onProgress(100);
    return { text: chunks.join(''), truncated };
  } finally {
    reader.releaseLock();
  }
}

export class LogAnalyzerClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private latestId = 0;
  private pending = new Map<
    number,
    { resolve: (report: AnalysisReport) => void; reject: (err: Error) => void }
  >();

  private ensureWorker(): Worker | null {
    if (typeof Worker === 'undefined') return null;
    if (!this.worker) {
      try {
        this.worker = new Worker(new URL('./analyzer.worker.ts', import.meta.url), {
          type: 'module',
        });
        this.worker.addEventListener('message', (event: MessageEvent<WorkerResponse>) => {
          const msg = event.data;
          const entry = this.pending.get(msg.id);
          if (!entry) return;
          this.pending.delete(msg.id);
          if (msg.ok) {
            entry.resolve(msg.report);
          } else {
            entry.reject(new Error(msg.error));
          }
        });
        this.worker.addEventListener('error', (err) => {
          for (const entry of this.pending.values()) {
            entry.reject(new Error(err.message || 'Worker failure'));
          }
          this.pending.clear();
          this.worker?.terminate();
          this.worker = null;
        });
      } catch {
        this.worker = null;
      }
    }
    return this.worker;
  }

  async analyze(
    rawText: string,
    config: Partial<AnalysisConfig>
  ): Promise<{ report: AnalysisReport; stale: boolean }> {
    const id = this.nextId++;
    this.latestId = id;

    const worker = this.ensureWorker();
    if (!worker) {
      const report = analyzeLogs(rawText, config);
      return { report, stale: id !== this.latestId };
    }

    try {
      const report = await new Promise<AnalysisReport>((resolve, reject) => {
        this.pending.set(id, { resolve, reject });
        const payload: WorkerRequest = { id, rawText, config };
        worker.postMessage(payload);
      });
      return { report, stale: id !== this.latestId };
    } catch {
      const report = analyzeLogs(rawText, config);
      return { report, stale: id !== this.latestId };
    }
  }

  dispose(): void {
    this.pending.clear();
    this.worker?.terminate();
    this.worker = null;
  }
}
