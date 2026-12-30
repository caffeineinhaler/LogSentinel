import { analyzeLogSources } from '../engine/analyzer.ts';
import type { AnalysisConfig, AnalysisReport, LogSourceInput } from '../engine/types.ts';
import type { WorkerRequest, WorkerResponse } from './analyzer.worker.ts';

export interface StreamReadResult {
  text: string;
  truncated: boolean;
}

export async function readFileWithProgress(
  file: File,
  maxBytes: number,
  onProgress: (pct: number) => void,
  signal?: AbortSignal
): Promise<StreamReadResult> {
  const isGzip = file.name.toLowerCase().endsWith('.gz');

  if (isGzip) {
    if (typeof DecompressionStream === 'undefined' || typeof file.stream !== 'function') {
      throw new Error(
        'Built-in .gz decompression is unsupported in this browser; please extract the .log file first.'
      );
    }
    const stream = file.stream().pipeThrough(new DecompressionStream('gzip'));
    const reader = stream.getReader();
    const decoder = new TextDecoder('utf-8', { fatal: false });
    const chunks: string[] = [];
    let totalBytes = 0;
    let truncated = false;

    try {
      while (true) {
        if (signal?.aborted) {
          await reader.cancel();
          throw new DOMException('Aborted', 'AbortError');
        }
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          if (totalBytes + value.byteLength > maxBytes) {
            const keep = value.slice(0, Math.max(0, maxBytes - totalBytes));
            chunks.push(decoder.decode(keep, { stream: false }));
            truncated = true;
            await reader.cancel();
            break;
          }
          totalBytes += value.byteLength;
          chunks.push(decoder.decode(value, { stream: true }));
          onProgress(Math.min(95, Math.round((totalBytes / maxBytes) * 100)));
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

export async function readMultipleFilesWithProgress(
  files: File[],
  maxBytes: number,
  onProgress: (pct: number) => void,
  signal?: AbortSignal
): Promise<{ sources: LogSourceInput[]; truncated: boolean }> {
  const sources: LogSourceInput[] = [];
  let anyTruncated = false;
  let remainingBudget = maxBytes;

  for (let i = 0; i < files.length; i++) {
    if (remainingBudget <= 0) {
      anyTruncated = true;
      break;
    }
    const file = files[i];
    const res = await readFileWithProgress(
      file,
      remainingBudget,
      (filePct) => {
        const overall = Math.round(((i + filePct / 100) / files.length) * 100);
        onProgress(overall);
      },
      signal
    );
    sources.push({ name: file.name, content: res.text });
    remainingBudget -= res.text.length;
    if (res.truncated) anyTruncated = true;
  }

  return { sources, truncated: anyTruncated };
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

  async analyzeSources(
    sources: LogSourceInput[],
    config: Partial<AnalysisConfig>
  ): Promise<{ report: AnalysisReport; stale: boolean }> {
    const id = this.nextId++;
    this.latestId = id;

    const worker = this.ensureWorker();
    if (!worker) {
      const report = analyzeLogSources(sources, config);
      return { report, stale: id !== this.latestId };
    }

    try {
      const report = await new Promise<AnalysisReport>((resolve, reject) => {
        this.pending.set(id, { resolve, reject });
        const payload: WorkerRequest = { id, sources, config };
        worker.postMessage(payload);
      });
      return { report, stale: id !== this.latestId };
    } catch {
      const report = analyzeLogSources(sources, config);
      return { report, stale: id !== this.latestId };
    }
  }

  async analyze(
    rawText: string,
    config: Partial<AnalysisConfig>
  ): Promise<{ report: AnalysisReport; stale: boolean }> {
    return this.analyzeSources([{ name: 'input.log', content: rawText }], config);
  }

  dispose(): void {
    this.pending.clear();
    this.worker?.terminate();
    this.worker = null;
  }
}
