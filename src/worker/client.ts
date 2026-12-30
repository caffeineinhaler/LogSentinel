import { analyzeLogs } from '../engine/analyzer.ts';
import type { AnalysisConfig, AnalysisReport } from '../engine/types.ts';
import type { WorkerRequest, WorkerResponse } from './analyzer.worker.ts';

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
      // Graceful fallback if worker execution fails in restricted environment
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
