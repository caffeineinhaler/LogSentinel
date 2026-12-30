import { analyzeLogSources } from '../engine/analyzer.ts';
import type { AnalysisConfig, AnalysisReport, LogSourceInput } from '../engine/types.ts';

export interface WorkerRequest {
  id: number;
  sources: LogSourceInput[];
  config: Partial<AnalysisConfig>;
}

export type WorkerResponse =
  | { id: number; ok: true; report: AnalysisReport }
  | { id: number; ok: false; error: string };

self.addEventListener('message', (event: MessageEvent<WorkerRequest>) => {
  const { id, sources, config } = event.data;
  try {
    const report = analyzeLogSources(sources, config);
    const response: WorkerResponse = { id, ok: true, report };
    self.postMessage(response);
  } catch (err) {
    const response: WorkerResponse = {
      id,
      ok: false,
      error: err instanceof Error ? err.message : 'Unknown worker analysis error',
    };
    self.postMessage(response);
  }
});
