import http from 'node:http';
import { LiveTelemetryCollector } from '../server/liveCollector.ts';

function parseArgs(argv: string[]): {
  port: number;
  host: string;
  watchFiles: string[];
  enableJournald: boolean;
} {
  let port = Number(process.env.LOGSENTINEL_AGENT_PORT ?? 4174);
  let host = process.env.LOGSENTINEL_AGENT_HOST ?? '127.0.0.1';
  const watchFiles: string[] = [];
  let enableJournald = true;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port' && argv[i + 1]) {
      port = Number(argv[++i]) || port;
    } else if (a === '--host' && argv[i + 1]) {
      host = argv[++i];
    } else if (a === '--watch' && argv[i + 1]) {
      watchFiles.push(argv[++i]);
    } else if (a === '--no-journald') {
      enableJournald = false;
    } else if (a === '-h' || a === '--help') {
      console.log(`LogSentinel Live Telemetry Agent

Usage:
  npm run agent -- [options]

Options:
  --port <number>      Listen port (default: 4174)
  --host <addr>        Bind address (default: 127.0.0.1)
  --watch <filepath>   Tail a log file in real time (repeatable)
  --no-journald        Disable systemd journalctl -f streaming
`);
      process.exit(0);
    }
  }

  return { port, host, watchFiles, enableJournald };
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  const collector = new LiveTelemetryCollector({
    watchFiles: opts.watchFiles,
    enableJournald: opts.enableJournald,
  });

  await collector.start();

  const server = http.createServer((req, res) => {
    void collector.handleHttpRequest(req, res, () => {
      res.statusCode = 404;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Use /api/health, /api/stream, /api/snapshot, /api/ingest, or /api/intel/:ip' }));
    });
  });

  server.listen(opts.port, opts.host, () => {
    console.log(`[LogSentinel Agent] Streaming real-time telemetry on http://${opts.host}:${opts.port}`);
    console.log(`  SSE Stream:   http://${opts.host}:${opts.port}/api/stream`);
    console.log(`  HTTP Ingest:  POST http://${opts.host}:${opts.port}/api/ingest`);
    if (opts.watchFiles.length > 0) {
      console.log(`  Watching:     ${opts.watchFiles.join(', ')}`);
    }
  });

  const shutdown = () => {
    collector.stop();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

void main();
