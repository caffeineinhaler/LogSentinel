import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';
import { LiveTelemetryCollector } from './server/liveCollector.ts';

const MPA_ROUTES = ['live', 'threats', 'intel', 'firewall', 'rules'] as const;

function logSentinelMultiPageAndLivePlugin(): Plugin {
  let collector: LiveTelemetryCollector | null = null;
  let distDir = resolve(process.cwd(), 'dist');

  const attachMiddleware = (
    middlewares: {
      use: (
        fn: (
          req: import('node:http').IncomingMessage,
          res: import('node:http').ServerResponse,
          next: () => void
        ) => void
      ) => void;
    },
    httpServer: import('node:http').Server | import('node:http2').Http2SecureServer | null
  ) => {
    if (process.env.VITE_DISABLE_LIVE_AGENT === 'true') return;
    if (!collector) {
      collector = new LiveTelemetryCollector({ enableJournald: true });
      void collector.start();
    }

    middlewares.use((req, res, next) => {
      const urlPath = req.url ?? '/';
      if (urlPath.includes('/api/') && collector) {
        void collector.handleHttpRequest(req, res, next);
        return;
      }
      next();
    });

    if (httpServer) {
      httpServer.once('close', () => {
        collector?.stop();
        collector = null;
      });
    }
  };

  return {
    name: 'logsentinel-live-and-mpa',
    configResolved(cfg) {
      distDir = resolve(cfg.root, cfg.build.outDir);
    },
    configureServer(server) {
      attachMiddleware(server.middlewares, server.httpServer);
    },
    configurePreviewServer(server) {
      attachMiddleware(server.middlewares, server.httpServer);
    },
    closeBundle() {
      const rootIndex = join(distDir, 'index.html');
      if (!existsSync(rootIndex)) return;
      const html = readFileSync(rootIndex, 'utf8');

      // Generate 404.html + static sub-route entrypoints preserving exact inline script CSP hash
      writeFileSync(join(distDir, '404.html'), html, 'utf8');

      const nestedHtml = html
        .replace('href="./favicon.svg"', 'href="../favicon.svg"')
        .replace('href="./manifest.webmanifest"', 'href="../manifest.webmanifest"');

      for (const route of MPA_ROUTES) {
        const subDir = join(distDir, route);
        mkdirSync(subDir, { recursive: true });
        writeFileSync(join(subDir, 'index.html'), nestedHtml, 'utf8');
      }
    },
  };
}

export default defineConfig({
  base: process.env.VITE_BASE_PATH || '/',
  plugins: [react(), logSentinelMultiPageAndLivePlugin()],
  worker: {
    format: 'es',
  },
  build: {
    target: 'es2022',
    sourcemap: false,
  },
});
