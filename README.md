# LogSentinel

[![CI](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/ci.yml)
[![Deploy to GitHub Pages](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/deploy-pages.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Real-time log threat detection and system telemetry tool** that runs directly on your machine or in your browser — with zero external log uploads.

- **Live Web App:** [https://caffeineinhaler.github.io/LogSentinel/](https://caffeineinhaler.github.io/LogSentinel/)
- **Source Code:** [https://github.com/caffeineinhaler/LogSentinel](https://github.com/caffeineinhaler/LogSentinel)

---

## Why LogSentinel?

Checking raw Linux SSH, firewall, or web access logs by hand with `grep` is slow and easy to get wrong:

- **Obfuscated payloads hide attacks** (e.g., double-encoded `%252e%252e%252fetc/passwd` or Base64/JWT payloads).
- **Multi-step attacks span multiple files** (for example: SSH brute-force followed by a successful login or pivoting from web recon to SSH).
- **Noise hides real risk** when blocked `404` scans look the same as `200`/`500` responses that actually reached your app.
- **Online paste tools leak secrets** by sending private IPs, tokens, and internal logs to third-party servers.

LogSentinel keeps your logs on your own device and turns raw files or live streams into clear findings and ready-to-run firewall rules.

---

## How the Workspace Is Organized (6 Pages)

1. **`Overview` (`/`)** — Shows the overall status, ingests log files (`.log`, `.json`, `.log.gz`), or loads optional offline test fixtures. Starts cleanly in standby with no fabricated metrics until real data is connected.
2. **`Live` (`/live`)** — Connects to a local collector (`npm run agent`), tails Linux `systemd-journald` and kernel `/proc/net/{tcp,udp}` sockets, receives live HTTP/SSE/WebSocket logs, and tracks real event-per-second (EPS) arrival rates.
3. **`Threats` (`/threats`)** — Lists plain-English findings and remediation steps alongside a built-in **Payload Decoder** (multi-pass URL unescape, Base64/JWT inspection, Shannon entropy, and SHA-256 hashing).
4. **`Intel` (`/intel`)** — Extracts offending IPs, attacked paths, User-Agents, and redacted secret leaks, with opt-in live Shodan InternetDB, RDAP ASN, and reverse DNS lookups for public IPs.
5. **`Firewall` (`/firewall`)** — Generates validated block rules (`UFW`, `Fail2Ban`, `Cloudflare WAF`, `Nginx`, `.htaccess`, `iptables`, safe fix/rollback `.sh` scripts), compares saved scan snapshots, and exports **STIX 2.1**, **SARIF**, Markdown, JSON, and redacted logs.
6. **`Rules` (`/rules`)** — Tunes detection thresholds, tests custom regex signatures with ReDoS protection against active logs, maps unknown delimited log schemas visually, and manages allowlists.

---

## Quick Start

**Requirements:** Node.js `>= 22.12` and npm.

### 1. Run Locally with Real-Time Host Telemetry

```bash
git clone https://github.com/caffeineinhaler/LogSentinel.git
cd LogSentinel
npm install
npm run dev
```

Open the local URL printed by Vite. When running locally, LogSentinel automatically connects to `/api/stream` to monitor readable host logs (`journalctl`, `/proc/net` sockets, and any HTTP events pushed to `/api/ingest`).

### 2. Run the Standalone Collector Agent (Optional)

Tail a specific log file or ship events from another service on port `4174`:

```bash
npm run agent -- --watch /var/log/nginx/access.log
```

Stream any live log lines into it via HTTP:

```bash
curl -X POST http://127.0.0.1:4174/api/ingest \
  -H "Content-Type: text/plain" \
  --data-binary @samples/nginx-access.log
```

### 3. Run the Command-Line Scanner

```bash
# Correlate web + SSH logs and generate Cloudflare WAF rules
npm run cli -- samples/nginx-access.log samples/auth.log --mitigate cloudflare

# Watch a live file in the terminal
npm run cli -- /var/log/auth.log --watch --mitigate ufw

# Export SARIF v2.1 security findings or scrub secrets from logs
npm run cli -- samples/cloudflare-edge.json --sarif > report.sarif.json
npm run cli -- samples/cloudflare-edge.json --redact > safe.log
```

### 4. Ready-to-Upload Demo Files (`samples/demo/`)

Drag any file below onto **Overview → Files & Live** on the website:

| File | Scenario | Expected Verdict |
| :--- | :--- | :--- |
| [`01-healthy-baseline.log`](samples/demo/01-healthy-baseline.log) | Clean Nginx & public-key SSH traffic | `Clean` (`0` threats) |
| [`02-ssh-takeover-breach.log`](samples/demo/02-ssh-takeover-breach.log) | SSH brute-force → takeover + `sudo` failure | `Breach Suspected` (`3` threats) |
| [`03-web-exploit-jwt-obfuscated.log`](samples/demo/03-web-exploit-jwt-obfuscated.log) | Double-encoded LFI, SQLi, JNDI RCE, SSRF, Base64 + JWT | `Under Attack` (`12` threats) |
| [`04-cloudflare-idor-graphql.json`](samples/demo/04-cloudflare-idor-graphql.json) | Cloudflare IDOR scraping + `/graphql` introspection probe | `Low Risk` (`2` threats) |
| [`05a-multi-file-web.log`](samples/demo/05a-multi-file-web.log) + [`05b-multi-file-ssh-ufw.log`](samples/demo/05b-multi-file-ssh-ufw.log) | Upload both together for multi-service pivot detection | `Breach Suspected` (`5` threats) |
| [`06-custom-pipe-format.log`](samples/demo/06-custom-pipe-format.log) | Pipe-delimited custom logs for **Rules → Schema Mapper** | Maps & flags leaks |
| [`07-compressed-web-breach.log.gz`](samples/demo/07-compressed-web-breach.log.gz) | Native gzip log archive streamed directly in browser | `Under Attack` (`12` threats) |

---

## Preview

| Overview (`/`) | Live System Monitor (`/live`) |
| :---: | :---: |
| ![LogSentinel Overview](docs/screenshots/overview-desktop.png) | ![LogSentinel Live Monitor](docs/screenshots/live-desktop.png) |

| Threats & Payload Decoder (`/threats`) | Mobile Layout (`390px`) |
| :---: | :---: |
| ![LogSentinel Threats](docs/screenshots/threats-desktop.png) | ![LogSentinel Mobile](docs/screenshots/overview-mobile.png) |

---

## Security & Privacy Design

- **Private by default:** File parsing, analysis, and history run locally in your browser or local agent.
- **No external calls unless requested:** Live Shodan/RDAP lookups only run when clicked on public IPs; private and RFC-reserved addresses stay local.
- **Hardened mitigation output:** Every generated firewall IP passes strict IPv4/IPv6 syntax validation to prevent command injection.
- **XSS and ReDoS protection:** Log snippets render through safe React text nodes (no `innerHTML`), and custom regex rules reject nested quantifiers.

---

## Tests & Continuous Integration

Run typechecking, automated tests (**7 suites, 29 tests**), and the production build:

```bash
npm run typecheck
npm test
npm run build
```

| Suite | Coverage |
| :--- | :--- |
| [`tests/parser.test.ts`](tests/parser.test.ts) | Multi-pass URL decoding, Nginx/SSH/UFW/Cloudflare/AWS ALB/Caddy/Apache/`journald` parsing, custom schema mapping |
| [`tests/rules.test.ts`](tests/rules.test.ts) | SQLi, LFI, XSS, RCE, SSRF, exposed secrets, HTTP status escalation, and ReDoS guardrails |
| [`tests/correlate.test.ts`](tests/correlate.test.ts) | Sliding-window SSH compromise bursts, IDOR enumeration, multi-file pivots, entropy/5xx anomalies |
| [`tests/collector.test.ts`](tests/collector.test.ts) | Linux `/proc/net/tcp` socket decoding and live `POST /api/ingest` -> `/api/snapshot` correlation |
| [`tests/mitigate.test.ts`](tests/mitigate.test.ts) | Self-lockout safety checks and injection-safe firewall script generation |
| [`tests/reportExport.test.ts`](tests/reportExport.test.ts) | STIX 2.1 IOC bundles, SARIF v2.1, Markdown, log redaction, Base64/JWT forensics decoder |
| [`tests/ui.test.tsx`](tests/ui.test.tsx) | XSS safety, Standby startup state, 6-page URL navigation, live injection, theme & command palette |

Every push runs [`ci.yml`](.github/workflows/ci.yml) (`typecheck`, `test`, `build`, CLI smoke tests), and merges to `main` automatically publish static pages to GitHub Pages via [`deploy-pages.yml`](.github/workflows/deploy-pages.yml).

---

## Project Layout

```text
├── .github/workflows/   # CI test checks and GitHub Pages deployment
├── bin/                 # Standalone CLI scanner and host collector entrypoint
├── docs/screenshots/    # UI screenshots
├── public/              # Static icon, manifest, and offline cache worker
├── samples/             # Bundled test fixtures & ready-to-upload demo pack (samples/demo/)
├── server/              # Real-time Linux collector, /proc/net socket reader & OSINT proxy
├── src/
│   ├── data/            # Validation scenarios
│   ├── engine/          # Isomorphic parser, rules, correlator, decoder, STIX/SARIF exports
│   ├── storage/         # Local IndexedDB run history
│   ├── ui/              # Multi-page React components, router & Open-Source theme tokens
│   └── worker/          # Off-thread Web Worker & live SSE/WS client
└── tests/               # 29 Vitest + React Testing Library tests
```

---

## License

MIT — see [LICENSE](LICENSE).
