# LogSentinel

[![CI](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/ci.yml)
[![Deploy to GitHub Pages](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/caffeineinhaler/LogSentinel/actions/workflows/deploy-pages.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-backend, client-side Mini-SIEM and multi-format log threat correlator** powered by a pure TypeScript engine shared across a browser **Web Worker**, installable **PWA shell**, and **Node.js CLI**.

**Live App:** [https://caffeineinhaler.github.io/LogSentinel/](https://caffeineinhaler.github.io/LogSentinel/)  
**Repository:** [https://github.com/caffeineinhaler/LogSentinel](https://github.com/caffeineinhaler/LogSentinel)

---

## Problem Statement

Developers, small infrastructure teams, and student builders frequently expose SSH bastions and web APIs without running heavyweight enterprise SIEM stacks such as Splunk or ELK. Triaging raw access or authentication logs manually with ad-hoc `grep` pipelines suffers from four practical gaps:

1. **Multi-encoded obfuscation slips through** regex one-liners (e.g., double-encoded `%252e%252e%252fetc/passwd` traversal).
2. **Time-windowed campaigns go unseen** across isolated files (brute-force SSH bursts ending in login takeover, sequential IDOR scraping, or attackers pivoting from web scanning to SSH).
3. **Impact ambiguity wastes triage time** when blocked probes (`403`/`404`) look identical to potential hits (`200`/`500`).
4. **Privacy exposure** occurs when operators paste sensitive production logs containing real client IPs, JWTs, or session tokens into external hosted tools.

**LogSentinel** eliminates server uploads completely: raw `.log`, `.json`, and `.log.gz` files stream and correlate locally inside your browser CPU (via a dedicated Web Worker) or terminal at zero hosting cost.

---

## Approach & Architecture

The detection pipeline in [`src/engine/`](src/engine) is strictly isolated from browser and terminal I/O so the identical core powers every runtime surface:

```text
Multi-File Streams (.log / .jsonl / .log.gz / stdin / Chromium Live Watch)
        │
        ▼
[ parser.ts ]        Auto-detects Nginx/Apache, Cloudflare Logpush, AWS ALB, Caddy JSON,
                     OpenSSH auth.log, UFW, Apache Error, systemd journald, JSONL,
                     Custom Visual Token Maps, and multi-pass URL decoding
        │
        ├──▶ [ rules.ts ]       ReDoS-guarded signatures (SQLi, LFI, RCE/JNDI, SSRF, XSS,
        │                       Secret/JWT Leaks SEC-001, Dangerous Methods, Sudo Escalation)
        ├──▶ [ correlate.ts ]   O(N) sliding-window correlation (SSH Brute-Force + Login Takeover,
        │                       Credential Stuffing, Root Password Login, Sequential IDOR,
        │                       HTTP Flood, UFW Port Sweeps, Cross-Service Pivots) +
        │                       Statistical Zero-Day Anomaly Math (Shannon Entropy ANOM-001, 5xx ANOM-002)
        ▼
[ analyzer.ts / ipIntel.ts ]    Posture Verdict, Plain-English Brief, Offline Tor/Cloud ASN Tags,
                                Per-IP Kill-Chain Dossier, Interactive Timeline Buckets
        │
        ▼
[ mitigate.ts / reportExport.ts ]
                                Self-Lockout IP Checker + Validated UFW, Fail2Ban, Cloudflare WAF,
                                Nginx, .htaccess, Safe Fix/Rollback (.sh), SARIF v2.1, Markdown & Redacted Logs
```

---

## Key Capabilities

| Area | Implemented Features |
| :--- | :--- |
| **Log Ingestion & Parsing** | Multi-file correlation, browser-native `.log.gz` decompression (`DecompressionStream`), 50 MB streaming guard, 9+ auto-detected formats, zero-regex **Visual Format Mapper**, and Chromium **Live Watch** tailing |
| **Threat & Anomaly Detection** | Sliding-window SSH compromise detection, credential stuffing, sequential IDOR probing, leaked secrets/JWTs, cross-service IP pivots across files, and zero-day Shannon-entropy + 5xx burst scoring |
| **Triage Workspace** | Focused 3-view layout (**Overview** · **Investigate** · **Respond & History**), `Urgent Only` impact filter, **Guided View** (`Fix:` hints + 3-step checklist) vs. **SOC Technical** (MITRE ATT&CK + scores), **Attacker Kill-Chain Dossier**, and `⌘K` Command Palette |
| **Mitigation & Safety** | **Self-Lockout Checker** (warns before blocking your admin IP), path/rule false-positive suppression, **UFW / Fail2Ban / Cloudflare WAF / Nginx / `.htaccess` / iptables**, plus interactive `--dry-run` `remediate.sh` & `rollback.sh` scripts |
| **Standards, History & Themes** | Private IndexedDB run history with **2-Run Diff Comparison**, **SARIF v2.1**, **Markdown**, **Slack/Discord Webhook JSON**, **Privacy-Redacted `.log`**, Print/PDF, PWA offline caching, and **6 Open-Source Light/Dark Themes** |

---

## Security & Reliability Design

- **Zero External Telemetry or Uploads:** All parsing, analysis, and IndexedDB history stay inside the client origin (`0` external API calls).
- **XSS-Safe UI:** Untrusted payloads from logs (such as reflected `<script>` strings) render strictly through React text nodes without `innerHTML` or `dangerouslySetInnerHTML`.
- **Command-Injection Prevention:** Every IP emitted by [`src/engine/mitigate.ts`](src/engine/mitigate.ts) passes strict IPv4/IPv6 syntax validation (`isValidIpLiteral`), rejecting crafted strings such as `1.2.3.4; rm -rf /`.
- **ReDoS Guardrails:** Custom regex authoring blocks nested quantifiers and caps expression length with live sandbox feedback.
- **Hardened Static Edge Delivery:** Designed to serve purely static pre-built assets on edge CDNs (GitHub Pages / Cloudflare Pages / Vercel with SHA-256 CSP headers in [`vercel.json`](vercel.json)) so traffic spikes never exhaust server memory or incur compute costs.

---

## Screenshots & CLI Output

### Web Studio (`1280×986` Overview & Remediation Studio + `390×844` Mobile)

| Overview Studio | Respond, Mitigation & Run Diff | Mobile (`390px`) |
| :---: | :---: | :---: |
| ![LogSentinel Overview](docs/screenshots/overview-desktop.png) | ![LogSentinel Respond & History](docs/screenshots/respond-desktop.png) | ![LogSentinel Mobile](docs/screenshots/overview-mobile.png) |

### CLI Triage Output

```text
$ npm run cli -- samples/nginx-access.log samples/auth.log --mitigate cloudflare
LogSentinel Report | Verdict: COMPROMISE_SUSPECTED | Format: mixed | Analyzed 22/22 lines in 6.19ms
Threats: 24 (Urgent: 5, Crit: 3, High: 6, Med: 9, Low: 6) | Flagged IPs: 4 | Recommended Bans: 4

Top Findings:
  [CRITICAL] auth.log:L1 | 45.155.205.91 | SSH Brute-Force Followed by Login Success (T1110.001)
  [CRITICAL] nginx-access.log:L12 | 198.51.100.77 | SQL Injection Probe (UNION / Boolean / Timing) (T1190)
  [CRITICAL] nginx-access.log:L14 | 91.240.118.29 | Command Injection / JNDI RCE Attempt (T1059)

Generated Mitigation Rules:
(ip.src in {185.220.101.44 45.155.205.91 198.51.100.77 91.240.118.29})
```

---

## Tech Stack

- **Core Engine & CLI:** TypeScript (`strict`, `erasableSyntaxOnly` for native Node execution)
- **Frontend:** React 19, Vite 8, Web Workers, CSS Custom Properties & Container Queries, PWA Service Worker
- **Storage & Decompression:** Browser `IndexedDB` (with `localStorage` fallback), native `DecompressionStream('gzip')`
- **Verification & CI:** Vitest 5, React Testing Library, `jsdom`, GitHub Actions CI + GitHub Pages CD

---

## Getting Started

**Prerequisites:** Node.js `>= 22.12` (tested on Node `26.15.0`) and npm.

### 1. Run the Web Studio Locally

```bash
git clone https://github.com/caffeineinhaler/LogSentinel.git
cd LogSentinel
npm install
npm run dev
```

Build and preview the production bundle:

```bash
npm run build
npm run preview
```

### 2. Run the Node.js CLI

```bash
# Correlate included sample logs and emit Cloudflare WAF rules
npm run cli -- samples/nginx-access.log samples/auth.log --mitigate cloudflare

# Generate interactive safe fix (--dry-run) and emergency rollback scripts
npm run cli -- samples/nginx-access.log --mitigate remediate_sh > remediate.sh
npm run cli -- samples/nginx-access.log --mitigate rollback_sh > rollback.sh

# Live-tail a log file in real time
npm run cli -- /var/log/nginx/access.log --watch --mitigate ufw

# Export SARIF v2.1 security JSON or redact sensitive IPs & JWT/password leaks
npm run cli -- samples/cloudflare-edge.json --sarif > logsentinel.sarif.json
npm run cli -- samples/cloudflare-edge.json --redact > safe-share.log

# Pipe logs via stdin in CI and fail (exit code 2) if active threats exist
cat samples/auth.log | npm run cli -- --preset strict --fail-on-threat --markdown
```

---

## Automated Tests & Continuous Integration

Run the full typecheck, test suite (**6 suites, 27 tests**), and production build locally:

```bash
npm run typecheck
npm test
npm run build
```

### Test Coverage & Purpose

| Test Suite | What It Verifies | Why It Matters |
| :--- | :--- | :--- |
| [`tests/parser.test.ts`](tests/parser.test.ts) | Multi-pass URL decoding (`%252e%252e%252f`), Nginx/SSH/UFW/Cloudflare/AWS ALB/Caddy/Apache Error/`journald` parsing, `custom_mapper`, multi-file attribution, `maxInputBytes` bounds | Prevents obfuscated payloads or noisy unknown lines from bypassing detection or crashing streams |
| [`tests/rules.test.ts`](tests/rules.test.ts) | SQLi, LFI, XSS, JNDI RCE, SSRF, HTTP `200`/`500` impact escalation, `SEC-001` secrets, `METH-001` HTTP methods, suppression, ReDoS nested quantifier rejection | Separates blocked reconnaissance from backend exposure and stops catastrophic regex backtracking |
| [`tests/correlate.test.ts`](tests/correlate.test.ts) | Exact sliding-window brute-force bounds, compromise escalation, IDOR scraping, direct root SSH login, multi-file pivots, UFW port sweeps, `ANOM-001` entropy & `ANOM-002` 5xx spikes, offline IP intelligence | Eliminates off-by-one sliding window noise and validates zero-day + cross-service detection logic |
| [`tests/mitigate.test.ts`](tests/mitigate.test.ts) | Strict IPv4/IPv6 validation, UFW/Fail2Ban/Cloudflare/Nginx/`.htaccess`/`remediate_sh`/`rollback_sh` generation, `checkSelfLockout` safety warning | Guarantees spoofed log strings cannot inject shell or firewall syntax into copied commands |
| [`tests/reportExport.test.ts`](tests/reportExport.test.ts) | Offline IP scope classification, narrative summaries, Markdown brief, SARIF v2.1 schema, Webhook JSON, IP/JWT/password redaction | Verifies standards interoperability and ensures shared sample logs scrub private tokens cleanly |
| [`tests/ui.test.tsx`](tests/ui.test.tsx) | XSS-safe `<mark>` payload rendering, 3-view workspace navigation, Guided/SOC toggle, palette/theme switching, toggletips, checklist, Kill-Chain modal, 5-step tour, `⌘K` palette, 2-run history diff | Confirms UI reactivity, accessibility semantics, and script-injection safety on every build |

Every push and pull request runs [`ci.yml`](.github/workflows/ci.yml) (`typecheck`, `test`, `build`, CLI smoke test on `samples/`), and pushes to `main` automatically publish the static bundle to GitHub Pages via [`deploy-pages.yml`](.github/workflows/deploy-pages.yml).

---

## Repository Structure

```text
├── .github/workflows/   # Automated CI checks & GitHub Pages zero-cost CDN deploy
├── bin/                 # Standalone Node.js CLI wrapper sharing core engine
├── docs/screenshots/    # Captured desktop & mobile UI verification previews
├── public/              # Static icon, PWA manifest, and offline service worker
├── samples/             # Ready-to-drop demo logs (Nginx, SSH, Cloudflare, UFW, .log.gz)
├── src/
│   ├── data/            # Built-in attack simulation scenarios & 5k-line generator
│   ├── engine/          # Pure TS parser, rules, sliding-window correlator, IP intel, exports
│   ├── storage/         # Client-side IndexedDB analysis history store
│   ├── ui/              # React 19 3-view components, modals, Command Palette, theme tokens
│   └── worker/          # Off-thread Web Worker analyzer + progressive .gz file reader
└── tests/               # 27 Vitest unit & React Testing Library integration tests
```

---

## License

Released under the [MIT License](LICENSE).
