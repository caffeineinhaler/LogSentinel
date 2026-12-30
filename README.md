# LogSentinel — Client-Side Mini-SIEM & Threat Correlator

**LogSentinel** is a fast, configurable, zero-backend security log analyzer built for **SOSC Recruitment Round 3 (Open Innovation)**. It parses Nginx/Apache HTTP access logs, Linux OpenSSH (`auth.log`), Linux UFW firewall logs, and JSONL streams entirely client-side inside a **Web Worker** (with a matching **Node CLI**), translates findings into a plain-English incident story, and generates injection-safe firewall block rules.

---

## Problem Statement

Developers, student teams, and small server operators routinely expose SSH and web services without a heavy SIEM stack like Splunk or ELK. When triaging suspicious logs, engineers often resort to fragile `grep` one-liners that:
- Miss **double/triple URL-encoded payloads** (e.g., `%252e%252e%252fetc/passwd`),
- Fail to correlate **time-windowed brute-force bursts**, **credential stuffing**, **firewall port sweeps**, or **post-brute-force login compromise**,
- Hide whether an exploit payload was blocked (`403/404`) or actually hit the application (`200/500`), and
- Force users to upload sensitive logs to untrusted third-party web tools.

**LogSentinel** solves this by running deterministic threat correlation locally in your browser (zero data leaves your machine) and terminal via one shared pure TypeScript engine.

---

## Approach & Architecture

The core detection pipeline is strictly decoupled from the UI and runtime host so the exact same engine powers:
1. **Browser Web Worker** ([`src/worker/analyzer.worker.ts`](src/worker/analyzer.worker.ts)) + progressive file streaming (`file.stream()`, up to 50 MB) for non-blocking 60 FPS analysis,
2. **Node.js CLI** ([`bin/logsentinel.ts`](bin/logsentinel.ts)) for terminal/CI log triage, and
3. **Automated Vitest Suite** ([`tests/`](tests)) covering both security engine edge cases and React UI interactions.

```text
Raw Logs (.log / .jsonl / stdin / 50MB stream)
        │
        ▼
[ parser.ts ]        Auto-detects Nginx, OpenSSH auth.log, UFW [UFW BLOCK], ISO syslog, JSONL + multi-pass decode
        │
        ├──▶ [ rules.ts ]       ReDoS-safe rules (LFI, SQLi, RCE/JNDI, SSRF, XSS, Scanners, Sudo) + HTTP 200/500 boost
        │
        ├──▶ [ correlate.ts ]   O(N) sliding-window bursts (SSH Brute-Force, Stuffing, L7 Flood, 4xx Recon, UFW Sweep)
        │
        ▼
[ analyzer.ts ]      Plain-English Incident Narrative, MITRE ATT&CK tags, IP scope, Timeline buckets, Verdict
        │
        ▼
[ mitigate.ts / reportExport.ts ]  IP-validated UFW/Fail2Ban/Nginx/iptables rules + Markdown & Print/PDF briefs
```

---

## Key Features & Configurable Parameters

Every threshold and rule is configurable live in the UI (**Parameters & Rules** dialog with paired sliders + live threat/ban impact preview), persisted locally or shared via URL query parameter (`?cfg=...`), exported as JSON, or passed via CLI flags:

| Parameter | Default | Purpose |
| :--- | :--- | :--- |
| `format` | `auto` | Force `nginx`, `ssh_auth`, `ufw`, `jsonl`, or `auto` per-line detection |
| `bruteForceThreshold` | `5` | Failed SSH logins required inside window to trigger alert |
| `bruteForceWindowSec` | `60` | Sliding correlation window in seconds |
| `credentialStuffingUniqueUsers` | `4` | Distinct usernames probed by one IP inside window |
| `burstThreshold` / `burstWindowSec` | `30` / `10s` | HTTP L7 rate-spike detection threshold |
| `scanner404Threshold` / `scannerWindowSec` | `8` / `60s` | Distinct `401`/`403`/`404` URIs or UFW ports probed |
| `autoBanScore` | `50` | Minimum IP risk score required to enter generated firewall blocklists |
| `bantimeSec` | `3600` | Fail2Ban jail ban duration in seconds |
| `allowlistIps` | `127.0.0.1, ::1` | Trusted exact IPs or IPv4 CIDRs (e.g., `10.0.0.0/8`) excluded from bans |
| `enabledRules` & `customRules` | All enabled | Toggle categories, load starter templates, and live-test regexes in sandbox |

### User-Friendly UX Highlights
- **Plain-English Incident Brief & Guided View:** Translates technical alerts into plain sentences, concrete `Fix:` remediation hints, and a 3-step triage checklist—reserving dense MITRE ATT&CK / rule-ID / IP-scope badges for **SOC Technical** view.
- **6 Open-Source Light & Dark Themes:** Includes **Cupertino**, **GitHub**, **Catppuccin** (Latte/Mocha), **Nord** (Snow/Polar Night), **Tokyo Night** (Day/Night), and **Rosé Pine** (Dawn/Main) with `System / Light / Dark` mode persistence and zero-FOUC loading.
- **4-Step Interactive Tour & Beginners' Helpers:** Includes `Take 30s Tour`, inline `?` toggletips, copyable *"Where to grab server logs"* Linux commands, and safety/undo instructions before running firewall rules.
- **Safe Payload Highlighting & Interactive Timeline:** Safely highlights matched attack strings (`<mark>`), maps findings to **MITRE ATT&CK** IDs in SOC view, lets you click any timeline spike or severity chip to filter, and saves baseline snapshots to compare parameter deltas.
- **One-Click Reports:** Export **Markdown Incident Briefs (`.md`)**, **Print / Save PDF** (`@media print` layout), **JSON reports**, or copyable **UFW / Fail2Ban / Nginx / iptables** rules.

---

## Security & Cross-Browser Engineering

- **Zero Server Exposure:** Logs are analyzed locally in a Web Worker—no API keys, no remote uploads, no SSRF surface.
- **XSS-Safe Rendering:** Untrusted attack payloads (such as `<script>alert(1)</script>` in web logs) are rendered strictly via React text nodes—zero `innerHTML` or `dangerouslySetInnerHTML`.
- **Command-Injection Prevention:** Every IP emitted by [`mitigate.ts`](src/engine/mitigate.ts) passes strict `isValidIpLiteral` IPv4/IPv6 validation, preventing crafted log fields (`1.2.3.4; rm -rf /`) from injecting commands into generated UFW/iptables/Fail2Ban scripts.
- **ReDoS Guardrails:** Built-in rules avoid catastrophic backtracking, and user-authored custom regexes block nested quantifiers and enforce length bounds.
- **Hardened Deployment Headers ([`vercel.json`](vercel.json)):** Ships hash-based `Content-Security-Policy` (`object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `COOP`, and `CORP`.
- **Accessible & Cross-Platform UI:** Semantic landmarks, skip link, keyboard-navigable tabs and sortable tables (`Intl.Collator`), native `<dialog>` modals, container queries, native `<progress>` & range sliders, and system-aware `light-dark()` theming with fallbacks across Chrome, Safari, Firefox, and Edge.

---

## Tech Stack

- **Core Engine & CLI:** TypeScript (strict mode, `erasableSyntaxOnly` for native Node execution)
- **Frontend:** React 19, Vite 8, Web Workers, Modern CSS (`tokens.css` + `app.css`)
- **Testing & CI:** Vitest 5, React Testing Library, jsdom, GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))

---

## Running Locally

**Prerequisites:** Node.js `>= 22.12` (tested on Node `26.15.0`) and npm.

```bash
# 1. Install dependencies
npm install

# 2. Start the development server
npm run dev

# 3. Build for production & preview
npm run build
npm run preview
```

### Using the CLI

```bash
# Analyze a log file and print UFW firewall commands
npm run cli -- /path/to/access_or_auth.log --mitigate ufw

# Pipe logs via stdin and generate an Executive Markdown Incident Brief
cat sample.log | npm run cli -- --preset strict --markdown

# CI / cron mode: exit with code 2 if active threats are detected
npm run cli -- access.log --fail-on-threat --json
```

---

## Automated Tests & CI

Run the full test suite and typecheck locally:

```bash
npm run typecheck
npm test
```

### What the Tests Check & Why They Matter

- **[`tests/parser.test.ts`](tests/parser.test.ts)** — Verifies recursive multi-pass URL decoding (`%252e%252e%252f` → `../../`), UFW kernel log parsing, capture of unparsed line samples, `maxInputBytes` safety truncation, and rejection of spoofed non-IP fields. *Why it matters:* Obfuscated payloads and corrupted lines must never crash the parser or slip past rules.
- **[`tests/rules.test.ts`](tests/rules.test.ts)** — Verifies detection of SSRF cloud metadata probes, path traversal, SQLi, XSS, JNDI RCE, HTTP `200/500` severity escalation vs `403` blocks, zero false positives on normal REST URLs, and ReDoS protection blocking nested quantifiers in custom rules. *Why it matters:* Distinguishes actual backend risk from harmless probes and prevents regex freezing.
- **[`tests/correlate.test.ts`](tests/correlate.test.ts)** — Verifies exact sliding-window timestamp boundaries (5 failures inside 60s triggers; 5 failures spaced across 100s does not), `compromise_suspected` escalation when brute-force is followed by an accepted login, credential stuffing, distinct-path 404 enumeration, UFW port sweeps, and IPv4 CIDR allowlisting. *Why it matters:* Off-by-one sliding window bugs cause either alert fatigue or missed active compromises.
- **[`tests/mitigate.test.ts`](tests/mitigate.test.ts)** — Verifies strict IPv4/IPv6 validation and confirms shell/config injection strings and allowlisted IPs are never emitted into generated UFW, Fail2Ban, Nginx, or JSON blocklists. *Why it matters:* Prevents log-spoofing attacks from turning copy-pasted firewall snippets into command execution.
- **[`tests/reportExport.test.ts`](tests/reportExport.test.ts)** — Verifies offline IP scope classification (`loopback`, `private_lan`, `documentation`, `public`), plain-English narrative generation, and Executive Markdown report formatting.
- **[`tests/ui.test.tsx`](tests/ui.test.tsx)** — Verifies XSS-safe rendering of `<script>` tags inside `<mark>`, scenario switching, Guided/SOC view switching, calm Clean Baseline cards, open-source palette & Light/Dark/System switching, clickable KPI filters, `?` toggletips, triage checklist, and the 4-step interactive tour.

Every push and pull request runs `npm run typecheck`, `npm test`, `npm run build`, and a CLI smoke check via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Deployment & Demo

- **Live Deployment:** *(Add your Vercel / Netlify / Cloudflare Pages URL after deploying `npm run build` / `dist`)*
- **Demo Video:** *(Add your short screen recording walkthrough link)*
- **Screenshots:** *(Add dashboard / parameters / mitigation export screenshots before submitting)*
