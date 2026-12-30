# LogSentinel — Client-Side Mini-SIEM & Threat Correlator

**LogSentinel** is a fast, configurable, zero-backend security log analyzer built for **SOSC Recruitment Round 3 (Open Innovation)**. It parses Nginx/Apache HTTP access logs, Linux OpenSSH (`auth.log`) logs, and structured JSONL logs entirely client-side inside a **Web Worker** (with a matching **Node CLI**), correlates multi-event attacks using $O(N)$ sliding windows, and generates copy-pasteable firewall block rules.

---

## Problem Statement

Developers, student teams, and small server operators routinely expose SSH and web services without a heavy SIEM stack like Splunk or ELK. When an incident happens—or when triaging suspicious `auth.log` / Nginx logs—engineers often resort to fragile `grep` one-liners that:
- Miss **double/triple URL-encoded payloads** (e.g., `%252e%252e%252fetc/passwd`),
- Fail to correlate **time-windowed brute-force bursts**, **credential stuffing across usernames**, or **post-brute-force login compromise**, and
- Upload sensitive production logs to untrusted third-party web tools.

**LogSentinel** solves this by bringing fast, deterministic threat correlation directly into the browser (zero data leaves your machine) and terminal via one shared pure TypeScript engine.

---

## Approach & Architecture

The core detection pipeline is strictly decoupled from the UI and runtime host so the exact same engine runs in:
1. **Browser Web Worker** (`src/worker/analyzer.worker.ts`) for non-blocking 60 FPS analysis of thousands of lines,
2. **Node.js CLI** (`bin/logsentinel.ts`) for terminal/pipeline log triage, and
3. **Automated Vitest Suite** (`tests/`) for deterministic unit testing in CI.

```text
Raw Logs (.log / .jsonl / stdin)
        │
        ▼
[ parser.ts ]        Auto-detects Nginx, OpenSSH auth.log, ISO syslog, JSONL + multi-pass URL decode
        │
        ├──▶ [ rules.ts ]       Stateless ReDoS-safe signatures (LFI, SQLi, RCE/JNDI, XSS, Scanners, Sudo) + Custom Rules
        │
        ├──▶ [ correlate.ts ]   O(N) sliding-window bursts (SSH Brute-Force, Credential Stuffing, L7 Flood, 4xx Recon)
        │
        ▼
[ analyzer.ts ]      Aggregates IP risk scores, UTC timeline buckets, allowlists, & security verdict
        │
        ▼
[ mitigate.ts ]      Strict IP-validated exports (UFW, Fail2Ban, Nginx, iptables, JSON)
```

---

## Key Features & Configurable Parameters

Every threshold and rule is configurable live in the UI (**Parameters & Rules** dialog), persisted locally or shared via URL query parameter (`?cfg=...`), exported as JSON, or passed via CLI flags:

| Parameter | Default | Purpose |
| :--- | :--- | :--- |
| `format` | `auto` | Force `nginx`, `ssh_auth`, `jsonl`, or `auto` per-line detection |
| `bruteForceThreshold` | `5` | Failed SSH logins required inside window to trigger alert |
| `bruteForceWindowSec` | `60` | Sliding correlation window in seconds |
| `credentialStuffingUniqueUsers` | `4` | Distinct usernames probed by one IP inside window |
| `burstThreshold` / `burstWindowSec` | `30` / `10s` | HTTP L7 rate-spike detection threshold |
| `scanner404Threshold` / `scannerWindowSec` | `8` / `60s` | Distinct `401`/`403`/`404` paths probed (directory fuzzing) |
| `autoBanScore` | `50` | Minimum IP risk score required to enter generated firewall blocklists |
| `bantimeSec` | `3600` | Fail2Ban jail ban duration in seconds |
| `allowlistIps` | `127.0.0.1, ::1` | Trusted exact IPs or IPv4 CIDRs (e.g., `10.0.0.0/8`) excluded from bans |
| `enabledRules` & `customRules` | All enabled | Toggle individual threat categories or author custom regex rules |

Includes 3 built-in sensitivity presets (**Balanced Production**, **Strict Zero-Trust**, **High-Traffic Tolerant**) plus 4 one-click sample scenarios and a **5,000-line stress benchmark**.

---

## Security & Cross-Browser Engineering

- **Zero Server Exposure:** Logs are analyzed locally in a Web Worker—no API keys, no remote uploads, no SSRF surface.
- **XSS-Safe Rendering:** Untrusted attack payloads (such as `<script>alert(1)</script>` in web logs) are rendered strictly via text nodes—zero `innerHTML` or `dangerouslySetInnerHTML`.
- **Command-Injection Prevention:** Every IP emitted by `mitigate.ts` passes strict `isValidIpLiteral` IPv4/IPv6 validation, preventing crafted log fields (`1.2.3.4; rm -rf /`) from injecting commands into generated UFW/iptables/Fail2Ban scripts.
- **ReDoS Guardrails:** Built-in rules avoid catastrophic backtracking, and user-authored custom regexes block nested quantifiers and enforce length bounds.
- **Hardened Deployment Headers (`vercel.json`):** Ships hash-based `Content-Security-Policy` (`object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `COOP`, and `CORP`.
- **Accessible & Cross-Platform UI:** Semantic landmarks, skip link, keyboard-navigable tabs and sortable tables (`Intl.Collator`), native `<dialog>` modals, container queries, and system-aware `light-dark()` theming with fallbacks across Chrome, Safari, Firefox, and Edge.

---

## Tech Stack

- **Core Engine & CLI:** TypeScript (strict mode, `erasableSyntaxOnly` for native Node execution)
- **Frontend:** React 19, Vite 8, Web Workers, Modern CSS (`tokens.css` + `app.css`)
- **Testing & CI:** Vitest 5 + GitHub Actions (`.github/workflows/ci.yml`)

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

# Pipe logs via stdin with Strict preset and CI failure exit code
cat sample.log | npm run cli -- --preset strict --fail-on-threat

# Export structured JSON report
npm run cli -- sample.log --json
```

---

## Automated Tests & CI

Run the full test suite and typecheck locally:

```bash
npm run typecheck
npm test
```

### What the Tests Check & Why They Matter

- **`tests/parser.test.ts`** — Verifies recursive multi-pass URL decoding (`%252e%252e%252f` → `../../`), graceful handling of malformed `%` sequences and corrupted log lines, `maxInputBytes` safety truncation, and rejection of spoofed non-IP fields. *Why it matters:* Attackers obfuscate payloads with double encoding and malformed lines, which must never crash the parser or slip past rules.
- **`tests/rules.test.ts`** — Verifies detection of path traversal, SQLi, XSS, JNDI RCE, and scanner User-Agents with zero false positives on normal REST URLs, plus ReDoS protection blocking nested quantifiers in custom rules. *Why it matters:* Ensures custom rules cannot freeze the browser/CLI via catastrophic regex backtracking.
- **`tests/correlate.test.ts`** — Verifies exact sliding-window timestamp boundaries (5 failures inside 60s triggers; 5 failures spaced across 100s does not), `compromise_suspected` escalation when brute-force is followed by an accepted login, credential-stuffing username counting, distinct-path 404 enumeration, and IPv4 CIDR allowlisting. *Why it matters:* Off-by-one sliding window bugs cause either alert fatigue or missed active compromises.
- **`tests/mitigate.test.ts`** — Verifies strict IPv4/IPv6 validation and confirms shell/config injection strings and allowlisted IPs are never emitted into generated UFW, Fail2Ban, Nginx, or JSON blocklists. *Why it matters:* Prevents log-spoofing attacks from turning copy-pasted firewall snippets into command execution.

Every push and pull request runs `npm run typecheck`, `npm test`, `npm run build`, and a CLI smoke check via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Deployment & Demo

- **Live Deployment:** *(Add your Vercel / Netlify / Cloudflare Pages URL after deploying `npm run build` / `dist`)*
- **Demo Video:** *(Add your short screen recording walkthrough link)*
- **Screenshots:** *(Add dashboard / parameters / mitigation export screenshots before submitting)*
