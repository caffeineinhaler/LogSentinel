import { useEffect, useId, useRef } from 'react';

interface HowItWorksDialogProps {
  open: boolean;
  onClose: () => void;
}

export function HowItWorksDialog({ open, onClose }: HowItWorksDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const headingId = useId();

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    else if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      className="app-dialog"
      aria-labelledby={headingId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
    >
      <div className="dialog-shell">
        <div className="dialog-head">
          <div>
            <h1 id={headingId}>How LogSentinel Analyzes Logs</h1>
            <p className="panel-subtitle">
              100% local in your browser &mdash; fast, private, and customizable.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="dialog-body">
          <ol className="how-steps">
            <li>
              <strong>1. Multi-Format Parsing &amp; Recursive URL Decoding</strong>
              <p>
                Auto-detects Nginx/Apache HTTP logs, Linux OpenSSH <code>auth.log</code>, UFW
                firewall logs, and JSONL streams. URLs are decoded recursively up to 3 passes so
                obfuscated payloads like <code>%252e%252e%252f</code> cannot sneak past filters.
              </p>
            </li>
            <li>
              <strong>2. ReDoS-Safe Signature Matching &amp; HTTP Outcome Context</strong>
              <p>
                Linear-time rules catch SQLi, XSS, LFI, Command Injection, SSRF/Cloud Metadata, and
                automated scanners, boosting priority when a payload returns HTTP <code>200</code>{' '}
                or <code>500</code> instead of being blocked with <code>403</code>/<code>404</code>.
              </p>
            </li>
            <li>
              <strong>3. O(N) Sliding-Window Behavior Correlation</strong>
              <p>
                Tracks events per IP across configurable time windows to distinguish accidental typos
                from SSH brute-force bursts, multi-user credential stuffing, L7 floods, and port sweeps.
              </p>
            </li>
            <li>
              <strong>4. IP Risk Scoring &amp; Injection-Safe Blocklists</strong>
              <p>
                Combines severity weights with allowlist/CIDR filtering and strict IPv4/IPv6 syntax
                validation before generating UFW, Fail2Ban, Nginx, or iptables rules.
              </p>
            </li>
          </ol>
        </div>

        <div className="dialog-foot">
          <button type="button" className="btn btn-primary" onClick={onClose}>
            Got It
          </button>
        </div>
      </div>
    </dialog>
  );
}
