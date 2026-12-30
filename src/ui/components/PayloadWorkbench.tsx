import { useEffect, useId, useMemo, useState } from 'react';
import { decodePayloadForensics, sha256Hex } from '../../engine/forensics.ts';

interface PayloadWorkbenchProps {
  inputText: string;
  onChangeInput: (val: string) => void;
}

export function PayloadWorkbench({ inputText, onChangeInput }: PayloadWorkbenchProps) {
  const headingId = useId();
  const fieldId = useId();
  const [sha256, setSha256] = useState<string>('...');

  const decoded = useMemo(() => decodePayloadForensics(inputText), [inputText]);

  useEffect(() => {
    let active = true;
    if (!inputText) {
      setSha256('—');
      return;
    }
    void sha256Hex(inputText).then((hash) => {
      if (active) setSha256(hash);
    });
    return () => {
      active = false;
    };
  }, [inputText]);

  return (
    <section className="panel" aria-labelledby={headingId}>
      <div className="panel-header">
        <div>
          <h2 id={headingId}>Payload Decoder &amp; Forensics</h2>
          <p className="panel-subtitle">
            Multi-pass URL unescape, Base64/JWT inspection, Shannon entropy, and SHA-256 verification.
          </p>
        </div>
        <div className="meta-badges">
          <span className="scope-tag tabular">{decoded.byteLength} bytes</span>
          <span className="scope-tag tabular">H(X): {decoded.entropyBitsPerChar} bits/char</span>
        </div>
      </div>

      <div style={{ display: 'grid', gap: '0.85rem' }}>
        <div>
          <label htmlFor={fieldId} className="visually-hidden">
            Payload or raw log string to decode
          </label>
          <textarea
            id={fieldId}
            className="text-input mono"
            rows={2}
            value={inputText}
            onChange={(e) => onChangeInput(e.target.value)}
            placeholder="Select 'Decode' on any finding above, or paste obfuscated URL / Base64 / JWT / RCE input..."
          />
        </div>

        {inputText.trim() !== '' && (
          <div style={{ display: 'grid', gap: '0.7rem' }}>
            <div className="sample-strip">
              <span className="scope-tag mono" title="SHA-256 digest">
                SHA-256: {sha256.slice(0, 24)}…
              </span>
              {decoded.suspiciousIndicators.map((ind) => (
                <span key={ind} className="sev-pill sev-high">
                  {ind}
                </span>
              ))}
            </div>

            <div className="decoder-grid">
              <div className="decoder-cell">
                <strong>Multi-Pass URL Unescaped</strong>
                <pre className="code-block">{decoded.unescaped}</pre>
              </div>

              {decoded.base64Matches.length > 0 && (
                <div className="decoder-cell">
                  <strong>Decoded Base64 Segments ({decoded.base64Matches.length})</strong>
                  <pre className="code-block">
                    {decoded.base64Matches
                      .map((b) => `${b.encoded.slice(0, 28)}… -> ${b.decoded}`)
                      .join('\n')}
                  </pre>
                </div>
              )}

              {decoded.jwt && (
                <div className="decoder-cell">
                  <strong>Decoded JWT Token (Signature {decoded.jwt.signaturePresent ? 'Present' : 'Unsigned'})</strong>
                  <pre className="code-block">
                    {JSON.stringify(
                      { header: decoded.jwt.header, claims: decoded.jwt.claims },
                      null,
                      2
                    )}
                  </pre>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
