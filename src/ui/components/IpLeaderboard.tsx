import { useId } from 'react';
import { IP_SCOPE_LABEL } from '../../engine/config.ts';
import type { IpSummary } from '../../engine/types.ts';

interface IpLeaderboardProps {
  ipSummaries: IpSummary[];
  autoBanScore: number;
  selectedIp: string;
  onSelectIp: (ip: string) => void;
  onToggleAllowlist: (ip: string) => void;
}

export function IpLeaderboard({
  ipSummaries,
  autoBanScore,
  selectedIp,
  onSelectIp,
  onToggleAllowlist,
}: IpLeaderboardProps) {
  const titleId = useId();
  const flaggedOrNotable = ipSummaries.filter(
    (s) => s.threatCount > 0 || s.allowlisted
  );

  return (
    <aside className="panel isolated-section" aria-labelledby={titleId}>
      <div className="panel-header">
        <div>
          <h2 id={titleId}>Source IP Risk Leaderboard</h2>
          <p className="panel-subtitle">
            Auto-ban export applies when risk score &ge; <span className="tabular">{autoBanScore}</span>
          </p>
        </div>
        {selectedIp && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onSelectIp('')}
          >
            Clear IP Filter
          </button>
        )}
      </div>

      {flaggedOrNotable.length === 0 ? (
        <p className="panel-subtitle">
          No flagged IP addresses detected under the current thresholds.
        </p>
      ) : (
        <ul className="ip-list">
          {flaggedOrNotable.slice(0, 25).map((item) => {
            const isSelected = selectedIp === item.ip;
            return (
              <li
                key={item.ip}
                className="ip-row"
                style={
                  isSelected
                    ? { borderColor: 'var(--accent)', background: 'var(--accent-tint)' }
                    : undefined
                }
              >
                <div className="ip-row-top">
                  <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '0.4rem' }}>
                    <button
                      type="button"
                      className="ip-address-btn"
                      onClick={() => onSelectIp(isSelected ? '' : item.ip)}
                      aria-pressed={isSelected}
                      title="Filter findings by this IP"
                    >
                      {item.ip}
                    </button>
                    {item.ipScope && (
                      <span className="scope-tag">{IP_SCOPE_LABEL[item.ipScope]}</span>
                    )}
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    {item.allowlisted ? (
                      <span className="allowlist-tag">Allowlisted</span>
                    ) : (
                      <span className={`sev-pill sev-${item.maxSeverity}`}>
                        Score {item.riskScore}
                      </span>
                    )}
                  </div>
                </div>

                <div className="ip-row-meta">
                  <span className="tabular">
                    {item.threatCount} threats &middot; {item.totalEvents} events
                    {item.recommendedBan ? ' · Ban Recommended' : ''}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost no-print"
                    onClick={() => onToggleAllowlist(item.ip)}
                  >
                    {item.allowlisted ? 'Unallowlist' : 'Allowlist'}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}
