import { useId, useState } from 'react';
import type { TimelineBucket } from '../../engine/types.ts';

interface TimelineChartProps {
  timeline: TimelineBucket[];
}

export function TimelineChart({ timeline }: TimelineChartProps) {
  const [showTable, setShowTable] = useState(false);
  const titleId = useId();

  const maxThreats = Math.max(1, ...timeline.map((b) => b.totalThreats));
  const maxEvents = Math.max(1, ...timeline.map((b) => b.totalEvents));

  const chartWidth = 720;
  const chartHeight = 200;
  const padLeft = 34;
  const padRight = 14;
  const padTop = 16;
  const padBottom = 28;
  const plotW = chartWidth - padLeft - padRight;
  const plotH = chartHeight - padTop - padBottom;

  const stepW = timeline.length > 0 ? plotW / timeline.length : plotW;
  const barW = Math.max(6, Math.min(28, stepW * 0.62));

  const totalLinePoints = timeline
    .map((b, i) => {
      const x = padLeft + i * stepW + stepW / 2;
      const y = padTop + plotH - (b.totalEvents / maxEvents) * plotH;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  return (
    <section className="panel isolated-section" aria-labelledby={titleId}>
      <div className="panel-header">
        <div>
          <h2 id={titleId}>Attack &amp; Traffic Timeline</h2>
          <p className="panel-subtitle">
            Stacked threat severity volume overlaid with normalized traffic density.
          </p>
        </div>

        {timeline.length > 0 && (
          <button
            type="button"
            className="btn btn-sm"
            aria-expanded={showTable}
            onClick={() => setShowTable((v) => !v)}
          >
            {showTable ? 'View Chart' : 'View Data Table'}
          </button>
        )}
      </div>

      {timeline.length === 0 ? (
        <p className="panel-subtitle">
          No timestamped events found to chart. Ensure log lines contain standard Nginx, syslog, or ISO timestamps.
        </p>
      ) : showTable ? (
        <div
          tabIndex={0}
          role="region"
          aria-label="Timeline bucket counts"
          className="table-wrapper"
        >
          <table className="findings-table">
            <caption className="visually-hidden">
              Threat counts per time bucket
            </caption>
            <thead>
              <tr>
                <th scope="col">Time (UTC)</th>
                <th scope="col">Events</th>
                <th scope="col">Critical</th>
                <th scope="col">High</th>
                <th scope="col">Medium</th>
                <th scope="col">Low</th>
              </tr>
            </thead>
            <tbody>
              {timeline.map((b) => (
                <tr key={b.bucketStartMs}>
                  <th scope="row">{b.label}</th>
                  <td className="tabular">{b.totalEvents}</td>
                  <td className="tabular">{b.critical}</td>
                  <td className="tabular">{b.high}</td>
                  <td className="tabular">{b.medium}</td>
                  <td className="tabular">{b.low}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <figure className="timeline-figure">
          <svg
            className="timeline-svg"
            viewBox={`0 0 ${chartWidth} ${chartHeight}`}
            role="img"
            aria-label={`Timeline chart across ${timeline.length} time buckets peaking at ${maxThreats} threats in a single window`}
          >
            <title>
              Threat severity distribution and event traffic across {timeline.length} intervals
            </title>

            {/* Horizontal grid lines */}
            {(maxThreats <= 1 ? [0, 1] : [0, 0.5, 1]).map((ratio) => {
              const y = padTop + plotH * (1 - ratio);
              const val = Math.round(maxThreats * ratio);
              return (
                <g key={ratio}>
                  <line
                    x1={padLeft}
                    y1={y}
                    x2={chartWidth - padRight}
                    y2={y}
                    stroke="var(--border-hairline)"
                    strokeDasharray={ratio === 0 ? undefined : '3 3'}
                  />
                  <text
                    x={padLeft - 6}
                    y={y + 4}
                    textAnchor="end"
                    fontSize="10"
                    fill="var(--ink-muted)"
                  >
                    {val}
                  </text>
                </g>
              );
            })}

            {/* Stacked severity bars */}
            {timeline.map((b, i) => {
              const x = padLeft + i * stepW + (stepW - barW) / 2;
              const segments: Array<{ count: number; color: string }> = [
                { count: b.low, color: 'var(--sev-low)' },
                { count: b.medium, color: 'var(--sev-medium)' },
                { count: b.high, color: 'var(--sev-high)' },
                { count: b.critical, color: 'var(--sev-critical)' },
              ];
              let currentY = padTop + plotH;

              return (
                <g key={b.bucketStartMs}>
                  {segments.map((seg, sIdx) => {
                    if (seg.count === 0) return null;
                    const h = Math.max(2, (seg.count / maxThreats) * plotH);
                    currentY -= h;
                    return (
                      <rect
                        key={sIdx}
                        x={x}
                        y={currentY}
                        width={barW}
                        height={h}
                        rx="2"
                        fill={seg.color}
                      >
                        <title>{`${b.label} UTC — ${b.totalThreats} threats (${b.critical} crit, ${b.high} high, ${b.medium} med, ${b.low} low) / ${b.totalEvents} events`}</title>
                      </rect>
                    );
                  })}
                  {(timeline.length <= 10 || i % Math.ceil(timeline.length / 6) === 0) && (
                    <text
                      x={x + barW / 2}
                      y={chartHeight - 8}
                      textAnchor="middle"
                      fontSize="10"
                      fill="var(--ink-muted)"
                    >
                      {b.label}
                    </text>
                  )}
                </g>
              );
            })}

            {/* Traffic volume trendline */}
            {timeline.length > 1 && (
              <polyline
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinejoin="round"
                strokeLinecap="round"
                opacity="0.7"
                points={totalLinePoints}
              />
            )}
          </svg>

          <figcaption className="chart-legend">
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: 'var(--sev-critical)' }} />
              Critical
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: 'var(--sev-high)' }} />
              High
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: 'var(--sev-medium)' }} />
              Medium
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: 'var(--sev-low)' }} />
              Low
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: 'var(--accent)' }} />
              Event Volume Trend
            </span>
          </figcaption>
        </figure>
      )}
    </section>
  );
}
