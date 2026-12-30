import { useId, useState } from 'react';
import type { TimelineBucket } from '../../engine/types.ts';

interface TimelineChartProps {
  timeline: TimelineBucket[];
  selectedBucket: TimelineBucket | null;
  onSelectBucket: (bucket: TimelineBucket | null) => void;
}

export function TimelineChart({
  timeline,
  selectedBucket,
  onSelectBucket,
}: TimelineChartProps) {
  const [showTable, setShowTable] = useState(false);
  const [hoveredBucket, setHoveredBucket] = useState<TimelineBucket | null>(null);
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

  const activeInspect = hoveredBucket ?? selectedBucket;

  return (
    <section
      className="panel isolated-section"
      data-tour="timeline"
      aria-labelledby={titleId}
    >
      <div className="panel-header">
        <div>
          <h2 id={titleId}>3. Attack &amp; Traffic Timeline</h2>
          <p className="panel-subtitle">
            Click or activate any time bar to filter the Findings table to that window.
          </p>
        </div>

        <div className="header-actions no-print">
          {selectedBucket && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onSelectBucket(null)}
            >
              Clear Window ({selectedBucket.label})
            </button>
          )}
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

            {timeline.map((b, i) => {
              const x = padLeft + i * stepW + (stepW - barW) / 2;
              const isSelected = selectedBucket?.bucketStartMs === b.bucketStartMs;
              const segments: Array<{ count: number; color: string }> = [
                { count: b.low, color: 'var(--sev-low)' },
                { count: b.medium, color: 'var(--sev-medium)' },
                { count: b.high, color: 'var(--sev-high)' },
                { count: b.critical, color: 'var(--sev-critical)' },
              ];
              let currentY = padTop + plotH;

              return (
                <g
                  key={b.bucketStartMs}
                  className="timeline-bar-group"
                  role="button"
                  tabIndex={0}
                  aria-pressed={isSelected}
                  aria-label={`Filter time bucket ${b.label} UTC: ${b.totalThreats} threats across ${b.totalEvents} events`}
                  onMouseEnter={() => setHoveredBucket(b)}
                  onMouseLeave={() => setHoveredBucket(null)}
                  onFocus={() => setHoveredBucket(b)}
                  onBlur={() => setHoveredBucket(null)}
                  onClick={() => onSelectBucket(isSelected ? null : b)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelectBucket(isSelected ? null : b);
                    }
                  }}
                >
                  <rect
                    x={padLeft + i * stepW}
                    y={padTop}
                    width={stepW}
                    height={plotH}
                    fill={isSelected ? 'var(--accent-tint)' : 'transparent'}
                    rx="3"
                  />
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
                      />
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

            {timeline.length > 1 && (
              <polyline
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinejoin="round"
                strokeLinecap="round"
                opacity="0.7"
                points={totalLinePoints}
                pointerEvents="none"
              />
            )}
          </svg>

          <div className="timeline-bucket-bar">
            {activeInspect ? (
              <span className="tabular">
                <strong>{activeInspect.label} UTC</strong> &mdash;{' '}
                {activeInspect.totalThreats} threats ({activeInspect.critical} crit,{' '}
                {activeInspect.high} high, {activeInspect.medium} med, {activeInspect.low} low)
                across {activeInspect.totalEvents} log events
              </span>
            ) : (
              <span style={{ color: 'var(--ink-secondary)' }}>
                Hover, focus, or tap a time bar to inspect counts and filter findings.
              </span>
            )}
          </div>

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
