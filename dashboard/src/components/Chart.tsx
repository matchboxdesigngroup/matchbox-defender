import type {ReactElement} from "react";
import {bucketLabel} from '../format';

interface Point {
  start: number;
  auto: number;
  manual: number;
}

function niceMax(n: number) {
  if (n <= 4) return 4;
  const mag = 10 ** (String(Math.floor(n)).length - 1);
  for (const step of [1, 2, 5, 10]) if (n <= step * mag) return step * mag;
  return n;
}

/** Stacked bars (automatic, then manual) per bucket, with a tooltip per column. */
export function BlocksChart({series, bucket}: {series: Point[]; bucket: number}) {
  const width = 1200, height = 220, left = 40, bottom = 24, top = 8;
  const plotW = width - left - 8, plotH = height - bottom - top;
  const ymax = niceMax(Math.max(0, ...series.map(p => p.auto + p.manual)));
  const n = Math.max(series.length, 1);
  const slot = plotW / n;
  const barW = Math.max(2, Math.min(28, slot * 0.7));
  const labelEvery = Math.max(1, Math.floor(n / 8));
  return (
    <svg className="md-chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Blocks over time">
      <g className="grid">
        {[0, 1, 2, 3, 4].map(i => {
          const v = (ymax * i) / 4;
          const y = top + plotH - (plotH * i) / 4;
          return (
            <g key={i}>
              <line x1={left} x2={width - 8} y1={y} y2={y} />
              <text x={left - 6} y={y + 4} textAnchor="end">
                {Number.isInteger(v) ? v : v.toFixed(1)}
              </text>
            </g>
          );
        })}
      </g>
      {series.map((p, i) => {
        const x = left + i * slot + (slot - barW) / 2;
        let base = top + plotH;
        const parts: ReactElement[] = [];
        for (const [value, cls] of [[p.auto, 's1'], [p.manual, 's2']] as const) {
          if (value <= 0) continue;
          const h = (plotH * value) / ymax;
          // A 2px surface gap between stacked segments.
          const drawH = Math.max(1, h - (base < top + plotH ? 2 : 0));
          parts.push(<rect key={cls} className={cls} x={x} y={base - h} width={barW} height={drawH} rx={2} />);
          base -= h;
        }
        const label = bucketLabel(p.start, bucket);
        return (
          <g key={p.start} className="col">
            <title>{`${label}: ${p.auto} automatic, ${p.manual} manual`}</title>
            <rect className="hit" x={left + i * slot} y={top} width={slot} height={plotH} fill="transparent" />
            {parts}
            {i % labelEvery === 0 && (
              <text x={left + i * slot + slot / 2} y={height - 6} textAnchor="middle">
                {label}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

export function MiniBar({value, peak}: {value: number; peak: number}) {
  const pct = peak ? Math.max(2, Math.round((100 * value) / peak)) : 0;
  return (
    <svg className="md-minibar" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
      <rect width={pct} height={8} rx={2} />
    </svg>
  );
}
