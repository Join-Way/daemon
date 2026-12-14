import { type PointerEvent, useId, useMemo, useState } from "react";
import type { MetricPoint } from "@/api/client";

/** A point is cut off from the previous one when more than this many steps lie between them. */
const GAP_STEPS = 2.5;

const W = 600;
const H = 140;

export type Reference = { value: number; label: string };

type Datum = { t: number; avg: number; max: number; samples: number };

/**
 * Splits points into runs with no gap between neighbours. A missing
 * heartbeat or bucket is an outage and must show as a break, never as a
 * line drawn across it (ADR-0004: gaps are data).
 */
export function splitRuns<T extends { t: number }>(
  points: T[],
  stepMs: number,
  gapSteps = GAP_STEPS,
): T[][] {
  const runs: T[][] = [];
  let run: T[] = [];
  for (const p of points) {
    const prev = run[run.length - 1];
    if (prev && p.t - prev.t > stepMs * gapSteps) {
      runs.push(run);
      run = [];
    }
    run.push(p);
  }
  if (run.length) runs.push(run);
  return runs;
}

function nearest(data: Datum[], t: number): Datum | null {
  let best: Datum | null = null;
  for (const d of data) {
    if (!best || Math.abs(d.t - t) < Math.abs(best.t - t)) best = d;
  }
  return best;
}

const timeFmt = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});

/**
 * One metric over time: the average as a 2px line, the bucket maximum as a
 * faint band above it, breaks where data is missing, a crosshair with the
 * values under the pointer, and an optional dashed reference line.
 */
export function MetricChart({
  title,
  points,
  pick,
  from,
  to,
  stepSeconds,
  yMax,
  format,
  reference,
}: {
  title: string;
  points: MetricPoint[];
  pick: (p: MetricPoint) => [number | null, number | null];
  from: string;
  to: string;
  stepSeconds: number;
  yMax: number;
  format: (v: number) => string;
  reference?: Reference;
}) {
  const clipId = useId();
  const [hover, setHover] = useState<Datum | null>(null);
  const t0 = new Date(from).getTime();
  const t1 = new Date(to).getTime();
  const data = useMemo(() => {
    const out: Datum[] = [];
    for (const p of points) {
      const [avg, max] = pick(p);
      if (avg === null) continue;
      out.push({ t: new Date(p.t).getTime(), avg, max: max ?? avg, samples: p.samples });
    }
    return out;
  }, [points, pick]);
  const top = Math.max(yMax, reference?.value ?? 0, ...data.map((d) => d.max)) || 1;
  const x = (t: number) => ((t - t0) / (t1 - t0 || 1)) * W;
  const y = (v: number) => H - (v / top) * H;
  const runs = splitRuns(data, stepSeconds * 1000);
  const latest = data[data.length - 1];

  function onMove(e: PointerEvent<SVGSVGElement>) {
    const box = e.currentTarget.getBoundingClientRect();
    const t = t0 + ((e.clientX - box.left) / box.width) * (t1 - t0);
    setHover(nearest(data, t));
  }

  return (
    <figure className="flex flex-col gap-1">
      <figcaption className="flex items-baseline justify-between text-sm">
        <span className="font-medium">{title}</span>
        <span className="text-muted-foreground tabular-nums text-xs" aria-live="polite">
          {hover
            ? `${timeFmt.format(hover.t)} · avg ${format(hover.avg)}${hover.samples > 1 ? ` · max ${format(hover.max)}` : ""}`
            : latest
              ? `latest ${format(latest.avg)} · axis 0–${format(top)}`
              : "no data in this range"}
        </span>
      </figcaption>
      <div className="relative">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          className="metric-chart h-32 w-full touch-none overflow-visible"
          role="img"
          aria-label={`${title}, ${data.length} points`}
          onPointerMove={onMove}
          onPointerLeave={() => setHover(null)}
        >
          <defs>
            <clipPath id={clipId}>
              <rect x="0" y="-2" width={W} height={H + 4} />
            </clipPath>
          </defs>
          {[0.25, 0.5, 0.75].map((f) => (
            <line
              key={f}
              x1="0"
              x2={W}
              y1={H * f}
              y2={H * f}
              className="stroke-border"
              vectorEffect="non-scaling-stroke"
            />
          ))}
          <line
            x1="0"
            x2={W}
            y1={H}
            y2={H}
            className="stroke-border"
            vectorEffect="non-scaling-stroke"
          />
          <g clipPath={`url(#${clipId})`}>
            {runs.map((run) => {
              const first = run[0];
              if (!first) return null;
              return (
                <g key={first.t}>
                  {run.some((d) => d.max > d.avg) && (
                    <polygon
                      className="metric-band"
                      points={[
                        ...run.map((d) => `${x(d.t)},${y(d.max)}`),
                        ...[...run].reverse().map((d) => `${x(d.t)},${y(d.avg)}`),
                      ].join(" ")}
                    />
                  )}
                  {run.length > 1 && (
                    <polyline
                      className="metric-line"
                      fill="none"
                      vectorEffect="non-scaling-stroke"
                      points={run.map((d) => `${x(d.t)},${y(d.avg)}`).join(" ")}
                    />
                  )}
                </g>
              );
            })}
          </g>
          {reference && reference.value <= top && (
            <line
              x1="0"
              x2={W}
              y1={y(reference.value)}
              y2={y(reference.value)}
              className="stroke-muted-foreground"
              strokeWidth="1.5"
              strokeDasharray="6 4"
              vectorEffect="non-scaling-stroke"
            />
          )}
          {hover && (
            <line
              x1={x(hover.t)}
              x2={x(hover.t)}
              y1="0"
              y2={H}
              className="stroke-muted-foreground"
              vectorEffect="non-scaling-stroke"
            />
          )}
        </svg>
        {runs
          .filter((run) => run.length === 1)
          .map(([d]) =>
            d ? (
              // A lone point has no line to show it; an HTML dot keeps it round
              // and 8px wide although the SVG is stretched.
              <span
                key={d.t}
                aria-hidden
                className="metric-dot pointer-events-none absolute size-2 -translate-x-1/2 -translate-y-1/2 rounded-full"
                style={{ left: `${(x(d.t) / W) * 100}%`, top: `${(y(d.avg) / H) * 100}%` }}
              />
            ) : null,
          )}
        {reference && reference.value <= top && (
          <span
            className={`text-muted-foreground bg-card absolute right-0 px-1 text-[10px] ${
              y(reference.value) / H < 0.2 ? "" : "-translate-y-full"
            }`}
            style={{ top: `${(y(reference.value) / H) * 100}%` }}
          >
            {reference.label}
          </span>
        )}
      </div>
      <div className="text-muted-foreground flex justify-between text-[10px] tabular-nums">
        <span>{timeFmt.format(t0)}</span>
        <span>{timeFmt.format(t1)}</span>
      </div>
    </figure>
  );
}

/** A time slot without data is omitted by the server, so one missing slot is a gap. */
const SPARK_GAP_STEPS = 1.5;

/**
 * A small unlabelled trend line: no axes and no hover, so the value it shows
 * must be written next to it. Breaks mean no data.
 */
export function Sparkline({
  points,
  from,
  to,
  stepSeconds,
  floor = 0,
  label,
  className = "h-6 w-24",
}: {
  points: { t: number; v: number }[];
  from: number;
  to: number;
  stepSeconds: number;
  /** The smallest top of the y axis, so a flat low line stays low. */
  floor?: number;
  label: string;
  className?: string;
}) {
  const top = Math.max(floor, ...points.map((p) => p.v)) || 1;
  // Each point sits in the middle of its slot.
  const x = (t: number) => ((t + stepSeconds * 500 - from) / (to - from || 1)) * 100;
  const y = (v: number) => 22 - (v / top) * 20;
  return (
    <svg
      viewBox="0 0 100 24"
      preserveAspectRatio="none"
      className={className}
      role="img"
      aria-label={label}
    >
      {splitRuns(points, stepSeconds * 1000, SPARK_GAP_STEPS).map((run) => (
        <polyline
          key={run[0]?.t}
          className="metric-line"
          fill="none"
          vectorEffect="non-scaling-stroke"
          // A lone point is a zero-length line: its round caps draw a dot.
          points={(run.length === 1 ? [...run, ...run] : run)
            .map((p) => `${x(p.t)},${y(p.v)}`)
            .join(" ")}
        />
      ))}
    </svg>
  );
}
