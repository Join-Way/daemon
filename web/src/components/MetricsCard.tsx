import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { MetricPoint, MetricRange } from "@/api/client";
import { api, UnauthorizedError } from "@/api/client";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { MetricChart } from "./MetricChart";

const RANGES: MetricRange[] = ["1h", "6h", "24h", "7d", "30d", "90d", "1y"];
const SOURCE_LABEL = { raw: "every heartbeat", "5m": "5-minute averages", "1h": "hourly averages" };
const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

const pickLoad = (p: MetricPoint): [number, number] => [p.load1_avg, p.load1_max];
const pickMem = (p: MetricPoint): [number | null, number | null] => [
  p.mem_used_pct_avg,
  p.mem_used_pct_max,
];
const pickDisk = (p: MetricPoint): [number | null, number | null] => [
  p.disk_used_pct_avg,
  p.disk_used_pct_max,
];
const pct = (v: number) => `${Math.round(v)}%`;

/** Load, memory and disk of one server over a chosen range. */
export function MetricsCard({ token, id, cpus }: { token: string; id: string; cpus: number }) {
  const [range, setRange] = useState<MetricRange>("24h");
  const series = useQuery({
    queryKey: ["metrics", token, id, range],
    queryFn: ({ signal }) => api.agentMetrics(token, id, range, signal),
    refetchInterval: 60_000,
    retry,
  });
  const s = series.data;
  return (
    <Card>
      <CardHeader>
        <CardTitle>History</CardTitle>
        <CardDescription>
          {s
            ? `${SOURCE_LABEL[s.source]}; the line is the average, the band reaches the peak. Breaks mean no data.`
            : "Loading…"}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <fieldset className="flex flex-wrap gap-1" aria-label="Time range">
          {RANGES.map((r) => (
            <Button
              key={r}
              size="sm"
              variant={r === range ? "default" : "outline"}
              aria-pressed={r === range}
              onClick={() => setRange(r)}
            >
              {r}
            </Button>
          ))}
        </fieldset>
        {series.isError && (
          <p className="text-muted-foreground text-sm">Could not load: {series.error.message}</p>
        )}
        {s && (
          <div className="grid gap-6 lg:grid-cols-3">
            <MetricChart
              title="Load (1 min)"
              points={s.points}
              pick={pickLoad}
              from={s.from}
              to={s.to}
              stepSeconds={s.step_seconds}
              yMax={cpus || 1}
              format={(v) => v.toFixed(2)}
              reference={cpus ? { value: cpus, label: `${cpus} CPUs` } : undefined}
            />
            <MetricChart
              title="Memory used"
              points={s.points}
              pick={pickMem}
              from={s.from}
              to={s.to}
              stepSeconds={s.step_seconds}
              yMax={100}
              format={pct}
            />
            <MetricChart
              title="Disk used"
              points={s.points}
              pick={pickDisk}
              from={s.from}
              to={s.to}
              stepSeconds={s.step_seconds}
              yMax={100}
              format={pct}
            />
          </div>
        )}
      </CardContent>
    </Card>
  );
}
