package api

import (
	"context"
	"slices"
	"time"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/db"
)

// chartRanges maps each range to its length. The tier follows from the
// length (AGENTS.md, "Query routing"): up to 24 h raw, up to 30 d 5-minute
// buckets, longer 1-hour buckets.
var chartRanges = map[protocol.GetAgentMetricsParamsRange]time.Duration{
	protocol.GetAgentMetricsParamsRangeN1h:  time.Hour,
	protocol.GetAgentMetricsParamsRangeN6h:  6 * time.Hour,
	protocol.GetAgentMetricsParamsRangeN24h: 24 * time.Hour,
	protocol.GetAgentMetricsParamsRangeN7d:  7 * 24 * time.Hour,
	protocol.GetAgentMetricsParamsRangeN30d: 30 * 24 * time.Hour,
	protocol.GetAgentMetricsParamsRangeN90d: 90 * 24 * time.Hour,
	protocol.GetAgentMetricsParamsRangeN1y:  365 * 24 * time.Hour,
}

// ChartSource picks the table for a range length.
func ChartSource(length time.Duration) protocol.MetricSeriesSource {
	switch {
	case length <= 24*time.Hour:
		return protocol.MetricSeriesSourceRaw
	case length <= 30*24*time.Hour:
		return protocol.MetricSeriesSourceN5m
	default:
		return protocol.MetricSeriesSourceN1h
	}
}

// defaultHeartbeatStep is the agent's default interval, used when there are
// too few raw points to measure it.
const defaultHeartbeatStep = 30

// GetAgentMetrics returns one agent's metric history for a chart.
func (s *Server) GetAgentMetrics(ctx context.Context, req GetAgentMetricsRequestObject) (GetAgentMetricsResponseObject, error) {
	q := s.q()
	exists, err := q.AgentExists(ctx, req.AgentId)
	if err != nil {
		return nil, err
	}
	if !exists {
		return GetAgentMetrics404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}

	rng := protocol.GetAgentMetricsParamsRangeN24h
	if req.Params.Range != nil {
		rng = *req.Params.Range
	}
	length, ok := chartRanges[rng]
	if !ok { // the gate validates the enum; this is the fail-closed fallback
		return GetAgentMetrics422JSONResponse{InvalidJSONResponse{Detail: "query /range: unknown range"}}, nil
	}
	now := s.now()
	since := now.Add(-length)
	out := protocol.MetricSeries{Range: string(rng), Source: ChartSource(length), From: since, To: now, Points: []protocol.MetricPoint{}}

	switch out.Source {
	case protocol.MetricSeriesSourceRaw:
		rows, err := q.ListHeartbeatsSince(ctx, db.ListHeartbeatsSinceParams{AgentID: req.AgentId, Since: since})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out.Points = append(out.Points, rawPoint(r))
		}
		out.StepSeconds = medianStep(out.Points)
	case protocol.MetricSeriesSourceN5m:
		rows, err := q.ListMetrics5mSince(ctx, db.ListMetrics5mSinceParams{AgentID: req.AgentId, Since: since})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out.Points = append(out.Points, bucketPoint(db.Metrics1h(r)))
		}
		out.StepSeconds = int((5 * time.Minute).Seconds())
	default:
		rows, err := q.ListMetrics1hSince(ctx, db.ListMetrics1hSinceParams{AgentID: req.AgentId, Since: since})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out.Points = append(out.Points, bucketPoint(r))
		}
		out.StepSeconds = int(time.Hour.Seconds())
	}
	return GetAgentMetrics200JSONResponse(out), nil
}

// rawPoint turns one heartbeat into a point. A total of zero means the agent
// could not read the source: the value is unknown, not 100 % used.
func rawPoint(r db.ListHeartbeatsSinceRow) protocol.MetricPoint {
	p := protocol.MetricPoint{T: r.ReceivedAt.UTC(), Samples: 1, Load1Avg: r.Load1, Load1Max: r.Load1}
	if r.MemTotalBytes > 0 {
		v := usedPct(r.MemTotalBytes, r.MemAvailableBytes)
		p.MemUsedPctAvg, p.MemUsedPctMax = &v, &v
	}
	if r.DiskTotalBytes > 0 {
		v := usedPct(r.DiskTotalBytes, r.DiskFreeBytes)
		free := r.DiskFreeBytes
		p.DiskUsedPctAvg, p.DiskUsedPctMax, p.DiskFreeMinBytes = &v, &v, &free
	}
	return p
}

func usedPct(total, free int64) float64 {
	return 100 * float64(total-free) / float64(total)
}

// bucketPoint turns one rollup row into a point. metrics_5m rows convert to
// db.Metrics1h: both tables have the same columns.
func bucketPoint(r db.Metrics1h) protocol.MetricPoint {
	return protocol.MetricPoint{
		T: r.Bucket.UTC(), Samples: int(r.SampleCount), Load1Avg: r.Load1Avg, Load1Max: r.Load1Max,
		MemUsedPctAvg: r.MemUsedPctAvg, MemUsedPctMax: r.MemUsedPctMax,
		DiskUsedPctAvg: r.DiskUsedPctAvg, DiskUsedPctMax: r.DiskUsedPctMax, DiskFreeMinBytes: r.DiskFreeMinBytes,
	}
}

// medianStep is the typical distance between raw points in whole seconds.
// The median ignores the long jumps across outages, which are what a chart
// should show as gaps.
func medianStep(points []protocol.MetricPoint) int {
	if len(points) < 2 {
		return defaultHeartbeatStep
	}
	steps := make([]time.Duration, 0, len(points)-1)
	for k := 1; k < len(points); k++ {
		steps = append(steps, points[k].T.Sub(points[k-1].T))
	}
	slices.Sort(steps)
	median := int(steps[len(steps)/2].Round(time.Second).Seconds())
	return max(median, 1)
}
