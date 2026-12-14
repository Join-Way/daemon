package api

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/db"
)

// sparklineSlots is how many points a sparkline has at most.
const sparklineSlots = 48

// GetSparklines returns a short history of every agent from the rollups, with
// one query for all of them.
func (s *Server) GetSparklines(ctx context.Context, req GetSparklinesRequestObject) (GetSparklinesResponseObject, error) {
	rng := protocol.GetSparklinesParamsRangeN24h
	if req.Params.Range != nil {
		rng = *req.Params.Range
	}
	length := 24 * time.Hour
	if rng == protocol.GetSparklinesParamsRangeN7d {
		length = 7 * 24 * time.Hour
	}
	// Slots are aligned to the Unix epoch, so they do not move between two
	// requests; the last one is the slot that contains now.
	step := int64((length / sparklineSlots).Seconds())
	to := time.Unix((s.now().Unix()/step+1)*step, 0).UTC()
	from := to.Add(-length)

	q := s.q()
	ids, err := q.ListAgentIDs(ctx)
	if err != nil {
		return nil, err
	}
	var rows []db.Sparkline5mRow
	if length <= 24*time.Hour {
		rows, err = q.Sparkline5m(ctx, db.Sparkline5mParams{StepSeconds: float64(step), FromTime: from, ToTime: to})
	} else {
		var hourly []db.Sparkline1hRow
		hourly, err = q.Sparkline1h(ctx, db.Sparkline1hParams{StepSeconds: float64(step), FromTime: from, ToTime: to})
		for _, r := range hourly {
			rows = append(rows, db.Sparkline5mRow(r))
		}
	}
	if err != nil {
		return nil, err
	}

	points := map[uuid.UUID][]protocol.SparklinePoint{}
	for _, r := range rows {
		points[r.AgentID] = append(points[r.AgentID], protocol.SparklinePoint{
			T:              r.Slot.UTC(),
			Load1Avg:       r.Load1Sum / r.Samples,
			MemUsedPctAvg:  weighted(r.MemSum, r.MemSamples),
			DiskUsedPctAvg: weighted(r.DiskSum, r.DiskSamples),
		})
	}
	agents := make([]protocol.Sparkline, 0, len(ids))
	for _, id := range ids {
		p := points[id]
		if p == nil {
			p = []protocol.SparklinePoint{}
		}
		agents = append(agents, protocol.Sparkline{AgentId: id.String(), Points: p})
	}
	return GetSparklines200JSONResponse{
		Range: string(rng), StepSeconds: int(step), From: from, To: to, Agents: agents,
	}, nil
}

// weighted is sum/weight, or nil when no sample carried the value.
func weighted(sum, weight float64) *float64 {
	if weight == 0 {
		return nil
	}
	v := sum / weight
	return &v
}
