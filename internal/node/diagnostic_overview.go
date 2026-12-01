package node

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"hopx/internal/relay"
	"hopx/internal/wire"
)

func (e *Engine) probeAllRuleLinks(ctx context.Context, active *ruleRuntime, task wire.DiagnosticTask) []wire.ProbeMeasurement {
	targets := active.rule.Targets
	if len(targets) == 0 {
		return nil
	}
	type targetProbe struct {
		path   *relay.Session
		lane   ruleProbeLane
		result int
	}
	var jobs []targetProbe
	var results []wire.ProbeMeasurement
	for _, lane := range ruleProbeLanes(active) {
		pathCount := 1
		if task.ProbePaths && lane.MeasuresTarget {
			pathCount = max(1, len(lane.paths))
		}
		checks := len(targets) * pathCount
		for index := range min(checks, wire.MaxProbeMeasurements-len(results)) {
			pathIndex := index / len(targets)
			target := index % len(targets)
			measurement := wire.ProbeMeasurement{Network: lane.Network, Lane: lane.Lane, Target: target, Status: "not_run"}
			switch {
			case len(lane.paths) == 0:
				measurement.Status = "unavailable"
			case !lane.MeasuresTarget:
				measurement.Status = "unmeasured"
			default:
				if !task.ProbePaths {
					pathIndex = int((uint64(max(0, task.ProbeOffset)) + uint64(target)) % uint64(len(lane.paths)))
				}
				path := lane.paths[pathIndex]
				if task.ProbePaths {
					measurement.Exit = active.rule.Overlay[path.FirstAddress()].Device
					if pathCount > 1 {
						measurement.Path = pathIndex + 1
					}
				}
				jobs = append(jobs, targetProbe{path, lane, len(results)})
			}
			results = append(results, measurement)
		}
	}

	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	var next atomic.Int64
	var workers sync.WaitGroup
	// Small nodes reserve most connection slots for real forwarding.
	concurrency := min(len(jobs), max(1, cap(e.slots)/4), 8)
	for range concurrency {
		workers.Go(func() {
			for ctx.Err() == nil {
				index := int(next.Add(1) - 1)
				if index >= len(jobs) {
					return
				}
				job := jobs[index]
				result := &results[job.result]
				select {
				case e.slots <- struct{}{}:
				default:
					result.Status = "busy"
					continue
				}
				trace, err := probeRuleTarget(ctx, active, job.lane, job.path, targets[result.Target])
				<-e.slots
				if err == nil {
					result.Status, result.LatencyMS, result.LatencyUS = trace.Measurement()
				} else {
					var timeout net.Error
					if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
						result.Status = "timeout"
					} else {
						result.Status = "failed"
					}
				}
			}
		})
	}
	workers.Wait()
	return results
}
