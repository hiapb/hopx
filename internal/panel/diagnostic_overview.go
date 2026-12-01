package panel

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"hopx/internal/wire"
)

const (
	maxDiagnosticChecks = 128
	maxOverviewChecks   = 96
	maxProbeOverviews   = 8
)

type probeOverviewMeasurement struct {
	wire.ProbeMeasurement
	ExitName string `json:"exitName,omitempty"`
}

type probeOverviewRow struct {
	Number       int                        `json:"number"`
	Name         string                     `json:"name"`
	Region       string                     `json:"region,omitempty"`
	CountryCode  string                     `json:"countryCode,omitempty"`
	Status       string                     `json:"status"`
	Measurements []probeOverviewMeasurement `json:"measurements,omitempty"`
	Omitted      int                        `json:"omitted,omitempty"`
}

type probeOverviewJob struct {
	row           probeOverviewRow
	device        int64
	source        string
	revision      string
	routeNames    map[string]string
	udpProbe      bool
	allPaths      bool
	primaryRouted bool
	backupRouted  bool
	haProxy       bool
	expected      int
}

func newProbeOverviewJob(entry entryDiagnostic, device wire.Device, forward wire.Forward, revision string, sharedTLS, allPaths, udpProbe bool, names map[string]string) probeOverviewJob {
	status := entry.Status
	if status == "running" {
		switch {
		case sharedTLS:
			status = "unsupported"
		case forward.Protocol == "udp" && !udpProbe:
			status = "no_probe"
		case !device.AcceptLinkProbe:
			status = "upgrade"
		default:
			status = "pending"
		}
	}
	job := probeOverviewJob{row: probeOverviewRow{Number: entry.Number, Name: entry.Name, Region: entry.Region, CountryCode: entry.CountryCode, Status: status},
		device: device.ID, source: device.ProbeHistorySource, revision: revision, allPaths: allPaths, udpProbe: udpProbe,
		primaryRouted: forward.UsesOverlay() || len(forward.Path) > 0, backupRouted: len(forward.BackupPath) > 0, haProxy: forward.HAProxy}
	if status != "pending" {
		return job
	}
	if allPaths {
		job.routeNames = probeRouteNames(forward, names)
	}
	for _, network := range []string{"tcp", "udp"} {
		if (forward.Protocol != network && forward.Protocol != "both") || (network == "udp" && !udpProbe) {
			continue
		}
		paths := 1
		if allPaths && !(network == "tcp" && forward.HAProxy) {
			paths = max(1, len(forward.Routes))
		}
		if len(forward.BackupPath) > 0 && !(network == "tcp" && forward.HAProxy) {
			if allPaths {
				paths += max(1, len(forward.Backup))
			} else {
				paths++
			}
		}
		job.expected += paths * len(forward.Targets)
	}
	return job
}

func (s *Server) serveProbeOverview(w http.ResponseWriter, r *http.Request, rule int64, targets []string, lineName string, jobs []probeOverviewJob, send func(any)) {
	s.mu.Lock()
	if s.probeOverviews >= maxProbeOverviews {
		s.mu.Unlock()
		fail(w, http.StatusTooManyRequests, "延迟探测请求过多，请稍后重试")
		return
	}
	s.probeOverviews++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.probeOverviews--
		s.mu.Unlock()
	}()

	rows := make([]probeOverviewRow, len(jobs))
	ready := make([]int, 0, len(jobs))
	for index, job := range jobs {
		rows[index] = job.row
		if job.row.Status == "pending" {
			ready = append(ready, index)
		}
	}
	initial := map[string]any{"nodes": rows, "targets": targets}
	if lineName != "" {
		initial["lineName"] = lineName
	}
	send(initial)
	ctx := r.Context()
	updates := make(chan probeOverviewRow, min(len(ready), maxOverviewChecks))
	var next atomic.Int64
	var workers sync.WaitGroup
	for range cap(updates) {
		workers.Go(func() {
			for ctx.Err() == nil {
				index := int(next.Add(1) - 1)
				if index >= len(ready) {
					return
				}
				row := s.runProbeOverviewJob(ctx, rule, targets, jobs[ready[index]])
				select {
				case updates <- row:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	go func() {
		workers.Wait()
		close(updates)
	}()
	for row := range updates {
		send(map[string]any{"node": row})
	}
	send(map[string]bool{"done": true})
}

func (s *Server) runProbeOverviewJob(ctx context.Context, rule int64, targets []string, job probeOverviewJob) probeOverviewRow {
	row := job.row
	task := wire.DiagnosticTask{ID: token(), RuleID: rule, Revision: job.revision, ProbeSamples: 1,
		ProbeOffset: time.Now().Unix(), ProbeAll: true, ProbePaths: job.allPaths}
	result, _, status := s.waitManualProbe(ctx, job.device, task, job.source, nil)
	switch status {
	case http.StatusTooManyRequests:
		row.Status = "busy"
	case http.StatusServiceUnavailable:
		row.Status = "delivery_timeout"
	case http.StatusOK:
		switch result.RuleStatus {
		case "busy", "syncing", "inactive":
			row.Status = result.RuleStatus
		case "running":
			row.Status = "measured"
			row.Measurements = overviewMeasurements(targets, job, result)
			row.Omitted = max(0, job.expected-len(row.Measurements))
			if len(result.Measurements) == 0 && (len(row.Measurements) == 0 || row.Omitted > 0) {
				row.Status = "partial_legacy"
			}
		default:
			row.Status = "unmeasured"
		}
	default:
		row.Status = "timeout"
	}
	return row
}

func overviewMeasurements(targets []string, job probeOverviewJob, result wire.DiagnosticResult) []probeOverviewMeasurement {
	measurements := result.Measurements
	if len(measurements) > wire.MaxProbeMeasurements {
		return nil
	}
	if len(measurements) == 0 {
		for _, lane := range boundedProbeLinks(result.Links, 1) {
			for _, trace := range lane.Traces {
				target := slices.Index(targets, trace.Target)
				if target < 0 {
					continue
				}
				status, latency, precise := trace.Measurement()
				if status == "ok" && !lane.MeasuresTarget {
					status, latency, precise = "unmeasured", 0, 0
				}
				measurements = append(measurements, wire.ProbeMeasurement{Network: lane.Network, Lane: lane.Lane,
					Target: target, Exit: trace.Exit, ExitKey: trace.ExitKey, Status: status, LatencyMS: latency, LatencyUS: precise, SegmentSum: true})
			}
		}
	}
	rows := make([]probeOverviewMeasurement, 0, len(measurements))
	type probeKey struct {
		network, lane string
		target, path  int
	}
	seen := make(map[probeKey]bool, len(measurements))
	for _, measurement := range measurements {
		if !slices.Contains([]string{"tcp", "udp"}, measurement.Network) || (measurement.Network == "udp" && !job.udpProbe) ||
			!slices.Contains([]string{"primary", "backup"}, measurement.Lane) ||
			measurement.Target < 0 || measurement.Target >= len(targets) || measurement.Path < 0 || measurement.Path > wire.MaxProbeMeasurements ||
			len(measurement.ExitKey) > 16 ||
			measurement.LatencyMS < 0 || measurement.LatencyMS > wire.MaxProbeLatencyMS ||
			!validProbePrecision(measurement.LatencyMS, measurement.LatencyUS) ||
			!slices.Contains([]string{"ok", "timeout", "failed", "unavailable", "unmeasured", "restricted", "busy", "not_run"}, measurement.Status) {
			continue
		}
		if measurement.Status == "ok" && !measurement.SegmentSum {
			switch {
			case measurement.Lane == "backup" && job.backupRouted,
				measurement.Lane == "primary" && job.primaryRouted && !(measurement.Network == "tcp" && job.haProxy):
				measurement.Status, measurement.LatencyMS, measurement.LatencyUS = "upgrade", 0, 0
			case measurement.LatencyMS == 0 && measurement.LatencyUS == 0:
				measurement.Status = "unmeasured"
			}
		}
		exitName := job.routeNames[measurement.ExitKey]
		measurement.Exit = 0
		measurement.ExitKey = ""
		if !job.allPaths {
			measurement.Path = 0
		}
		key := probeKey{measurement.Network, measurement.Lane, measurement.Target, measurement.Path}
		if !seen[key] {
			seen[key] = true
			rows = append(rows, probeOverviewMeasurement{measurement, exitName})
		}
	}
	return rows
}
