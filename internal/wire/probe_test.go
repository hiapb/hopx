package wire

import "testing"

func TestProbeMeasurementUsesOnlyMeasuredSegments(t *testing.T) {
	timed := func(us int64) ProbeStep {
		return ProbeStep{Status: "ok", LatencyMS: us / 1000, LatencyUS: us}
	}
	carrier := timed(32160)
	tests := []struct {
		name   string
		steps  []ProbeStep
		total  *ProbeStep
		status string
		micros int64
	}{
		{"direct", []ProbeStep{timed(6390)}, nil, "ok", 6390},
		{"split", []ProbeStep{timed(1590), timed(6390)}, &carrier, "ok", 7980},
		{"chain", []ProbeStep{timed(1594), timed(6394), timed(1005)}, &carrier, "ok", 8990},
		{"sub-cent", []ProbeStep{timed(4)}, nil, "ok", 0},
		{"millisecond history", []ProbeStep{timed(1590), {Status: "ok", LatencyMS: 6}}, &carrier, "ok", 7590},
		{"missing", []ProbeStep{{Status: "unknown"}, timed(6390)}, &carrier, "unmeasured", 0},
		{"missing precision", []ProbeStep{{Status: "ok"}, timed(6390)}, &carrier, "unmeasured", 0},
		{"timeout", []ProbeStep{{Status: "unknown"}, {Status: "failed", TimedOut: true}}, &carrier, "timeout", 0},
		{"carrier failed", []ProbeStep{timed(1590), timed(6390)}, &ProbeStep{Status: "failed"}, "failed", 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trace := RouteTrace{Hops: len(test.steps) - 1, Steps: test.steps, Total: test.total}
			status, millis, micros := trace.Measurement()
			if status != test.status || millis != test.micros/1000 || micros != test.micros {
				t.Fatalf("got %s, %d ms, %d us; want %s, %d us", status, millis, micros, test.status, test.micros)
			}
		})
	}
}
