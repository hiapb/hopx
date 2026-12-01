package node

import (
	"testing"

	"hopx/internal/relay"
	"hopx/internal/wire"
)

func TestProbeOverviewMeasuresEveryTargetAndLane(t *testing.T) {
	engine := NewEngine("127.0.0.1", 4, 16)
	defer engine.Close()
	active := &ruleRuntime{
		rule: wire.Forward{Rule: wire.Rule{Protocol: "both", BackupPath: []int64{2},
			Targets: []string{tcpEcho(t, 'a'), freeTCP(t)}}},
		primary: []*relay.Session{{}}, backup: []*relay.Session{{}},
	}
	results := engine.probeAllRuleLinks(t.Context(), active, wire.DiagnosticTask{ProbeAll: true, ProbePaths: true})
	if len(results) != 4 || len(engine.slots) != 0 {
		t.Fatalf("expected both targets per TCP lane and all slots released: %+v", results)
	}
	for _, result := range results {
		want := "ok"
		if result.Target == 1 {
			want = "failed"
		}
		if result.Network == "udp" {
			t.Errorf("UDP echo was disabled: %+v", result)
		}
		if result.Status != want {
			t.Errorf("%+v, want %s", result, want)
		}
	}
	for range cap(engine.slots) {
		engine.slots <- struct{}{}
	}
	defer func() {
		for range cap(engine.slots) {
			<-engine.slots
		}
	}()
	for _, result := range engine.probeAllRuleLinks(t.Context(), active, wire.DiagnosticTask{ProbeAll: true}) {
		if result.Network == "tcp" && result.Status != "busy" {
			t.Errorf("full forwarding capacity should report busy: %+v", result)
		}
	}
}
