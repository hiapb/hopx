package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestOverviewUsesSegmentSumDuringNodeUpgrade(t *testing.T) {
	targets := []string{"example.org:443"}
	job := probeOverviewJob{primaryRouted: true}
	old := wire.ProbeMeasurement{Network: "tcp", Lane: "primary", Status: "ok", LatencyMS: 32, LatencyUS: 32160}
	got := overviewMeasurements(targets, job, wire.DiagnosticResult{Measurements: []wire.ProbeMeasurement{old}})
	if len(got) != 1 || got[0].Status != "upgrade" || got[0].LatencyUS != 0 {
		t.Fatalf("old carrier timing was reported as a segment sum: %+v", got)
	}
	got = overviewMeasurements(targets, probeOverviewJob{primaryRouted: true, haProxy: true}, wire.DiagnosticResult{Measurements: []wire.ProbeMeasurement{old}})
	if len(got) != 1 || got[0].Status != "ok" || got[0].LatencyUS != 32160 {
		t.Fatalf("HAProxy direct timing was lost: %+v", got)
	}
	trace := wire.RouteTrace{Hops: 1, Target: targets[0], Total: &wire.ProbeStep{Status: "ok", Phase: "forward_connect", LatencyMS: 32},
		Steps: []wire.ProbeStep{{Status: "ok", LatencyMS: 1, LatencyUS: 1590}, {Status: "ok", LatencyMS: 6, LatencyUS: 6390}}}
	got = overviewMeasurements(targets, job, wire.DiagnosticResult{Links: []wire.LinkProbe{{
		Network: "tcp", Lane: "primary", MeasuresTarget: true, Traces: []wire.RouteTrace{trace},
	}}})
	if len(got) != 1 || got[0].Status != "ok" || got[0].LatencyUS != 7980 {
		t.Fatalf("trace did not produce the sum of its segments: %+v", got)
	}
}

func TestProbeOverviewStreamsAllEntrancesIndependently(t *testing.T) {
	const password = "overview-test-password"
	const online = 48
	panel, err := Open(Options{Database: filepath.Join(t.TempDir(), "panel.db"), AdminPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	server := httptest.NewServer(panel.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 6 * time.Second}
	base := server.URL + "/api"
	testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": password}, 200, nil)
	subscribeTestAdmin(t, client, base)
	var group wire.DeviceGroup
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "overview entrance", Kind: "entry", Ratio: 1000}, 200, &group)
	var rule wire.Rule
	testRequest(t, client, "POST", base+"/rules", nil, wire.Rule{Name: "overview", Entry: group.ID, Enabled: true,
		Targets: []string{"127.0.0.1:443", "127.0.0.1:444"}}, 200, &rule)
	config, err := panel.nodeConfig(group.ID)
	if err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= online+1; id++ {
		key := digest(fmt.Sprintf("test-node-%d", id))
		if _, err := panel.db.Exec("INSERT INTO devices(id,group_id,token,registration) VALUES(?,?,?,?)",
			id, group.ID, key, fmt.Sprintf(`{"name":"entrance %d"}`, id)); err != nil {
			t.Fatal(err)
		}
		if id <= online {
			panel.devices[id] = wire.Device{ID: id, GroupID: group.ID, LastSeen: time.Now(), Revision: config.value.Revision,
				AcceptRouteProbe: true, AcceptLinkProbe: true}
		}
	}

	releaseSlow := make(chan struct{})
	defer func() {
		select {
		case <-releaseSlow:
		default:
			close(releaseSlow)
		}
	}()
	var nodes sync.WaitGroup
	for id := int64(1); id <= online; id++ {
		nodes.Go(func() {
			req, err := http.NewRequestWithContext(t.Context(), "POST", base+"/node/diagnostic", bytes.NewBufferString("{}"))
			if err != nil {
				t.Error(err)
				return
			}
			req.Header.Set("Authorization", fmt.Sprintf("Bearer test-node-%d", id))
			req.Header.Set("X-Node-ID", fmt.Sprint(id))
			response, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer response.Body.Close()
			var task wire.DiagnosticTask
			if err := json.NewDecoder(response.Body).Decode(&task); err != nil || response.StatusCode != 200 || !task.ProbeAll ||
				task.RuleID != rule.ID || task.Revision != config.value.Revision {
				t.Errorf("node %d received %+v, status %d, err %v", id, task, response.StatusCode, err)
				return
			}

			result := &wire.DiagnosticResult{ID: task.ID, RuleStatus: "running"}
			switch id {
			case 1:
				<-releaseSlow
				result.Measurements = []wire.ProbeMeasurement{{Network: "tcp", Lane: "primary", Status: "ok", LatencyMS: 30},
					{Network: "tcp", Lane: "primary", Target: 1, Status: "timeout"},
					{Network: "udp", Lane: "primary", Status: "failed"}}
			case 2:
				result.Links = []wire.LinkProbe{{Network: "tcp", Lane: "primary", MeasuresTarget: true, Traces: []wire.RouteTrace{{
					Target: rule.Targets[0], Steps: []wire.ProbeStep{{Status: "ok", LatencyMS: 29}},
				}}}}
			default:
				result.Measurements = []wire.ProbeMeasurement{{Network: "tcp", Lane: "primary", Status: "ok", LatencyMS: 9},
					{Network: "tcp", Lane: "primary", Target: 1, Status: "ok", LatencyMS: 14}}
			}
			panel.pollDiagnostic(id, result)
		})
	}
	for limit := time.Now().Add(4 * time.Second); ; time.Sleep(time.Millisecond) {
		panel.mu.RLock()
		waiting := len(panel.diagnosticPolls)
		panel.mu.RUnlock()
		if waiting == online {
			break
		}
		if time.Now().After(limit) {
			t.Fatalf("only %d / %d nodes are listening", waiting, online)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), "POST", fmt.Sprintf("%s/rules/%d/diagnose?all=1", base, rule.ID), nil)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	reader := json.NewDecoder(response.Body)
	var overview struct {
		Nodes   []probeOverviewRow
		Targets []string
	}
	if err := reader.Decode(&overview); err != nil || len(overview.Nodes) != online+1 || len(overview.Targets) != 2 ||
		overview.Nodes[0].Status != "pending" || overview.Nodes[online].Status != "offline" {
		t.Fatalf("invalid overview snapshot: %+v, %v", overview, err)
	}
	type probeEvent struct {
		Node probeOverviewRow
		Done bool
	}
	read := func() probeEvent {
		t.Helper()
		var event probeEvent
		if err := reader.Decode(&event); err != nil {
			t.Fatal(err)
		}
		return event
	}
	seen := make(map[int]bool)
	for range online - 1 {
		row := read().Node
		if row.Number <= 1 || row.Number > online || seen[row.Number] {
			t.Fatalf("slow entrance blocked another result or duplicate row: %+v", row)
		}
		seen[row.Number] = true
		if row.Number == 2 {
			if row.Status != "partial_legacy" || row.Omitted != 1 || len(row.Measurements) != 1 {
				t.Fatalf("legacy result concealed partial coverage: %+v", row)
			}
		} else if row.Status != "measured" || len(row.Measurements) != 2 || row.Measurements[1].LatencyMS != 14 {
			t.Fatalf("wrong measurement: %+v", row)
		}
	}
	t.Logf("%d entrances returned in %s while the slow entrance was still pending", len(seen), time.Since(started))
	close(releaseSlow)
	if row := read().Node; row.Number != 1 || len(row.Measurements) != 2 || row.Measurements[1].Status != "timeout" {
		t.Fatalf("missing late result: %+v", row)
	}
	if !read().Done {
		t.Fatal("missing completion event")
	}
	nodes.Wait()
	var samples int
	if err := panel.db.QueryRow("SELECT count(*) FROM rule_probe_slots WHERE rule=?", rule.ID).Scan(&samples); err != nil || samples != 0 {
		t.Fatalf("overview modified periodic history: %d, %v", samples, err)
	}
}
