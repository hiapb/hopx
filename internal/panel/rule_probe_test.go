package panel

import (
	"context"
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

func TestRuleProbeIntervalKeepsExistingHistory(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "panel.db"), AdminPassword: "sampling-fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	base := server.URL + "/api"
	testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": "sampling-fixture-password"}, 200, nil)
	subscribeTestAdmin(t, client, base)
	var group wire.DeviceGroup
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "probe ingress", Kind: "entry", Ratio: 1000}, 200, &group)

	create := func(name string, interval int) wire.Rule {
		t.Helper()
		input := wire.Rule{Name: name, Entry: group.ID, Enabled: true, Targets: []string{"127.0.0.1:443"}, ProbeInterval: interval}
		var saved wire.Rule
		testRequest(t, client, "POST", base+"/rules", nil, input, 200, &saved)
		return saved
	}
	inherited := create("inherited", 0)
	fast := create("minute", 60)
	normal := create("five minutes", 300)
	testRequest(t, client, "POST", base+"/rules", nil,
		wire.Rule{Name: "invalid", Entry: group.ID, Targets: []string{"127.0.0.1:443"}, ProbeInterval: 15}, 400, nil)

	links := []wire.LinkProbe{{Network: "tcp", Lane: "primary", MeasuresTarget: true,
		Traces: []wire.RouteTrace{{Steps: []wire.ProbeStep{{Status: "ok", LatencyMS: 4}}}}}}
	raw, err := json.Marshal(links)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Truncate(5 * time.Minute).Add(-10 * time.Minute)
	for _, id := range []int64{inherited.ID, fast.ID, normal.ID} {
		_, err := s.db.Exec(`INSERT INTO rule_probe_samples(rule,bucket,sampled,links)
			VALUES(?,?,?,?)`, id, (at.Unix()-90)/300, at.Unix()-90, string(raw))
		if err != nil {
			t.Fatal(err)
		}
	}
	testRequest(t, client, "PUT", base+"/admin/settings", nil, map[string]string{"ruleProbeInterval": "30"}, 400, nil)
	testRequest(t, client, "PUT", base+"/admin/settings", nil, map[string]string{"ruleProbeInterval": "60"}, 204, nil)

	assertHistory := func(id int64, interval, attempts int) {
		t.Helper()
		var history struct {
			Interval        int
			CompleteBuckets int
			SampledBuckets  int
			Lanes           []probeHistoryLane
			Points          []probeHistoryPoint
		}
		testRequest(t, client, "GET", fmt.Sprintf("%s/rules/%d/diagnose/history?range=live", base, id), nil, nil, 200, &history)
		if history.Interval != interval || len(history.Lanes) != 1 || history.Lanes[0].Attempts != attempts ||
			len(history.Lanes[0].Points) != 3600/interval || len(history.Points) != 3600/interval ||
			history.SampledBuckets != attempts {
			t.Fatalf("rule %d history interval=%d, lanes=%+v", id, history.Interval, history.Lanes)
		}
	}
	save := func(rule int64, interval int64) {
		if err := s.saveManualRuleProbe(context.Background(), probeKey(rule, interval, at), group.ID, 0, "", links); err != nil {
			t.Error(err)
		}
	}
	var updates sync.WaitGroup
	for range 5 {
		updates.Go(func() { save(inherited.ID, 60) })
	}
	updates.Wait()
	save(fast.ID, 60)
	save(normal.ID, 300)
	assertHistory(inherited.ID, 60, 2)
	assertHistory(fast.ID, 60, 2)
	assertHistory(normal.ID, 300, 2)

	before, err := s.compileGroup(group.ID)
	if err != nil {
		t.Fatal(err)
	}
	inherited.ProbeInterval = 300
	testRequest(t, client, "PUT", fmt.Sprintf("%s/rules/%d", base, inherited.ID), nil, inherited, 200, nil)
	assertHistory(inherited.ID, 300, 2)
	after, err := s.compileGroup(group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if before.Revision != after.Revision {
		t.Fatal("sampling interval triggered a forwarding configuration change")
	}
	testRequest(t, client, "PUT", base+"/admin/settings", nil, map[string]string{"ruleProbeInterval": "300"}, 204, nil)
	assertHistory(fast.ID, 60, 2)
	assertHistory(normal.ID, 300, 2)
}

func TestPeriodicProbeRetriesAndKeepsLateReportAfterRestart(t *testing.T) {
	ctx := context.Background()
	options := Options{Database: filepath.Join(t.TempDir(), "panel.db"), AdminPassword: "sampling-fixture-password"}
	panel, err := Open(options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { panel.Close() }()
	server := httptest.NewServer(panel.Handler())
	defer func() { server.Close() }()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	base := server.URL + "/api"
	testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": options.AdminPassword}, 200, nil)
	subscribeTestAdmin(t, client, base)
	var group wire.DeviceGroup
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "ingress", Kind: "entry", Ratio: 1000}, 200, &group)
	var rule, unavailable wire.Rule
	testRequest(t, client, "POST", base+"/rules", nil, wire.Rule{
		Name: "periodic", Entry: group.ID, Enabled: true, Protocol: "haproxy-tcp", Targets: []string{"127.0.0.1:443"}, ProbeInterval: 300,
	}, 200, &rule)
	testRequest(t, client, "POST", base+"/rules", nil, wire.Rule{
		Name: "unavailable", Entry: group.ID, Enabled: true, Targets: []string{"127.0.0.1:444"}, ProbeInterval: 300,
	}, 200, &unavailable)
	var enrollment struct{ Token string }
	testRequest(t, client, "POST", fmt.Sprintf("%s/admin/groups/%d/enrollment", base, group.ID), nil, nil, 201, &enrollment)
	credentials := make(map[int64]string)
	for _, name := range []string{"first", "fallback"} {
		var node wire.Identity
		testRequest(t, client, "POST", base+"/node/register", map[string]string{"Authorization": "Bearer " + enrollment.Token},
			wire.Registration{Name: name}, 201, &node)
		credentials[node.ID] = node.Token
	}
	cache, err := panel.nodeConfig(group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if forward, ok := ruleInConfig(cache.value, rule.ID); !ok || !forward.HAProxy || forward.Protocol != "tcp" {
		t.Fatalf("fixture must compile to HAProxy TCP: %+v", forward)
	}
	at := time.Now().Truncate(5 * time.Minute).Add(-10 * time.Minute)
	now := at.Add(290 * time.Second)
	panel.warmUntil = at.Add(-time.Hour)
	for id := range credentials {
		panel.devices[id] = wire.Device{ID: id, GroupID: group.ID, Revision: cache.value.Revision,
			AcceptLinkProbe: true, LastSeen: now, Online: true}
	}
	if err := panel.planRuleProbes(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := panel.planRuleProbes(ctx, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// Exercise the second rule's slot without claiming a task.
	if _, err := panel.db.Exec("UPDATE rule_probe_slots SET due=deadline WHERE rule=?", unavailable.ID); err != nil {
		t.Fatal(err)
	}
	dispatch := func(node int64, now time.Time) wire.DiagnosticTask {
		t.Helper()
		if err := panel.probeRuleBatch(ctx, now, now.Unix()-2); err != nil {
			t.Fatal(err)
		}
		check := panel.diagnostics[node]
		if check.task.RuleID != rule.ID || !check.ready {
			t.Fatalf("no periodic probe dispatched to %d", node)
		}
		offered, err := panel.offerRuleProbe(ctx, node, digest(credentials[node]), check.task.ID)
		if err != nil || !offered {
			t.Fatalf("offer = %v, %v", offered, err)
		}
		return check.task
	}
	firstNode, secondNode := int64(1), int64(2)
	first := dispatch(firstNode, now)
	second := dispatch(secondNode, now)
	if second.ID == first.ID || second.ProbeOffset != first.ProbeOffset {
		t.Fatalf("entrances did not receive separate probes for the same period: first=%+v second=%+v", first, second)
	}
	if err := panel.receiveRuleProbe(ctx, firstNode, digest(credentials[firstNode]),
		&wire.DiagnosticResult{ID: first.ID, RuleStatus: "busy"}, now.Add(12*time.Second)); err != nil {
		t.Fatal(err)
	}
	panel.pollDiagnostic(firstNode, &wire.DiagnosticResult{ID: first.ID})
	retry := dispatch(firstNode, now.Add(14*time.Second))
	if retry.ID == first.ID || retry.ID == second.ID || retry.ProbeOffset != at.Unix()/300 {
		t.Fatalf("retry did not stay on the same entrance and period: first=%+v retry=%+v", first, retry)
	}
	expired := at.Add(317 * time.Second)
	busyDevice := panel.devices[secondNode]
	busyDevice.LastSeen, busyDevice.Metrics.CPU = expired, 90
	panel.devices[secondNode] = busyDevice
	if err := panel.probeRuleBatch(ctx, expired, expired.Unix()-2); err != nil {
		t.Fatal(err)
	}
	assertStored := func(rule, node int64, want string) {
		t.Helper()
		var state string
		if err := panel.db.QueryRow("SELECT status FROM rule_probe_slots WHERE rule=? AND at=? AND interval=300 AND node=?", rule, at.Unix(), node).
			Scan(&state); err != nil || state != want {
			t.Fatalf("stored status for rule %d = %q, %v, want %q", rule, state, err, want)
		}
	}
	assertStored(rule.ID, firstNode, "timeout")
	assertStored(rule.ID, secondNode, "timeout")
	assertStored(unavailable.ID, firstNode, "offline")
	assertStored(unavailable.ID, secondNode, "busy")

	server.Close()
	if err := panel.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(options)
	if err != nil {
		t.Fatal(err)
	}
	panel = reopened
	server = httptest.NewServer(panel.Handler())
	base = server.URL + "/api"
	result := &wire.DiagnosticResult{ID: second.ID, RuleStatus: "running", Links: []wire.LinkProbe{
		{Network: "tcp", Lane: "primary", MeasuresTarget: true,
			Traces: []wire.RouteTrace{{Hops: 1, Steps: []wire.ProbeStep{{GroupID: group.ID, Status: "ok", LatencyMS: 8}, {Status: "failed"}}}}},
		{Network: "tcp", Lane: "backup", MeasuresTarget: true,
			Traces: []wire.RouteTrace{{Steps: []wire.ProbeStep{{Status: "ok", LatencyMS: 12}}}}},
	}}
	report := func(node int64) {
		t.Helper()
		headers := map[string]string{"Authorization": "Bearer " + credentials[node], "X-Node-ID": fmt.Sprint(node)}
		testRequest(t, client, "POST", base+"/node/sync", headers, wire.Heartbeat{AcceptLinkProbe: true, Diagnostic: result}, 200, nil)
	}
	report(firstNode)
	assertStored(rule.ID, firstNode, "timeout")
	report(secondNode)
	report(secondNode)
	assertStored(rule.ID, secondNode, "sampled")
	var history struct {
		Lanes                           []probeHistoryLane
		Points                          []probeHistoryPoint
		CompleteBuckets, SampledBuckets int
	}
	testRequest(t, client, "GET", fmt.Sprintf("%s/rules/%d/diagnose/history?range=live", base, rule.ID), nil, nil, 200, &history)
	if len(history.Points) != 12 || history.CompleteBuckets != 13 || history.SampledBuckets != 1 || len(history.Lanes) != 2 {
		t.Fatalf("unexpected timeline coverage or lanes: %+v", history)
	}
	primary, backup := history.Lanes[0], history.Lanes[1]
	if primary.Attempts != 1 || primary.Failed != 1 || len(primary.Segments) != 2 ||
		primary.Segments[0].Failed != 0 || primary.Segments[1].Failed != 1 ||
		backup.Attempts != 1 || backup.Failed != 0 {
		t.Fatalf("retry or missing periods changed the measured statistics: %+v", history.Lanes)
	}
	for _, point := range primary.Points {
		want := 0
		if point.At == at.Unix() {
			want = 1
		}
		if point.Attempts != want || point.Recorded != want {
			t.Fatalf("result did not appear in its dispatch slot: %+v", point)
		}
	}
	var diagnostic struct{ Nodes []entryDiagnostic }
	diagnosticURL := fmt.Sprintf("%s/rules/%d/diagnose", base, rule.ID)
	testRequest(t, client, "POST", diagnosticURL+"?status=1", nil, nil, 200, &diagnostic)
	sources := make(map[int64]string)
	for _, node := range diagnostic.Nodes {
		sources[node.ID] = node.HistorySource
	}
	if len(sources) != 2 || sources[firstNode] == "" || sources[secondNode] == "" || sources[firstNode] == sources[secondNode] {
		t.Fatalf("entries did not receive distinct history sources: %+v", diagnostic.Nodes)
	}
	manual := []wire.LinkProbe{{Network: "tcp", Lane: "primary", MeasuresTarget: true,
		Traces: []wire.RouteTrace{{Steps: []wire.ProbeStep{{Status: "ok", LatencyMS: 47}}}}}}
	for _, includeSource := range []bool{true, false} {
		sampleTime, source := at.Add(-10*time.Minute), ""
		if includeSource {
			sampleTime, source = at.Add(-5*time.Minute), sources[firstNode]
		}
		if err := panel.saveManualRuleProbe(ctx, probeKey(rule.ID, 300, sampleTime), group.ID, 0, source, manual); err != nil {
			t.Fatal(err)
		}
	}
	legacyAt := at.Add(-5 * time.Minute).Unix()
	for _, node := range []int64{firstNode, secondNode} {
		if _, err := panel.db.Exec(`INSERT INTO rule_probe_slots(rule,at,interval,entry,node,due,status)
			VALUES(?,?,300,?,?,?,'timeout')`, rule.ID, legacyAt, group.ID, node, legacyAt); err != nil {
			t.Fatal(err)
		}
	}
	for _, node := range []int64{firstNode, secondNode} {
		var scoped struct {
			Lanes                           []probeHistoryLane
			Points                          []probeHistoryPoint
			SampledBuckets, CompleteBuckets int
		}
		testRequest(t, client, "GET", diagnosticURL+"/history?range=live&source="+sources[node], nil, nil, 200, &scoped)
		if scoped.SampledBuckets != 1 || scoped.CompleteBuckets != 12 || len(scoped.Lanes) == 0 || scoped.Lanes[0].Attempts != 1 {
			t.Fatalf("unrelated samples entered the selected node's history: %+v", scoped)
		}
		want := probeStats{Attempts: 1, TotalMS: 47, Samples: 1}
		if node == secondNode {
			want.TotalMS, want.Failed = 0, 1
		}
		if scoped.Lanes[0].probeStats != want {
			t.Fatalf("unexpected stats for node %d: %+v", node, scoped.Lanes[0].probeStats)
		}
		for _, point := range scoped.Points {
			if point.At == at.Add(-10*time.Minute).Unix() && (point.Status != "unknown_entry" || point.Recorded != 0) {
				t.Fatalf("old sample was assigned to a node: %+v", point)
			}
			if node == firstNode && point.At == at.Unix() && (point.Status != "timeout" || point.Recorded != 0) {
				t.Fatalf("sample from another entry was counted: %+v", point)
			}
			if point.At == legacyAt {
				want := "sampled"
				if node == secondNode {
					want = "timeout"
				}
				if point.Expected != 1 || point.Status != want {
					t.Fatalf("legacy sample overlapped another entry or was counted twice: %+v", point)
				}
			}
		}
	}

	history.Lanes = nil
	testRequest(t, client, "GET", fmt.Sprintf("%s/rules/%d/diagnose/history?range=live&source=%s", base, unavailable.ID,
		ruleProbeSource(unavailable.ID, digest(credentials[firstNode]))), nil, nil, 200, &history)
	if len(history.Points) != 12 || len(history.Lanes) != 0 || history.SampledBuckets != 0 || history.CompleteBuckets != 12 {
		t.Fatalf("unexpected coverage without measured samples: %+v", history)
	}
	for _, point := range history.Points {
		if point.At == at.Unix() && point.Status != "offline" {
			t.Fatalf("offline slot lost its state: %+v", point)
		}
	}
	result.ID, result.Links = retry.ID, manual
	report(firstNode)
	assertStored(rule.ID, firstNode, "sampled")
	assertStored(rule.ID, secondNode, "sampled")
	testRequest(t, client, "GET", diagnosticURL+"/history?range=live&source="+sources[firstNode], nil, nil, 200, &history)
	if history.SampledBuckets != 2 || len(history.Lanes) != 1 || history.Lanes[0].Attempts != 2 || history.Lanes[0].TotalMS != 94 {
		t.Fatalf("both entrances must be able to complete the same time slot: %+v", history)
	}

	for range 2 {
		if err := panel.resetGroupCredentials(ctx, group.ID); err != nil {
			t.Fatal(err)
		}
	}
	header := map[string]string{"Authorization": "Bearer " + credentials[secondNode], "X-Node-ID": fmt.Sprint(secondNode)}
	testRequest(t, client, "POST", base+"/node/sync", header, wire.Heartbeat{AcceptLinkProbe: true}, 401, nil)
	testRequest(t, client, "POST", diagnosticURL+"?status=1", nil, nil, 200, &diagnostic)
	for _, node := range diagnostic.Nodes {
		if node.Status != "revoked" || node.HistorySource != sources[node.ID] {
			t.Fatalf("credential reset changed an existing registration's sample identity: %+v", node)
		}
	}
	testRequest(t, client, "GET", diagnosticURL+"/history?range=live&source="+sources[secondNode], nil, nil, 200, &history)
	if history.SampledBuckets != 1 || len(history.Lanes) != 2 || history.Lanes[0].Failed != 1 {
		t.Fatalf("credential reset hid the prior measurement: %+v", history)
	}
	if _, err := panel.db.Exec("UPDATE devices SET token=? WHERE id=?", digest("new-registration"), secondNode); err != nil {
		t.Fatal(err)
	}
	testRequest(t, client, "POST", diagnosticURL+"?status=1", nil, nil, 200, &diagnostic)
	for _, node := range diagnostic.Nodes {
		if node.ID == secondNode {
			if node.HistorySource == "" || node.HistorySource == sources[node.ID] {
				t.Fatalf("replacement registration inherited another node's sample identity: %+v", node)
			}
			testRequest(t, client, "POST", fmt.Sprintf("%s?detail=1&node=%d&source=%s", diagnosticURL, node.Number, sources[node.ID]), nil, nil, 409, nil)
		}
	}
}
