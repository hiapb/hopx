package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestRuleDiagnosticPollAndHeartbeatFallback(t *testing.T) {
	const password = "diagnostic-poll-test-password"
	panel, err := Open(Options{Database: filepath.Join(t.TempDir(), "panel.db"), AdminPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	server := httptest.NewServer(panel.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 4 * time.Second}
	base := server.URL + "/api"
	testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": password}, 200, nil)
	subscribeTestAdmin(t, client, base)
	var group wire.DeviceGroup
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "probe entrance", Kind: "entry", Ratio: 1000}, 200, &group)
	var rule wire.Rule
	testRequest(t, client, "POST", base+"/rules", nil, wire.Rule{
		Name: "test route", Entry: group.ID, Enabled: true, Targets: []string{"127.0.0.1:443"},
	}, 200, &rule)
	var enrollment struct{ Token string }
	testRequest(t, client, "POST", fmt.Sprintf("%s/admin/groups/%d/enrollment", base, group.ID), nil, nil, 201, &enrollment)
	var node wire.Identity
	testRequest(t, client, "POST", base+"/node/register", map[string]string{"Authorization": "Bearer " + enrollment.Token},
		wire.Registration{Name: "entry"}, 201, &node)
	headers := map[string]string{"Authorization": "Bearer " + node.Token, "X-Node-ID": fmt.Sprint(node.ID)}
	heartbeat := wire.Heartbeat{AcceptLinkProbe: true, AcceptRouteProbe: true, AcceptDiagnosticPoll: true}
	var sync wire.Sync
	testRequest(t, client, "POST", base+"/node/sync", headers, heartbeat, 200, &sync)
	if !sync.DiagnosticPoll || sync.Config == nil {
		t.Fatalf("node did not receive capabilities and config: %+v", sync)
	}
	heartbeat.Revision = sync.Config.Revision
	testRequest(t, client, "POST", base+"/node/sync", headers, heartbeat, 200, nil)

	pollURL := base + "/node/diagnostic"
	testRequest(t, client, "POST", pollURL, map[string]string{"Authorization": "Bearer wrong", "X-Node-ID": fmt.Sprint(node.ID)},
		wire.DiagnosticPoll{}, 401, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type pollResponse struct {
		response *http.Response
		err      error
	}
	poll := func(ctx context.Context, received string) <-chan pollResponse {
		t.Helper()
		body, err := json.Marshal(wire.DiagnosticPoll{Received: received})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, "POST", pollURL, strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		ch := make(chan pollResponse, 1)
		go func() {
			response, err := client.Do(req)
			ch <- pollResponse{response, err}
		}()
		return ch
	}
	waitForPoll := func(want bool) {
		t.Helper()
		for until := time.Now().Add(2 * time.Second); time.Now().Before(until); time.Sleep(time.Millisecond) {
			panel.mu.RLock()
			parked := panel.diagnosticPolls[node.ID] != nil
			panel.mu.RUnlock()
			if parked == want {
				return
			}
		}
		t.Fatalf("waiting diagnostic poll = %v, want %v", !want, want)
	}
	pending := poll(ctx, "")
	waitForPoll(true)
	testRequest(t, client, "POST", pollURL, headers, wire.DiagnosticPoll{}, 409, nil)

	source := ruleProbeSource(rule.ID, digest(node.Token))
	diagnoseURL := fmt.Sprintf("%s/rules/%d/diagnose?detail=1&node=1&source=%s&stream=1", base, rule.ID, source)
	type diagnosisEvent struct {
		Stage  string
		Result *struct{ Nodes []entryDiagnostic }
	}
	readEvent := func(reader *json.Decoder) diagnosisEvent {
		t.Helper()
		var event diagnosisEvent
		if err := reader.Decode(&event); err != nil {
			t.Fatal(err)
		}
		return event
	}
	openDiagnosis := func(ctx context.Context) (*http.Response, *json.Decoder) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", diagnoseURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != 200 || response.Header.Get("Content-Type") != "application/x-ndjson" {
			response.Body.Close()
			t.Fatalf("unexpected diagnose response: %s", response.Status)
		}
		reader := json.NewDecoder(response.Body)
		if event := readEvent(reader); event.Stage != "waiting" {
			response.Body.Close()
			t.Fatalf("first stage = %+v", event)
		}
		return response, reader
	}
	firstContext, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	first, _ := openDiagnosis(firstContext)
	defer first.Body.Close()
	work := <-pending
	if work.err != nil {
		t.Fatal(work.err)
	}
	defer work.response.Body.Close()
	var task wire.DiagnosticTask
	if err := json.NewDecoder(work.response.Body).Decode(&task); err != nil || task.RuleID != rule.ID || task.ProbeSamples != 1 {
		t.Fatalf("long poll returned %+v, %v", task, err)
	}
	second, readSecond := openDiagnosis(ctx)
	defer second.Body.Close()
	cancelFirst()
	panel.mu.RLock()
	current := panel.diagnostics[node.ID]
	panel.mu.RUnlock()
	if current.task.ID != task.ID {
		t.Fatal("duplicate diagnosis replaced the shared task")
	}
	wrongExit := task
	wrongExit.ProbeExit = 123
	if joined, status := panel.queueManualProbe(node.ID, wrongExit, source); joined != nil || status != http.StatusTooManyRequests {
		t.Fatal("a different exit joined the probe")
	}
	waitForPoll(false)
	ackContext, cancelAck := context.WithCancel(ctx)
	defer cancelAck()
	ack := poll(ackContext, task.ID)
	if event := readEvent(readSecond); event.Stage != "probing" {
		t.Fatalf("node acknowledgement did not advance progress: %+v", event)
	}
	var noDuplicate wire.Sync
	testRequest(t, client, "POST", base+"/node/sync", headers, heartbeat, 200, &noDuplicate)
	if noDuplicate.Diagnostic != nil {
		t.Fatal("heartbeat repeated a task acknowledged on the fast channel")
	}
	result := &wire.DiagnosticResult{ID: task.ID, RuleStatus: "running", Links: []wire.LinkProbe{
		{Network: "tcp", Lane: "primary", MeasuresTarget: true, Traces: []wire.RouteTrace{
			{Steps: []wire.ProbeStep{{Status: "ok", LatencyMS: 18}}},
		}},
	}}
	heartbeat.Diagnostic = result
	testRequest(t, client, "POST", base+"/node/sync", headers, heartbeat, 200, nil)
	assertResult := func(reader *json.Decoder) {
		t.Helper()
		event := readEvent(reader)
		if event.Result == nil || len(event.Result.Nodes) != 1 || len(event.Result.Nodes[0].Links) != 1 {
			t.Fatalf("probe result missing from stream: %+v", event)
		}
		if got := event.Result.Nodes[0].Links[0].Traces[0].Steps[0].LatencyMS; got != 18 {
			t.Fatalf("unexpected probe latency %d", got)
		}
	}
	assertResult(readSecond)
	cancelAck()
	if response := <-ack; response.response != nil {
		response.response.Body.Close()
	}
	waitForPoll(false)

	pending = poll(ctx, "")
	waitForPoll(true)
	third, readThird := openDiagnosis(ctx)
	defer third.Body.Close()
	unacknowledged := <-pending
	if unacknowledged.err != nil {
		t.Fatal(unacknowledged.err)
	}
	defer unacknowledged.response.Body.Close()
	var missed wire.DiagnosticTask
	if err := json.NewDecoder(unacknowledged.response.Body).Decode(&missed); err != nil || missed.ID == "" || missed.ID == task.ID {
		t.Fatalf("expected a new fast task, got %+v, %v", missed, err)
	}
	panel.mu.Lock()
	panel.diagnostics[node.ID].manual.fastUntil = time.Now().Add(-time.Millisecond)
	panel.mu.Unlock()
	heartbeat.AcceptDiagnosticPoll = false
	heartbeat.Diagnostic = nil
	var fallback wire.Sync
	testRequest(t, client, "POST", base+"/node/sync", headers, heartbeat, 200, &fallback)
	if fallback.DiagnosticPoll || fallback.Diagnostic == nil || fallback.Diagnostic.ID != missed.ID {
		t.Fatalf("legacy heartbeat did not get the unacknowledged task: %+v", fallback)
	}
	fallback = wire.Sync{}
	testRequest(t, client, "POST", base+"/node/sync", headers, heartbeat, 200, &fallback)
	if fallback.Diagnostic == nil || fallback.Diagnostic.ID != missed.ID {
		t.Fatal("a lost fallback response stopped heartbeat delivery")
	}
	if event := readEvent(readThird); event.Stage != "probing" {
		t.Fatalf("heartbeat delivery did not advance progress: %+v", event)
	}
	result.ID = fallback.Diagnostic.ID
	heartbeat.Diagnostic = result
	testRequest(t, client, "POST", base+"/node/sync", headers, heartbeat, 200, nil)
	assertResult(readThird)
}
