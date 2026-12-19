package panel

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestNodeSyncDoesNotRevokeIdentityAfterDatabaseFailure(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "sync.db")})
	if err != nil {
		t.Fatal(err)
	}
	newRequest := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/node/sync", strings.NewReader("{}"))
		r.Header.Set("X-Node-ID", "1")
		r.Header.Set("Authorization", "Bearer fixture-node-token")
		return r
	}
	unknown := httptest.NewRecorder()
	s.syncNode(unknown, newRequest())
	if unknown.Code != http.StatusUnauthorized {
		t.Fatalf("unknown identity received %d", unknown.Code)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable := httptest.NewRecorder()
	s.syncNode(unavailable, newRequest())
	if unavailable.Code != http.StatusInternalServerError {
		t.Fatalf("database failure received %d", unavailable.Code)
	}
}

func TestOverlayLineProjectsSharedNodesAndPreservesBilling(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "overlay.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	base := server.URL + "/api"
	testRequest(t, admin, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": "fixture-password"}, 200, nil)
	if err := s.addUser("member", "fixture-password", false, sql.NullInt64{}); err != nil {
		t.Fatal(err)
	}
	giveFixtureUsersActivePlan(t, s)
	_, err = s.db.Exec(`INSERT INTO user_groups(id,name) VALUES(1,'allowed');
		UPDATE users SET group_id=1 WHERE id=2;
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds) VALUES
			(1,'entry-a','entry',10000,65525,1500,0,30),(2,'entry-b','entry',10000,65525,1500,0,30),
			(3,'exit','exit',10000,65525,500,0,30),(4,'backup','exit',10000,65525,750,0,30);
		INSERT INTO devices(id,group_id,token,registration) VALUES
			(1,1,'one','{"name":"Entry A","ipv4":"8.8.8.8"}'),(2,2,'two','{"name":"Entry B","ipv4":"9.9.9.9"}'),
			(3,3,'three','{"name":"Exit A"}'),(4,4,'four','{"name":"Exit B"}');
		INSERT INTO node_hosts(device,host_key) VALUES(1,'same-machine'),(2,'same-machine');`)
	if err != nil {
		t.Fatal(err)
	}
	for i := int64(1); i <= 4; i++ {
		address := fmt.Sprintf("100.64.0.%d", i)
		hop := &wire.Hop{Addr: address + ":38473", AdvertisedAddr: "hopx-overlay.invalid:1", Transport: "tls-mux"}
		s.devices[i] = wire.Device{ID: i, GroupID: i, Online: true, LastSeen: time.Now(),
			Overlay: &wire.OverlayStatus{Address: address, Tailnet: "test.ts.net", Hop: hop}}
	}
	var line, second overlayLine
	testRequest(t, admin, "POST", base+"/admin/overlay-lines", nil, overlayLine{Name: "Gaming", Enabled: true, Ratio: 2000, Strategy: "failover", UserGroups: []int64{1},
		Members: []overlayMember{{1, "entry", 1}, {3, "primary", 1}, {4, "backup", 1}}}, 200, &line)
	testRequest(t, admin, "POST", base+"/admin/overlay-lines", nil, overlayLine{Name: "Other", Enabled: true, Ratio: 1000, Strategy: "fixed",
		Members: []overlayMember{{2, "entry", 1}, {3, "primary", 1}}}, 200, &second)
	var first, sibling wire.Rule
	testRequest(t, admin, "POST", base+"/rules", nil, wire.Rule{Name: "first", Entry: line.ID, Enabled: true, Port: 19080, Targets: []string{"127.0.0.1:80"}}, 200, &first)
	testRequest(t, admin, "POST", base+"/rules", nil, wire.Rule{Name: "conflict", Entry: second.ID, Enabled: true, Port: 19080, Targets: []string{"127.0.0.1:80"}}, 400, nil)
	testRequest(t, admin, "POST", base+"/rules", nil, wire.Rule{Name: "sibling", Entry: second.ID, Enabled: true, Port: 19081, Targets: []string{"127.0.0.1:81"}}, 200, &sibling)

	entry, _, err := s.projectOverlay(s.devices[1], cachedConfig{})
	if err != nil || len(entry.value.Rules) != 1 {
		t.Fatalf("entry revision: %+v, %v", entry.value, err)
	}
	rule := entry.value.Rules[0]
	primary, backup := rule.Overlay["100.64.0.3:38473"], rule.Overlay["100.64.0.4:38473"]
	if rule.EntryRatio != 2000 || primary.Ratio != 500 || backup.Ratio != 750 || primary.Ticket == "" ||
		len(rule.Routes) != 1 || len(rule.Backup) != 1 {
		t.Fatalf("bad route: %+v", rule)
	}
	_, permitted, err := s.projectOverlay(s.devices[3], cachedConfig{})
	if err != nil || len(permitted) != 2 {
		t.Fatalf("shared exit access: %+v, %v", permitted, err)
	}
	if permitted[0].Source != "100.64.0.1" || permitted[0].Ticket != primary.Ticket || permitted[1].Source != "100.64.0.2" {
		t.Fatalf("bad permissions: %+v", permitted)
	}
	cachedExit, unchanged, err := s.projectOverlay(s.devices[3], cachedConfig{})
	if err != nil || cachedExit.overlayRevision == "" || len(unchanged) != len(permitted) || &unchanged[0] != &permitted[0] {
		t.Fatal("identical overlay configuration was rebuilt")
	}
	if _, err := s.db.Exec("UPDATE groups SET ratio=1000 WHERE id=3"); err != nil {
		t.Fatal(err)
	}
	projectedExit, changed, err := s.projectOverlay(s.devices[3], cachedConfig{})
	if err != nil || len(changed) != 2 || projectedExit.overlayRevision == cachedExit.overlayRevision || changed[0].Ticket == primary.Ticket {
		t.Fatalf("exit ratio change left the old permissions cached: %+v, %v", changed, err)
	}
	if _, err := s.db.Exec("UPDATE groups SET ratio=500 WHERE id=3"); err != nil {
		t.Fatal(err)
	}
	device := s.devices[3]
	newStatus := *device.Overlay
	newStatus.AcceptMeterV2 = true
	device.Overlay = &newStatus
	s.mu.Lock()
	s.devices[3] = device
	s.mu.Unlock()
	_, upgraded, err := s.projectOverlay(device, cachedConfig{})
	if err != nil || len(upgraded) != len(permitted) || upgraded[0].Ticket == permitted[0].Ticket {
		t.Fatalf("meter upgrade reused the old permission: %+v, %v", upgraded, err)
	}
	key := s.meterKey.Public().(ed25519.PublicKey)
	oldMeter, oldValid := wire.VerifyExitMeter(key, permitted[0].Meter, device.GroupID)
	newMeter, newValid := wire.VerifyExitMeter(key, upgraded[0].Meter, device.GroupID)
	if !oldValid || !newValid || oldMeter.Overlay || !newMeter.Overlay || oldMeter.Ratio != newMeter.Ratio {
		t.Fatal("meter negotiation changed billing or invalidated the legacy receipt")
	}
	report := &wire.Report{ID: "entry-meter", Traffic: []wire.Traffic{{RuleID: first.ID, In: 50, Out: 50, Ratio: rule.EntryRatio}}}
	if _, err := s.accountTraffic(1, 1, report); err != nil {
		t.Fatal(err)
	}
	if _, err := s.accountTraffic(3, 3, &wire.Report{ID: "exit-meter", Traffic: []wire.Traffic{{ExitMeter: permitted[0].Meter, In: 50, Out: 50}}}); err != nil {
		t.Fatal(err)
	}
	var total, used int64
	if err := s.db.QueryRow("SELECT inbound+outbound FROM traffic WHERE rule_id=?", first.ID).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT used FROM users WHERE id=1").Scan(&used); err != nil {
		t.Fatal(err)
	}
	if total != 100 || used != 250 {
		t.Fatalf("traffic %d, billing %d", total, used)
	}

	memberJar, _ := cookiejar.New(nil)
	member := &http.Client{Jar: memberJar}
	testRequest(t, member, "POST", base+"/login", nil, map[string]string{"name": "member", "password": "fixture-password"}, 200, nil)
	testRequest(t, member, "GET", base+"/admin/overlay-lines", nil, nil, 403, nil)
	var groups []wire.DeviceGroup
	testRequest(t, member, "GET", base+"/groups", nil, nil, 200, &groups)
	if len(groups) != 1 || groups[0].ID != line.ID || groups[0].ConnectHost != "" || groups[0].Ratio != 2000 {
		t.Fatalf("bad visible line: %+v", groups)
	}
	for _, address := range []string{"iepl.example.org", ""} {
		line.ConnectHost = address
		testRequest(t, admin, "PUT", fmt.Sprintf("%s/admin/overlay-lines/%d", base, line.ID), nil, line, 200, nil)
		groups = nil
		testRequest(t, member, "GET", base+"/groups", nil, nil, 200, &groups)
		if len(groups) != 1 || groups[0].ConnectHost != address {
			t.Fatalf("user received a different address from the configured value %q: %+v", address, groups)
		}
	}
	// Confirm the previous meter upgrade before testing an unrelated rule addition.
	entry, _, err = s.projectOverlay(s.devices[1], cachedConfig{})
	if err != nil {
		t.Fatal(err)
	}
	var memberRule wire.Rule
	testRequest(t, member, "POST", base+"/rules", nil, wire.Rule{Name: "Member forwarding", Entry: line.ID, Port: 19082,
		Enabled: true, Targets: []string{"8.8.8.8:80"}}, 200, &memberRule)
	s.configMu.Lock()
	delete(s.configs, line.ID)
	s.configMu.Unlock()
	entryDevice := s.devices[1]
	entryDevice.Revision = entry.value.Revision
	s.devices[1] = entryDevice
	entry, _, err = s.projectOverlay(entryDevice, cachedConfig{})
	if err != nil {
		t.Fatal(err)
	}
	var statuses []ruleRow
	testRequest(t, admin, "POST", base+"/rules/status", nil, []int64{first.ID, memberRule.ID}, 200, &statuses)
	if len(statuses) != 2 || statuses[0].ID != memberRule.ID || statuses[0].Runtime != "syncing" || statuses[1].ID != first.ID || statuses[1].Runtime != "running" {
		t.Fatalf("new overlay rule affected the existing one: %+v", statuses)
	}
	statuses = nil
	testRequest(t, member, "POST", base+"/rules/status", nil, []int64{first.ID, memberRule.ID}, 200, &statuses)
	if len(statuses) != 1 || statuses[0].ID != memberRule.ID {
		t.Fatal("member saw another user's rule status")
	}
	s.mu.Lock()
	entryDevice.Revision, entryDevice.AcceptRouteProbe, entryDevice.AcceptLinkProbe = entry.value.Revision, true, true
	entryDevice.AcceptOverlayProbe = true
	s.devices[1] = entryDevice
	s.mu.Unlock()
	trace := wire.RouteTrace{Target: memberRule.Targets[0], Hops: 1, Reached: 2, Steps: []wire.ProbeStep{
		{GroupID: 3, Transport: "tls-mux", OverlayMode: "derp", Status: "ok", Phase: "relay_connect", LatencyMS: 4},
		{Status: "ok", Phase: "tcp_connect", LatencyMS: 5},
	}}
	links := []wire.LinkProbe{{Network: "tcp", Lane: "primary", MeasuresTarget: true, Traces: []wire.RouteTrace{trace}}}
	now := time.Now()
	if err := s.saveManualRuleProbe(t.Context(), probeKey(memberRule.ID, 300, now.Add(-10*time.Minute)), line.ID, 0, "", links); err != nil {
		t.Fatal(err)
	}
	trace.Total = &wire.ProbeStep{Status: "ok", Phase: "forward_connect", LatencyMS: 13}
	trace.Exit = 3
	trace.Steps[0].Phase, trace.Steps[1].Phase = "line_rtt", "exit_dial"
	links[0].Traces[0] = trace
	if err := s.saveManualRuleProbe(t.Context(), probeKey(memberRule.ID, 300, now.Add(-5*time.Minute)), line.ID, 0, "", links); err != nil {
		t.Fatal(err)
	}
	diagnosticURL := fmt.Sprintf("%s/rules/%d/diagnose", base, memberRule.ID)
	testRequest(t, member, "POST", diagnosticURL+"?detail=1&node=1&exit=3", nil, nil, 403, nil)
	for _, check := range []struct {
		client *http.Client
		exit   int64
	}{{member, 0}, {admin, 0}, {admin, 3}} {
		client, selected := check.client, check.exit
		probeURL := diagnosticURL + "?detail=1"
		if selected != 0 {
			probeURL += "&node=1&exit=3"
		}
		go func() {
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) && t.Context().Err() == nil {
				if task := s.pollDiagnostic(1, nil); task != nil && task.RuleID == memberRule.ID && task.ProbeSamples > 0 {
					if task.ProbeExit != selected {
						t.Errorf("wrong exit in the node task: %d, want %d", task.ProbeExit, selected)
					}
					s.pollDiagnostic(1, &wire.DiagnosticResult{ID: task.ID, RuleStatus: "running", Links: links})
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		var live struct {
			ManagedLine bool
			Nodes       []entryDiagnostic
		}
		testRequest(t, client, "POST", probeURL, nil, nil, 200, &live)
		if !live.ManagedLine || len(live.Nodes) != 1 || len(live.Nodes[0].Links) != 1 || len(live.Nodes[0].Links[0].Traces) != 1 {
			t.Fatalf("missing live diagnostic: %+v", live.Nodes)
		}
		got := live.Nodes[0].Links[0].Traces[0]
		steps := got.Steps
		want := trace.Steps[0]
		if selected == 0 {
			want = wire.ProbeStep{Status: "ok", Phase: "line_rtt", LatencyMS: 4}
			if len(live.Nodes[0].Exits) != 0 || got.Exit != 0 {
				t.Fatalf("physical exit exposed: %+v", live.Nodes[0])
			}
			if client == member && (live.Nodes[0].Name != "入口 1" || live.Nodes[0].ID != 0) {
				t.Fatalf("physical entrance exposed: %+v", live.Nodes[0])
			}
			if client == admin && live.Nodes[0].ID != entryDevice.ID {
				t.Fatalf("administrator lost entrance identity: %+v", live.Nodes[0])
			}
		} else if got.Exit != 3 || len(live.Nodes[0].Exits) != 2 {
			t.Fatalf("administrator did not receive the selected exit and candidates: %+v", live.Nodes[0])
		}
		if len(steps) != 2 || steps[0] != want || steps[1] != trace.Steps[1] || got.Total == nil || got.Total.LatencyMS != 9 {
			t.Fatalf("wrong live diagnostic steps: %+v", steps)
		}
		var history struct{ Lanes []probeHistoryLane }
		testRequest(t, client, "GET", diagnosticURL+"/history", nil, nil, 200, &history)
		if len(history.Lanes) != 2 || history.Lanes[0].Measurement != "line" || history.Lanes[1].Measurement != "legacy" ||
			len(history.Lanes[0].Segments) != 2 || history.Lanes[0].TotalMS != 9*int64(history.Lanes[0].Attempts) || history.Lanes[1].TotalMS != 9 {
			t.Fatalf("missing diagnostic history: %+v", history.Lanes)
		}
		segment := history.Lanes[0].Segments[0]
		if segment.GroupID != 0 || segment.Transport != "" || segment.Attempts < 1 || segment.TotalMS != 4*int64(segment.Attempts) {
			t.Fatalf("wrong historical diagnostic segment: %+v", segment)
		}
	}
	go func() {
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && t.Context().Err() == nil; time.Sleep(5 * time.Millisecond) {
			if task := s.pollDiagnostic(1, nil); task != nil && task.ProbeAll {
				if task.ProbePaths || task.ProbeExit != 0 {
					t.Errorf("line overview requested physical exit paths: %+v", task)
				}
				s.pollDiagnostic(1, &wire.DiagnosticResult{ID: task.ID, RuleStatus: "running", Measurements: []wire.ProbeMeasurement{{
					Network: "tcp", Lane: "primary", Status: "ok", LatencyMS: 9, SegmentSum: true, Exit: 3, Path: 1,
				}}})
				return
			}
		}
	}()
	request, err := http.NewRequestWithContext(t.Context(), "POST", diagnosticURL+"?all=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := admin.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	events := json.NewDecoder(response.Body)
	var overview struct{ LineName string }
	if err := events.Decode(&overview); err != nil || overview.LineName != line.Name {
		t.Fatalf("overview did not identify the line: %+v, %v", overview, err)
	}
	var update struct{ Node probeOverviewRow }
	if err := events.Decode(&update); err != nil || len(update.Node.Measurements) != 1 {
		t.Fatalf("overview did not report latency: %+v, %v", update, err)
	}
	measurement := update.Node.Measurements[0]
	if measurement.Exit != 0 || measurement.ExitName != "" || measurement.Path != 0 || measurement.LatencyMS != 9 {
		t.Fatalf("unexpected line measurement: %+v", measurement)
	}
	var completion struct{ Done bool }
	if err := events.Decode(&completion); err != nil || !completion.Done {
		t.Fatalf("overview did not complete: %+v, %v", completion, err)
	}
	line.Members[0].Device = 2
	testRequest(t, admin, "PUT", fmt.Sprintf("%s/admin/overlay-lines/%d", base, line.ID), nil, line, 200, nil)
	if _, err := s.accountTraffic(1, 1, &wire.Report{ID: "spool-after-entry-move", CollectedAt: time.Now().Unix(),
		Traffic: []wire.Traffic{{RuleID: first.ID, In: 10, Out: 5, Ratio: rule.EntryRatio}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT inbound+outbound FROM traffic WHERE rule_id=?", first.ID).Scan(&total); err != nil || total != 115 {
		t.Fatalf("previous entry spool dropped: %d, %v", total, err)
	}
	_, permitted, err = s.projectOverlay(s.devices[3], cachedConfig{})
	if err != nil || len(permitted) != 3 || slices.ContainsFunc(permitted, func(permit wire.OverlayAccess) bool {
		return permit.Source != "100.64.0.2" || permit.Ticket == primary.Ticket
	}) {
		t.Fatalf("previous entry kept relay access: %+v, %v", permitted, err)
	}
	line.Enabled = false
	testRequest(t, admin, "PUT", fmt.Sprintf("%s/admin/overlay-lines/%d", base, line.ID), nil, line, 200, nil)
	var paused struct{ Error string }
	testRequest(t, member, "PUT", fmt.Sprintf("%s/rules/%d", base, memberRule.ID), nil, memberRule, 400, &paused)
	if paused.Error != "入口线路已暂停" {
		t.Fatalf("unexpected pause message: %s", paused.Error)
	}
	testRequest(t, member, "POST", base+"/rules/batch", nil, map[string]any{"action": "enable", "ids": []int64{memberRule.ID}}, 409, &paused)
	if paused.Error != "入口线路已暂停" {
		t.Fatalf("unexpected batch pause message: %s", paused.Error)
	}
	s.configMu.Lock()
	delete(s.configs, line.ID)
	s.configMu.Unlock()
	entry, _, err = s.projectOverlay(s.devices[2], cachedConfig{})
	if err != nil || len(entry.value.Rules) != 1 || entry.value.Rules[0].ID != sibling.ID {
		t.Fatalf("paused line published: %+v, %v", entry.value, err)
	}
}

func TestOverlayInheritedProtocolFollowsEachEntryGroup(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "overlay-inherit.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	giveFixtureUsersActivePlan(t, s)
	if _, err := s.db.Exec(`
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds,default_network) VALUES
			(1,'entry-tcp-udp','entry',10000,65525,1000,0,30,'both'),
			(2,'entry-udp','entry',10000,65525,1000,0,30,'udp'),
			(3,'exit','exit',10000,65525,1000,0,30,'tcp'),
			(4,'mesh','overlay',10000,65525,1000,0,30,'tcp');
		INSERT INTO overlay_lines(group_id,enabled,strategy) VALUES(4,1,'fixed');
		INSERT INTO overlay_groups(line,device_group,role,weight) VALUES
			(4,1,'entry',1),(4,2,'entry',1),(4,3,'primary',1);
		INSERT INTO devices(id,group_id,token,registration) VALUES
			(1,1,'entry-both','{"name":"Entry both"}'),(2,2,'entry-udp','{"name":"Entry UDP"}'),
			(3,3,'exit','{"name":"Exit"}');
		INSERT INTO rules(id,owner,entry,port,json) VALUES
			(1,1,4,19000,'{"name":"inherited","owner":1,"entry":4,"port":19000,"protocol":"inherit","targets":["target.test:443"],"enabled":true}');
	`); err != nil {
		t.Fatal(err)
	}
	for id, group := range map[int64]int64{1: 1, 2: 2, 3: 3} {
		address := fmt.Sprintf("100.64.0.%d", id)
		device := wire.Device{ID: id, GroupID: group, Online: true, LastSeen: time.Now(),
			Overlay: &wire.OverlayStatus{Address: address, Tailnet: "test.ts.net"}}
		if id == 3 {
			device.Overlay.Hop = &wire.Hop{Addr: address + ":38473", Transport: "tls-mux"}
		}
		s.devices[id] = device
	}
	virtual, err := s.nodeConfig(4)
	if err != nil || len(virtual.value.Rules) != 1 || virtual.value.Rules[0].Protocol != "inherit" {
		t.Fatalf("virtual line resolved inheritance before selecting a physical entry: %+v, %v", virtual.value.Rules, err)
	}
	var listed []ruleRow
	request := httptest.NewRequest(http.MethodGet, "/api/rules?id=1", nil)
	response := httptest.NewRecorder()
	s.listRules(response, request, User{ID: 1, Admin: true})
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &listed) != nil ||
		len(listed) != 1 || listed[0].EffectiveNetwork != "inherit" {
		t.Fatalf("rule list did not preserve inherited protocol label: %s", response.Body.String())
	}
	entryBoth, _, err := s.projectOverlay(s.devices[1], cachedConfig{})
	if err != nil || len(entryBoth.value.Rules) != 1 || entryBoth.value.Rules[0].Protocol != "both" {
		t.Fatalf("TCP+UDP entry did not inherit its device group default: %+v, %v", entryBoth.value.Rules, err)
	}
	entryUDP, _, err := s.projectOverlay(s.devices[2], cachedConfig{})
	if err != nil || len(entryUDP.value.Rules) != 1 || entryUDP.value.Rules[0].Protocol != "udp" {
		t.Fatalf("UDP entry did not inherit its device group default: %+v, %v", entryUDP.value.Rules, err)
	}
	_, access, err := s.projectOverlay(s.devices[3], cachedConfig{})
	if err != nil || len(access) != 2 {
		t.Fatalf("exit did not receive permissions for both entries: %+v, %v", access, err)
	}
	networks := make(map[string]string)
	for _, permission := range access {
		networks[permission.Source] = permission.Network
	}
	if networks["100.64.0.1"] != "both" || networks["100.64.0.2"] != "udp" {
		t.Fatalf("exit permissions do not match each entry protocol: %+v", networks)
	}
	entryBothDevice := s.devices[1]
	entryBothDevice.Metrics = wire.Metrics{ListenerLimit: 1, BindAddresses: 1, UDPBindAddresses: 1}
	s.devices[1] = entryBothDevice
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.checkGroupCapacity(tx, 4); err == nil || !strings.Contains(err.Error(), "需要 2 个监听") {
		t.Fatalf("capacity check ignored the inherited UDP listener: %v", err)
	}
	_ = tx.Rollback()
	if _, err = s.db.Exec("UPDATE groups SET default_network='tcp' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	updated, _, err := s.projectOverlay(s.devices[1], cachedConfig{})
	if err != nil || len(updated.value.Rules) != 1 || updated.value.Rules[0].Protocol != "tcp" ||
		updated.value.Revision == entryBoth.value.Revision {
		t.Fatalf("entry default change was not projected automatically: %+v, %v", updated.value.Rules, err)
	}
}

func TestOverlayQuotaPreservesStandbyHeadroom(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "quota.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	giveFixtureUsersActivePlan(t, s)
	_, err = s.db.Exec(`
		UPDATE users SET quota=1048576,unlimited_traffic=0 WHERE id=1;
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds)
			VALUES(1,'physical','both',10000,65525,1000,0,30),(2,'overlay','overlay',10000,65525,2000,0,30);
		INSERT INTO devices(id,group_id,token,registration) VALUES(1,1,'e','{}'),(2,1,'p','{}'),(3,1,'b','{}');
		INSERT INTO overlay_lines(group_id,enabled,strategy) VALUES(2,1,'failover');
		INSERT INTO overlay_members(line,device,role,weight) VALUES(2,1,'entry',1),(2,2,'primary',1),(2,3,'backup',1);
		INSERT INTO rules(id,owner,entry,port,json) VALUES(1,1,2,10000,'{"enabled":true}');
	`)
	if err != nil {
		t.Fatal(err)
	}
	entryRule := wire.Forward{Rule: wire.Rule{ID: 1, Owner: 1}, OverlayLine: true, EntryRatio: 2000, QuotaManaged: true}
	exitMeter := wire.ExitMeter{Rule: 1, Owner: 1, Group: 1, Ratio: 1000, Managed: true, Overlay: true}.Sign(s.meterKey)
	allocate := func(node int64, rules []wire.Forward, claim wire.QuotaClaim) wire.QuotaGrant {
		t.Helper()
		grants, _, err := s.allocateNodeQuota(node, 1, "0123456789abcdefghijklmnop", rules, []wire.QuotaClaim{claim}, true, map[string]struct{}{exitMeter: {}})
		if err != nil || len(grants) != 1 {
			t.Fatalf("node %d did not receive a grant: %+v, %v", node, grants, err)
		}
		return grants[0]
	}
	claim := wire.QuotaClaim{Owner: 1, Want: true}
	entry := allocate(1, []wire.Forward{entryRule}, claim)
	claim.ID = entry.ID
	for range 20 {
		entry = allocate(1, []wire.Forward{entryRule}, claim)
	}
	claim.ID, claim.ExitMeter = "", exitMeter
	grants, _, err := s.allocateNodeQuota(3, 1, "0123456789abcdefghijklmnop", nil, []wire.QuotaClaim{claim}, true, nil)
	if err != nil || len(grants) != 0 {
		t.Fatalf("an inactive overlay meter received allowance: %+v, %v", grants, err)
	}
	primary := allocate(2, nil, claim)
	backup := allocate(3, nil, claim)
	const budget = 1048576 * 1000
	if entry.Allocated+primary.Allocated+backup.Allocated > budget || backup.Allocated < budget/4 {
		t.Fatalf("unbalanced allowances: entry %d, primary %d, backup %d", entry.Allocated, primary.Allocated, backup.Allocated)
	}
	claim.ID, claim.Close, claim.Want, claim.Spent = backup.ID, true, false, 1000
	grants, closed, err := s.allocateNodeQuota(3, 1, "0123456789abcdefghijklmnop", nil, []wire.QuotaClaim{claim}, true, nil)
	if err != nil || len(grants) != 0 || len(closed) != 1 || closed[0] != backup.ID {
		t.Fatalf("revoked exit's final usage did not settle: %+v, %v, %v", grants, closed, err)
	}
	var used int64
	if err := s.db.QueryRow("SELECT used FROM users WHERE id=1").Scan(&used); err != nil || used != 1 {
		t.Fatalf("final usage %d, %v", used, err)
	}
}

func TestOverlayTracksDeviceGroupsAndCleansUpMembership(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "overlay-groups.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	base := server.URL + "/api"
	testRequest(t, admin, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": "fixture-password"}, 200, nil)
	giveFixtureUsersActivePlan(t, s)
	_, err = s.db.Exec(`
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds,connect_host) VALUES
		(1,'Ingress','entry',10000,65525,1000,0,30,'ingress.example.org'),
		(2,'Egress','exit',10000,65525,1000,0,30,''),
		(3,'Other ingress','entry',10000,65525,1000,0,30,''),
		(4,'Monitor','monitor',10000,65525,1000,0,30,''),
		(5,'Other egress','exit',10000,65525,1000,0,30,'');
		UPDATE groups SET allowed_to='[5]',routing='{"ingressMode":"direct"}' WHERE id=1;
		UPDATE groups SET allowed_from='[3]',routing='{"addressMode":"static","staticAddress":"ordinary.example.org:2443"}' WHERE id=2;
	`)
	if err != nil {
		t.Fatal(err)
	}
	var line, sibling overlayLine
	input := overlayLine{Name: "Custom route", Ratio: 1500, Enabled: true, Strategy: "fixed",
		Groups: []overlayGroupMember{{1, "entry", 1}, {2, "primary", 1}}}
	for _, group := range []int64{3, 4} {
		invalid := input
		invalid.Groups = slices.Clone(input.Groups)
		invalid.Groups[1].Group = group
		testRequest(t, admin, "POST", base+"/admin/overlay-lines", nil, invalid, 400, nil)
	}
	testRequest(t, admin, "POST", base+"/admin/overlay-lines", nil, input, 200, &line)
	input.Name = "Sibling route"
	testRequest(t, admin, "POST", base+"/admin/overlay-lines", nil, input, 200, &sibling)
	var rule wire.Rule
	testRequest(t, admin, "POST", base+"/rules", nil, wire.Rule{Name: "reserved", Entry: line.ID, Port: 19080, Enabled: true,
		Targets: []string{"127.0.0.1:80"}}, 200, &rule)
	testRequest(t, admin, "POST", base+"/rules", nil, wire.Rule{Name: "conflict without enrolled nodes", Entry: sibling.ID, Port: 19080, Enabled: true,
		Targets: []string{"127.0.0.1:81"}}, 400, nil)
	testRequest(t, admin, "POST", base+"/rules", nil, wire.Rule{Name: "ordinary ingress requires direct forwarding", Entry: 1, Port: 19081, Enabled: true,
		Path: []int64{2}, Targets: []string{"127.0.0.1:80"}}, 400, nil)
	_, err = s.db.Exec(`INSERT INTO devices(id,group_id,token,registration) VALUES
		(5,1,?,'{"name":"localhost"}'),(6,2,?,'{"name":"localhost"}'),
		(7,1,?,'{"name":"localhost"}'),(8,2,?,'{"name":"localhost"}')`, digest("entry-a"), digest("exit-a"), digest("entry-b"), digest("exit-b"))
	if err != nil {
		t.Fatal(err)
	}
	checkRole := func(nodeID int64, credential string, want wire.OverlayRole, configured bool) {
		t.Helper()
		var reply wire.Sync
		testRequest(t, admin, "POST", base+"/node/sync",
			map[string]string{"Authorization": "Bearer " + credential, "X-Node-ID": fmt.Sprint(nodeID)},
			wire.Heartbeat{AcceptOverlayRole: true}, 200, &reply)
		if reply.OverlayRole != want {
			t.Fatalf("node %d received role %q, want %q", nodeID, reply.OverlayRole, want)
		}
		if reply.OverlayConfigured == nil || *reply.OverlayConfigured != configured {
			t.Fatalf("node %d did not report configured=%t", nodeID, configured)
		}
	}
	checkRole(5, "entry-a", wire.OverlayEntry, true)
	checkRole(6, "exit-a", wire.OverlayExit, true)
	for id, group := range map[int64]int64{5: 1, 6: 2, 7: 1, 8: 2} {
		address := fmt.Sprintf("100.64.0.%d", id)
		s.mu.Lock()
		s.devices[id] = wire.Device{ID: id, GroupID: group, LastSeen: time.Now(),
			Overlay: &wire.OverlayStatus{Address: address, Tailnet: "test", Hop: &wire.Hop{Addr: address + ":38473"}}}
		s.mu.Unlock()
	}
	for id, role := range map[int64]wire.OverlayRole{5: wire.OverlayEntry, 6: wire.OverlayExit, 7: wire.OverlayEntry, 8: wire.OverlayExit} {
		if got, configured, err := s.overlayRole(t.Context(), id); err != nil || got != role || !configured {
			t.Fatalf("new member %d: %s, %v", id, got, err)
		}
	}
	invalid := input
	invalid.Groups = nil
	invalid.Members = []overlayMember{{5, "entry", 1}, {7, "primary", 1}}
	testRequest(t, admin, "POST", base+"/admin/overlay-lines", nil, invalid, 400, nil)
	type deviceGroup struct {
		ID     int64
		Kind   string
		Nodes  int
		Online int
	}
	var catalog struct {
		Lines  []overlayLine
		Groups []deviceGroup
	}
	testRequest(t, admin, "GET", base+"/admin/overlay-lines", nil, nil, 200, &catalog)
	for _, want := range []deviceGroup{{1, "entry", 2, 2}, {2, "exit", 2, 2}} {
		if !slices.Contains(catalog.Groups, want) {
			t.Fatalf("device %d is missing its two online machines: %+v", want.ID, catalog.Groups)
		}
	}
	for _, line := range catalog.Lines {
		if len(line.Members) != 4 {
			t.Fatalf("line did not adopt all registered machines: %+v", line)
		}
	}
	permits := make(map[int64][]wire.OverlayAccess)
	for _, exit := range []int64{6, 8} {
		_, access, err := s.projectOverlay(s.devices[exit], cachedConfig{})
		if err != nil || len(access) != 2 {
			t.Fatalf("exit %d did not authorize both entrances: %+v, %v", exit, access, err)
		}
		permits[exit] = access
	}
	for _, entry := range []int64{5, 7} {
		config, _, err := s.projectOverlay(s.devices[entry], cachedConfig{})
		if err != nil || len(config.value.Rules) != 1 || len(config.value.Rules[0].Routes) != 2 {
			t.Fatalf("entry %d did not receive both exits: %+v, %v", entry, config.value, err)
		}
		for _, exit := range []int64{6, 8} {
			source := s.devices[entry].Overlay.Address
			privateAddress := s.devices[exit].Overlay.Hop.Addr
			if !slices.ContainsFunc(config.value.Rules[0].Routes, func(hops []wire.Hop) bool {
				return len(hops) == 1 && hops[0].Addr == privateAddress
			}) {
				t.Fatalf("missing private route from %d to %d: %+v", entry, exit, config.value.Rules[0].Routes)
			}
			route := config.value.Rules[0].Overlay[privateAddress]
			if route.DirectOnly || route.Ticket == "" || !slices.ContainsFunc(permits[exit], func(access wire.OverlayAccess) bool {
				return access.Source == source && access.Ticket == route.Ticket
			}) {
				t.Fatalf("wrong overlay policy or authorization from %d to %d: %+v", entry, exit, route)
			}
		}
	}
	diagnosticURL := fmt.Sprintf("%s/rules/%d/diagnose", base, rule.ID)
	var diagnostic struct{ Nodes []entryDiagnostic }
	testRequest(t, admin, "POST", diagnosticURL+"?status=1", nil, nil, 200, &diagnostic)
	if len(diagnostic.Nodes) != 2 || diagnostic.Nodes[0].ID != 5 || diagnostic.Nodes[1].ID != 7 ||
		diagnostic.Nodes[0].HistorySource == "" || diagnostic.Nodes[1].HistorySource == "" ||
		diagnostic.Nodes[0].HistorySource == diagnostic.Nodes[1].HistorySource {
		t.Fatalf("grouped entrances do not have distinct sample sources: %+v", diagnostic.Nodes)
	}
	now := time.Now()
	if err := s.planRuleProbes(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	var planned int
	if err := s.db.QueryRow("SELECT count(*) FROM rule_probe_slots WHERE rule=? AND at=? AND node IN (5,7)",
		rule.ID, probeKey(rule.ID, 300, now).at).Scan(&planned); err != nil || planned != 2 {
		t.Fatalf("expected a probe for each grouped entrance in the current period, got %d: %v", planned, err)
	}
	for i, sample := range []struct {
		entry int
		exit  int64
		steps [3]wire.ProbeStep
	}{
		{0, 6, [3]wire.ProbeStep{{Status: "ok", Phase: "line_rtt", LatencyMS: 12, GroupID: 2, Transport: "tls-mux"},
			{Status: "ok", Phase: "exit_dial", LatencyMS: 21}, {Status: "ok", Phase: "forward_connect", LatencyMS: 40}}},
		{0, 8, [3]wire.ProbeStep{{Status: "ok", Phase: "line_rtt", LatencyMS: 18},
			{Status: "ok", Phase: "exit_dial", LatencyMS: 23}, {Status: "ok", Phase: "forward_connect", LatencyMS: 45}}},
		{1, 6, [3]wire.ProbeStep{{Status: "ok", Phase: "line_rtt", LatencyMS: 80, GroupID: 2, Transport: "tls-mux"},
			{Status: "failed", Phase: "exit_dial"}, {Status: "failed", Phase: "forward_connect"}}},
	} {
		links := []wire.LinkProbe{{Network: "tcp", Lane: "primary", MeasuresTarget: true,
			Traces: []wire.RouteTrace{{Hops: 1, Steps: sample.steps[:2], Total: &sample.steps[2], Exit: sample.exit}}}}
		if err := s.saveManualRuleProbe(t.Context(), probeKey(rule.ID, 300, now.Add(-time.Duration(i+1)*5*time.Minute)),
			line.ID, diagnostic.Nodes[sample.entry].ID, diagnostic.Nodes[sample.entry].HistorySource, links); err != nil {
			t.Fatal(err)
		}
	}
	for _, check := range []struct {
		source                        string
		attempts, failures            int
		total, private, targetLatency int64
	}{
		{diagnostic.Nodes[0].HistorySource, 2, 0, 74, 30, 44},
		{diagnostic.Nodes[1].HistorySource, 1, 1, 0, 80, 0},
		{"", 3, 1, 74, 110, 44},
	} {
		endpoint := diagnosticURL + "/history?range=live"
		if check.source != "" {
			endpoint += "&source=" + check.source
		}
		var history struct{ Lanes []probeHistoryLane }
		testRequest(t, admin, "GET", endpoint, nil, nil, 200, &history)
		if len(history.Lanes) != 1 {
			t.Fatalf("unexpected history lanes: %+v", history.Lanes)
		}
		got := history.Lanes[0]
		if got.Attempts != check.attempts || got.Failed != check.failures || got.TotalMS != check.total || len(got.Segments) != 2 ||
			got.Segments[0].TotalMS != check.private || got.Segments[0].Failed != 0 ||
			got.Segments[1].TotalMS != check.targetLatency || got.Segments[1].Failed != check.failures {
			t.Fatalf("wrong scoped line or segment measurements: %+v", got)
		}
	}
	input = line
	input.DirectOnly = true
	testRequest(t, admin, "PUT", fmt.Sprintf("%s/admin/overlay-lines/%d", base, line.ID), nil, input, 200, nil)
	for _, mode := range []string{"relay", "personal"} {
		ingress := wire.DeviceGroup{Name: "Ingress", Kind: "entry", FirstPort: 10000, LastPort: 65525,
			Ratio: 1000, OfflineSeconds: 30, ConnectHost: "ingress.example.org", AllowedTo: []int64{5}, Routing: wire.RelayRouting{IngressMode: mode}}
		testRequest(t, admin, "PUT", base+"/admin/groups/1", nil, ingress, 200, nil)
		if mode == "relay" {
			var rejected struct{ Error string }
			testRequest(t, admin, "POST", base+"/rules", nil, wire.Rule{Name: "ordinary link is still restricted", Entry: 1, Port: 19081,
				Enabled: true, Path: []int64{2}, Targets: []string{"127.0.0.1:80"}}, 400, &rejected)
			if rejected.Error != "相邻设备组之间不允许转发" {
				t.Fatalf("ordinary route failed for an unexpected reason: %s", rejected.Error)
			}
		}
		config, _, err := s.projectOverlay(s.devices[5], cachedConfig{})
		if err != nil || len(config.value.Rules) != 1 || len(config.value.Rules[0].Overlay) != 2 {
			t.Fatalf("physical ingress mode %q affected the overlay configuration: %+v, %v", mode, config.value, err)
		}
		for _, route := range config.value.Rules[0].Overlay {
			if !route.DirectOnly {
				t.Fatal("the line's own Tailscale direct-only setting was lost")
			}
		}
	}
	_, err = s.db.Exec(`INSERT INTO devices(id,group_id,token,registration) VALUES
		(9,2,'duplicate-exit','{}'),(10,1,'duplicate-entry','{}')`)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	duplicateExit := s.devices[6]
	duplicateExit.ID = 9
	duplicateHop := *duplicateExit.Overlay.Hop
	duplicateHop.Token = "different credentials"
	duplicateStatus := *duplicateExit.Overlay
	duplicateStatus.Hop = &duplicateHop
	duplicateExit.Overlay = &duplicateStatus
	s.devices[9] = duplicateExit
	duplicateEntry := s.devices[5]
	duplicateEntry.ID = 10
	s.devices[10] = duplicateEntry
	s.mu.Unlock()
	config, _, err := s.projectOverlay(s.devices[5], cachedConfig{})
	if err != nil || len(config.value.Rules) != 1 || len(config.value.Rules[0].Routes) != 2 ||
		config.value.Rules[0].Overlay[duplicateHop.Addr].Ticket != permits[6][0].Ticket {
		t.Fatalf("re-enrollment replaced the established exit credentials: %+v, %v", config.value, err)
	}
	_, access, err := s.projectOverlay(duplicateExit, cachedConfig{})
	if err != nil || len(access) != 0 {
		t.Fatalf("duplicate exit unexpectedly received permits: %+v, %v", access, err)
	}
	config, _, err = s.projectOverlay(duplicateEntry, cachedConfig{})
	if err != nil || len(config.value.Rules) != 0 {
		t.Fatalf("duplicate entry would bind the same listener: %+v, %v", config.value, err)
	}
	var visibleGroups []wire.DeviceGroup
	testRequest(t, admin, "GET", base+"/groups", nil, nil, 200, &visibleGroups)
	for id, address := range map[int64]string{1: "ingress.example.org", line.ID: "", sibling.ID: ""} {
		index := slices.IndexFunc(visibleGroups, func(group wire.DeviceGroup) bool { return group.ID == id })
		if index < 0 || visibleGroups[index].ConnectHost != address {
			t.Fatalf("group %d did not use its configured address %q: %+v", id, address, visibleGroups)
		}
	}
	testRequest(t, admin, "DELETE", fmt.Sprintf("%s/admin/overlay-lines/%d", base, line.ID), nil, nil, 409, nil)
	testRequest(t, admin, "DELETE", fmt.Sprintf("%s/rules/%d", base, rule.ID), nil, nil, 204, nil)
	testRequest(t, admin, "DELETE", fmt.Sprintf("%s/admin/overlay-lines/%d", base, line.ID), nil, nil, 204, nil)
	checkRole(5, "entry-a", wire.OverlayEntry, true)
	checkRole(6, "exit-a", wire.OverlayExit, true)
	sibling.Enabled = false
	testRequest(t, admin, "PUT", fmt.Sprintf("%s/admin/overlay-lines/%d", base, sibling.ID), nil, sibling, 200, nil)
	checkRole(5, "entry-a", wire.OverlayOff, true)
	checkRole(6, "exit-a", wire.OverlayOff, true)
	testRequest(t, admin, "DELETE", fmt.Sprintf("%s/admin/overlay-lines/%d", base, sibling.ID), nil, nil, 204, nil)
	checkRole(5, "entry-a", wire.OverlayOff, false)
	checkRole(6, "exit-a", wire.OverlayOff, false)
	var devices int
	if err := s.db.QueryRow("SELECT count(*) FROM devices").Scan(&devices); err != nil || devices != 6 {
		t.Fatalf("deleting lines changed physical devices: %d, %v", devices, err)
	}
}
