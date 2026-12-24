package panel

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestConfigDeltaMixedChanges(t *testing.T) {
	rule := func(id int64) wire.Forward { return wire.Forward{Rule: wire.Rule{ID: id}} }
	base := wire.Config{Revision: "base", Rules: []wire.Forward{rule(2), rule(4), rule(6), rule(8)}}
	next := wire.Config{Revision: "next", Rules: []wire.Forward{rule(1), rule(4), rule(5), rule(6), rule(9)}}
	next.Rules[1].RateMbps = 17
	delta := configDelta(base, next)
	if delta == nil || !slices.Equal(delta.Remove, []int64{2, 8}) || len(delta.Rules) != 4 || delta.Rules[1].RateMbps != 17 {
		t.Fatalf("missing edits: %+v", delta)
	}
	for i, id := range []int64{1, 4, 5, 9} {
		if delta.Rules[i].ID != id {
			t.Fatal("included an unchanged rule or returned edits out of order")
		}
	}
	slices.Reverse(next.Rules)
	if configDelta(base, next) != nil {
		t.Fatal("unordered rules should use a full snapshot")
	}
}

func TestRuleChangesOnlyWaitForAffectedRules(t *testing.T) {
	const password = "rule-status-fixture"
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "panel.db"), AdminPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	base := server.URL + "/api"
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": password}, 200, nil)
	subscribeTestAdmin(t, client, base)
	var group wire.DeviceGroup
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "entry", Kind: "entry", Ratio: 1000}, 200, &group)
	add := func(name, protocol string, port, rate int) wire.Rule {
		t.Helper()
		var rule wire.Rule
		testRequest(t, client, "POST", base+"/rules", nil, wire.Rule{Name: name, Entry: group.ID, Enabled: true, Protocol: protocol, Port: port, RateMbps: rate, Targets: []string{"127.0.0.1:8080"}}, 200, &rule)
		return rule
	}
	a, b := add("change", "inherit", 18001, 0), add("keep", "tcp", 18002, 0)
	for i := 1; i <= 2; i++ {
		if _, err := s.db.Exec("INSERT INTO devices(id,group_id,registration,token) VALUES(?,?,'{}',?)", i, group.ID, digest(fmt.Sprintf("status-test-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	compile := func() wire.Config {
		t.Helper()
		s.configMu.Lock()
		c := s.configs[group.ID]
		c.until = time.Time{}
		s.configs[group.ID] = c
		s.configMu.Unlock()
		cache, err := s.nodeConfig(group.ID)
		if err != nil {
			t.Fatal(err)
		}
		return cache.value
	}
	report := func(id int64, revision, failure string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.devices[id] = wire.Device{ID: id, GroupID: group.ID, AcceptRouteProbe: true, AcceptHAProxy: true, AcceptHAProxyLimits: true, LastSeen: time.Now(), Revision: revision, ApplyError: failure}
	}
	check := func(want map[int64]string) {
		t.Helper()
		ids := make([]int64, 0, len(want))
		for id := range want {
			ids = append(ids, id)
		}
		var rows []ruleRow
		testRequest(t, client, "POST", base+"/rules/status", nil, ids, 200, &rows)
		if len(rows) != len(want) {
			t.Fatalf("expected %d statuses, got %d", len(want), len(rows))
		}
		for _, row := range rows {
			if row.Runtime != want[row.ID] || row.Name != "" || row.Targets != nil {
				t.Fatalf("rule %d got %q, want %q or unexpected data", row.ID, row.Runtime, want[row.ID])
			}
		}
	}
	old := compile()
	report(1, old.Revision, "")
	report(2, old.Revision, "")
	check(map[int64]string{a.ID: "running", b.ID: "running"})
	a.Targets = []string{"127.0.0.1:9090"}
	testRequest(t, client, "PUT", fmt.Sprintf("%s/rules/%d", base, a.ID), nil, a, 200, nil)
	check(map[int64]string{a.ID: "syncing", b.ID: "running"})
	second := compile()
	check(map[int64]string{a.ID: "syncing", b.ID: "running"})
	report(1, old.Revision, "port busy")
	check(map[int64]string{a.ID: "failed", b.ID: "running"})
	var probe struct{ Nodes []entryDiagnostic }
	testRequest(t, client, "POST", fmt.Sprintf("%s/rules/%d/diagnose?status=1", base, b.ID), nil, nil, 200, &probe)
	if len(probe.Nodes) != 2 || probe.Nodes[0].Status != "running" || probe.Nodes[1].Status != "running" {
		t.Fatalf("unrelated probe blocked: %+v", probe.Nodes)
	}
	var failed []ruleRow
	testRequest(t, client, "GET", base+"/rules?state=failed", nil, nil, 200, &failed)
	if len(failed) != 1 || failed[0].ID != a.ID {
		t.Fatalf("incorrect failure filter: %v", failed)
	}
	report(1, second.Revision, "")
	check(map[int64]string{a.ID: "partial", b.ID: "running"})
	c := add("limited", "haproxy-tcp", 18003, 8)
	check(map[int64]string{a.ID: "partial", b.ID: "running", c.ID: "syncing"})
	third := compile()
	if f, ok := ruleInConfig(third, c.ID); !ok || !f.HAProxyLimited() || f.RateMbps != 8 {
		t.Fatal("limited HAProxy was omitted")
	}
	check(map[int64]string{a.ID: "partial", b.ID: "running", c.ID: "syncing"})
	testRequest(t, client, "POST", base+"/rules/batch", nil, map[string]any{"action": "disable", "ids": []int64{a.ID}}, 200, nil)
	compile()
	check(map[int64]string{a.ID: "paused", b.ID: "running", c.ID: "syncing"})
	testRequest(t, client, "DELETE", fmt.Sprintf("%s/rules/%d", base, a.ID), nil, nil, 204, nil)
	last := compile()
	check(map[int64]string{b.ID: "running", c.ID: "syncing"})
	report(1, last.Revision, "")
	report(2, last.Revision, "")
	check(map[int64]string{b.ID: "running", c.ID: "running"})
	headers := map[string]string{"Authorization": "Bearer status-test-2", "X-Node-ID": "2"}
	legacy := wire.Heartbeat{AcceptHAProxy: true, AcceptHAProxyQuota: true, AcceptExitMeter: true, AcceptHAProxyHandoff: true}
	var reply wire.Sync
	testRequest(t, server.Client(), "POST", base+"/node/sync", headers, legacy, 200, &reply)
	if reply.Config == nil || len(reply.Config.Rules) != 1 || reply.Config.Rules[0].ID != b.ID {
		t.Fatal("legacy node should only get the unrestricted rule")
	}
	legacy.Revision = reply.Config.Revision
	testRequest(t, server.Client(), "POST", base+"/node/sync", headers, legacy, 200, nil)
	check(map[int64]string{b.ID: "running", c.ID: "partial"})
	report(2, "unknown", "")
	check(map[int64]string{b.ID: "partial", c.ID: "partial"})
}

func TestOverlayRuleAcknowledgementUsesDeviceProjection(t *testing.T) {
	entry := wire.Rule{ID: 3, Entry: 5, Owner: 1, Enabled: true, Protocol: "inherit", Targets: []string{"example.org:443"}}
	row := ruleRow{Rule: entry, EffectiveNetwork: "inherit"}
	forward := wire.Forward{Rule: entry, OverlayLine: true, Overlay: map[string]wire.OverlayRoute{"100.64.0.1:1234": {Device: 7}}}
	forward.Protocol = "both"
	forward.Path = []int64{5}
	old := wire.Config{Revision: "one", Rules: []wire.Forward{forward}}
	next := wire.Config{Revision: "two", Rules: []wire.Forward{forward, {Rule: wire.Rule{ID: 4}}}}
	cache := cachedConfig{value: old}
	cache.publish(next)
	node := wire.Device{Online: true, Revision: "one", Overlay: &wire.OverlayStatus{Address: "100.64.0.2"}}
	if got := runtimeForRule([]runtimeNode{{&node, cache}}, 3, &row); got.matched != 1 || got.routes != 1 {
		t.Fatalf("unrelated rule invalidated overlay: %+v", got)
	}
	forward.Overlay = map[string]wire.OverlayRoute{"100.64.0.1:1234": {Device: 7, DirectOnly: true}}
	cache.publish(wire.Config{Revision: "three", Rules: []wire.Forward{forward}})
	if got := runtimeForRule([]runtimeNode{{&node, cache}}, 3, &row); got.matched != 0 || got.routes != 0 {
		t.Fatalf("unacknowledged route was counted: %+v", got)
	}
}
