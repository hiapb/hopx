package panel

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hopx/internal/wire"
)

func TestRandomPortUsesAvailableRangesAndExcludesConflicts(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "ports.db"), AdminPassword: "port-test-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tx, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds) VALUES
			(1,'入口','entry',47000,47004,1000,0,30),(2,'同机线路','overlay',47000,47004,1000,0,30);
		INSERT INTO overlay_lines(group_id,enabled,strategy) VALUES(2,1,'fixed');
		INSERT INTO overlay_groups(line,device_group,role,weight) VALUES(2,1,'entry',1);
		INSERT INTO rules(owner,entry,port,json) VALUES(1,2,47000,'{}')`); err != nil {
		t.Fatal(err)
	}
	group := wire.DeviceGroup{ID: 1, PortRanges: "47000-47001,47003-47004"}
	spans, err := groupPorts(group)
	if err != nil {
		t.Fatal(err)
	}
	rule := wire.Rule{}
	seen := make(map[int]bool)
	for range 24 {
		if err := findRulePort(tx, group, &rule, spans, nil); err != nil {
			t.Fatal(err)
		}
		if rule.Port != 47001 && rule.Port != 47003 && rule.Port != 47004 {
			t.Fatalf("allocated port outside the available ranges: %d", rule.Port)
		}
		seen[rule.Port] = true
	}
	if len(seen) < 2 {
		t.Fatalf("expected random selection, saw only %v", seen)
	}
	if err := findRulePort(tx, group, &rule, spans, []int{47004, 47003}); err != nil || rule.Port != 47001 {
		t.Fatalf("higher occupied sockets hid the remaining free port: %d, %v", rule.Port, err)
	}
	if err := findRulePort(tx, group, &rule, spans, []int{47004, 47003, 47001}); err == nil {
		t.Fatal("allocated a port in an exhausted pool")
	}
}

func TestOverlayBatchReusesRandomPortsAfterPreflight(t *testing.T) {
	const password = "port-test-password"
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "batch-ports.db"), AdminPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	base := server.URL + "/api"
	testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": password}, 200, nil)
	subscribeTestAdmin(t, client, base)

	var ingress, exit wire.DeviceGroup
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "入口", Kind: "entry", Ratio: 1000}, 200, &ingress)
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "出口", Kind: "exit", Ratio: 1000}, 200, &exit)
	var line overlayLine
	testRequest(t, client, "POST", base+"/admin/overlay-lines", nil, overlayLine{Name: "IEPL", Enabled: true, Ratio: 1000, Strategy: "fixed",
		Groups: []overlayGroupMember{{Group: ingress.ID, Role: "entry", Weight: 1}, {Group: exit.ID, Role: "primary", Weight: 1}}}, 200, &line)

	targets := []string{"127.0.0.1:443"}
	var original wire.Rule
	testRequest(t, client, "POST", base+"/rules", nil, wire.Rule{Name: "迁移规则", Entry: ingress.ID,
		Enabled: true, Port: 10000, Targets: targets}, 200, &original)
	var imported struct{ Rules []wire.Rule }
	testRequest(t, client, "POST", base+"/rules/batch", nil, ruleBatch{Action: "import", Rules: []wire.Rule{
		{Name: "导入一", Entry: line.ID, Enabled: true, Targets: targets},
		{Name: "导入二", Entry: line.ID, Enabled: true, Targets: targets},
	}}, 200, &imported)
	if len(imported.Rules) != 2 || imported.Rules[0].Port == imported.Rules[1].Port ||
		imported.Rules[0].Port == original.Port || imported.Rules[1].Port == original.Port {
		t.Fatalf("batch import collided with another rule: %+v", imported.Rules)
	}
	testRequest(t, client, "POST", base+"/rules/batch", nil, ruleBatch{Action: "reroute", IDs: []int64{original.ID}, Entry: line.ID}, 200, nil)
	var port int
	if err := s.db.QueryRow("SELECT port FROM rules WHERE id=? AND entry=?", original.ID, line.ID).Scan(&port); err != nil ||
		port == imported.Rules[0].Port || port == imported.Rules[1].Port {
		t.Fatalf("batch move selected a conflicting port: %d, %v", port, err)
	}
}
