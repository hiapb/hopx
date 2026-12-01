package panel

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hopx/internal/wire"
)

func TestRuleDisplayIDsSurviveEditsAndRestarts(t *testing.T) {
	options := Options{Database: filepath.Join(t.TempDir(), "rules.db"), AdminPassword: "fixture-password"}
	open := func() *Server {
		t.Helper()
		s, err := Open(options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	s := open()
	giveFixtureUsersActivePlan(t, s)
	if _, err := s.db.Exec(`
		DROP INDEX rules_display_id;
		ALTER TABLE rules DROP COLUMN display_id;
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds)
		VALUES(1,'entry','entry',12000,12100,1000,0,30);
		INSERT INTO rules(id,owner,entry,port,json) VALUES
		(1,1,1,12000,'{"name":"old","entry":1,"port":12000,"protocol":"tcp","targets":["target.test:443"]}');
	`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	base := server.URL + "/api"
	testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": "admin", "password": options.AdminPassword}, 200, nil)
	var rows []ruleRow
	testRequest(t, client, "GET", base+"/rules?id=1", nil, nil, 200, &rows)
	if len(rows) != 1 || rows[0].ID != 1 || rows[0].DisplayID < 1000 || rows[0].DisplayID > 9999 {
		t.Fatalf("missing display ID for legacy rule: %+v", rows)
	}
	legacy := rows[0]
	newRule := wire.Rule{Name: "new", Entry: 1, Protocol: "tcp", Targets: []string{"target.test:443"}}
	testRequest(t, client, "POST", base+"/rules/batch", nil, ruleBatch{Action: "import", Rules: []wire.Rule{newRule, newRule}}, 200, nil)
	legacy.Name = "edited"
	testRequest(t, client, "PUT", base+"/rules/1", nil, legacy.Rule, 200, nil)
	testRequest(t, client, "GET", base+"/rules", nil, nil, 200, &rows)
	if len(rows) != 3 {
		t.Fatalf("expected one legacy rule and two new rules, got %d", len(rows))
	}
	seen := make(map[int64]bool)
	for _, row := range rows {
		if row.DisplayID < 1000 || row.DisplayID > 9999 || seen[row.DisplayID] {
			t.Fatalf("invalid or duplicate display ID: %d", row.DisplayID)
		}
		seen[row.DisplayID] = true
		if row.ID == legacy.ID && (row.Name != legacy.Name || row.DisplayID != legacy.DisplayID) {
			t.Fatalf("edit changed the legacy display ID or failed to save: %+v", row)
		}
	}
	server.Close()
	s.Close()
	s = open()
	for _, row := range rows {
		var displayID int64
		if err := s.db.QueryRow("SELECT display_id FROM rules WHERE id=?", row.ID).Scan(&displayID); err != nil || displayID != row.DisplayID {
			t.Fatalf("display ID changed on restart for rule %d: %d, %v", row.ID, displayID, err)
		}
	}
	if _, err := s.db.Exec("UPDATE rules SET display_id=? WHERE id=?", rows[0].DisplayID, rows[1].ID); err == nil {
		t.Fatal("database accepted a duplicate display ID")
	}
}

func TestRuleDisplayIDExhaustion(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "full.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds)
		VALUES(1,'entry','entry',1000,9999,1000,0,30);
		WITH RECURSIVE ids(n) AS (VALUES(1000) UNION ALL SELECT n+1 FROM ids WHERE n<9999)
		INSERT INTO rules(owner,entry,port,json,display_id) SELECT 1,1,n,'{}',n FROM ids;
	`); err != nil {
		t.Fatal(err)
	}
	if id, err := allocateRuleDisplayID(tx); err != nil || id < 10000 || id > 99999 {
		t.Fatalf("expected a five-digit number after exhaustion, got %d, %v", id, err)
	}
	for _, hole := range []int{9999, 1000} {
		if _, err := tx.Exec("UPDATE rules SET display_id=NULL WHERE port=?", hole); err != nil {
			t.Fatal(err)
		}
		if id, err := allocateRuleDisplayID(tx); err != nil || id != int64(hole) {
			t.Fatalf("expected the last free four-digit number %d, got %d: %v", hole, id, err)
		}
		if _, err := tx.Exec("UPDATE rules SET display_id=port WHERE port=?", hole); err != nil {
			t.Fatal(err)
		}
	}
}
