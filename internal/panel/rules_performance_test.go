package panel

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestRulePageKeepsGroupPoliciesAndTrafficSeparate(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "rules.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	giveFixtureUsersActivePlan(t, s)
	_, err = s.db.Exec(`
		INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds,ingress,default_network) VALUES
			(1,'tcp','entry',10000,20000,1000,0,30,'{"disableUDP":true}','both'),
			(2,'both','entry',10000,20000,1000,0,30,'{}','both'),
			(3,'udp','entry',10000,20000,1000,0,30,'{}','udp');
		INSERT INTO rules(id,owner,entry,port,json) VALUES
			(1,1,1,10001,'{"entry":1,"protocol":"inherit","enabled":true}'),
			(2,1,2,10002,'{"entry":2,"protocol":"inherit","enabled":true}'),
			(3,1,3,10003,'{"entry":3,"protocol":"inherit","enabled":true}');
		INSERT INTO traffic(rule_id,inbound,outbound) VALUES(1,123,0),(2,0,32),(3,1,9);
	`)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, "/rules?sort=traffic", bytes.NewBufferString("[2,3,1]"))
		w := httptest.NewRecorder()
		s.listRules(w, r, User{ID: 1})
		var rows []ruleRow
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 3 {
			t.Fatalf("%s: %s", method, w.Body.String())
		}
		for i, network := range []string{"tcp", "both", "udp"} {
			if rows[i].ID != int64(i+1) || rows[i].Runtime != "offline" || method == "GET" && rows[i].EffectiveNetwork != network {
				t.Fatalf("%s: %+v", method, rows[i])
			}
		}
		if method == "GET" && (rows[0].In != 123 || rows[1].Out != 32) {
			t.Fatal("missing counters")
		}
	}
}

func BenchmarkRulePage(b *testing.B) {
	s, err := Open(Options{Database: filepath.Join(b.TempDir(), "bench.db"), AdminPassword: "fixture-password"})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	giveFixtureUsersActivePlan(b, s)
	_, err = s.db.Exec(`
 INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds,chain) VALUES (1,'entry','entry',10000,20000,1000,0,300,'[]');
 INSERT INTO devices(id,group_id,token,registration) VALUES (1,1,'entry','{}');
 WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<500)
 INSERT INTO rules(id,owner,entry,port,json)
 SELECT n,1,1,10000+n,json_object('name','test'||n,'entry',1,'port',10000+n,'protocol','tcp','enabled',json('true'),'targets',json_array('example.org:443')) FROM ids;
 INSERT INTO traffic(rule_id,inbound,outbound) SELECT id,1234,4321 FROM rules;
 `)
	if err != nil {
		b.Fatal(err)
	}
	config, err := s.nodeConfig(1)
	if err != nil || len(config.value.Rules) != 500 {
		b.Fatalf("compile rules: %d %v", len(config.value.Rules), err)
	}
	s.mu.Lock()
	s.devices[1] = wire.Device{ID: 1, GroupID: 1, LastSeen: time.Now(), Revision: config.value.Revision}
	s.mu.Unlock()
	ids := make([]int, 500)
	for i := range ids {
		ids[i] = i + 1
	}
	body, _ := json.Marshal(ids)
	for _, tc := range []struct {
		name, method string
		body         []byte
	}{{"list", "GET", nil}, {"status", "POST", body}} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				r := httptest.NewRequest(tc.method, "/rules?limit=500", bytes.NewReader(tc.body))
				w := httptest.NewRecorder()
				s.listRules(w, r, User{ID: 1})
				if w.Code != 200 {
					b.Fatal(w.Body.String())
				}
			}
		})
	}
}
