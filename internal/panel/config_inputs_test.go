package panel

import (
	"bytes"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDeploymentRefreshAndEviction(t *testing.T) {
	s := deploymentFixture(t, 2)
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	check := func(n int) cachedConfig {
		t.Helper()
		c := recheckGroup(t, s)
		fresh, err := s.compileGroup(1)
		if err != nil || len(c.value.Rules) != n || fresh.Revision != c.value.Revision {
			t.Fatalf("expected %d, got %d, cached %s vs fresh %s: %v", n, len(c.value.Rules), c.value.Revision, fresh.Revision, err)
		}
		return c
	}
	exec("UPDATE users SET quota=1000,unlimited_traffic=0")
	before := check(2)
	exec("UPDATE users SET used=900; UPDATE devices SET last_seen=unixepoch(),in_bytes=100")
	if check(2).inputs != before.inputs {
		t.Fatal("ordinary counter update rebuilt config")
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec("UPDATE users SET banned=1"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if check(2).inputs != before.inputs {
		t.Fatal("rollback invalidated config")
	}
	exec("UPDATE users SET used=1000")
	check(0)
	exec("UPDATE users SET used=0")
	check(2)
	exec("UPDATE users SET banned=1")
	check(0)
	exec("UPDATE users SET banned=0; UPDATE plans SET rate_mbps=23")
	if check(2).value.Rules[0].UserRate != 23 {
		t.Fatal("missed plan limit")
	}
	exec("UPDATE groups SET ratio=2000 WHERE id=2")
	check(2)
	exec("UPDATE devices SET relay_connect_ip='192.0.2.2',exit_weight=7 WHERE id=2")
	check(2)
	d := s.devices[2]
	d.ActiveRelayMode = "wss-mux"
	s.devices[2] = d
	if check(2).value.Rules[0].Routes[0][0].Transport != "wss-mux" {
		t.Fatal("missed transport change")
	}
	d.LastSeen = time.Now().Add(-time.Minute)
	s.devices[2] = d
	if len(check(2).value.Rules[0].Routes) != 0 {
		t.Fatal("offline route survived")
	}
	d.LastSeen = time.Now()
	s.devices[2] = d
	if len(check(2).value.Rules[0].Routes) != 1 {
		t.Fatal("online route missing")
	}
	exec("UPDATE devices SET token='revoked:exit' WHERE id=2")
	if len(check(2).value.Rules[0].Routes) != 0 {
		t.Fatal("revoked route survived")
	}
	exec("UPDATE rules SET json=json_set(json,'$.rateMbps',12) WHERE id=1")
	check(2)
	exec("UPDATE users SET expires=unixepoch()+3600")
	c := check(2)
	if s.inputsCurrent(c.inputs, c.inputs.generation, time.Unix(c.value.Rules[0].Expires, 0)) {
		t.Fatal("expired subscription reused")
	}
	exec("UPDATE users SET expires=unixepoch()-1")
	check(0)
	c.until = time.Now().Add(-2 * time.Hour)
	s.configs[1] = c
	s.configs[-3] = c
	s.configs[-2] = c
	s.pruneDeviceSessions()
	if len(s.configs) != 1 || s.configs[-2].value.Revision == "" {
		t.Fatal("unused configs retained or active projection discarded")
	}
}

func TestDeploymentProbeChangesWithinMinute(t *testing.T) {
	s := deploymentFixture(t, 1)
	now := time.Now().Truncate(5 * time.Minute)
	plan := func(want int) {
		t.Helper()
		if err := s.planRuleProbes(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := s.db.QueryRow("SELECT count(*) FROM rule_probe_slots").Scan(&n); err != nil || n != want {
			t.Fatalf("got %d slots, want %d: %v", n, want, err)
		}
	}
	plan(1)
	plan(1)
	if _, err := s.db.Exec("INSERT INTO settings VALUES('ruleProbeInterval','60')"); err != nil {
		t.Fatal(err)
	}
	plan(2)
	if _, err := s.db.Exec("INSERT INTO devices(id,group_id,token,registration) VALUES(3,1,'new','{}')"); err != nil {
		t.Fatal(err)
	}
	plan(3)
	now = now.Add(time.Minute)
	plan(5)
}

func TestDeploymentSettingsFreshAndScoped(t *testing.T) {
	s := deploymentFixture(t, 1)
	if _, err := s.db.Exec("INSERT INTO settings VALUES ('epayKey','fixture-payment-secret'),('registrationTurnstileSecret','fixture-registration-secret'),('telegramToken','fixture-private-token')"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Initial", "Changed"} {
		if _, err := s.db.Exec("UPDATE settings SET value=? WHERE key='name'", name); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.site(w, httptest.NewRequest("GET", "/api/site", nil))
		if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(name)) || bytes.Contains(w.Body.Bytes(), []byte("fixture-")) {
			t.Fatal("stale public settings or unexpected private field")
		}
		admin := httptest.NewRecorder()
		s.settings(admin, httptest.NewRequest("GET", "/api/admin/settings", nil), User{Admin: true})
		if admin.Code != 200 || bytes.Contains(admin.Body.Bytes(), []byte("fixture-registration-secret")) {
			t.Fatal("unexpected registration secret")
		}
	}
}
