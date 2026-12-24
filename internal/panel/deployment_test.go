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

func deploymentFixture(t testing.TB, n int) *Server {
	t.Helper()
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "deployment.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	giveFixtureUsersActivePlan(t, s)
	_, err = s.db.Exec(`
 INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds) VALUES
 (1,'entry','entry',10000,65525,1000,0,30),(2,'exit','exit',10000,65525,500,0,30);
 INSERT INTO devices(id,group_id,token,registration) VALUES(1,1,?,'{}'),(2,2,'exit','{"relayAddress":"127.0.0.1:46666","relayTransport":"tls"}');
 INSERT INTO settings(key,value) VALUES('name','Example'),('showShop','false');
 `, digest("fixture-node"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(`WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<?)
 INSERT INTO rules(id,owner,entry,port,json)
 SELECT n,1,1,10000+n,json_object('name','test'||n,'entry',1,'port',10000+n,'protocol','tcp','enabled',json('true'),'path',json_array(2),'targets',json_array('example.org:443')) FROM ids;
 `, n)
	if err != nil {
		t.Fatal(err)
	}
	s.devices[2] = wire.Device{ID: 2, GroupID: 2, LastSeen: time.Now()}
	s.warmUntil = time.Time{}
	return s
}

func recheckGroup(t testing.TB, s *Server) cachedConfig {
	t.Helper()
	s.configMu.Lock()
	c := s.configs[1]
	c.until = time.Time{}
	s.configs[1] = c
	s.configMu.Unlock()
	c, err := s.nodeConfig(1)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func BenchmarkDeployment(b *testing.B) {
	s := deploymentFixture(b, 1000)
	cfg := recheckGroup(b, s)
	if len(cfg.value.Rules) != 1000 || len(cfg.value.Rules[0].Routes) != 1 {
		b.Fatal("missing fixture routes")
	}
	input := wire.Heartbeat{Revision: cfg.value.Revision, AcceptExitMeter: true, AcceptOverlayRole: true, AcceptRelayTransports: true, AcceptHAProxy: true, AcceptHAProxyQuota: true, AcceptHAProxyLimits: true, AcceptAlternateRelayAddress: true, AcceptWebsocketMux: true, AcceptUDPProxy: true, AcceptIngress: true, AcceptFET: true, AcceptTLSPolicy: true, AcceptSharedTLS: true, AcceptPublicTargets: true}
	body, _ := json.Marshal(input)
	b.Run("site", func(b *testing.B) {
		r := httptest.NewRequest("GET", "/api/site", nil)
		for b.Loop() {
			w := httptest.NewRecorder()
			s.site(w, r)
			if w.Code != 200 {
				b.Fatal(w.Code)
			}
		}
	})
	b.Run("heartbeat1000", func(b *testing.B) {
		for b.Loop() {
			s.configMu.Lock()
			current := s.configs[1]
			current.until = time.Time{}
			s.configs[1] = current
			s.configMu.Unlock()
			r := httptest.NewRequest("POST", "/api/node/sync", bytes.NewReader(body))
			r.Header.Set("Authorization", "Bearer fixture-node")
			r.Header.Set("X-Node-ID", "1")
			w := httptest.NewRecorder()
			s.syncNode(w, r)
			if w.Code != 200 || w.Body.Len() > 4096 {
				b.Fatalf("sync %d, %d bytes", w.Code, w.Body.Len())
			}
		}
	})
	b.Run("idleScheduler", func(b *testing.B) {
		now := time.Now()
		for b.Loop() {
			if err := s.probeRuleBatch(b.Context(), now, now.Unix()); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("repeatPlan1000", func(b *testing.B) {
		now := time.Now()
		if err := s.planRuleProbes(b.Context(), now); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if err := s.planRuleProbes(b.Context(), now); err != nil {
				b.Fatal(err)
			}
		}
	})
}
