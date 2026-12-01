package panel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestMeshJoinRequiresActiveMembershipAndKeepsNodeKeysSeparate(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("panel credentials were forwarded to the mesh backend")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer backend.Close()
	s, err := Open(Options{
		Database: filepath.Join(t.TempDir(), "mesh.db"), PublicURL: "http://127.0.0.1:38571",
		MeshURL: "https://mesh.example.test", MeshBackend: backend.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	issued := 0
	keyPrefix := "hskey-auth-" + strings.Repeat("a", 76)
	s.mesh.issue = func(context.Context) (string, error) {
		issued++
		return keyPrefix + fmt.Sprint(issued), nil
	}
	if _, err := s.db.Exec(`INSERT INTO groups(id,name,kind,first_port,last_port,ratio,user_group,offline_seconds) VALUES
		(1,'fixture entry','entry',10000,65525,1000,0,30),(2,'fixture exit','exit',10000,65525,1000,0,30),
		(3,'managed mesh','overlay',10000,65525,1000,0,30);
		INSERT INTO devices(id,group_id,token,registration) VALUES(1,1,?,'{}'),(2,1,?,'{}'),(3,2,?,'{}');
		INSERT INTO node_hosts(device,host_key) VALUES(1,'same-host'),(2,'same-host');
		INSERT INTO overlay_lines(group_id,enabled,strategy) VALUES(3,1,'fixed');
		INSERT INTO overlay_groups(line,device_group,role,weight) VALUES(3,1,'entry',1)`,
		digest("fixture-1"), digest("fixture-2"), digest("fixture-3")); err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	control := httptest.NewRecorder()
	handler.ServeHTTP(control, httptest.NewRequest(http.MethodGet, "/api/mesh-control", nil))
	if control.Code != http.StatusOK || strings.TrimSpace(control.Body.String()) != "https://mesh.example.test" ||
		control.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected mesh discovery response: %d %q", control.Code, control.Body.String())
	}
	join := func(id int, credential string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/node/overlay-join", nil)
		r.Header.Set("X-Node-ID", fmt.Sprint(id))
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("node %d got status %d, want %d", id, w.Code, want)
		}
		if strings.Contains(w.Body.String(), keyPrefix+fmt.Sprint(id)) != (want == http.StatusOK) {
			t.Fatalf("unexpected key visibility for node %d", id)
		}
	}
	join(1, "wrong-credential", http.StatusUnauthorized)
	join(3, "fixture-3", http.StatusForbidden)
	join(1, "fixture-1", http.StatusOK)
	join(1, "fixture-1", http.StatusOK)
	join(2, "fixture-2", http.StatusOK)
	if _, err := s.db.Exec(`UPDATE overlay_lines SET enabled=0 WHERE group_id=3`); err != nil {
		t.Fatal(err)
	}
	join(1, "fixture-1", http.StatusForbidden)
	if issued != 2 {
		t.Fatalf("issued %d keys for two active nodes, want 2", issued)
	}
	for _, path := range []string{"/key?v=123", "/v1/preauthkey"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Cookie", "fixture=private")
		r.Header.Set("Authorization", "Bearer fixture-private")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if (w.Code == http.StatusAccepted) != strings.HasPrefix(path, "/key") {
			t.Fatalf("mesh proxy route %s returned %d", path, w.Code)
		}
	}
}
