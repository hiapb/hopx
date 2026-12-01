package panel

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestManualProbeRateLimitSlidingWindow(t *testing.T) {
	var limit diagnosticRateLimit
	var allowed atomic.Int32
	var requests sync.WaitGroup
	for range 20 {
		requests.Go(func() {
			if limit.retryAfter(1) == 0 {
				allowed.Add(1)
			}
		})
	}
	requests.Wait()
	if got := allowed.Load(); got != manualProbeLimit {
		t.Fatalf("accepted %d concurrent requests", got)
	}
	if got := limit.retryAfter(2); got != 0 {
		t.Fatalf("another account is rate limited for %d seconds", got)
	}
	now := time.Now()
	limit.requests[1][0] = now.Add(-manualProbeWindow)
	if got := limit.retryAfter(1); got != 0 {
		t.Fatalf("the oldest request has expired, retry after %d", got)
	}
	if got := limit.retryAfter(1); got <= 0 || got > 30 {
		t.Fatalf("one expired request should restore only one slot, got retry after %d", got)
	}
}

func TestRuleDiagnosticRateLimitSharedAcrossModes(t *testing.T) {
	const password = "diagnostic-limit-test-password"
	panel, err := Open(Options{Database: filepath.Join(t.TempDir(), "panel.db"), AdminPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	server := httptest.NewServer(panel.Handler())
	defer server.Close()
	base := server.URL + "/api"
	login := func(name string) *http.Client {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, Timeout: 4 * time.Second}
		testRequest(t, client, "POST", base+"/login", nil, map[string]string{"name": name, "password": password}, 200, nil)
		return client
	}
	client := login("admin")
	subscribeTestAdmin(t, client, base)
	var group wire.DeviceGroup
	testRequest(t, client, "POST", base+"/admin/groups", nil, wire.DeviceGroup{Name: "rate limit entrance", Kind: "entry", Ratio: 1000}, 200, &group)
	var rule wire.Rule
	testRequest(t, client, "POST", base+"/rules", nil, wire.Rule{Name: "rate limit rule", Entry: group.ID, Enabled: true,
		Targets: []string{"127.0.0.1:443"}}, 200, &rule)
	path := fmt.Sprintf("%s/rules/%d/diagnose", base, rule.ID)
	for range 3 {
		testRequest(t, client, "POST", path+"?status=1", nil, nil, 200, nil)
		testRequest(t, client, "POST", path+"?all=1", nil, nil, 200, nil)
		testRequest(t, client, "POST", path+"?detail=1", nil, nil, 200, nil)
	}
	otherSession := login("admin")
	for _, query := range []string{"?all=1", "?detail=1"} {
		response, err := otherSession.Post(path+query, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		var body struct{ Error string }
		decodeErr := json.NewDecoder(response.Body).Decode(&body)
		response.Body.Close()
		wait, err := strconv.Atoi(response.Header.Get("Retry-After"))
		if response.StatusCode != 429 || err != nil || wait < 1 || wait > 30 {
			t.Fatalf("expected 429 and a retry time, got %d and %q", response.StatusCode, response.Header.Get("Retry-After"))
		}
		if decodeErr != nil || body.Error != fmt.Sprintf("操作太快，请在 %d 秒后重试", wait) {
			t.Fatalf("retry time missing from error message: %q, %v", body.Error, decodeErr)
		}
	}
	testRequest(t, client, "POST", path+"?status=1", nil, nil, 200, nil)
	testRequest(t, client, "GET", path+"/history?range=live", nil, nil, 200, nil)
	if err := panel.addUser("other-admin", password, true, sql.NullInt64{}); err != nil {
		t.Fatal(err)
	}
	testRequest(t, login("other-admin"), "POST", path+"?all=1", nil, nil, 200, nil)
}
