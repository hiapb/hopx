package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"hopx/internal/certificate"
	"hopx/internal/relay"
	"hopx/internal/wire"
)

func TestMeshEndpointReportsCertificateMismatch(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/key?v=123" {
			t.Errorf("unexpected request: %s", r.URL.RequestURI())
		}
		_, _ = io.WriteString(w, `{"publicKey":"mkey:fixture"}`)
	}))
	defer server.Close()

	if status := meshEndpointError(t.Context(), server.Client(), server.URL); status != "" {
		t.Fatalf("healthy control endpoint: %s", status)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "mesh.example.test"}}
	defer transport.CloseIdleConnections()
	if status := meshEndpointError(t.Context(), &http.Client{Transport: transport}, server.URL); status != "组网域名与 HTTPS 证书不匹配" {
		t.Fatalf("wrong status for mismatched certificate: %s", status)
	}
}

func TestTailscaleUseReleasesDependencyAfterLastMembership(t *testing.T) {
	dir := t.TempDir()
	for _, step := range []struct {
		use      tailscaleUse
		expected []string
	}{
		{tailscaleUnused, []string{"tailscale.inactive"}},
		{tailscaleActive, []string{"tailscale-relay.json", "tailscale.install"}},
		{tailscalePaused, []string{"tailscale-relay.json", "tailscale.paused"}},
		{tailscaleUnused, []string{"tailscale.inactive"}},
	} {
		if step.use == tailscaleActive {
			if err := os.WriteFile(filepath.Join(dir, "tailscale-relay.json"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := setTailscaleUse(dir, step.use); err != nil {
			t.Fatal(err)
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != len(step.expected) {
			t.Fatalf("use %v produced %v, expected %v", step.use, files, step.expected)
		}
		for i, name := range step.expected {
			if files[i].Name() != name {
				t.Fatalf("use %v produced %q, expected %q", step.use, files[i].Name(), name)
			}
		}
	}
}

func TestOverlayRenewsLeaseWithoutReplacingScopedPermission(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	overlay := &nodeOverlay{ctx: ctx}
	defer overlay.update(nil)
	source := &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 1234}
	access := wire.OverlayAccess{Ticket: "scoped", Source: "100.64.0.1", Network: "tcp", Targets: []string{"example.org:443"}, Expires: time.Now().Add(time.Minute).Unix()}
	overlay.syncPermissions(0, "current", []wire.OverlayAccess{access})
	route, err := overlay.authorize(ctx, source, access.Ticket, access.Network, access.Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	leaseTimer := overlay.timer
	overlay.syncPermissions(0, "current", nil)
	_, _, revision := overlay.snapshot()
	if route.Lifetime.Err() != nil || revision != "current" || overlay.timer != leaseTimer {
		t.Fatal("renewal replaced an active permission or its expiry timer")
	}
	access.Expires = time.Now().Add(-time.Second).Unix()
	overlay.syncPermissions(0, "expired", []wire.OverlayAccess{access})
	if route.Lifetime.Err() == nil {
		t.Fatal("expired permission remained active")
	}
	if _, err := overlay.authorize(ctx, source, access.Ticket, access.Network, access.Targets[0], nil); err == nil {
		t.Fatal("expired permission was accepted")
	}
}

func TestOverlayStopsExitWithoutClearingEntryPaths(t *testing.T) {
	overlay := &nodeOverlay{ctx: t.Context(), seen: time.Now(), paths: map[string]string{"100.64.0.2": "direct"}}
	overlay.status = wire.OverlayStatus{Address: "100.64.0.1", Hop: &wire.Hop{Addr: "100.64.0.1:38473"}}
	overlay.syncPermissions(0, "current", []wire.OverlayAccess{{Ticket: "scoped", Source: "100.64.0.2", Network: "tcp", Targets: []string{"example.org:443"}, Expires: time.Now().Add(time.Minute).Unix()}})
	route, err := overlay.authorize(t.Context(), &net.TCPAddr{IP: net.ParseIP("100.64.0.2")}, "scoped", "tcp", "example.org:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	overlay.stopExit()
	status, generation, revision := overlay.snapshot()
	if route.Lifetime.Err() == nil || generation != 1 || revision != "" || status.Hop != nil {
		t.Fatal("exit permissions or listener survived role removal")
	}
	if status.Address != "100.64.0.1" || !overlay.allowDirect("100.64.0.2:38473") {
		t.Fatal("removing the exit role disabled a surviving direct entry route")
	}
}

func TestOverlayLifetimesFollowActiveGrants(t *testing.T) {
	o := &nodeOverlay{ctx: t.Context()}
	defer o.update(nil)
	grant := wire.OverlayAccess{Ticket: "grant", Meter: "first", Network: "both", Source: "100.64.0.1", Targets: []string{"1.1.1.1:443"}, PublicOnly: true, Expires: time.Now().Add(time.Hour).Unix()}
	o.update([]wire.OverlayAccess{grant})
	source := &net.UDPAddr{IP: net.ParseIP(grant.Source)}
	if _, err := o.authorize(t.Context(), source, grant.Ticket, "udp", "2.2.2.2:443", nil); err == nil || len(o.lifetimes) != 0 {
		t.Fatal("unauthorized request acquired a lifetime")
	}
	open := func() relay.AuthorizedTarget {
		r, err := o.authorize(t.Context(), source, grant.Ticket, "udp4", grant.Targets[0], nil)
		if err != nil || r.Lifetime.Err() != nil || r.Meter != grant.Meter {
			t.Fatalf("grant: %+v, %v", r, err)
		}
		return r
	}
	first := open()
	o.update([]wire.OverlayAccess{grant})
	if open().Lifetime != first.Lifetime {
		t.Fatal("full refresh interrupted unchanged grant")
	}
	grant.Meter = "second"
	o.update([]wire.OverlayAccess{grant})
	if first.Lifetime.Err() == nil {
		t.Fatal("replaced meter retained old grant")
	}
	second := open()
	o.mu.Lock()
	o.lease = time.Now().Add(-time.Second)
	o.mu.Unlock()
	o.update([]wire.OverlayAccess{grant})
	if second.Lifetime.Err() == nil {
		t.Fatal("late full sync revived expired lifetime")
	}
	open()
}

func TestOverlayConcurrentFirstUseAndRefresh(t *testing.T) {
	o := &nodeOverlay{ctx: t.Context()}
	grant := wire.OverlayAccess{Ticket: "shared", Source: "100.64.0.1", Network: "tcp", Targets: []string{"example.org:443"}, Expires: time.Now().Add(time.Hour).Unix()}
	source := &net.TCPAddr{IP: net.ParseIP(grant.Source)}
	o.update([]wire.OverlayAccess{grant})
	defer o.update(nil)
	var workers sync.WaitGroup
	start := make(chan struct{})
	var lives [64]context.Context
	for i := range lives {
		workers.Go(func() {
			<-start
			for range 8 {
				route, err := o.authorize(t.Context(), source, grant.Ticket, "tcp", grant.Targets[0], nil)
				if err != nil || lives[i] != nil && lives[i] != route.Lifetime {
					t.Errorf("unstable grant: %v", err)
					return
				}
				lives[i] = route.Lifetime
			}
		})
	}
	close(start)
	for range 16 {
		o.update([]wire.OverlayAccess{grant})
	}
	workers.Wait()
	for _, life := range lives {
		if life == nil || life != lives[0] || life.Err() != nil {
			t.Fatal("concurrent streams did not share one valid lifetime")
		}
	}
	o.update(nil)
	if lives[0].Err() == nil {
		t.Fatal("revocation did not cancel shared lifetime")
	}
}

func TestOverlayExitChoosesAnotherPortWhenDefaultIsInUse(t *testing.T) {
	occupied, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(wire.DefaultOverlayPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	engine := NewEngine("127.0.0.1", 8, 32)
	defer engine.Close()
	overlay := &nodeOverlay{ctx: t.Context(), directory: t.TempDir()}
	if err := overlay.loadIdentity(); err != nil {
		t.Fatal(err)
	}
	listener, err := overlay.listenExit(t.Context(), engine, "127.0.0.1", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if addr, ok := listener.Addr().(*net.TCPAddr); !ok || !addr.IP.IsLoopback() || addr.Port == wire.DefaultOverlayPort {
		t.Fatalf("automatic listener used an unexpected address: %v", listener.Addr())
	}
	if listener, err := overlay.listenExit(t.Context(), engine, "127.0.0.1", wire.DefaultOverlayPort, false); err == nil {
		listener.Close()
		t.Fatal("explicit port should report the conflict")
	}
}

func TestOverlayRequestsFullPermissionsAfterLateRenewal(t *testing.T) {
	overlay := &nodeOverlay{ctx: context.Background()}
	defer overlay.update(nil)
	now := time.Now()
	access := []wire.OverlayAccess{{Ticket: "scoped", Expires: now.Add(time.Minute).Unix()}}
	overlay.syncPermissions(0, "current", access)

	overlay.mu.Lock()
	overlay.lease = now.Add(-time.Second)
	overlay.mu.Unlock()
	overlay.syncPermissions(0, "current", nil)
	_, _, revision := overlay.snapshot()
	if revision != "" || len(overlay.active) != 0 {
		t.Fatal("late renewal kept an expired permission revision")
	}

	overlay.mu.Lock()
	overlay.generation++
	overlay.mu.Unlock()
	overlay.syncPermissions(0, "current", access)
	if _, _, revision := overlay.snapshot(); revision != "" {
		t.Fatal("a response for the previous private network was accepted")
	}
	overlay.syncPermissions(1, "current", access)
	if _, _, revision := overlay.snapshot(); revision != "current" {
		t.Fatal("fresh permissions were not restored after reconnect")
	}
}

func TestOverlayExitReusesQuotaAcrossShortConnections(t *testing.T) {
	book := quotaBook{active: make(map[quotaKey]*localGrant)}
	key := quotaKey{owner: 1}
	book.apply([]wire.QuotaGrant{{ID: "grant", Owner: 1, Allocated: 80000, Expires: time.Now().Add(time.Minute).Unix()}}, nil)
	book.attachExit(key, "meter")
	book.detachExit(key, "meter", true)
	if claim := book.claims(false)[0]; claim.Close || claim.Want {
		t.Fatalf("idle exit should hold its allowance without requesting more: %+v", claim)
	}
	book.attachExit(key, "meter")
	reservation, ok := book.take(quotaCharge{key: key, ratio: 1000}, 8)
	if !ok {
		t.Fatal("the next connection could not use the held allowance")
	}
	reservation.finish(8)
	book.detachExit(key, "meter", true)
	book.idleExits[key] = time.Now().Add(-time.Second)
	if claim := book.claims(false)[0]; !claim.Close || claim.Spent != 8000 {
		t.Fatalf("idle allowance did not close and settle: %+v", claim)
	}
}

func TestOverlayRelayEnforcesAuthorizationAndMetering(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exit := NewEngine("127.0.0.1", 8, 32)
	defer exit.Close()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	exit.meter.Store(&meterVerifier{key: public, group: 7})
	overlay := &nodeOverlay{ctx: ctx}
	defer overlay.update(nil)
	cert, key, err := certificate.SelfSigned("hopx-overlay.invalid:1")
	if err != nil {
		t.Fatal(err)
	}
	const token = "overlay-test-token"
	sock, err := relay.ListenOverlay(ctx, "127.0.0.1:0", cert, key, token, exit.slots, exit.meterTarget, overlay.authorize)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	hop := wire.Hop{Addr: sock.Addr().String(), AdvertisedAddr: "hopx-overlay.invalid:1", Cert: cert, Token: token, Transport: "tls-mux", GroupID: 7}
	session, err := relay.Prepare([]wire.Hop{hop})
	if err != nil {
		t.Fatal(err)
	}
	target := tcpEcho(t, 'z')
	for _, bad := range []string{"", "unknown"} {
		if conn, _, err := session.DialMetered(ctx, "tcp", target, bad); err == nil {
			conn.Close()
			t.Fatal("unscoped relay request succeeded")
		}
	}
	expires := time.Now().Add(time.Minute).Unix()
	meter := wire.ExitMeter{Rule: 1, Owner: 1, Group: 7, Ratio: 500, Managed: true}.Sign(private)
	overlay.update([]wire.OverlayAccess{{Ticket: "scoped", Meter: meter, Source: "127.0.0.1", Network: "both", Targets: []string{target}, Expires: expires}})
	if conn, _, err := session.DialMetered(ctx, "tcp", tcpEcho(t, 'x'), "scoped"); err == nil {
		conn.Close()
		t.Fatal("authorization allowed another target")
	}
	entry := NewEngine("127.0.0.1", 8, 32)
	defer entry.Close()
	address := freeTCP(t)
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	for _, e := range []*Engine{entry, exit} {
		e.quota.apply([]wire.QuotaGrant{{ID: "grant", Owner: 1, Expires: expires, Allocated: 9000}}, nil)
	}
	rule := wire.Forward{Rule: wire.Rule{ID: 1, Owner: 1, Enabled: true, Protocol: "both", Port: port, Targets: []string{target}, Path: []int64{1}},
		Routes: [][]wire.Hop{{hop}}, Overlay: map[string]wire.OverlayRoute{hop.Addr: {Ticket: "scoped", Ratio: 500, Weight: 1}},
		Ratio: 2000, EntryRatio: 2000, QuotaManaged: true, Expires: expires}
	if err := entry.Apply(ctx, wire.Config{Revision: "overlay", Rules: []wire.Forward{rule}}, nil); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exercise(t, conn, 'z')
	for i, e := range []*Engine{entry, exit} {
		claims := e.quota.claims(false)
		want := []int64{6000, 1500}[i]
		if len(claims) != 1 || claims[0].Spent != want {
			t.Fatalf("node %d: %+v, want %d", i, claims, want)
		}
	}
	overlay.update(nil)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked connection remained open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("revoked connection did not close")
	}
}

func TestOverlayProbeMeasuresPrivateLinkAndTargetIndependently(t *testing.T) {
	ctx := t.Context()
	exit := NewEngine("127.0.0.1", 8, 32)
	defer exit.Close()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	exit.meter.Store(&meterVerifier{key: public, group: 7})
	overlay := &nodeOverlay{ctx: ctx}
	defer overlay.update(nil)
	cert, key, err := certificate.SelfSigned("hopx-overlay.invalid:1")
	if err != nil {
		t.Fatal(err)
	}
	socket, err := relay.ListenOverlay(ctx, "127.0.0.1:0", cert, key, "line-probe-token", exit.slots, exit.meterTarget, overlay.authorize)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var pool relay.MuxPool
	defer pool.Close()
	session, err := relay.PrepareWithMux([]wire.Hop{{Addr: socket.Addr().String(), AdvertisedAddr: "hopx-overlay.invalid:1",
		Cert: cert, Token: "line-probe-token", Transport: "tls-mux", GroupID: 7}}, nil, &pool)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var payload [128]byte
		for {
			n, addr, err := udp.ReadFrom(payload[:])
			if err != nil {
				return
			}
			time.Sleep(15 * time.Millisecond)
			_, _ = udp.WriteTo(payload[:n], addr)
		}
	}()
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	tcp, closed := tcpEcho(t, 'a'), freeTCP(t)
	meter := wire.ExitMeter{Rule: 1, Owner: 1, Group: 7, Ratio: 1000}.Sign(private)
	overlay.update([]wire.OverlayAccess{{Ticket: "probe-scope", Meter: meter, Source: "127.0.0.1", Network: "both",
		Targets: []string{tcp, closed, udp.LocalAddr().String(), silent.LocalAddr().String()}, Expires: time.Now().Add(time.Minute).Unix()}})
	for _, tc := range []struct {
		network, address, status string
		echo                     bool
	}{
		{"tcp", tcp, "ok", false}, {"tcp", closed, "failed", false},
		{"udp", udp.LocalAddr().String(), "ok", true}, {"udp", silent.LocalAddr().String(), "failed", true},
		{"udp", udp.LocalAddr().String(), "unknown", false},
	} {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		trace := session.ProbeAuthorized(probeCtx, tc.network, tc.address, tc.echo, "probe-scope")
		cancel()
		if trace.Total == nil || trace.Total.Status != tc.status || trace.Steps[0].Status != "ok" ||
			trace.Steps[0].Phase != "line_rtt" || trace.Steps[1].Status != tc.status {
			t.Fatalf("%s to %s: steps %+v total %+v", tc.network, tc.address, trace.Steps, trace.Total)
		}
		if tc.echo && tc.status == "ok" && (trace.Steps[1].LatencyMS < 10 || trace.Total.LatencyMS < trace.Steps[1].LatencyMS) {
			t.Fatalf("exit echo time and total are wrong: steps %+v total %+v", trace.Steps, trace.Total)
		}
		if timeout := tc.echo && tc.status == "failed"; trace.Steps[1].TimedOut != timeout {
			t.Fatalf("%s to %s: exit timeout = %v, want %v", tc.network, tc.address, trace.Steps[1].TimedOut, timeout)
		}
	}
	denied := session.ProbeAuthorized(ctx, "tcp", tcp, false, "wrong-ticket")
	if denied.Steps[0].Status == "ok" || denied.Steps[1].Status == "ok" || denied.Total == nil || denied.Total.Status != "failed" {
		t.Fatalf("an unauthorized request received a probe measurement: %+v", denied)
	}
}
