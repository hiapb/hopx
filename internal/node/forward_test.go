package node

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"hopx/internal/certificate"
	"hopx/internal/relay"
	"hopx/internal/wire"
)

type streamTestConn struct {
	net.Conn
	data               bytes.Buffer
	halfClosed, closed bool
}

func (c *streamTestConn) Read(p []byte) (int, error)  { return c.data.Read(p) }
func (c *streamTestConn) Write(p []byte) (int, error) { return c.data.Write(p) }
func (c *streamTestConn) CloseWrite() error           { c.halfClosed = true; return nil }
func (c *streamTestConn) Close() error                { c.closed = true; return nil }

func TestMergeRuleDelta(t *testing.T) {
	rule := func(id int64) wire.Forward { return wire.Forward{Rule: wire.Rule{ID: id}} }
	base := wire.Config{Revision: "base", Rules: []wire.Forward{rule(2), rule(4), rule(6), rule(8)}}
	delta := wire.ConfigDelta{Base: "base", Revision: "next", Remove: []int64{2, 8},
		Rules: []wire.Forward{rule(1), rule(4), rule(5), rule(9)}}
	delta.Rules[1].RateMbps = 17
	next, err := mergeDelta(base, delta)
	if err != nil || len(next.Rules) != 5 || next.Revision != "next" || next.Rules[1].RateMbps != 17 || base.Rules[1].RateMbps != 0 {
		t.Fatal("merge changed the original or lost edits", err)
	}
	for i, id := range []int64{1, 4, 5, 6, 9} {
		if next.Rules[i].ID != id {
			t.Fatal("wrong rule order")
		}
	}
	for _, invalid := range [][]int64{{8, 2}, {4}, {11}, {2, 2}} {
		delta.Remove = invalid
		if _, err := mergeDelta(base, delta); err == nil {
			t.Fatal("malformed delta accepted", invalid)
		}
	}
}

func TestForwardStreamBufferTransition(t *testing.T) {
	for _, size := range []int{0, 1, 2047, 2048, 2049, 16384, 65539} {
		payload := make([]byte, size)
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		src, dst := new(streamTestConn), new(streamTestConn)
		src.data.Write(payload)
		key := quotaKey{owner: 1}
		grant := &localGrant{QuotaGrant: wire.QuotaGrant{Allocated: int64(size) * 1500, Expires: time.Now().Add(time.Minute).Unix()}}
		rr := ruleRuntime{quota: &quotaBook{rules: map[quotaKey]bool{key: true}, active: map[quotaKey]*localGrant{key: grant}}}
		var count atomic.Int64
		rr.copy(t.Context(), dst, src, quotaCharge{key: key, ratio: 1500}, &count)
		if dst.closed || !dst.halfClosed || !bytes.Equal(payload, dst.data.Bytes()) || count.Load() != int64(size) ||
			grant.spent != int64(size)*1500 || grant.pending != 0 {
			t.Fatalf("failed at %d bytes: received=%d counted=%d spent=%d", size, dst.data.Len(), count.Load(), grant.spent)
		}
	}
}

func tcpEcho(t *testing.T, prefix byte) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 1)
				for {
					if _, err := io.ReadFull(conn, buf); err != nil {
						return
					}
					if _, err := conn.Write([]byte{prefix, buf[0]}); err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func freeTCP(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	return address
}

func nodeHop(t *testing.T, ctx context.Context, transport string) wire.Hop {
	t.Helper()
	address := freeTCP(t)
	cert, key, err := certificate.SelfSigned(address)
	if err != nil {
		t.Fatal(err)
	}
	auth := rand.Text()
	ln, err := relay.Listen(ctx, address, cert, key, auth, transport, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return wire.Hop{Addr: address, Cert: cert, Token: auth, Transport: transport}
}

func exercise(t *testing.T, c net.Conn, expected byte) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e := c.Write([]byte("z")); e != nil {
		t.Fatal(e)
	}
	reply := make([]byte, 2)
	if _, e := io.ReadFull(c, reply); e != nil {
		t.Fatal(e)
	}
	if reply[0] != expected || reply[1] != 'z' {
		t.Fatalf("got %q, want %q", reply, []byte{expected, 'z'})
	}
}

func TestSharedSingleHopKeepsDistinctSettings(t *testing.T) {
	cache := newPathCache(nil)
	hop := nodeHop(t, t.Context(), "tls")
	prepare := func(h wire.Hop) *relay.Session {
		session, err := sharedPath([]wire.Hop{h}, cache, nil)
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	first := prepare(hop)
	if prepare(hop) != first {
		t.Fatal("identical hop was rebuilt")
	}
	changed := hop
	changed.Token = rand.Text()
	if prepare(changed) == first {
		t.Fatal("different credentials shared a session")
	}
	changed = hop
	changed.ExitWeight = 10
	if prepare(changed) == first {
		t.Fatal("different weights shared a session")
	}
}

func TestFixedExitLoadBalancingSkipsUnreachableRelay(t *testing.T) {
	ctx := t.Context()
	down := nodeHop(t, ctx, "tls")
	down.Addr, down.FixedAddress = freeTCP(t), true
	first, second := nodeHop(t, ctx, "tls"), nodeHop(t, ctx, "tls")
	first.FixedAddress, second.FixedAddress = true, true
	target := tcpEcho(t, 'F')
	rule := wire.Forward{
		Rule:   wire.Rule{Protocol: "tcp", Targets: []string{target}, Path: []int64{1}, Strategy: "round-robin"},
		Routes: [][]wire.Hop{{down}, {first}, {second}},
	}
	cache := newPathCache(nil)
	runtime, err := compile(rule, nil, nil, nil, newAdmission(0), cache, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]int)
	for range 5 {
		conn, _, err := runtime.dial(ctx, "tcp", "")
		if err != nil {
			t.Fatal(err)
		}
		counts[conn.RemoteAddr().String()]++
		exercise(t, conn, 'F')
		conn.Close()
	}
	if !runtime.primary[0].CoolingDown("tcp") || counts[first.Addr] != 3 || counts[second.Addr] != 2 {
		t.Fatalf("expected unavailable relay to cool down and traffic to balance: %v", counts)
	}
}

func TestWeightedExitsSkipUnavailableRelay(t *testing.T) {
	ctx := t.Context()
	down := nodeHop(t, ctx, "tls")
	down.Addr, down.ExitWeight = freeTCP(t), 100
	first, second := nodeHop(t, ctx, "tls"), nodeHop(t, ctx, "tls")
	first.ExitWeight, second.ExitWeight = 9, 1
	target := tcpEcho(t, 'W')
	rule := wire.Forward{
		Rule:   wire.Rule{Protocol: "tcp", Targets: []string{target}, Path: []int64{2}, Strategy: "round-robin"},
		Routes: [][]wire.Hop{{down}, {first}, {second}},
	}
	cache := newPathCache(nil)
	compiled, err := compile(rule, nil, nil, nil, newAdmission(0), cache, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := compiled.primary[0].Dial(ctx, "tcp", target); err == nil {
		conn.Close()
		t.Fatal("fixture relay should be unreachable")
	}
	if !compiled.primary[0].CoolingDown("tcp") {
		t.Fatal("unreachable relay did not enter cooldown")
	}
	counts := make(map[string]int)
	for range 150 {
		conn, _, err := compiled.dial(ctx, "tcp", "")
		if err != nil {
			t.Fatal(err)
		}
		counts[conn.RemoteAddr().String()]++
		exercise(t, conn, 'W')
		conn.Close()
	}
	if counts[second.Addr] == 0 || counts[second.Addr] > 45 || counts[first.Addr]+counts[second.Addr] != 150 {
		t.Fatalf("expected the two reachable relays to share connections at roughly 9:1: %v", counts)
	}

	// Several possible intermediate hops must not multiply the exit's weight.
	chained := []*relay.Session{compiled.primary[1], compiled.primary[1], compiled.primary[2]}
	weights := routeExitWeights(chained)
	if len(weights.weights) != 2 || weights.byPath[0] != weights.byPath[1] || weights.byPath[1] == weights.byPath[2] {
		t.Fatal("candidate paths ending at the same exit were counted independently")
	}
}

func TestTLSInboundHandshakePolicy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	address := freeTCP(t)
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	cert, key, err := certificate.SelfSigned("relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(cert)) {
		t.Fatal("cannot load test certificate")
	}
	e := NewEngine("127.0.0.1", 8, 16)
	rule := wire.Forward{Rule: wire.Rule{
		ID: 1, Enabled: true, Protocol: "tcp", Port: port,
		Targets: []string{tcpEcho(t, 'T')}, TLSCert: cert, TLSKey: key,
		TLSServerNames: []string{"relay.test"}, TLSALPN: []string{"http/1.1"},
	}}
	if err = e.Apply(ctx, wire.Config{Revision: "tls", Rules: []wire.Forward{rule}}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	dialer := &net.Dialer{Timeout: time.Second}
	for _, tc := range []struct {
		name string
		alpn []string
		ok   bool
	}{
		{"relay.test", []string{"http/1.1"}, true},
		{"wrong.test", []string{"http/1.1"}, false},
		{"relay.test", nil, false},
		{"relay.test", []string{"h2"}, false},
	} {
		conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{
			ServerName: tc.name, NextProtos: tc.alpn, RootCAs: roots,
		})
		if (err == nil) != tc.ok {
			t.Fatalf("TLS handshake with %s and %v: %v", tc.name, tc.alpn, err)
		}
		if conn != nil {
			exercise(t, conn, 'T')
			conn.Close()
		}
	}
}

func TestSharedTLSRoutesKeepOneListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	address := freeTCP(t)
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	cert, key, err := certificate.SelfSigned("shared.test:443")
	if err != nil {
		t.Fatal(err)
	}
	engine := NewEngine("127.0.0.1", 1, 16)
	t.Cleanup(engine.Close)
	parent := wire.Forward{Rule: wire.Rule{ID: 1, Enabled: true, Protocol: "tcp", Port: port, TLSShared: true, TLSCert: cert, TLSKey: key}}
	secondPort := port + 1
	if secondPort > 65534 {
		secondPort = port - 2
	}
	first := wire.Forward{Rule: wire.Rule{ID: 2, Enabled: true, Protocol: "tcp", Port: secondPort,
		TLSSharedPort: port, TLSServerNames: []string{"one.test"}, Targets: []string{tcpEcho(t, 'A')}}}
	second := wire.Forward{Rule: wire.Rule{ID: 3, Enabled: true, Protocol: "tcp", Port: secondPort + 1,
		TLSSharedPort: port, TLSServerNames: []string{"two.test"}, Targets: []string{tcpEcho(t, 'B')}}}
	if err = engine.Apply(ctx, wire.Config{Revision: "shared", Rules: []wire.Forward{parent, first, second}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, listeners, _ := engine.Status(); listeners != 1 {
		t.Fatalf("expected one listener, got %d", listeners)
	}
	dial := func(host string) (net.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", address, &tls.Config{
			ServerName: host, InsecureSkipVerify: true, // The test uses an ephemeral certificate.
		})
	}
	open := func(host string) net.Conn {
		t.Helper()
		conn, err := dial(host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	a := open("one.test")
	exercise(t, a, 'A')
	exercise(t, open("two.test"), 'B')
	if conn, err := dial("unknown.test"); err == nil {
		conn.Close()
		t.Fatal("unknown SNI was accepted")
	}
	first.Targets = []string{tcpEcho(t, 'C')}
	if err = engine.Apply(ctx, wire.Config{Revision: "changed", Rules: []wire.Forward{parent, first}}, nil); err != nil {
		t.Fatal(err)
	}
	exercise(t, a, 'A')
	exercise(t, open("one.test"), 'C')
	if conn, err := dial("two.test"); err == nil {
		conn.Close()
		t.Fatal("removed SNI was accepted")
	}
}

func TestTwoHopHotUpdateAndFailedBind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hops := []wire.Hop{nodeHop(t, ctx, "wss"), nodeHop(t, ctx, "tls")}
	address := freeTCP(t)
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	first, second := tcpEcho(t, 'a'), tcpEcho(t, 'b')
	engine := NewEngine("127.0.0.1", 4, 32)
	defer engine.Close()
	rule := wire.Rule{ID: 1, Port: port, Protocol: "tcp", Enabled: true, Targets: []string{first}, Path: []int64{1, 2}}
	config := wire.Config{Revision: "1", Rules: []wire.Forward{{Rule: rule, Routes: [][]wire.Hop{hops}}}}
	if e := engine.Apply(ctx, config, nil); e != nil {
		t.Fatal(e)
	}
	old, e := net.Dial("tcp", address)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	exercise(t, old, 'a')
	config.Revision = "2"
	config.Rules[0].Targets = []string{second}
	if e = engine.Apply(ctx, config, nil); e != nil {
		t.Fatal(e)
	}
	next, e := net.Dial("tcp", address)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	exercise(t, next, 'b')
	exercise(t, old, 'a')
	blocked, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer blocked.Close()
	rule.Port = blocked.Addr().(*net.TCPAddr).Port
	rule.ID = 2
	config.Revision = "3"
	config.Rules = append(config.Rules, wire.Forward{Rule: rule, Routes: [][]wire.Hop{hops}})
	if e = engine.Apply(ctx, config, nil); e == nil {
		t.Fatal("conflicting bind succeeded")
	}
	if applied, _, _ := engine.Status(); applied != "2" {
		t.Fatal(applied)
	}
	after, e := net.Dial("tcp", address)
	if e != nil {
		t.Fatal(e)
	}
	defer after.Close()
	exercise(t, after, 'b')
}

func TestTwoHopUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hops := []wire.Hop{nodeHop(t, ctx, "wss"), nodeHop(t, ctx, "tls")}
	address, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 128)
		for {
			n, peer, e := udp.ReadFromUDP(buf)
			if e != nil {
				return
			}
			_, _ = udp.WriteToUDP(buf[:n], peer)
		}
	}()
	route, err := relay.Prepare(hops)
	if err != nil {
		t.Fatal(err)
	}
	timed, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	conn, err := route.Dial(timed, "udp", udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err = conn.Write([]byte("udp-through-two-hops")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "udp-through-two-hops" {
		t.Fatalf("response %q: %v", buf[:n], err)
	}
}

func TestFallbackUsesBackupWhenPrimaryStalls(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	go func() {
		conn, err := stalled.Accept()
		if err == nil {
			defer conn.Close()
			<-ctx.Done()
		}
	}()
	cert, _, err := certificate.SelfSigned(stalled.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	backup := nodeHop(t, ctx, "tls")
	engine := NewEngine("127.0.0.1", 8, 16)
	t.Cleanup(engine.Close)
	_, portText, _ := net.SplitHostPort(freeTCP(t))
	port, _ := strconv.Atoi(portText)
	f := wire.Forward{
		Rule: wire.Rule{ID: 1, Enabled: true, Protocol: "tcp", Port: port,
			Path: []int64{2}, BackupPath: []int64{3}, Targets: []string{tcpEcho(t, 'R')}},
		Routes: [][]wire.Hop{{{Addr: stalled.Addr().String(), Cert: cert, Token: rand.Text()}}},
		Backup: [][]wire.Hop{{backup}},
	}
	if err := engine.Apply(ctx, wire.Config{Revision: "backup", Rules: []wire.Forward{f}}, nil); err != nil {
		t.Fatal(err)
	}
	result := engine.checkConnectivity(ctx, wire.DiagnosticTask{ID: "probe", RuleID: 1})
	if !result.Connected || !result.Backup {
		t.Fatalf("backup diagnostic: %+v", result)
	}
	if engine.activeRules[1].lastTCPRoute.Load() != 0 {
		t.Fatal("a diagnostic probe must not count as forwarded traffic")
	}
	_ = stalled.Close()
	client, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", portText), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 2)
	if _, err = io.ReadFull(client, payload); err != nil || string(payload) != "Rx" {
		t.Fatalf("backup forwarded %q: %v", payload, err)
	}
	result = engine.checkRuleRoutes(ctx, wire.DiagnosticTask{ID: "status", RuleID: 1, Revision: "backup"})
	if len(result.RecentRoutes) != 1 || !result.RecentRoutes[0].Backup || result.RecentRoutes[0].Network != "tcp" {
		t.Fatalf("last forwarded route: %+v", result.RecentRoutes)
	}
}

func TestReverseEgress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reverseAddress := freeTCP(t)
	cert, key, err := certificate.SelfSigned(reverseAddress)
	if err != nil {
		t.Fatal(err)
	}
	hub := relay.NewReverseHub(true)
	ingressToken := rand.Text() + rand.Text()
	reverse, err := hub.Listen(ctx, reverseAddress, cert, key, ingressToken)
	if err != nil {
		t.Fatal(err)
	}
	defer reverse.Close()
	reverseID, egressToken := rand.Text(), rand.Text()+rand.Text()
	egress, err := relay.NewReverseClient(ctx, reverseID, egressToken, 32)
	if err != nil {
		t.Fatal(err)
	}
	egress.Update([]wire.ReverseEndpoint{{Address: reverseAddress, Certificate: cert, Token: wire.ReverseCredential(ingressToken, reverseID)}})
	target := tcpEcho(t, 'r')
	path, err := relay.PrepareWithReverse([]wire.Hop{{ReverseID: reverseID, Token: egressToken}}, hub)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		client, err := path.Dial(ctx, "tcp", target)
		if err == nil {
			defer client.Close()
			exercise(t, client, 'r')
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestUDPProxyProtocolV2PreservesPayload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	engine := NewEngine("127.0.0.1", 8, 8)
	defer engine.Close()
	config := wire.Config{Revision: "udp-proxy", Rules: []wire.Forward{{Rule: wire.Rule{
		ID: 1, Port: port, Protocol: "udp", Enabled: true, ProxyOut: true, ProxyOutVersion: 2,
		Targets: []string{target.LocalAddr().String()},
	}}}}
	if err = engine.Apply(ctx, config, nil); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = target.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = client.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	var data [128]byte
	n, _, err := target.ReadFromUDP(data[:])
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(bytes.NewReader(data[:n]))
	header, err := proxyproto.Read(reader)
	if err != nil {
		t.Fatal(err)
	}
	source, dest, ok := header.UDPAddrs()
	if !ok || source.Port != client.LocalAddr().(*net.UDPAddr).Port || dest.Port != port {
		t.Fatalf("incorrect datagram header: %+v", header)
	}
	payload, err := io.ReadAll(reader)
	if err != nil || string(payload) != "payload" {
		t.Fatalf("unexpected payload %q: %v", payload, err)
	}
}

func TestUDPSmartBindReturnsFromReceivingAddress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux supports additional IPv4 addresses on loopback")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		var packet [65535]byte
		for {
			n, source, err := target.ReadFromUDP(packet[:])
			if err != nil {
				return
			}
			_, _ = target.WriteToUDP(packet[:n], source)
		}
	}()
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	engine := NewEngine("127.0.0.1", 8, 8)
	defer engine.Close()
	engine.udpBind = []string{"127.0.0.1", "127.0.0.2"}
	cfg := wire.Config{Revision: "udp-smart-bind", Rules: []wire.Forward{{Rule: wire.Rule{
		ID: 1, Port: port, Protocol: "udp", Enabled: true, Targets: []string{target.LocalAddr().String()},
	}}}}
	if err = engine.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte("echo"), 15000)
	payloads := [][]byte{nil, []byte("echo"), large}
	for _, address := range []string{"127.0.0.1", "127.0.0.2"} {
		client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(address), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(large)+1)
		for _, payload := range payloads {
			if _, err = client.Write(payload); err != nil {
				client.Close()
				t.Fatal(err)
			}
			n, err := client.Read(buf)
			if err != nil || !bytes.Equal(buf[:n], payload) {
				client.Close()
				t.Fatalf("%s: sent %d bytes, received %d: %v", address, len(payload), n, err)
			}
		}
		client.Close()
	}
}

func TestUDPStopsAtSubscriptionExpiry(t *testing.T) {
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		var payload [16]byte
		for {
			n, peer, err := target.ReadFrom(payload[:])
			if err != nil {
				return
			}
			_, _ = target.WriteTo(payload[:n], peer)
		}
	}()
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.LocalAddr().String()
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()
	engine := NewEngine("127.0.0.1", 8, 16)
	defer engine.Close()
	expires := time.Now().Add(2 * time.Second).Truncate(time.Second)
	rule := wire.Forward{Expires: expires.Unix(), Rule: wire.Rule{
		ID: 1, Enabled: true, Port: port, Protocol: "udp", Targets: []string{target.LocalAddr().String()},
	}}
	if err := engine.Apply(context.Background(), wire.Config{Revision: "before-expiry", Rules: []wire.Forward{rule}}, nil); err != nil {
		t.Fatal(err)
	}
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("udp4", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	send := func(conn net.Conn) (int, error) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))
		if _, err := conn.Write([]byte("x")); err != nil {
			return 0, err
		}
		return conn.Read(make([]byte, 1))
	}
	session := dial()
	if n, err := send(session); n != 1 || err != nil {
		t.Fatalf("forwarding before expiry: %d, %v", n, err)
	}
	time.Sleep(time.Until(expires))
	for _, conn := range []net.Conn{session, dial()} {
		if n, err := send(conn); n != 0 || err == nil {
			t.Fatalf("forwarding after expiry: %d, %v", n, err)
		}
	}
}

func TestEditingOneRuleKeepsOtherRuleConnectionsAlive(t *testing.T) {
	ctx := t.Context()
	targetOne := tcpEcho(t, 'A')
	targetTwo := tcpEcho(t, 'B')
	portOne, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port1 := portOne.Addr().(*net.TCPAddr).Port
	_ = portOne.Close()
	portTwo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port2 := portTwo.Addr().(*net.TCPAddr).Port
	_ = portTwo.Close()
	makeRule := func(id int64, port int, target string) wire.Forward {
		return wire.Forward{Rule: wire.Rule{ID: id, Enabled: true, Port: port, Protocol: "tcp", Targets: []string{target}}}
	}
	ruleOne := makeRule(1, port1, targetOne)
	ruleTwo := makeRule(2, port2, targetOne)
	engine := NewEngine("127.0.0.1", 8, 32)
	defer engine.Close()
	if err = engine.Apply(ctx, wire.Config{Revision: "before", Rules: []wire.Forward{ruleOne, ruleTwo}}, nil); err != nil {
		t.Fatal(err)
	}
	otherRuleConn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port2)))
	if err != nil {
		t.Fatal(err)
	}
	defer otherRuleConn.Close()
	exercise(t, otherRuleConn, 'A')

	// A full snapshot with one edited rule is what the node applies after
	// merging the panel's rule delta. The unchanged rule and its live session
	// must remain intact during that switch.
	ruleOne.Targets = []string{targetTwo}
	if err = engine.Apply(ctx, wire.Config{Revision: "after", Rules: []wire.Forward{ruleOne, ruleTwo}}, nil); err != nil {
		t.Fatal(err)
	}
	exercise(t, otherRuleConn, 'A')
	newConn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port2)))
	if err != nil {
		t.Fatal(err)
	}
	defer newConn.Close()
	exercise(t, newConn, 'A')
	changedConn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port1)))
	if err != nil {
		t.Fatal(err)
	}
	defer changedConn.Close()
	exercise(t, changedConn, 'B')
}

func TestUnrelatedChangesPreserveUDPMapping(t *testing.T) {
	backend, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 16)
		for {
			_, src, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo([]byte(src.String()), src)
		}
	}()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := socket.LocalAddr().String()
	port := socket.LocalAddr().(*net.UDPAddr).Port
	socket.Close()
	sibling := wire.Forward{Rule: wire.Rule{ID: 1, Enabled: true, Protocol: "udp", Port: port, Targets: []string{backend.LocalAddr().String()}}}
	engine := NewEngine("127.0.0.1", 16, 64)
	defer engine.Close()
	apply := func(rev string, rules ...wire.Forward) {
		t.Helper()
		if err := engine.Apply(t.Context(), wire.Config{Revision: rev, Rules: rules}, nil); err != nil {
			t.Fatal(err)
		}
	}
	apply("initial", sibling)
	conn, err := net.Dial("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	mapping := func() string {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	original := mapping()
	_, rawPort, _ := net.SplitHostPort(freeTCP(t))
	otherPort, _ := strconv.Atoi(rawPort)
	other := wire.Forward{Rule: wire.Rule{ID: 2, Enabled: true, Protocol: "tcp", Port: otherPort, Targets: []string{tcpEcho(t, 'x')}}}
	for _, op := range []string{"add", "edit", "pause", "enable", "delete"} {
		switch op {
		case "edit":
			other.Targets = []string{tcpEcho(t, 'y')}
		case "pause":
			other.Enabled = false
		case "enable":
			other.Enabled = true
		}
		if op == "delete" {
			apply(op, sibling)
		} else {
			apply(op, sibling, other)
		}
		if got := mapping(); got != original {
			t.Fatalf("%s changed UDP mapping from %s to %s", op, original, got)
		}
	}
}
