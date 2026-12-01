package relay

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"hopx/internal/wire"

	"hopx/internal/certificate"
)

func TestRelayTransportsThroughChains(t *testing.T) {
	cert, key, err := certificate.SelfSigned("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(buf[:n], addr)
		}
	}()

	for _, transports := range [][]string{{"https", "ws"}, {"http", "wss"}, {"tls", "https"}, {"https", "wss-mux"}, {"ws", "http"},
		{"tls-mux", "tls-mux"}, {"wss-mux", "wss-mux"}, {"tls-mux", "wss-mux"}, {"wss-mux", "tls-mux"}, {"tls-mux", "https", "wss-mux"}} {
		t.Run(strings.Join(transports, "-"), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			var hops []wire.Hop
			for index, transport := range transports {
				secret := rand.Text() + rand.Text()
				listener, err := Listen(ctx, "127.0.0.1:0", cert, key, secret, transport, 8)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				hops = append(hops, wire.Hop{Addr: listener.Addr().String(), Cert: cert, Token: secret, Transport: transport, GroupID: int64(index + 1)})
			}
			var pool MuxPool
			defer pool.Close()
			route, err := PrepareWithMux(hops, nil, &pool)
			if err != nil {
				t.Fatal(err)
			}
			var activeTCP net.Conn
			for _, address := range []net.Addr{tcp.Addr(), udp.LocalAddr()} {
				conn, err := route.Dial(ctx, address.Network(), address.String())
				if err != nil {
					t.Fatalf("%s dial: %v", address.Network(), err)
				}
				defer conn.Close()
				if address.Network() == "tcp" {
					activeTCP = conn
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err = io.WriteString(conn, "echo"); err != nil {
					t.Fatal(err)
				}
				var data [4]byte
				if _, err = io.ReadFull(conn, data[:]); err != nil || string(data[:]) != "echo" {
					t.Fatalf("%s echo: %q, %v", address.Network(), data, err)
				}
				trace := route.Probe(ctx, address.Network(), address.String(), true)
				wantPhases := append([]string{"line_rtt"}, slices.Repeat([]string{"hop_dial"}, len(hops)-1)...)
				targetPhase := "exit_dial"
				if address.Network() == "udp" {
					targetPhase = "exit_echo"
				}
				wantPhases = append(wantPhases, targetPhase)
				if trace.Total == nil || trace.Total.Status != "ok" || trace.Total.LatencyUS == 0 || len(trace.Steps) != len(wantPhases) {
					t.Fatalf("unexpected %s chain trace: %+v, total %+v", address.Network(), trace.Steps, trace.Total)
				}
				for i, step := range trace.Steps {
					if step.Status != "ok" || step.Phase != wantPhases[i] || step.LatencyUS == 0 {
						t.Fatalf("wrong chain step %d: %+v", i, step)
					}
				}
				for i, hop := range hops {
					want := hop.Transport
					if i > 0 {
						want = strings.TrimSuffix(want, "-mux")
					}
					if trace.Steps[i].Transport != want {
						t.Fatalf("hop %d did not report the actual transport %q: %+v", i, want, trace.Steps)
					}
				}
			}
			closed, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			missing := closed.Addr().String()
			_ = closed.Close()
			broken := append([]wire.Hop(nil), hops...)
			broken[1].Addr = missing
			route, err = PrepareWithMux(broken, nil, &pool)
			if err != nil {
				t.Fatal(err)
			}
			trace := route.Probe(ctx, "tcp", tcp.Addr().String(), false)
			if trace.Total == nil || trace.Total.Status != "failed" || trace.Steps[0].Status != "ok" ||
				trace.Steps[1].Status != "failed" || trace.Steps[1].Phase != "hop_dial" || trace.Steps[2].Status != "skipped" {
				t.Fatalf("downstream relay failure attributed to the wrong segment: %+v, total %+v", trace.Steps, trace.Total)
			}
			_ = activeTCP.SetDeadline(time.Now().Add(time.Second))
			if _, err := io.WriteString(activeTCP, "still active"); err != nil {
				t.Fatal(err)
			}
			var data [12]byte
			if _, err := io.ReadFull(activeTCP, data[:]); err != nil || string(data[:]) != "still active" {
				t.Fatalf("a failed diagnostic interrupted the live stream: %q, %v", data, err)
			}
		})
	}
}

func TestHTTPRelayCountsIncompleteHandshakes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cert, key, err := certificate.SelfSigned("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	slots := make(chan struct{}, 1)
	listener, err := ListenWithSlots(ctx, "127.0.0.1:0", cert, key, rand.Text()+rand.Text(), "http", slots)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	first, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	waitForSlots := func(want int) {
		t.Helper()
		for len(slots) != want {
			select {
			case <-ctx.Done():
				t.Fatalf("wanted %d allocated slots, got %d", want, len(slots))
			case <-time.After(time.Millisecond):
			}
		}
	}
	waitForSlots(1)
	second, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := second.Read(b[:]); err == nil {
		t.Fatal("relay accepted a handshake after session capacity was exhausted")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("relay kept the excess connection open")
	}
	_ = first.Close()
	waitForSlots(0)
}

func TestRelayProbeMeasuresRoundTripOverReusedMUXConnection(t *testing.T) {
	for _, transport := range []string{"tls-mux", "wss-mux"} {
		t.Run(transport, func(t *testing.T) { testProbeMUXRoundTrip(t, transport) })
	}
}

func testProbeMUXRoundTrip(t *testing.T, transport string) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, key, err := certificate.SelfSigned("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	token := rand.Text() + rand.Text()
	listener, err := Listen(ctx, "127.0.0.1:0", cert, key, token, transport, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	go func() {
		for {
			client, err := front.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				upstream, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				if err != nil {
					return
				}
				defer upstream.Close()
				go func() { _, _ = io.Copy(upstream, client); _ = upstream.Close() }()
				_, _ = io.Copy(delayedWriter{Writer: client, delay: 30 * time.Millisecond}, upstream)
			}()
		}
	}()
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	var pool MuxPool
	defer pool.Close()
	hop := wire.Hop{Addr: front.Addr().String(), Cert: cert, Token: token, Transport: transport}
	session, err := PrepareWithMux([]wire.Hop{hop}, nil, &pool)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := session.Dial(ctx, "tcp", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	trace := session.Probe(ctx, "tcp", target.Addr().String(), false)
	if trace.Total == nil || trace.Total.Status != "ok" || trace.Steps[0].Status != "ok" ||
		trace.Steps[0].Phase != "line_rtt" || trace.Steps[0].LatencyUS < 30000 ||
		trace.Steps[1].Phase != "exit_dial" || trace.Steps[1].Status != "ok" || trace.Steps[1].LatencyUS == 0 ||
		trace.Total.LatencyUS < max(trace.Steps[0].LatencyUS, trace.Steps[1].LatencyUS) {
		t.Fatalf("unexpected timed MUX trace: %+v, total %+v", trace.Steps, trace.Total)
	}
	_ = target.Close()
	failed := session.Probe(ctx, "tcp", target.Addr().String(), false)
	if failed.Total == nil || failed.Total.Status != "failed" || failed.Steps[0].Status != "ok" || failed.Steps[1].Status != "failed" {
		t.Fatalf("target failure was not attributed to the exit: %+v, total %+v", failed.Steps, failed.Total)
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var packet [128]byte
		n, address, err := udp.ReadFrom(packet[:])
		if err == nil {
			time.Sleep(10 * time.Millisecond)
			_, _ = udp.WriteTo(packet[:n], address)
		}
	}()
	udpTrace := session.Probe(ctx, "udp", udp.LocalAddr().String(), true)
	if udpTrace.Total == nil || udpTrace.Total.Status != "ok" || udpTrace.Steps[0].LatencyUS < 30000 ||
		udpTrace.Steps[1].Phase != "exit_echo" || udpTrace.Steps[1].Status != "ok" || udpTrace.Steps[1].LatencyUS < 10000 {
		t.Fatalf("unexpected timed UDP trace: %+v, total %+v", udpTrace.Steps, udpTrace.Total)
	}
}

type delayedWriter struct {
	io.Writer
	delay time.Duration
}

func (w delayedWriter) Write(data []byte) (int, error) {
	time.Sleep(w.delay)
	return w.Writer.Write(data)
}

func TestEncryptedRelayChecksCertificateAndToken(t *testing.T) {
	cert, key, err := certificate.SelfSigned("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	otherCert, _, err := certificate.SelfSigned("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()

	for _, transport := range []string{"tls", "tls-mux", "wss", "wss-mux", "https"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			token := rand.Text() + rand.Text()
			listener, err := Listen(ctx, "127.0.0.1:0", cert, key, token, transport, 16)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			original := wire.Hop{Addr: listener.Addr().String(), Cert: cert, Token: token, Transport: transport}
			var pool MuxPool
			defer pool.Close()
			for _, check := range []struct {
				name string
				hop  wire.Hop
				want bool
			}{
				{name: "trusted endpoint", hop: original, want: true},
				{name: "different certificate", hop: wire.Hop{Addr: original.Addr, Cert: otherCert, Token: token, Transport: transport}},
				{name: "different hostname", hop: wire.Hop{Addr: original.Addr, AdvertisedAddr: "wrong-name.test:443", Cert: cert, Token: token, Transport: transport}},
				{name: "different token", hop: wire.Hop{Addr: original.Addr, Cert: cert, Token: rand.Text() + rand.Text(), Transport: transport}},
			} {
				t.Run(check.name, func(t *testing.T) {
					session, err := PrepareWithMux([]wire.Hop{check.hop}, nil, &pool)
					if err != nil {
						t.Fatal(err)
					}
					deadline, stop := context.WithTimeout(ctx, time.Second)
					defer stop()
					conn, err := session.Dial(deadline, "tcp", target.Addr().String())
					if err == nil {
						defer conn.Close()
					}
					if (err == nil) != check.want {
						t.Fatalf("connection result = %v, want success=%t", err, check.want)
					}
				})
			}
		})
	}
}
