package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"hopx/internal/certificate"
	"hopx/internal/relay"
	"hopx/internal/wire"
)

func BenchmarkOverlayPermissions(b *testing.B) {
	o := &nodeOverlay{ctx: b.Context()}
	defer o.update(nil)
	access := make([]wire.OverlayAccess, 5000)
	for i := range access {
		access[i] = wire.OverlayAccess{Ticket: strconv.Itoa(i), Source: "100.64.0.1", Network: "both", PublicOnly: true, Targets: []string{"1.1.1.1:443"}, Expires: time.Now().Add(time.Hour).Unix()}
	}
	b.Run("install5000", func(b *testing.B) {
		for b.Loop() {
			o.update(access)
			o.update(nil)
		}
	})
	o.syncPermissions(0, "a", access)
	b.Run("refresh5000", func(b *testing.B) {
		for b.Loop() {
			o.syncPermissions(0, "a", access)
		}
	})
	b.Run("renew", func(b *testing.B) {
		for b.Loop() {
			o.syncPermissions(0, "a", nil)
		}
	})
	b.Run("authorize", func(b *testing.B) {
		source := &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 56342}
		for b.Loop() {
			if _, err := o.authorize(b.Context(), source, "135", "tcp", "1.1.1.1:443", nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSharedGOSTPath(b *testing.B) {
	cert, _, err := certificate.SelfSigned("127.0.0.1:443")
	if err != nil {
		b.Fatal(err)
	}
	hop := wire.Hop{Addr: "127.0.0.1:443", Cert: cert, Transport: "tls-mux", Token: rand.Text()}
	paths := make([][]wire.Hop, 5000)
	for i := range paths {
		paths[i] = []wire.Hop{hop}
	}
	for b.Loop() {
		cache := newPathCache(nil)
		for _, p := range paths {
			if _, err := sharedPath(p, cache, nil); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkGOSTForward(b *testing.B) {
	cert, key, err := certificate.SelfSigned("127.0.0.1:443")
	if err != nil {
		b.Fatal(err)
	}
	token := rand.Text() + rand.Text()
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	target := backend.Addr().String()
	for _, kind := range []string{"tls", "tls-mux", "wss-mux", "overlay"} {
		b.Run(kind, func(b *testing.B) {
			ctx, cancel := context.WithCancel(b.Context())
			defer cancel()
			var pool relay.MuxPool
			defer pool.Close()
			meter := func(_ context.Context, ticket string, c net.Conn) (net.Conn, func()) {
				if ticket != "meter" {
					return c, nil
				}
				return c, func() {}
			}
			o := &nodeOverlay{ctx: ctx}
			defer o.update(nil)
			ticket, transport := "meter", kind
			var ln net.Listener
			var err error
			if kind == "overlay" {
				ticket, transport = "permit", "tls-mux"
				o.update([]wire.OverlayAccess{{Ticket: ticket, Meter: "meter", Source: "127.0.0.1", Network: "tcp", Targets: []string{target}, Expires: time.Now().Add(time.Hour).Unix()}})
				ln, err = relay.ListenOverlay(ctx, "127.0.0.1:0", cert, key, token, make(chan struct{}, 128), meter, o.authorize)
			} else {
				ln, err = relay.ListenWithSlots(ctx, "127.0.0.1:0", cert, key, token, transport, make(chan struct{}, 128), meter)
			}
			if err != nil {
				b.Fatal(err)
			}
			defer ln.Close()
			path, err := relay.PrepareWithMux([]wire.Hop{{Addr: ln.Addr().String(), Cert: cert, Token: token, Transport: transport}}, nil, &pool)
			if err != nil {
				b.Fatal(err)
			}
			dial := func(b *testing.B) net.Conn {
				c, ok, err := path.DialMetered(ctx, "tcp", target, ticket)
				if err != nil || !ok {
					b.Fatalf("metered=%v err=%v", ok, err)
				}
				return c
			}
			packet := bytes.Repeat([]byte{0x57}, 32<<10)
			reply := make([]byte, len(packet))
			echo := func(b *testing.B, c net.Conn, n int) {
				if _, err := c.Write(packet[:n]); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, reply[:n]); err != nil || !bytes.Equal(packet[:n], reply[:n]) {
					b.Fatalf("echo failed: %v", err)
				}
			}
			b.Run("connect", func(b *testing.B) {
				for b.Loop() {
					c := dial(b)
					echo(b, c, 4)
					c.Close()
				}
			})
			b.Run("stream", func(b *testing.B) {
				c := dial(b)
				defer c.Close()
				b.SetBytes(int64(len(packet)))
				for b.Loop() {
					echo(b, c, len(packet))
				}
			})
		})
	}
}
