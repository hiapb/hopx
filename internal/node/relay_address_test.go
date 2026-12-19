package node

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hopx/internal/relay"
	"hopx/internal/wire"
)

func TestAutoRelayAddress(t *testing.T) {
	for _, test := range []struct {
		name       string
		addresses  wire.NodeAddresses
		discovered string
		want       string
		port       int
	}{
		{"dual stack", wire.NodeAddresses{IPv4: "8.8.8.8", IPv6: "2001:4860::1"}, "", "8.8.8.8:46666", 46666},
		{"IPv6 only", wire.NodeAddresses{IPv4: "192.168.0.2", IPv6: "2001:4860::1"}, "", "[2001:4860::1]:49000", 49000},
		{"NAT", wire.NodeAddresses{}, "8.8.4.4", "8.8.4.4:46666", 46666},
		{"private address from discovery", wire.NodeAddresses{}, "100.64.0.1", "", 46666},
	} {
		t.Run(test.name, func(t *testing.T) {
			address, addresses, err := autoRelayAddress(t.Context(), test.addresses, test.port, func(context.Context) (netip.Addr, error) {
				if test.discovered == "" {
					t.Fatal("public interface addresses should skip external discovery")
				}
				return netip.ParseAddr(test.discovered)
			})
			if address != test.want || (err != nil) != (test.want == "") {
				t.Fatalf("got %q, %v, want %q", address, err, test.want)
			}
			if test.name == "NAT" && addresses.IPv4 != test.discovered {
				t.Fatalf("discovered IPv4 was not reported: %+v", addresses)
			}
		})
	}
}

func TestLookupPublicIPv4(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "8.8.4.4\n")
	}))
	defer server.Close()
	// The lookup helper uses the normal system trust store. Use a local test
	// server only to verify response parsing through the shared lookup path.
	ip, err := lookupPublicIPWithClient(t.Context(), server.URL, server.Client())
	if err != nil || ip.String() != "8.8.4.4" || !ip.Is4() {
		t.Fatalf("IPv4 lookup returned %v, %v", ip, err)
	}
}

func TestAutomaticExitRegistersAndRelays(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	registered := make(chan wire.Registration, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/node/register", func(w http.ResponseWriter, r *http.Request) {
		var registration wire.Registration
		if err := json.NewDecoder(r.Body).Decode(&registration); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		registered <- registration
		_ = json.NewEncoder(w).Encode(wire.Identity{ID: 1, Token: "node-registration-test"})
	})
	mux.HandleFunc("POST /api/node/sync", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(wire.Sync{})
	})
	panel := httptest.NewServer(mux)
	defer panel.Close()
	occupied, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	preferred := occupied.Addr().(*net.TCPAddr).Port
	settings := Settings{Panel: panel.URL, Directory: t.TempDir(), Enrollment: "exit-enrollment-test", Name: "Auto exit",
		IPv4: "8.8.8.8", RelayAutoPort: preferred, RelayTransport: "wss-mux", MaxListeners: 8, MaxConnections: 16, Period: time.Second}
	finished := make(chan error, 1)
	go func() { finished <- Run(ctx, settings) }()
	defer func() {
		cancel()
		if err := <-finished; err != nil {
			t.Error(err)
		}
	}()

	var advertised string
	select {
	case registration := <-registered:
		host, port, err := net.SplitHostPort(registration.RelayAddress)
		if err != nil || host != "8.8.8.8" || registration.IPv4 != host || port == strconv.Itoa(preferred) || port == "0" {
			t.Fatalf("unexpected advertised address: %s, %s", registration.RelayAddress, registration.IPv4)
		}
		bind := net.JoinHostPort("127.0.0.1", port)
		advertised = registration.RelayAddress
		var pool relay.MuxPool
		defer pool.Close()
		path, err := relay.PrepareWithMux([]wire.Hop{{Addr: bind, AdvertisedAddr: registration.RelayAddress, Cert: registration.RelayCert,
			Token: registration.RelayToken, Transport: registration.RelayTransport}}, nil, &pool)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := path.Dial(ctx, "tcp", tcpEcho(t, 'a'))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		exercise(t, conn, 'a')
	case <-ctx.Done():
		t.Fatal("automatic exit did not register")
	}

	for {
		var saved localState
		if err := fromFile(filepath.Join(settings.Directory, "identity.json"), &saved); err == nil {
			settings.IPv4 = "1.1.1.1"
			reloaded, err := loadIdentity(ctx, settings)
			if err != nil || reloaded.Registration.RelayAddress != advertised || reloaded.RelayKey != saved.RelayKey {
				t.Fatalf("registered identity was not retained: %v", err)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("registration was not saved")
		case <-time.After(time.Millisecond):
		}
	}
}
