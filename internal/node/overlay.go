package node

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hopx/internal/certificate"
	"hopx/internal/relay"
	"hopx/internal/wire"
)

func nodeHostKey() string {
	raw, err := os.ReadFile("/etc/machine-id")
	value := strings.TrimSpace(string(raw))
	if err != nil || len(value) != 32 || value == strings.Repeat("0", 32) {
		return ""
	}
	digest := sha256.Sum256([]byte("hopx-node-host:" + value))
	return hex.EncodeToString(digest[:])
}

type overlayPermission struct {
	wire.OverlayAccess
	context.Context
	cancel context.CancelFunc
}

type overlayPeer struct {
	address    string
	directOnly bool
}

type nodeOverlay struct {
	ctx           context.Context
	localAPI      *http.Client
	mu            sync.RWMutex
	active        map[string]overlayPermission
	revision      string
	generation    uint64
	timer         *time.Timer
	lease         time.Time
	nextExpiry    time.Time
	paths         map[string]string
	seen          time.Time
	pinging       atomic.Bool
	discovering   atomic.Bool
	routeRevision string
	routePeers    []overlayPeer
	probeCursor   int
	listener      net.Listener
	stopListener  context.CancelFunc
	status        wire.OverlayStatus
	identity      struct{ Cert, Key, Token string }
}

func openOverlay(ctx context.Context, directory string) (*nodeOverlay, error) {
	o := &nodeOverlay{ctx: ctx}
	if runtime.GOOS == "linux" {
		transport := &http.Transport{IdleConnTimeout: 15 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/tailscale/tailscaled.sock")
			}}
		o.localAPI = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	path := filepath.Join(directory, "tailscale-relay.json")
	err := fromFile(path, &o.identity)
	if err == nil {
		return o, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	o.identity.Cert, o.identity.Key, err = certificate.SelfSigned("hopx-overlay.invalid:1")
	if err != nil {
		return nil, err
	}
	o.identity.Token = rand.Text() + rand.Text()
	if err = toFile(path, &o.identity); err != nil {
		return nil, err
	}
	return o, nil
}

type tailscaleStatus struct {
	BackendState   string
	CurrentTailnet *struct{ MagicDNSSuffix, Name string }
	Self           *struct{ TailscaleIPs []string }
	Peer           map[string]struct {
		TailscaleIPs              []string
		CurAddr, Relay, PeerRelay string
		Active                    bool
	}
}

func (o *nodeOverlay) readStatus(ctx context.Context, status *tailscaleStatus) error {
	if o.localAPI == nil {
		raw, err := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, status)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status", nil)
	if err != nil {
		return err
	}
	reply, err := o.localAPI.Do(req)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		return errors.New("Tailscale local API returned " + reply.Status)
	}
	return json.NewDecoder(io.LimitReader(reply.Body, 16<<20)).Decode(status)
}

func (o *nodeOverlay) discover(engine *Engine, port int) {
	ctx, cancel := context.WithTimeout(o.ctx, 2*time.Second)
	defer cancel()
	var status tailscaleStatus
	err := o.readStatus(ctx, &status)
	o.mu.RLock()
	previous, seen := o.status, o.seen
	o.mu.RUnlock()
	next := wire.OverlayStatus{AcceptMeterV2: true}
	paths := map[string]string{}
	switch {
	case err != nil:
		if o.ctx.Err() == nil && previous.Address != "" && time.Since(seen) < 20*time.Second && ownsTailscaleAddress(previous.Address) {
			return
		}
		next.Error = "无法读取 Tailscale 状态"
	case status.CurrentTailnet == nil || status.Self == nil || status.BackendState != "Running":
		next.Error = "Tailscale 尚未接入私网"
	default:
		next.Tailnet = status.CurrentTailnet.MagicDNSSuffix
		if next.Tailnet == "" {
			next.Tailnet = status.CurrentTailnet.Name
		}
		for _, addr := range status.Self.TailscaleIPs {
			if wire.TailscaleAddress(addr) && ownsTailscaleAddress(addr) {
				next.Address = netip.MustParseAddr(addr).String()
				break
			}
		}
		for _, peer := range status.Peer {
			mode := ""
			switch {
			case peer.CurAddr != "":
				mode = "direct"
			case peer.PeerRelay != "":
				mode = "peer-relay"
			case peer.Active && peer.Relay != "":
				mode = "derp"
			}
			for _, addr := range peer.TailscaleIPs {
				if address, err := netip.ParseAddr(addr); err == nil && mode != "" {
					paths[address.String()] = mode
				}
			}
		}
		if next.Address == "" {
			next.Error = "等待系统 Tailscale 私网地址"
		}
	}
	identityChanged := previous.Address != next.Address || previous.Tailnet != next.Tailnet
	next.Peers = make(map[string]string)
	engine.mu.Lock()
	if o.routeRevision != engine.applied {
		o.routeRevision = engine.applied
		peers := make(map[string]bool)
		for _, active := range engine.activeRules {
			for addr, route := range active.rule.Overlay {
				host, _, err := net.SplitHostPort(addr)
				if err == nil && wire.TailscaleAddress(host) {
					peers[host] = peers[host] || route.DirectOnly
				}
			}
		}
		o.routePeers = o.routePeers[:0]
		for host, direct := range peers {
			o.routePeers = append(o.routePeers, overlayPeer{host, direct})
		}
		slices.SortFunc(o.routePeers, func(a, b overlayPeer) int { return strings.Compare(a.address, b.address) })
	}
	engine.mu.Unlock()
	pending := make([]string, 0)
	for _, peer := range o.routePeers {
		if len(next.Peers) < 128 && paths[peer.address] != "" {
			next.Peers[peer.address] = paths[peer.address]
		}
		if peer.directOnly && paths[peer.address] != "direct" {
			pending = append(pending, peer.address)
		}
	}
	o.mu.Lock()
	if identityChanged {
		o.generation++
		o.applyPermissions(time.Now(), "", nil)
	}
	// Keep the listener attached to the private address even on a dual-role host.
	if o.listener != nil && (identityChanged || port == 0) {
		o.closeListener()
	}
	if next.Address != "" && port != 0 {
		if o.listener == nil {
			address := net.JoinHostPort(next.Address, strconv.Itoa(port))
			listenerContext, stop := context.WithCancel(o.ctx)
			o.listener, err = relay.ListenOverlay(listenerContext, address, o.identity.Cert, o.identity.Key, o.identity.Token, engine.slots, engine.meterTarget, o.authorize)
			if err != nil {
				stop()
				next.Error = "私网端口监听失败，请检查端口是否被占用"
			} else {
				o.stopListener = stop
			}
		}
		if o.listener != nil {
			next.Hop = &wire.Hop{Addr: o.listener.Addr().String(), AdvertisedAddr: "hopx-overlay.invalid:1", Cert: o.identity.Cert, Token: o.identity.Token, Transport: "tls-mux"}
		}
	}
	if !identityChanged && (previous.Hop == nil) != (next.Hop == nil) {
		o.generation++
		o.applyPermissions(time.Now(), "", nil)
	}
	o.paths, o.seen, o.status = paths, time.Now(), next
	o.mu.Unlock()
	if len(pending) > 0 && o.pinging.CompareAndSwap(false, true) {
		start := o.probeCursor % len(pending)
		count := min(4, len(pending))
		o.probeCursor = (start + count) % len(pending)
		go func() {
			defer o.pinging.Store(false)
			for i := 0; i < count; i++ {
				ctx, cancel := context.WithTimeout(o.ctx, 1500*time.Millisecond)
				_ = exec.CommandContext(ctx, "tailscale", "ping", "--c=1", "--timeout=1s", pending[(start+i)%len(pending)]).Run()
				cancel()
			}
		}()
	}
}

func (o *nodeOverlay) closeListener() {
	if o.listener != nil {
		o.stopListener()
		_ = o.listener.Close()
		o.listener, o.stopListener = nil, nil
	}
}

// Discovery has stopped before the controller calls deactivate.
func (o *nodeOverlay) deactivate() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.generation++
	o.applyPermissions(time.Now(), "", nil)
	o.closeListener()
	if o.localAPI != nil {
		o.localAPI.CloseIdleConnections()
	}
	o.status = wire.OverlayStatus{}
	o.paths, o.seen = nil, time.Time{}
	o.routePeers, o.routeRevision = nil, ""
}

func ownsTailscaleAddress(address string) bool {
	if runtime.GOOS != "linux" {
		return true
	}
	tunnel, err := net.InterfaceByName("tailscale0")
	if err != nil {
		return false
	}
	addresses, err := tunnel.Addrs()
	return err == nil && slices.ContainsFunc(addresses, func(local net.Addr) bool {
		prefix, err := netip.ParsePrefix(local.String())
		return err == nil && prefix.Addr() == netip.MustParseAddr(address)
	})
}

func (o *nodeOverlay) snapshot() (wire.OverlayStatus, uint64, string) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	revision := o.revision
	if !time.Now().Before(o.lease) {
		revision = ""
	}
	return o.status, o.generation, revision
}

func (o *nodeOverlay) allowDirect(address string) bool {
	return o.pathMode(address) == "direct"
}

func (o *nodeOverlay) pathMode(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if time.Since(o.seen) >= 20*time.Second {
		return ""
	}
	return o.paths[host]
}

func (o *nodeOverlay) update(access []wire.OverlayAccess) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.applyPermissions(time.Now(), "", access)
}

func (o *nodeOverlay) syncPermissions(generation uint64, revision string, access []wire.OverlayAccess) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if generation == o.generation {
		o.applyPermissions(time.Now(), revision, access)
	}
}

func (o *nodeOverlay) applyPermissions(now time.Time, revision string, access []wire.OverlayAccess) {
	unchanged := revision != "" && revision == o.revision && len(access) == 0 && now.Before(o.lease)
	if len(access) == 0 && !unchanged {
		revision = ""
	}
	o.lease = now.Add(30 * time.Second)
	o.revision = revision
	if o.timer != nil {
		o.timer.Stop()
	}
	if unchanged {
		if !now.Before(o.nextExpiry) {
			o.expirePermissions(now)
		} else {
			o.scheduleExpiry()
		}
		return
	}
	next := make(map[string]overlayPermission, len(access))
	for _, current := range access {
		if current.Expires <= now.Unix() {
			continue
		}
		if previous, ok := o.active[current.Ticket]; ok && previous.Err() == nil {
			next[current.Ticket] = previous
			continue
		}
		ctx, cancel := context.WithCancel(o.ctx)
		next[current.Ticket] = overlayPermission{current, ctx, cancel}
	}
	for token, permission := range o.active {
		if _, ok := next[token]; !ok {
			permission.cancel()
		}
	}
	o.active = next
	o.expirePermissions(now)
}

// Called with mu held. A single timer covers the lease and subscription deadlines.
func (o *nodeOverlay) expirePermissions(now time.Time) {
	if !now.Before(o.lease) {
		o.revision = ""
	}
	o.nextExpiry = time.Time{}
	for token, permission := range o.active {
		expires := time.Unix(permission.Expires, 0)
		if !now.Before(expires) || !now.Before(o.lease) {
			permission.cancel()
			delete(o.active, token)
		} else if o.nextExpiry.IsZero() || expires.Before(o.nextExpiry) {
			o.nextExpiry = expires
		}
	}
	o.scheduleExpiry()
}

func (o *nodeOverlay) scheduleExpiry() {
	if len(o.active) > 0 {
		lease := o.lease
		deadline := lease
		if o.nextExpiry.Before(deadline) {
			deadline = o.nextExpiry
		}
		o.timer = time.AfterFunc(time.Until(deadline), func() {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.lease == lease {
				o.expirePermissions(time.Now())
			}
		})
	}
}

func (o *nodeOverlay) authorize(ctx context.Context, source net.Addr, ticket, network, address string) (relay.AuthorizedTarget, error) {
	if source == nil {
		return relay.AuthorizedTarget{}, errors.New("overlay source unavailable")
	}
	host, _, err := net.SplitHostPort(source.String())
	o.mu.RLock()
	permission, ok := o.active[ticket]
	now := time.Now()
	valid := err == nil && ok && permission.Err() == nil && now.Before(o.lease) && now.Unix() < permission.Expires
	o.mu.RUnlock()
	ip, err := netip.ParseAddr(host)
	network = strings.TrimSuffix(strings.TrimSuffix(network, "4"), "6")
	if !valid || err != nil || ip.Unmap().String() != permission.Source ||
		(permission.Network != "both" && permission.Network != network) || !slices.Contains(permission.Targets, address) {
		return relay.AuthorizedTarget{}, errors.New("overlay target authorization denied")
	}
	route := relay.AuthorizedTarget{Address: address, Meter: permission.Meter, Lifetime: permission.Context}
	if permission.PublicOnly {
		dns, cancel := context.WithTimeout(ctx, 2*time.Second)
		stop := context.AfterFunc(permission.Context, cancel)
		defer stop()
		defer cancel()
		route.Address, route.Alternate, err = resolvePublicTarget(dns, address)
	}
	return route, err
}
