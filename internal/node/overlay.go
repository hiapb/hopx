package node

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

type overlayLifetime struct {
	context.Context
	cancel context.CancelFunc
}

type overlayPeer struct {
	address    string
	directOnly bool
}

type overlayIdentity struct{ Cert, Key, Token string }

type nodeOverlay struct {
	ctx           context.Context
	directory     string
	localAPI      *http.Client
	mu            sync.RWMutex
	active        map[string]*wire.OverlayAccess
	lifetimes     map[string]overlayLifetime
	revision      string
	generation    uint64
	timer         *time.Timer
	lease         time.Time
	nextExpiry    time.Time
	nextInstall   time.Time
	nextJoin      time.Time
	joinOrigin    string
	joinStatus    string
	meshClient    *http.Client
	join          func(context.Context) (wire.MeshJoin, error)
	paths         map[string]string
	seen          time.Time
	pinging       atomic.Bool
	stopPing      context.CancelFunc
	discovering   atomic.Bool
	routeRevision string
	routePeers    []overlayPeer
	probeCursor   int
	listener      net.Listener
	stopListener  context.CancelFunc
	status        wire.OverlayStatus
	identity      overlayIdentity
}

func openOverlay(ctx context.Context, directory string) *nodeOverlay {
	o := &nodeOverlay{ctx: ctx, directory: directory}
	if runtime.GOOS == "linux" {
		transport := &http.Transport{IdleConnTimeout: 15 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/tailscale/tailscaled.sock")
			}}
		o.localAPI = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	return o
}

func (o *nodeOverlay) loadIdentity() error {
	if o.identity.Token != "" {
		return nil
	}
	path := filepath.Join(o.directory, "tailscale-relay.json")
	var identity overlayIdentity
	if err := fromFile(path, &identity); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		if len(identity.Token) != 52 || identity.Cert == "" || identity.Key == "" {
			return errors.New("invalid relay identity")
		}
		o.identity = identity
		return nil
	}
	var err error
	identity.Cert, identity.Key, err = certificate.SelfSigned("hopx-overlay.invalid:1")
	if err != nil {
		return err
	}
	identity.Token = rand.Text() + rand.Text()
	if err = toFile(path, &identity); err != nil {
		return err
	}
	o.identity = identity
	return nil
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

func (o *nodeOverlay) readStatus(ctx context.Context, status *tailscaleStatus, peers bool) error {
	if o.localAPI == nil {
		args := []string{"status", "--json"}
		if !peers {
			args = append(args, "--peers=false")
		}
		raw, err := exec.CommandContext(ctx, "tailscale", args...).Output()
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, status)
	}
	endpoint := "http://local-tailscaled.sock/localapi/v0/status"
	if !peers {
		endpoint += "?peers=false"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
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

func (o *nodeOverlay) ping(ctx context.Context, address string) {
	if o.localAPI == nil {
		_ = exec.CommandContext(ctx, "tailscale", "ping", "--c=1", "--timeout=1s", address).Run()
		return
	}
	query := url.Values{"ip": {address}, "type": {"disco"}, "size": {"0"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://local-tailscaled.sock/localapi/v0/ping?"+query.Encode(), nil)
	if err != nil {
		return
	}
	if reply, err := o.localAPI.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(reply.Body, 4096))
		reply.Body.Close()
	}
}

func (o *nodeOverlay) refreshRoutePeers(engine *Engine) {
	engine.mu.Lock()
	defer engine.mu.Unlock()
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
		o.routePeers = make([]overlayPeer, 0, len(peers))
		for host, direct := range peers {
			o.routePeers = append(o.routePeers, overlayPeer{host, direct})
		}
		slices.SortFunc(o.routePeers, func(a, b overlayPeer) int { return strings.Compare(a.address, b.address) })
	}
}

func (o *nodeOverlay) discover(engine *Engine, exit bool, port int, meshOrigin, meshDomain string) {
	ctx, cancel := context.WithTimeout(o.ctx, 2*time.Second)
	defer cancel()
	o.refreshRoutePeers(engine)
	var status tailscaleStatus
	err := o.readStatus(ctx, &status, len(o.routePeers) > 0)
	o.mu.RLock()
	previous, seen := o.status, o.seen
	o.mu.RUnlock()
	next := wire.OverlayStatus{AcceptMeterV2: true}
	var paths map[string]string
	switch {
	case err != nil:
		if o.ctx.Err() == nil && previous.Address != "" && time.Since(seen) < 20*time.Second && ownsTailscaleAddress(previous.Address) {
			return
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, syscall.ECONNREFUSED) {
			next.Error = "Tailscale 未安装或服务未启动"
			if o.requestTailscale() {
				next.Error = "正在准备 Tailscale 服务"
			} else if !tailscaleTriggerAvailable(o.directory) {
				next.Error = "节点需补装系统组网组件"
			}
		} else {
			next.Error = "无法读取 Tailscale 状态"
		}
	case status.CurrentTailnet == nil || status.Self == nil || status.BackendState != "Running":
		next.Error = "Tailscale 尚未接入私网"
		if status.BackendState == "NeedsLogin" && meshOrigin != "" && o.join != nil {
			next.Error = o.requestMeshJoin(meshOrigin)
		}
	default:
		next.Tailnet = status.CurrentTailnet.MagicDNSSuffix
		if next.Tailnet == "" {
			next.Tailnet = status.CurrentTailnet.Name
		}
		if !o.nextJoin.IsZero() {
			_ = os.Remove(filepath.Join(o.directory, "tailscale.join"))
		}
		o.nextJoin, o.joinOrigin, o.joinStatus = time.Time{}, "", ""
		for _, addr := range status.Self.TailscaleIPs {
			if wire.TailscaleAddress(addr) && ownsTailscaleAddress(addr) {
				next.Address = netip.MustParseAddr(addr).String()
				break
			}
		}
		if next.Address == "" {
			next.Error = "等待系统 Tailscale 私网地址"
		} else if len(o.routePeers) != 0 {
			paths = make(map[string]string)
			for _, peer := range status.Peer {
				mode := ""
				switch {
				case peer.CurAddr != "":
					mode = "direct"
				case peer.PeerRelay != "":
					mode = "peer-relay"
				case peer.Active && peer.Relay != "":
					mode = "derp"
				default:
					continue
				}
				for _, addr := range peer.TailscaleIPs {
					address, err := netip.ParseAddr(addr)
					if err != nil {
						continue
					}
					host := address.String()
					if _, found := slices.BinarySearchFunc(o.routePeers, host, func(peer overlayPeer, host string) int {
						return strings.Compare(peer.address, host)
					}); found {
						paths[host] = mode
					}
				}
			}
		}
	}
	identityChanged := previous.Address != next.Address || previous.Tailnet != next.Tailnet
	if len(paths) <= 128 {
		next.Peers = paths
	} else {
		next.Peers = make(map[string]string, 128)
	}
	var pending []string
	for _, peer := range o.routePeers {
		if len(paths) > 128 && len(next.Peers) < 128 && paths[peer.address] != "" {
			next.Peers[peer.address] = paths[peer.address]
		}
		if next.Address != "" && peer.directOnly && paths[peer.address] != "direct" {
			pending = append(pending, peer.address)
		}
	}
	o.mu.Lock()
	if identityChanged {
		o.generation++
		o.applyPermissions(time.Now(), "", nil)
		if o.stopPing != nil {
			o.stopPing()
			o.stopPing = nil
		}
	}
	// Keep the listener attached to the private address even on a dual-role host.
	if o.listener != nil && (identityChanged || !exit) {
		o.closeListener()
	}
	if next.Address != "" && exit {
		if o.listener == nil {
			if err := o.loadIdentity(); err != nil {
				next.Error = "无法准备私网中继证书"
			} else {
				listenerContext, stop := context.WithCancel(o.ctx)
				managed := meshDomain != "" && next.Tailnet == meshDomain
				o.listener, err = o.listenExit(listenerContext, engine, next.Address, port, managed)
				if err != nil {
					stop()
					next.Error = "私网监听启动失败，请检查端口和证书"
				} else {
					o.stopListener = stop
				}
			}
		}
		if o.listener != nil {
			if !identityChanged && previous.Hop != nil {
				next.Hop = previous.Hop
			} else {
				next.Hop = &wire.Hop{Addr: o.listener.Addr().String(), AdvertisedAddr: "hopx-overlay.invalid:1", Cert: o.identity.Cert, Token: o.identity.Token, Transport: "tls-mux"}
			}
		}
	}
	if !identityChanged && (previous.Hop == nil) != (next.Hop == nil) {
		o.generation++
		o.applyPermissions(time.Now(), "", nil)
	}
	o.paths, o.seen, o.status = paths, time.Now(), next
	if len(pending) > 0 && o.pinging.CompareAndSwap(false, true) {
		start := o.probeCursor % len(pending)
		count := min(4, len(pending))
		o.probeCursor = (start + count) % len(pending)
		probeCtx, stop := context.WithCancel(o.ctx)
		o.stopPing = stop
		go func() {
			defer func() {
				stop()
				o.mu.Lock()
				o.stopPing = nil
				o.pinging.Store(false)
				o.mu.Unlock()
			}()
			for i := 0; i < count && probeCtx.Err() == nil; i++ {
				ctx, cancel := context.WithTimeout(probeCtx, 1500*time.Millisecond)
				o.ping(ctx, pending[(start+i)%len(pending)])
				cancel()
			}
		}()
	}
	o.mu.Unlock()
}

const (
	meshJoining   = "正在自动加入 HopX 私网"
	meshJoinRetry = "自动入网超时，正在重试。请检查 Tailscale 协议升级转发"
)

func meshEndpointError(ctx context.Context, client *http.Client, origin string) string {
	if wire.MeshDomain(origin) == "" {
		return "组网控制地址无效，请检查站点设置"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	endpoint := strings.TrimSuffix(origin, "/") + "/key?v=123"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "组网控制地址无效，请检查站点设置"
	}
	res, err := client.Do(req)
	if err != nil {
		var nameErr x509.HostnameError
		var trustErr x509.UnknownAuthorityError
		var invalidErr x509.CertificateInvalidError
		switch {
		case errors.As(err, &nameErr):
			return "组网域名与 HTTPS 证书不匹配"
		case errors.As(err, &trustErr), errors.As(err, &invalidErr):
			return "组网域名的 HTTPS 证书无效或不受信任"
		default:
			return "节点无法连接组网域名，请检查 DNS 和 HTTPS"
		}
	}
	defer res.Body.Close()
	if res.Header.Get("CF-Ray") != "" {
		return "组网域名经过 Cloudflare 代理，请改为仅 DNS"
	}
	var key struct {
		PublicKey string
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&key) != nil || !strings.HasPrefix(key.PublicKey, "mkey:") {
		return "组网域名未返回控制服务公钥，请检查 HTTPS 反代"
	}
	return ""
}

func (o *nodeOverlay) requestMeshJoin(origin string) string {
	now := time.Now()
	sameOrigin := origin == o.joinOrigin
	if sameOrigin && now.Before(o.nextJoin) {
		return o.joinStatus
	}
	retrying := sameOrigin && (o.joinStatus == meshJoining || o.joinStatus == meshJoinRetry)
	o.nextJoin, o.joinOrigin = now.Add(30*time.Second), origin
	instance := filepath.Base(filepath.Dir(filepath.Clean(o.directory)))
	_, controlErr := os.Stat(filepath.Join("/etc", instance, "mesh-control"))
	if !tailscaleTriggerAvailable(o.directory) || controlErr != nil {
		o.joinStatus = "节点需补装系统组网组件"
		return o.joinStatus
	}
	if _, err := os.Stat("/var/lib/hopx-tailscale"); err != nil {
		o.joinStatus = "本机已有独立安装的 Tailscale，等待私网授权"
		return o.joinStatus
	}
	if problem := meshEndpointError(o.ctx, o.meshClient, origin); problem != "" {
		o.joinStatus = problem
		return problem
	}
	ctx, cancel := context.WithTimeout(o.ctx, 3*time.Second)
	defer cancel()
	result, err := o.join(ctx)
	o.joinStatus = "自动入网暂不可用，节点将重试"
	if err == nil && wire.ValidMeshKey(result.Key) && atomicFile(filepath.Join(o.directory, "tailscale.join"), []byte(result.Key), 0600) == nil {
		o.joinStatus = meshJoining
		if retrying {
			o.joinStatus = meshJoinRetry
		}
	}
	return o.joinStatus
}

func (o *nodeOverlay) requestTailscale() bool {
	if o.ctx.Err() != nil {
		return false
	}
	now := time.Now()
	if now.Before(o.nextInstall) {
		return true
	}
	if !tailscaleTriggerAvailable(o.directory) || setTailscaleUse(o.directory, tailscaleActive) != nil {
		return false
	}
	o.nextInstall = now.Add(time.Minute)
	return true
}

func tailscaleTriggerAvailable(directory string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	directory = filepath.Clean(directory)
	instance := filepath.Base(filepath.Dir(directory))
	if directory != filepath.Join("/opt", instance, "state") || (instance != "hopx-node" && !strings.HasPrefix(instance, "hopx-node-")) {
		return false
	}
	unit := "hopx-tailscale@" + instance + ".path"
	if _, err := os.Stat(filepath.Join("/etc/systemd/system/multi-user.target.wants", unit)); err != nil {
		return false
	}
	// Old installations can have the path unit without its root-owned helper.
	info, err := os.Stat("/usr/local/bin/hopx-node-manage")
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

type tailscaleUse uint8

const (
	tailscaleActive tailscaleUse = iota + 1
	tailscalePaused
	tailscaleUnused
)

func setTailscaleUse(directory string, use tailscaleUse) error {
	active := filepath.Join(directory, "tailscale.install")
	idle := filepath.Join(directory, "tailscale.inactive")
	paused := filepath.Join(directory, "tailscale.paused")
	remove := func(path string) error {
		err := os.Remove(path)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	switch use {
	case tailscaleActive:
		// Register demand before clearing the previous idle state.
		if err := atomicFile(active, nil, 0600); err != nil {
			return err
		}
		return errors.Join(remove(idle), remove(paused))
	case tailscalePaused:
		if err := remove(filepath.Join(directory, "tailscale.join")); err != nil {
			return err
		}
		if err := atomicFile(paused, nil, 0600); err != nil {
			return err
		}
		if err := remove(idle); err != nil {
			return err
		}
		return remove(active)
	case tailscaleUnused:
		if err := remove(filepath.Join(directory, "tailscale.join")); err != nil {
			return err
		}
		if err := remove(filepath.Join(directory, "tailscale-relay.json")); err != nil {
			return err
		}
		if err := remove(active); err != nil {
			return err
		}
		if err := atomicFile(idle, nil, 0600); err != nil {
			return err
		}
		return remove(paused)
	}
	return nil
}

func tailscaleLifecycleAvailable(directory string) bool {
	if !tailscaleTriggerAvailable(directory) {
		return false
	}
	_, err := os.Stat("/etc/systemd/system/hopx-tailscale-cleanup.timer")
	return err == nil
}

func (o *nodeOverlay) listenExit(ctx context.Context, engine *Engine, host string, port int, managed bool) (net.Listener, error) {
	listen := func(port int) (net.Listener, error) {
		address := net.JoinHostPort(host, strconv.Itoa(port))
		return relay.ListenOverlay(ctx, address, o.identity.Cert, o.identity.Key, o.identity.Token, engine.slots, engine.meterTarget, o.authorize)
	}
	if managed {
		if port >= wire.DefaultOverlayPort && port <= wire.LastManagedOverlayPort {
			return listen(port)
		}
		for candidate := wire.DefaultOverlayPort; candidate <= wire.LastManagedOverlayPort; candidate++ {
			listener, err := listen(candidate)
			if !errors.Is(err, syscall.EADDRINUSE) {
				return listener, err
			}
		}
		return nil, syscall.EADDRINUSE
	}
	if port != 0 {
		return listen(port)
	}
	listener, err := listen(wire.DefaultOverlayPort)
	if errors.Is(err, syscall.EADDRINUSE) {
		return listen(0)
	}
	return listener, err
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
	o.stopExitLocked()
	if o.stopPing != nil {
		o.stopPing()
		o.stopPing = nil
	}
	if o.localAPI != nil {
		o.localAPI.CloseIdleConnections()
	}
	o.status = wire.OverlayStatus{}
	o.paths, o.seen = nil, time.Time{}
	o.nextInstall = time.Time{}
	o.nextJoin, o.joinOrigin, o.joinStatus = time.Time{}, "", ""
	o.routePeers, o.routeRevision = nil, ""
}

func (o *nodeOverlay) stopExit() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopExitLocked()
}

func (o *nodeOverlay) stopExitLocked() {
	o.generation++
	o.applyPermissions(time.Now(), "", nil)
	o.closeListener()
	o.status.Hop = nil
	o.identity = overlayIdentity{}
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
	wasLive := now.Before(o.lease)
	unchanged := revision != "" && revision == o.revision && len(access) == 0 && wasLive
	if len(access) == 0 && !unchanged {
		revision = ""
	}
	o.lease = now.Add(30 * time.Second)
	o.revision = revision
	if unchanged {
		// The existing timer wakes no later than the renewed lease and rechecks both deadlines.
		if !now.Before(o.nextExpiry) {
			o.expirePermissions(now)
		}
		return
	}
	// Each full reply owns a fresh, immutable slice. Index it directly instead
	// of copying every grant and registering thousands of idle child contexts.
	var next map[string]*wire.OverlayAccess
	if len(access) > 0 {
		next = make(map[string]*wire.OverlayAccess, len(access))
	}
	for i := range access {
		if access[i].Expires > now.Unix() {
			next[access[i].Ticket] = &access[i]
		}
	}
	for token, life := range o.lifetimes {
		old, grant := o.active[token], next[token]
		if !wasLive || grant == nil || old.Expires != grant.Expires || old.Source != grant.Source ||
			old.Network != grant.Network || old.Meter != grant.Meter || old.PublicOnly != grant.PublicOnly ||
			!slices.Equal(old.Targets, grant.Targets) {
			life.cancel()
			delete(o.lifetimes, token)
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
			if life, ok := o.lifetimes[token]; ok {
				life.cancel()
				delete(o.lifetimes, token)
			}
			delete(o.active, token)
		} else if o.nextExpiry.IsZero() || expires.Before(o.nextExpiry) {
			o.nextExpiry = expires
		}
	}
	if len(o.active) == 0 {
		o.active = nil
	}
	if len(o.lifetimes) == 0 {
		o.lifetimes = nil
	}
	o.scheduleExpiry()
}

func (o *nodeOverlay) scheduleExpiry() {
	if o.timer != nil {
		o.timer.Stop()
		o.timer = nil
	}
	if len(o.active) > 0 {
		deadline := o.lease
		if o.nextExpiry.Before(deadline) {
			deadline = o.nextExpiry
		}
		var timer *time.Timer
		timer = time.AfterFunc(time.Until(deadline), func() {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.timer == timer {
				o.timer = nil
				o.expirePermissions(time.Now())
			}
		})
		o.timer = timer
	}
}

func (o *nodeOverlay) permission(ip netip.Addr, ticket, network, address string) (*wire.OverlayAccess, context.Context) {
	// Existing grants only need a shared lock. First use may race a new
	// snapshot, so validate the current grant again after taking the write lock.
	o.mu.RLock()
	grant := o.active[ticket]
	life := o.lifetimes[ticket]
	lease := o.lease
	o.mu.RUnlock()
	valid := func(grant *wire.OverlayAccess, lease time.Time) bool {
		now := time.Now()
		if grant == nil || !now.Before(lease) || now.Unix() >= grant.Expires || o.ctx.Err() != nil {
			return false
		}
		expected, err := netip.ParseAddr(grant.Source)
		return err == nil && ip.Unmap() == expected && (grant.Network == "both" || grant.Network == network) && slices.Contains(grant.Targets, address)
	}
	if !valid(grant, lease) {
		return nil, nil
	}
	if life.Context != nil {
		if life.Err() != nil {
			return nil, nil
		}
		return grant, life.Context
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	grant = o.active[ticket]
	if !valid(grant, o.lease) {
		return nil, nil
	}
	life = o.lifetimes[ticket]
	if life.Context == nil {
		if o.lifetimes == nil {
			o.lifetimes = make(map[string]overlayLifetime)
		}
		life.Context, life.cancel = context.WithCancel(o.ctx)
		o.lifetimes[ticket] = life
	}
	return grant, life.Context
}

func (o *nodeOverlay) authorize(ctx context.Context, source net.Addr, ticket, network, address string, onAuthorized func() error) (relay.AuthorizedTarget, error) {
	var ip netip.Addr
	switch addr := source.(type) {
	case nil:
		return relay.AuthorizedTarget{}, errors.New("overlay source unavailable")
	case *net.TCPAddr:
		ip = addr.AddrPort().Addr()
	case *net.UDPAddr:
		ip = addr.AddrPort().Addr()
	default:
		host, _, _ := net.SplitHostPort(source.String())
		ip, _ = netip.ParseAddr(host)
	}
	network = strings.TrimSuffix(strings.TrimSuffix(network, "4"), "6")
	permission, lifetime := o.permission(ip, ticket, network, address)
	if permission == nil {
		return relay.AuthorizedTarget{}, errors.New("overlay target authorization denied")
	}
	if onAuthorized != nil {
		if err := onAuthorized(); err != nil {
			return relay.AuthorizedTarget{}, err
		}
	}
	route := relay.AuthorizedTarget{Address: address, Meter: permission.Meter, Lifetime: lifetime}
	var err error
	if permission.PublicOnly {
		route.Address, route.Alternate, err = resolveScopedPublicTarget(ctx, lifetime, address)
	}
	return route, err
}
