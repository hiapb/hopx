package node

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
	"syscall"
	"time"

	"hopx/internal/certificate"
	"hopx/internal/relay"
	"hopx/internal/wire"
)

var ErrRestart = errors.New("node upgrade staged")

type Settings struct {
	ReverseAddress, ReverseListen                                                  string
	ReverseOnly                                                                    bool
	UDPSmartBind                                                                   bool
	Panel, Directory, Enrollment, Name, Region, Address, IPv4, IPv6                string
	RelayListen, RelayAddress, RelayTransport, Bind, Interface, Version, PublicKey string
	Executable                                                                     string
	MaxListeners, MaxConnections                                                   int
	TailscalePort, RelayAutoPort                                                   int
	Period                                                                         time.Duration
}

type localState struct {
	wire.Identity
	Registration wire.Registration
	RelayKey     string
	ReverseKey   string
}

func atomicFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".hopx-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func toFile(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return atomicFile(path, b, 0600)
}

func fromFile(path string, v any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}

type controlError struct {
	status int
	text   string
}

func (e controlError) Error() string { return fmt.Sprintf("panel returned %d: %s", e.status, e.text) }

func api(ctx context.Context, client *http.Client, panel, path, key string, id int64, input, output any) error {
	raw, e := json.Marshal(input)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(panel, "/")+path, bytes.NewReader(raw))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	if id != 0 {
		req.Header.Set("X-Node-ID", strconv.FormatInt(id, 10))
	}
	resp, e := client.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return controlError{status: resp.StatusCode, text: strings.TrimSpace(string(b))}
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(output)
}

func nodeAddresses(settings Settings, previous wire.NodeAddresses) wire.NodeAddresses {
	result, _ := nodeAddressesWithAvailability(settings, previous)
	return result
}

func nodeAddressesWithAvailability(settings Settings, previous wire.NodeAddresses) (wire.NodeAddresses, bool) {
	result := wire.NodeAddresses{IPv4: settings.IPv4, IPv6: settings.IPv6}
	if result.IPv4 != "" && result.IPv6 != "" {
		return result, true
	}
	hasPublicIPv4 := false
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		candidate, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ip, _ := netip.AddrFromSlice(candidate.IP)
		ip = ip.Unmap()
		if !wire.PublicDestination(ip) {
			continue
		}
		value := ip.String()
		if ip.Is4() && settings.IPv4 == "" {
			hasPublicIPv4 = true
			if result.IPv4 == "" || value == previous.IPv4 {
				result.IPv4 = value
			}
		}
		if ip.Is6() && settings.IPv6 == "" && (result.IPv6 == "" || value == previous.IPv6) {
			result.IPv6 = value
		}
	}
	// On NAT hosts the discovered public IPv4 is not assigned to an interface.
	// Keep the last advertised value between low-frequency external lookups.
	if result.IPv4 == "" && !hasPublicIPv4 && settings.IPv4 == "" {
		if previousIP, err := netip.ParseAddr(previous.IPv4); err == nil && previousIP.Unmap().Is4() && wire.PublicDestination(previousIP) {
			result.IPv4 = previousIP.Unmap().String()
		}
	}
	return result, hasPublicIPv4
}

func loadIdentity(ctx context.Context, settings Settings) (localState, error) {
	var state localState
	name := filepath.Join(settings.Directory, "identity.json")
	if err := fromFile(name, &state); err == nil {
		return state, nil
	} else if !os.IsNotExist(err) {
		return state, err
	}
	if settings.Enrollment == "" {
		return state, errors.New("registration token required")
	}
	host, _, _ := net.SplitHostPort(settings.RelayAddress)
	addresses := nodeAddresses(settings, wire.NodeAddresses{IPv4: host, IPv6: host})
	relayAddress := settings.RelayAddress
	if relayAddress == "" && settings.RelayAutoPort > 0 && !settings.ReverseOnly {
		var err error
		relayAddress, addresses, err = autoRelayAddress(ctx, addresses, settings.RelayAutoPort, lookupRelayPublicIP)
		if err != nil {
			return state, err
		}
	}
	state.Registration = wire.Registration{Name: settings.Name, Region: settings.Region, Address: settings.Address, IPv4: addresses.IPv4, IPv6: addresses.IPv6, RelayAddress: relayAddress, RelayTransport: settings.RelayTransport}
	if relayAddress != "" {
		var err error
		state.Registration.RelayCert, state.RelayKey, err = certificate.SelfSigned(relayAddress)
		if err != nil {
			return state, err
		}
		state.Registration.RelayToken = rand.Text() + rand.Text()
	}
	if settings.ReverseAddress != "" {
		var err error
		state.Registration.ReverseAddress = settings.ReverseAddress
		state.Registration.ReverseCertificate, state.ReverseKey, err = certificate.SelfSigned(settings.ReverseAddress)
		if err != nil {
			return state, err
		}
		state.Registration.ReverseToken = rand.Text() + rand.Text()
	}
	if settings.ReverseOnly {
		state.Registration.ReverseID = rand.Text()
		state.Registration.RelayToken = rand.Text() + rand.Text()
	}
	return state, nil
}

func Run(ctx context.Context, settings Settings) (runErr error) {
	defer func() {
		if runErr != nil && settings.Executable != "" {
			recordUpgradeFailure(settings.Directory, runErr)
		}
	}()
	base, e := url.Parse(settings.Panel)
	if e != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" || base.User != nil {
		return errors.New("invalid panel URL")
	}
	if settings.MaxConnections < 1 || settings.MaxListeners < 1 || settings.Period <= 0 {
		return errors.New("node limits and sync period must be positive")
	}
	if e = os.MkdirAll(settings.Directory, 0700); e != nil {
		return e
	}
	startupPath := filepath.Join(settings.Directory, "startup.status")
	_ = os.Remove(startupPath)
	_ = os.Remove(filepath.Join(settings.Directory, "tailscale.join"))
	startupStatus := ""
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if _, err := os.Stat(filepath.Join(settings.Directory, "revoked")); err == nil {
		if tailscaleLifecycleAvailable(settings.Directory) {
			_ = setTailscaleUse(settings.Directory, tailscaleUnused)
		}
		return nil
	}
	if settings.RelayAutoPort < 0 || settings.RelayAutoPort > 65535 {
		return errors.New("公网中继端口无效")
	}
	state, e := loadIdentity(ctx, settings)
	if e != nil {
		return e
	}
	maxListeners, maxConnections := fileDescriptorBudget(settings.MaxListeners, settings.MaxConnections, true)
	maxConnections = memorySessionLimit(maxConnections)
	if maxListeners < 1 || maxConnections < 1 {
		return errors.New("file descriptor limit too low")
	}
	engine := NewEngine(settings.Bind, maxListeners, maxConnections)
	engine.proxy.binary, _ = exec.LookPath("haproxy")
	engine.proxy.stateDir = settings.Directory
	if settings.UDPSmartBind {
		engine.udpBind, e = interfaceUDPAddresses()
		if e != nil {
			return e
		}
	}
	dataContext, stopData := context.WithCancel(ctx)
	defer stopData()
	defer engine.Close()
	if settings.TailscalePort < 0 || settings.TailscalePort > 65535 {
		return errors.New("invalid Tailscale relay port")
	}
	var overlay *nodeOverlay
	var overlayDiscovery sync.WaitGroup
	role := wire.OverlayOff
	var meshOrigin, meshDomain string
	var previousTailscaleUse tailscaleUse
	var nextTailscaleUseSync time.Time
	defer func() {
		stopData()
		overlayDiscovery.Wait()
		if overlay != nil {
			overlay.deactivate()
		}
	}()
	var relayBind string
	var relayListener net.Listener
	initialRelayMode := state.Registration.RelayTransport
	if initialRelayMode == "" {
		initialRelayMode = "tls"
	}
	activeRelayMode := initialRelayMode
	listenRelay := func(bind, mode string) (net.Listener, error) {
		return relay.ListenWithSlots(dataContext, bind, state.Registration.RelayCert, state.RelayKey, state.Registration.RelayToken, mode, engine.slots, engine.meterTarget)
	}
	if state.Registration.RelayAddress != "" {
		autoPort := state.ID == 0 && settings.RelayListen == "" && settings.RelayAddress == "" && settings.RelayAutoPort > 0
		bind := settings.RelayListen
		if bind == "" && settings.RelayAutoPort > 0 {
			_, port, _ := net.SplitHostPort(state.Registration.RelayAddress)
			bind = net.JoinHostPort("", port)
		}
		if bind == "" {
			return errors.New("relay listener required")
		}
		relayListener, e = listenRelay(bind, activeRelayMode)
		// Only choose a new port before the address has been registered.
		if autoPort && errors.Is(e, syscall.EADDRINUSE) {
			relayListener, e = listenRelay(":0", activeRelayMode)
		}
		if e != nil {
			return fmt.Errorf("公网中继监听 %s 失败: %w", bind, e)
		}
		relayBind = relayListener.Addr().String()
		if autoPort {
			host, _, _ := net.SplitHostPort(state.Registration.RelayAddress)
			_, port, _ := net.SplitHostPort(relayBind)
			state.Registration.RelayAddress = net.JoinHostPort(host, port)
			slog.Info("公网中继已启动", "port", port)
		}
		defer func() {
			if relayListener != nil {
				relayListener.Close()
			}
		}()
	}
	if state.Registration.ReverseAddress != "" {
		engine.reverse = relay.NewReverseHub(true)
		bind := settings.ReverseListen
		if bind == "" {
			_, port, _ := net.SplitHostPort(state.Registration.ReverseAddress)
			bind = net.JoinHostPort("", port)
		}
		ln, err := engine.reverse.Listen(dataContext, bind, state.Registration.ReverseCertificate, state.ReverseKey, state.Registration.ReverseToken)
		if err != nil {
			return err
		}
		defer ln.Close()
	}
	var reverseClient *relay.ReverseClient
	if state.Registration.ReverseID != "" {
		reverseClient, e = relay.NewReverseClientWithSlots(dataContext, state.Registration.ReverseID, state.Registration.RelayToken, engine.slots, engine.meterTarget)
		if e != nil {
			return e
		}
	}
	if state.ID == 0 {
		if e = api(ctx, client, settings.Panel, "/api/node/register", settings.Enrollment, 0, state.Registration, &state.Identity); e != nil {
			return e
		}
		if e = toFile(filepath.Join(settings.Directory, "identity.json"), state); e != nil {
			return e
		}
	}
	verifyUpgrade, e := pendingUpgrade(settings)
	if e != nil {
		return e
	}
	cached := filepath.Join(settings.Directory, "active-routes.json")
	legacyCached := filepath.Join(settings.Directory, "active.json")
	startupCache := cached
	currentInfo, currentErr := os.Stat(cached)
	legacyInfo, legacyErr := os.Stat(legacyCached)
	if legacyErr == nil && (os.IsNotExist(currentErr) || (currentErr == nil && legacyInfo.ModTime().After(currentInfo.ModTime()))) {
		startupCache = legacyCached
	}
	var config wire.Config
	var upgradeErr error
	if e = fromFile(startupCache, &config); e == nil {
		if e = wire.DecodeRoutes(config.Rules, config.RouteSets, config.HopTable); e != nil {
			return fmt.Errorf("load last applied routes: %w", e)
		}
		config.RouteSets = nil
		config.HopTable = nil
		if slices.ContainsFunc(config.Rules, wire.Forward.UsesOverlay) {
			config.Rules = slices.DeleteFunc(config.Rules, wire.Forward.UsesOverlay)
			config.Revision = "local-" + config.Revision
		}
		for i := range config.Rules {
			forward := &config.Rules[i]
			if forward.HAProxy {
				forward.Protocol = (wire.DeviceGroup{}).RuleNetwork(forward.Rule)
			}
		}
		if e = engine.Apply(dataContext, config, nil); e != nil {
			// A valid cached snapshot may contain a listener the panel has already
			// changed. Let the candidate request the current snapshot before rollback.
			upgradeErr = fmt.Errorf("load last applied config: %w", e)
			slog.Warn("load last applied config", "error", e)
			_ = atomicFile(filepath.Join(settings.Directory, "apply.error"), []byte(e.Error()), 0600)
			config = wire.Config{}
		} else if config.Revision != "" {
			_ = os.Remove(filepath.Join(settings.Directory, "apply.error"))
		}
	} else if !os.IsNotExist(e) {
		return fmt.Errorf("load cached config %s: %w", filepath.Base(startupCache), e)
	}
	upgradeDeadline := time.Now().Add(40 * time.Second)
	upgradeHealthy := 0
	upgradeRevision := ""
	managedUpgrade := settings.PublicKey != "" && settings.Executable != ""
	spool := filepath.Join(settings.Directory, "reports")
	if e = os.MkdirAll(spool, 0700); e != nil {
		return e
	}
	var nextMaintenance time.Time
	quotaPath := filepath.Join(settings.Directory, "quota-closing.json")
	defer func() {
		stopData()
		engine.Close()
		done := make(chan struct{})
		go func() {
			engine.workers.Wait()
			engine.exitMu.Lock()
			engine.exitMu.Unlock()
			engine.exitWorkers.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		claims := engine.quota.claims(true)
		safe := []wire.QuotaClaim{}
		for _, claim := range claims {
			if claim.ID != "" && claim.Close {
				safe = append(safe, claim)
			}
		}
		if err := toFile(quotaPath, safe); err != nil {
			slog.Warn("quota closing state", "error", err)
		}
		if _, err := prepareReport(engine, spool); err != nil {
			slog.Warn("final traffic spool", "error", err)
		}
	}()
	if err := fromFile(quotaPath, &engine.quota.retired); err != nil && !os.IsNotExist(err) {
		return err
	}
	generation := rand.Text()
	var gauge sampler
	gauge.network.iface = settings.Interface
	var candidateVersion string
	var retryAfter time.Time
	attempts := 0
	forceSnapshot := false
	var diagnostic *wire.DiagnosticResult
	diagnostics := make(chan *wire.DiagnosticResult, 1)
	fastDiagnosticTasks := make(chan wire.DiagnosticTask)
	var pendingDiagnostic, lastDiagnostic string
	var stopDiagnosticPoll context.CancelFunc
	startDiagnostic := func(task wire.DiagnosticTask) {
		if pendingDiagnostic != "" || task.ID == lastDiagnostic || task.ID == "" {
			return
		}
		pendingDiagnostic, lastDiagnostic = task.ID, task.ID
		go func() {
			if task.PingHost != "" {
				diagnostics <- pingHost(dataContext, task)
			} else {
				diagnostics <- engine.checkConnectivity(dataContext, task)
			}
		}()
	}
	var nativeListener net.Listener
	var stopNative context.CancelFunc
	var nativeErr, relayModeErr string
	var relayModeRetry time.Time
	var stopBandwidth context.CancelFunc
	key := hmac.New(sha256.New, []byte(state.RelayKey))
	_, _ = key.Write([]byte("hopx DTLS relay key v1"))
	nativeKey := hex.EncodeToString(key.Sum(nil))
	addresses := wire.NodeAddresses{IPv4: state.Registration.IPv4, IPv6: state.Registration.IPv6}
	var nextAddressCheck time.Time
	var nextIPv4Discovery time.Time
	ipv4DiscoveryPending := false
	var hasInterfaceIPv4 bool
	ipv4Discoveries := make(chan netip.Addr, 1)
	hostKey := nodeHostKey()
	var nextOverlayCheck time.Time
	addressReportPending := false
	defer func() {
		if stopDiagnosticPoll != nil {
			stopDiagnosticPoll()
		}
		if stopBandwidth != nil {
			stopBandwidth()
		}
		if stopNative != nil {
			stopNative()
			nativeListener.Close()
		}
	}()
	for {
		if ctx.Err() != nil {
			return nil
		}
		delay := settings.Period
		if now := time.Now(); !now.Before(nextMaintenance) {
			if err := cleanNodeFiles(settings, spool, now); err != nil {
				slog.Warn("node storage cleanup", "error", err)
			}
			nextMaintenance = now.Add(nodeMaintenanceInterval)
		}
		if now := time.Now(); !now.Before(nextAddressCheck) {
			addresses, hasInterfaceIPv4 = nodeAddressesWithAvailability(settings, addresses)
			nextAddressCheck = now.Add(30 * time.Second)
			addressReportPending = true
			if settings.IPv4 == "" && !hasInterfaceIPv4 && !ipv4DiscoveryPending && !time.Now().Before(nextIPv4Discovery) {
				ipv4DiscoveryPending = true
				nextIPv4Discovery = time.Now().Add(5 * time.Minute)
				go func() {
					lookupContext, cancel := context.WithTimeout(dataContext, 4*time.Second)
					defer cancel()
					ip, err := lookupPublicIPv4(lookupContext)
					if err != nil || !wire.PublicDestination(ip) || !ip.Unmap().Is4() {
						ip = netip.Addr{}
					} else {
						ip = ip.Unmap()
					}
					select {
					case ipv4Discoveries <- ip:
					case <-dataContext.Done():
					}
				}()
			}
		}
		engine.mux.SweepIdle()
		report, reportErr := prepareReport(engine, spool)
		if reportErr != nil {
			slog.Warn("traffic spool", "error", reportErr)
		}
		revision, listeners, connections := engine.Status()
		metrics := gauge.sample(settings.Directory)
		metrics.Listeners, metrics.Connections = listeners, int64(connections)
		metrics.ListenerLimit, metrics.ConnectionLimit = maxListeners, maxConnections
		metrics.BindAddresses = len(engine.bind)
		metrics.UDPBindAddresses = len(engine.udpBind)
		metrics.TCPConnections, metrics.UDPSessions = engine.activeTCP.Load(), engine.activeUDP.Load()
		metrics.UDPDrop = engine.udpDropped.Load()
		heartbeat := wire.Heartbeat{Version: settings.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Revision: revision, Metrics: metrics, Report: report, AcceptTLSPolicy: true, AcceptRouteSets: true, AcceptSharedTLS: true, AcceptIngress: true, AcceptRuleProbe: true, AcceptRelayTransports: true, AcceptUDPProxy: true, AcceptWebsocketMux: true, AcceptAlternateRelayAddress: true, AcceptPing: true}
		if addressReportPending {
			heartbeat.Addresses = &addresses
		}
		if nativeListener != nil {
			heartbeat.NativeUDPKey = nativeKey
		}
		heartbeat.NativeUDPError = nativeErr
		if relayBind != "" {
			heartbeat.ActiveRelayMode, heartbeat.RelayModeError = activeRelayMode, relayModeErr
		}
		heartbeat.AcceptExitMeter = true
		heartbeat.AcceptScopedReverse = true
		heartbeat.AcceptPublicTargets = true
		heartbeat.AcceptDelta = !forceSnapshot
		heartbeat.AcceptRouteProbe = true
		heartbeat.AcceptLinkProbe = true
		heartbeat.AcceptDiagnosticPoll = true
		heartbeat.AcceptFET = true
		heartbeat.AcceptHopTable = true
		heartbeat.UpgradePending = verifyUpgrade
		heartbeat.ManagedUpgrade = &managedUpgrade
		heartbeat.Diagnostic = diagnostic
		heartbeat.QuotaGeneration, heartbeat.QuotaClaims = generation, engine.quota.claims(false)
		heartbeat.ApplyError = localMessage(settings.Directory, "apply.error")
		heartbeat.UpdateError = localMessage(settings.Directory, "update.error")
		heartbeat.AcceptHAProxy = engine.proxy.available()
		heartbeat.AcceptHAProxyHandoff = true
		heartbeat.AcceptHAProxyQuota = true
		heartbeat.AcceptHAProxyLimits = true
		heartbeat.HostKey = hostKey
		heartbeat.AcceptOverlayRole = true
		heartbeat.AcceptOverlayProbe = true
		var overlayGeneration uint64
		if role != wire.OverlayOff {
			if overlay == nil {
				overlay = openOverlay(dataContext, settings.Directory)
				if wire.MeshDomain(settings.Panel) != "" {
					overlay.meshClient = client
					identity := state.Identity
					overlay.join = func(ctx context.Context) (wire.MeshJoin, error) {
						var reply wire.MeshJoin
						err := api(ctx, client, settings.Panel, "/api/node/overlay-join", identity.Token, identity.ID, struct{}{}, &reply)
						return reply, err
					}
				}
				engine.mu.Lock()
				engine.overlay = overlay
				engine.mu.Unlock()
			}
			if time.Now().After(nextOverlayCheck) {
				exit := role == wire.OverlayBoth || role == wire.OverlayExit
				origin, domain := meshOrigin, meshDomain
				if overlay.discovering.CompareAndSwap(false, true) {
					overlayDiscovery.Go(func() {
						defer overlay.discovering.Store(false)
						overlay.discover(engine, exit, settings.TailscalePort, origin, domain)
					})
				}
				nextOverlayCheck = time.Now().Add(5 * time.Second)
			}
			status, generation, permissionRevision := overlay.snapshot()
			heartbeat.Overlay = &status
			overlayGeneration, heartbeat.OverlayRevision = generation, permissionRevision
		}
		heartbeat.AcceptPortCheck = true
		metrics.TCPConnections += int64(engine.proxy.connections)
		heartbeat.Metrics = metrics
		var reply wire.Sync
		if e = api(ctx, client, settings.Panel, "/api/node/sync", state.Token, state.ID, heartbeat, &reply); e != nil {
			if stopBandwidth != nil {
				stopBandwidth()
				stopBandwidth = nil
			}
			var control controlError
			if errors.As(e, &control) && control.status == http.StatusUnauthorized {
				_ = atomicFile(filepath.Join(settings.Directory, "revoked"), []byte("registration revoked\n"), 0600)
				_ = os.Remove(cached)
				_ = os.Remove(legacyCached)
				overlayDiscovery.Wait()
				if overlay != nil {
					overlay.deactivate()
					overlay = nil
				}
				if tailscaleLifecycleAvailable(settings.Directory) {
					_ = setTailscaleUse(settings.Directory, tailscaleUnused)
				}
				slog.Warn("node registration revoked")
				return nil
			}
			if ctx.Err() != nil {
				return nil
			}
			slog.Warn("panel sync", "error", e)
			if verifyUpgrade {
				upgradeHealthy = 0
				upgradeErr = fmt.Errorf("面板同步失败: %w", e)
			}
			delay = max(delay, 10*time.Second)
		} else {
			addressReportPending = false
			if reply.DiagnosticPoll && stopDiagnosticPoll == nil {
				pollContext, stop := context.WithCancel(dataContext)
				stopDiagnosticPoll = stop
				go pollDiagnostics(pollContext, client, settings.Panel, state.Identity, fastDiagnosticTasks)
			} else if !reply.DiagnosticPoll && stopDiagnosticPoll != nil {
				stopDiagnosticPoll()
				stopDiagnosticPoll = nil
			}
			if reply.LiveBandwidth && stopBandwidth == nil {
				stopBandwidth = startBandwidthReporting(dataContext, client, settings.Panel, settings.Interface, state.Identity)
			} else if !reply.LiveBandwidth && stopBandwidth != nil {
				stopBandwidth()
				stopBandwidth = nil
			}
			if len(reply.MeterKey) == 32 && reply.MeterGroup > 0 {
				current := engine.meter.Load()
				if current == nil || current.group != reply.MeterGroup || !slices.Equal(current.key, reply.MeterKey) {
					engine.meter.Store(&meterVerifier{key: reply.MeterKey, group: reply.MeterGroup})
				}
			} else {
				engine.meter.Store(nil)
			}
			desiredMode := reply.RelayMode
			if desiredMode == "" {
				desiredMode = initialRelayMode
			}
			if relayBind != "" && wire.ValidRelayMode(desiredMode) {
				if desiredMode == activeRelayMode && relayListener != nil {
					relayModeRetry, relayModeErr = time.Time{}, ""
				} else if time.Now().After(relayModeRetry) {
					if relayListener != nil {
						_ = relayListener.Close()
					}
					listener, err := listenRelay(relayBind, desiredMode)
					if err == nil {
						relayListener, activeRelayMode = listener, desiredMode
						relayModeRetry, relayModeErr, delay = time.Time{}, "", time.Second
					} else {
						relayModeRetry = time.Now().Add(30 * time.Second)
						relayModeErr = err.Error()
						relayListener, err = listenRelay(relayBind, activeRelayMode)
						if err != nil {
							slog.Error("restore relay listener", "error", err)
						}
						slog.Warn("relay transport switch", "mode", desiredMode, "error", relayModeErr)
					}
				}
			}
			if reply.EnableNativeUDP && relayBind != "" && nativeListener == nil {
				nativeCtx, cancel := context.WithCancel(dataContext)
				listener, err := relay.ListenNativeUDP(nativeCtx, relayBind, nativeKey, engine.slots, engine.meterTarget)
				if err != nil {
					cancel()
					nativeErr = err.Error()
					slog.Warn("native UDP listener", "error", err)
				} else {
					nativeListener, stopNative, nativeErr = listener, cancel, ""
					delay = time.Second
				}
			} else if !reply.EnableNativeUDP {
				if nativeListener != nil {
					stopNative()
					nativeListener.Close()
					nativeListener, stopNative = nil, nil
				}
				nativeErr = ""
			}
			if report != nil && reply.Ack == report.ID {
				_ = os.Remove(filepath.Join(spool, report.ID+".json"))
			}
			engine.quota.apply(reply.QuotaGrants, reply.ClosedGrants)
			nextRole := reply.OverlayRole
			meshOrigin = ""
			if reply.MeshAvailable {
				meshOrigin = reply.MeshURL
				if meshOrigin == "" {
					meshOrigin = settings.Panel
				}
				meshDomain = reply.MeshDomain
				if meshDomain == "" {
					meshDomain = wire.MeshDomain(meshOrigin)
				}
			}
			if nextRole == "" && settings.TailscalePort > 0 {
				nextRole = wire.OverlayBoth // Compatibility with panels that do not assign roles.
			}
			if nextRole != "" && nextRole != role {
				role, nextOverlayCheck = nextRole, time.Time{}
				overlayDiscovery.Wait()
				if overlay != nil {
					switch role {
					case wire.OverlayOff:
						overlay.deactivate()
					case wire.OverlayEntry:
						overlay.stopExit()
					}
				}
				delay = min(delay, time.Second)
			}
			if reply.OverlayConfigured != nil {
				use := tailscaleActive
				if role == wire.OverlayOff {
					use = tailscaleUnused
					if *reply.OverlayConfigured {
						use = tailscalePaused
					}
				}
				if use == previousTailscaleUse {
					nextTailscaleUseSync = time.Time{}
				} else if now := time.Now(); !now.Before(nextTailscaleUseSync) {
					nextTailscaleUseSync = now.Add(time.Minute)
					if tailscaleLifecycleAvailable(settings.Directory) {
						if err := setTailscaleUse(settings.Directory, use); err != nil {
							slog.Warn("sync Tailscale dependency", "error", err)
						} else {
							previousTailscaleUse, nextTailscaleUseSync = use, time.Time{}
						}
					}
				}
			}
			if overlay != nil && (role == wire.OverlayBoth || role == wire.OverlayExit) {
				overlay.syncPermissions(overlayGeneration, reply.OverlayRevision, reply.OverlayAccess)
			}
			if reverseClient != nil {
				reverseClient.Update(reply.Reverse)
			}
			diagnostic = nil
			if reply.Diagnostic != nil {
				startDiagnostic(*reply.Diagnostic)
			}
			var next *wire.Config
			var snapshotErr error
			if reply.Delta != nil {
				merged, err := mergeDelta(config, *reply.Delta)
				if err != nil {
					forceSnapshot = true
					snapshotErr = fmt.Errorf("无法合并配置增量: %w", err)
					slog.Warn("config delta rejected", "error", err)
				} else {
					next = &merged
				}
			}
			if reply.Config != nil {
				if e = wire.DecodeRoutes(reply.Config.Rules, reply.Config.RouteSets, reply.Config.HopTable); e != nil {
					forceSnapshot = true
					snapshotErr = fmt.Errorf("无法解析面板配置: %w", e)
					slog.Warn("config snapshot rejected", "error", e)
				} else {
					reply.Config.RouteSets = nil
					reply.Config.HopTable = nil
					next = reply.Config
				}
			}
			if next != nil {
				e = engine.apply(dataContext, *next, func() error {
					packed := *next
					packed.Rules, packed.RouteSets = wire.PackRoutes(next.Rules)
					// Keep managed sockets closed if an older node reads the cache during rollback.
					if slices.ContainsFunc(packed.Rules, func(f wire.Forward) bool { return f.HAProxy }) {
						packed.Rules = slices.Clone(packed.Rules)
						for i := range packed.Rules {
							rule := &packed.Rules[i]
							if rule.HAProxy {
								rule.Protocol = "haproxy-tcp"
								if next.Rules[i].Protocol == "both" {
									rule.Protocol = "haproxy-both"
								}
							}
						}
					}
					return toFile(cached, &packed)
				}, func() error {
					for _, path := range []string{cached, legacyCached} {
						if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
							return err
						}
					}
					return nil
				})
				if e != nil {
					snapshotErr = fmt.Errorf("无法应用面板配置: %w", e)
					slog.Warn("config application", "error", e)
					_ = atomicFile(filepath.Join(settings.Directory, "apply.error"), []byte(e.Error()), 0600)
				} else {
					config = *next
					// Confirm the new revision promptly without changing idle heartbeats.
					delay = min(delay, 250*time.Millisecond)
					forceSnapshot = false
					_ = os.Remove(filepath.Join(settings.Directory, "apply.error"))
				}
			}
			status := "pending"
			if snapshotErr != nil {
				status = "failed"
			} else if config.Revision != "" {
				_, appliedListeners, _ := engine.Status()
				status = "applied " + strconv.Itoa(appliedListeners)
			}
			if status != startupStatus {
				if err := atomicFile(startupPath, []byte(status+"\n"), 0600); err == nil {
					startupStatus = status
				}
			}
			if verifyUpgrade {
				upgradeErr = snapshotErr
				if upgradeErr == nil {
					switch {
					case relayModeErr != "":
						upgradeErr = fmt.Errorf("中继监听启动失败: %s", relayModeErr)
					case nativeErr != "":
						upgradeErr = fmt.Errorf("UDP 监听启动失败: %s", nativeErr)
					case heartbeat.ApplyError != "":
						upgradeErr = fmt.Errorf("配置尚未生效: %s", heartbeat.ApplyError)
					}
				}
				ready := upgradeErr == nil && !forceSnapshot && config.Revision != "" && heartbeat.Revision == config.Revision
				if !ready || upgradeRevision != config.Revision {
					upgradeHealthy = 0
					upgradeRevision = config.Revision
				}
				if ready {
					upgradeHealthy++
					if upgradeHealthy >= 2 {
						if e := confirmUpgrade(settings); e != nil {
							return e
						}
						verifyUpgrade = false
					}
					delay = time.Second
				}
			}
			if !verifyUpgrade && reply.Release != nil && settings.PublicKey != "" && settings.Executable != "" {
				if candidateVersion != reply.Release.Version {
					candidateVersion = reply.Release.Version
					retryAfter = time.Time{}
					attempts = 0
				}
				if time.Now().After(retryAfter) {
					if e = stageUpgrade(ctx, client, settings, *reply.Release); e != nil {
						if ctx.Err() != nil {
							return nil
						}
						slog.Error("node upgrade", "error", e)
						attempts++
						if attempts >= 3 {
							_ = atomicFile(filepath.Join(settings.Directory, "update.error"), []byte(reply.Release.Version+": "+e.Error()), 0600)
						}
						retryAfter = time.Now().Add(time.Duration(attempts) * 10 * time.Second)
					} else {
						return ErrRestart
					}
				}
			}
		}
		if verifyUpgrade && time.Now().After(upgradeDeadline) {
			if upgradeErr != nil {
				return fmt.Errorf("升级确认超时: %w", upgradeErr)
			}
			return errors.New("升级确认超时，未确认已生效的配置版本")
		}
		timer := time.NewTimer(delay)
		var wake <-chan struct{}
		if delay == settings.Period {
			wake = engine.quota.wake
		}
	waitForSync:
		for {
			var incoming <-chan wire.DiagnosticTask
			if stopDiagnosticPoll != nil && pendingDiagnostic == "" && diagnostic == nil {
				incoming = fastDiagnosticTasks
			}
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case ip := <-ipv4Discoveries:
				ipv4DiscoveryPending = false
				if ip.IsValid() && settings.IPv4 == "" && !hasInterfaceIPv4 && wire.PublicDestination(ip) && ip.Is4() {
					addresses.IPv4 = ip.String()
					addressReportPending = true
				}
			case <-timer.C:
				break waitForSync
			case task := <-incoming:
				startDiagnostic(task)
			case diagnostic = <-diagnostics:
				timer.Stop()
				pendingDiagnostic = ""
				break waitForSync
			case <-wake:
				timer.Stop()
				short := time.NewTimer(500 * time.Millisecond)
				select {
				case <-ctx.Done():
					short.Stop()
					return nil
				case <-short.C:
				}
				break waitForSync
			}
		}
	}
}

func localMessage(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return strings.TrimSpace(string(b[:min(len(b), 512)]))
}

func prepareReport(engine *Engine, spool string) (*wire.Report, error) {
	count, oldest, e := pendingReports(spool)
	if e != nil {
		return nil, e
	}
	const spoolLimit = 2048
	if count < spoolLimit {
		traffic := engine.Traffic()
		now := time.Now()
		var first *wire.Report
		for i := range spoolLimit - count {
			if len(traffic) == 0 {
				break
			}
			batch := traffic[:min(len(traffic), wire.MaxReportEntries)]
			stamp := now.Add(time.Duration(i))
			report := wire.Report{ID: fmt.Sprintf("%020d-%s", stamp.UnixNano(), rand.Text()), CollectedAt: now.Unix(), Traffic: batch}
			if e = toFile(filepath.Join(spool, report.ID+".json"), report); e != nil {
				engine.restore(traffic)
				if first == nil {
					return nil, e
				}
				slog.Warn("traffic spool", "error", e)
				return first, nil
			}
			if first == nil {
				first = &report
			}
			traffic = traffic[len(batch):]
		}
		if len(traffic) != 0 {
			engine.restore(traffic)
		}
		if oldest == "" {
			return first, nil
		}
	}
	if oldest != "" {
		var report wire.Report
		if e = fromFile(filepath.Join(spool, oldest), &report); e != nil {
			return nil, e
		}
		if report.ID+".json" != oldest {
			return nil, errors.New("invalid traffic batch filename")
		}
		return &report, nil
	}
	return nil, nil
}

func pendingReports(spool string) (count int, oldest string, err error) {
	directory, err := os.Open(spool)
	if err != nil {
		return 0, "", err
	}
	defer directory.Close()
	for {
		names, err := directory.Readdirnames(128)
		for _, name := range names {
			if strings.HasSuffix(name, ".json") {
				count++
				if oldest == "" || name < oldest {
					oldest = name
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return count, oldest, nil
		}
		if err != nil {
			return 0, "", err
		}
	}
}

func mergeDelta(previous wire.Config, delta wire.ConfigDelta) (wire.Config, error) {
	if delta.Base != previous.Revision || delta.Revision == "" {
		return wire.Config{}, errors.New("base revision mismatch")
	}
	if err := wire.DecodeRoutes(delta.Rules, delta.RouteSets, delta.HopTable); err != nil {
		return wire.Config{}, err
	}
	if !wire.OrderedRules(previous.Rules) || !wire.OrderedRules(delta.Rules) || !slices.IsSorted(delta.Remove) {
		return wire.Config{}, errors.New("unordered configuration delta")
	}
	// Merge into a new slice. The running config must survive a failed apply.
	// Count replacements so bulk updates and removals do not retain spare slots.
	edits, removed := delta.Rules, delta.Remove
	size := len(previous.Rules) - len(removed)
	cursor := 0
	for i := range edits {
		for cursor < len(previous.Rules) && previous.Rules[cursor].ID < edits[i].ID {
			cursor++
		}
		if cursor == len(previous.Rules) || previous.Rules[cursor].ID != edits[i].ID {
			size++
		}
	}
	rules := make([]wire.Forward, 0, max(size, 0))
	for i := range previous.Rules {
		old := &previous.Rules[i]
		for len(edits) > 0 && edits[0].ID < old.ID {
			rules = append(rules, edits[0])
			edits = edits[1:]
		}
		if len(removed) > 0 && removed[0] == old.ID {
			if len(edits) > 0 && edits[0].ID == old.ID {
				return wire.Config{}, errors.New("conflicting configuration delta")
			}
			removed = removed[1:]
		} else if len(edits) > 0 && edits[0].ID == old.ID {
			rules = append(rules, edits[0])
			edits = edits[1:]
		} else {
			rules = append(rules, *old)
		}
	}
	if len(removed) != 0 {
		return wire.Config{}, errors.New("unknown removal in configuration delta")
	}
	return wire.Config{Revision: delta.Revision, Rules: append(rules, edits...)}, nil
}

func (e *Engine) checkConnectivity(ctx context.Context, task wire.DiagnosticTask) *wire.DiagnosticResult {
	if len(task.PortChecks) > 0 {
		return e.checkPorts(ctx, task)
	}
	if task.PortCheck != nil {
		return e.checkPort(ctx, task)
	}
	if task.Revision != "" {
		return e.checkRuleRoutes(ctx, task)
	}
	started := time.Now()
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	result := &wire.DiagnosticResult{ID: task.ID}
	var c net.Conn
	var err error
	if task.RuleID != 0 {
		e.mu.Lock()
		rr := e.activeRules[task.RuleID]
		e.mu.Unlock()
		if rr == nil || rr.rule.Protocol == "udp" || rr.rule.TLSShared {
			return result
		}
		select {
		case e.slots <- struct{}{}:
			defer func() { <-e.slots }()
		default:
			return result
		}
		if rr.rule.HAProxy {
			probe := checkRoute(check, []*relay.Session{{}}, rr.rule.Targets, false)
			result.Connected, result.LatencyMS = probe.Status == "connected", probe.LatencyMS
			return result
		}
		c, result.Backup, err = rr.dial(check, "tcp", "")
	} else {
		c, err = (&net.Dialer{}).DialContext(check, "tcp", task.Address)
	}
	if err == nil {
		_ = c.Close()
	}
	result.Connected, result.LatencyMS = err == nil, time.Since(started).Milliseconds()
	return result
}

func (e *Engine) checkRuleRoutes(ctx context.Context, task wire.DiagnosticTask) *wire.DiagnosticResult {
	result := &wire.DiagnosticResult{ID: task.ID}
	e.mu.Lock()
	active, revision := e.activeRules[task.RuleID], e.applied
	e.mu.Unlock()
	if revision != task.Revision {
		result.RuleStatus = "syncing"
		return result
	}
	if active == nil || (active.rule.Expires > 0 && active.rule.Expires <= time.Now().Unix()) {
		result.RuleStatus = "inactive"
		return result
	}
	result.RuleStatus = "running"
	for _, pair := range []struct {
		network string
		at      int64
	}{{"tcp", active.lastTCPRoute.Load()}, {"udp", active.lastUDPRoute.Load()}} {
		if pair.at != 0 {
			result.RecentRoutes = append(result.RecentRoutes, wire.RecentRoute{
				Network: pair.network, At: max(pair.at, -pair.at), Backup: pair.at < 0,
			})
		}
	}
	if active.rule.TLSShared || (task.ProbeSamples == 0 && active.rule.Protocol == "udp") {
		return result
	}
	if task.ProbeAll {
		result.Measurements = e.probeAllRuleLinks(ctx, active, task)
		return result
	}
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	default:
		result.RuleStatus = "busy"
		return result
	}
	if task.ProbeSamples > 0 {
		result.Links = probeRuleLinks(ctx, active, task)
		return result
	}
	if active.rule.UsesOverlay() {
		task.ProbeSamples = 1
		for _, lane := range probeRuleLinks(ctx, active, task) {
			if lane.Network != "tcp" {
				continue
			}
			route := &wire.RouteDiagnostic{Status: "unavailable"}
			if len(lane.Traces) != 0 {
				trace := &lane.Traces[0]
				route.Trace, route.Status = trace, "unreachable"
				last := trace.Steps[len(trace.Steps)-1].Status
				if trace.Total != nil {
					route.LatencyMS, last = trace.Total.LatencyMS, trace.Total.Status
				} else {
					for _, step := range trace.Steps {
						route.LatencyMS += step.LatencyMS
					}
				}
				if last == "ok" {
					route.Status = "connected"
				}
			}
			if lane.Lane == "backup" {
				result.BackupRoute = route
			} else {
				result.PrimaryRoute = route
			}
		}
		return result
	}
	if active.rule.HAProxy {
		result.PrimaryRoute = checkRoute(ctx, []*relay.Session{{}}, active.rule.Targets, false)
		return result
	}
	result.PrimaryRoute = checkRoute(ctx, active.primary, active.rule.Targets, active.rule.PublicTargets)
	if len(active.rule.BackupPath) > 0 {
		result.BackupRoute = checkRoute(ctx, active.backup, active.rule.Targets, active.rule.PublicBackupTargets)
	}
	return result
}

type ruleProbeLane struct {
	wire.LinkProbe
	paths []*relay.Session
}

func ruleProbeLanes(active *ruleRuntime) []ruleProbeLane {
	var lanes []ruleProbeLane
	for _, network := range []string{"tcp", "udp"} {
		if (active.rule.Protocol != network && active.rule.Protocol != "both") || (network == "udp" && !active.rule.UDPProbe) {
			continue
		}
		paths := active.primary
		if network == "tcp" && active.rule.HAProxy {
			paths = []*relay.Session{{}}
		}
		lanes = append(lanes, ruleProbeLane{LinkProbe: wire.LinkProbe{Network: network, Lane: "primary", MeasuresTarget: true}, paths: paths})
		if len(active.rule.BackupPath) > 0 && !(network == "tcp" && active.rule.HAProxy) {
			lanes = append(lanes, ruleProbeLane{LinkProbe: wire.LinkProbe{Network: network, Lane: "backup", MeasuresTarget: true}, paths: active.backup})
		}
	}
	return lanes
}

func probeRuleLinks(ctx context.Context, active *ruleRuntime, task wire.DiagnosticTask) []wire.LinkProbe {
	if len(active.rule.Targets) == 0 {
		return nil
	}
	lanes := ruleProbeLanes(active)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	samples := min(task.ProbeSamples, 3)
	targets := active.rule.Targets
	var checks sync.WaitGroup
	for i := range lanes {
		lane := &lanes[i]
		if task.ProbeExit > 0 && active.rule.UsesOverlay() {
			lane.paths = slices.DeleteFunc(slices.Clone(lane.paths), func(path *relay.Session) bool {
				return active.rule.Overlay[path.FirstAddress()].Device != task.ProbeExit
			})
		}
		if len(lane.paths) == 0 {
			continue
		}
		checks.Go(func() {
			for attempt := 0; attempt < samples && ctx.Err() == nil; attempt++ {
				offset := uint64(max(0, task.ProbeOffset)) + uint64(attempt)
				path := lane.paths[offset%uint64(len(lane.paths))]
				targetOffset := offset
				if active.rule.Overlay[path.FirstAddress()].Ticket != "" {
					targetOffset = offset / uint64(len(lane.paths))
				}
				target := targets[targetOffset%uint64(len(targets))]
				trace, err := probeRuleTarget(ctx, active, *lane, path, target)
				if err == nil {
					trace.ExitKey = path.ProbeExitKey()
					lane.Traces = append(lane.Traces, trace)
				}
			}
		})
	}
	checks.Wait()
	results := make([]wire.LinkProbe, len(lanes))
	for i, lane := range lanes {
		results[i] = lane.LinkProbe
	}
	return results
}

func probeRuleTarget(ctx context.Context, active *ruleRuntime, lane ruleProbeLane, path *relay.Session, target string) (wire.RouteTrace, error) {
	overlay := active.rule.Overlay[path.FirstAddress()]
	timeout := 1100 * time.Millisecond
	var pathMode string
	if hops := path.HopCount(); hops > 0 {
		timeout = 2*time.Second + time.Duration(hops-1)*350*time.Millisecond
	}
	if overlay.Ticket != "" {
		if active.overlay != nil {
			pathMode = active.overlay.pathMode(path.FirstAddress())
		}
	}
	if overlay.DirectOnly && pathMode != "direct" {
		targetPhase, totalPhase := "exit_dial", "forward_connect"
		if lane.Network == "udp" {
			targetPhase, totalPhase = "exit_echo", "forward_echo"
		}
		return wire.RouteTrace{Target: target, Hops: 1, Exit: overlay.Device,
			Total: &wire.ProbeStep{Phase: totalPhase, Status: "skipped"}, Steps: []wire.ProbeStep{
				{OverlayMode: pathMode, Phase: "direct_policy", Status: "unknown"},
				{Phase: targetPhase, Status: "skipped"},
			}}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	address := target
	publicOnly := (lane.Lane == "primary" && active.rule.PublicTargets) || (lane.Lane == "backup" && active.rule.PublicBackupTargets)
	if publicOnly && overlay.Ticket == "" {
		var err error
		address, _, err = resolvePublicTarget(ctx, target)
		if errors.Is(err, errPrivateDestination) {
			return wire.RouteTrace{Target: target, Steps: []wire.ProbeStep{{Phase: "target_policy", Status: "failed"}}}, nil
		}
		if err != nil {
			return wire.RouteTrace{}, err
		}
	}
	trace := path.ProbeAuthorized(ctx, lane.Network, address, active.rule.UDPProbe, overlay.Ticket)
	trace.Exit, trace.Target = overlay.Device, target
	if len(trace.Steps) > 1 {
		trace.Steps[0].OverlayMode = pathMode
	}
	return trace, nil
}

func checkRoute(ctx context.Context, paths []*relay.Session, targets []string, publicOnly bool) *wire.RouteDiagnostic {
	result := &wire.RouteDiagnostic{Status: "unavailable"}
	if len(paths) == 0 || len(targets) == 0 {
		return result
	}
	started := time.Now()
	check, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	result.Status = "unreachable"
	for i := 0; i < min(4, max(len(paths), len(targets))) && check.Err() == nil; i++ {
		target := targets[i%len(targets)]
		address := target
		if publicOnly {
			var err error
			address, _, err = resolvePublicTarget(check, target)
			if err != nil {
				continue
			}
		}
		trace, err := paths[i%len(paths)].ProbeTCP(check, address)
		trace.Target = target
		if trace.Hops > 0 && (err == nil || result.Trace == nil || result.Trace.Reached < trace.Reached) {
			result.Trace = &trace
		}
		if err == nil {
			result.Status = "connected"
			break
		}
	}
	result.LatencyMS = time.Since(started).Milliseconds()
	return result
}
