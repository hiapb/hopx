package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hopx/internal/wire"
)

const managedMeshBackend = "http://127.0.0.1:38472"

var meshHostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

type meshSettings struct {
	Origin string
	Domain string
}

type meshProcess struct {
	control *meshControl
	command *exec.Cmd
	done    chan struct{}
}

type managedMesh struct {
	server  *Server
	dir     string
	mu      sync.Mutex
	desired meshSettings
	closed  bool
	running atomic.Pointer[meshProcess]
}

func newManagedMesh(server *Server, directory, legacyOrigin string) *managedMesh {
	var desired meshSettings
	if raw := server.setting("meshControl", ""); raw != "" {
		if err := json.Unmarshal([]byte(raw), &desired); err != nil {
			slog.Error("read mesh settings", "error", err)
		}
	} else {
		if raw, err := os.ReadFile(filepath.Join(directory, "legacy-origin")); err == nil {
			legacyOrigin = strings.TrimSpace(string(raw))
		}
		// The former sidecar wrote this generated file. Its URL preserves
		// the original tailnet identity when taking over the same database.
		raw, _ := os.ReadFile(filepath.Join(directory, "config.yaml"))
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "server_url: "); ok {
				if origin, err := strconv.Unquote(value); err == nil {
					legacyOrigin = origin
				}
				break
			}
		}
		desired.Origin = strings.TrimSuffix(legacyOrigin, "/")
		desired.Domain = wire.MeshDomain(desired.Origin)
		if desired.Domain != "" {
			encoded, _ := json.Marshal(desired)
			if _, err := server.db.Exec("INSERT OR IGNORE INTO settings(key,value) VALUES('meshControl',?)", string(encoded)); err != nil {
				slog.Warn("persist existing mesh settings", "error", err)
			}
		}
	}
	if wire.MeshDomain(desired.Origin) == "" {
		desired.Origin = ""
	}
	return &managedMesh{server: server, dir: directory, desired: desired}
}

func parseMeshOrigin(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	address, err := url.Parse(value)
	if err == nil && !strings.Contains(value, "#") && wire.MeshDomain(value) != "" && len(address.Hostname()) <= 253 {
		host := strings.ToLower(address.Hostname())
		if meshHostname.MatchString(host) && !strings.HasSuffix(address.Host, ":") {
			port := address.Port()
			if port == "" {
				return "https://" + host, nil
			}
			if number, err := strconv.Atoi(port); err == nil && number > 0 && number <= 65535 {
				if number == 443 {
					return "https://" + host, nil
				}
				return "https://" + host + ":" + strconv.Itoa(number), nil
			}
		}
	}
	return "", errors.New("请填写公网 HTTPS 域名，可带端口")
}

func (s *Server) meshSettingsView() (string, string) {
	if s.managedMesh == nil {
		if s.mesh != nil {
			return s.mesh.origin, "external"
		}
		return "", "unsupported"
	}
	mesh := s.managedMesh
	mesh.mu.Lock()
	defer mesh.mu.Unlock()
	if mesh.desired.Origin == "" {
		return "", "disabled"
	}
	if mesh.current() == nil {
		return mesh.desired.Origin, "unavailable"
	}
	return mesh.desired.Origin, "running"
}

func (s *Server) updateMeshSettings(w http.ResponseWriter, r *http.Request, _ User) {
	if s.managedMesh == nil {
		fail(w, http.StatusConflict, "此面板未启用托管组网服务")
		return
	}
	var input struct {
		Origin *string `json:"origin"`
	}
	if !decode(w, r, &input) {
		return
	}
	if input.Origin == nil {
		fail(w, http.StatusBadRequest, "请提供组网控制域名")
		return
	}
	origin, err := parseMeshOrigin(*input.Origin)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.managedMesh.save(r.Context(), origin); err != nil {
		slog.Error("save mesh domain", "error", err)
		fail(w, http.StatusServiceUnavailable, "组网服务未能应用设置，请检查面板日志后重试")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *managedMesh) current() *meshControl {
	if process := m.running.Load(); process != nil {
		select {
		case <-process.done:
		default:
			return process.control
		}
	}
	return nil
}

func (m *managedMesh) supervise(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		m.mu.Lock()
		if ctx.Err() == nil && !m.closed && m.desired.Origin != "" && m.current() == nil {
			m.stopLocked()
			if err := m.activateLocked(ctx, m.desired); err != nil && ctx.Err() == nil {
				slog.Warn("start managed mesh", "error", err)
			}
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (m *managedMesh) save(ctx context.Context, origin string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("managed mesh is shutting down")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous := m.desired
	next := previous
	next.Origin = origin
	if next.Domain == "" {
		next.Domain = wire.MeshDomain(origin)
	}
	if next == previous && (origin == "" || m.current() != nil) {
		return nil
	}
	m.stopLocked()
	process, err := m.startLocked(ctx, next)
	if err != nil {
		m.restoreLocked(previous)
		return err
	}
	encoded, _ := json.Marshal(next)
	if _, err := m.server.db.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES('meshControl',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", string(encoded)); err != nil {
		if process != nil {
			process.stop()
		}
		m.restoreLocked(previous)
		return err
	}
	m.desired = next
	m.running.Store(process)
	return nil
}

func (m *managedMesh) restoreLocked(previous meshSettings) {
	if err := m.activateLocked(context.Background(), previous); err != nil {
		slog.Error("restore managed mesh", "error", err)
	}
}

func (m *managedMesh) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.stopLocked()
}

func (m *managedMesh) stopLocked() {
	if p := m.running.Swap(nil); p != nil {
		p.stop()
	}
}

func (p *meshProcess) stop() {
	_ = p.command.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-p.done:
	case <-timer.C:
		_ = p.command.Process.Kill()
		<-p.done
	}
}

func (m *managedMesh) activateLocked(ctx context.Context, settings meshSettings) error {
	process, err := m.startLocked(ctx, settings)
	if err == nil {
		m.running.Store(process)
	}
	return err
}

func (m *managedMesh) startLocked(ctx context.Context, settings meshSettings) (*meshProcess, error) {
	if settings.Origin == "" {
		return nil, nil
	}
	if conn, err := net.DialTimeout("unix", filepath.Join(m.dir, "headscale.sock"), 250*time.Millisecond); err == nil {
		conn.Close()
		return nil, errors.New("the previous Headscale service is still running")
	}
	control, err := openMesh(settings.Origin, managedMeshBackend)
	if err != nil {
		return nil, err
	}
	if settings.Domain == "" {
		settings.Domain = control.domain
	}
	control.domain = settings.Domain
	config, err := m.writeConfig(settings)
	if err != nil {
		return nil, err
	}
	control.issue = func(ctx context.Context) (string, error) { return issueMeshKeyWithConfig(ctx, config) }
	command := exec.Command("/usr/local/bin/headscale", "--config", config, "serve")
	command.Stdout, command.Stderr = os.Stderr, os.Stderr
	if err := command.Start(); err != nil {
		return nil, err
	}
	process := &meshProcess{control: control, command: command, done: make(chan struct{})}
	go func() {
		if err := command.Wait(); err != nil {
			slog.Warn("managed mesh exited", "error", err)
		}
		close(process.done)
	}()
	if err := waitForMesh(ctx, process); err != nil {
		process.stop()
		return nil, err
	}
	return process, nil
}

func waitForMesh(ctx context.Context, process *meshProcess) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Timeout: 500 * time.Millisecond, Transport: transport}
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, managedMeshBackend+"/health", nil)
		response, err := client.Do(request)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-process.done:
			return errors.New("Headscale stopped before becoming healthy")
		case <-ctx.Done():
			return fmt.Errorf("Headscale did not become healthy: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

func (m *managedMesh) writeConfig(settings meshSettings) (string, error) {
	dir, err := filepath.Abs(m.dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	policy := filepath.Join(dir, "managed-policy.json")
	if err := os.WriteFile(policy, []byte(`{
  "tagOwners": {"tag:hopx": []},
  "acls": [{"action": "accept", "proto": "tcp", "src": ["tag:hopx"], "dst": ["tag:hopx:38473-38504"]}]
}
`), 0600); err != nil {
		return "", err
	}
	config := filepath.Join(dir, "managed.yaml")
	content := fmt.Sprintf(`server_url: %q
listen_addr: 127.0.0.1:38472
metrics_listen_addr: ""
unix_socket: %q
unix_socket_permission: "0600"
noise:
  private_key_path: %q
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
database:
  type: sqlite
  sqlite:
    path: %q
    write_ahead_log: true
dns:
  magic_dns: true
  base_domain: %q
  override_local_dns: false
policy:
  mode: file
  path: %q
derp:
  server:
    enabled: false
  urls:
    - https://controlplane.tailscale.com/derpmap/default
  auto_update_enabled: true
  update_frequency: 24h
`, settings.Origin, filepath.Join(dir, "managed.sock"), filepath.Join(dir, "noise.key"),
		filepath.Join(dir, "db.sqlite"), settings.Domain, policy)
	return config, os.WriteFile(config, []byte(content), 0600)
}
