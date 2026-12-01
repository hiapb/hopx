package panel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"hopx/internal/wire"
)

type meshKey struct {
	value string
	until time.Time
}

type meshControl struct {
	origin string
	domain string
	proxy  http.Handler
	issue  func(context.Context) (string, error)
	limit  *rate.Limiter

	mu   sync.Mutex
	keys map[int64]meshKey
	tidy time.Time
}

func openMesh(origin, backend string) (*meshControl, error) {
	if backend == "" {
		return nil, nil
	}
	if wire.MeshDomain(origin) == "" {
		return nil, errors.New("mesh control requires a public HTTPS origin")
	}
	target, err := url.Parse(backend)
	if err != nil || target.Scheme != "http" || target.Hostname() == "" || target.User != nil || target.Path != "" ||
		target.RawQuery != "" || target.Fragment != "" {
		return nil, errors.New("invalid internal mesh backend")
	}
	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 8},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Header.Del("Cookie")
			r.Out.Header.Del("Authorization")
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "mesh control temporarily unavailable", http.StatusBadGateway)
		},
	}
	return &meshControl{origin: strings.TrimSuffix(origin, "/"), domain: wire.MeshDomain(origin), proxy: proxy, issue: issueMeshKey, limit: rate.NewLimiter(4, 32), keys: make(map[int64]meshKey)}, nil
}

func (s *Server) currentMesh() *meshControl {
	if s.managedMesh != nil {
		return s.managedMesh.current()
	}
	return s.mesh
}

func (s *Server) meshControlURL(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	m := s.currentMesh()
	if m == nil {
		http.Error(w, "mesh control temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintln(w, m.origin)
}

func (s *Server) meshProxy(w http.ResponseWriter, r *http.Request) {
	m := s.currentMesh()
	if m == nil {
		http.Error(w, "mesh control temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	m.proxy.ServeHTTP(w, r)
}

func issueMeshKey(ctx context.Context) (string, error) {
	return issueMeshKeyWithConfig(ctx, "/data/mesh/config.yaml")
}

func issueMeshKeyWithConfig(ctx context.Context, config string) (string, error) {
	command := exec.CommandContext(ctx, "/usr/local/bin/headscale", "--config", config,
		"preauthkeys", "create", "--tags", "tag:hopx", "--ephemeral", "--expiration", "90s", "--output", "json")
	output, err := command.Output()
	if err != nil {
		return "", err
	}
	var result wire.MeshJoin
	if err := json.Unmarshal(output, &result); err != nil || !wire.ValidMeshKey(result.Key) {
		return "", errors.New("invalid Headscale preauthorization response")
	}
	return result.Key, nil
}

func (s *Server) meshJoin(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.Header.Get("X-Node-ID"), 10, 64)
	credential := bearer(r)
	if id < 1 || credential == "" {
		fail(w, http.StatusUnauthorized, "节点凭据无效")
		return
	}
	var active bool
	err := s.db.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM overlay_effective_members m
		JOIN overlay_lines l ON l.group_id=m.line WHERE m.device=d.id AND l.enabled)
		FROM devices d WHERE d.id=? AND d.token=?`, id, digest(credential)).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusUnauthorized, "节点凭据无效")
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	if !active {
		fail(w, http.StatusForbidden, "节点当前没有启用的组网线路")
		return
	}
	mesh := s.currentMesh()
	if mesh == nil {
		fail(w, http.StatusServiceUnavailable, "组网授权服务暂不可用")
		return
	}
	key, err := mesh.joinKey(r.Context(), id)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "组网授权服务暂不可用")
		return
	}
	respond(w, http.StatusOK, wire.MeshJoin{Key: key})
}

func (m *meshControl) joinKey(ctx context.Context, node int64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := time.Now()
	if key := m.keys[node]; now.Before(key.until) {
		return key.value, nil
	}
	if !now.Before(m.tidy) {
		for node, key := range m.keys {
			if !now.Before(key.until) {
				delete(m.keys, node)
			}
		}
		m.tidy = now.Add(time.Minute)
	}
	if !m.limit.Allow() {
		return "", errors.New("mesh enrollment rate exceeded")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	key, err := m.issue(ctx)
	if err != nil {
		return "", fmt.Errorf("create mesh key: %w", err)
	}
	m.keys[node] = meshKey{key, now.Add(40 * time.Second)}
	return key, nil
}

func BackupMesh(target string) error {
	db, err := sql.Open("sqlite", "file:/data/mesh/db.sqlite?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	if err := os.Mkdir(target, 0700); err != nil {
		return err
	}
	if _, err := db.Exec("VACUUM INTO ?", filepath.Join(target, "mesh.db")); err != nil {
		return err
	}
	key, err := os.ReadFile("/data/mesh/noise.key")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(target, "mesh.noise"), key, 0600)
}
