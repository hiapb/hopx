package panel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hopx/internal/wire"
)

func (s *Server) probeNode(w http.ResponseWriter, r *http.Request, u User) (wire.Device, bool) {
	id := pathID(r)
	if id <= 0 {
		fail(w, 404, "节点不可见或不存在")
		return wire.Device{}, false
	}
	devices, e := s.filteredDevices(u, 0, id)
	if e != nil {
		dbFailure(w, e)
		return wire.Device{}, false
	}
	if len(devices) == 1 && devices[0].ID == id {
		return devices[0], true
	}
	fail(w, 404, "节点不可见或不存在")
	return wire.Device{}, false
}

func (s *Server) probeHistory(w http.ResponseWriter, r *http.Request, u User) {
	d, ok := s.probeNode(w, r, u)
	if !ok {
		return
	}
	rows, e := s.db.Query("SELECT bucket,cpu,ram,disk,inbound,outbound FROM probe_samples WHERE node=? AND bucket>=unixepoch()-3600 ORDER BY bucket", d.ID)
	if e != nil {
		dbFailure(w, e)
		return
	}
	defer rows.Close()
	type sample struct {
		Timestamp int64   `json:"timestamp"`
		CPU       float64 `json:"cpu"`
		RAM       float64 `json:"ram"`
		Disk      float64 `json:"disk"`
		In        float64 `json:"in"`
		Out       float64 `json:"out"`
	}
	list := []sample{}
	for rows.Next() {
		var a sample
		if e = rows.Scan(&a.Timestamp, &a.CPU, &a.RAM, &a.Disk, &a.In, &a.Out); e != nil {
			dbFailure(w, e)
			return
		}
		list = append(list, a)
	}
	if e = rows.Err(); e != nil {
		dbFailure(w, e)
		return
	}
	respond(w, 200, list)
}

func (s *Server) probeDiagnose(w http.ResponseWriter, r *http.Request, u User) {
	d, ok := s.probeNode(w, r, u)
	if !ok {
		return
	}
	var ago int64
	if !d.LastSeen.IsZero() {
		ago = max(0, int64(time.Since(d.LastSeen).Seconds()))
	}
	status := "在线"
	detail := "心跳正常"
	if !d.Online {
		status = "离线"
		detail = "未收到近期心跳"
	}
	if d.ApplyError != "" {
		detail = "配置应用失败：" + d.ApplyError
	}
	if d.UpdateError != "" {
		detail = "升级失败：" + d.UpdateError
	}
	respond(w, 200, map[string]any{"status": status, "detail": detail, "age": ago, "listeners": d.Metrics.Listeners, "connections": d.Metrics.Connections})
}

type probeCheck struct {
	task       wire.DiagnosticTask
	expires    time.Time
	manual     *manualProbe
	background bool
	ready      bool
	offered    bool
}

type manualProbe struct {
	scope     string
	started   time.Time
	done      chan struct{}
	delivered chan struct{}
	result    *wire.DiagnosticResult
	fastUntil time.Time
	sent      bool
	waiters   int
}

// Callers hold s.mu when updating delivery state.
func (p *manualProbe) markDelivered() {
	if !p.sent {
		p.sent = true
		close(p.delivered)
	}
}

func (p *manualProbe) heartbeatCanDeliver(now time.Time) bool {
	return p.result == nil && (p.fastUntil.IsZero() || !p.sent && !p.fastUntil.After(now))
}

func (s *Server) pollDiagnostic(id int64, result *wire.DiagnosticResult) *wire.DiagnosticTask {
	s.mu.Lock()
	defer s.mu.Unlock()
	check, ok := s.diagnostics[id]
	if !ok {
		return nil
	}
	now := time.Now()
	if !check.expires.After(now) {
		delete(s.diagnostics, id)
		return nil
	}
	if check.background {
		if !check.ready {
			return nil
		}
		if result != nil && result.ID == check.task.ID {
			delete(s.diagnostics, id)
			return nil
		}
		return &check.task
	}
	manual := check.manual
	if manual == nil {
		return nil
	}
	if manual.result == nil && result != nil && result.ID == check.task.ID {
		manual.markDelivered()
		manual.result = result
		close(manual.done)
	}
	if manual.heartbeatCanDeliver(now) {
		return &check.task
	}
	return nil
}

func connectivityRuleStatus(node wire.Device, group wire.DeviceGroup, rule wire.Rule, admin bool) (int, string) {
	switch {
	case len(rule.Targets) == 0 || !targetOK(rule.Targets[0]):
		return http.StatusBadRequest, "目标地址无效"
	case rule.RouteRepair != nil:
		return http.StatusConflict, ruleRouteRepairMessage
	case group.RuleNetwork(rule) == "udp" || rule.TLSShared:
		return http.StatusBadRequest, "请选择可以连接 TCP 目标的规则"
	case !node.AcceptRuleProbe && (!admin || len(rule.Path) > 0 || len(rule.BackupPath) > 0 || rule.TLSSharedPort != 0):
		return http.StatusConflict, "该节点版本尚不支持链路诊断"
	default:
		return http.StatusOK, ""
	}
}

func (s *Server) probeRuleOptions(w http.ResponseWriter, r *http.Request, u User) {
	node, ok := s.probeNode(w, r, u)
	if !ok {
		return
	}
	if !node.Online {
		fail(w, 409, "节点当前离线")
		return
	}
	group, err := scanGroup(s.db.QueryRowContext(r.Context(), groupSelect+" WHERE id=?", node.GroupID))
	if err != nil {
		dbFailure(w, err)
		return
	}
	query := `SELECT r.id,r.port,r.json FROM rules r JOIN users u ON u.id=r.owner
		WHERE r.entry=? AND json_extract(r.json,'$.enabled')=1 AND ` + ruleServiceActiveSQL + ` AND ` + ruleRouteReadySQL
	args := []any{node.GroupID}
	if search := strings.TrimSpace(r.URL.Query().Get("q")); search != "" {
		query += ` AND (instr(lower(json_extract(r.json,'$.name')),lower(?))>0 OR r.port=?)`
		args = append(args, search, search)
	}
	rows, err := s.db.QueryContext(r.Context(), query+" ORDER BY r.port", args...)
	if err != nil {
		dbFailure(w, err)
		return
	}
	defer rows.Close()
	type option struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
		Port int    `json:"port"`
	}
	const limit = 30
	options := make([]option, 0, limit)
	for len(options) < limit && rows.Next() {
		var item option
		var raw []byte
		var rule wire.Rule
		if err := rows.Scan(&item.ID, &item.Port, &raw); err != nil {
			dbFailure(w, err)
			return
		}
		if json.Unmarshal(raw, &rule) != nil {
			continue
		}
		if status, _ := connectivityRuleStatus(node, group, rule, u.Admin); status == http.StatusOK {
			item.Name = rule.Name
			options = append(options, item)
		}
	}
	if err := rows.Err(); err != nil {
		dbFailure(w, err)
		return
	}
	respond(w, 200, options)
}

func (s *Server) probeConnectivity(w http.ResponseWriter, r *http.Request, u User) {
	node, ok := s.probeNode(w, r, u)
	if !ok {
		return
	}
	if !node.Online {
		fail(w, 409, "节点当前离线")
		return
	}
	var input struct{ RuleID int64 }
	if !decode(w, r, &input) {
		return
	}
	var config, serviceBlock string
	err := s.db.QueryRowContext(r.Context(), `SELECT r.json,`+ruleServiceBlockSQL+`
		FROM rules r JOIN users u ON u.id=r.owner WHERE r.id=? AND r.entry=? AND (r.owner=? OR ?)
		AND json_extract(r.json,'$.enabled')=1`, input.RuleID, node.GroupID, u.ID, u.Admin).Scan(&config, &serviceBlock)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "该入口没有这条已启用规则")
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	if serviceBlock != "" {
		fail(w, 403, serviceBlock)
		return
	}
	var rule wire.Rule
	if json.Unmarshal([]byte(config), &rule) != nil {
		fail(w, 400, "目标地址无效")
		return
	}
	group, err := scanGroup(s.db.QueryRowContext(r.Context(), groupSelect+" WHERE id=?", node.GroupID))
	if err != nil {
		dbFailure(w, err)
		return
	}
	if status, reason := connectivityRuleStatus(node, group, rule, u.Admin); status != http.StatusOK {
		fail(w, status, reason)
		return
	}
	task := wire.DiagnosticTask{ID: token(), Address: rule.Targets[0]}
	if node.AcceptRuleProbe {
		task.RuleID, task.Address = input.RuleID, ""
	}
	s.runDiagnostic(w, r, node.ID, task, false)
}

const ruleDiagnosticPageSize = 3

type entryDiagnostic struct {
	Number        int                   `json:"number"`
	HistorySource string                `json:"historySource,omitempty"`
	ID            int64                 `json:"id,omitempty"`
	Name          string                `json:"name"`
	Region        string                `json:"region,omitempty"`
	CountryCode   string                `json:"countryCode,omitempty"`
	Online        bool                  `json:"online"`
	Status        string                `json:"status"`
	ApplyError    string                `json:"applyError,omitempty"`
	Primary       *wire.RouteDiagnostic `json:"primary,omitempty"`
	Backup        *wire.RouteDiagnostic `json:"backup,omitempty"`
	RecentRoutes  []wire.RecentRoute    `json:"recentRoutes,omitempty"`
	Links         []wire.LinkProbe      `json:"links,omitempty"`
	Exits         []diagnosticExit      `json:"exits,omitempty"`
}

type diagnosticExit struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Backup bool   `json:"backup,omitempty"`
}

func probeRouteNames(rule wire.Forward, names map[string]string) map[string]string {
	if len(names) == 0 {
		return nil
	}
	result := make(map[string]string)
	for _, routes := range [][][]wire.Hop{rule.Routes, rule.Backup} {
		for _, hops := range routes {
			if len(hops) == 0 {
				continue
			}
			hop := hops[len(hops)-1]
			identity := hop.Cert
			if hop.ReverseID != "" {
				identity = hop.ReverseID
			}
			if name := names[identity]; name != "" {
				result[wire.ProbeExitKey(hop)] = name
			}
		}
	}
	return result
}

func (s *Server) diagnosticExits(rule wire.Forward) []diagnosticExit {
	var exits []diagnosticExit
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i, lane := range [][][]wire.Hop{rule.Routes, rule.Backup} {
		for _, hops := range lane {
			if len(hops) != 1 {
				continue
			}
			id := rule.Overlay[hops[0].Addr].Device
			if id > 0 {
				exits = append(exits, diagnosticExit{ID: id, Name: s.devices[id].Name, Backup: i == 1})
			}
		}
	}
	return exits
}

func (s *Server) diagnoseRule(w http.ResponseWriter, r *http.Request, u User) {
	id := pathID(r)
	var rule wire.Rule
	var raw, serviceBlock string
	var entryID, ownerID, interval int64
	err := s.db.QueryRowContext(r.Context(), `SELECT r.entry,r.owner,r.json,`+ruleServiceBlockSQL+`,`+ruleProbeIntervalSQL+`
		FROM rules r JOIN users u ON u.id=r.owner WHERE r.id=? AND (r.owner=? OR ?)`,
		id, u.ID, u.Admin).Scan(&entryID, &ownerID, &raw, &serviceBlock, &interval)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "规则不存在")
		return
	}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &rule)
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	if serviceBlock != "" {
		fail(w, 403, serviceBlock)
		return
	}
	if rule.RouteRepair != nil {
		fail(w, 409, ruleRouteRepairMessage)
		return
	}
	group, err := scanGroup(s.db.QueryRowContext(r.Context(), groupSelect+" WHERE id=?", entryID))
	if err != nil {
		dbFailure(w, err)
		return
	}
	if !canUse(u, group) {
		fail(w, 403, "当前账号无权使用此入口")
		return
	}
	if group.Kind == "overlay" && rule.Enabled {
		if err := s.db.QueryRowContext(r.Context(), "SELECT enabled FROM overlay_lines WHERE group_id=?", entryID).Scan(&rule.Enabled); err != nil {
			dbFailure(w, err)
			return
		}
	}
	devices, err := s.deviceGroupSnapshotForRule(false, entryID, id)
	if err != nil {
		dbFailure(w, err)
		return
	}
	// Read the most recent configuration sent by a heartbeat. Diagnostics must not
	// force the panel to recompile a large entry group on demand.
	s.configMu.RLock()
	config := s.configs[entryID]
	s.configMu.RUnlock()
	rule.ID, rule.Owner = id, ownerID
	row := ruleRow{Rule: rule, EffectiveNetwork: effectiveRuleNetwork(group, rule)}
	target, exists := ruleInConfig(config.value, id)
	compiled := exists && rule.Enabled && row.matchesForward(target)
	if compiled {
		rule.BackupPath = target.BackupPath
	}
	query := r.URL.Query()
	overview := query.Get("all") == "1"
	page, _ := strconv.Atoi(query.Get("page"))
	page = min(max(page, 1), max(1, (len(devices)+ruleDiagnosticPageSize-1)/ruleDiagnosticPageSize))
	start := (page - 1) * ruleDiagnosticPageSize
	end := min(start+ruleDiagnosticPageSize, len(devices))
	var results []entryDiagnostic
	var overviewJobs []probeOverviewJob
	var revisions []string
	if overview {
		start, end = 0, len(devices)
		overviewJobs = make([]probeOverviewJob, 0, end)
	} else {
		results = make([]entryDiagnostic, end-start)
		revisions = make([]string, end-start)
	}
	managedLine := group.Kind == "overlay"
	// Older administrator clients can still submit a specific exit to the API.
	showTopology := !managedLine || u.Admin && query.Has("exit")
	showName := (u.Admin || !managedLine) && group.Routing.StatusVisibility != "none" && (u.Admin || group.Owner == u.ID ||
		(!group.HideStatus && group.Routing.StatusVisibility != "admin" && s.setting("showNodeStatus", "true") != "false"))
	detailed, statusOnly := query.Get("detail") == "1", query.Get("status") == "1"
	network := group.RuleNetwork(rule)
	if group.Kind == "overlay" && rule.Protocol == "inherit" {
		network, err = s.overlayNetworkForDevices(rule, devices)
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	udpProbe := rule.UDPProbe && network != "tcp" && (group.Kind == "overlay" || !group.Ingress.BlocksUDP())
	noProbe := network == "udp" && !udpProbe
	var exitNames map[string]string
	var routeNames []map[string]string
	if !managedLine && u.Admin && showName && (overview || !statusOnly) {
		exitNames = make(map[string]string)
		s.mu.RLock()
		for _, device := range s.devices {
			if device.RelayCert != "" {
				exitNames[device.RelayCert] = device.Name
			}
			if device.ReverseID != "" {
				exitNames[device.ReverseID] = device.Name
			}
		}
		s.mu.RUnlock()
		if !overview {
			routeNames = make([]map[string]string, len(results))
		}
	}
	selected, _ := strconv.Atoi(query.Get("node"))
	source := query.Get("source")
	if source != "" && (selected <= start || selected > end || devices[selected-1].ProbeHistorySource != source) {
		fail(w, 409, "入口已变更，请刷新后重试")
		return
	}
	stream := query.Get("stream") == "1"
	if overview && (statusOnly || query.Has("node") || query.Has("source") || query.Has("exit")) {
		fail(w, 400, "延迟探测无需指定入口或出口")
		return
	}
	if stream && (!detailed || statusOnly || source == "") {
		fail(w, 400, "请选择要探测的入口")
		return
	}
	writeStream := diagnosticEventWriter(w, r)
	var selectedExit int64
	if query.Has("exit") {
		if !u.Admin {
			fail(w, 403, "当前账号无权选择出口")
			return
		}
		selectedExit, err = strconv.ParseInt(query.Get("exit"), 10, 64)
		if err != nil || selectedExit <= 0 || selected <= start || selected > end || group.Kind != "overlay" || !detailed || statusOnly {
			fail(w, 400, "请选择该入口可用的出口")
			return
		}
	}
	for i, device := range devices[start:end] {
		deviceConfig := config
		if group.Kind == "overlay" || device.Overlay != nil {
			s.configMu.RLock()
			deviceConfig = s.deviceConfigCache(device)
			s.configMu.RUnlock()
		}
		forward, deviceCompiled := ruleInConfig(deviceConfig.value, id)
		acknowledged := compiled && deviceCompiled && row.matchesForward(forward) && deviceConfig.nodeAcknowledged(&device, forward)
		if !deviceCompiled {
			forward = &wire.Forward{}
		}
		number := start + i + 1
		entry := entryDiagnostic{Number: number, Name: fmt.Sprintf("入口 %d", number), Online: device.Online && !device.Revoked,
			HistorySource: device.ProbeHistorySource}
		if showName {
			entry.Name, entry.ID, entry.Region = device.Name, device.ID, device.Region
			entry.CountryCode = s.nodeCountry(device.Registration)
		}
		entry.Status = entryStatus(device, rule.Enabled, config.omitted[id], acknowledged)
		if overview {
			overviewJobs = append(overviewJobs, newProbeOverviewJob(entry, device, *forward, device.Revision, rule.TLSShared, !managedLine && u.Admin && showName, udpProbe, exitNames))
			continue
		}
		out := &results[i]
		*out = entry
		if number == selected && selectedExit != 0 && device.AcceptOverlayProbe && out.Status == "running" {
			out.Exits = s.diagnosticExits(*forward)
		}
		if number == selected && selectedExit != 0 && !slices.ContainsFunc(out.Exits, func(exit diagnosticExit) bool { return exit.ID == selectedExit }) {
			fail(w, 400, "所选出口当前不可用，请刷新后重试")
			return
		}
		if out.Status == "failed" && u.Admin && showTopology {
			out.ApplyError = device.ApplyError
		}
		if routeNames != nil && (!query.Has("node") || number == selected) {
			routeNames[i] = probeRouteNames(*forward, exitNames)
		}
		revisions[i] = device.Revision
	}
	if !statusOnly && !s.allowManualRuleProbe(w, u.ID) {
		return
	}
	if overview {
		var lineName string
		if managedLine {
			lineName = group.Name
		}
		s.serveProbeOverview(w, r, id, rule.Targets, lineName, overviewJobs, writeStream)
		return
	}
	var checks sync.WaitGroup
	if !statusOnly && !noProbe {
		for i, device := range devices[start:end] {
			out := &results[i]
			if out.Status != "running" || query.Has("node") && selected != out.Number {
				continue
			}
			if stream {
				s.diagnoseEntry(r.Context(), device, true, id, entryID, interval, revisions[i], selectedExit, out, func(stage string) {
					writeStream(map[string]string{"stage": stage})
				})
			} else {
				checks.Go(func() {
					s.diagnoseEntry(r.Context(), device, detailed, id, entryID, interval, revisions[i], selectedExit, out, nil)
				})
			}
		}
	}
	checks.Wait()
	for i := range results {
		out := &results[i]
		out.Links = slices.DeleteFunc(slices.Clone(out.Links), func(link wire.LinkProbe) bool {
			return link.Network == "udp" && !udpProbe
		})
		for j := range out.Links {
			link := &out.Links[j]
			link.Traces = slices.Clone(link.Traces)
			for k, trace := range link.Traces {
				trace.Total = diagnosticLatency(trace)
				trace.ExitName = ""
				if routeNames != nil {
					trace.ExitName = routeNames[i][trace.ExitKey]
				}
				trace.ExitKey = ""
				if !showTopology {
					trace = customerLineTrace(trace)
				}
				link.Traces[k] = trace
			}
		}
		if !showTopology {
			out.Primary = customerLineRoute(out.Primary)
			out.Backup = customerLineRoute(out.Backup)
		}
	}
	output := map[string]any{
		"entry": group.Name, "nodes": results, "total": len(devices), "page": page, "pageSize": ruleDiagnosticPageSize,
		"enabled": rule.Enabled, "compiled": compiled, "primaryPath": rule.Path, "backupPath": rule.BackupPath, "managedLine": managedLine,
		"tcp": network != "udp" && !rule.TLSShared,
	}
	if stream {
		writeStream(map[string]any{"result": output})
	} else {
		respond(w, 200, output)
	}
}

func diagnosticLatency(trace wire.RouteTrace) *wire.ProbeStep {
	if trace.Hops == 0 {
		return nil
	}
	status, millis, micros := trace.Measurement()
	step := &wire.ProbeStep{Status: "unknown"}
	switch status {
	case "ok":
		step.Status, step.LatencyMS, step.LatencyUS = "ok", millis, micros
	case "failed", "timeout", "restricted":
		step.Status, step.TimedOut = "failed", status == "timeout"
	case "unavailable":
		step.Status = "skipped"
	}
	return step
}

func diagnosticEventWriter(w http.ResponseWriter, r *http.Request) func(any) {
	var started bool
	return func(event any) {
		if r.Context().Err() != nil {
			return
		}
		if !started {
			header := w.Header()
			header.Set("Content-Type", "application/x-ndjson")
			header.Set("Cache-Control", "no-store")
			header.Set("X-Accel-Buffering", "no")
			started = true
		}
		if err := json.NewEncoder(w).Encode(event); err == nil {
			_ = http.NewResponseController(w).Flush()
		}
	}
}

func customerLineRoute(route *wire.RouteDiagnostic) *wire.RouteDiagnostic {
	if route == nil || route.Trace == nil {
		return route
	}
	result := *route
	trace := customerLineTrace(*route.Trace)
	result.Trace = &trace
	return &result
}

func customerLineTrace(trace wire.RouteTrace) wire.RouteTrace {
	trace.Exit = 0
	trace.ExitKey, trace.ExitName = "", ""
	trace.Steps = slices.Clone(trace.Steps)
	for i := range trace.Steps {
		step := &trace.Steps[i]
		step.GroupID, step.Transport, step.OverlayMode = 0, "", ""
		switch step.Phase {
		case "direct_policy":
			step.Phase = "route_unavailable"
		case "relay_connect":
			step.Phase = "exit_connect"
		}
	}
	return trace
}

func entryStatus(device wire.Device, enabled, omitted, acknowledged bool) string {
	switch {
	case device.Revoked:
		return "revoked"
	case !device.Online:
		return "offline"
	case !enabled:
		return "paused"
	case omitted:
		return "inactive"
	case !acknowledged && device.ApplyError != "":
		return "failed"
	case !acknowledged:
		return "syncing"
	case !device.AcceptRouteProbe:
		return "upgrade"
	default:
		return "running"
	}
}

func (s *Server) diagnoseEntry(ctx context.Context, device wire.Device, detailed bool, ruleID, entryID, interval int64, revision string, exit int64, out *entryDiagnostic, progress func(string)) {
	now := time.Now()
	task := wire.DiagnosticTask{ID: token(), RuleID: ruleID, Revision: revision}
	if detailed && device.AcceptLinkProbe {
		task.ProbeSamples, task.ProbeOffset = 1, now.Unix()
		task.ProbeExit = exit
	}
	result, started, status := s.waitManualProbe(ctx, device.ID, task, out.HistorySource, progress)
	switch status {
	case http.StatusOK:
		out.Status, out.Primary, out.Backup = result.RuleStatus, result.PrimaryRoute, result.BackupRoute
		out.RecentRoutes = result.RecentRoutes
		out.Links = boundedProbeLinks(result.Links, task.ProbeSamples)
		if task.ProbeSamples > 0 && exit == 0 && result.RuleStatus == "running" {
			if err := s.saveManualRuleProbe(ctx, probeKey(ruleID, interval, started), entryID, device.ID, out.HistorySource, out.Links); err != nil && ctx.Err() == nil {
				slog.Warn("save manual rule probe", "rule", ruleID, "error", err)
			}
		}
	case http.StatusTooManyRequests:
		out.Status = "busy"
	case http.StatusServiceUnavailable:
		out.Status = "delivery_timeout"
	default:
		out.Status = "timeout"
	}
}

func (s *Server) probePing(w http.ResponseWriter, r *http.Request, u User) {
	if s.setting("lookingGlass", "false") != "true" {
		fail(w, 403, "节点 Ping 测试已关闭")
		return
	}
	node, ok := s.probeNode(w, r, u)
	if !ok {
		return
	}
	if !node.Online || !node.AcceptPing {
		fail(w, 409, "请选择在线且支持 Ping 的节点")
		return
	}
	var input struct{ Host string }
	if !decode(w, r, &input) {
		return
	}
	host := strings.TrimSpace(input.Host)
	if len(host) < 1 || len(host) > 253 || strings.Contains(host, "%") {
		fail(w, 400, "请输入一个有效的域名或 IP")
		return
	}
	if _, err := netip.ParseAddr(host); err != nil {
		valid := true
		for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				valid = false
				break
			}
			for _, ch := range label {
				if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '-') {
					valid = false
					break
				}
			}
		}
		if !valid {
			fail(w, 400, "请输入一个有效的域名或 IP")
			return
		}
	}
	visibility := s.setting("diagnoseIPVisibility", "admin")
	task := wire.DiagnosticTask{ID: token(), PingHost: host, PublicOnly: !u.Admin}
	s.runDiagnostic(w, r, node.ID, task, visibility == "all" || (visibility == "admin" && u.Admin))
}

func (s *Server) runDiagnostic(w http.ResponseWriter, r *http.Request, nodeID int64, task wire.DiagnosticTask, showIP bool) {
	result, status := s.waitDiagnostic(r.Context(), nodeID, task)
	switch status {
	case http.StatusOK:
		if !showIP {
			result.Address = ""
		}
		if task.PublicOnly || task.PingHost == "" {
			result.PingInstance, result.PingPermissionState = "", ""
		}
		respond(w, 200, result)
	case http.StatusTooManyRequests:
		fail(w, status, "诊断任务繁忙，请稍后再试")
	case http.StatusGatewayTimeout:
		fail(w, status, "节点诊断超时")
	}
}

func (s *Server) waitDiagnostic(ctx context.Context, nodeID int64, task wire.DiagnosticTask) (wire.DiagnosticResult, int) {
	result, _, status := s.waitManualProbe(ctx, nodeID, task, "", nil)
	if status == http.StatusServiceUnavailable {
		status = http.StatusGatewayTimeout
	}
	return result, status
}

func (s *Server) waitManualProbe(ctx context.Context, nodeID int64, task wire.DiagnosticTask, scope string, progress func(string)) (wire.DiagnosticResult, time.Time, int) {
	probe, status := s.queueManualProbe(nodeID, task, scope)
	if probe == nil {
		return wire.DiagnosticResult{}, time.Time{}, status
	}
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		probe.waiters--
		if probe.waiters == 0 && s.diagnostics[nodeID].manual == probe {
			delete(s.diagnostics, nodeID)
		}
	}()
	timeout := time.NewTimer(time.Until(probe.started.Add(14 * time.Second)))
	defer timeout.Stop()
	delivered := probe.delivered
	if progress != nil {
		progress("waiting")
	}
	for {
		select {
		case <-ctx.Done():
			return wire.DiagnosticResult{}, probe.started, http.StatusRequestTimeout
		case <-timeout.C:
			select {
			case <-probe.done:
				return *probe.result, probe.started, http.StatusOK
			case <-probe.delivered:
				return wire.DiagnosticResult{}, probe.started, http.StatusGatewayTimeout
			default:
				return wire.DiagnosticResult{}, probe.started, http.StatusServiceUnavailable
			}
		case <-delivered:
			delivered = nil
			if progress != nil {
				progress("probing")
			}
		case <-probe.done:
			return *probe.result, probe.started, http.StatusOK
		}
	}
}

func (s *Server) queueManualProbe(nodeID int64, task wire.DiagnosticTask, scope string) (*manualProbe, int) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, exists := s.diagnostics[nodeID]
	if exists && existing.expires.After(now) {
		if !existing.background && (existing.manual == nil || existing.manual.result == nil) {
			probe := existing.manual
			if scope != "" && probe != nil && probe.scope == scope && probe.waiters < 16 &&
				existing.task.RuleID == task.RuleID && existing.task.Revision == task.Revision &&
				existing.task.ProbeSamples == task.ProbeSamples && existing.task.ProbeExit == task.ProbeExit &&
				existing.task.ProbeAll == task.ProbeAll && existing.task.ProbePaths == task.ProbePaths {
				probe.waiters++
				return probe, http.StatusOK
			}
			return nil, http.StatusTooManyRequests
		}
		delete(s.diagnostics, nodeID)
	}
	for id, diagnostic := range s.diagnostics {
		if !diagnostic.expires.After(now) {
			delete(s.diagnostics, id)
		}
	}
	if len(s.diagnostics) >= maxDiagnosticChecks || task.ProbeAll && len(s.diagnostics) >= maxOverviewChecks {
		return nil, http.StatusTooManyRequests
	}
	probe := &manualProbe{scope: scope, started: now, done: make(chan struct{}), delivered: make(chan struct{}), waiters: 1}
	s.diagnostics[nodeID] = probeCheck{task: task, expires: now.Add(probeLease), manual: probe}
	if wake := s.diagnosticPolls[nodeID]; scope != "" && wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	return probe, http.StatusOK
}
