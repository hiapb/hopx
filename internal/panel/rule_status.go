package panel

import (
	"encoding/json"
	"net"
	"time"

	"hopx/internal/wire"
)

type runtimeNode struct {
	device *wire.Device
	config cachedConfig
}

type entryRuntimeStatus struct {
	online, matched, failed int
	proxyReady, routes      int
	reportedAt              int64
}

// Read only membership and liveness, never the full device registration.
// An empty selection is used by the failed-rules filter across all entries.
func (s *Server) runtimeNodes(selected string, withLines bool) (map[int64][]runtimeNode, error) {
	wanted := "SELECT id FROM groups"
	var args []any
	if selected != "" {
		wanted = "SELECT value FROM json_each(?)"
		args = append(args, selected)
	}
	query := "WITH wanted AS (" + wanted + `) SELECT d.group_id,d.id,d.group_id,d.last_seen,g.offline_seconds,d.token LIKE 'revoked:%'
		FROM devices d JOIN groups g ON g.id=d.group_id WHERE d.group_id IN (SELECT * FROM wanted)`
	if withLines {
		query += ` UNION ALL SELECT m.line,d.id,d.group_id,d.last_seen,g.offline_seconds,d.token LIKE 'revoked:%'
			FROM overlay_effective_members m JOIN overlay_lines l ON l.group_id=m.line
			JOIN devices d ON d.id=m.device JOIN groups g ON g.id=d.group_id
			WHERE m.role='entry' AND l.enabled AND m.line IN (SELECT * FROM wanted)`
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type membership struct {
		entry, id, group, last, timeout int64
		revoked                         bool
	}
	var members []membership
	for rows.Next() {
		var m membership
		if err := rows.Scan(&m.entry, &m.id, &m.group, &m.last, &m.timeout, &m.revoked); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now()
	entries := make(map[int64][]runtimeNode)
	s.mu.RLock()
	for _, m := range members {
		node := s.devices[m.id]
		if m.entry != m.group && (node.Overlay == nil || node.Overlay.Address == "") {
			continue
		}
		node.ID, node.GroupID = m.id, m.group
		node.Online = !m.revoked && !node.LastSeen.IsZero() && now.Sub(node.LastSeen) < time.Duration(m.timeout)*time.Second
		if node.LastSeen.IsZero() && m.last > 0 {
			node.LastSeen = time.Unix(m.last, 0)
		}
		entries[m.entry] = append(entries[m.entry], runtimeNode{device: &node})
	}
	s.mu.RUnlock()
	// Config slices are immutable after publication. Compare outside configMu.
	s.configMu.RLock()
	for _, nodes := range entries {
		for i := range nodes {
			nodes[i].config = s.deviceConfigCache(*nodes[i].device)
		}
	}
	s.configMu.RUnlock()
	return entries, nil
}

func runtimeForRule(nodes []runtimeNode, id int64, row *ruleRow) entryRuntimeStatus {
	var status entryRuntimeStatus
	for i := range nodes {
		member := &nodes[i]
		node := member.device
		if !node.LastSeen.IsZero() {
			status.reportedAt = max(status.reportedAt, node.LastSeen.Unix())
		}
		if !node.Online {
			continue
		}
		status.online++
		f, exists := ruleInConfig(member.config.value, id)
		if node.AcceptHAProxy && (!exists || !f.HAProxyLimited() || node.AcceptHAProxyLimits) {
			status.proxyReady++
		}
		if exists && member.config.nodeAcknowledged(node, f) &&
			(row == nil || row.matchesForward(f)) {
			status.matched++
			if f.OverlayLine && node.Overlay != nil && overlayRouteReady(*node, *f) {
				status.routes++
			}
		} else if node.ApplyError != "" {
			status.failed++
		}
	}
	return status
}

func (s *Server) failedRuleIDs() ([]int64, error) {
	entries, err := s.runtimeNodes("", true)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for entry, members := range entries {
		candidates := make(map[int64]bool)
		for _, member := range members {
			if !member.device.Online || member.device.ApplyError == "" {
				continue
			}
			for i := range member.config.value.Rules {
				rule := &member.config.value.Rules[i]
				if rule.Entry == entry && !member.config.nodeAcknowledged(member.device, rule) {
					candidates[rule.ID] = true
				}
			}
		}
		for id := range candidates {
			if status := runtimeForRule(members, id, nil); status.failed > 0 && status.matched == 0 {
				ids = append(ids, id)
			}
		}
	}
	return ids, nil
}

func (s *Server) ruleRuntimeStatus(rows []ruleRow) error {
	type groupStatus struct {
		overlay, paused bool
		cache           cachedConfig
	}
	groups := make(map[int64]groupStatus)
	var ids []int64
	for i := range rows {
		row := &rows[i]
		switch {
		case row.RouteRepair != nil:
			row.Runtime = "route_repair"
		case !row.Enabled:
			row.Runtime = "paused"
		case row.ServiceBlock != "":
			row.Runtime = "subscription_blocked"
		default:
			row.Runtime = ""
			if _, seen := groups[row.Entry]; !seen {
				groups[row.Entry] = groupStatus{}
				ids = append(ids, row.Entry)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	selected, _ := json.Marshal(ids)
	lines, err := s.db.Query("SELECT group_id, enabled FROM overlay_lines WHERE group_id IN (SELECT value FROM json_each(?))", string(selected))
	if err != nil {
		return err
	}
	withLines := false
	for lines.Next() {
		withLines = true
		var id int64
		var enabled bool
		if err = lines.Scan(&id, &enabled); err != nil {
			lines.Close()
			return err
		}
		groups[id] = groupStatus{overlay: true, paused: !enabled}
	}
	lines.Close()
	if err = lines.Err(); err != nil {
		return err
	}
	entries, err := s.runtimeNodes(string(selected), withLines)
	if err != nil {
		return err
	}
	s.configMu.RLock()
	for id, group := range groups {
		group.cache = s.configs[id]
		groups[id] = group
	}
	s.configMu.RUnlock()
	for i := range rows {
		row := &rows[i]
		if row.Runtime != "" {
			continue
		}
		group := groups[row.Entry]
		nodes := entries[row.Entry]
		status := runtimeForRule(nodes, row.ID, row)
		row.ReportedAt = status.reportedAt
		config := group.cache.value
		forward, compiled := ruleInConfig(config, row.ID)
		switch {
		case group.paused:
			row.Runtime = "paused"
		case status.online == 0:
			row.Runtime = "offline"
		case row.UsesHAProxy() && status.proxyReady == 0:
			row.Runtime = "proxy_unavailable"
		case status.failed > 0 && status.matched == 0:
			row.Runtime = "failed"
		case !compiled && group.cache.omitted[row.ID]:
			row.Runtime = "inactive"
		case status.matched == 0 || !compiled:
			row.Runtime = "syncing"
		case group.overlay && status.routes == 0:
			row.Runtime = "waiting_exit"
		case len(forward.Path) != 0 && len(forward.Routes)+len(forward.Backup) == 0:
			row.Runtime = "waiting_exit"
		case status.matched < status.online || (group.overlay && status.routes < status.online):
			row.Runtime = "partial"
		default:
			row.Runtime = "running"
		}
	}
	return nil
}

func overlayRouteReady(node wire.Device, rule wire.Forward) bool {
	if rule.TLSShared {
		return true
	}
	for address, route := range rule.Overlay {
		if !route.DirectOnly {
			return true
		}
		host, _, err := net.SplitHostPort(address)
		if err == nil && node.Overlay.Peers[host] == "direct" {
			return true
		}
	}
	return false
}
