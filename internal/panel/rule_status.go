package panel

import (
	"cmp"
	"encoding/json"
	"net"
	"slices"

	"hopx/internal/wire"
)

type entryRuntimeStatus struct {
	online, matched, failed int
	proxyReady              int
	reportedAt              int64
}

func (status *entryRuntimeStatus) add(node wire.Device, revision string) {
	if !node.LastSeen.IsZero() {
		status.reportedAt = max(status.reportedAt, node.LastSeen.Unix())
	}
	if !node.Online {
		return
	}
	status.online++
	if node.AcceptHAProxy {
		status.proxyReady++
	}
	if node.ApplyError != "" {
		status.failed++
	}
	if revision != "" && node.Revision == revision {
		status.matched++
	}
}

func (status entryRuntimeStatus) syncFailed() bool {
	return status.failed > 0 && status.matched == 0
}

func (s *Server) failedRuleEntries() ([]int64, error) {
	devices, err := s.deviceSnapshot(false)
	if err != nil {
		return nil, err
	}
	statuses := make(map[int64]entryRuntimeStatus)
	memberships, err := s.overlayIngressMembership()
	if err != nil {
		return nil, err
	}
	s.configMu.RLock()
	for _, node := range devices {
		revision := s.publishedDeviceConfig(node).Revision
		status := statuses[node.GroupID]
		status.add(node, revision)
		statuses[node.GroupID] = status
		if node.Overlay != nil && node.Overlay.Address != "" {
			for _, line := range memberships[node.ID] {
				status := statuses[line]
				status.add(node, revision)
				statuses[line] = status
			}
		}
	}
	s.configMu.RUnlock()
	ids := []int64{}
	for id, status := range statuses {
		if status.syncFailed() {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (s *Server) ruleRuntimeStatus(rows []ruleRow) error {
	if len(rows) == 0 {
		return nil
	}
	type groupStatus struct {
		current    wire.Config
		linePaused bool
		routes     map[int64]int
		ruleIDs    []int64
		entryRuntimeStatus
	}
	groupStatuses := make(map[int64]*groupStatus)
	s.configMu.RLock()
	for _, row := range rows {
		if row.Enabled && row.RouteRepair == nil && row.ServiceBlock == "" {
			status := groupStatuses[row.Entry]
			if status == nil {
				status = &groupStatus{current: s.configs[row.Entry].value}
				groupStatuses[row.Entry] = status
			}
			status.ruleIDs = append(status.ruleIDs, row.ID)
		}
	}
	s.configMu.RUnlock()
	if len(groupStatuses) != 0 {
		ids := make([]int64, 0, len(groupStatuses))
		for id := range groupStatuses {
			ids = append(ids, id)
		}
		selected, _ := json.Marshal(ids)
		lines, err := s.db.Query("SELECT group_id, enabled FROM overlay_lines WHERE group_id IN (SELECT value FROM json_each(?))", string(selected))
		if err != nil {
			return err
		}
		for lines.Next() {
			var id int64
			var enabled bool
			if err = lines.Scan(&id, &enabled); err != nil {
				lines.Close()
				return err
			}
			status := groupStatuses[id]
			status.linePaused = !enabled
			status.routes = make(map[int64]int)
		}
		err = lines.Err()
		lines.Close()
		if err != nil {
			return err
		}
		devices, err := s.deviceSnapshot(false)
		if err != nil {
			return err
		}
		memberships, err := s.overlayIngressMembership()
		if err != nil {
			return err
		}
		s.configMu.RLock()
		for _, node := range devices {
			config := s.publishedDeviceConfig(node)
			if status := groupStatuses[node.GroupID]; status != nil {
				status.add(node, config.Revision)
			}
			for _, line := range memberships[node.ID] {
				if status := groupStatuses[line]; status != nil && node.Overlay != nil && node.Overlay.Address != "" {
					status.add(node, config.Revision)
					if node.Online && node.Revision == config.Revision && config.Revision != "" {
						for _, id := range status.ruleIDs {
							if rule, exists := ruleInConfig(config, id); exists && overlayRouteReady(node, rule) {
								status.routes[id]++
							}
						}
					}
				}
			}
		}
		s.configMu.RUnlock()
	}
	for i := range rows {
		row := &rows[i]
		if row.RouteRepair != nil {
			row.Runtime = "route_repair"
			continue
		}
		row.Runtime = "paused"
		if !row.Enabled {
			continue
		}
		if row.ServiceBlock != "" {
			row.Runtime = "subscription_blocked"
			continue
		}
		status := groupStatuses[row.Entry]
		row.ReportedAt = status.reportedAt
		index, compiled := slices.BinarySearchFunc(status.current.Rules, row.ID, func(rule wire.Forward, id int64) int {
			return cmp.Compare(rule.ID, id)
		})
		var forward wire.Forward
		if compiled {
			forward = status.current.Rules[index]
		}
		switch {
		case status.linePaused:
			row.Runtime = "paused"
		case status.online == 0:
			row.Runtime = "offline"
		case row.UsesHAProxy() && status.proxyReady == 0:
			row.Runtime = "proxy_unavailable"
		case status.syncFailed():
			row.Runtime = "failed"
		case status.matched == 0:
			row.Runtime = "syncing"
		case !compiled:
			row.Runtime = "inactive"
		case status.routes != nil && status.routes[row.ID] == 0:
			row.Runtime = "waiting_exit"
		case len(forward.Path) != 0 && len(forward.Routes)+len(forward.Backup) == 0:
			row.Runtime = "waiting_exit"
		case status.matched < status.online || status.failed > 0 || (status.routes != nil && status.routes[row.ID] < status.online):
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
