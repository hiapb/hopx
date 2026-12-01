package panel

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"hopx/internal/wire"
)

type overlayMember struct {
	Device int64  `json:"device"`
	Role   string `json:"role"`
	Weight int    `json:"weight"`
}

type overlayGroupMember struct {
	Group  int64  `json:"group"`
	Role   string `json:"role"`
	Weight int    `json:"weight"`
}

type overlayLine struct {
	ID          int64                `json:"id"`
	Name        string               `json:"name"`
	Ratio       int64                `json:"ratio"`
	Enabled     bool                 `json:"enabled"`
	Strategy    string               `json:"strategy"`
	DirectOnly  bool                 `json:"directOnly"`
	UserGroups  []int64              `json:"userGroups"`
	ConnectHost string               `json:"connectHost"`
	Members     []overlayMember      `json:"members"`
	Groups      []overlayGroupMember `json:"groups,omitempty"`
	Rules       int                  `json:"rules"`
}

func (s *Server) isOverlayLine(entry int64) bool {
	var found bool
	return s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM overlay_lines WHERE group_id=?)", entry).Scan(&found) == nil && found
}

func (s *Server) overlayRulePortChanged(rule wire.Rule) bool {
	if !s.isOverlayLine(rule.Entry) {
		return false
	}
	var entry int64
	var port, sharedPort int
	var protocol string
	var enabled bool
	err := s.db.QueryRow(`SELECT entry,port,coalesce(json_extract(json,'$.protocol'),''),coalesce(json_extract(json,'$.enabled'),0),
		coalesce(json_extract(json,'$.tlsSharedPort'),0) FROM rules WHERE id=?`, rule.ID).Scan(&entry, &port, &protocol, &enabled, &sharedPort)
	return err == nil && (!enabled || entry != rule.Entry || port != rule.Port || protocol != rule.Protocol || sharedPort != rule.TLSSharedPort)
}

func (s *Server) overlayCatalog(w http.ResponseWriter, r *http.Request, _ User) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT g.id,g.name,g.ratio,g.user_groups,g.connect_host,l.enabled,l.strategy,l.direct_only,
		(SELECT count(*) FROM rules WHERE entry=g.id),
		(SELECT json_group_array(json_object('device',device,'role',role,'weight',weight)) FROM overlay_effective_members WHERE line=g.id),
		(SELECT json_group_array(json_object('group',device_group,'role',role,'weight',weight)) FROM overlay_groups WHERE line=g.id)
		FROM overlay_lines l JOIN groups g ON g.id=l.group_id ORDER BY g.name,g.id`)
	if err != nil {
		dbFailure(w, err)
		return
	}
	defer rows.Close()
	lines := []overlayLine{}
	for rows.Next() {
		var line overlayLine
		var users, members, groups string
		if err := rows.Scan(&line.ID, &line.Name, &line.Ratio, &users, &line.ConnectHost, &line.Enabled, &line.Strategy, &line.DirectOnly, &line.Rules, &members, &groups); err != nil {
			dbFailure(w, err)
			return
		}
		if json.Unmarshal([]byte(users), &line.UserGroups) != nil || json.Unmarshal([]byte(members), &line.Members) != nil ||
			json.Unmarshal([]byte(groups), &line.Groups) != nil {
			dbFailure(w, errors.New("invalid overlay line configuration"))
			return
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		dbFailure(w, err)
		return
	}
	rows.Close()

	boundGroups := make(map[int64]bool)
	memberDevices := make(map[int64]bool)
	for _, line := range lines {
		for _, m := range line.Groups {
			boundGroups[m.Group] = true
		}
		for _, m := range line.Members {
			memberDevices[m.Device] = true
		}
	}
	devices, err := s.deviceSnapshot(false)
	if err != nil {
		dbFailure(w, err)
		return
	}
	groups, err := s.groups()
	if err != nil {
		dbFailure(w, err)
		return
	}
	type groupOption struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		Nodes     int    `json:"nodes"`
		Online    int    `json:"online"`
		Ready     int    `json:"ready"`
		ExitReady int    `json:"exitReady"`
	}
	siteGroups := make(map[int64]*groupOption, len(groups))
	groupOptions := make([]groupOption, 0, len(groups))
	for _, g := range groups {
		if g.Owner == 0 && (overlayGroupRole(g.Kind, "entry") || overlayGroupRole(g.Kind, "primary") || boundGroups[g.ID] || g.Kind == "monitor") {
			groupOptions = append(groupOptions, groupOption{ID: g.ID, Name: g.Name, Kind: g.Kind})
			siteGroups[g.ID] = &groupOptions[len(groupOptions)-1]
		}
	}
	type deviceOption struct {
		ID        int64             `json:"id"`
		Group     int64             `json:"group"`
		Name      string            `json:"name"`
		Online    bool              `json:"online"`
		Address   string            `json:"address,omitempty"`
		Tailnet   string            `json:"tailnet,omitempty"`
		ExitReady bool              `json:"exitReady"`
		Error     string            `json:"error,omitempty"`
		Peers     map[string]string `json:"peers,omitempty"`
	}
	options := make([]deviceOption, 0, len(devices))
	for _, d := range devices {
		group := siteGroups[d.GroupID]
		if d.Revoked || group == nil || group.Kind == "monitor" && !boundGroups[group.ID] && !memberDevices[d.ID] {
			continue
		}
		group.Nodes++
		if d.Online {
			group.Online++
		}
		item := deviceOption{ID: d.ID, Group: d.GroupID, Name: d.Name, Online: d.Online}
		if d.Overlay != nil {
			item.Address, item.Tailnet, item.Error = d.Overlay.Address, d.Overlay.Tailnet, d.Overlay.Error
			item.ExitReady = d.Overlay.Hop != nil
			item.Peers = d.Overlay.Peers
			if item.Online && item.Address != "" {
				group.Ready++
				if item.ExitReady {
					group.ExitReady++
				}
			}
		}
		options = append(options, item)
	}
	groupOptions = slices.DeleteFunc(groupOptions, func(g groupOption) bool {
		return g.Kind == "monitor" && !boundGroups[g.ID] && g.Nodes == 0
	})
	respond(w, 200, map[string]any{"lines": lines, "groups": groupOptions, "devices": options, "autoJoin": s.currentMesh() != nil})
}

func overlayGroupRole(kind, role string) bool {
	if role == "entry" {
		return kind == "entry" || kind == "both"
	}
	return kind == "exit" || kind == "both" || kind == "relay"
}

type overlayQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func overlayGroupDevices(ctx context.Context, db overlayQueryer, groups []overlayGroupMember) ([]overlayMember, error) {
	raw, err := json.Marshal(groups)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT d.id,json_extract(m.value,'$.role'),json_extract(m.value,'$.weight')
		FROM json_each(?) m JOIN devices d ON d.group_id=json_extract(m.value,'$.group')
		WHERE d.token NOT LIKE 'revoked:%' ORDER BY d.id`, string(raw))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var members []overlayMember
	for rows.Next() {
		var m overlayMember
		if err := rows.Scan(&m.Device, &m.Role, &m.Weight); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, rows.Err()
}

func (s *Server) saveOverlayLine(w http.ResponseWriter, r *http.Request, u User) {
	var line overlayLine
	if !decodeLimit(w, r, &line, 64<<10) {
		return
	}
	line.ID = pathID(r)
	line.Name = strings.TrimSpace(line.Name)
	line.ConnectHost = strings.TrimSpace(line.ConnectHost)
	if line.Name == "" || len(line.Name) > 120 || line.Ratio < 0 || line.Ratio > 100000 ||
		!slices.Contains([]string{"fixed", "failover", "weighted"}, line.Strategy) ||
		len(line.Members) > 128 || len(line.Groups) > 128 || len(line.UserGroups) > 256 ||
		(line.ConnectHost != "" && !publicOverlayHost(line.ConnectHost)) {
		fail(w, 400, "请检查线路名称、倍率、入口域名和选路策略")
		return
	}
	seen := make(map[int64]bool, len(line.Groups)+len(line.Members))
	counts := make(map[string]int, 3)
	validMember := func(id int64, role string, weight int) bool {
		if id <= 0 || seen[id] || !slices.Contains([]string{"entry", "primary", "backup"}, role) ||
			weight < 0 || weight > 100 {
			return false
		}
		seen[id] = true
		counts[role]++
		return true
	}
	if line.Groups != nil {
		line.Members = nil
	}
	for i := range line.Groups {
		m := &line.Groups[i]
		if !validMember(m.Group, m.Role, m.Weight) {
			fail(w, 400, "请检查设备组、角色或权重")
			return
		}
		m.Weight = max(1, m.Weight)
	}
	for i := range line.Members {
		m := &line.Members[i]
		if !validMember(m.Device, m.Role, m.Weight) {
			fail(w, 400, "请检查节点、角色或权重")
			return
		}
		m.Weight = max(1, m.Weight)
	}
	if counts["entry"] == 0 || counts["primary"] == 0 ||
		(line.Strategy != "weighted" && counts["primary"] != 1) ||
		(line.Strategy == "fixed" && counts["backup"] != 0) {
		fail(w, 400, "请至少选择一个入口并按策略设置主用和备用出口")
		return
	}
	slices.Sort(line.UserGroups)
	line.UserGroups = slices.Compact(line.UserGroups)
	if line.UserGroups == nil {
		line.UserGroups = []int64{}
	}
	if line.Enabled && line.ID != 0 {
		preview := line
		if len(line.Groups) > 0 {
			var err error
			preview.Members, err = overlayGroupDevices(r.Context(), s.db, line.Groups)
			if err != nil {
				dbFailure(w, err)
				return
			}
		}
		if status, err := s.checkOverlayMembershipPorts(r.Context(), preview, u); err != nil {
			if status == http.StatusInternalServerError {
				dbFailure(w, err)
			} else {
				fail(w, status, err.Error())
			}
			return
		}
	}
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		dbFailure(w, err)
		return
	}
	defer tx.Rollback()
	for _, member := range line.Groups {
		var kind string
		var legacy bool
		err := tx.QueryRow(`SELECT kind,kind='monitor' AND EXISTS(SELECT 1 FROM overlay_groups
			WHERE line=? AND device_group=g.id AND role=?) FROM groups g WHERE id=? AND owner=0`,
			line.ID, member.Role, member.Group).Scan(&kind, &legacy)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !overlayGroupRole(kind, member.Role) && (!legacy || member.Role == "entry") {
			fail(w, 400, "请选择对应类型的站点设备")
			return
		}
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	if len(line.Groups) > 0 {
		line.Members, err = overlayGroupDevices(r.Context(), tx, line.Groups)
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	for _, id := range line.UserGroups {
		var exists bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM user_groups WHERE id=? AND id>0)", id).Scan(&exists); err != nil || !exists {
			fail(w, 400, "用户组无效")
			return
		}
	}
	for _, m := range line.Members {
		if len(line.Groups) > 0 {
			break
		}
		var kind string
		var legacy bool
		err := tx.QueryRow(`SELECT g.kind,g.kind='monitor' AND EXISTS(SELECT 1 FROM overlay_members
			WHERE line=? AND device=d.id AND role=?) FROM devices d JOIN groups g ON g.id=d.group_id
			WHERE d.id=? AND d.token NOT LIKE 'revoked:%' AND g.owner=0`, line.ID, m.Role, m.Device).Scan(&kind, &legacy)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !overlayGroupRole(kind, m.Role) && (!legacy || m.Role == "entry") {
			fail(w, 400, "请选择对应类型的站点节点")
			return
		}
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	var tailnet string
	knownEntries := make(map[string]bool)
	knownExits := make(map[string]bool)
	waitingExit := false
	s.mu.RLock()
	for _, member := range line.Members {
		device := s.devices[member.Device]
		if device.Overlay == nil || device.Overlay.Address == "" || time.Since(device.LastSeen) >= 30*time.Second {
			waitingExit = waitingExit || member.Role != "entry"
			continue
		}
		if tailnet != "" && tailnet != device.Overlay.Tailnet {
			s.mu.RUnlock()
			fail(w, 400, "入口和出口需要加入同一个 Tailscale 私网")
			return
		}
		tailnet = device.Overlay.Tailnet
		if member.Role == "entry" {
			knownEntries[device.Overlay.Address] = true
		} else {
			knownExits[device.Overlay.Address] = true
		}
	}
	s.mu.RUnlock()
	if line.Enabled && !waitingExit && len(knownExits) == 1 {
		for address := range knownExits {
			if knownEntries[address] {
				fail(w, 409, "请为入口选择至少一个位于其他 Tailscale 节点的出口")
				return
			}
		}
	}
	entries, _ := json.Marshal(line.Members)
	var duplicateHost bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM json_each(?) j JOIN node_hosts nh ON nh.device=json_extract(j.value,'$.device')
		WHERE json_extract(j.value,'$.role')='entry' GROUP BY nh.host_key HAVING count(*)>1)`, string(entries)).Scan(&duplicateHost); err != nil {
		dbFailure(w, err)
		return
	}
	if duplicateHost {
		fail(w, 409, "每条线路在同一台机器上只能选择一个入口实例")
		return
	}
	groups, _ := json.Marshal(line.UserGroups)
	if line.ID == 0 {
		result, err := tx.Exec(`INSERT INTO groups(name,kind,first_port,last_port,ratio,user_group,offline_seconds,user_groups,connect_host)
			VALUES(?,'overlay',10000,65525,?,0,30,?,?)`, line.Name, line.Ratio, string(groups), line.ConnectHost)
		if err != nil {
			dbFailure(w, err)
			return
		}
		line.ID, err = result.LastInsertId()
		if err != nil {
			dbFailure(w, err)
			return
		}
	} else {
		result, err := tx.Exec(`UPDATE groups SET name=?,ratio=?,user_groups=?,connect_host=? WHERE id=? AND kind='overlay'`,
			line.Name, line.Ratio, string(groups), line.ConnectHost, line.ID)
		if err != nil {
			dbFailure(w, err)
			return
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			fail(w, 404, "组网线路不存在")
			return
		}
	}
	_, err = tx.Exec(`INSERT INTO overlay_lines(group_id,enabled,strategy,direct_only) VALUES(?,?,?,?)
		ON CONFLICT(group_id) DO UPDATE SET enabled=excluded.enabled,strategy=excluded.strategy,direct_only=excluded.direct_only`,
		line.ID, line.Enabled, line.Strategy, line.DirectOnly)
	if err == nil {
		_, err = tx.Exec(`INSERT INTO overlay_retired_ingress(line,device,retired)
			SELECT line,device,unixepoch() FROM overlay_effective_members WHERE line=? AND role='entry' AND device NOT IN
			(SELECT json_extract(value,'$.device') FROM json_each(?) WHERE json_extract(value,'$.role')='entry')
			ON CONFLICT(line,device) DO UPDATE SET retired=excluded.retired`, line.ID, string(entries))
	}
	if err == nil {
		_, err = tx.Exec("DELETE FROM overlay_members WHERE line=?", line.ID)
	}
	if err == nil {
		_, err = tx.Exec("DELETE FROM overlay_groups WHERE line=?", line.ID)
	}
	if err == nil && !line.Enabled {
		_, err = tx.Exec("DELETE FROM rule_probe_slots WHERE entry=? AND status='pending' AND sampled=0", line.ID)
	}
	if err == nil {
		_, err = tx.Exec(`UPDATE rules SET json=json_set(json,'$.entry',0,'$.routeRepair',
			json_patch(coalesce(json_extract(json,'$.routeRepair'),'{}'),'{"entry":true}'))
			WHERE entry=? AND owner IN (SELECT id FROM users WHERE admin=0 AND group_id NOT IN (SELECT value FROM json_each(?)))`,
			line.ID, string(groups))
	}
	if len(line.Groups) > 0 {
		for _, m := range line.Groups {
			if err == nil {
				_, err = tx.Exec("INSERT INTO overlay_groups(line,device_group,role,weight) VALUES(?,?,?,?)", line.ID, m.Group, m.Role, m.Weight)
			}
		}
	} else {
		for _, m := range line.Members {
			if err == nil {
				_, err = tx.Exec("INSERT INTO overlay_members(line,device,role,weight) VALUES(?,?,?,?)", line.ID, m.Device, m.Role, m.Weight)
			}
		}
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	if err := checkOverlayGroupPorts(tx, line.ID); err != nil {
		fail(w, 409, err.Error())
		return
	}
	if line.Enabled {
		if err := s.checkGroupCapacity(tx, line.ID); err != nil {
			fail(w, 409, err.Error())
			return
		}
	}
	if err := tx.Commit(); err != nil {
		dbFailure(w, err)
		return
	}
	respond(w, 200, line)
}

func (s *Server) checkOverlayMembershipPorts(ctx context.Context, line overlayLine, u User) (int, error) {
	entry, err := scanGroup(s.db.QueryRowContext(ctx, groupSelect+" WHERE id=? AND kind='overlay'", line.ID))
	if err == sql.ErrNoRows {
		return http.StatusNotFound, errors.New("组网线路不存在")
	}
	if err != nil {
		return http.StatusInternalServerError, err
	}
	current, err := s.deviceGroupSnapshot(false, line.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	var wasEnabled bool
	if err = s.db.QueryRowContext(ctx, "SELECT enabled FROM overlay_lines WHERE group_id=?", line.ID).Scan(&wasEnabled); err != nil {
		return http.StatusInternalServerError, err
	}
	var added []wire.Device
	s.mu.RLock()
	for _, member := range line.Members {
		if member.Role != "entry" || (wasEnabled && slices.ContainsFunc(current, func(d wire.Device) bool { return d.ID == member.Device })) {
			continue
		}
		device := s.devices[member.Device]
		device.Online = !device.LastSeen.IsZero() && time.Since(device.LastSeen) < 30*time.Second
		if device.Online && device.AcceptPortCheck {
			added = append(added, device)
		}
	}
	s.mu.RUnlock()
	if len(added) == 0 {
		return 0, nil
	}
	var checked []wire.RulePortCheck
	rows, err := s.db.QueryContext(ctx, `SELECT r.id,r.json FROM rules r WHERE r.entry=? AND json_extract(r.json,'$.enabled')=1
		AND coalesce(json_extract(r.json,'$.tlsSharedPort'),0)=0 AND `+ruleRouteReadySQL, line.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw []byte
		var rule wire.Rule
		if err = rows.Scan(&id, &raw); err == nil {
			err = json.Unmarshal(raw, &rule)
		}
		if err != nil {
			return http.StatusInternalServerError, err
		}
		checked = append(checked, wire.RulePortCheck{RuleID: id, PortCheck: forwardingPortCheck(rule, entry)})
	}
	if err = rows.Err(); err != nil {
		return http.StatusInternalServerError, err
	}
	if len(checked) == 0 {
		return 0, nil
	}
	rows.Close()
	plans := make([]devicePortPlan, 0, len(added))
	for _, device := range added {
		plan, err := s.overlayDevicePortPlan(ctx, device, checked)
		if err != nil {
			return http.StatusConflict, err
		}
		plans = append(plans, plan)
	}
	return s.checkDevicePortPlans(ctx, u, plans)
}

func (s *Server) deleteOverlayLine(w http.ResponseWriter, r *http.Request, _ User) {
	result, err := s.db.ExecContext(r.Context(), `DELETE FROM groups WHERE id=? AND kind='overlay'
		AND NOT EXISTS(SELECT 1 FROM rules WHERE entry=groups.id)`, pathID(r))
	if err != nil {
		dbFailure(w, err)
		return
	}
	if count, _ := result.RowsAffected(); count == 0 {
		fail(w, 409, "请先将线路上的规则迁移或删除")
		return
	}
	w.WriteHeader(204)
}

// Both ordinary groups and named lines can occupy the same physical node.
const overlappingOverlayEntries = `WITH entry_groups AS (
	SELECT ?1 AS id UNION SELECT device_group FROM overlay_groups WHERE line=?1 AND role='entry'
), seeds AS (
	SELECT d.id,d.group_id FROM devices d WHERE d.group_id=?1 AND d.token NOT LIKE 'revoked:%'
	UNION SELECT d.id,d.group_id FROM overlay_effective_members m JOIN devices d ON d.id=m.device
		WHERE m.line=?1 AND m.role='entry' AND d.token NOT LIKE 'revoked:%'
), hosts AS (
	SELECT id,group_id FROM seeds UNION SELECT d.id,d.group_id FROM seeds s
	JOIN node_hosts n ON n.device=s.id JOIN node_hosts other ON other.host_key=n.host_key JOIN devices d ON d.id=other.device
	WHERE d.token NOT LIKE 'revoked:%'
), entries AS (
	SELECT id FROM entry_groups UNION SELECT group_id FROM hosts
	UNION SELECT line FROM overlay_groups WHERE role='entry' AND device_group IN (SELECT id FROM entry_groups UNION SELECT group_id FROM hosts)
	UNION SELECT m.line FROM overlay_effective_members m JOIN hosts h ON h.id=m.device WHERE m.role='entry'
)`

func overlayPortConflict(tx *sql.Tx, entry, except int64, port int) (bool, error) {
	var occupied bool
	err := tx.QueryRow(overlappingOverlayEntries+` SELECT EXISTS(
		SELECT 1 FROM rules WHERE entry IN(SELECT id FROM entries) AND port=?3 AND id<>?2)`,
		entry, except, port).Scan(&occupied)
	return occupied, err
}

func checkOverlayGroupPorts(tx *sql.Tx, entry int64) error {
	var port int
	err := tx.QueryRow(overlappingOverlayEntries+` SELECT own.port FROM rules own
		JOIN rules other ON other.port=own.port AND other.entry<>own.entry
		WHERE own.entry=?1 AND other.entry IN(SELECT id FROM entries) LIMIT 1`, entry).Scan(&port)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("监听端口 %d 已被同机其他线路占用", port)
}

func overlayEndpoint(status, previous *wire.OverlayStatus) *wire.OverlayStatus {
	if status == nil || len(status.Error) > 240 || len(status.Tailnet) > 253 ||
		(status.Address != "" && (!wire.TailscaleAddress(status.Address) || status.Tailnet == "")) {
		return nil
	}
	if len(status.Peers) > 128 {
		return nil
	}
	for address, mode := range status.Peers {
		if !wire.TailscaleAddress(address) || !slices.Contains([]string{"direct", "peer-relay", "derp"}, mode) {
			return nil
		}
	}
	if status.Hop != nil {
		hop := status.Hop
		host, _, err := net.SplitHostPort(hop.Addr)
		if err != nil || host != status.Address || !targetOK(hop.Addr) ||
			hop.AdvertisedAddr != "hopx-overlay.invalid:1" || len(hop.Cert) > 8192 || len(hop.Token) != 52 || hop.Transport != "tls-mux" {
			status.Hop = nil
		} else {
			if previous == nil || previous.Hop == nil || previous.Hop.Cert != hop.Cert {
				block, _ := pem.Decode([]byte(hop.Cert))
				if block == nil || block.Type != "CERTIFICATE" {
					status.Hop = nil
					return status
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil || cert.VerifyHostname("hopx-overlay.invalid") != nil {
					status.Hop = nil
					return status
				}
			}
			clean := wire.Hop{Addr: hop.Addr, AdvertisedAddr: hop.AdvertisedAddr, Cert: hop.Cert, Token: hop.Token, Transport: hop.Transport}
			if previous != nil && previous.Hop != nil && *previous.Hop == clean {
				status.Hop = previous.Hop
			} else {
				status.Hop = &clean
			}
		}
	}
	return status
}

type overlayTopology struct {
	line    overlayLine
	members []overlayMember
	ratios  map[int64]int64
}

func overlayEntryNetwork(rule wire.Rule, group wire.DeviceGroup) (string, bool) {
	network := group.RuleNetwork(rule)
	if group.Ingress.BlocksUDP() {
		if network == "udp" {
			return network, false
		}
		if network == "both" {
			network = "tcp"
		}
	}
	return network, true
}

func mergeOverlayNetworks(networks []string) string {
	hasTCP, hasUDP := false, false
	for _, network := range networks {
		hasTCP = hasTCP || network == "tcp" || network == "both"
		hasUDP = hasUDP || network == "udp" || network == "both"
	}
	switch {
	case hasTCP && hasUDP:
		return "both"
	case hasUDP:
		return "udp"
	default:
		return "tcp"
	}
}

func (s *Server) overlayNetworkForDevices(rule wire.Rule, devices []wire.Device) (string, error) {
	networks := make([]string, 0, len(devices))
	groups := make(map[int64]wire.DeviceGroup)
	for _, device := range devices {
		group, ok := groups[device.GroupID]
		if !ok {
			var err error
			group, err = scanGroup(s.db.QueryRow(groupSelect+" WHERE id=?", device.GroupID))
			if err != nil {
				return "", err
			}
			groups[device.GroupID] = group
		}
		network, allowed := overlayEntryNetwork(rule, group)
		if allowed {
			networks = append(networks, network)
		}
	}
	return mergeOverlayNetworks(networks), nil
}

func (s *Server) overlayTopology(node int64) ([]overlayTopology, error) {
	// Expand only the requesting node's lines. Joining the membership view
	// twice can materialize every line's devices on each heartbeat.
	rows, err := s.db.Query(`WITH active_lines AS MATERIALIZED (
		SELECT l.group_id,l.direct_only FROM overlay_effective_members own JOIN overlay_lines l ON l.group_id=own.line
		JOIN devices requester ON requester.id=own.device AND requester.token NOT LIKE 'revoked:%'
		WHERE own.device=? AND l.enabled
	), members AS (
		SELECT l.group_id,l.direct_only,d.id,m.role,m.weight,g.ratio
		FROM active_lines l CROSS JOIN overlay_members m ON m.line=l.group_id
		JOIN devices d ON d.id=m.device JOIN groups g ON g.id=d.group_id WHERE d.token NOT LIKE 'revoked:%'
		UNION ALL
		SELECT l.group_id,l.direct_only,d.id,m.role,m.weight,g.ratio
		FROM active_lines l CROSS JOIN overlay_groups m ON m.line=l.group_id JOIN groups g ON g.id=m.device_group
		JOIN devices d ON d.group_id=g.id WHERE d.token NOT LIKE 'revoked:%'
	) SELECT * FROM members ORDER BY group_id,role='backup',id`, node)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lines []overlayTopology
	for rows.Next() {
		var l overlayLine
		var m overlayMember
		var ratio int64
		if err := rows.Scan(&l.ID, &l.DirectOnly, &m.Device, &m.Role, &m.Weight, &ratio); err != nil {
			return nil, err
		}
		n := len(lines)
		if n == 0 || lines[n-1].line.ID != l.ID {
			lines = append(lines, overlayTopology{line: l, ratios: make(map[int64]int64)})
			n++
		}
		lines[n-1].members = append(lines[n-1].members, m)
		lines[n-1].ratios[m.Device] = ratio
	}
	return lines, rows.Err()
}

// Collapse repeated registrations of the same private endpoint in a consistent
// order on both sides, so a published hop always uses its own credentials.
func deduplicateOverlayMembers(members []overlayMember, devices map[int64]wire.Device) []overlayMember {
	entries := make(map[string]bool)
	exits := make(map[string]bool)
	return slices.DeleteFunc(members, func(member overlayMember) bool {
		device := devices[member.Device]
		if device.Overlay == nil {
			return true
		}
		if member.Role == "entry" {
			address := device.Overlay.Address
			duplicate := entries[address]
			entries[address] = true
			return duplicate
		}
		if device.Overlay.Hop == nil {
			return true
		}
		address := device.Overlay.Hop.Addr
		duplicate := exits[address]
		exits[address] = true
		return duplicate
	})
}

func (s *Server) overlayMeter(rule wire.Forward, exit wire.Device, ratio int64) string {
	return wire.ExitMeter{Rule: rule.ID, Owner: rule.Owner, Group: exit.GroupID, Epoch: rule.QuotaEpoch,
		Ratio: ratio, Managed: rule.QuotaManaged && ratio > 0, Overlay: exit.Overlay.AcceptMeterV2}.Sign(s.meterKey)
}

func (s *Server) overlayAccess(rule wire.Forward, source wire.Device, exit wire.Device, ratio int64) wire.OverlayAccess {
	access := wire.OverlayAccess{Source: source.Overlay.Address, Network: rule.Protocol,
		Targets: rule.Targets, PublicOnly: rule.PublicTargets, Expires: rule.Expires}
	mac := hmac.New(sha256.New, s.meterKey.Seed())
	data, _ := json.Marshal(access)
	mac.Write(data)
	numbers := [...]int64{rule.ID, rule.Owner, rule.QuotaEpoch, exit.GroupID, ratio, source.ID, exit.ID}
	var scope [8 * len(numbers)]byte
	for i, value := range numbers {
		binary.BigEndian.PutUint64(scope[8*i:], uint64(value))
	}
	mac.Write(scope[:])
	if rule.QuotaManaged {
		mac.Write([]byte{1})
	}
	if exit.Overlay.AcceptMeterV2 {
		mac.Write([]byte("hopx-overlay-meter-v2\x00"))
	}
	access.Ticket = hex.EncodeToString(mac.Sum(nil))
	return access
}

func (s *Server) projectOverlay(node wire.Device, base cachedConfig) (cachedConfig, []wire.OverlayAccess, error) {
	if node.Overlay == nil || node.Overlay.Address == "" {
		s.configMu.Lock()
		delete(s.configs, -node.ID)
		s.configMu.Unlock()
		return base, nil, nil
	}
	lines, err := s.overlayTopology(node.ID)
	if err != nil || len(lines) == 0 {
		s.configMu.Lock()
		delete(s.configs, -node.ID)
		s.configMu.Unlock()
		return base, nil, err
	}
	devices := make(map[int64]wire.Device)
	s.mu.RLock()
	for _, line := range lines {
		for _, member := range line.members {
			d := s.devices[member.Device]
			if d.Overlay != nil && d.Overlay.Address != "" && d.Overlay.Tailnet == node.Overlay.Tailnet && time.Since(d.LastSeen) < 30*time.Second {
				devices[d.ID] = d
			}
		}
	}
	s.mu.RUnlock()

	type endpoint struct {
		overlayMember
		Group        int64
		Ratio        int64
		Address      string
		Hop          *wire.Hop
		MeterV2      bool
		EntryNetwork string
	}
	type projectionLine struct {
		ID         int64
		DirectOnly bool
		Revision   string
		Endpoints  []endpoint
	}
	key := struct {
		Base, Address, Tailnet string
		Lines                  []projectionLine
	}{Base: base.value.Revision, Address: node.Overlay.Address, Tailnet: node.Overlay.Tailnet}
	deviceGroups := make(map[int64]wire.DeviceGroup)
	loadDeviceGroup := func(device wire.Device) (wire.DeviceGroup, error) {
		if group, ok := deviceGroups[device.GroupID]; ok {
			return group, nil
		}
		group, err := scanGroup(s.db.QueryRow(groupSelect+" WHERE id=?", device.GroupID))
		if err != nil {
			return wire.DeviceGroup{}, err
		}
		deviceGroups[device.GroupID] = group
		return group, nil
	}
	lineConfigs := make(map[int64]wire.Config, len(lines))
	for i := range lines {
		line := &lines[i]
		line.members = deduplicateOverlayMembers(line.members, devices)
		// Compile the virtual entrance. Physical routing policies apply to ordinary forwarding only.
		compiled, err := s.nodeConfig(line.line.ID)
		if err != nil {
			return base, nil, err
		}
		lineConfigs[line.line.ID] = compiled.value
		item := projectionLine{ID: line.line.ID, DirectOnly: line.line.DirectOnly, Revision: compiled.value.Revision}
		for _, member := range line.members {
			d := devices[member.Device]
			entryNetwork := ""
			if member.Role == "entry" {
				group, err := loadDeviceGroup(d)
				if err != nil {
					return base, nil, err
				}
				entryNetwork, _ = overlayEntryNetwork(wire.Rule{Protocol: "inherit"}, group)
			}
			item.Endpoints = append(item.Endpoints, endpoint{
				overlayMember: member, Group: d.GroupID, Ratio: line.ratios[member.Device], Address: d.Overlay.Address,
				Hop: d.Overlay.Hop, MeterV2: d.Overlay.AcceptMeterV2, EntryNetwork: entryNetwork,
			})
		}
		key.Lines = append(key.Lines, item)
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return base, nil, err
	}
	fingerprint := sha256.Sum256(raw)
	s.configMu.RLock()
	current := s.configs[-node.ID]
	s.configMu.RUnlock()
	if current.overlayKey == fingerprint {
		return current, current.overlayAccess, nil
	}

	config := wire.Config{Rules: slices.Clone(base.value.Rules)}
	var access []wire.OverlayAccess
	var meters map[string]struct{}
	for _, topology := range lines {
		line, members, ratios := topology.line, topology.members, topology.ratios
		var role string
		var entries, exits []overlayMember
		for _, member := range members {
			if member.Device == node.ID {
				role = member.Role
			}
			if member.Role == "entry" {
				entries = append(entries, member)
			} else {
				exits = append(exits, member)
			}
		}
		if role == "" {
			continue
		}
		var routes, backup [][]wire.Hop
		// The hop lists are shared by all rules on the line. Tickets remain scoped to each rule.
		if role == "entry" {
			exits = slices.DeleteFunc(exits, func(exit overlayMember) bool {
				return devices[exit.Device].Overlay.Address == node.Overlay.Address
			})
			for _, exit := range exits {
				d := devices[exit.Device]
				// Use the private listener reported by this machine, independently of its ordinary relay address.
				hop := *d.Overlay.Hop
				hop.GroupID = d.GroupID
				if exit.Role == "primary" {
					routes = append(routes, []wire.Hop{hop})
				} else {
					backup = append(backup, []wire.Hop{hop})
				}
			}
		}
		for _, rule := range lineConfigs[line.ID].Rules {
			if rule.TLSShared {
				if role == "entry" {
					group, err := loadDeviceGroup(node)
					if err != nil {
						return base, nil, err
					}
					network, allowed := overlayEntryNetwork(rule.Rule, group)
					if !allowed {
						continue
					}
					rule.Protocol = network
					rule.OverlayLine = true
					config.Rules = append(config.Rules, rule)
				}
				continue
			}
			if role == "entry" {
				group, err := loadDeviceGroup(node)
				if err != nil {
					return base, nil, err
				}
				network, allowed := overlayEntryNetwork(rule.Rule, group)
				if !allowed {
					continue
				}
				rule.Protocol = network
				rule.OverlayLine = true
				rule.Path = []int64{line.ID}
				rule.Routes, rule.Backup = routes, backup
				if len(backup) != 0 {
					rule.BackupPath = rule.Path
				}
				if len(exits) != 0 {
					rule.Overlay = make(map[string]wire.OverlayRoute, len(exits))
				}
				rule.EntryRatio = rule.Ratio
				for _, exit := range exits {
					d := devices[exit.Device]
					ratio := ratios[d.ID]
					permit := s.overlayAccess(rule, node, d, ratio)
					rule.Overlay[d.Overlay.Hop.Addr] = wire.OverlayRoute{Ticket: permit.Ticket, Device: d.ID, Ratio: ratio, Weight: exit.Weight, DirectOnly: line.DirectOnly}
				}
				rule.MaxFailures, rule.RecoverySeconds = 2, 15
				config.Rules = append(config.Rules, rule)
			} else if node.Overlay.Hop != nil {
				ratio := ratios[node.ID]
				var meter string
				for _, entry := range entries {
					d := devices[entry.Device]
					if d.Overlay.Address != node.Overlay.Address {
						group, err := loadDeviceGroup(d)
						if err != nil {
							return base, nil, err
						}
						network, allowed := overlayEntryNetwork(rule.Rule, group)
						if !allowed {
							continue
						}
						if meter == "" {
							meter = s.overlayMeter(rule, node, ratio)
						}
						entryRule := rule
						entryRule.Protocol = network
						permit := s.overlayAccess(entryRule, d, node, ratio)
						permit.Meter = meter
						access = append(access, permit)
					}
				}
				if meter != "" && rule.QuotaManaged && ratio > 0 {
					if meters == nil {
						meters = make(map[string]struct{})
					}
					meters[meter] = struct{}{}
				}
			}
		}
	}
	if len(config.Rules) == len(base.value.Rules) {
		config = base.value
	} else {
		sort.Slice(config.Rules, func(i, j int) bool { return config.Rules[i].ID < config.Rules[j].ID })
		config, err = withConfigRevision(config)
		if err != nil {
			return base, nil, err
		}
	}
	var revision string
	if len(access) > 0 {
		hash := sha256.New()
		for _, permission := range access {
			hash.Write([]byte(permission.Ticket))
		}
		revision = hex.EncodeToString(hash.Sum(nil)[:16])
	}
	s.configMu.Lock()
	previous := s.configs[-node.ID]
	if previous.value.Revision != config.Revision {
		previous.previous, previous.value = previous.value, config
	}
	previous.overlayKey, previous.overlayAccess, previous.overlayRevision, previous.overlayMeters = fingerprint, access, revision, meters
	s.configs[-node.ID] = previous
	s.configMu.Unlock()
	return previous, access, nil
}

func (s *Server) overlayLineStates() (map[int64]bool, error) {
	rows, err := s.db.Query("SELECT group_id,enabled FROM overlay_lines")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	lines := make(map[int64]bool)
	for rows.Next() {
		var id int64
		var enabled bool
		if err := rows.Scan(&id, &enabled); err != nil {
			return nil, err
		}
		lines[id] = enabled
	}
	return lines, rows.Err()
}

func publicOverlayHost(host string) bool {
	domain := strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, err := netip.ParseAddr(domain); err == nil {
		return wire.PublicDestination(ip) && !wire.TailscaleAddress(domain)
	}
	return strings.Contains(domain, ".") && !strings.HasSuffix(domain, ".ts.net") &&
		!strings.HasSuffix(domain, ".local") && !strings.HasSuffix(domain, ".localhost") && validTLSName(domain)
}

func (s *Server) overlayIngressMembership() (map[int64][]int64, error) {
	rows, err := s.db.Query(`SELECT m.device,m.line FROM overlay_effective_members m JOIN overlay_lines l ON l.group_id=m.line
		WHERE m.role='entry' AND l.enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	memberships := make(map[int64][]int64)
	for rows.Next() {
		var device, line int64
		if err := rows.Scan(&device, &line); err != nil {
			return nil, err
		}
		memberships[device] = append(memberships[device], line)
	}
	return memberships, rows.Err()
}

func (s *Server) overlayRole(ctx context.Context, id int64) (wire.OverlayRole, bool, error) {
	var entry, exit, configured bool
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(max(l.enabled AND m.role='entry'),0),
		coalesce(max(l.enabled AND m.role<>'entry'),0), count(*)>0
		FROM overlay_effective_members m JOIN overlay_lines l ON l.group_id=m.line WHERE m.device=?`, id).Scan(&entry, &exit, &configured)
	switch {
	case entry && exit:
		return wire.OverlayBoth, configured, err
	case entry:
		return wire.OverlayEntry, configured, err
	case exit:
		return wire.OverlayExit, configured, err
	default:
		return wire.OverlayOff, configured, err
	}
}

// Callers hold configMu while reading the published revisions.
func (s *Server) publishedDeviceConfig(device wire.Device) wire.Config {
	if config := s.configs[-device.ID].value; config.Revision != "" {
		return config
	}
	return s.configs[device.GroupID].value
}

func ruleInConfig(config wire.Config, id int64) (wire.Forward, bool) {
	index, found := slices.BinarySearchFunc(config.Rules, id, func(rule wire.Forward, id int64) int {
		return cmp.Compare(rule.ID, id)
	})
	if !found {
		return wire.Forward{}, false
	}
	return config.Rules[index], true
}
