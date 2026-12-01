package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hopx/internal/wire"
)

const portCheckPageSize = 8
const automaticPortCheckTimeout = 12 * time.Second
const automaticPortCheckConcurrency = 24

type rulePortCheck struct {
	Name     string             `json:"name"`
	Status   string             `json:"status"`
	Bindings []wire.PortBinding `json:"bindings,omitempty"`
}

func forwardingPortCheck(rule wire.Rule, group wire.DeviceGroup) wire.PortCheck {
	check := wire.PortCheck{Port: rule.Port, Network: group.RuleNetwork(rule), HAProxy: rule.UsesHAProxy()}
	check.InheritNetwork = group.Kind == "overlay" && rule.Protocol == "inherit" &&
		!rule.ProxyIn && !(rule.ProxyOut && rule.ProxyOutVersion != 2) && rule.TLSCert == "" && !rule.UsesSharedTLS()
	if group.Ingress.BlocksUDP() && check.Network == "both" {
		check.Network = "tcp"
	}
	return check
}

func (s *Server) hasPortCheckNode(group int64) bool {
	if s.isOverlayLine(group) {
		return true
	}
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, node := range s.devices {
		if node.GroupID == group && node.AcceptPortCheck && now.Sub(node.LastSeen) < time.Hour {
			return true
		}
	}
	return false
}

func (s *Server) checkRulePort(ctx context.Context, id int64, check wire.PortCheck, group wire.DeviceGroup, user User) (int, error) {
	if group.Kind == "overlay" {
		return s.checkOverlayPortPlan(ctx, user, map[int64][]wire.RulePortCheck{
			group.ID: {{RuleID: id, PortCheck: check}},
		})
	}
	devices, err := s.deviceGroupSnapshot(false, group.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return s.checkDevicePorts(ctx, []wire.RulePortCheck{{RuleID: id, PortCheck: check}}, group, user, devices)
}

type devicePortPlan struct {
	device wire.Device
	group  wire.DeviceGroup
	checks []wire.RulePortCheck
}

type occupiedNodePort struct {
	source, network string
	port            int
}

func (e occupiedNodePort) Error() string {
	return fmt.Sprintf("%s的 %s 端口 %d 已被占用，请更换监听端口", e.source, strings.ToUpper(e.network), e.port)
}

func (s *Server) checkDevicePorts(ctx context.Context, checks []wire.RulePortCheck, group wire.DeviceGroup, user User, devices []wire.Device) (int, error) {
	plans := make([]devicePortPlan, 0, len(devices))
	for _, device := range devices {
		plans = append(plans, devicePortPlan{device, group, checks})
	}
	return s.checkDevicePortPlans(ctx, user, plans)
}

func (s *Server) checkDevicePortPlans(ctx context.Context, user User, plans []devicePortPlan) (int, error) {
	eligible := 0
	for _, plan := range plans {
		if len(plan.checks) != 0 && plan.device.Online && !plan.device.Revoked && plan.device.AcceptPortCheck {
			eligible++
		}
	}
	if eligible == 0 {
		return 0, nil
	}
	waves := (eligible - 1) / automaticPortCheckConcurrency
	timeout := min(45*time.Second, automaticPortCheckTimeout+time.Duration(waves)*6*time.Second)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type outcome struct {
		status int
		err    error
	}
	results := make(chan outcome, min(eligible, automaticPortCheckConcurrency))
	var pending int
	consume := func() outcome {
		pending--
		return <-results
	}
	for _, plan := range plans {
		device, group, checks := plan.device, plan.group, plan.checks
		if len(checks) == 0 || !device.Online || device.Revoked || !device.AcceptPortCheck {
			continue
		}
		if pending == cap(results) {
			if result := consume(); result.err != nil {
				return result.status, result.err
			}
		}
		if ctx.Err() != nil {
			return http.StatusServiceUnavailable, errors.New("入口节点端口检查超时，请稍后再试")
		}
		pending++
		go func() {
			task := wire.DiagnosticTask{ID: token(), PortChecks: checks}
			if len(checks) == 1 {
				task.RuleID, task.PortCheck, task.PortChecks = checks[0].RuleID, &checks[0].PortCheck, nil
			}
			result, status := s.waitDiagnostic(ctx, device.ID, task)
			if status != http.StatusOK || len(result.Bindings) == 0 {
				if status == http.StatusTooManyRequests {
					results <- outcome{http.StatusServiceUnavailable, errors.New("入口节点正在处理其他检查，请稍后再试")}
				} else {
					results <- outcome{http.StatusServiceUnavailable, errors.New("入口节点端口检查超时，请稍后再试")}
				}
				return
			}
			source := "入口节点"
			if (user.Admin || group.Owner == user.ID) && group.Routing.StatusVisibility != "none" {
				source = device.Name
			}
			for _, binding := range result.Bindings {
				port := binding.Port
				if port == 0 {
					port = checks[0].Port
				}
				switch binding.Status {
				case "available", "in_use_by_rule":
					continue
				case "occupied":
					results <- outcome{http.StatusConflict, occupiedNodePort{source, binding.Network, port}}
				case "no_haproxy":
					results <- outcome{http.StatusConflict, fmt.Errorf("%s正在等待支持 HAProxy 的节点版本自动更新", source)}
				default:
					results <- outcome{http.StatusConflict, fmt.Errorf("%s 无法监听端口 %d", source, port)}
				}
				return
			}
			results <- outcome{}
		}()
	}
	for pending > 0 {
		if result := consume(); result.err != nil {
			return result.status, result.err
		}
	}
	return 0, nil
}

func (s *Server) checkOverlayPortPlan(ctx context.Context, user User, checks map[int64][]wire.RulePortCheck) (int, error) {
	plans := make(map[int64]devicePortPlan)
	for groupID, ports := range checks {
		devices, err := s.deviceGroupSnapshot(false, groupID)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		for _, device := range devices {
			plan, err := s.overlayDevicePortPlan(ctx, device, ports)
			if err != nil {
				return http.StatusConflict, err
			}
			previous := plans[device.ID]
			plan.checks = append(previous.checks, plan.checks...)
			plans[device.ID] = plan
		}
	}
	ordered := make([]devicePortPlan, 0, len(plans))
	for _, plan := range plans {
		ordered = append(ordered, plan)
	}
	return s.checkDevicePortPlans(ctx, user, ordered)
}

func (s *Server) overlayDevicePortPlan(ctx context.Context, device wire.Device, checks []wire.RulePortCheck) (devicePortPlan, error) {
	group, err := scanGroup(s.db.QueryRowContext(ctx, groupSelect+" WHERE id=?", device.GroupID))
	if err != nil {
		return devicePortPlan{}, err
	}
	resolved := slices.Clone(checks)
	for i := range resolved {
		if !resolved[i].InheritNetwork {
			continue
		}
		network, allowed := overlayEntryNetwork(wire.Rule{Protocol: "inherit"}, group)
		if !allowed {
			resolved[i].Network = ""
			continue
		}
		resolved[i].Network = network
		resolved[i].InheritNetwork = false
	}
	resolved = slices.DeleteFunc(resolved, func(check wire.RulePortCheck) bool { return check.Network == "" })
	return devicePortPlan{device: device, group: group, checks: resolved}, nil
}

func (s *Server) preflightRule(w http.ResponseWriter, r *http.Request, u User) {
	var rule wire.Rule
	if !decode(w, r, &rule) {
		return
	}
	existingID := rule.ID
	var group wire.DeviceGroup
	status, err := s.previewRule(r, u, &rule, &group, nil)
	if err != nil {
		if status == 500 {
			dbFailure(w, err)
		} else {
			fail(w, status, err.Error())
		}
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	check := forwardingPortCheck(rule, group)
	if rule.TLSSharedPort != 0 || (!u.Admin && group.Owner != u.ID) {
		port := rule.Port
		if rule.TLSSharedPort != 0 {
			port = rule.TLSSharedPort
		}
		respond(w, 200, map[string]any{"port": port, "network": check.Network, "mode": "panel", "nodes": []rulePortCheck{}})
		return
	}
	devices, err := s.deviceGroupSnapshot(false, rule.Entry)
	if err != nil {
		dbFailure(w, err)
		return
	}
	page = min(max(page, 1), max(1, (len(devices)+portCheckPageSize-1)/portCheckPageSize))
	start := (page - 1) * portCheckPageSize
	end := min(start+portCheckPageSize, len(devices))
	results := make([]rulePortCheck, end-start)
	var checks sync.WaitGroup
	showName := group.Routing.StatusVisibility != "none"
	for i, device := range devices[start:end] {
		name := fmt.Sprintf("入口 %d", start+i+1)
		if showName {
			name = device.Name
		}
		results[i] = rulePortCheck{Name: name, Status: "offline"}
		if !device.Online || device.Revoked {
			continue
		}
		if !device.AcceptPortCheck {
			results[i].Status = "upgrade"
			continue
		}
		checks.Go(func() {
			task := wire.DiagnosticTask{ID: token(), RuleID: existingID, PortCheck: &check}
			result, code := s.waitDiagnostic(r.Context(), device.ID, task)
			switch {
			case code == 200 && len(result.Bindings) != 0:
				results[i].Status = "checked"
				results[i].Bindings = result.Bindings
			case code == 429:
				results[i].Status = "busy"
			default:
				results[i].Status = "timeout"
			}
		})
	}
	checks.Wait()
	respond(w, 200, map[string]any{"port": check.Port, "network": check.Network, "mode": "node", "nodes": results,
		"page": page, "pageSize": portCheckPageSize, "total": len(devices)})
}

func (s *Server) previewRule(r *http.Request, u User, rule *wire.Rule, group *wire.DeviceGroup, excluded []int) (int, error) {
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		return 500, err
	}
	defer tx.Rollback()
	if len(excluded) != 0 && rule.Port == 0 {
		g, err := lookupGroup(tx)(rule.Entry)
		if err != nil {
			return 400, errors.New("入口设备组不存在")
		}
		spans, err := groupPorts(g)
		if err != nil {
			return 400, err
		}
		if err := findRulePort(tx, g, rule, spans, excluded); err != nil {
			return 409, err
		}
	}
	if err = s.storeRule(tx, u, rule); err != nil {
		return 400, err
	}
	if rule.Enabled {
		if err = s.checkGroupCapacity(tx, rule.Entry); err != nil {
			return 409, err
		}
	}
	*group, err = scanGroup(tx.QueryRowContext(r.Context(), groupSelect+" WHERE id=?", rule.Entry))
	if err == sql.ErrNoRows {
		return 400, err
	}
	if err != nil {
		return 500, err
	}
	return 0, nil
}
