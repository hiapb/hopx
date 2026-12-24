package panel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"hopx/internal/wire"
)

const ruleProbeSchema = `CREATE TABLE IF NOT EXISTS rule_probe_slots (
 rule INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
 interval INTEGER NOT NULL CHECK(interval IN (60,300)),
 at INTEGER NOT NULL, entry INTEGER NOT NULL, node INTEGER NOT NULL DEFAULT 0,
 due INTEGER NOT NULL, deadline INTEGER GENERATED ALWAYS AS (at+interval+16) VIRTUAL,
 tries INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL DEFAULT 'pending', evidence TEXT NOT NULL DEFAULT '',
 sampled INTEGER NOT NULL DEFAULT 0, links TEXT, sampled_by TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(rule,at,interval,node)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS rule_probe_slots_at ON rule_probe_slots(at);
CREATE INDEX IF NOT EXISTS rule_probe_slots_due ON rule_probe_slots(node,due) WHERE status='pending';
CREATE INDEX IF NOT EXISTS rule_probe_slots_deadline ON rule_probe_slots(deadline) WHERE status='pending';
CREATE TABLE IF NOT EXISTS rule_probe_attempts (
 id TEXT PRIMARY KEY, node INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 rule INTEGER NOT NULL, at INTEGER NOT NULL, interval INTEGER NOT NULL, ordinal INTEGER NOT NULL,
 offered INTEGER NOT NULL DEFAULT 0, returned INTEGER NOT NULL DEFAULT 0,
 FOREIGN KEY(rule,at,interval,node) REFERENCES rule_probe_slots(rule,at,interval,node) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS rule_probe_attempts_slot ON rule_probe_attempts(rule,at,interval,node);
CREATE INDEX IF NOT EXISTS rule_probe_attempts_node ON rule_probe_attempts(node);`

func prepareRuleProbeSchema(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists, perNode, hasSource bool
	if err := tx.QueryRow(`SELECT count(*)>0, coalesce(max(name='node'),0), coalesce(max(name='sampled_by'),0)
		FROM pragma_table_info('rule_probe_slots')`).Scan(&exists, &perNode, &hasSource); err != nil {
		return err
	}
	if exists && !perNode {
		if _, err := tx.Exec(`DROP TABLE IF EXISTS rule_probe_attempts;
			ALTER TABLE rule_probe_slots RENAME TO old_rule_probe_slots;
			DROP INDEX IF EXISTS rule_probe_slots_at;
			DROP INDEX IF EXISTS rule_probe_slots_due;
			DROP INDEX IF EXISTS rule_probe_slots_deadline;`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ruleProbeSchema); err != nil {
		return err
	}
	if exists && !perNode {
		source := "''"
		if hasSource {
			source = "sampled_by"
		}
		if _, err := tx.Exec(`INSERT INTO rule_probe_slots(rule,at,interval,entry,due,status,evidence,sampled,links,sampled_by)
			SELECT rule,at,interval,entry,due,CASE WHEN status='pending' THEN 'unreported' ELSE status END,evidence,sampled,links,` + source + `
			FROM old_rule_probe_slots; DROP TABLE old_rule_probe_slots;`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const ruleProbeEligibleSQL = `json_extract(r.json,'$.enabled')=1
	AND coalesce(json_extract(r.json,'$.tlsShared'),0)=0
	AND NOT EXISTS(SELECT 1 FROM overlay_lines l WHERE l.group_id=r.entry AND NOT l.enabled)
	AND ` + ruleServiceActiveSQL + ` AND ` + ruleRouteReadySQL

const (
	maxBackgroundChecks = 16
	maxProbeTries       = 2
	probeLease          = 15 * time.Second
	probeRetention      = 7 * 24 * 3600
)

type ruleProbeKey struct {
	rule, at, interval int64
}

func probeKey(rule, interval int64, now time.Time) ruleProbeKey {
	return ruleProbeKey{rule, now.Unix() / interval * interval, interval}
}

func hasProbeTraces(links []wire.LinkProbe) bool {
	return slices.ContainsFunc(links, func(link wire.LinkProbe) bool { return len(link.Traces) != 0 })
}

func ruleProbeSource(rule int64, credential string) string {
	// Preserve the sample identity when the panel revokes this registration.
	return digest("rule-probe:" + strconv.FormatInt(rule, 10) + ":" + strings.TrimPrefix(credential, "revoked:"))[:32]
}

func (s *Server) saveManualRuleProbe(ctx context.Context, key ruleProbeKey, entry, node int64, source string, links []wire.LinkProbe) error {
	if !hasProbeTraces(links) {
		return nil
	}
	data, err := json.Marshal(links)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO rule_probe_slots(rule,at,interval,entry,node,due,status,sampled,links,sampled_by)
		SELECT r.id,?,?,r.entry,?,?,'sampled',unixepoch(),?,? FROM rules r JOIN users u ON u.id=r.owner
		WHERE r.id=? AND r.entry=? AND `+ruleProbeEligibleSQL+`
		ON CONFLICT(rule,at,interval,node) DO UPDATE SET status='sampled',sampled=excluded.sampled,links=excluded.links,sampled_by=excluded.sampled_by
		WHERE rule_probe_slots.sampled=0 AND rule_probe_slots.entry=excluded.entry`,
		key.at, key.interval, node, key.at, string(data), source, key.rule, entry)
	return err
}

func (s *Server) monitorRuleLinks(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var nextPlan int64
	observedSince := time.Now().Unix()
	for {
		now := time.Now()
		if now.Unix() >= nextPlan {
			if err := s.planRuleProbes(ctx, now); err != nil {
				if ctx.Err() == nil {
					slog.Warn("plan rule probes", "error", err)
				}
			} else {
				nextPlan = (now.Unix()/10 + 1) * 10
			}
		}
		if err := s.probeRuleBatch(ctx, now, observedSince); err != nil && ctx.Err() == nil {
			slog.Warn("schedule rule probes", "error", err)
		}
		observedSince = now.Unix()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) planRuleProbes(ctx context.Context, now time.Time) error {
	// Both supported intervals start on a minute boundary. Keep checking for
	// changes every ten seconds, but don't rebuild the same slots on each tick.
	s.probePlanMu.Lock()
	defer s.probePlanMu.Unlock()
	generation, err := s.configGeneration(ctx)
	if err != nil {
		return err
	}
	minute := now.Unix() / 60
	if s.probePlanMinute == minute && s.probePlanGeneration == generation {
		return nil
	}
	_, err = s.db.ExecContext(ctx, `WITH eligible AS (
		SELECT r.id,r.entry,`+ruleProbeIntervalSQL+` AS interval FROM rules r
		JOIN users u ON u.id=r.owner WHERE `+ruleProbeEligibleSQL+`
	), entrances AS (
		SELECT d.group_id AS entry,d.id AS node FROM devices d WHERE d.token NOT LIKE 'revoked:%'
		UNION ALL SELECT m.line,m.device FROM overlay_effective_members m JOIN devices d ON d.id=m.device
		WHERE m.role='entry' AND d.token NOT LIKE 'revoked:%'
	), slots AS (
		SELECT e.id,e.entry,e.interval,?/e.interval*e.interval AS at,coalesce(n.node,0) AS node
		FROM eligible e LEFT JOIN entrances n ON n.entry=e.entry
	)
	INSERT OR IGNORE INTO rule_probe_slots(rule,at,interval,entry,node,due)
	SELECT id,at,interval,entry,node,at+((id%1009)*137+(at/interval)*(id%13+1)+(node%1009)*73)%(interval-20) FROM slots`, now.Unix())
	if err == nil {
		s.probePlanMinute, s.probePlanGeneration = minute, generation
	}
	return err
}

type scheduledRuleProbe struct {
	ruleProbeKey
	entry, node, tries int64
}

func (s *Server) probeRuleBatch(ctx context.Context, now time.Time, observedSince int64) error {
	var pendingWork, expired bool
	if err := s.db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM rule_probe_slots WHERE status='pending'),
		EXISTS(SELECT 1 FROM rule_probe_slots WHERE status='pending' AND deadline<=?)`, now.Unix()).Scan(&pendingWork, &expired); err != nil {
		return err
	}
	nodes := make([]wire.Device, 0)
	availability := make(map[int64]string)
	free := maxBackgroundChecks
	s.mu.Lock()
	for nodeID, check := range s.diagnostics {
		if !check.expires.After(now) {
			delete(s.diagnostics, nodeID)
		} else if check.background {
			free--
		}
	}
	if !pendingWork {
		s.mu.Unlock()
		return nil
	}
	for _, node := range s.devices {
		if node.Revoked || now.Sub(node.LastSeen) >= 20*time.Second {
			continue
		}
		switch {
		case !node.AcceptLinkProbe:
			availability[node.ID] = "upgrade"
		case node.ApplyError != "" && node.Revision == "":
			availability[node.ID] = "not_ready"
		case s.diagnostics[node.ID].expires.After(now), node.Metrics.CPU >= 85,
			node.Metrics.ConnectionLimit > 0 && node.Metrics.Connections*10 >= int64(node.Metrics.ConnectionLimit)*9:
			availability[node.ID] = "busy"
		default:
			availability[node.ID] = "backlog"
			nodes = append(nodes, node)
		}
	}
	s.mu.Unlock()

	configs := make(map[int64]runtimeNode)
	ready := make([]int64, 0, len(nodes))
	if free > 0 {
		s.configMu.RLock()
		for _, node := range nodes {
			config := s.deviceConfigCache(node)
			if config.value.Revision == "" || node.Revision == "" {
				availability[node.ID] = "not_ready"
				continue
			}
			configs[node.ID] = runtimeNode{&node, config}
			ready = append(ready, node.ID)
		}
		s.configMu.RUnlock()
	}

	// A missed scheduler tick has no evidence about node availability at that time.
	observedSince = max(observedSince, now.Unix()-4)
	if now.Before(s.warmUntil.Add(5 * time.Second)) {
		observedSince = now.Unix()
	}
	if expired {
		availabilityJSON, _ := json.Marshal(availability)
		_, err := s.db.ExecContext(ctx, `UPDATE rule_probe_slots AS p SET status=CASE
		WHEN p.evidence<>'' THEN p.evidence
		WHEN p.deadline<=? THEN 'unreported'
		WHEN p.node=0 THEN 'no_entry'
		ELSE coalesce(json_extract(?, '$."'||p.node||'"'), 'offline') END
		WHERE (p.rule,p.at,p.interval,p.node) IN (
			SELECT rule,at,interval,node FROM rule_probe_slots WHERE status='pending' AND deadline<=? ORDER BY deadline LIMIT 256)`,
			observedSince, string(availabilityJSON), now.Unix())
		if err != nil {
			return err
		}
	}
	if len(ready) == 0 {
		return nil
	}

	// A transient busy response near the boundary can still complete the same slot during its grace period.
	readyJSON, _ := json.Marshal(ready)
	rows, err := s.db.QueryContext(ctx, `SELECT p.rule,p.at,p.interval,p.entry,p.node,p.tries
		FROM rule_probe_slots p JOIN rules r ON r.id=p.rule AND r.entry=p.entry JOIN users u ON u.id=r.owner
		WHERE p.status='pending' AND p.node IN (SELECT value FROM json_each(?))
		AND p.due<=? AND p.deadline>? AND p.tries<? AND `+ruleProbeEligibleSQL+`
		ORDER BY p.due,p.at,p.rule,p.node LIMIT 64`, string(readyJSON), now.Unix(), now.Unix(), maxProbeTries)
	if err != nil {
		return err
	}
	var pending []scheduledRuleProbe
	for rows.Next() {
		var item scheduledRuleProbe
		if err := rows.Scan(&item.rule, &item.at, &item.interval, &item.entry, &item.node, &item.tries); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	used := make(map[int64]bool)
	for _, item := range pending {
		if used[item.node] {
			continue
		}
		member := configs[item.node]
		if f, compiled := ruleInConfig(member.config.value, item.rule); !compiled || !member.config.nodeAcknowledged(member.device, f) {
			if _, err := s.db.ExecContext(ctx, `UPDATE rule_probe_slots SET due=?,evidence='not_ready'
				WHERE rule=? AND at=? AND interval=? AND node=? AND status='pending' AND tries=0`, now.Unix()+8, item.rule, item.at, item.interval, item.node); err != nil {
				return err
			}
			continue
		}
		task := wire.DiagnosticTask{ID: token(), RuleID: item.rule, Revision: member.device.Revision, ProbeSamples: 1, ProbeOffset: item.at / item.interval}
		issued, err := s.issueRuleProbe(ctx, item, task, now)
		if err != nil {
			return err
		}
		used[item.node] = true
		if issued {
			free--
			if free == 0 {
				break
			}
		}
	}
	return nil
}

func (s *Server) issueRuleProbe(ctx context.Context, item scheduledRuleProbe, task wire.DiagnosticTask, now time.Time) (bool, error) {
	node := item.node
	expiry := now.Add(probeLease)
	s.mu.Lock()
	if s.diagnostics[node].expires.After(now) || len(s.diagnostics) >= maxDiagnosticChecks {
		s.mu.Unlock()
		return false, nil
	}
	s.diagnostics[node] = probeCheck{task: task, expires: expiry, background: true}
	s.mu.Unlock()

	issued := false
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		check := s.diagnostics[node]
		if check.task.ID == task.ID {
			if issued {
				check.ready = true
				s.diagnostics[node] = check
			} else {
				delete(s.diagnostics, node)
			}
		}
	}()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	updated, err := tx.ExecContext(ctx, `UPDATE rule_probe_slots SET tries=tries+1,due=?,
		evidence=CASE WHEN evidence IN ('','not_ready') THEN 'unclaimed' ELSE evidence END
		WHERE rule=? AND at=? AND interval=? AND node=? AND status='pending' AND tries=? AND due<=?
		AND EXISTS(SELECT 1 FROM devices d WHERE d.id=? AND d.token NOT LIKE 'revoked:%' AND (d.group_id=entry OR EXISTS(SELECT 1 FROM overlay_effective_members m
			WHERE m.device=d.id AND m.line=entry AND m.role='entry')))`,
		expiry.Unix(), item.rule, item.at, item.interval, node, item.tries, now.Unix(), node)
	if err != nil {
		return false, err
	}
	if count, err := updated.RowsAffected(); err != nil || count == 0 {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rule_probe_attempts(id,node,rule,at,interval,ordinal) VALUES(?,?,?,?,?,?)`,
		task.ID, node, item.rule, item.at, item.interval, item.tries+1); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	issued = true
	return true, nil
}

func (s *Server) receiveRuleProbe(ctx context.Context, node int64, credential string, result *wire.DiagnosticResult, now time.Time) error {
	if result == nil || result.ID == "" || len(result.ID) > 64 {
		return nil
	}
	// Manual route checks are resolved in memory. An absent or different task may
	// be a periodic result returning after its lease or after a panel restart.
	s.mu.RLock()
	check := s.diagnostics[node]
	s.mu.RUnlock()
	if check.task.ID == result.ID && !check.background {
		return nil
	}
	var key ruleProbeKey
	var ordinal int64
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT a.rule,a.at,a.interval,a.ordinal FROM rule_probe_attempts a
		JOIN rule_probe_slots p ON (p.rule,p.at,p.interval,p.node)=(a.rule,a.at,a.interval,a.node)
		JOIN rules r ON r.id=a.rule AND r.entry=p.entry JOIN users u ON u.id=r.owner
		JOIN devices d ON d.id=a.node AND (d.group_id=p.entry OR EXISTS(SELECT 1 FROM overlay_effective_members m
			WHERE m.device=d.id AND m.line=p.entry AND m.role='entry'))
		WHERE a.id=? AND a.node=? AND d.token=? AND a.offered=1 AND a.returned=0
		AND p.sampled=0 AND a.at+a.interval>? AND `+ruleProbeEligibleSQL,
		result.ID, node, credential, now.Unix()-probeRetention).Scan(&key.rule, &key.at, &key.interval, &ordinal)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	links := boundedProbeLinks(result.Links, 1)
	if result.RuleStatus == "running" && hasProbeTraces(links) {
		data, err := json.Marshal(links)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rule_probe_slots SET status='sampled',sampled=?,links=?,sampled_by=?
			WHERE rule=? AND at=? AND interval=? AND node=?`, now.Unix(), string(data), ruleProbeSource(key.rule, credential), key.rule, key.at, key.interval, node); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rule_probe_attempts WHERE rule=? AND at=? AND interval=? AND node=?`,
			key.rule, key.at, key.interval, node); err != nil {
			return err
		}
		return tx.Commit()
	}

	state := "unreported"
	switch result.RuleStatus {
	case "busy":
		state = "busy"
	case "syncing", "inactive":
		state = "not_ready"
	case "running":
		if links != nil || len(result.Links) == 0 {
			state = "unmeasured"
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE rule_probe_attempts SET returned=1 WHERE id=?", result.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rule_probe_slots SET evidence=?,due=min(due,?),
		status=CASE WHEN deadline<=? THEN ? ELSE status END
		WHERE rule=? AND at=? AND interval=? AND node=? AND tries=?`,
		state, now.Unix()+2, now.Unix(), state, key.rule, key.at, key.interval, node, ordinal); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) offerRuleProbe(ctx context.Context, node int64, credential, taskID string) (bool, error) {
	s.mu.Lock()
	check := s.diagnostics[node]
	if check.task.ID != taskID {
		s.mu.Unlock()
		return false, nil
	}
	if check.manual != nil {
		probe := check.manual
		now := time.Now()
		offer := check.expires.After(now) && probe.heartbeatCanDeliver(now) &&
			(probe.scope == "" || probe.scope == ruleProbeSource(check.task.RuleID, credential))
		if offer {
			probe.fastUntil = time.Time{}
			probe.markDelivered()
		}
		s.mu.Unlock()
		return offer, nil
	}
	s.mu.Unlock()
	if check.offered {
		return true, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	updated, err := tx.ExecContext(ctx, `UPDATE rule_probe_attempts SET offered=1
		WHERE id=? AND node=? AND returned=0 AND EXISTS(SELECT 1 FROM devices WHERE id=? AND token=?)
		AND EXISTS(SELECT 1 FROM rule_probe_slots p JOIN rules r ON r.id=p.rule AND r.entry=p.entry
			JOIN users u ON u.id=r.owner WHERE (p.rule,p.at,p.interval,p.node)=
			(rule_probe_attempts.rule,rule_probe_attempts.at,rule_probe_attempts.interval,rule_probe_attempts.node)
			AND p.status='pending' AND `+ruleProbeEligibleSQL+`)`, taskID, node, node, credential)
	if err != nil {
		return false, err
	}
	if count, err := updated.RowsAffected(); err != nil || count == 0 {
		if err == nil {
			s.mu.Lock()
			if s.diagnostics[node].task.ID == taskID {
				delete(s.diagnostics, node)
			}
			s.mu.Unlock()
		}
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rule_probe_slots SET evidence='timeout'
		WHERE (rule,at,interval,node)=(SELECT rule,at,interval,node FROM rule_probe_attempts WHERE id=?) AND status='pending'`, taskID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if current := s.diagnostics[node]; current.task.ID == taskID {
		current.offered = true
		s.diagnostics[node] = current
		return true, nil
	}
	return false, nil
}
