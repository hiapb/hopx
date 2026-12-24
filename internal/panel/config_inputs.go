package panel

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Track changes in the same SQLite transaction as the data they affect.
// A rolled back edit can't invalidate a good snapshot, and writes made by
// background jobs and imports are covered just like HTTP edits.
func prepareConfigInputs(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS config_generation (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL
 );
 INSERT OR IGNORE INTO config_generation VALUES(1,1);
 CREATE TRIGGER IF NOT EXISTS config_change_quota AFTER UPDATE OF used ON users
 WHEN (OLD.used>=OLD.quota) IS NOT (NEW.used>=NEW.quota)
 BEGIN UPDATE config_generation SET generation=generation+1 WHERE singleton=1; END;`); err != nil {
		return err
	}
	for _, table := range []string{"rules", "groups", "users", "plans", "devices", "overlay_lines", "overlay_members", "overlay_groups", "settings"} {
		for _, event := range []string{"INSERT", "DELETE", "UPDATE"} {
			when := ""
			if table == "settings" {
				when = " WHEN NEW.key='ruleProbeInterval'"
				if event == "DELETE" {
					when = " WHEN OLD.key='ruleProbeInterval'"
				}
				if event == "UPDATE" {
					when += " OR OLD.key='ruleProbeInterval'"
				}
			}
			// Ignore routine byte counters and last-seen updates. The quota
			// boundary is handled by the separate trigger above.
			action := event
			if table == "users" && event == "UPDATE" {
				action = "UPDATE OF id,admin,banned,group_id,plan_id,expires,quota,unlimited_traffic,quota_epoch,rate_override,ips_override,connections_override"
			}
			if table == "devices" && event == "UPDATE" {
				action = "UPDATE OF id,group_id,token,registration,relay_connect_ip,exit_weight"
			}
			stmt := fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS config_change_%s_%s AFTER %s ON %s%s
    BEGIN UPDATE config_generation SET generation=generation+1 WHERE singleton=1; END`, table, event, action, table, when)
			if _, err = tx.Exec(stmt); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Server) configGeneration(ctx context.Context) (int64, error) {
	var generation int64
	err := s.db.QueryRowContext(ctx, "SELECT generation FROM config_generation WHERE singleton=1").Scan(&generation)
	return generation, err
}

type configInputs struct {
	generation     int64
	built, expires int64
	peers          []routePeer
}

type routePeer struct {
	id                  int64
	timeout             time.Duration
	online, acceptMeter bool
	mode, nativeKey     string
}

// Registration, addresses, weights and group policy are in SQLite. These
// remaining route inputs come from live heartbeats and the passage of time.
func (s *Server) inputsCurrent(in *configInputs, generation int64, now time.Time) bool {
	if in == nil || in.generation != generation || now.Unix() < in.built || (in.expires != 0 && now.Unix() >= in.expires) {
		return false
	}
	if len(in.peers) == 0 {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, peer := range in.peers {
		d := s.devices[peer.id]
		online := !d.LastSeen.IsZero() && now.Sub(d.LastSeen) < peer.timeout
		if online != peer.online || d.ActiveRelayMode != peer.mode || d.NativeUDPKey != peer.nativeKey || d.AcceptExitMeter != peer.acceptMeter {
			return false
		}
	}
	return true
}
