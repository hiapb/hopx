package panel

import (
	"reflect"
	"slices"

	"hopx/internal/wire"
)

// Keep only changed IDs from older snapshots. A slow node can skip several
// revisions during a batch of edits without losing its unchanged rule status.
type ruleChanges struct {
	from string
	ids  []int64
}

func (c *cachedConfig) publish(next wire.Config) {
	if c.value.Revision == next.Revision {
		return
	}
	if c.previous.Revision != "" {
		// Both lists are sorted. Only changes to rules in the newer list
		// matter: a removed ID will be marked changed if it is ever re-added.
		change := ruleChanges{from: c.previous.Revision}
		old := c.previous.Rules
		for i := range c.value.Rules {
			r := &c.value.Rules[i]
			for len(old) > 0 && old[0].ID < r.ID {
				old = old[1:]
			}
			if len(old) == 0 || old[0].ID != r.ID || !reflect.DeepEqual(&old[0], r) {
				if len(change.ids) == 4096 {
					c.history = nil
					c.previous, c.value = c.value, next
					return
				}
				change.ids = append(change.ids, r.ID)
			}
		}
		// Snapshots are shared with concurrent readers. Never mutate their slices.
		history := []ruleChanges{change}
		budget := 4096 - len(change.ids)
		for _, prior := range c.history {
			budget -= len(prior.ids)
			if budget < 0 || len(history) >= 32 {
				break
			}
			history = append(history, prior)
		}
		c.history = history
	}
	c.previous, c.value = c.value, next
}

// The caller has already located target in c.value. A missing or unknown
// acknowledgement is never proof that a rule is running.
func (c *cachedConfig) acknowledged(revision string, target *wire.Forward) bool {
	if revision == "" || c.value.Revision == "" {
		return false
	}
	if revision == c.value.Revision {
		return true
	}
	old, found := ruleInConfig(c.previous, target.ID)
	if !found || !reflect.DeepEqual(old, target) {
		return false
	}
	if revision == c.previous.Revision {
		return true
	}
	for _, delta := range c.history {
		if _, changed := slices.BinarySearch(delta.ids, target.ID); changed {
			return false
		}
		if delta.from == revision {
			return true
		}
	}
	return false
}

// A saved row can be newer than the latest heartbeat. Ignore panel-only
// metadata and account for the compiler's network and fallback expansion.
func (row *ruleRow) matchesForward(f *wire.Forward) bool {
	if row.UsesHAProxy() != f.HAProxy {
		return false
	}
	// Compare ordinary, already normalized rules in place.
	if row.Label == "" && row.ProbeInterval == 0 && row.Protocol == row.EffectiveNetwork &&
		!f.OverlayLine && (len(row.BackupPath) > 0 || row.BackupPath == nil && f.BackupPath == nil) {
		return reflect.DeepEqual(&row.Rule, &f.Rule)
	}
	want := row.Rule
	want.Label, want.ProbeInterval = "", 0
	if row.EffectiveNetwork != "" {
		want.Protocol = row.EffectiveNetwork
	}
	if f.OverlayLine {
		if want.Protocol == "inherit" {
			want.Protocol = f.Protocol
		}
		want.Path, want.BackupPath = f.Path, f.BackupPath
	} else if len(want.BackupPath) == 0 {
		want.BackupPath = f.BackupPath
	}
	return reflect.DeepEqual(&want, &f.Rule)
}

func withoutProxyLimitsRevision(revision string) string {
	return digest(revision + ":without-haproxy-limits")[:32]
}

// Old nodes receive a filtered snapshot. Only the unrestricted rules
// within it can be acknowledged.
func (c *cachedConfig) nodeAcknowledged(node *wire.Device, f *wire.Forward) bool {
	if !node.AcceptHAProxyLimits && f.HAProxyLimited() {
		return false
	}
	if c.acknowledged(node.Revision, f) {
		return true
	}
	if !node.AcceptHAProxyLimits && node.Revision != "" && node.AcceptHAProxy {
		for _, rev := range []string{c.value.Revision, c.previous.Revision} {
			if rev != "" && node.Revision == withoutProxyLimitsRevision(rev) {
				return c.acknowledged(rev, f)
			}
		}
	}
	return false
}

func effectiveRuleNetwork(group wire.DeviceGroup, rule wire.Rule) string {
	if group.Kind == "overlay" && rule.Protocol == "inherit" {
		return "inherit"
	}
	network := group.RuleNetwork(rule)
	if group.Ingress.BlocksUDP() && network == "both" {
		return "tcp"
	}
	return network
}
