package node

import (
	"sync"
	"time"

	"hopx/internal/wire"
)

type quotaKey struct{ owner, epoch int64 }

// Only these fields are needed per write. Keep the route, TLS and target
// configuration out of both the connection state and the packet path.
type quotaCharge struct {
	key     quotaKey
	ratio   int64
	expires int64
}

func chargeFor(rule *wire.Forward, ratio int64) quotaCharge {
	if !rule.QuotaManaged {
		return quotaCharge{}
	}
	return quotaCharge{quotaKey{rule.Owner, rule.QuotaEpoch}, ratio, rule.Expires}
}

type quotaBook struct {
	wake      chan struct{}
	mu        sync.Mutex
	rules     map[quotaKey]bool
	exits     map[quotaKey]map[string]int
	idleExits map[quotaKey]time.Time
	active    map[quotaKey]*localGrant
	retired   []wire.QuotaClaim
	changes   map[quotaKey]chan struct{}
}

const overlayExitQuotaIdle = 8 * time.Second

type localGrant struct {
	wire.QuotaGrant
	spent, pending int64
	reported       int64
	closing        bool
	sample         time.Time
	rate           float64
}

func (q *quotaBook) updateRules(rules []wire.Forward) {
	q.mu.Lock()
	defer q.mu.Unlock()
	previous := q.rules
	q.rules = make(map[quotaKey]bool)
	for _, rule := range rules {
		if rule.Enabled && rule.QuotaManaged && (!rule.UsesOverlay() || rule.EntryRatio > 0) {
			key := quotaKey{rule.Owner, rule.QuotaEpoch}
			if !previous[key] && q.active[key] == nil {
				q.requestSync()
			}
			q.rules[key] = true
		}
	}
	for key := range q.changes {
		if !q.rules[key] && len(q.exits[key]) == 0 {
			q.signalChange(key)
		}
	}
}

func (q *quotaBook) attachExit(key quotaKey, ticket string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.idleExits, key)
	if q.exits == nil {
		q.exits = make(map[quotaKey]map[string]int)
	}
	if q.exits[key] == nil {
		q.exits[key] = make(map[string]int)
		q.requestSync()
	}
	q.exits[key][ticket]++
}

func (q *quotaBook) detachExit(key quotaKey, ticket string, overlay bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	tickets := q.exits[key]
	if tickets[ticket] <= 1 {
		delete(tickets, ticket)
	} else {
		tickets[ticket]--
	}
	if len(tickets) == 0 {
		delete(q.exits, key)
		if overlay && q.active[key] != nil && !q.active[key].closing {
			if q.idleExits == nil {
				q.idleExits = make(map[quotaKey]time.Time)
			}
			q.idleExits[key] = time.Now().Add(overlayExitQuotaIdle)
		}
		if !q.rules[key] {
			q.signalChange(key)
		}
	}
}

func (q *quotaBook) claims(closeAll bool) []wire.QuotaClaim {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := append([]wire.QuotaClaim(nil), q.retired...)
	clock := time.Now()
	now := clock.Unix()
	for key, grant := range q.active {
		keep := clock.Before(q.idleExits[key])
		if !keep || closeAll {
			delete(q.idleExits, key)
		}
		want := q.rules[key] || len(q.exits[key]) > 0
		grant.closing = grant.closing || grant.pending == 0 && (closeAll || !want && !keep || grant.Expires <= now)
		var requested int64
		if !grant.sample.IsZero() && clock.Sub(grant.sample) >= 500*time.Millisecond {
			rate := float64(grant.spent-grant.reported) / clock.Sub(grant.sample).Seconds()
			grant.rate = max(rate, grant.rate*0.80)
			grant.reported, grant.sample = grant.spent, clock
		}
		if grant.sample.IsZero() {
			grant.sample = clock
		}
		if grant.rate > 0 {
			requested = int64(min(grant.rate*12, float64(1024*1024*1024*1000)))
		}
		out = append(out, wire.QuotaClaim{Owner: key.owner, Epoch: key.epoch, ID: grant.ID, Spent: grant.spent, Close: grant.closing, Want: want && !closeAll, Requested: requested, ExitMeter: exitClaim(q.exits[key])})
	}
	if !closeAll {
		for key := range q.rules {
			if q.active[key] == nil {
				out = append(out, wire.QuotaClaim{Owner: key.owner, Epoch: key.epoch, Want: true, ExitMeter: exitClaim(q.exits[key])})
			}
		}
		for key, tickets := range q.exits {
			if !q.rules[key] && q.active[key] == nil {
				out = append(out, wire.QuotaClaim{Owner: key.owner, Epoch: key.epoch, Want: true, ExitMeter: exitClaim(tickets)})
			}
		}
	}
	return out
}

func exitClaim(tickets map[string]int) string {
	for ticket := range tickets {
		return ticket
	}
	return ""
}

func (q *quotaBook) apply(grants []wire.QuotaGrant, closed []string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, id := range closed {
		for key, g := range q.active {
			if g.ID == id {
				delete(q.active, key)
				delete(q.idleExits, key)
				q.signalChange(key)
			}
		}
		for i := len(q.retired) - 1; i >= 0; i-- {
			if q.retired[i].ID == id {
				q.retired = append(q.retired[:i], q.retired[i+1:]...)
			}
		}
	}
	for _, grant := range grants {
		key := quotaKey{grant.Owner, grant.Epoch}
		if current := q.active[key]; current != nil && current.ID == grant.ID {
			if current.QuotaGrant != grant {
				current.QuotaGrant = grant
				q.signalChange(key)
			}
			continue
		}
		q.active[key] = &localGrant{QuotaGrant: grant}
		q.signalChange(key)
	}
}

// The caller holds q.mu.
func (q *quotaBook) signalChange(key quotaKey) {
	if changed := q.changes[key]; changed != nil {
		delete(q.changes, key)
		close(changed)
	}
}

type quotaReservation struct {
	book         *quotaBook
	grant        *localGrant
	key          quotaKey
	ratio        int64
	reservedSize int
}

func (r quotaReservation) finish(actual int) {
	if r.grant == nil {
		return
	}
	r.book.mu.Lock()
	r.grant.pending -= int64(r.reservedSize) * r.ratio
	r.grant.spent += int64(actual) * r.ratio
	if actual < r.reservedSize {
		r.book.signalChange(r.key)
	}
	r.book.mu.Unlock()
}

func (q *quotaBook) take(charge quotaCharge, length int) (quotaReservation, bool) {
	if charge.ratio == 0 {
		return quotaReservation{}, true
	}
	reservation, ok, _ := q.reserve(charge, length, false)
	return reservation, ok
}

func (q *quotaBook) reserve(charge quotaCharge, length int, wait bool) (quotaReservation, bool, <-chan struct{}) {
	if charge.ratio == 0 {
		return quotaReservation{}, true, nil
	}
	cost := int64(length) * charge.ratio
	q.mu.Lock()
	now := time.Now().Unix()
	if charge.expires > 0 && charge.expires <= now {
		q.mu.Unlock()
		return quotaReservation{}, false, nil
	}
	key := charge.key
	g := q.active[key]
	eligible := q.rules[key] || len(q.exits[key]) > 0
	if !eligible || g == nil || g.closing || g.Expires <= now || cost > g.Allocated-g.spent-g.pending {
		var changed chan struct{}
		if eligible {
			q.requestSync()
			if wait {
				if q.changes == nil {
					q.changes = make(map[quotaKey]chan struct{})
				}
				changed = q.changes[key]
				if changed == nil {
					changed = make(chan struct{})
					q.changes[key] = changed
				}
			}
		}
		q.mu.Unlock()
		return quotaReservation{}, false, changed
	}
	g.pending += cost
	if g.Allocated-g.spent-g.pending < 8*1024*1024*1000 && g.Allocated >= 16*1024*1024*1000 {
		q.requestSync()
	}
	q.mu.Unlock()
	return quotaReservation{book: q, grant: g, key: key, ratio: charge.ratio, reservedSize: length}, true, nil
}

func (q *quotaBook) requestSync() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}
