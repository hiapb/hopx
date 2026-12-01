package panel

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	manualProbeLimit  = 6
	manualProbeWindow = 30 * time.Second
)

type diagnosticRateLimit struct {
	mu        sync.Mutex
	requests  map[int64][]time.Time
	nextSweep time.Time
}

func (l *diagnosticRateLimit) retryAfter(userID int64) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-manualProbeWindow)
	if l.requests == nil {
		l.requests = make(map[int64][]time.Time)
	}
	if !now.Before(l.nextSweep) {
		for id, requests := range l.requests {
			if !requests[len(requests)-1].After(cutoff) {
				delete(l.requests, id)
			}
		}
		l.nextSweep = now.Add(manualProbeWindow)
	}

	requests := l.requests[userID]
	first := 0
	for first < len(requests) && !requests[first].After(cutoff) {
		first++
	}
	if len(requests)-first >= manualProbeLimit {
		wait := requests[first].Add(manualProbeWindow).Sub(now)
		return int((wait + time.Second - 1) / time.Second)
	}
	if requests == nil {
		requests = make([]time.Time, 0, manualProbeLimit)
	}
	requests = requests[:copy(requests, requests[first:])]
	l.requests[userID] = append(requests, now)
	return 0
}

func (s *Server) allowManualRuleProbe(w http.ResponseWriter, userID int64) bool {
	seconds := s.diagnosticRate.retryAfter(userID)
	if seconds == 0 {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	fail(w, http.StatusTooManyRequests, fmt.Sprintf("操作太快，请在 %d 秒后重试", seconds))
	return false
}
