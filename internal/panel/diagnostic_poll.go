package panel

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"hopx/internal/wire"
)

const (
	diagnosticPollHold  = 20 * time.Second
	diagnosticPollClaim = 2 * time.Second
)

func (s *Server) pollNodeDiagnostic(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.Header.Get("X-Node-ID"), 10, 64)
	credential := bearer(r)
	if id <= 0 || credential == "" || len(credential) > 128 {
		fail(w, http.StatusUnauthorized, "节点凭据无效")
		return
	}
	credentialHash := digest(credential)
	authorized := func() bool {
		var found int
		err := s.db.QueryRowContext(r.Context(), "SELECT 1 FROM devices WHERE id=? AND token=?", id, credentialHash).Scan(&found)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			fail(w, http.StatusUnauthorized, "节点凭据无效")
		case err != nil:
			if r.Context().Err() == nil {
				dbFailure(w, err)
			}
		}
		return err == nil
	}
	if !authorized() {
		return
	}
	var input wire.DiagnosticPoll
	if !decodeLimit(w, r, &input, 256) {
		return
	}

	wake := make(chan struct{}, 1)
	s.mu.Lock()
	if s.diagnosticPolls[id] != nil {
		s.mu.Unlock()
		fail(w, http.StatusConflict, "该节点已有诊断监听")
		return
	}
	if s.diagnosticPolls == nil {
		s.diagnosticPolls = make(map[int64]chan struct{})
	}
	s.diagnosticPolls[id] = wake
	if check := s.diagnostics[id]; check.manual != nil && check.task.ID == input.Received &&
		!check.manual.fastUntil.IsZero() && check.expires.After(time.Now()) &&
		check.manual.scope == ruleProbeSource(check.task.RuleID, credentialHash) {
		check.manual.markDelivered()
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.diagnosticPolls, id)
		s.mu.Unlock()
	}()

	timer := time.NewTimer(diagnosticPollHold)
	defer timer.Stop()
	for {
		now := time.Now()
		s.mu.Lock()
		check := s.diagnostics[id]
		probe := check.manual
		available := probe != nil && probe.scope != "" && check.expires.After(now) && !probe.sent && probe.fastUntil.IsZero() &&
			probe.scope == ruleProbeSource(check.task.RuleID, credentialHash)
		if available {
			probe.fastUntil = now.Add(diagnosticPollClaim)
		}
		s.mu.Unlock()
		if available {
			// The registration can be revoked while the request is parked.
			if authorized() {
				respond(w, http.StatusOK, check.task)
			}
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-wake:
		}
	}
}
