package node

import (
	"context"
	"net/http"
	"time"

	"hopx/internal/wire"
)

func pollDiagnostics(ctx context.Context, client *http.Client, panel string, identity wire.Identity, tasks chan<- wire.DiagnosticTask) {
	pollClient := *client
	pollClient.Timeout = 25 * time.Second
	var input wire.DiagnosticPoll
	for ctx.Err() == nil {
		var task wire.DiagnosticTask
		started := time.Now()
		err := api(ctx, &pollClient, panel, "/api/node/diagnostic", identity.Token, identity.ID, input, &task)
		if err != nil || task.ID == "" && time.Since(started) < time.Second {
			// Let the heartbeat carry tasks while the extra route is unavailable.
			timer := time.NewTimer(3 * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		input.Received = ""
		if task.ID == "" {
			continue
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case tasks <- task:
			timer.Stop()
			input.Received = task.ID
		case <-timer.C:
			// An ongoing configuration apply or probe can delay the handoff.
		}
	}
}
