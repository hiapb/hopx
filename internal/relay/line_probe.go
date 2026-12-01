package relay

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-gost/relay"
	"hopx/internal/wire"
)

const (
	lineProbeFeature          = "hopx-probe"
	lineProbeTimeoutFeature   = "hopx-probe-timeout"
	lineProbePrecisionFeature = "hopx-probe-us"
	plainLineProbe            = "timing"
	echoPrefix                = "hopx-probe:"
)

type lineTiming struct {
	request string
	network string
	sent    time.Time
	line    *wire.ProbeStep
	exit    *wire.ProbeStep
}

func newLineTiming(network string, udpEcho bool) *lineTiming {
	timing := &lineTiming{request: plainLineProbe, network: network}
	if network == "udp" && udpEcho {
		timing.request = echoPrefix + rand.Text()
	}
	return timing
}

func (p *lineTiming) applyRoundTrip(line *wire.ProbeStep, ctx context.Context, err error) {
	line.Phase = "line_rtt"
	if p.line != nil {
		line.Status, line.LatencyMS, line.LatencyUS = p.line.Status, p.line.LatencyMS, p.line.LatencyUS
	} else if line.Status != "failed" {
		line.Status, line.LatencyMS, line.LatencyUS = "unknown", 0, 0
		if err != nil && p.sent.IsZero() {
			line.Status = "failed"
			line.TimedOut = errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
		}
	}
}

func (p *lineTiming) applyDial(step *wire.ProbeStep, phase string, err error) {
	step.Phase = phase
	if p.exit != nil {
		step.Status, step.LatencyMS, step.LatencyUS = p.exit.Status, p.exit.LatencyMS, p.exit.LatencyUS
		step.TimedOut = p.exit.TimedOut
	} else if p.line != nil || (!p.sent.IsZero() && err == nil) {
		step.Status = "unknown"
	}
}

func (p *lineTiming) apply(ctx context.Context, trace *wire.RouteTrace, conn net.Conn, started time.Time, err error, requireMeter, metered bool) {
	phase, totalPhase := "exit_dial", "forward_connect"
	if p.network == "udp" {
		phase, totalPhase = "exit_echo", "forward_echo"
	}
	p.applyDial(&trace.Steps[len(trace.Steps)-1], phase, err)
	trace.Total = &wire.ProbeStep{Status: "unknown", Phase: totalPhase}
	if p.request != plainLineProbe {
		if err == nil && (!requireMeter || metered) {
			if p.exit != nil {
				if p.exit.Status == "failed" {
					err = errors.New("exit echo did not succeed")
				}
			} else {
				// Older exit nodes relay the probe as a normal datagram.
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				err = echoProbe(ctx, conn, []byte(p.request))
				stop()
			}
		}
	} else if p.network == "udp" && err == nil {
		// UDP forwarding without a configured echo has no target measurement.
		return
	}
	if err == nil && requireMeter && !metered {
		err = errors.New("relay did not acknowledge metering")
	}
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = context.DeadlineExceeded
	}
	recordProbeStep(trace.Total, started, totalPhase, err)
}

func (c *guard) acknowledgeLineProbe() error {
	response := relay.Response{Version: relay.Version1, Status: relay.StatusOK,
		Features: []relay.Feature{&relay.MetadataFeature{KVs: map[string]string{lineProbeFeature: "ready"}}}}
	_, err := response.WriteTo(c.Conn)
	return err
}

func probeRequested(network, value string) bool {
	return value == plainLineProbe || (network == "udp" && strings.HasPrefix(value, echoPrefix) && len(value) == len(echoPrefix)+26)
}

func readExitTiming(value string) *wire.ProbeStep {
	status, raw, found := strings.Cut(value, ":")
	if !found || (status != "ok" && status != "failed") {
		return nil
	}
	ms, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ms < 0 || ms > 6000 {
		return nil
	}
	return &wire.ProbeStep{Status: status, LatencyMS: ms}
}

func echoProbe(ctx context.Context, conn net.Conn, payload []byte) error {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	reply := make([]byte, len(payload)+1)
	n, err := conn.Read(reply)
	if err == nil && (n != len(payload) || subtle.ConstantTimeCompare(reply[:n], payload) != 1) {
		err = errors.New("UDP echo reply did not match")
	}
	return err
}
