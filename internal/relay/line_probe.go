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
	lineProbeFeature        = "hopx-probe"
	lineProbeTimeoutFeature = "hopx-probe-timeout"
	plainLineProbe          = "timing"
	echoPrefix              = "hopx-probe:"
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

func (p *lineTiming) apply(ctx context.Context, trace *wire.RouteTrace, conn net.Conn, started time.Time, err error, metered bool) {
	line, target := &trace.Steps[0], &trace.Steps[1]
	line.Phase = "line_rtt"
	if p.line != nil {
		line.Status, line.LatencyMS = p.line.Status, p.line.LatencyMS
	} else if line.Status != "failed" {
		line.Status, line.LatencyMS = "unknown", 0
	}
	*target = wire.ProbeStep{Status: "skipped", Phase: "exit_dial"}
	if p.network == "udp" {
		target.Phase = "exit_echo"
	}
	if p.exit != nil {
		target.Status, target.LatencyMS = p.exit.Status, p.exit.LatencyMS
		target.TimedOut = p.exit.TimedOut
	} else if line.Status != "failed" {
		target.Status = "unknown"
	}
	trace.Total = &wire.ProbeStep{Status: "unknown"}
	if p.request != plainLineProbe {
		trace.Total.Phase = "forward_echo"
		if err == nil && metered {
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
	} else {
		// UDP forwarding without a configured echo has no target measurement.
		if p.network == "udp" {
			trace.Total.Phase = "forward_echo"
			return
		}
		trace.Total.Phase = "forward_connect"
	}
	if err == nil && !metered {
		err = errors.New("relay did not acknowledge metering")
	}
	recordProbeStep(trace.Total, started, trace.Total.Phase, err)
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
