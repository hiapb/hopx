package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/relay"
	"hopx/internal/wire"
)

const meterFeature = "hopx-meter"

type MeterTarget func(ctx context.Context, ticket string, target net.Conn) (net.Conn, func())

type AuthorizedTarget struct {
	Address, Alternate, Meter string
	Lifetime                  context.Context
}

type AuthorizeTarget func(ctx context.Context, source net.Addr, ticket, network, address string, onAuthorized func() error) (AuthorizedTarget, error)

type meterRouter struct {
	chain.Router
	target    MeterTarget
	authorize AuthorizeTarget
}

type relayGuardKey struct{}

func (r meterRouter) Dial(ctx context.Context, network, address string, options ...chain.DialOption) (net.Conn, error) {
	guard, _ := ctx.Value(relayGuardKey{}).(*guard)
	dialContext := ctx
	var route AuthorizedTarget
	var exitStarted time.Time
	var acknowledge func() error
	if guard != nil && probeRequested(network, guard.lineProbe) {
		var cancel context.CancelFunc
		dialContext, cancel = context.WithTimeout(ctx, 1200*time.Millisecond)
		defer cancel()
		// Acknowledge the authenticated request before DNS or target I/O.
		acknowledge = func() error {
			if err := guard.acknowledgeLineProbe(); err != nil {
				return err
			}
			exitStarted = time.Now()
			return nil
		}
	}
	if r.authorize != nil {
		if guard == nil || guard.ticket == "" {
			return nil, errors.New("overlay authorization required")
		}
		var err error
		route, err = r.authorize(dialContext, guard.RemoteAddr(), guard.ticket, network, address, acknowledge)
		if err != nil {
			if !exitStarted.IsZero() && network == "tcp" {
				guard.recordExitProbe(exitStarted, err)
			}
			return nil, err
		}
		if route.Lifetime == nil || r.target == nil {
			return nil, errors.New("overlay relay policy unavailable")
		}
		dial, cancel := context.WithCancel(dialContext)
		stop := context.AfterFunc(route.Lifetime, cancel)
		defer cancel()
		defer stop()
		if err := route.Lifetime.Err(); err != nil {
			return nil, err
		}
		dialContext, address, guard.ticket = dial, route.Address, route.Meter
	} else if acknowledge != nil {
		if err := acknowledge(); err != nil {
			return nil, err
		}
	}
	first := dialContext
	if route.Alternate != "" {
		var cancel context.CancelFunc
		first, cancel = context.WithTimeout(dialContext, 2*time.Second)
		defer cancel()
	}
	target, err := r.Router.Dial(first, network, address, options...)
	if err != nil && route.Alternate != "" && dialContext.Err() == nil {
		target, err = r.Router.Dial(dialContext, network, route.Alternate, options...)
	}
	if !exitStarted.IsZero() && network == "tcp" {
		guard.recordExitProbe(exitStarted, err)
	}
	probeEcho := !exitStarted.IsZero() && network == "udp" && guard.lineProbe != plainLineProbe
	if err == nil && guard != nil && guard.ticket != "" && r.target != nil {
		meterContext := ctx
		if probeEcho {
			meterContext = dialContext
		}
		target, guard.finishMeter = r.target(meterContext, guard.ticket, target)
		guard.metered = guard.finishMeter != nil
	}
	if err == nil && route.Lifetime != nil {
		if !guard.metered {
			target.Close()
			return nil, errors.New("overlay metering unavailable")
		}
		stop := context.AfterFunc(route.Lifetime, func() { target.Close(); guard.Conn.Close() })
		finish := guard.finishMeter
		guard.finishMeter = func() {
			stop()
			if finish != nil {
				finish()
			}
		}
		if err := route.Lifetime.Err(); err != nil {
			target.Close()
			return nil, err
		}
	}
	if probeEcho {
		started := time.Now()
		probeErr := err
		if err == nil {
			probeErr = echoProbe(dialContext, target, []byte(guard.lineProbe))
			_ = target.SetDeadline(time.Time{})
		}
		guard.recordExitProbe(started, probeErr)
	}
	return target, err
}

func trafficFeature(features []relay.Feature) string {
	return relayFeature(features, meterFeature)
}

func relayFeature(features []relay.Feature, name string) string {
	for _, feature := range features {
		if metadata, ok := feature.(*relay.MetadataFeature); ok {
			if value := metadata.KVs[name]; value != "" {
				return value
			}
		}
	}
	return ""
}

type meterNegotiation struct {
	net.Conn
	ticket           string
	reply            []byte
	checked, metered bool
	timing           *lineTiming
}

func (c *meterNegotiation) Write(p []byte) (int, error) {
	if c.ticket == "" && (c.timing == nil || !c.timing.sent.IsZero()) {
		return c.Conn.Write(p)
	}
	var request relay.Request
	if _, err := request.ReadFrom(bytes.NewReader(p)); err != nil {
		return 0, err
	}
	metadata := make(map[string]string, 2)
	if c.ticket != "" {
		metadata[meterFeature] = c.ticket
	}
	if c.timing != nil {
		metadata[lineProbeFeature] = c.timing.request
		c.timing.sent = time.Now()
	}
	request.Features = append(request.Features, &relay.MetadataFeature{KVs: metadata})
	c.ticket = ""
	if _, err := request.WriteTo(c.Conn); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *meterNegotiation) Read(p []byte) (int, error) {
	if !c.checked {
		c.checked = true
		var response relay.Response
		var header appendWriter
		reader := io.TeeReader(c.Conn, &header)
		if _, err := response.ReadFrom(reader); err != nil {
			return 0, err
		}
		if c.timing != nil && response.Status == relay.StatusOK && relayFeature(response.Features, lineProbeFeature) == "ready" {
			c.timing.line = &wire.ProbeStep{}
			recordProbeStep(c.timing.line, c.timing.sent, "line_rtt", nil)
			response = relay.Response{}
			// The ready frame belongs to the probe, not the connector.
			header = header[:0]
			if _, err := response.ReadFrom(reader); err != nil {
				return 0, err
			}
			c.timing.exit = readExitTiming(relayFeature(response.Features, lineProbeFeature))
			if c.timing.exit != nil {
				precise, _ := strconv.ParseInt(relayFeature(response.Features, lineProbePrecisionFeature), 10, 64)
				if precise > 0 && precise/1000 == c.timing.exit.LatencyMS {
					c.timing.exit.LatencyUS = precise
				}
			}
			if c.timing.exit != nil && c.timing.exit.Status == "failed" {
				c.timing.exit.TimedOut = relayFeature(response.Features, lineProbeTimeoutFeature) == "1"
			}
		}
		c.metered = response.Status == relay.StatusOK && trafficFeature(response.Features) == "1"
		c.reply = header
	}
	if len(c.reply) > 0 {
		n := copy(p, c.reply)
		c.reply = c.reply[n:]
		if len(c.reply) == 0 {
			c.reply = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *guard) Write(p []byte) (int, error) {
	if !c.metered && c.exitTiming == nil {
		return c.Conn.Write(p)
	}
	// GOST writes a complete CONNECT response before starting either data pump.
	metered, timing := c.metered, c.exitTiming
	c.metered, c.exitTiming = false, nil
	var response relay.Response
	if _, err := response.ReadFrom(bytes.NewReader(p)); err != nil {
		return 0, err
	}
	if response.Status != relay.StatusOK && timing == nil {
		return c.Conn.Write(p)
	}
	metadata := make(map[string]string, 2)
	if response.Status == relay.StatusOK && metered {
		metadata[meterFeature] = "1"
	}
	if timing != nil {
		metadata[lineProbeFeature] = timing.Status + ":" + strconv.FormatInt(timing.LatencyMS, 10)
		metadata[lineProbePrecisionFeature] = strconv.FormatInt(timing.LatencyUS, 10)
		if timing.TimedOut {
			metadata[lineProbeTimeoutFeature] = "1"
		}
	}
	response.Features = append(response.Features, &relay.MetadataFeature{KVs: metadata})
	var frame appendWriter
	if _, err := response.WriteTo(&frame); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *guard) recordExitProbe(started time.Time, err error) {
	c.exitTiming = &wire.ProbeStep{}
	recordProbeStep(c.exitTiming, started, "", err)
}
