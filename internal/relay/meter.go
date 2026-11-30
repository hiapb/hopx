package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/relay"
)

const meterFeature = "hopx-meter"

type MeterTarget func(ctx context.Context, ticket string, target net.Conn) (net.Conn, func())

type AuthorizedTarget struct {
	Address, Alternate, Meter string
	Lifetime                  context.Context
}

type AuthorizeTarget func(ctx context.Context, source net.Addr, ticket, network, address string) (AuthorizedTarget, error)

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
	if r.authorize != nil {
		if guard == nil || guard.ticket == "" {
			return nil, errors.New("overlay authorization required")
		}
		var err error
		route, err = r.authorize(ctx, guard.RemoteAddr(), guard.ticket, network, address)
		if err != nil {
			return nil, err
		}
		if route.Lifetime == nil || r.target == nil {
			return nil, errors.New("overlay relay policy unavailable")
		}
		dial, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(route.Lifetime, cancel)
		defer cancel()
		defer stop()
		if err := route.Lifetime.Err(); err != nil {
			return nil, err
		}
		dialContext, address, guard.ticket = dial, route.Address, route.Meter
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
	if err == nil && guard != nil && guard.ticket != "" && r.target != nil {
		target, guard.finishMeter = r.target(ctx, guard.ticket, target)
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
	return target, err
}

func trafficFeature(features []relay.Feature) string {
	for _, feature := range features {
		if metadata, ok := feature.(*relay.MetadataFeature); ok {
			if value := metadata.KVs[meterFeature]; value != "" {
				return value
			}
		}
	}
	return ""
}

type meterNegotiation struct {
	net.Conn
	ticket           string
	reply            bytes.Reader
	checked, metered bool
}

func (c *meterNegotiation) Write(p []byte) (int, error) {
	if c.ticket == "" {
		return c.Conn.Write(p)
	}
	var request relay.Request
	if _, err := request.ReadFrom(bytes.NewReader(p)); err != nil {
		return 0, err
	}
	request.Features = append(request.Features, &relay.MetadataFeature{KVs: map[string]string{meterFeature: c.ticket}})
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
		if _, err := response.ReadFrom(c.Conn); err != nil {
			return 0, err
		}
		c.metered = response.Status == relay.StatusOK && trafficFeature(response.Features) == "1"
		var header appendWriter
		if _, err := response.WriteTo(&header); err != nil {
			return 0, err
		}
		c.reply.Reset(header)
	}
	if c.reply.Len() > 0 {
		return c.reply.Read(p)
	}
	return c.Conn.Read(p)
}

func (c *guard) Write(p []byte) (int, error) {
	if !c.metered {
		return c.Conn.Write(p)
	}
	// GOST writes a complete CONNECT response before starting either data pump.
	c.metered = false
	var response relay.Response
	if _, err := response.ReadFrom(bytes.NewReader(p)); err != nil {
		return 0, err
	}
	if response.Status != relay.StatusOK {
		return c.Conn.Write(p)
	}
	response.Features = append(response.Features, &relay.MetadataFeature{KVs: map[string]string{meterFeature: "1"}})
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
