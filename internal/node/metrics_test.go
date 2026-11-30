package node

import (
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestNetworkSamplerKeepsReceiveAndTransmitSeparate(t *testing.T) {
	first := time.Now()
	sampler := networkSampler{last: first, counters: map[string]interfaceSample{
		"eth0": {at: first, rx: 20_000_000, tx: 40_000_000},
		"eth1": {at: first, rx: 80_000_000, tx: 30_000_000},
	}}
	var sample wire.Bandwidth
	now := first.Add(time.Second)
	sampler.addInterface(&sample, now, "eth0", 21_000_000, 42_000_000)
	// RX was reset on the second uplink. Its TX increment still counts.
	sampler.addInterface(&sample, now, "eth1", 100, 33_000_000)
	// Adding a new interface adds its counters without treating them as traffic since the last sample.
	sampler.addInterface(&sample, now, "eth2", 500_000_000, 600_000_000)
	if !sample.HasTotals || sample.InBytes != 521_000_100 || sample.OutBytes != 675_000_000 || sample.InMbps != 8 || sample.OutMbps != 40 {
		t.Fatalf("wrong receive/transmit totals or speeds: %+v", sample)
	}
}

func TestDefaultRoutePrefersLowestUsableMetric(t *testing.T) {
	var route defaultRoute
	route.consider("backup", "0003", "100", 10)
	route.consider("disabled", "0000", "1", 10)
	route.consider("reject", "0201", "1", 10)
	route.consider("lo", "0001", "1", 10)
	route.consider("primary", "0003", "20", 10)
	if route.name != "primary" || route.metric != 20 {
		t.Fatalf("wrong default route: %+v", route)
	}
}
