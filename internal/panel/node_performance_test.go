package panel

import (
	"slices"
	"testing"
	"time"

	"hopx/internal/wire"
)

func BenchmarkConfigOneEdit(b *testing.B) {
	base := wire.Config{Revision: "base", Rules: make([]wire.Forward, 5000)}
	for i := range base.Rules {
		base.Rules[i].ID = int64(i + 1)
	}
	next := wire.Config{Revision: "edit", Rules: slices.Clone(base.Rules)}
	next.Rules[2500].Port = 12345
	b.ReportAllocs()
	for b.Loop() {
		delta := configDelta(base, next)
		if delta == nil || len(delta.Rules) != 1 || delta.Rules[0].Port != 12345 {
			b.Fatal("incorrect delta")
		}
	}
}

func BenchmarkNodeStatus(b *testing.B) {
	now := time.Now()
	s := Server{devices: make(map[int64]wire.Device), nodeBandwidth: make(map[int64]*nodeBandwidth)}
	s.nodeStatus.until = now.Add(time.Hour)
	previous := make(map[int64]*wire.Device)
	for id := int64(1); id <= 500; id++ {
		d := wire.Device{ID: id, GroupID: id, Online: true, LastSeen: now}
		s.nodeStatus.groups = append(s.nodeStatus.groups, wire.DeviceGroup{ID: id, Kind: "entry"})
		s.nodeStatus.devices = append(s.nodeStatus.devices, d)
		s.devices[id] = d
		previous[id] = &d
		s.nodeBandwidth[id] = &nodeBandwidth{at: now.Add(time.Millisecond)}
	}
	b.Run("snapshot", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			devices, err := s.visibleNodes(User{ID: 1, Admin: true})
			if err != nil || len(devices) != 500 {
				b.Fatal("missing devices", err)
			}
		}
	})
	b.Run("concurrent", func(b *testing.B) {
		b.ReportAllocs()
		b.SetParallelism(8)
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				devices, err := s.visibleNodes(User{ID: 1, Admin: true})
				if err != nil || len(devices) != 500 {
					b.Error("missing devices", err)
					return
				}
			}
		})
	})
	b.Run("streams", func(b *testing.B) {
		b.ReportAllocs()
		b.SetParallelism(8)
		b.RunParallel(func(pb *testing.PB) {
			var stream nodeStream
			for pb.Next() {
				if err := stream.refresh(&s, User{ID: 1, Admin: true}); err != nil || len(stream.previous) != 500 {
					b.Error("missing devices", err)
					return
				}
			}
		})
	})
	b.Run("single", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			devices, err := s.filteredDevices(User{ID: 1, Admin: true}, 0, 500)
			if err != nil || len(devices) != 1 || devices[0].ID != 500 {
				b.Fatal("missing device", err)
			}
		}
	})
	b.Run("bandwidth", func(b *testing.B) {
		b.ReportAllocs()
		changes := make([]bandwidthEvent, 0, len(previous))
		for b.Loop() {
			stamp := time.Now()
			for _, state := range s.nodeBandwidth {
				state.at = stamp
				state.metrics.InBytes++
			}
			changes = s.bandwidthUpdates(previous, changes[:0])
			if len(changes) != 500 {
				b.Fatal("missing bandwidth updates")
			}
		}
	})
}
