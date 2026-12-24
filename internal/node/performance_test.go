package node

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hopx/internal/wire"
)

type benchmarkConn struct {
	net.Conn
	data *bytes.Reader
}

func BenchmarkMergeOneEdit(b *testing.B) {
	base := wire.Config{Revision: "base", Rules: make([]wire.Forward, 5000)}
	for i := range base.Rules {
		base.Rules[i].ID = int64(i + 1)
	}
	change := wire.ConfigDelta{Base: "base", Revision: "edit", Rules: []wire.Forward{base.Rules[2500]}}
	change.Rules[0].Port = 12345
	b.ReportAllocs()
	for b.Loop() {
		next, err := mergeDelta(base, change)
		if err != nil || len(next.Rules) != 5000 || next.Rules[2500].Port != 12345 || base.Rules[2500].Port != 0 {
			b.Fatal("incorrect delta merge", err)
		}
	}
}

func BenchmarkIdleTraffic(b *testing.B) {
	engine := NewEngine("127.0.0.1", 5000, 5000)
	for id := int64(1); id <= 5000; id++ {
		c := new(counter)
		engine.counters[countKey{id: id}] = c
		engine.activeRules[id] = &ruleRuntime{accounting: c}
	}
	b.ReportAllocs()
	for b.Loop() {
		if len(engine.Traffic()) != 0 || len(engine.counters) != 5000 {
			b.Fatal("unexpected changes to idle counters")
		}
	}
}

func BenchmarkProxyCloseLog(b *testing.B) {
	log := proxyTrafficLog{closed: make(map[int64][2]int64)}
	payload := bytes.Repeat([]byte("hopx_1234 120 340\n"), 1000)
	b.ReportAllocs()
	for b.Loop() {
		log.Write(payload)
	}
	if log.closed[1234][1] != 340000*int64(b.N) {
		b.Fatal("missing closed traffic")
	}
}

func (c benchmarkConn) Read(p []byte) (int, error)  { return c.data.Read(p) }
func (c benchmarkConn) Write(p []byte) (int, error) { return len(p), nil }
func (c benchmarkConn) Close() error                { return nil }

func BenchmarkTCPStream(b *testing.B) {
	for _, size := range []int{128, 4 << 20} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			data := make([]byte, size)
			source := benchmarkConn{data: bytes.NewReader(data)}
			rr := &ruleRuntime{quota: &quotaBook{}}
			billing, _ := rr.billing(false, false)
			var count atomic.Int64
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				source.data.Reset(data)
				rr.copy(b.Context(), benchmarkConn{}, source, billing, &count)
			}
			if count.Load() != int64(b.N)*int64(size) {
				b.Fatal("missing bytes")
			}
		})
	}
}

func BenchmarkForwardAccounting(b *testing.B) {
	for _, managed := range []bool{false, true} {
		b.Run(fmt.Sprintf("managed=%t", managed), func(b *testing.B) {
			key := quotaKey{owner: 1}
			q := &quotaBook{rules: map[quotaKey]bool{key: true}, active: map[quotaKey]*localGrant{
				key: {QuotaGrant: wire.QuotaGrant{Allocated: 1 << 62, Expires: time.Now().Add(time.Hour).Unix()}},
			}}
			rr := &ruleRuntime{quota: q, rule: wire.Forward{Rule: wire.Rule{Owner: 1}, Ratio: 1000, QuotaManaged: managed}}
			billing, _ := rr.billing(false, false)
			var count atomic.Int64
			writer := countedWriter{runtime: rr, billing: billing, Writer: io.Discard, bytes: &count}
			data := make([]byte, 16<<10)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := writer.Write(data); err != nil {
					b.Fatal(err)
				}
			}
			if count.Load() != int64(b.N)*int64(len(data)) || managed && q.active[key].spent != count.Load()*1000 {
				b.Fatal("incorrect accounting")
			}
		})
	}
}

func BenchmarkHeartbeatMetrics(b *testing.B) {
	if runtime.GOOS != "linux" {
		b.Skip("requires Linux procfs")
	}
	for _, n := range []int{0, 4096} {
		b.Run(fmt.Sprintf("extraFDs=%d", n), func(b *testing.B) {
			for range n {
				f, err := os.Open(os.DevNull)
				if err != nil {
					b.Skip(err)
				}
				defer f.Close()
			}
			var s sampler
			s.sample(".")
			b.ReportAllocs()
			for b.Loop() {
				if s.sample(".").FileDescriptors < n {
					b.Fatal("missing descriptors")
				}
			}
		})
	}
}

func BenchmarkHAProxySample(b *testing.B) {
	socket := b.TempDir() + "/stats"
	listener, err := net.Listen("unix", socket)
	if err != nil {
		b.Fatal(err)
	}
	defer listener.Close()
	p := proxyProcess{socket: socket, counters: make(map[int64]*counter), last: make(map[int64][2]int64)}
	var stats, frontends strings.Builder
	header := "# pxname,svname,bin,bout,scur" + strings.Repeat(",field", 90)
	fmt.Fprintln(&stats, header)
	fmt.Fprintln(&frontends, header)
	for id := int64(1); id <= 1000; id++ {
		p.counters[id] = &counter{}
		for _, name := range []string{"FRONTEND", "server", "BACKEND"} {
			row := fmt.Sprintf("hopx_%d,%s,100,200,1%s\n", id, name, strings.Repeat(",0", 90))
			stats.WriteString(row)
			if name == "FRONTEND" {
				frontends.WriteString(row)
			}
		}
	}
	data, filtered := []byte(stats.String()), []byte(frontends.String())
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			command, _ := bufio.NewReader(conn).ReadString('\n')
			switch command {
			case "show stat -1 1 -1\n":
				conn.Write(filtered)
			case "show stat\n":
				conn.Write(data)
			}
			conn.Close()
		}
	}()
	b.ReportAllocs()
	for b.Loop() {
		if active, err := p.sample(); err != nil || active != 1000 {
			b.Fatalf("active=%d err=%v", active, err)
		}
	}
	if p.counters[1000].in.Load() != 100 || p.counters[1000].out.Load() != 200 {
		b.Fatal("repeated samples must not inflate counters")
	}
}
