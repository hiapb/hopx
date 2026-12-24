package node

import (
	"bufio"
	"context"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"hopx/internal/wire"
)

func startBandwidthReporting(parent context.Context, client *http.Client, panel, iface string, identity wire.Identity) context.CancelFunc {
	ctx, cancel := context.WithCancel(parent)
	go reportBandwidth(ctx, client, panel, iface, identity)
	return cancel
}

func reportBandwidth(ctx context.Context, client *http.Client, panel, iface string, identity wire.Identity) {
	sampler := networkSampler{iface: iface}
	sampler.sample()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			metrics := sampler.sample()
			if metrics.HasTotals {
				request, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
				_ = api(request, client, panel, "/api/node/bandwidth", identity.Token, identity.ID, metrics, nil)
				cancel()
			}
		}
	}
}

type sampler struct {
	cpuTotal, cpuIdle uint64
	cpu               wire.CPUDetails
	cpuDetailsRefresh time.Time
	network           networkSampler
	proc              procReader
}

func (s *sampler) cpuDetails() wire.CPUDetails {
	if s.cpu.LogicalCPUs == 0 {
		s.cpu.LogicalCPUs = runtime.NumCPU()
		s.proc.lines("/proc/cpuinfo", func(f []string) bool {
			if len(f) > 3 && f[0] == "model" && f[1] == "name" && f[2] == ":" {
				s.cpu.Model = strings.Join(f[3:], " ")
				return true
			}
			if len(f) > 2 && f[0] == "Hardware" && f[1] == ":" {
				s.cpu.Model = strings.Join(f[2:], " ")
			}
			return false
		})
	}
	if now := time.Now(); !now.Before(s.cpuDetailsRefresh) {
		s.cpuDetailsRefresh = now.Add(30 * time.Second)
		s.cpu.LoadAverage = ""
		s.proc.lines("/proc/loadavg", func(f []string) bool {
			if len(f) >= 3 {
				s.cpu.LoadAverage = strings.Join(f[:3], " / ")
			}
			return true
		})
		s.cpu.Processes = processCount()
	}
	return s.cpu
}

func processCount() int {
	proc, err := os.Open("/proc")
	if err != nil {
		return 0
	}
	defer proc.Close()
	count := 0
	for {
		names, err := proc.Readdirnames(128)
		for _, name := range names {
			if number(name) > 0 {
				count++
			}
		}
		if err != nil {
			return count
		}
	}
}

type networkSampler struct {
	iface      string
	defaultNIC [2]string
	refreshAt  time.Time
	last       time.Time
	counters   map[string]interfaceSample
	proc       procReader
}

type interfaceSample struct {
	at     time.Time
	rx, tx int64
}

type defaultRoute struct {
	name   string
	metric uint64
}

func (r *defaultRoute) consider(name, flags, metric string, metricBase int) {
	bits, err := strconv.ParseUint(flags, 16, 32)
	if err != nil || bits&1 == 0 || bits&0x200 != 0 || name == "lo" {
		return
	}
	priority, err := strconv.ParseUint(metric, metricBase, 32)
	if err == nil && (r.name == "" || priority < r.metric) {
		r.name, r.metric = name, priority
	}
}

func number(v string) uint64 { n, _ := strconv.ParseUint(v, 10, 64); return n }

type procReader struct {
	buffer [4096]byte
}

func (r *procReader) lines(path string, done func([]string) bool) {
	file, e := os.Open(path)
	if e != nil {
		return
	}
	defer file.Close()
	scan := bufio.NewScanner(file)
	scan.Buffer(r.buffer[:], bufio.MaxScanTokenSize)
	var fieldsBuffer [32]string
	for scan.Scan() {
		fields := fieldsBuffer[:0]
		for field := range strings.FieldsSeq(scan.Text()) {
			fields = append(fields, field)
		}
		if len(fields) > 0 && done(fields) {
			return
		}
	}
}

func descriptorCount() int {
	// Recent Linux kernels expose the open FD count as the directory size.
	// Stat does not open a descriptor, so it needs no adjustment.
	const path = "/proc/self/fd"
	var stat unix.Stat_t
	if unix.Stat(path, &stat) == nil && stat.Size > 0 {
		return int(stat.Size)
	}
	dir, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer dir.Close()
	count := -1 // exclude the directory itself
	for {
		names, err := dir.Readdirnames(256)
		count += len(names)
		if err != nil {
			return max(0, count)
		}
	}
}

func (s *sampler) sample(dir string) wire.Metrics {
	var m wire.Metrics
	m.FileDescriptors = descriptorCount()
	var limit unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &limit) == nil {
		m.FileLimit = limit.Cur
	}
	s.proc.lines("/proc/stat", func(f []string) bool {
		if f[0] != "cpu" || len(f) < 6 {
			return false
		}
		var total uint64
		for _, v := range f[1:min(len(f), 9)] {
			total += number(v)
		}
		idle := number(f[4]) + number(f[5])
		if s.cpuTotal > 0 && total > s.cpuTotal && idle >= s.cpuIdle {
			m.CPU = clamp(100 * (1 - float64(idle-s.cpuIdle)/float64(total-s.cpuTotal)))
		}
		s.cpuTotal, s.cpuIdle = total, idle
		return true
	})
	var mem, free uint64
	var hasAvailable bool
	s.proc.lines("/proc/meminfo", func(f []string) bool {
		if len(f) < 2 {
			return false
		}
		switch f[0] {
		case "MemTotal:":
			mem = number(f[1])
		case "MemAvailable:":
			free = number(f[1])
			hasAvailable = true
		}
		return mem > 0 && hasAvailable
	})
	if mem > 0 && hasAvailable && free <= mem {
		m.RAM = 100 * float64(mem-free) / float64(mem)
		m.MemoryBytes = wire.ResourceBytes{Used: (mem - free) * 1024, Total: mem * 1024}
	}
	s.proc.lines("/proc/self/status", func(f []string) bool {
		if len(f) > 1 && f[0] == "VmRSS:" {
			m.RSS = int64(number(f[1]) * 1024)
			return true
		}
		return false
	})
	raw, _ := os.ReadFile("/proc/uptime")
	if values := strings.Fields(string(raw)); len(values) > 0 {
		seconds, _ := strconv.ParseFloat(values[0], 64)
		m.Uptime = int64(seconds)
	}
	m.Bandwidth = s.network.sample()
	m.CPUDetails = s.cpuDetails()
	m.DiskBytes = diskUsage(dir)
	if m.DiskBytes.Total > 0 {
		m.Disk = 100 * float64(m.DiskBytes.Used) / float64(m.DiskBytes.Total)
	}
	return m
}

func (s *networkSampler) sample() wire.Bandwidth {
	now := time.Now()
	if s.iface == "" && !now.Before(s.refreshAt) {
		var ipv4, ipv6 defaultRoute
		s.proc.lines("/proc/net/route", func(f []string) bool {
			if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
				ipv4.consider(f[0], f[3], f[6], 10)
			}
			return false
		})
		s.proc.lines("/proc/net/ipv6_route", func(f []string) bool {
			if len(f) >= 10 && f[0] == "00000000000000000000000000000000" && f[1] == "00" && f[3] == "00" {
				ipv6.consider(f[9], f[8], f[5], 16)
			}
			return false
		})
		s.defaultNIC = [2]string{ipv4.name, ipv6.name}
		s.refreshAt = now.Add(30 * time.Second)
	}
	var sample wire.Bandwidth
	if s.counters == nil {
		s.counters = make(map[string]interfaceSample)
	}
	s.proc.lines("/proc/net/dev", func(f []string) bool {
		if len(f) < 10 || !strings.HasSuffix(f[0], ":") {
			return false
		}
		nic := strings.TrimSuffix(f[0], ":")
		if nic == "lo" {
			return false
		}
		if s.iface != "" {
			selected := false
			for name := range strings.SplitSeq(s.iface, ",") {
				if strings.TrimSpace(name) == nic {
					selected = true
					break
				}
			}
			if !selected {
				return false
			}
		} else if (s.defaultNIC[0] != "" || s.defaultNIC[1] != "") && nic != s.defaultNIC[0] && nic != s.defaultNIC[1] {
			return false
		}
		rx, rxErr := strconv.ParseInt(f[1], 10, 64)
		tx, txErr := strconv.ParseInt(f[9], 10, 64)
		if rxErr == nil && txErr == nil && rx >= 0 && tx >= 0 {
			s.addInterface(&sample, now, nic, rx, tx)
		}
		return false
	})
	for nic, counter := range s.counters {
		if counter.at != now {
			delete(s.counters, nic)
		}
	}
	s.last = now
	return sample
}

func (s *networkSampler) addInterface(sample *wire.Bandwidth, now time.Time, nic string, rx, tx int64) {
	sample.HasTotals = true
	sample.InBytes += rx
	sample.OutBytes += tx
	if previous, ok := s.counters[nic]; ok && previous.at == s.last && now.After(previous.at) {
		seconds := now.Sub(previous.at).Seconds()
		sample.InMbps += float64(max(0, rx-previous.rx)) * 8 / 1e6 / seconds
		sample.OutMbps += float64(max(0, tx-previous.tx)) * 8 / 1e6 / seconds
	}
	s.counters[nic] = interfaceSample{at: now, rx: rx, tx: tx}
}

func clamp(v float64) float64 { return min(100, max(0, v)) }
