package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"hopx/internal/wire"
)

func permittedPingAddress(address netip.Addr, publicOnly bool) bool {
	if publicOnly {
		return wire.PublicDestination(address)
	}
	return address.IsGlobalUnicast() || address.IsLoopback()
}

func pingHost(ctx context.Context, task wire.DiagnosticTask) *wire.DiagnosticResult {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", task.PingHost)
	if err != nil {
		return &wire.DiagnosticResult{ID: task.ID, Error: "目标名称解析失败"}
	}
	result := pingResolved(ctx, task, addresses)
	// Only inspect local policy for an administrator after a socket denial.
	// A timeout or an unreachable host never needs a permission repair.
	if result.PingPermissionDenied && !task.PublicOnly && runtime.GOOS == "linux" {
		result.PingPermissionState, result.PingInstance = pingPermissionState()
	}
	return result
}

func pingPermissionState() (state, instance string) {
	account, err := user.Current()
	if err != nil {
		return "", ""
	}
	switch {
	case account.Username == "hopx-node":
		instance = "default"
	case strings.HasPrefix(account.Username, "hx-node-"):
		instance = strings.TrimPrefix(account.Username, "hx-node-")
	}
	data, err := os.ReadFile("/proc/sys/net/ipv4/ping_group_range")
	if err != nil {
		return "", instance
	}
	groups, err := os.Getgroups()
	if err != nil {
		return "", instance
	}
	state, gid := pingGroupPolicy(string(data), append(groups, os.Getegid()))
	if gid == "" {
		return state, instance
	}
	group, err := user.LookupGroup("hopx-ping")
	if err != nil || group.Gid != gid {
		return "restricted", instance
	}
	// GroupIds reads the account database, unlike Getgroups which reads
	// the credentials of this process at its last start.
	ids, err := account.GroupIds()
	if err != nil {
		return "", instance
	}
	if slices.Contains(ids, gid) {
		return "pending", instance
	}
	return "setup", instance
}

func pingGroupPolicy(policy string, groups []int) (state, checkGID string) {
	fields := strings.Fields(policy)
	if len(fields) != 2 {
		return "", ""
	}
	low, errLow := strconv.Atoi(fields[0])
	high, errHigh := strconv.Atoi(fields[1])
	if errLow != nil || errHigh != nil {
		return "", ""
	}
	if low == 1 && high == 0 {
		return "setup", ""
	}
	for _, gid := range groups {
		if gid >= low && gid <= high {
			// A separate container or security policy blocked this socket.
			return "restricted", ""
		}
	}
	if low == high {
		return "", fields[0]
	}
	return "restricted", ""
}

func pingResolved(ctx context.Context, task wire.DiagnosticTask, addresses []netip.Addr) *wire.DiagnosticResult {
	result := &wire.DiagnosticResult{ID: task.ID}
	// A local failure applies to the address family. Try the other family
	// without turning one hostname into a probe of every resolved address.
	var tried [2]bool
	for _, candidate := range addresses {
		address := candidate.Unmap()
		if ctx.Err() != nil {
			result.Error = "Ping 已取消或超时"
			return result
		}
		if !permittedPingAddress(address, task.PublicOnly) {
			continue
		}
		family := 0
		network, bind, protocol := "udp4", "0.0.0.0", 1
		var request, reply icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
		if address.Is6() {
			family = 1
			network, bind, protocol = "udp6", "::", 58
			request, reply = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
		}
		if tried[family] {
			continue
		}
		tried[family] = true
		conn, err := icmp.ListenPacket(network, bind)
		if err != nil {
			if !result.PingPermissionDenied {
				result.PingPermissionDenied = errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
				result.Error = pingLocalError(err)
			}
			continue
		}
		result.PingPermissionDenied = false
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		_ = conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			result.Error = "无法生成诊断请求"
			return result
		}
		frame, err := (&icmp.Message{Type: request, Body: &icmp.Echo{Data: nonce[:]}}).Marshal(nil)
		if err != nil {
			result.Error = "无法构造诊断请求"
			return result
		}
		started := time.Now()
		if _, err = conn.WriteTo(frame, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0))); err != nil {
			result.Error = pingLocalError(err)
			continue
		}
		result.Address = address.String()
		var response [256]byte
		for {
			count, from, err := conn.ReadFrom(response[:])
			if err != nil {
				result.Error = "未收到 Ping 响应"
				return result
			}
			peer, ok := from.(*net.UDPAddr)
			if !ok || peer.AddrPort().Addr().Unmap() != address {
				continue
			}
			msg, err := icmp.ParseMessage(protocol, response[:count])
			if err != nil || msg.Type != reply {
				continue
			}
			if echo, ok := msg.Body.(*icmp.Echo); ok && bytes.Equal(echo.Data, nonce[:]) {
				result.Connected, result.LatencyMS, result.Error = true, time.Since(started).Milliseconds(), ""
				return result
			}
		}
	}
	if result.Error == "" {
		result.Error = "目标没有可探测的 IP 地址"
	}
	return result
}

func pingLocalError(err error) string {
	switch {
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "节点缺少 ICMP Ping 权限"
	case errors.Is(err, syscall.EAFNOSUPPORT), errors.Is(err, syscall.EPROTONOSUPPORT):
		return "节点不支持该 IP 版本的 ICMP Ping"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL):
		return "节点没有可用的网络路由"
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE), errors.Is(err, syscall.ENOBUFS):
		return "节点网络资源不足，请稍后重试"
	default:
		return "节点无法发起 ICMP Ping"
	}
}
