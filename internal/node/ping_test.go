package node

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"hopx/internal/wire"
)

func TestPingLocalErrors(t *testing.T) {
	for code, want := range map[syscall.Errno]string{
		syscall.EACCES:       "节点缺少 ICMP Ping 权限",
		syscall.EPERM:        "节点缺少 ICMP Ping 权限",
		syscall.EAFNOSUPPORT: "节点不支持该 IP 版本的 ICMP Ping",
		syscall.ENETUNREACH:  "节点没有可用的网络路由",
		syscall.EMFILE:       "节点网络资源不足，请稍后重试",
	} {
		err := &net.OpError{Op: "write", Err: os.NewSyscallError("socket", code)}
		if got := pingLocalError(err); got != want {
			t.Errorf("%v: got %q, want %q", code, got, want)
		}
	}
}

func TestPingPublicOnly(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", "fe80::1"} {
		result := pingHost(t.Context(), wire.DiagnosticTask{ID: "check", PingHost: host, PublicOnly: true})
		if result.Connected || result.Address != "" || result.Error != "目标没有可探测的 IP 地址" {
			t.Fatalf("%s: %+v", host, result)
		}
	}
}

func TestPingGroupPolicy(t *testing.T) {
	for _, tc := range []struct {
		policy, state, gid string
	}{
		{"1\t0\n", "setup", ""},
		{"996 996", "", "996"},
		{"991 991", "restricted", ""},
		{"0 2147483647", "restricted", ""},
		{"2000 3000", "restricted", ""},
		{"", "", ""},
		{"bad 10", "", ""},
	} {
		state, gid := pingGroupPolicy(tc.policy, []int{995, 991})
		if state != tc.state || gid != tc.gid {
			t.Errorf("%q: got %q/%q, want %q/%q", tc.policy, state, gid, tc.state, tc.gid)
		}
	}
}

// Run in a network-isolated Linux container with ping_group_range set
// explicitly. Ordinary build hosts have no guaranteed ICMP permissions.
func TestPingKernel(t *testing.T) {
	mode := os.Getenv("HOPX_TEST_PING")
	if mode == "" {
		t.Skip("requires an isolated Linux network namespace")
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		result := pingHost(t.Context(), wire.DiagnosticTask{ID: "loopback", PingHost: host})
		if mode == "denied" || mode == "pending" {
			if result.Connected || !result.PingPermissionDenied || result.Address != "" || result.Error != "节点缺少 ICMP Ping 权限" {
				t.Fatalf("%s: %+v", host, result)
			}
			if want := os.Getenv("HOPX_TEST_PING_STATE"); want != "" && result.PingPermissionState != want {
				t.Fatalf("%s: permission state %q, want %q", host, result.PingPermissionState, want)
			}
			if mode == "pending" && result.PingInstance != "edge" {
				t.Fatalf("unexpected instance %q", result.PingInstance)
			}
		} else if !result.Connected || result.Address != host || result.Error != "" {
			t.Fatalf("%s: %+v", host, result)
		}
	}
	if mode == "allowed" {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		result := pingResolved(ctx, wire.DiagnosticTask{}, []netip.Addr{
			netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("127.0.0.1"),
		})
		if !result.Connected || result.Address != "127.0.0.1" || result.Error != "" {
			t.Fatalf("IPv4 fallback: %+v", result)
		}
	}
}
