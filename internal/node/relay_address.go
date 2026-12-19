package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"hopx/internal/wire"
)

func autoRelayAddress(ctx context.Context, addresses wire.NodeAddresses, port int, lookup func(context.Context) (netip.Addr, error)) (string, wire.NodeAddresses, error) {
	if ip, _ := netip.ParseAddr(addresses.IPv4); ip.Is4() && wire.PublicDestination(ip) {
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), addresses, nil
	}
	if ip, _ := netip.ParseAddr(addresses.IPv6); ip.Is6() && !ip.Is4In6() && wire.PublicDestination(ip) {
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), addresses, nil
	}
	// NAT hosts may only have private addresses on their interfaces.
	ip, err := lookup(ctx)
	if err != nil || !wire.PublicDestination(ip) {
		return "", addresses, errors.New("未能自动识别公网 IP，可在接入选项中填写自定义连接地址，或使用反向接入")
	}
	ip = ip.Unmap()
	if ip.Is4() {
		addresses.IPv4 = ip.String()
	} else {
		addresses.IPv6 = ip.String()
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), addresses, nil
}

func lookupRelayPublicIP(ctx context.Context) (netip.Addr, error) {
	return lookupPublicIP(ctx, "https://api64.ipify.org")
}

func lookupPublicIPv4(ctx context.Context) (netip.Addr, error) {
	return lookupPublicIP(ctx, "https://api.ipify.org")
}

func lookupPublicIP(ctx context.Context, endpoint string) (netip.Addr, error) {
	// Use a direct HTTPS request whose only purpose is to discover the source IP.
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return lookupPublicIPWithClient(ctx, endpoint, client)
}

func lookupPublicIPWithClient(ctx context.Context, endpoint string, client *http.Client) (netip.Addr, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return netip.Addr{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("IP lookup returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 81))
	if err != nil {
		return netip.Addr{}, err
	}
	if len(body) > 80 {
		return netip.Addr{}, errors.New("invalid public IP lookup response")
	}
	return netip.ParseAddr(strings.TrimSpace(string(body)))
}
