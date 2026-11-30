package wire

import "net/netip"

var tailscaleIPv4 = netip.MustParsePrefix("100.64.0.0/10")
var tailscaleIPv6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

const DefaultOverlayPort = 38473

type OverlayRole string

const (
	OverlayOff   OverlayRole = "off"
	OverlayEntry OverlayRole = "entry"
	OverlayExit  OverlayRole = "exit"
	OverlayBoth  OverlayRole = "both"
)

func TailscaleAddress(value string) bool {
	address, err := netip.ParseAddr(value)
	return err == nil && address.Zone() == "" && (tailscaleIPv4.Contains(address) || tailscaleIPv6.Contains(address))
}

type OverlayStatus struct {
	AcceptMeterV2 bool              `json:"acceptMeterV2,omitempty"`
	Address       string            `json:"address,omitempty"`
	Tailnet       string            `json:"tailnet,omitempty"`
	Hop           *Hop              `json:"hop,omitempty"`
	Error         string            `json:"error,omitempty"`
	Peers         map[string]string `json:"peers,omitempty"`
}

type OverlayRoute struct {
	Ticket     string `json:"ticket"`
	Device     int64  `json:"device,omitempty"`
	Ratio      int64  `json:"ratio"`
	Weight     int    `json:"weight"`
	DirectOnly bool   `json:"directOnly,omitempty"`
}

type OverlayAccess struct {
	Ticket     string   `json:"ticket"`
	Meter      string   `json:"meter"`
	Source     string   `json:"source"`
	Network    string   `json:"network"`
	Targets    []string `json:"targets"`
	PublicOnly bool     `json:"publicOnly,omitempty"`
	Expires    int64    `json:"expires"`
}

func (f Forward) UsesOverlay() bool { return f.OverlayLine || f.Overlay != nil }
