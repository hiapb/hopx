package wire

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var tailscaleIPv4 = netip.MustParsePrefix("100.64.0.0/10")
var tailscaleIPv6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

const DefaultOverlayPort = 38473
const LastManagedOverlayPort = 38504

type MeshJoin struct {
	Key string `json:"key"`
}

func MeshDomain(origin string) string {
	origin = strings.TrimSuffix(origin, "/")
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return ""
	}
	digest := sha256.Sum256([]byte(origin))
	return "hopx-" + hex.EncodeToString(digest[:8]) + ".internal"
}

func ProbeExitKey(hop Hop) string {
	sum := sha256.Sum256([]byte(strconv.FormatInt(hop.GroupID, 10) + "\x00" + hop.Addr + "\x00" + hop.ReverseID + "\x00" + hop.Cert))
	return hex.EncodeToString(sum[:8])
}

func ValidMeshKey(key string) bool {
	value, found := strings.CutPrefix(key, "hskey-auth-")
	if !found || len(value) < 32 || len(value) > 100 {
		return false
	}
	for _, c := range value {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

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
