package satmuxawg

import (
	"bufio"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// Tunnel is one AmneziaWG client inside the satmux tunnel extension: the device, its packet queue
// (ChanTUN) and its two ways of sending (SwitchBind).
type Tunnel struct {
	Config   *Config
	Endpoint netip.AddrPort
	TUN      *ChanTUN
	Bind     *SwitchBind
	dev      *device.Device
}

// Start parses the config, resolves the endpoint and brings the device up. `output` receives the
// IP packets that come out of the tunnel (to write to the system); `carriedSend` sends a datagram
// through satmux when carried mode is on (nil: direct only).
func Start(configText string, output func([]byte), carriedSend func([]byte, netip.AddrPort), verbose bool) (*Tunnel, error) {
	cfg, err := ParseConfig(configText)
	if err != nil {
		return nil, err
	}
	ep, err := cfg.ResolveEndpoint()
	if err != nil {
		return nil, err
	}
	devUAPI, err := cfg.DeviceUAPI()
	if err != nil {
		return nil, err
	}
	peerUAPI, err := cfg.PeersUAPI(ep)
	if err != nil {
		return nil, err
	}
	t := &Tunnel{Config: cfg, Endpoint: ep, TUN: NewChanTUN(cfg.MTU, output), Bind: NewSwitchBind()}
	t.Bind.CarriedSend = carriedSend
	level := device.LogLevelError
	if verbose {
		level = device.LogLevelVerbose
	}
	t.dev = device.NewDevice(t.TUN, t.Bind, device.NewLogger(level, "awg: "))
	if err := t.dev.IpcSet(devUAPI); err != nil { // obfuscation first, then the peer (see DeviceUAPI)
		t.dev.Close()
		return nil, fmt.Errorf("configure: %w", err)
	}
	if err := t.dev.IpcSet(peerUAPI); err != nil {
		t.dev.Close()
		return nil, fmt.Errorf("configure peer: %w", err)
	}
	if err := t.dev.Up(); err != nil {
		t.dev.Close()
		return nil, fmt.Errorf("up: %w", err)
	}
	return t, nil
}

func (t *Tunnel) Close() { t.dev.Close() }

// LastHandshake is the time of the newest handshake with the server (zero if none yet). The app
// uses it to tell whether direct UDP works on this network.
func (t *Tunnel) LastHandshake() time.Time {
	text, err := t.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	var sec, nsec int64
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// Routes are the destinations to send into this tunnel (the first peer's AllowedIPs).
func (t *Tunnel) Routes() []netip.Prefix { return t.Config.Peers[0].AllowedIPs }
