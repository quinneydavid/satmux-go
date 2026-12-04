package satmuxawg

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Config is an AmneziaWG client configuration as exported by the Amnezia app or a router (the
// wg-quick format with the AmneziaWG fields). Only what a client needs is kept.
type Config struct {
	PrivateKey string         // base64
	Addresses  []netip.Prefix // the tunnel addresses of this device
	DNS        []string
	MTU        int
	Obfs       map[string]string // jc jmin jmax s1..s4 h1..h4 i1..i5, as given
	Peers      []Peer
}

type Peer struct {
	PublicKey    string // base64
	PresharedKey string // base64, optional
	Endpoint     string // host:port
	AllowedIPs   []netip.Prefix
	Keepalive    int
}

var obfsKeys = map[string]bool{"jc": true, "jmin": true, "jmax": true, "s1": true, "s2": true, "s3": true, "s4": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "i1": true, "i2": true, "i3": true, "i4": true, "i5": true}

// ParseConfig reads the [Interface]/[Peer] text.
func ParseConfig(text string) (*Config, error) {
	c := &Config{Obfs: map[string]string{}}
	section := ""
	var peer *Peer
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				c.Peers = append(c.Peers, Peer{})
				peer = &c.Peers[len(c.Peers)-1]
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %q: not key = value", line)
		}
		key, val := strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section {
		case "interface":
			switch {
			case key == "privatekey":
				c.PrivateKey = val
			case key == "address":
				for _, a := range splitList(val) {
					p, err := netip.ParsePrefix(a)
					if err != nil {
						return nil, fmt.Errorf("Address %q: %w", a, err)
					}
					c.Addresses = append(c.Addresses, p)
				}
			case key == "dns":
				c.DNS = splitList(val)
			case key == "mtu":
				c.MTU, _ = strconv.Atoi(val)
			case obfsKeys[key]:
				c.Obfs[key] = val
			}
		case "peer":
			switch key {
			case "publickey":
				peer.PublicKey = val
			case "presharedkey":
				peer.PresharedKey = val
			case "endpoint":
				peer.Endpoint = val
			case "allowedips":
				for _, a := range splitList(val) {
					p, err := netip.ParsePrefix(a)
					if err != nil {
						return nil, fmt.Errorf("AllowedIPs %q: %w", a, err)
					}
					peer.AllowedIPs = append(peer.AllowedIPs, p)
				}
			case "persistentkeepalive":
				peer.Keepalive, _ = strconv.Atoi(val)
			}
		}
	}
	if c.PrivateKey == "" || len(c.Peers) == 0 || c.Peers[0].PublicKey == "" {
		return nil, fmt.Errorf("not an AmneziaWG/WireGuard client config (needs PrivateKey and a [Peer] with PublicKey)")
	}
	if c.MTU == 0 {
		c.MTU = 1280
	}
	return c, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func b64hex(s string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("not a 32-byte base64 key")
	}
	return hex.EncodeToString(raw), nil
}

// ResolveEndpoint turns the first peer's host:port into an IP:port (names are looked up now).
func (c *Config) ResolveEndpoint() (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(c.Peers[0].Endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("Endpoint %q: %w", c.Peers[0].Endpoint, err)
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("Endpoint port %q", port)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip, uint16(pn)), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("Endpoint %q: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(v4)), uint16(pn)), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("Endpoint %q has no IPv4 address", host)
}

// UAPI renders the amneziawg-go configuration in one piece (keys in hex, device fields first).
func (c *Config) UAPI(endpoint netip.AddrPort) (string, error) {
	dev, err := c.DeviceUAPI()
	if err != nil {
		return "", err
	}
	peers, err := c.PeersUAPI(endpoint)
	if err != nil {
		return "", err
	}
	return dev + peers, nil
}

// DeviceUAPI is the device part: the private key and the AmneziaWG obfuscation. Apply it before
// PeersUAPI, in its own call: a peer added in the same call can start its handshake before the
// obfuscation is in place, and the two ends then disagree on message headers.
func (c *Config) DeviceUAPI() (string, error) {
	var b strings.Builder
	priv, err := b64hex(c.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("PrivateKey: %w", err)
	}
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"} {
		if v, ok := c.Obfs[k]; ok {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
		}
	}
	return b.String(), nil
}

// PeersUAPI is the peer part (replaces all peers).
func (c *Config) PeersUAPI(endpoint netip.AddrPort) (string, error) {
	var b strings.Builder
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		pub, err := b64hex(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("peer PublicKey: %w", err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pub)
		if p.PresharedKey != "" {
			psk, err := b64hex(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("PresharedKey: %w", err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		if i == 0 && endpoint.IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
		}
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String(), nil
}
