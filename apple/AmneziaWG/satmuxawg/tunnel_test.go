package satmuxawg

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"golang.org/x/crypto/curve25519"
)

func keypair(t *testing.T) (priv, pub string) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(p)
}

// AmneziaWG 2.0 style obfuscation, the same on both ends (synthetic values, not anyone's real ones)
const obfs = "Jc = 3\nJmin = 10\nJmax = 50\nS1 = 20\nS2 = 30\nS3 = 11\nS4 = 7\n" +
	"H1 = 1000-2000\nH2 = 3000-4000\nH3 = 5000-6000\nH4 = 7000-8000\n"

func ipv4UDP(src, dst [4]byte, payload string) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], src[:])
	copy(p[16:], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(p[20:], 40000)
	binary.BigEndian.PutUint16(p[22:], 9)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	copy(p[28:], payload)
	return p
}

// server: a plain amneziawg-go device on 127.0.0.1 (the home server's role)
func startServer(t *testing.T, srvPriv, cliPub string) (out chan []byte, tunDev *ChanTUN, port int) {
	out = make(chan []byte, 64)
	tunDev = NewChanTUN(1280, func(p []byte) { out <- p })
	dev := device.NewDevice(tunDev, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "srv: "))
	t.Cleanup(dev.Close)
	cfg, err := ParseConfig("[Interface]\nPrivateKey = " + srvPriv + "\n" + obfs +
		"[Peer]\nPublicKey = " + cliPub + "\nAllowedIPs = 198.51.100.2/32\n")
	if err != nil {
		t.Fatal(err)
	}
	devUAPI, _ := cfg.DeviceUAPI()
	peerUAPI, _ := cfg.PeersUAPI(netip.AddrPort{})
	l, _ := net.ListenPacket("udp4", "127.0.0.1:0") // pick a free port
	port = l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	if err := dev.IpcSet(devUAPI + fmt.Sprintf("listen_port=%d\n", port)); err != nil {
		t.Fatal(err)
	}
	if err := dev.IpcSet(peerUAPI); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return out, tunDev, port
}

func clientConfig(cliPriv, srvPub string, port int) string {
	return "[Interface]\nPrivateKey = " + cliPriv + "\nAddress = 198.51.100.2/32\nDNS = 198.51.100.1\n" + obfs +
		"[Peer]\nPublicKey = " + srvPub + fmt.Sprintf("\nEndpoint = 127.0.0.1:%d\n", port) +
		"AllowedIPs = 198.51.100.0/24, 203.0.113.0/24\nPersistentKeepalive = 25\n"
}

func waitPacket(t *testing.T, ch chan []byte, want string) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case p := <-ch:
			if strings.HasSuffix(string(p), want) {
				return
			}
		case <-deadline:
			t.Fatalf("packet %q never arrived", want)
		}
	}
}

func TestParseConfigAndUAPI(t *testing.T) {
	priv, pub := keypair(t)
	cfg, err := ParseConfig(clientConfig(priv, pub, 51820))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MTU != 1280 || len(cfg.Addresses) != 1 || cfg.Obfs["h1"] != "1000-2000" || cfg.Obfs["s3"] != "11" {
		t.Fatalf("parsed %+v", cfg)
	}
	ep, _ := cfg.ResolveEndpoint()
	uapi, err := cfg.UAPI(ep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"jc=3\n", "s4=7\n", "h4=7000-8000\n", "endpoint=127.0.0.1:51820\n",
		"allowed_ip=203.0.113.0/24\n", "persistent_keepalive_interval=25\n"} {
		if !strings.Contains(uapi, want) {
			t.Errorf("UAPI lacks %q", want)
		}
	}
	if strings.Contains(uapi, priv) {
		t.Error("keys must be hex in UAPI, not base64")
	}
	if _, err := ParseConfig("[Interface]\nAddress = 192.0.2.2/32\n"); err == nil {
		t.Error("a config without keys must be refused")
	}
}

func TestDirectAndCarriedBothReachTheServer(t *testing.T) {
	srvPriv, srvPub := keypair(t)
	cliPriv, cliPub := keypair(t)
	srvOut, srvTUN, port := startServer(t, srvPriv, cliPub)

	// carried mode: the app would wrap each datagram in a UDP packet inside satmux; here a plain
	// socket stands in for that path (and brings the answers back with DeliverCarried)
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var tnl *Tunnel
	carried := func(d []byte, to netip.AddrPort) { relay.WriteTo(d, net.UDPAddrFromAddrPort(to)) }
	cliOut := make(chan []byte, 64)
	tnl, err = Start(clientConfig(cliPriv, srvPub, port), func(p []byte) { cliOut <- p }, carried, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tnl.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := relay.ReadFrom(buf)
			if err != nil {
				return
			}
			tnl.Bind.DeliverCarried(buf[:n], from.(*net.UDPAddr).AddrPort())
		}
	}()

	// 1. direct
	tnl.TUN.Inject(ipv4UDP([4]byte{198, 51, 100, 2}, [4]byte{198, 51, 100, 1}, "direct-up"))
	waitPacket(t, srvOut, "direct-up")
	if tnl.LastHandshake().IsZero() {
		t.Error("a handshake should be recorded")
	}
	if tnl.Bind.Port() == 0 {
		t.Error("the direct socket's port should be known")
	}
	srvTUN.Inject(ipv4UDP([4]byte{198, 51, 100, 1}, [4]byte{198, 51, 100, 2}, "direct-down"))
	waitPacket(t, cliOut, "direct-down")

	// 2. carried: same session, datagrams now go through the "satmux" path
	tnl.Bind.SetCarried(true)
	tnl.TUN.Inject(ipv4UDP([4]byte{198, 51, 100, 2}, [4]byte{198, 51, 100, 1}, "carried-up"))
	waitPacket(t, srvOut, "carried-up")
	srvTUN.Inject(ipv4UDP([4]byte{198, 51, 100, 1}, [4]byte{198, 51, 100, 2}, "carried-down"))
	waitPacket(t, cliOut, "carried-down")

	if got := tnl.Routes(); len(got) != 2 || got[1].String() != "203.0.113.0/24" {
		t.Errorf("routes %v", got)
	}
}
