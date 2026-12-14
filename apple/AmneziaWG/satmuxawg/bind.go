package satmuxawg

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// SwitchBind sends AmneziaWG's UDP datagrams either directly (a normal UDP socket: hotels, home
// network, censored networks) or carried: handed to CarriedSend, which the app turns into a UDP
// packet inside satmux to the server's public address (planes, where UDP is blocked). Datagrams
// arriving either way are accepted at all times, so switching never drops the session.
type SwitchBind struct {
	direct      conn.Bind
	carried     atomic.Bool
	CarriedSend func(datagram []byte, to netip.AddrPort)
	inbox       chan carriedPacket
	mu          sync.Mutex
	open        bool
	closed      chan struct{}
	port        atomic.Uint32
}

type carriedPacket struct {
	data []byte
	from netip.AddrPort
}

func NewSwitchBind() *SwitchBind {
	return &SwitchBind{direct: conn.NewStdNetBind(), inbox: make(chan carriedPacket, 256)}
}

// SetCarried picks the sending path (true: through satmux).
func (b *SwitchBind) SetCarried(on bool) { b.carried.Store(on) }
func (b *SwitchBind) Carried() bool      { return b.carried.Load() }

// Port is the local UDP port of the direct socket (0 before it opens).
func (b *SwitchBind) Port() uint16 { return uint16(b.port.Load()) }

// DeliverCarried hands a datagram that came back through satmux to AmneziaWG.
func (b *SwitchBind) DeliverCarried(data []byte, from netip.AddrPort) bool {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed == nil {
		return false
	}
	select {
	case <-closed:
		return false
	case b.inbox <- carriedPacket{append([]byte(nil), data...), from}:
		return true
	default:
		return false
	}
}

func (b *SwitchBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.direct.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.port.Store(uint32(actual))
	b.mu.Lock()
	b.open = true
	b.closed = make(chan struct{})
	closed := b.closed
	b.mu.Unlock()
	recvCarried := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case p := <-b.inbox:
			ep, err := b.direct.ParseEndpoint(p.from.String())
			if err != nil {
				return 0, nil
			}
			sizes[0] = copy(packets[0], p.data)
			eps[0] = ep
			return 1, nil
		}
	}
	return append(fns, recvCarried), actual, nil
}

func (b *SwitchBind) Close() error {
	b.mu.Lock()
	if b.open {
		close(b.closed)
		b.open = false
	}
	b.mu.Unlock()
	return b.direct.Close()
}

func (b *SwitchBind) SetMark(mark uint32) error { return b.direct.SetMark(mark) }

func (b *SwitchBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if !b.carried.Load() || b.CarriedSend == nil {
		return b.direct.Send(bufs, ep)
	}
	to, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil {
		return err
	}
	for _, buf := range bufs {
		b.CarriedSend(append([]byte(nil), buf...), to)
	}
	return nil
}

func (b *SwitchBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.direct.ParseEndpoint(s) }
func (b *SwitchBind) BatchSize() int                                { return b.direct.BatchSize() }
