package satmuxawg

import (
	"errors"
	"os"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// ChanTUN is a tun.Device with no kernel interface: the satmux engine pushes packets in with Inject
// (traffic for the home network, or UDP), and packets coming out of the tunnel go to Output.
type ChanTUN struct {
	in     chan []byte
	events chan tun.Event
	mtu    int
	output func(packet []byte)
	once   sync.Once
	closed chan struct{}
}

var ErrClosed = errors.New("satmuxawg: closed")

func NewChanTUN(mtu int, output func(packet []byte)) *ChanTUN {
	t := &ChanTUN{in: make(chan []byte, 1024), events: make(chan tun.Event, 4), mtu: mtu, output: output,
		closed: make(chan struct{})}
	t.events <- tun.EventUp
	return t
}

// Inject hands one IP packet to the tunnel (it is copied). False when the queue is full or closed.
func (t *ChanTUN) Inject(packet []byte) bool {
	p := append([]byte(nil), packet...)
	select {
	case <-t.closed:
		return false
	case t.in <- p:
		return true
	default:
		return false // like a router queue: drop rather than block the engine
	}
}

func (t *ChanTUN) File() *os.File { return nil }

func (t *ChanTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case p := <-t.in:
		n := 0
		sizes[n] = copy(bufs[n][offset:], p)
		n++
		for n < len(bufs) { // drain what is already queued, without waiting
			select {
			case p = <-t.in:
				sizes[n] = copy(bufs[n][offset:], p)
				n++
			default:
				return n, nil
			}
		}
		return n, nil
	}
}

func (t *ChanTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if len(b) > offset {
			t.output(append([]byte(nil), b[offset:]...))
		}
	}
	return len(bufs), nil
}

func (t *ChanTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *ChanTUN) Name() (string, error)    { return "satmux-awg", nil }
func (t *ChanTUN) Events() <-chan tun.Event { return t.events }
func (t *ChanTUN) BatchSize() int           { return 16 }
func (t *ChanTUN) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}
