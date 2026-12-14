// Package main is the C interface of satmuxawg for the satmux tunnel extension (Swift) and the
// Android app. Apple: a static library, go build -buildmode=c-archive (scripts/build-awg.sh makes
// the xcframework). Android: a shared library, go build -buildmode=c-shared
// (scripts/build-awg-android.sh makes libsatmuxawg.so for each ABI).
package main

/*
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
typedef void (*awg_output_fn)(void *ctx, const uint8_t *packet, size_t len);
typedef void (*awg_carried_fn)(void *ctx, const uint8_t *data, size_t len, const char *ip, uint16_t port);
static void awg_call_output(awg_output_fn f, void *ctx, const uint8_t *p, size_t n) { f(ctx, p, n); }
static void awg_call_carried(awg_carried_fn f, void *ctx, const uint8_t *p, size_t n, const char *ip, uint16_t port) {
	f(ctx, p, n, ip, port);
}
*/
import "C"

import (
	"net/netip"
	"strings"
	"sync"
	"unsafe"

	"github.com/quinneydavid/satmux-go/apple/AmneziaWG/satmuxawg"
)

var (
	mu      sync.Mutex
	tunnels       = map[C.int]*satmuxawg.Tunnel{}
	nextID  C.int = 1
)

func get(h C.int) *satmuxawg.Tunnel {
	mu.Lock()
	defer mu.Unlock()
	return tunnels[h]
}

// awg_start brings up a tunnel from an AmneziaWG client config. Returns a handle > 0, or 0 with
// *err set (free it with awg_free). output gets packets out of the tunnel; carried (may be NULL)
// gets datagrams to send through satmux when carried mode is on. ctx is passed back unchanged.
//
//export awg_start
func awg_start(config *C.char, output C.awg_output_fn, carried C.awg_carried_fn, ctx unsafe.Pointer, err **C.char) C.int {
	out := func(p []byte) {
		if len(p) > 0 {
			C.awg_call_output(output, ctx, (*C.uint8_t)(unsafe.Pointer(&p[0])), C.size_t(len(p)))
		}
	}
	var send func([]byte, netip.AddrPort)
	if carried != nil {
		send = func(d []byte, to netip.AddrPort) {
			if len(d) == 0 {
				return
			}
			ip := C.CString(to.Addr().String())
			C.awg_call_carried(carried, ctx, (*C.uint8_t)(unsafe.Pointer(&d[0])), C.size_t(len(d)), ip, C.uint16_t(to.Port()))
			C.free(unsafe.Pointer(ip))
		}
	}
	t, e := satmuxawg.Start(C.GoString(config), out, send, false)
	if e != nil {
		if err != nil {
			*err = C.CString(e.Error())
		}
		return 0
	}
	mu.Lock()
	h := nextID
	nextID++
	tunnels[h] = t
	mu.Unlock()
	return h
}

// awg_inject hands one IP packet (from the system, for a tunnel route) to the tunnel. 1 = queued.
//
//export awg_inject
func awg_inject(h C.int, packet *C.uint8_t, n C.size_t) C.int {
	t := get(h)
	if t == nil || n == 0 {
		return 0
	}
	if t.TUN.Inject(C.GoBytes(unsafe.Pointer(packet), C.int(n))) {
		return 1
	}
	return 0
}

// awg_deliver_carried hands a datagram that came back through satmux (from ip:port) to the tunnel.
//
//export awg_deliver_carried
func awg_deliver_carried(h C.int, data *C.uint8_t, n C.size_t, ip *C.char, port C.uint16_t) C.int {
	t := get(h)
	addr, e := netip.ParseAddr(C.GoString(ip))
	if t == nil || e != nil || n == 0 {
		return 0
	}
	if t.Bind.DeliverCarried(C.GoBytes(unsafe.Pointer(data), C.int(n)), netip.AddrPortFrom(addr, uint16(port))) {
		return 1
	}
	return 0
}

// awg_set_carried picks the sending path: 1 = through satmux, 0 = direct UDP.
//
//export awg_set_carried
func awg_set_carried(h C.int, on C.int) {
	if t := get(h); t != nil {
		t.Bind.SetCarried(on != 0)
	}
}

// awg_last_handshake returns the newest handshake as Unix seconds (0: none yet).
//
//export awg_last_handshake
func awg_last_handshake(h C.int) C.int64_t {
	t := get(h)
	if t == nil {
		return 0
	}
	hs := t.LastHandshake()
	if hs.IsZero() {
		return 0
	}
	return C.int64_t(hs.Unix())
}

// awg_listen_port returns the local UDP port of the direct socket (0: not open).
//
//export awg_listen_port
func awg_listen_port(h C.int) C.int {
	t := get(h)
	if t == nil {
		return 0
	}
	return C.int(t.Bind.Port())
}

// awg_endpoint returns the server's "ip:port" (free with awg_free).
//
//export awg_endpoint
func awg_endpoint(h C.int) *C.char {
	t := get(h)
	if t == nil {
		return nil
	}
	return C.CString(t.Endpoint.String())
}

// awg_info returns "addresses|routes|dns|mtu", each a comma list (free with awg_free).
//
//export awg_info
func awg_info(h C.int) *C.char {
	t := get(h)
	if t == nil {
		return nil
	}
	join := func(ps []netip.Prefix) string {
		s := make([]string, len(ps))
		for i, p := range ps {
			s[i] = p.String()
		}
		return strings.Join(s, ",")
	}
	info := join(t.Config.Addresses) + "|" + join(t.Routes()) + "|" + strings.Join(t.Config.DNS, ",") + "|" +
		itoa(t.Config.MTU)
	return C.CString(info)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// awg_stop closes the tunnel.
//
//export awg_stop
func awg_stop(h C.int) {
	mu.Lock()
	t := tunnels[h]
	delete(tunnels, h)
	mu.Unlock()
	if t != nil {
		t.Close()
	}
}

//export awg_free
func awg_free(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
