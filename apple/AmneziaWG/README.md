# AmneziaWG inside the satmux tunnel extension

[amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) v3 (AmneziaWG 2.0: Jc/Jmin/Jmax, S1–S4,
H1–H4 ranges, I1–I5) plus a thin glue layer, so the satmux iPhone/Mac extension can carry a second
tunnel to a home AmneziaWG server, for the home network and for networks where satmux is blocked.

- `satmuxawg/tunchan.go`: a TUN device with no kernel interface. The satmux engine injects the
  packets meant for this tunnel (home subnets, or UDP) and gets the answers back through a callback.
- `satmuxawg/bind.go`: two ways to send AmneziaWG's UDP datagrams, switchable at any time without
  dropping the session. **Direct** is an ordinary UDP socket. **Carried** hands each datagram to the
  app, which sends it inside satmux to the server's public address, for planes where UDP is
  blocked. Datagrams arriving either way are always accepted.
- `satmuxawg/config.go`: reads the client `.conf` the Amnezia app or a router exports (wg-quick
  format with the AmneziaWG fields) and turns it into amneziawg-go's settings.
- `cbridge/`: the C interface (`awg_start`, `awg_inject`, `awg_deliver_carried`, `awg_set_carried`,
  `awg_last_handshake`, `awg_info`, `awg_stop`) built as a static library.
  `scripts/build-awg.sh` makes `SatmuxAWG.xcframework` (iOS, simulator, macOS) on a Mac with Go.

Tests (`make awg-test`): config parsing, and a real AmneziaWG 2.0 handshake between two
amneziawg-go devices with packets both ways, first direct, then carried in the same session.

Never commit a real configuration: the private key and the server's obfuscation parameters stay in
the app's keychain.

Use amneziawg-go v3 (module path `github.com/amnezia-vpn/amneziawg-go/v3`, here v3.1.20261116). An
earlier v3.0.0 development commit lost server-to-client packets intermittently when S3/S4 were set.
The test caught it, and with v3.1 it passes repeatedly, including with realistic S3/S4 sizes.
