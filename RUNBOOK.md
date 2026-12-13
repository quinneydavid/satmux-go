# Runbook

- **What it does:** satmux ground relay (`satmux.py server`) for inflight-Wi-Fi clients: warm TLS
  carriers on TCP 8444, stream mode (laptop SOCKS5/CONNECT), ground fetch, and packet mode
  (TUN + NAT) for the iOS/iPadOS/macOS VPN apps. Clients: `satmux.py client`, `apple/` apps.
- **Where it runs:** a rented Linux VM near the satellite ground station (not the lab), installed
  by `deploy/ground-relay.sh` as the systemd unit `satmux`, or the Docker image (`Dockerfile`).
  The lab only runs CI. Apple apps are built and uploaded to TestFlight on the Mac mini
  (`scripts/build-apple.sh`).
- **Depends on:** Python 3.9+ (3.11+ recommended), openssl (once, to make the certificate),
  iproute2 + iptables and `/dev/net/tun` for packet mode. No external services.
- **Secrets (names only):** relay keyring `/var/lib/satmux/keyring.txt` (named PSKs), relay key
  `/var/lib/satmux/key.pem`; client profiles (`satmux://…`) contain a PSK. Mac mini: App Store
  Connect API key (`ASC_KEY_PATH`). None are in the repo.
- **Health check:** on the VM `curl -s 127.0.0.1:8445/healthz` → `ok <version>`;
  `curl -s 127.0.0.1:8445/metrics` (carriers, handshakes, drops, bans); `journalctl -u satmux`.
  Stats page: `http://stats.satmux/` through a client, port 8445 on the tunnel gateway (the first address of `--tun-net`) from the apps;
  history in `/var/lib/satmux/stats.json` (delete it to reset).
- **Keys:** add `/opt/satmux/ground-relay.sh add-key <name>`, revoke `… revoke-key <name>`
  (SIGHUP reload, revoked carriers get GOAWAY). A bad keyring edit is refused and old keys stay.
- **Roll back:** check out the previous tag and rerun `deploy/ground-relay.sh remote <vm>`
  (state, keys and certificate are kept, so client profiles keep working).
- **Known issues:** per-address bans (10 bad handshakes a minute → 1 hour) are coarse behind a plane's
  shared NAT (`--max-auth-failures 0` disables them; `systemctl restart satmux` clears active bans). Packet mode is IPv4-only (apps reject IPv6 locally). Changing the relay
  certificate changes the pin: every client needs a new profile.
