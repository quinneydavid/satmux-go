# Privacy

satmux go has no accounts and no company servers. The apps talk only to the servers you run: your
relay, your cloud regions, and your AmneziaWG server, plus 1.1.1.1 to look up a region's address while it
starts. No data is sent to the developers or to any analytics,
advertising or crash-reporting service.

## Summary

| Where | What | How long |
|---|---|---|
| Device (keychain) | Satmux profile (device key), AmneziaWG profile (private key) | until removed in the app |
| Device (app storage) | settings, trusted Wi-Fi names, last region list, last 40 lines of the activity log | until the app is deleted |
| Device (keychain, widgets) | connected or not, place ("Home" or a region's city), round trip | until the next change |
| Relay (`/var/lib/satmux`) | keyring (derived keys per device name), certificate, per-minute counters, city-level exit points | counters 24 hours; keys until satmuxctl removes them |
| satmuxctl (data directory) | device names and keys, signing key, region certificates, settings incl. Cloudflare/Vultr keys | until you delete them |
| IP-location service (ipinfo.io by default) | the relay's and devices' public addresses, for city-level lookups | per that service; off with `--geoip-url ''` |
| Cloudflare, Vultr | DNS records; region VMs and their tags | while they exist |
| Cloudflare DNS (1.1.1.1) | the name of a region the device waits for | per that service |

No site names, URLs or destination addresses are recorded anywhere.

## The apps (iPhone, iPad, Mac)

- **On the device:** your Satmux profile and your AmneziaWG profile, in the keychain; your settings
  (Location, Home Network, Stealth Mode, Local HTTPS Proxy); the last region list from your server;
  and the last 40 lines of the connection's activity log. None of it leaves the device except to
  your own servers.
- **Camera and Photos:** used only when you scan or choose a QR code to add a profile. Images are
  read on the device and not kept.
- **Clipboard:** read only when you choose Paste to add a profile.
- **Location:** asked for only when you use Add Current Network and the system requires it to tell
  the app the Wi-Fi network's name (always on the Mac). Satmux reads the name, never the location.
- **Widgets and Control Center:** show whether Satmux is connected, the place and the round trip,
  kept on the device.
- **Region lookups:** while a region you chose is starting, the tunnel looks up its address at
  1.1.1.1 (DNS over HTTPS), so a name created a moment ago is found at once.
- **Traffic:** goes encrypted to your relay or region, or to your AmneziaWG server. The app does not
  log the sites you visit.

## Your relay and regions

- **Statistics, kept 24 hours:** per-minute counters (bytes, packets, connections opened, round trips
  saved, dropped packets, handshakes), totals per device name, and the carriers connected now. No
  site names or addresses are recorded.
- **Where traffic reaches the internet:** to show where your relay should be, the relay looks up the
  city, country and network of its own address and of each device's public address, using an
  IP-location service (ipinfo.io by default). Those addresses are sent to that service; the results
  are kept at city level. Turn lookups off with `--geoip-url ''`.
- **Logs:** the relay logs starts, key changes and errors to the system journal, without site names.

## satmuxctl

- **Stored in its data directory:** device names and keys, the key it signs relay updates with, region
  certificates, and the settings you enter on the page (including your Cloudflare and Vultr keys).
  The keys are never shown again on the page.
- **Talks to:** Cloudflare (to keep your DNS name on your home IP and to name regions), Vultr (to
  start and stop regions and to read its list of locations), and two Cloudflare endpoints to learn
  your public IP.

## Deleting data

Remove a device on the Satmux page and its key stops working everywhere. Delete the app to remove
everything it stored. On the relay, `/var/lib/satmux/stats.json` holds the statistics.

## Contact

Open an issue on the project's GitHub page.
