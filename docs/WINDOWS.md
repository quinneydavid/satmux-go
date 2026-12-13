# Windows

`satmux.exe` is a tray app: the app core (`satmux-tunnel`, packet mode, the same code as the iPhone,
Mac and Android apps) on a [Wintun](https://www.wintun.net) network adapter. Everything goes through
the adapter except the relay's own addresses and the local network.

## Build

    make windows        # dist/satmux-windows-<version>.zip

The build runs in the project's Rust image (`rust/Dockerfile`): the `x86_64-pc-windows-gnu` target
with mingw-w64 as linker. It downloads `wintun-0.14.1.zip` once (to `~/.cache/satmux-windows`) and
checks it against its published SHA-256 before packing `wintun.dll`. CI builds the same zip on every
PR (the `windows` job) and keeps it as an artifact.

The zip holds:

| File | |
|---|---|
| `satmux.exe` | the tray app |
| `satmux-cli.exe` | the same tunnel from a command prompt: `--version`, `check <link>`, `connect <link>` |
| `wintun.dll` | Wintun 0.14.1 (amd64) |
| `satmux.exe.manifest` | asks for administrator rights (Wintun and the routes need them) |
| `LICENSE.txt`, `WINTUN-LICENSE.txt` | licences |

## Install

Unzip anywhere (for example `C:\Program Files\Satmux`), keep the files together, and open
`satmux.exe`; Windows asks for administrator rights. The tray menu:

- **Not Connected / Connecting… / Connected**, and the relay
- **Connect** / **Disconnect**
- **Paste Link**: a `satmux://` link from the clipboard (kept in `%APPDATA%\Satmux\link`)
- **Quit Satmux**

## How it routes

When the relay sends the tunnel settings:

- the adapter gets the address, MTU and DNS servers from the relay
- the relay's IPv4 addresses get a host route through the original default gateway, so the
  carriers never loop into the adapter (Windows has no per-app exclusion like Android's)
- `0.0.0.0/1` and `128.0.0.0/1` go to the adapter: more specific than the default route, less
  specific than the local network's own subnets, which stay direct
- IPv6 (`::/1`, `8000::/1`) goes to the adapter too so it cannot leak; the relay is IPv4 only and
  the core answers IPv6 connects with a reset

Disconnect removes the relay routes; the adapter's own routes leave with the adapter session.

## State

Milestone 1, cross-built and unit-tested on Linux. **It has not run on Windows yet**: the first run
needs a Windows 10/11 PC or VM (x64).

Not yet: code signing (planned: Azure Trusted Signing, so SmartScreen stays quiet), an installer,
start at login, the app's real icon, reconnect after sleep or a network change, the Accelerate and
Location settings, and ARM64.
