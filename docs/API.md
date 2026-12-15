# API

satmuxctl has a REST API under `/api/v1/` and an MCP server at `/mcp`, for scripts and assistants.
Both take an API key and nothing else. The reference is at `/api/v1/`, the OpenAPI 3.1 description at
`/api/v1/openapi.json`.

## Keys

Create keys on the control page, under **API Keys**. A key is shown once, when it is created:

```
smx_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

(Not a real key.) Each key has a name, what it can change, and an expiry: 30 days, 90 days (the
default), 1 year or never. Revoke a key on the same page; it stops working at once. Up to 50 keys.

Every call carries the key:

```
Authorization: Bearer smx_…
```

## Scopes

Every key can view. **Can Change** adds:

| Scope | Allows |
|---|---|
| Devices | add, rename and remove devices, set their exit, get a device's link |
| Your Servers | add a server (install command), approve or decline it, rename, remove (not the home server) |
| VPNs | add and remove VPNs, move them to another server, turn them on or off, choose their devices |
| Settings | change settings; secret ones (Cloudflare token, Vultr key) can be set, never read |

A key with nothing checked is view only. No key can see device keys, VPN keys or profiles, the
relay signing key or other API keys, and no key can create or revoke keys. A device's link holds
its key: only **Add Device** and **Device Link** return it.

## REST

| Call | Body | Scope |
|---|---|---|
| `GET /api/v1/status` | | View |
| `GET /api/v1/devices` | | View |
| `GET /api/v1/servers` | | View |
| `GET /api/v1/vpns` | | View |
| `GET /api/v1/regions` | | View |
| `GET /api/v1/settings` | | View |
| `POST /api/v1/devices` | `{"label": "Work Laptop", "kind": "mac"}` | Devices |
| `GET /api/v1/devices/<device>/link` | | Devices |
| `POST /api/v1/devices/<device>/rename` | `{"label": "Mac"}` | Devices |
| `POST /api/v1/devices/<device>/exit` | `{"exit": "auto"}` or `"home"` | Devices |
| `DELETE /api/v1/devices/<device>` | | Devices |
| `POST /api/v1/servers/pair` | `{"label": "Cabin"}` | Your Servers |
| `POST /api/v1/pairing/<id>/approve` | | Your Servers |
| `POST /api/v1/pairing/<id>/decline` | | Your Servers |
| `POST /api/v1/servers/<server>/rename` | `{"label": "Lake"}` | Your Servers |
| `DELETE /api/v1/servers/<server>` | | Your Servers |
| `POST /api/v1/vpns` | `{"label", "conf", "server", "devices", "username", "password"}` | VPNs |
| `POST /api/v1/vpns/<id>/rename` | `{"label": "Office"}` | VPNs |
| `POST /api/v1/vpns/<id>/server` | `{"server": "vpn.example.com"}` | VPNs |
| `POST /api/v1/vpns/<id>/devices` | `{"devices": ["phone"]}` | VPNs |
| `POST /api/v1/vpns/<id>/on` | `{"on": false}` | VPNs |
| `POST /api/v1/vpns/<id>/login` | `{"login": {"username", "password"}}` | VPNs |
| `DELETE /api/v1/vpns/<id>` | | VPNs |
| `POST /api/v1/settings` | `{"SATMUX_MAX_RELAYS": "3"}` | Settings |

Each call follows the same rules as the page. Errors answer `{"error": "…"}`: 400 (not valid), 401
(no key, wrong key, expired or revoked), 403 (not this key's scope, or the login header was sent),
404, 429 (too many failed tries).

```bash
curl -s -H "Authorization: Bearer $SATMUX_KEY" https://vpn.example.com/api/v1/devices
curl -s -H "Authorization: Bearer $SATMUX_KEY" -H "Content-Type: application/json" \
  -d '{"label": "Work Laptop", "kind": "mac"}' https://vpn.example.com/api/v1/devices
```

A settings change restarts satmuxctl, as Save does on the page.

## MCP

`/mcp` is an MCP server (Streamable HTTP, protocol `2025-06-18`, JSON answers). It lists only the
tools the key allows:

| Tool | Scope |
|---|---|
| `get_status`, `list_devices`, `list_servers`, `list_vpns`, `list_regions`, `get_settings` | View |
| `add_device` (returns the link), `device_link`, `rename_device`, `set_device_exit`, `remove_device` | Devices |
| `add_server` (returns the install command), `approve_server`, `decline_server`, `rename_server`, `remove_server` | Your Servers |
| `add_vpn`, `rename_vpn`, `set_vpn_server`, `set_vpn_on`, `set_vpn_devices`, `set_device_vpn`, `remove_vpn` | VPNs |
| `change_settings` | Settings |

Each tool runs the REST call of the same name. Calling a tool the key doesn't allow is an error.

Claude Desktop, Claude Code and other MCP clients that take a URL and a header:

```json
{
  "mcpServers": {
    "satmux": {
      "type": "http",
      "url": "https://control.example.com/mcp",
      "headers": { "Authorization": "Bearer smx_…" }
    }
  }
}
```

Claude Code: `claude mcp add --transport http satmux https://control.example.com/mcp --header "Authorization: Bearer smx_…"`.

## Route

`/api/v1/` and `/mcp` must reach satmuxctl without the login proxy, with the login header removed:
see [SETUP.md](SETUP.md#api-keys). Limits and logging: [SECURITY.md](SECURITY.md#api-keys).
