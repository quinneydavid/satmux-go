#!/bin/sh
# "Log in" for one cabin uplink: for a few minutes, web traffic from the LAN skips satmux and leaves
# through that uplink only, so the airline's login page sees (and ties the purchase to) that uplink's
# Wi-Fi address. Then everything goes back through satmux.
#
#   login.sh <uci-interface> [minutes]        start (default 5 minutes); an interface without a gateway
#                                             (a VPN on the router, e.g. proto wireguard) is routed by device
#   login.sh --dev <dev> --gw <ip> [minutes]   the same with the device and gateway given (lab, tests)
#   login.sh --stop                            end it now
#   login.sh --status                          "<dev> <seconds left> [uci-interface]" or nothing
# Minutes 0: no end, until --stop (Use Without Satmux, guard.sh, with its own SATMUX_LOGIN_STATE).
set -eu
STATE=${SATMUX_LOGIN_STATE:-/tmp/satmux-login}
MARK=0x5a01
TABLE=201
NFT_TABLE=satmux_login

stop() {
	nft delete table inet "$NFT_TABLE" 2>/dev/null || true
	ip rule del fwmark "$MARK/0xffff" table "$TABLE" 2>/dev/null || true
	ip rule del fwmark "$MARK" table "$TABLE" 2>/dev/null || true
	ip route flush table "$TABLE" 2>/dev/null || true
	rm -f "$STATE"
}

case "${1:-}" in
	--stop) stop; exit 0 ;;
	--status)
		[ -f "$STATE" ] || exit 0
		iface=""
		read -r dev until iface < "$STATE"
		[ "$until" = 0 ] && { echo "$dev 0${iface:+ $iface}"; exit 0; }
		left=$((until - $(date +%s)))
		if [ "$left" -gt 0 ]; then echo "$dev $left${iface:+ $iface}"; else stop; fi
		exit 0 ;;
	--dev) iface=""; dev="$2"; gw="$4"; minutes="${5:-5}" ;;
	"") echo "usage: login.sh <interface> [minutes] | --stop | --status" >&2; exit 2 ;;
	*)
		# OpenWrt's network.sh reads globals it never sets (__NETWORK_CACHE): not under set -u
		set +u
		# shellcheck disable=SC1091  # OpenWrt library, present on the router
		. /lib/functions/network.sh
		iface="$1"
		network_get_device dev "$1" || { echo "no device for $1" >&2; exit 1; }
		network_get_gateway gw "$1" || gw=""
		[ -n "$gw" ] || [ "$(uci -q get "network.$1.proto")" = wireguard ] || { echo "no gateway for $1 (not connected?)" >&2; exit 1; }
		set -u
		minutes="${2:-5}" ;;
esac
case "$minutes" in ''|*[!0-9]*) echo "minutes: a number" >&2; exit 2 ;; esac

stop
lan_set=""
for d in ${SATMUX_LAN_DEVS:-$(/etc/init.d/satmux lan_devices 2>/dev/null)}; do lan_set="${lan_set:+$lan_set, }\"$d\""; done
[ -n "$lan_set" ] || { echo "no LAN networks configured" >&2; exit 1; }
# mark LAN traffic to the internet (before the satmux redirect, which skips marked packets) ...
nft -f - <<NFT
table inet $NFT_TABLE {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname { $lan_set } ip daddr != { ${SATMUX_PRIVATE:-10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16} } meta mark set meta mark & 0xffff0000 | $MARK
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "$dev" meta mark & 0xffff == $MARK masquerade
	}
}
NFT
# ... and route it out of that uplink only
ip route replace default ${gw:+via "$gw"} dev "$dev" table "$TABLE"
ip rule add fwmark "$MARK/0xffff" table "$TABLE" priority 100
if [ "$minutes" = 0 ]; then
	echo "$dev 0${iface:+ $iface}" > "$STATE"
	logger -t satmux "without satmux: traffic leaves via $dev" 2>/dev/null || true
	echo "direct on $dev"
	exit 0
fi
echo "$dev $(( $(date +%s) + minutes * 60 ))${iface:+ $iface}" > "$STATE"
( sleep $((minutes * 60)); "$0" --status >/dev/null ) >/dev/null 2>&1 &
logger -t satmux "login mode: web traffic leaves via $dev for $minutes min" 2>/dev/null || true
echo "login mode on $dev for $minutes min"
