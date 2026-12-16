#!/bin/sh
# Satmux Can't Connect (the router API decides it, see Router.watch): the uplink reaches the internet
# but no relay answers. For the main network:
#
#   guard.sh block           web pages (HTTP) go to the router page, nothing else leaves
#   guard.sh direct <iface>  Use Without Satmux: everything leaves through that uplink directly
#                            (login.sh's rules, with no end), until the uplink network changes; or
#                            Use <VPN>: the same through a VPN interface on the router
#   guard.sh off
# The router page answers on port 8089 with a redirect to itself (/etc/nginx/gl-conf.d/satmux.conf).
NFT_TABLE=satmux_guard
PAGE_PORT=8089
DIRECT=${SATMUX_DIRECT:-/tmp/satmux-direct}
PRIVATE4=${SATMUX_PRIVATE:-10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8}

off() {
	cleared=0
	nft delete table inet "$NFT_TABLE" 2>/dev/null && cleared=1
	[ -f "$DIRECT" ] && SATMUX_LOGIN_STATE="$DIRECT" /usr/libexec/satmux/login.sh --stop
	return 0
}

case "${1:-}" in
	off)
		off
		[ "$cleared" = 1 ] && logger -t satmux "can't connect cleared" 2>/dev/null ;;
	block)
		off
		set=""
		for d in ${SATMUX_LAN_DEVS:-$(/etc/init.d/satmux lan_devices main 2>/dev/null)}; do set="${set:+$set, }\"$d\""; done
		[ -n "$set" ] || exit 0
		# before satmux's redirect (dstnat): the first NAT rule to match decides
		nft -f - <<NFT
table inet $NFT_TABLE {
	set private4 { type ipv4_addr; flags interval; elements = { $PRIVATE4 } }
	chain prerouting {
		type nat hook prerouting priority dstnat - 5; policy accept;
		iifname { $set } ip daddr != @private4 tcp dport 80 redirect to :$PAGE_PORT
	}
	chain forward {
		type filter hook forward priority filter - 5; policy accept;
		iifname { $set } oifname != { "satmux0", "satmux1" } ip daddr != @private4 meta mark & 0xffff != 0x5a01 drop
	}
}
NFT
		logger -t satmux "can't connect: no relay answers; web pages go to the router page" 2>/dev/null ;;
	direct)
		off
		SATMUX_LOGIN_STATE="$DIRECT" SATMUX_LAN_DEVS="${SATMUX_LAN_DEVS:-$(/etc/init.d/satmux lan_devices main 2>/dev/null)}" \
			/usr/libexec/satmux/login.sh "$2" 0 ;;
	*) echo "usage: guard.sh block | direct <interface> | off" >&2; exit 2 ;;
esac
exit 0
