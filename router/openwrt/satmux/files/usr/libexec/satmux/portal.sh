#!/bin/sh
# Captive-network sheet for the router itself: while the router has no internet or an uplink
# needs sign-in, OS captive checks and plain HTTP from LAN clients (both LAN networks) go to
# the router page (port 8089 -> 302 http://satmux.router/satmux/).
#
#   portal.sh on       redirect LAN TCP 80 (non-private, not login-marked) to :8089; remove offline DNS
#   portal.sh offline  same redirect, plus dnsmasq address= entries for OS check hosts while offline
#   portal.sh off      remove the nft table and any offline DNS entries
#
# Excludes private destinations (satmux.router and LAN stay direct) and login-mode mark 0x5a01
# (Sign In on an uplink's captive portal passes through untouched).
NFT_TABLE=satmux_portal
PAGE_PORT=8089
PRIVATE4=${SATMUX_PRIVATE:-10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8}
# Public-looking (non-private, RFC 5737 TEST-NET-2) address answered by dnsmasq for OS check
# hostnames while no uplink is up, so devices send the HTTP request and hit the nft redirect.
PORTAL_IP=${SATMUX_PORTAL_IP:-198.51.100.1}
DNSMASQ_CONF=${SATMUX_PORTAL_DNSMASQ:-/tmp/dnsmasq.d/satmux-portal.conf}
PORTAL_HOSTS="captive.apple.com www.apple.com connectivitycheck.gstatic.com clients3.google.com www.google.com www.msftconnecttest.com www.msftncsi.com detectportal.firefox.com"

reload_dnsmasq() {
	if [ -n "${SATMUX_DNSMASQ_RELOAD:-}" ]; then
		# shellcheck disable=SC2086
		$SATMUX_DNSMASQ_RELOAD >/dev/null 2>&1 || true
	elif [ -x /etc/init.d/dnsmasq ]; then
		/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
	fi
}

dns_on() {
	mkdir -p "$(dirname "$DNSMASQ_CONF")"
	tmp="${DNSMASQ_CONF}.tmp"
	: > "$tmp"
	for h in $PORTAL_HOSTS; do
		echo "address=/$h/$PORTAL_IP" >> "$tmp"
	done
	if [ -f "$DNSMASQ_CONF" ] && cmp -s "$tmp" "$DNSMASQ_CONF"; then
		rm -f "$tmp"
		return 0
	fi
	mv "$tmp" "$DNSMASQ_CONF"
	reload_dnsmasq
}

dns_off() {
	if [ -f "$DNSMASQ_CONF" ]; then
		rm -f "$DNSMASQ_CONF"
		reload_dnsmasq
	fi
}

nft_on() {
	set=""
	for d in ${SATMUX_LAN_DEVS:-$(/etc/init.d/satmux lan_devices 2>/dev/null)}; do set="${set:+$set, }\"$d\""; done
	[ -n "$set" ] || return 0
	# After login.sh's mangle mark (0x5a01) and before satmux's transparent redirect (dstnat)
	nft -f - <<NFT
table inet $NFT_TABLE
delete table inet $NFT_TABLE
table inet $NFT_TABLE {
	set private4 { type ipv4_addr; flags interval; elements = { $PRIVATE4 } }
	chain prerouting {
		type nat hook prerouting priority dstnat - 5; policy accept;
		iifname { $set } ip daddr != @private4 meta mark & 0xffff != 0x5a01 tcp dport 80 redirect to :$PAGE_PORT
	}
}
NFT
}

off() {
	cleared=0
	nft delete table inet "$NFT_TABLE" 2>/dev/null && cleared=1
	dns_off
	return 0
}

case "${1:-}" in
	off)
		off
		[ "$cleared" = 1 ] && logger -t satmux "captive portal redirect off" 2>/dev/null ;;
	on)
		dns_off
		nft_on
		logger -t satmux "captive portal redirect on" 2>/dev/null ;;
	offline)
		nft_on
		dns_on
		logger -t satmux "captive portal redirect on (offline)" 2>/dev/null ;;
	*) echo "usage: portal.sh on | offline | off" >&2; exit 2 ;;
esac
exit 0
