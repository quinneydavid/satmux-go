#!/bin/sh
# Per uplink: is it online, or is a captive portal (cabin login page) waiting? Uses the same check as
# Apple devices, through that interface only, all uplinks at once. Output: one
# "<iface> <device> online|portal|down" line each.
# shellcheck disable=SC1091  # OpenWrt library, present on the router
. /lib/functions/network.sh
check() {
	body=$(curl -s --interface "$2" --max-time 6 http://captive.apple.com/hotspot-detect.html 2>/dev/null)
	case "$body" in
		*Success*) echo "$1 $2 online" ;;
		"") echo "$1 $2 down" ;;
		*) echo "$1 $2 portal" ;;
	esac
}
for iface in $(uci -q get satmux.main.uplink); do
	dev=""
	if network_get_device dev "$iface" && [ -n "$dev" ]; then check "$iface" "$dev" & else echo "$iface - down"; fi
done
wait
