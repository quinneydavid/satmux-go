#!/bin/sh
# Reload Wi-Fi, then make sure our networks really came up. On some firmware (GL.iNet MT7621 with
# MT7615) a radio that switches from joining a network back to access points can fail to start
# them: hostapd says "Interface wasn't started" and both networks are gone, with no way back on
# Wi-Fi to fix it. A radio whose enabled satmux networks have no interface is brought up again.
# Networks turned off (Wi-Fi off, Airplane Mode) are left off.
#
#   wifi-reload.sh           reload, then check (twice, 15 s apart)
#   wifi-reload.sh --check   check only (cron, every minute)
missing_radios() {
	# Airplane Mode (the side switch): our networks are off on purpose
	[ "$(uci -q get satmux.main.airplane)" = 1 ] && return 0
	status=$(ubus call network.wireless status 2>/dev/null) || return 0
	for sec in $(uci -q show wireless | sed -n "s/^wireless\.\(satmux_[a-z]*_[^.=]*\)=wifi-iface$/\1/p"); do
		[ "$(uci -q get "wireless.$sec.mode")" = sta ] && continue
		[ "$(uci -q get "wireless.$sec.disabled")" = 1 ] && continue
		radio=$(uci -q get "wireless.$sec.device") || continue
		[ "$(uci -q get "wireless.$radio.disabled")" = 1 ] && continue
		ifname=$(echo "$status" | jsonfilter -e "@.$radio.interfaces[@.section='$sec'].ifname" 2>/dev/null)
		[ -n "$ifname" ] && [ -e "/sys/class/net/$ifname" ] && continue
		echo "$radio"
	done | sort -u
}

fix() {
	for radio in $(missing_radios); do
		logger -t satmux "Wi-Fi: $radio's networks did not start; starting it again"
		wifi up "$radio"
	done
}

case "${1:-}" in
	--check) fix ;;
	*)
		wifi reload
		for _ in 1 2; do sleep 15; fix; done ;;
esac
exit 0
