#!/bin/sh
# USB Wi-Fi adapters are the second Wi-Fi uplink (wwan2) and never an access point. GL.iNet's
# firmware gives a new USB radio an enabled, open access point bridged to the LAN ("OpenWrt"):
# this removes every interface on a USB radio except satmux_sta2, and keeps the radio off until a
# network is joined on it. With several adapters, the first is the uplink and the others stay off.
#   usb-wifi.sh on    after plug-in and at every satmux start
#   usb-wifi.sh off   when satmux is removed: USB radios off
mode="${1:-on}"
country=""
for r in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-device$/\1/p"); do
	case "$(uci -q get "wireless.$r.path")" in *usb*) continue ;; esac
	c=$(uci -q get "wireless.$r.country")
	[ -n "$c" ] && { country="$c"; break; }
done
first=""
for r in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-device$/\1/p"); do
	case "$(uci -q get "wireless.$r.path")" in *usb*) ;; *) continue ;; esac
	for s in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)\.device='$r'$/\1/p"); do
		[ "$s" = satmux_sta2 ] || uci -q delete "wireless.$s"
	done
	# the first USB radio is the uplink; any other is turned off (and keeps no access point)
	[ -z "$first" ] && first="$r"
	if [ "$mode" = on ] && [ "$r" = "$first" ]; then
		if ! uci -q get wireless.satmux_sta2 >/dev/null; then
			uci -q set wireless.satmux_sta2=wifi-iface
			uci -q set wireless.satmux_sta2.mode=sta
			uci -q set wireless.satmux_sta2.network=wwan2
			uci -q set wireless.satmux_sta2.disabled=1   # until a network is joined
		fi
		uci -q set "wireless.satmux_sta2.device=$r"
		uci -q set wireless.satmux_sta2.fils=0
		# keep a stable MAC on the USB uplink (never randomize; portals tie sessions to MAC)
		cur_mac=$(uci -q get wireless.satmux_sta2.macaddr)
		saved_mac=$(uci -q get satmux.main.sta2_mac)
		if [ "$cur_mac" = random ] || [ -z "$cur_mac" ]; then
			if [ -n "$saved_mac" ]; then
				uci -q set "wireless.satmux_sta2.macaddr=$saved_mac"
			elif [ "$cur_mac" = random ]; then
				uci -q delete wireless.satmux_sta2.macaddr
			fi
		fi
		[ -n "$country" ] && uci -q set "wireless.$r.country=$country"
	fi
	if [ "$mode" = on ] && [ "$r" = "$first" ] && [ "$(uci -q get wireless.satmux_sta2.disabled)" = 0 ]; then
		uci -q set "wireless.$r.disabled=0"
	else
		uci -q set "wireless.$r.disabled=1"
	fi
done
if [ -n "$(uci -q changes wireless)" ]; then
	uci commit wireless
	wifi reload
fi
exit 0
