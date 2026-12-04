#!/bin/sh
# GL.iNet side switch: "stealth mode". Switch on = AmneziaWG only (satmux stopped, all traffic to
# your home AmneziaWG server); off = satmux. Pick "satmux" for the switch on the GL.iNet page
# (System > Toggle Button Settings), or uci set switch-button.@main[0].func=satmux.
action="$1"   # "on" or "off"
if [ "$action" = on ]; then
	uci set satmux.main.mode=stealth
	logger -t satmux "switch: stealth mode (AmneziaWG only)"
	# the AmneziaWG client interface (set up once, see router/README.md)
	ifup awg_home 2>/dev/null || true
else
	uci set satmux.main.mode=satmux
	logger -t satmux "switch: satmux mode"
fi
uci commit satmux
/etc/init.d/satmux restart
