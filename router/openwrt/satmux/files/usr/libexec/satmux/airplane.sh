#!/bin/sh
# Airplane Mode on the side switch. Toward the dot: Wi-Fi on. The other side: Airplane Mode, our
# networks stop broadcasting; the Wi-Fi uplink (joining the plane's network) and Ethernet stay up.
# The Mango's switch is gpio-496 "switch", active low: toward the dot reads "hi".
#
#   airplane.sh          read the switch, apply it if it changed (satmux start, boot)
#   airplane.sh on|off   the switch handler's word, used only when the switch can't be read
GPIO=${SATMUX_GPIO:-/sys/kernel/debug/gpio}
ROUTERAPI=${SATMUX_ROUTERAPI_BIN:-/usr/libexec/satmux/routerapi}

pos=$(sed -n -E 's/.*\|switch[^)]*\) *in +(hi|lo).*/\1/p' "$GPIO" 2>/dev/null | head -n 1)
case "$pos" in
	hi) want=0 ;;
	lo) want=1 ;;
	*) case "${1:-}" in on) want=1 ;; off) want=0 ;; *) exit 0 ;; esac ;;
esac
[ "$(uci -q get satmux.main.airplane || echo 0)" = "$want" ] && exit 0
logger -t satmux "side switch: Airplane Mode $([ "$want" = 1 ] && echo on || echo off)" 2>/dev/null
"$ROUTERAPI" airplane "$([ "$want" = 1 ] && echo on || echo off)"
