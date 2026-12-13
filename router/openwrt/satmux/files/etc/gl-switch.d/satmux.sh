#!/bin/sh
# GL.iNet side switch (its /etc/rc.button/switch runs this with "on" or "off"): Airplane Mode.
# The position is read from the switch itself (airplane.sh), so it is right whichever way the
# firmware names it. Setup picks "satmux" for the switch (uci switch-button.@main[0].func).
/usr/libexec/satmux/airplane.sh "$1"
