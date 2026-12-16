#!/bin/sh
# Optional USB Wi-Fi driver (MediaTek MT7610U, kmod-mt76x0u) for the GL.iNet Mango (GL-MG1300) on
# GL firmware 4.10.x. GL's ROM wireless modules are built with CFG80211_TESTMODE=y while GL's
# kmod-4.10.0/mg1300 feed builds them with TESTMODE=n; loading mt76x0u against the ROM's modules
# crashes the kernel. This script installs all 11 matching packages from GL's feed together, restores
# GL's ROM mac80211.sh scripts, sets the USB radio UCI options, and reboots.
#
#   usb-wifi-driver.sh check     print JSON: {"supported", "installed", "needs_driver", "reason"}
#   usb-wifi-driver.sh install   install the 11-package set and reboot (adapter must be unplugged)
#   usb-wifi-driver.sh remove    remove the 5 USB packages, restore the 6 ROM core modules, reboot
set -eu

GLVERSION="${SATMUX_GLVERSION:-/etc/glversion}"
BOARD_NAME="${SATMUX_BOARD_NAME:-/tmp/sysinfo/board_name}"
DISTFEEDS="${SATMUX_DISTFEEDS:-/etc/opkg/distfeeds.conf}"
SYS_USB="${SATMUX_SYS_USB:-/sys/bus/usb/devices}"
SYS_IEEE80211="${SATMUX_SYS_IEEE80211:-/sys/class/ieee80211}"
OVERLAY="${SATMUX_OVERLAY:-/overlay}"
OVERLAY_UPPER="${SATMUX_OVERLAY_UPPER:-/overlay/upper}"
OPKG_STATUS="${SATMUX_OPKG_STATUS:-/usr/lib/opkg/status}"
OPKG_LISTS="${SATMUX_OPKG_LISTS:-/var/opkg-lists}"
BUSY_FILE="${SATMUX_USB_DRIVER_BUSY:-/tmp/satmux-usb-driver.json}"
MIN_KB="${SATMUX_MIN_OVERLAY_KB:-2048}"
KVER="${SATMUX_KVER:-$(uname -r)}"
REBOOT_CMD="${SATMUX_REBOOT_CMD:-reboot}"
INIT_SATMUX="${SATMUX_INIT_SATMUX:-/etc/init.d/satmux}"
INIT_API="${SATMUX_INIT_API:-/etc/init.d/satmux-api}"
STOP_DELAY="${SATMUX_STOP_DELAY:-2}"

CORE_PKGS="kmod-cfg80211 kmod-mac80211 kmod-mt76-core kmod-mt76-connac kmod-mt7615-common kmod-mt7615e"
USB_PKGS="kmod-mt76-usb kmod-mt76x02-common kmod-mt76x02-usb kmod-mt76x0-common kmod-mt76x0u"
ALL_PKGS="$CORE_PKGS $USB_PKGS"
USB_PKGS_REV="kmod-mt76x0u kmod-mt76x0-common kmod-mt76x02-usb kmod-mt76x02-common kmod-mt76-usb"
CORE_KOS="cfg80211.ko mac80211.ko mt76.ko mt76-connac-lib.ko mt7615-common.ko mt7615e.ko"

log() {
	logger -t satmux "usb-wifi-driver: $*" 2>/dev/null || true
}

has_usb_vendor_0e8d() {
	for f in "$SYS_USB"/*/idVendor; do
		[ -r "$f" ] || continue
		v=$(tr -d ' \t\r\n' < "$f" | tr '[:upper:]' '[:lower:]')
		[ "$v" = "0e8d" ] && return 0
	done
	return 1
}

has_usb_phy() {
	for d in "$SYS_IEEE80211"/phy*; do
		[ -e "$d/device" ] || continue
		p=$(readlink -f "$d/device" 2>/dev/null || true)
		case "$p" in *usb*) return 0 ;; esac
	done
	return 1
}

pkg_installed() {
	[ -r "$OPKG_STATUS" ] || return 1
	awk -v pkg="$1" '
		$0 == "Package: " pkg { found = 1; next }
		/^Package: / { found = 0 }
		found && /^Status:/ && /installed/ && !/not-installed/ { ok = 1; exit }
		END { exit (ok ? 0 : 1) }
	' "$OPKG_STATUS"
}

is_installed() {
	pkg_installed kmod-mt76x0u || return 1
	for ko in $CORE_KOS; do
		[ -f "$OVERLAY_UPPER/lib/modules/$KVER/$ko" ] || return 1
	done
	return 0
}

overlay_free_kb() {
	if [ -n "${SATMUX_OVERLAY_FREE_KB:-}" ]; then
		echo "$SATMUX_OVERLAY_FREE_KB"
		return 0
	fi
	[ -d "$OVERLAY" ] || { echo 0; return 0; }
	df -k "$OVERLAY" 2>/dev/null | awk 'NR > 1 && NF >= 4 { avail = $(NF - 2) } END { print avail + 0 }'
}

check_env() {
	supported=true
	installed=false
	plugged=false
	needs_driver=false
	space_ok=true
	reason=""

	if has_usb_vendor_0e8d; then
		plugged=true
		if ! has_usb_phy; then
			needs_driver=true
		fi
	elif has_usb_phy; then
		plugged=true
	fi

	if is_installed; then
		installed=true
	fi

	board=""
	[ -r "$BOARD_NAME" ] && board=$(tr '[:upper:]' '[:lower:]' < "$BOARD_NAME" | tr -d '\r\n')
	case "$board" in
		*mg1300*) ;;
		*)
			supported=false
			reason="Unsupported router."
			return 0
			;;
	esac

	glver=""
	[ -r "$GLVERSION" ] && glver=$(tr -d ' \t\r\n' < "$GLVERSION")
	case "$glver" in
		4.10|4.10.*) ;;
		*)
			supported=false
			reason="Requires firmware 4.10."
			return 0
			;;
	esac

	if [ ! -r "$DISTFEEDS" ] || ! awk '
		/^[[:space:]]*#/ { next }
		$1 ~ /^src/ && $2 == "glinet_core" && $3 ~ /kmod-4\.10\.0\/mg1300(\/|$)/ { ok = 1; exit }
		END { exit (ok ? 0 : 1) }
	' "$DISTFEEDS"; then
		supported=false
		reason="Incompatible package feed."
		return 0
	fi

	free_kb=$(overlay_free_kb)
	case "$free_kb" in ''|*[!0-9]*) free_kb=0 ;; esac
	if [ "$free_kb" -lt "$MIN_KB" ]; then
		space_ok=false
	fi

	if [ "$installed" != true ]; then
		if [ "$plugged" = true ]; then
			reason="Unplug the adapter first."
		elif [ "$space_ok" != true ]; then
			reason="Not enough storage space."
		fi
	fi
}

do_check() {
	check_env
	printf '{"supported":%s,"installed":%s,"needs_driver":%s,"reason":"%s"}\n' \
		"$supported" "$installed" "$needs_driver" "$reason"
}

do_install() {
	check_env
	if [ "$supported" != true ]; then
		log "install refused: $reason"
		echo "$reason" >&2
		exit 1
	fi
	if [ "$plugged" = true ]; then
		log "install refused: Unplug the adapter first."
		echo "Unplug the adapter first." >&2
		exit 1
	fi
	if [ "$installed" != true ] && [ "$space_ok" != true ]; then
		log "install refused: Not enough storage space."
		echo "Not enough storage space." >&2
		exit 1
	fi

	log "starting install"
	printf '{"busy":true,"action":"install","t":%s}\n' "$(date +%s)" > "$BUSY_FILE"
	dl=$(mktemp -d "${TMPDIR:-/tmp}/satmux-usb-driver.XXXXXX")
	stopped=""
	rebooting=""
	cleanup() {
		rm -rf "$dl"
		if [ -z "$rebooting" ]; then
			rm -f "$BUSY_FILE"
			if [ -n "$stopped" ]; then
				[ -x "$INIT_API" ] && "$INIT_API" start >/dev/null 2>&1 || true
				[ -x "$INIT_SATMUX" ] && "$INIT_SATMUX" start >/dev/null 2>&1 || true
			fi
		fi
	}
	trap cleanup EXIT INT TERM

	if [ "$STOP_DELAY" -gt 0 ] 2>/dev/null; then
		sleep "$STOP_DELAY"
	fi

	log "step 1: stopping satmux and satmux-api"
	stopped=1
	[ -x "$INIT_SATMUX" ] && "$INIT_SATMUX" stop >/dev/null 2>&1 || true
	[ -x "$INIT_API" ] && "$INIT_API" stop >/dev/null 2>&1 || true

	log "step 1: opkg update"
	opkg update || { log "opkg update failed"; exit 1; }

	log "step 1: downloading 11 wireless packages"
	# shellcheck disable=SC2086
	(cd "$dl" && opkg download $ALL_PKGS) || { log "opkg download failed"; exit 1; }
	for pkg in $ALL_PKGS; do
		found=""
		for f in "$dl/${pkg}_"*.ipk; do
			[ -f "$f" ] && { found="$f"; break; }
		done
		[ -n "$found" ] || { log "missing package after download: $pkg"; exit 1; }
	done

	log "step 1: clearing opkg lists"
	rm -f "$OPKG_LISTS"/*

	log "step 2: installing 11 wireless packages"
	for pkg in $ALL_PKGS; do
		ipk=""
		for f in "$dl/${pkg}_"*.ipk; do
			[ -f "$f" ] && { ipk="$f"; break; }
		done
		log "installing $pkg"
		opkg install --force-reinstall "$ipk" || { log "opkg install failed: $pkg"; exit 1; }
		rm -f "$ipk"
		sync
	done

	log "step 3: removing overlay mac80211.sh copies"
	rm -f "$OVERLAY_UPPER/lib/netifd/wireless/mac80211.sh" "$OVERLAY_UPPER/lib/wifi/mac80211.sh"
	sync

	log "step 4: configuring wireless UCI"
	if ! uci -q get wireless.satmux_sta2 >/dev/null; then
		uci -q set wireless.satmux_sta2=wifi-iface
		uci -q set wireless.satmux_sta2.mode=sta
		uci -q set wireless.satmux_sta2.network=wwan2
		uci -q set wireless.satmux_sta2.disabled=1
	fi
	uci -q set wireless.satmux_sta2.fils=0
	country=""
	for r in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-device$/\1/p"); do
		case "$(uci -q get "wireless.$r.path")" in *usb*) continue ;; esac
		c=$(uci -q get "wireless.$r.country" || true)
		[ -n "$c" ] && { country="$c"; break; }
	done
	if [ -n "$country" ]; then
		for r in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-device$/\1/p"); do
			case "$(uci -q get "wireless.$r.path")" in *usb*) uci -q set "wireless.$r.country=$country" ;; esac
		done
	fi
	uci commit wireless
	sync

	log "step 5: scheduling reboot"
	rebooting=1
	rm -rf "$dl"
	(sleep 2; $REBOOT_CMD) >/dev/null 2>&1 &
}

do_remove() {
	check_env
	if [ "$supported" != true ]; then
		log "remove refused: $reason"
		echo "$reason" >&2
		exit 1
	fi

	log "starting remove"
	printf '{"busy":true,"action":"remove","t":%s}\n' "$(date +%s)" > "$BUSY_FILE"
	rebooting=""
	cleanup() {
		if [ -z "$rebooting" ]; then
			rm -f "$BUSY_FILE"
		fi
	}
	trap cleanup EXIT INT TERM

	if [ "$STOP_DELAY" -gt 0 ] 2>/dev/null; then
		sleep "$STOP_DELAY"
	fi

	log "removing 5 USB wireless packages"
	for pkg in $USB_PKGS_REV; do
		if pkg_installed "$pkg"; then
			log "removing $pkg"
			opkg remove "$pkg" || { log "opkg remove failed: $pkg"; exit 1; }
			sync
		fi
	done

	log "removing overlay copies of 6 core wireless modules"
	for ko in $CORE_KOS; do
		rm -f "$OVERLAY_UPPER/lib/modules/$KVER/$ko"
	done
	rm -f "$OVERLAY_UPPER/lib/netifd/wireless/mac80211.sh" "$OVERLAY_UPPER/lib/wifi/mac80211.sh"
	sync

	log "removed, scheduling reboot"
	rebooting=1
	(sleep 2; $REBOOT_CMD) >/dev/null 2>&1 &
}

case "${1:-}" in
	check) do_check ;;
	install) do_install ;;
	remove) do_remove ;;
	*) echo "usage: usb-wifi-driver.sh check | install | remove" >&2; exit 2 ;;
esac
