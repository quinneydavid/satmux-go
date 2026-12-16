#!/bin/sh
# Shell test for router/openwrt/satmux/files/usr/libexec/satmux/usb-wifi-driver.sh:
# verifies check refusals (board, glversion, distfeeds, plugged adapter, overlay space)
# and end-to-end install/remove with fake router tools via environment overrides.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$REPO/router/openwrt/satmux/files/usr/libexec/satmux/usb-wifi-driver.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_contains() {
	case "$1" in
		*"$2"*) ;;
		*) fail "expected '$2' in: $1" ;;
	esac
}

setup_base() {
	d="$1"
	rm -rf "$d"
	mkdir -p "$d/sys/usb" "$d/sys/ieee80211" "$d/overlay/upper/lib/modules/5.10.176" \
		"$d/overlay/upper/lib/netifd/wireless" "$d/overlay/upper/lib/wifi" \
		"$d/opkg-lists" "$d/bin"
	echo "4.10.0" > "$d/glversion"
	echo "glinet,gl-mg1300" > "$d/board_name"
	cat > "$d/distfeeds.conf" <<'EOF'
src/gz glinet_core https://fw.gl-inet.com/releases/v22.03.4/kmod-4.10.0/mg1300
src/gz glinet_gli_pub https://fw.gl-inet.com/releases/v22.03.4/packages-4.5/mipsel_24kc/glinet
EOF
	: > "$d/opkg_status"
}

run_driver() {
	d="$1"; shift
	SATMUX_GLVERSION="$d/glversion" \
	SATMUX_BOARD_NAME="$d/board_name" \
	SATMUX_DISTFEEDS="$d/distfeeds.conf" \
	SATMUX_SYS_USB="$d/sys/usb" \
	SATMUX_SYS_IEEE80211="$d/sys/ieee80211" \
	SATMUX_OVERLAY="$d/overlay" \
	SATMUX_OVERLAY_UPPER="$d/overlay/upper" \
	SATMUX_OPKG_STATUS="$d/opkg_status" \
	SATMUX_OPKG_LISTS="$d/opkg-lists" \
	SATMUX_USB_DRIVER_BUSY="$d/busy.json" \
	SATMUX_OVERLAY_FREE_KB="${FREE_KB:-4096}" \
	SATMUX_KVER="5.10.176" \
	SATMUX_STOP_DELAY=0 \
	SATMUX_INIT_SATMUX="$d/bin/init-satmux" \
	SATMUX_INIT_API="$d/bin/init-api" \
	SATMUX_REBOOT_CMD="$d/bin/fake-reboot" \
	PATH="$d/bin:$PATH" \
	sh "$SCRIPT" "$@"
}

# 1. Supported and ready
D="$TMP/ok"
setup_base "$D"
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":true'
assert_contains "$out" '"installed":false'
assert_contains "$out" '"needs_driver":false'
assert_contains "$out" '"reason":""'

# 2. Refusal: wrong router board
D="$TMP/bad-board"
setup_base "$D"
echo "glinet,gl-mt3000" > "$D/board_name"
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":false'
assert_contains "$out" '"reason":"Unsupported router."'
if run_driver "$D" install >/dev/null 2>&1; then fail "install should refuse wrong board"; fi

# 3. Refusal: wrong GL firmware version
D="$TMP/bad-ver"
setup_base "$D"
echo "4.7.0" > "$D/glversion"
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":false'
assert_contains "$out" '"reason":"Requires firmware 4.10."'
if run_driver "$D" install >/dev/null 2>&1; then fail "install should refuse wrong glversion"; fi

# 4. Refusal: wrong or commented-out glinet_core feed
D="$TMP/bad-feed"
setup_base "$D"
cat > "$D/distfeeds.conf" <<'EOF'
# src/gz glinet_core https://fw.gl-inet.com/releases/v22.03.4/kmod-4.10.0/mg1300
src/gz glinet_core https://fw.gl-inet.com/releases/v22.03.4/kmod-4.7.0/mg1300
EOF
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":false'
assert_contains "$out" '"reason":"Incompatible package feed."'
if run_driver "$D" install >/dev/null 2>&1; then fail "install should refuse wrong feed"; fi

# 5. Refusal: MediaTek USB adapter (0e8d) plugged in without driver (no USB phy)
D="$TMP/plugged-nodrv"
setup_base "$D"
mkdir -p "$D/sys/usb/1-1"
echo "0e8d" > "$D/sys/usb/1-1/idVendor"
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":true'
assert_contains "$out" '"installed":false'
assert_contains "$out" '"needs_driver":true'
assert_contains "$out" '"reason":"Unplug the adapter first."'
if run_driver "$D" install >/dev/null 2>&1; then fail "install should refuse when adapter is plugged in"; fi

# 6. MediaTek USB adapter plugged in WITH a USB wireless phy -> needs_driver false, still refuses install
D="$TMP/plugged-phy"
setup_base "$D"
mkdir -p "$D/sys/usb/1-1" "$D/sys/ieee80211/phy2" "$D/fake-usb-dev/usb1/1-1"
echo "0e8d" > "$D/sys/usb/1-1/idVendor"
ln -s "$D/fake-usb-dev/usb1/1-1" "$D/sys/ieee80211/phy2/device"
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":true'
assert_contains "$out" '"needs_driver":false'
assert_contains "$out" '"reason":"Unplug the adapter first."'
if run_driver "$D" install >/dev/null 2>&1; then fail "install should refuse when USB phy is present"; fi

# 7. Refusal: not enough overlay space
D="$TMP/low-space"
setup_base "$D"
out=$(FREE_KB=1024 run_driver "$D" check)
assert_contains "$out" '"supported":true'
assert_contains "$out" '"reason":"Not enough storage space."'
if FREE_KB=1024 run_driver "$D" install >/dev/null 2>&1; then fail "install should refuse low overlay space"; fi

# 8. End-to-end install and remove with fakes
D="$TMP/e2e"
setup_base "$D"
touch "$D/opkg-lists/glinet_core"
cat > "$D/bin/logger" <<EOF
#!/bin/sh
echo "\$*" >> "$D/log"
EOF
cat > "$D/bin/init-satmux" <<EOF
#!/bin/sh
echo "satmux \$*" >> "$D/events"
EOF
cat > "$D/bin/init-api" <<EOF
#!/bin/sh
echo "satmux-api \$*" >> "$D/events"
EOF
cat > "$D/bin/fake-reboot" <<EOF
#!/bin/sh
echo "reboot" >> "$D/events"
EOF
cat > "$D/bin/opkg" <<EOF
#!/bin/sh
cmd="\$1"; shift
echo "opkg \$cmd \$*" >> "$D/events"
case "\$cmd" in
	update) ;;
	download)
		for p in "\$@"; do
			touch "\${p}_5.10.176_mipsel_24kc.ipk"
		done
		;;
	install)
		for a in "\$@"; do
			case "\$a" in *.ipk) pkg=\$(basename "\$a" | sed 's/_.*//') ;; esac
		done
		printf 'Package: %s\nStatus: install user installed\n\n' "\$pkg" >> "$D/opkg_status"
		case "\$pkg" in
			kmod-cfg80211)
				touch "$D/overlay/upper/lib/modules/5.10.176/cfg80211.ko"
				touch "$D/overlay/upper/lib/netifd/wireless/mac80211.sh"
				touch "$D/overlay/upper/lib/wifi/mac80211.sh"
				;;
			kmod-mac80211) touch "$D/overlay/upper/lib/modules/5.10.176/mac80211.ko" ;;
			kmod-mt76-core) touch "$D/overlay/upper/lib/modules/5.10.176/mt76.ko" ;;
			kmod-mt76-connac) touch "$D/overlay/upper/lib/modules/5.10.176/mt76-connac-lib.ko" ;;
			kmod-mt7615-common) touch "$D/overlay/upper/lib/modules/5.10.176/mt7615-common.ko" ;;
			kmod-mt7615e) touch "$D/overlay/upper/lib/modules/5.10.176/mt7615e.ko" ;;
		esac
		;;
	remove)
		pkg="\$1"
		awk -v p="\$pkg" '
			\$0 == "Package: " p { skip = 1; next }
			/^Package: / { skip = 0 }
			!skip { print }
		' "$D/opkg_status" > "$D/opkg_status.tmp"
		mv "$D/opkg_status.tmp" "$D/opkg_status"
		;;
esac
EOF
cat > "$D/bin/uci" <<EOF
#!/bin/sh
echo "uci \$*" >> "$D/uci.log"
case "\$2" in
	show)
		printf "wireless.radio0=wifi-device\nwireless.radio0.country='US'\nwireless.radio2=wifi-device\nwireless.radio2.path='platform/xhci/usb1/1-1'\n"
		;;
	get)
		case "\$3" in
			wireless.radio0.path) echo "pci0000:00/0000:00:00.0" ;;
			wireless.radio0.country) echo "US" ;;
			wireless.radio2.path) echo "platform/xhci/usb1/1-1" ;;
			wireless.satmux_sta2) exit 1 ;;
			*) exit 1 ;;
		esac
		;;
esac
EOF
chmod +x "$D/bin/"*

run_driver "$D" install
# verify lists cleared and overlay mac80211.sh removed
[ ! -f "$D/opkg-lists/glinet_core" ] || fail "opkg-lists not cleared"
[ ! -f "$D/overlay/upper/lib/netifd/wireless/mac80211.sh" ] || fail "netifd mac80211.sh not removed"
[ ! -f "$D/overlay/upper/lib/wifi/mac80211.sh" ] || fail "wifi mac80211.sh not removed"
# verify UCI configured fils=0 and usb radio country=US
grep -q "set wireless.satmux_sta2.fils=0" "$D/uci.log" || fail "fils=0 not set"
grep -q "set wireless.radio2.country=US" "$D/uci.log" || fail "usb radio country not set"
# verify install order of all 11 packages
installed_order=$(awk '/^opkg install --force-reinstall /{ sub(/.*\//, "", $4); sub(/_.*/, "", $4); printf "%s ", $4 }' "$D/events")
expected_order="kmod-cfg80211 kmod-mac80211 kmod-mt76-core kmod-mt76-connac kmod-mt7615-common kmod-mt7615e kmod-mt76-usb kmod-mt76x02-common kmod-mt76x02-usb kmod-mt76x0-common kmod-mt76x0u "
[ "$installed_order" = "$expected_order" ] || fail "wrong install order: $installed_order"
# verify check now reports installed=true
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":true'
assert_contains "$out" '"installed":true'
assert_contains "$out" '"reason":""'

# verify remove removes the 5 USB packages and 6 core .ko copies
run_driver "$D" remove
for ko in cfg80211.ko mac80211.ko mt76.ko mt76-connac-lib.ko mt7615-common.ko mt7615e.ko; do
	[ ! -f "$D/overlay/upper/lib/modules/5.10.176/$ko" ] || fail "$ko not removed from overlay"
done
out=$(run_driver "$D" check)
assert_contains "$out" '"supported":true'
assert_contains "$out" '"installed":false'

# wait briefly for scheduled background reboot command to write event
sleep 3
grep -q "^reboot$" "$D/events" || fail "reboot was not scheduled"

echo "PASS: usb-wifi-driver.sh tests"
