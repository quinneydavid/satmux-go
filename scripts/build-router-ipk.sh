#!/bin/sh
# Builds satmux_<version>-1_all.ipk for OpenWrt routers without the SDK (the package is arch "all":
# Python and shell only). Same files as router/openwrt/satmux/Makefile.
#   scripts/build-router-ipk.sh [out-dir]
set -e
REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-.}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
F="$REPO/router/openwrt/satmux/files"
V=$(cat "$REPO/VERSION")
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
D="$W/data"
C="$W/control"

for d in usr/share/satmux etc/init.d etc/config etc/gl-switch.d usr/libexec/satmux etc/satmux etc/satmux/signin \
	www/cgi-bin www/satmux etc/hotplug.d/net etc/hotplug.d/ieee80211 etc/hotplug.d/iface etc/uci-defaults etc/nginx/gl-conf.d; do
	mkdir -p "$D/$d"
done
chmod 700 "$D/etc/satmux/signin"
mkdir -p "$C"
install -m644 "$REPO/satmux.py" "$REPO/VERSION" "$F/usr/share/satmux/routerapi.py" "$F/usr/share/satmux/plane-wifi.json" "$F/usr/share/satmux/openssl.cnf" "$D/usr/share/satmux/"
install -m755 "$F/etc/init.d/satmux" "$F/etc/init.d/satmux-api" "$D/etc/init.d/"
install -m644 "$F/etc/nginx/gl-conf.d/satmux.conf" "$D/etc/nginx/gl-conf.d/"
install -m600 "$F/etc/config/satmux" "$D/etc/config/"
install -m755 "$F/etc/gl-switch.d/satmux.sh" "$D/etc/gl-switch.d/"
install -m755 "$F/usr/libexec/satmux/uplinks.sh" "$F/usr/libexec/satmux/login.sh" "$F/usr/libexec/satmux/usb-wifi.sh" "$F/usr/libexec/satmux/usb-wifi-driver.sh" "$F/usr/libexec/satmux/wifi-reload.sh" \
	"$F/usr/libexec/satmux/airplane.sh" "$F/usr/libexec/satmux/guard.sh" "$F/usr/libexec/satmux/portal.sh" "$F/usr/libexec/satmux/routerapi" "$D/usr/libexec/satmux/"
install -m755 "$F/www/cgi-bin/satmux" "$F/www/cgi-bin/satmux-api" "$D/www/cgi-bin/"
install -m644 "$F/www/satmux/index.html" "$F/www/satmux/app.js" "$D/www/satmux/"
install -m755 "$F/etc/hotplug.d/net/30-satmux-tether" "$D/etc/hotplug.d/net/"
install -m755 "$F/etc/hotplug.d/ieee80211/30-satmux-usb-wifi" "$D/etc/hotplug.d/ieee80211/"
install -m755 "$F/etc/hotplug.d/iface/30-satmux-portal" "$D/etc/hotplug.d/iface/"
install -m755 "$F/etc/uci-defaults/90-satmux" "$D/etc/uci-defaults/"

SIZE=$(du -sk "$D" | cut -f1)
cat > "$C/control" <<CTL
Package: satmux
Version: $V-1
Depends: libc, python3-light, python3-asyncio, python3-openssl, python3-urllib, python3-logging, python3-codecs, curl, iwinfo, nftables, jsonfilter
Source: router/openwrt/satmux
License: MIT
Section: net
Architecture: all
Installed-Size: $((SIZE * 1024))
Description: satmux travel-router mode
CTL
printf '/etc/config/satmux\n' > "$C/conffiles"
cat > "$C/postinst" <<'PI'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
[ -f /etc/uci-defaults/90-satmux ] && ( . /etc/uci-defaults/90-satmux ) && rm -f /etc/uci-defaults/90-satmux
/etc/init.d/dnsmasq reload 2>/dev/null
[ -f /tmp/satmux-was-enabled ] && { /etc/init.d/satmux enable; /etc/init.d/satmux start; rm -f /tmp/satmux-was-enabled; }
/etc/init.d/satmux-api enable
/etc/init.d/satmux-api restart
# GL.iNet's nginx service reloads only for nginx.conf: signal it so it reads gl-conf.d/satmux.conf
pidof nginx >/dev/null && nginx -t 2>/dev/null && nginx -s reload
exit 0
PI
cat > "$C/prerm" <<'PR'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/etc/init.d/satmux enabled && touch /tmp/satmux-was-enabled   # kept across upgrade and reinstall
/etc/init.d/satmux stop 2>/dev/null
/etc/init.d/satmux disable 2>/dev/null
/etc/init.d/satmux-api stop 2>/dev/null
/etc/init.d/satmux-api disable 2>/dev/null
/usr/libexec/satmux/guard.sh off 2>/dev/null
/usr/libexec/satmux/portal.sh off 2>/dev/null
/usr/libexec/satmux/usb-wifi.sh off   # USB radios off: no adapter left as an access point
exit 0
PR
cat > "$C/postrm" <<'PO'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
# GL.iNet's nginx service reloads only for nginx.conf: signal it so it reads gl-conf.d/satmux.conf
pidof nginx >/dev/null && nginx -t 2>/dev/null && nginx -s reload
exit 0
PO
chmod 755 "$C/postinst" "$C/prerm" "$C/postrm"
echo 2.0 > "$W/debian-binary"
T="tar --owner=0 --group=0 --numeric-owner -czf"
(cd "$D" && $T "$W/data.tar.gz" .)
(cd "$C" && $T "$W/control.tar.gz" .)
(cd "$W" && $T "$OUT/satmux_$V-1_all.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz)
echo "$OUT/satmux_$V-1_all.ipk"

# The Rust binaries for MT7621 routers (make rust-router), each its own package once it has been
# built: satmux-client (/etc/init.d/satmux uses it instead of the Python client) and
# satmux-routerapi (the router page's API instead of routerapi.py: /usr/libexec/satmux/routerapi).
#   arch_ipk <binary> <description> <run after install and removal>
arch_ipk() {
	RB="$REPO/rust/target/mipsel-unknown-linux-musl/release/$1"
	[ -x "$RB" ] || return 0
	# a binary older than the Rust sources would ship last week's code under this version
	if [ -n "$(find "$REPO/rust" -path "$REPO/rust/target" -prune -o \( -name '*.rs' -o -name Cargo.toml -o -name Cargo.lock \) -newer "$RB" -print | head -1)" ]; then
		echo "$1 is older than rust/: run make rust-router first" >&2
		exit 1
	fi
	W2="$W/$1"
	mkdir -p "$W2/data/usr/bin" "$W2/control"
	install -m755 "$RB" "$W2/data/usr/bin/$1"
	SIZE=$(du -sk "$W2/data" | cut -f1)
	cat > "$W2/control/control" <<CTL
Package: $1
Version: $V-1
Depends: libc, satmux
Source: rust/$1
License: MIT
Section: net
Architecture: mipsel_24kc
Installed-Size: $((SIZE * 1024))
Description: $2
CTL
	for s in postinst postrm; do
		printf '#!/bin/sh\n[ -n "$IPKG_INSTROOT" ] && exit 0\n%s\nexit 0\n' "$3" > "$W2/control/$s"
		chmod 755 "$W2/control/$s"
	done
	echo 2.0 > "$W2/debian-binary"
	(cd "$W2/data" && $T "$W2/data.tar.gz" .)
	(cd "$W2/control" && $T "$W2/control.tar.gz" .)
	(cd "$W2" && $T "$OUT/$1_$V-1_mipsel_24kc.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz)
	echo "$OUT/$1_$V-1_mipsel_24kc.ipk"
}
arch_ipk satmux-client "satmux client in Rust for MT7621 travel routers" \
	'[ -x /etc/init.d/satmux ] && /etc/init.d/satmux enabled && /etc/init.d/satmux restart'
arch_ipk satmux-routerapi "satmux router page API in Rust for MT7621 travel routers" \
	'[ -x /etc/init.d/satmux-api ] && /etc/init.d/satmux-api enabled && /etc/init.d/satmux-api restart'
