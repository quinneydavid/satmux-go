# OpenWrt package for the satmux router mode. Build with the OpenWrt/GL.iNet SDK for the router's
# target (Mango 2 GL-MG1300: ramips/mt7621):
#   cp -r router/openwrt/satmux <sdk>/package/ && make -C <sdk> package/satmux/compile
include $(TOPDIR)/rules.mk

PKG_NAME:=satmux
PKG_VERSION:=$(shell cat $(CURDIR)/../../../VERSION 2>/dev/null || echo 0.0.0)
PKG_RELEASE:=1
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/satmux
  SECTION:=net
  CATEGORY:=Network
  TITLE:=satmux travel-router mode (transparent stream mode, router web app)
  DEPENDS:=+python3-light +python3-asyncio +python3-openssl +python3-urllib +python3-logging +python3-codecs +curl +iwinfo +nftables +jsonfilter
  PKGARCH:=all
endef

define Package/satmux/description
  Runs the satmux client on the router: TCP from the home and shared networks is redirected into
  satmux (0-RTT streams to the relay), QUIC is refused so browsers use TCP. The router web app at
  /satmux/ sets it up and shows devices, latency and a speed test. The side switch is Airplane Mode.
endef

define Package/satmux/conffiles
/etc/config/satmux
endef

define Build/Compile
endef

define Package/satmux/install
	$(INSTALL_DIR) $(1)/usr/share/satmux $(1)/etc/init.d $(1)/etc/config $(1)/etc/gl-switch.d $(1)/usr/libexec/satmux $(1)/etc/satmux $(1)/etc/satmux/signin
	chmod 700 $(1)/etc/satmux/signin
	$(INSTALL_DATA) $(CURDIR)/../../../satmux.py $(1)/usr/share/satmux/satmux.py
	$(INSTALL_BIN) ./files/etc/init.d/satmux $(1)/etc/init.d/satmux
	$(INSTALL_BIN) ./files/etc/init.d/satmux-api $(1)/etc/init.d/satmux-api
	$(INSTALL_DIR) $(1)/etc/nginx/gl-conf.d
	$(INSTALL_DATA) ./files/etc/nginx/gl-conf.d/satmux.conf $(1)/etc/nginx/gl-conf.d/satmux.conf
	$(INSTALL_CONF) ./files/etc/config/satmux $(1)/etc/config/satmux
	$(INSTALL_BIN) ./files/etc/gl-switch.d/satmux.sh $(1)/etc/gl-switch.d/satmux.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/uplinks.sh $(1)/usr/libexec/satmux/uplinks.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/login.sh $(1)/usr/libexec/satmux/login.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/usb-wifi.sh $(1)/usr/libexec/satmux/usb-wifi.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/usb-wifi-driver.sh $(1)/usr/libexec/satmux/usb-wifi-driver.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/wifi-reload.sh $(1)/usr/libexec/satmux/wifi-reload.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/airplane.sh $(1)/usr/libexec/satmux/airplane.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/guard.sh $(1)/usr/libexec/satmux/guard.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/portal.sh $(1)/usr/libexec/satmux/portal.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/routerapi $(1)/usr/libexec/satmux/routerapi
	$(INSTALL_DIR) $(1)/www/cgi-bin
	$(INSTALL_BIN) ./files/www/cgi-bin/satmux $(1)/www/cgi-bin/satmux
	$(INSTALL_BIN) ./files/www/cgi-bin/satmux-api $(1)/www/cgi-bin/satmux-api
	$(INSTALL_DATA) ./files/usr/share/satmux/routerapi.py $(1)/usr/share/satmux/routerapi.py
	$(INSTALL_DATA) ./files/usr/share/satmux/plane-wifi.json $(1)/usr/share/satmux/plane-wifi.json
	$(INSTALL_DATA) ./files/usr/share/satmux/openssl.cnf $(1)/usr/share/satmux/openssl.cnf
	$(CP) $(CURDIR)/../../../VERSION $(1)/usr/share/satmux/VERSION
	$(INSTALL_DIR) $(1)/www/satmux $(1)/etc/hotplug.d/net $(1)/etc/uci-defaults
	$(INSTALL_DATA) ./files/www/satmux/index.html ./files/www/satmux/app.js $(1)/www/satmux/
	$(INSTALL_BIN) ./files/etc/hotplug.d/net/30-satmux-tether $(1)/etc/hotplug.d/net/30-satmux-tether
	$(INSTALL_DIR) $(1)/etc/hotplug.d/ieee80211 $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/etc/hotplug.d/ieee80211/30-satmux-usb-wifi $(1)/etc/hotplug.d/ieee80211/30-satmux-usb-wifi
	$(INSTALL_BIN) ./files/etc/hotplug.d/iface/30-satmux-portal $(1)/etc/hotplug.d/iface/30-satmux-portal
	$(INSTALL_BIN) ./files/etc/uci-defaults/90-satmux $(1)/etc/uci-defaults/90-satmux
endef

define Package/satmux/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
[ -f /tmp/satmux-was-enabled ] && { /etc/init.d/satmux enable; /etc/init.d/satmux start; rm -f /tmp/satmux-was-enabled; }
/etc/init.d/satmux-api enable
/etc/init.d/satmux-api restart
# GL.iNet's nginx service reloads only for nginx.conf: signal it so it reads gl-conf.d/satmux.conf
pidof nginx >/dev/null && nginx -t 2>/dev/null && nginx -s reload
exit 0
endef

define Package/satmux/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
/etc/init.d/satmux enabled && touch /tmp/satmux-was-enabled   # kept across upgrade and reinstall
/etc/init.d/satmux stop 2>/dev/null
/etc/init.d/satmux-api stop 2>/dev/null
/etc/init.d/satmux-api disable 2>/dev/null
/usr/libexec/satmux/guard.sh off 2>/dev/null
/usr/libexec/satmux/portal.sh off 2>/dev/null
/usr/libexec/satmux/usb-wifi.sh off   # USB radios off: no adapter left as an access point
exit 0
endef

$(eval $(call BuildPackage,satmux))
