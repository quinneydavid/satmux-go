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
  TITLE:=satmux travel-router mode (bonded cabin uplinks, transparent stream mode)
  DEPENDS:=+python3-light +python3-asyncio +python3-openssl +python3-urllib +python3-logging +curl +nftables +jsonfilter
  PKGARCH:=all
endef

define Package/satmux/description
  Runs the satmux client on the router: TCP from the listed LAN networks is redirected into satmux
  (0-RTT streams to the relay), carriers are spread over several cabin uplinks, QUIC is refused so
  browsers use TCP. Mode "stealth" (the side switch) leaves everything to an AmneziaWG interface.
endef

define Package/satmux/conffiles
/etc/config/satmux
/etc/satmux/profile
endef

define Build/Compile
endef

define Package/satmux/install
	$(INSTALL_DIR) $(1)/usr/share/satmux $(1)/etc/init.d $(1)/etc/config $(1)/etc/gl-switch.d $(1)/usr/libexec/satmux $(1)/etc/satmux
	$(INSTALL_DATA) $(CURDIR)/../../../satmux.py $(1)/usr/share/satmux/satmux.py
	$(INSTALL_BIN) ./files/etc/init.d/satmux $(1)/etc/init.d/satmux
	$(INSTALL_CONF) ./files/etc/config/satmux $(1)/etc/config/satmux
	$(INSTALL_BIN) ./files/etc/gl-switch.d/satmux.sh $(1)/etc/gl-switch.d/satmux.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/uplinks.sh $(1)/usr/libexec/satmux/uplinks.sh
	$(INSTALL_BIN) ./files/usr/libexec/satmux/login.sh $(1)/usr/libexec/satmux/login.sh
	$(INSTALL_DIR) $(1)/www/cgi-bin
	$(INSTALL_BIN) ./files/www/cgi-bin/satmux $(1)/www/cgi-bin/satmux
endef

$(eval $(call BuildPackage,satmux))
