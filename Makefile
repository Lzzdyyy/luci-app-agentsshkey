include $(TOPDIR)/rules.mk

LUCI_TITLE:=Agent SSH Keys
LUCI_DEPENDS:=+luci-base +dropbear
LUCI_PKGARCH:=all

# Run the uci-defaults hook on install; keep in sync with build/mkipk.mjs.
define Package/luci-app-agentsshkey/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || { ( . /etc/uci-defaults/99-agentsshkey ) && rm -f /etc/uci-defaults/99-agentsshkey; }
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk
