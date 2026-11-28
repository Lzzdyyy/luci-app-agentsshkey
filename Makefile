include $(TOPDIR)/rules.mk

LUCI_TITLE:=Agent SSH Keys
LUCI_DEPENDS:=+luci-base +openssh-keygen +dropbear
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk
