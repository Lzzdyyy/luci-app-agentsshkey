# Agent SSH Keys

LuCI plugin for issuing and revoking SSH keys used by agents to access an OpenWrt router.

## Current behavior

- Generates an Ed25519 SSH keypair when an administrator creates a key.
- Returns the private key once in the create response; the router keeps only the public key and metadata. Temporary private-key files are created under /tmp (normally tmpfs), with mode 0600, and removed before the response is sent.
- Installs managed public keys in /etc/dropbear/authorized_keys. Existing lines not marked as this plugin's entries are retained.
- Supports validity from one hour through 365 days. A procd-managed expiry worker checks every 60 seconds and removes expired keys.
- Revocation prevents new SSH connections after the authorized-keys file is updated. It does not terminate sessions that are already connected.
- The current Dropbear authorized-keys integration grants the same account privileges as the target SSH account (normally root); it does not provide per-key command or subsystem restrictions.

## Security notes

The LuCI session must be protected in transit. Prefer HTTPS and do not create keys over an untrusted network. The private key is returned to the browser in the HTTP response and cannot be recovered after that response; if the browser loses it, revoke that key and create another. Router backups include public keys and labels only.

Expiry enforcement is best-effort with a maximum nominal delay of about one minute, plus clock accuracy. Correct system time is required. An already authenticated SSH session remains active after expiry or revocation. SSH key usage is not yet recorded, so the Last Used field is shown as unavailable.

## Build

Place this directory in an OpenWrt SDK package feed, update and install the LuCI feed, select luci-app-agentsshkey in menuconfig, then build the package. Runtime dependencies are LuCI, OpenSSH key generation tools, and Dropbear.

This first implementation targets current stable OpenWrt LuCI and has not yet been built against a specific OpenWrt SDK revision.
