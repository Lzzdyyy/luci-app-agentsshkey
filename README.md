# Agent SSH Keys

LuCI application for issuing short-lived SSH keys that AI agents and automation scripts use to reach an OpenWrt router, so no account password ever has to be handed to them.

An administrator creates a key in the LuCI web interface, copies the private key once, and gives it to the agent. The router stores only the public key and its metadata. When the key expires or is revoked, new SSH logins with it are refused.

## Features

- Create Ed25519 keys from the LuCI page; the private key is shown exactly once, in the response to the create request.
- Validity from one hour to 365 days, chosen per key.
- Revoke a key at any time; status (`active`, `expired`, `revoked`) is visible for every key.
- A procd-supervised worker expires keys in the background (checks every 60 seconds).
- Managed public keys are written to `/etc/dropbear/authorized_keys` with an `agentsshkey:<id>` comment; unrelated lines are preserved.
- The LuCI API is protected by the session token (CSRF check on every mutating request) and by a dedicated rpcd ACL entry.

## Architecture

The package ships two front ends for the same backend, because LuCI installations differ:

- **Lua LuCI (used by most vendor and community firmwares)** - `luci.controller.agentsshkey` renders `view/agentsshkey/keys.htm` and exposes a JSON endpoint at `admin/services/agentsshkey/api`.
- **JavaScript LuCI** - `menu.d` + `htdocs/.../view/agentsshkey/keys.js` talk to the rpcd ubus object `agentsshkey`.

Both use the same core library, `/usr/lib/lua/agentsshkey/core.lua`. The ubus object is also usable directly from the shell:

```sh
ubus call agentsshkey list
ubus call agentsshkey create '{"label":"backup-agent","lifetime":"3600"}'
ubus call agentsshkey revoke '{"id":"<32 hex chars>"}'
```

## Install

With the OpenWrt SDK, drop this directory into a package feed and build `luci-app-agentsshkey` with `luci.mk`.

Without the SDK (the package contains only data files), the bundled packer builds a standard `.ipk`:

```sh
node build/mkipk.mjs --out luci-app-agentsshkey_1.1.0-1_all.ipk
opkg install luci-app-agentsshkey_1.1.0-1_all.ipk
```

The outer container defaults to the legacy gzip-tar layout because several opkg builds in recent firmwares reject `ar` containers; set `IPK_FORMAT=ar` if your opkg needs that layout.

After installing, open **Services -> Agent SSH Keys**.

## Security model

- The private key exists in plain text only in the create response and in the browser. Temporary key files are created under `/tmp` (mode 0600) and removed before the response is sent. `/etc/agentsshkey/keys.json` (mode 0600) holds public keys, labels, timestamps and status only.
- Serve LuCI over HTTPS. Creating a key hands the private key to whatever reads that HTTP response.
- A key grants the same privileges as the target account (normally `root`). Dropbear cannot restrict a key to a command or subsystem, so treat a key as full administrative access.
- Revocation and expiry stop new logins. Already established SSH sessions are not disconnected.

## Known limitations

- Expiry is enforced by a 60 second poll, so a key can outlive its stated expiry by up to about a minute. Correct system time is required.
- `last_used` is not recorded yet; the field is reserved in the metadata format.
- A lost private key cannot be recovered. Revoke it and create a new one.

## Tested on

- OpenWrt 24.10.5, x86/64, Dropbear 2026.94, LuCI `git-26.159.06565-3af75fc-1` (Lua flavour).
- Verified on the device: package install/removal, page rendering, key creation with one-time private key, login with the issued key, revocation, and background expiry.

## License

MIT. See `LICENSE`.
