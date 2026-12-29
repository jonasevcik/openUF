# openUF — Usage Guide

## 1. Dependencies

Install the following apk packages on the OpenWrt device before running openUF.
OpenWrt 25.12 replaced `opkg` with `apk`; on 24.10 and earlier substitute
`opkg update` / `opkg install`.

```sh
apk update
apk add lua lua-cjson luasocket lua-openssl luabitop libuci-lua iw lldpd nftables kmod-nft-bridge hostapd-utils usteer ip-bridge tc-tiny kmod-ifb
# A stock image ships wpad-basic-*, which a controller-pushed WLAN takes down.
# Swap it for the full build of the same library in one transaction (on
# opkg: opkg remove wpad-basic-mbedtls && opkg install wpad-mbedtls):
apk add wpad-mbedtls '!wpad-basic-mbedtls'
```

On OpenWrt 24.10 and earlier the package manager is `opkg install` rather than
`apk add`; the package names are the same, and `install.sh` picks whichever one
the device has.

| Package | Purpose |
|---|---|
| `lua` | Lua 5.1 runtime |
| `lua-cjson` | Fast JSON encode/decode |
| `luasocket` | TCP client for HTTP POST to controller |
| `lua-openssl` | AES-128-CBC **and AES-128-GCM** (replaces `luacrypto`, which was dropped from the 25.12 feeds). Effectively mandatory — see the GCM note below |
| `luabitop` | bit operations for Lua 5.1 |
| `libuci-lua` | `require("uci")` — every radio and WLAN read and write goes through it. Not pulled in by `lua`. Without it the device adopts, reports its ports and statistics and looks perfectly healthy, while `radio_table` goes out **empty** and the controller has no radio to push a WLAN onto: pushes are accepted and no SSID is ever created. openUF says so at startup rather than leaving you to find it |
| `iw` | Radio and station statistics. `iw-full` does as well: the installer checks for the `iw` command, not the package |
| `lldpd` | LLDP topology announcement and neighbor discovery |
| `openssl-util` | `openssl` CLI — last-resort AES-**CBC** fallback if `lua-openssl` is unavailable. This path cannot do GCM, so it is not sufficient to complete adoption on its own |
| `nftables` | Client block/unblock (`openuf/firewall.lua`) **and** Multicast Suppression (`openuf/bcfilter.lua`). ~490 KB with its kernel modules — the first thing that won't fit on a small-flash board, which leaves both features unavailable (openUF logs that rather than pretending) |
| `kmod-nft-bridge` | The Multicast/Broadcast Blocker, the L2 hardening (`bridge openuf_l2guard`) and the guest portal (`bridge openuf_guest`, lab-validated only). `nftables` does not pull it in, and without `nft_meta_bridge` the bridge family has no `meta` expression — so the blocker's drop rule is rejected while its table, chain and allow-list set all build normally. Client block/unblock works without it, except that a blocked Wi-Fi client the SSID's MAC filter still admits can reach the AP itself |
| `hostapd-utils` | `hostapd_cli` — each client's AKM for `is_11r`, a blocked client's entry in hostapd's deny list on every SSID, immediate deauth of a just-blocked wireless client, the controller's Client → Reconnect (`kick-sta`), client kick (Roaming Assistance), Minimum RSSI's 30 s kick, and restarting a WLAN's beacon when its WiFi Blackout Schedule ends or guest selfrun (`off`) is over |
| `tc-tiny` | `tc` — WiFi Speed Limit (`openuf/shaper.lua`). Busybox has no `tc`; without it the limit is recorded in UCI and never enforced. Its `htb`, `fq_codel`, `u32`, `mirred` and `police` are all openUF uses |
| `kmod-ifb` | The **upload** half of WiFi Speed Limit, queued: each SSID's incoming frames are redirected to an IFB device (`oufb<ifindex>`) and shaped there. Without it upload falls back to dropping the excess (tc `police`), which TCP handles far worse (lab: 0.78 Mbit/s under a 2 Mbit/s limit with a tight bucket). openUF logs `no IFB device (install kmod-ifb)` once |
| `kmod-sched-act-police` | Only for that fallback, when `kmod-ifb` is missing. `police` is a tc *action*, a separate module absent from a stock filogic image |
| `coreutils-stat` | `stat` — only if your build has no `stat` applet (some do not). `inform.lua` uses `stat -c %Y` to notice an out-of-process `state.json` write, i.e. an SSH `set-adopt` or a manual `reset-inform`; without it those are ignored until restart. Enabling busybox's own `stat` applet is smaller |
| `dnsmasq` | **Optional**, only for DNS Assistance (`dns_assistance = true`, [§ DNS Assistance](#dns-assistance-opt-in)). openUF runs its own instance; the stock `dnsmasq` service stays stopped and disabled. `install.sh` does not install it |
| `usteer` | Band Steering (Behavior Controls) — ubus-based client-steering daemon, driven by `openuf/usteer.lua`. Roaming Assistant needs it too, for its view of which AP hears a client how loudly |
| `wpad-mbedtls` (or `wpad-openssl`, `wpad-wolfssl`, `wpad`, `wpad-mesh-*`, `hostapd-*`) | Full hostapd build — **required, not optional.** The controller sends `aaa.<n>.bss_transition` with every WLAN, so openUF always writes `bss_transition`, and `wpad-basic-*` (built without `CONFIG_WNM`) stops at "unknown configuration item 'bss_transition'" with the radio down. Any full build will do. It conflicts with the basic one, so a plain `apk add` of it fails: swap with `apk add wpad-mbedtls '!wpad-basic-mbedtls'` |

`install.sh install` installs all of the above automatically when missing, so a
manual `apk add` is only needed if you're not using the installer. It reads the
hostapd binary, not the package name: a full build has the `wnm_sleep_mode`
option compiled in (a grep for `bss_transition` is no test, since a basic binary
carries `bss_transition_query_rx` and similar event names). A full build is left
alone, so no SSID bounces for nothing. A basic one is replaced by the full build
of the same crypto library: on apk in one transaction that changes nothing if it
fails, on opkg only after the new package has downloaded, with the basic build put
back if the install still fails. Then `wpad` is enabled and restarted, so hostapd
re-executes and comes back at the next boot.

> **AES-GCM is required for adoption.** UniFi Network Application 10.4.57 will
> not finish provisioning a device until it has received a genuine
> AES-128-GCM-encrypted inform; a device that can only do CBC stays stuck at
> "Adopting" indefinitely. openUF's GCM support needs a `lua-openssl` build with
> AEAD/GCM available — the `openssl-util` CLI fallback above is CBC-only and will
> not get you adopted. OpenWrt 24.10's `lua-openssl` 0.8.5 works too
> ([why it needs care](PROTOCOL-VALIDATION.md#lua-openssl-085-cannot-pass-gcm-aad)). See docs/WIRE-REFERENCE.md's "The GCM provisioning gate".

There is no Lua zlib binding in the OpenWrt 25.12 feeds. openUF therefore sends
inform payloads uncompressed and decompresses zlib-compressed controller
responses with a bundled pure-Lua inflater (`openuf/inflate.lua`), so no zlib
package is required.

Only required if your inform URL uses `https://` (uncommon — the UniFi default
is `http://…:8080/inform`): `apk add luasec` for the TLS client. Without it, an
`https://` URL fails with a clear error instead of connecting in cleartext.
`install.sh` installs it for you when — and only when — the URL it finds (the
adopted `state.json`, else `conf.lua`'s default) actually is `https://`.

---

## 2. Installation

Download the latest release directly on the device over SSH — no git client or scp required:

```sh
# On the OpenWrt device
mkdir openuf-install && cd openuf-install
wget https://github.com/jonasevcik/openUF/releases/latest/download/openuf.tar.gz
tar xzf openuf.tar.gz
sh install.sh install
```

Optionally verify the download before installing:

```sh
wget https://github.com/jonasevcik/openUF/releases/latest/download/openuf.tar.gz.sha256
sha256sum -c openuf.tar.gz.sha256
```

Releases are tagged `vX.Y.Z`; each tag push builds and publishes a new `openuf.tar.gz` via
GitHub Actions. If you're working from a git checkout instead (e.g. for development), the old
transfer-then-install flow still works:

```sh
# From your development machine
scp -r openuf/ install.sh root@<device-ip>:/tmp/openuf/
ssh root@<device-ip> "cd /tmp/openuf && sh install.sh install"
```

What `install.sh install` does:
- Copies `openuf/` to `/opt/openuf/` — **an existing `conf.lua` is kept**, and the shipped
  default lands beside it as `conf.lua.dist`. That file holds the modelmap selection,
  `l2_announce` and `bootstrap_adopt_user`, none of it re-derivable; overwriting it on an
  adopted AP resets the board to the generic profile, which changes `lan_cpueth`, changes
  the identity MAC, and leaves the controller unable to recognise the device. Because it is
  preserved, **re-running the installer is safe** — which is how you top up a dependency
  added by a later version
- Creates `/etc/openuf/` (state directory)
- Adds `/etc/openuf/` and `/opt/openuf/conf.lua` to `/etc/sysupgrade.conf`, so that a
  firmware upgrade keeps them. `sysupgrade` preserves `/etc/config` and a short built-in
  list and knows nothing about either path; without this a stock upgrade takes
  `state.json` — mac, authkey, cfgversion, `swvlan_backup` — and the modelmap selection
  with it, and the AP comes back unadopted, posing as a generic dualband AP the
  controller no longer recognises. Each line is appended only if it is not already there
  and nothing else in the file is touched, so a keep list you maintain yourself is safe.
  The Lua tree is deliberately *not* preserved: the installer reinstalls it, and carrying
  an old copy onto a new OpenWrt is a silent version mismatch
- Symlinks `/opt/openuf/hook/syswrapper.sh` → `/usr/bin/syswrapper.sh`
- Creates `/etc/init.d/openuf` with two procd service instances (announce + inform)
- Enables and starts the service, or restarts it when it is already running: procd ignores
  a `start` of a running service, which left a re-install running the old code until a reboot
- Enables and starts `lldpd`

To uninstall:
```sh
sh install.sh uninstall
```

Uninstall removes the `/opt/openuf/conf.lua` line from `/etc/sysupgrade.conf` — the file
is gone with `/opt/openuf/` — but **keeps the `/etc/openuf/` line**. The state directory
itself is left intact so that the authkey survives, and un-registering it would let the
next firmware upgrade delete exactly what it is being kept for. Remove that line by hand
if you also delete `/etc/openuf/`; leaving it costs nothing either way.

---

## 3. Configuration

### Hardware model map (`openuf/conf.lua`)

Select the modelmap that matches your hardware:

```lua
-- For TP-Link Archer C5 v1 (dual-band, board-specific):
dev = dofile("modelmap/archer-c5-v1.lua")

-- For TP-Link TL-WDR3500 v1 (dual-band, board-specific):
dev = dofile("modelmap/tl-wdr3500-v1.lua")

-- For Xiaomi Mi Router AX3000T (802.11ax, DSA — no swconfig):
dev = dofile("modelmap/xiaomi-ax3000t.lua")

-- For BT Home Hub 5 Type A (lantiq xrx200, DSA — no swconfig;
-- VLAN-tagged SSIDs assume the uplink cable is in lan1):
dev = dofile("modelmap/bt-homehub-v5a.lua")

-- For any other dual-band OpenWrt AP:
dev = dofile("modelmap/generic-dualband-ap.lua")

-- For TP-Link WR1043ND v2 (single-band):
dev = dofile("modelmap/tl-wr1043ndv2.lua")
```

Prefer a board-specific map where one exists. A generic profile cannot know your
board's LED name (so Locate and the LED toggle do nothing) or which of its ports
is the uplink — and it gets the uplink wrong on an Archer C5 deployed as an AP,
which uses `eth1` and never touches `eth0`.

**swconfig or DSA?** `which swconfig` on the device settles it. A board with no
`swconfig` binary (anything on a modern target — mediatek/filogic, ath79's
successors, ipq40xx…) is DSA, and its map looks different: each socket is
already its own netdev, so the ports are listed by `ifname` and there is **no
`dev.conf.vlan` at all**. Don't invent one — it is what makes openUF shell out
to a `swconfig` that isn't there. `modelmap/xiaomi-ax3000t.lua` is the worked
example.

The modelmap sets:
- `dev.conf.net.lan_cpueth` — LAN CPU ethernet port (e.g. `eth1`); also the trunk port
  used to create VLAN-tagged sub-interfaces (`eth1.<vlanid>`) for controller-pushed VLAN SSIDs
- `dev.conf.vlan.mib_poll_ms` — how often the switch driver refreshes its per-port byte
  counters, which is where the Ports view's Tx/Rx figures come from. openUF turns polling on
  at startup (500 ms) when the driver ships it off, which an AR8327 does; set `false` to
  leave the switch alone, at the cost of 0 B on every socket
- `dev.conf.net.ports`      — the ports openUF reports to the controller, one entry per
  **physical socket** on a board with a switch: `{idx = 1, swport = "lan1"}`, where `idx`
  is the UniFi `port_idx` and `swport` names a key in `dev.conf.vlan.ports`. Pin each
  `idx` to a socket and leave it alone — the controller keys per-port settings on it.
  Do **not** flag one as `uplink`: openUF detects which socket the uplink cable is in
  from the switch's ARL table, so the flag follows a replug and the other sockets report
  their own link speed and their own wired clients. A board with no switch map instead
  uses the netdev shape (`{idx = 1, ifname = "eth0", uplink = true}`), which on a switch
  board can report only the CPU port's internal link. The two mix: a socket wired to its
  own MAC/PHY instead of the switch (the TL-WDR3500's WAN socket, `eth1`) is listed with an
  `ifname` and no `swport`, and sysfs then describes that socket correctly. Count the RJ45
  sockets on the case — the list should have one entry each.
  On a **DSA** board every socket takes the netdev shape and still gets no `uplink` flag:
  there the uplink is detected from the bridge FDB (`bridge fdb show br br-lan`, which
  names the port each MAC was learned on) instead of from a switch ARL table. Keep the
  flag only for a board where neither source can answer
- `dev.conf.net.wan_cpueth` — WAN-side CPU netdev (e.g. `eth0`). Only used as the uplink
  entry of a fallback `port_table` for a board that declares no `dev.conf.net.ports`
- `dev.conf.vlan.device`    — swconfig device name (e.g. `switch0`), as `swconfig list`
  reports it. Boards that name it something else — `switch1` is common on ath79 and
  ramips — must set this, or every `swconfig` call silently addresses the wrong device
  and per-socket port reporting falls back to the CPU-port netdev. Not used on a DSA
  board, which has no swconfig at all
- `dev.conf.led`            — status LED, driven by the controller's Locate action and its
  **Manage → LED** toggle. Accepts a full sysfs path (`/sys/class/leds/tp-link:green:wlan`)
  or a bare LED name (`tp-link:green:wlan`). `nil` by default, since a generic profile can't
  know the board's LED — LED control is a silent no-op until you set it. Find yours with
  `ls /sys/class/leds`.
  ⚠️ **Check the LED you name is actually wired.** `/sys/class/leds` lists what the drivers
  registered, not what the case has. A radio LED (`mt76-phy0`, `phy0-led`) is registered by
  the wireless driver on every board whether or not the pin goes anywhere — Locate will
  report success and blink nothing. And a board whose LEDs are on GPIO needs the
  `kmod-leds-gpio` module: without it the device tree's LEDs never register at all, the
  GPIOs stay unclaimed at whatever the bootloader left, and only the radio LEDs show up.
  Both were true of a Xiaomi AX3000T. Confirm by writing to it and looking at the box:
  ```sh
  echo none > /sys/class/leds/<led>/trigger; echo 1 > /sys/class/leds/<led>/brightness
  ```
- `dev.openuf.uap.ufmodel`  — Which ufmodel file to load (e.g. `"u6iw"`)
- `dev.openuf.uap.hwassign` — UCI radio names to report to the controller
  (e.g. `{"radio0", "radio1"}`). Every other `wifi-device` on the board is left out of
  `radio_table`, so a radio the emulated model doesn't have (a third phy, a mesh- or
  monitor-only one) is neither shown nor configurable in the UI. Omit it — or leave it
  empty — to report every radio UCI knows about, which is what a modelmap without the
  field means. openUF never touches an unreported radio: a config push naming one is
  refused rather than applied

### Device identity (`openuf/ufmodel/u6iw.lua`)

The U6-InWall identity is configured in `ufmodel/u6iw.lua`.  The firmware version
(`fw.ver`) must be accepted by your controller.  If the controller rejects the
device with "firmware too old" or similar, increment `fw.ver` and try again.

```lua
uap = {
    platform = "U6IW",
    model    = "U6IW",
    fw = {
        pre        = "U6IW.",
        ver        = "6.6.55",    -- tune this if the controller rejects the device
        buildtime  = "230801.1200",
        factoryver = "6.5.28"
    },
    ...
}
```

### Paths and options (`openuf/conf.lua`)

```lua
config = {
    use_only_unifi_wlan = true,  -- disable non-openuf_ SSIDs during provisioning
    plugins = {},                -- third-party WLAN-option plugins, see "Plugins" below
    inform_url  = "http://unifi:8080/inform",   -- default URL (overwritten at adoption)
    state_file  = "/etc/openuf/state.json",
    l2_announce = true,          -- see below
    debug_dump_file = nil,       -- see below
    debug_dump_max_bytes = 4194304,
    bootstrap_adopt_user = nil,  -- see below
}
```

`l2_announce` — on by default; sends the UDP discovery broadcasts that make the
device appear in UniFi Discover with no `set-inform` at all. The same process
listens on UDP 10001 for the whole of its life, adopted or not, and answers the
discovery requests the UniFi app, WiFiman's Discovery tab and the Device Discovery
Tool broadcast, so they list the AP with its model, name and firmware (one reply
per asker and request type per half second). Requests sent to the discovery multicast
group `233.89.188.1` are answered too; IPv6 (`ff02::1`) requests are not, because the
listener is IPv4 only (see docs/WIRE-REFERENCE.md, "Discovery requests"). `false` turns the broadcast and the responder off together.
Set it to `false` to be adopted over L3 only, and restart the service (the init script reads this
and simply doesn't start the broadcaster). The reason to turn it off isn't
noise: a controller that discovered a device via L2 adopts it *by SSHing in*,
so on a device that can't accept that login, adoption fails while the inform
loop looks perfectly healthy — see § 4.

`debug_dump_file` — opt-in, off by default. When set to a path (e.g.
`"/var/log/openuf-informs.log"`), every decrypted controller inform response is
appended verbatim, with a UTC timestamp, before it's dispatched. Used to capture
ground-truth payload shapes when validating field assumptions (`system_cfg`,
`cmd` dispatch, etc.) against a real UniFi controller — see
[PROTOCOL-VALIDATION.md](PROTOCOL-VALIDATION.md).

`debug_dump_max_bytes` — ceiling for that dump, default 4 MiB, `0` for none.
The dump is append-only and the inform loop writes to it every few seconds, so
left unattended it grows without bound — and its usual home is `/tmp`, which on
these boards is a RAM disk. One left on for five weeks reached 31.7 MB, 55% of a
59 MB tmpfs, on course to starve `state.json` writes and `apk` alike. Past the
cap the file **restarts** rather than rotating, leaving a marker line saying so:
a second generation would double the peak footprint on exactly the boards least
able to afford it, and a capture is read from its tail anyway.

The same flag also turns on a **dropped-key report** on stderr: one line per
config blob listing the keys no parser consumed, collapsed to key shapes with
counts, e.g.

```
inform: mgmt_cfg: 2 dropped key(s): mgmt_url x1, report_crash x1
inform: system_cfg: 12 dropped key(s): switch.port.<n>.name x5, switch.vlan.<n>.id x4, ...
```

Most of what it lists is dropped deliberately (each case is explained in
docs/WIRE-REFERENCE.md's `system_cfg` section) — its value is showing you when
the controller starts sending something openUF has *never* seen, which is how
two whole features sat unnoticed in every capture for months. Key names and
counts only: these blobs carry passphrases and the adoption key, so no value is
ever logged.

Not behind that flag, because it is rare: a controller request openUF has no handler
for is logged by name, with a count since the daemon started:

```
inform: unhandled cmd 'clear-counters' (1 since start) -- ignored
```

Some of these are expected, such as other device classes' commands. A name not listed in
docs/WIRE-REFERENCE.md's cmd list is a request openUF should probably answer, so please report it.

`bootstrap_adopt_user` — set by `install.sh install --bootstrap-adopt`, not by
hand. Names the temporary SSH bootstrap account (see § SSH prerequisite below)
that `inform.lua` should lock/unlock as the device's adopted state changes.

### Plugins

A plugin lets a recipe that openUF does not ship, typically one that needs extra software on the
AP, edit the UCI options of the WLANs openUF provisions. It lives in its own project; openUF only
offers the hook. **Third-party plugins are unsupported by openUF, and a plugin is Lua running as
root**: list only code you have read.

Off by default. A plugin is `/etc/openuf/plugins/<name>.lua`, loaded only when named in
`config.plugins` (`conf.lua`) or on a line of `/etc/openuf/plugins.enabled` (the file an installer
should edit). A changed plugin set or plugin file makes openUF ask the controller for a fresh push
at the next start; Force Provision does the same at once. Failures are logged
(`logread | grep "openuf: plugin"`) and skipped, and the push goes on. The contract, the `ctx`
reference, uninstall order, versioning and testing are in [docs/PLUGINS.md](docs/PLUGINS.md).

---

## 4. Adoption flow

### SSH prerequisite

The controller SSHes into the device as `root` to run `syswrapper.sh set-adopt` during adoption.  **SSH must be accessible and the root password must be set** before clicking Adopt:

```sh
# On the OpenWrt device — set a root password if not already done
passwd root
```

Confirm SSH works from the controller's network before attempting adoption.  A fresh OpenWrt install often has a blank root password and SSH enabled; set the password first.

> **Security note:** openUF accepts a new `authkey` from the `mgmt_cfg` payload
> only while **not yet adopted** (needed for L3 adoption to complete at all — see
> the L3 section below and [PROTOCOL-VALIDATION.md](PROTOCOL-VALIDATION.md)).
> Once adopted, that field is ignored — key rotation only happens via the SSH
> `set-adopt` path from that point on, matching real L2 hardware behavior.

#### Optional: zero-touch bootstrap adoption (`--bootstrap-adopt`)

Real Ubiquiti hardware ships a factory-default `ubnt`/`ubnt` SSH account
specifically so first adoption works without presetting anything — live testing
against a real controller (see PROTOCOL-VALIDATION.md) confirmed the controller's
SSH client tries exactly that account for L2-discovered, not-yet-adopted devices,
regardless of any admin-configured "Device SSH Authentication" credentials.
`install.sh install --bootstrap-adopt` sets up the same thing, scoped as tightly
as this project can manage:

```sh
sh install.sh install --bootstrap-adopt
```

- The account is **non-root**, a member of a dedicated `openuf` group with
  write access to `/etc/openuf` only — no other privilege, ever, even
  transiently.
- Its login shell (`openuf/hook/adopt-shell.sh`) is a forced-command wrapper
  that permits exactly one thing: running `[/usr/bin/]syswrapper.sh set-adopt
  <url> <key> [<mac>]`. Any other command, or a plain interactive login attempt, is refused
  outright — the account can never be used as a general-purpose shell.
- dropbear refuses a login whose shell is missing from `/etc/shells`, so the
  installer lists `adopt-shell.sh` there (sysupgrade keeps the file). The
  password is set with busybox `passwd`: OpenWrt has no `openssl` CLI by default.
  The account needs dropbear's password login (`PasswordAuth on`, the OpenWrt
  default). Re-running `install` repairs an account made by an older installer,
  which left it unlisted and, without `openssl`, with an empty password.
- Once the device is adopted, `inform.lua` locks the account (`passwd -l`) —
  it detects this within one poll interval (~10s) of the SSH-driven
  `set-adopt` writing new state. It re-enables the account automatically on
  a factory reset (`reset-inform`, or a controller-initiated "Forget Device"),
  so re-adoption after a reset works the same zero-touch way.
- This is entirely opt-in: a plain `install.sh install` (no flag) never
  creates this account and behaves exactly as documented above — the admin
  sets their own root password.

`uninstall` always removes the bootstrap account and its `/etc/shells` line if
present, regardless of whether `--bootstrap-adopt` is passed to it.

### L2 adoption (device and controller on the same subnet)

1. Start openUF (`/etc/init.d/openuf start` or `sh install.sh install`)
2. The `announce.lua` process sends UDP broadcasts to port 10001 every 10 seconds
3. The device appears in **UniFi Discover** with model "U6IW"
4. Click **Adopt** in the controller
5. The controller SSHes into the device and runs:
   ```sh
   syswrapper.sh set-adopt http://<controller>:8080/inform <32-char-hex-key>
   ```
6. `syswrapper.lua` stores the new authkey and sets `adopted = true` in `/etc/openuf/state.json`
7. The device appears as **Connected** in the controller

> **The controller picks the adoption path from how it discovered the device,
> not from where it is.** A device it heard via L2 broadcast gets the SSH
> treatment above even when it sits on the controller's own subnet and informs
> perfectly — confirmed against a real UniFi OS gateway, which SSHed in three
> times on the Adopt click, failed (`Login attempt for nonexistent user`), and
> parked the device at **Connection Interrupted** while the inform loop kept
> running normally. If SSH can't succeed on your device, set
> `config.l2_announce = false` in `conf.lua` and restart: with no broadcasts the
> controller treats it as L3-discovered and delivers the key over the inform
> channel instead. Forget any device record created while broadcasts were on
> first — the controller remembers how it found it.

### L3 adoption (device and controller on different subnets)

1. Manually point the device at the controller:
   ```sh
   syswrapper.sh set-inform http://<controller-ip>:8080/inform
   ```
2. The device starts sending inform packets to the controller
3. It appears as **Pending** in the controller
4. Click **Adopt**

> **No SSH is involved in L3 adoption.** For **L3-discovered** devices the
> controller explicitly logs `discovered via L3 inform, skip SSH adoption` and
> never attempts SSH at all — unlike the L2 flow documented above. It delivers
> the new `authkey` directly in the `mgmt_cfg` field of the `setparam` response
> sent right after the Adopt click — confirmed against a real controller and
> reproduced from a clean environment. openUF's `inform.lua` accepts this only
> while unadopted. Adoption completes to **Connected** — provided the device can
> encrypt with AES-GCM (see § 1). **A device that stays at "Adopting" forever has
> no working GCM backend**, which is the one failure that looks like a
> controller-side problem and is not.

---

## 5. State file

Persistent state is stored at `/etc/openuf/state.json` — or wherever
`conf.lua`'s `state_file` points, which the inform daemon, the L2 broadcaster
and `syswrapper.sh` all read, so all three agree on one file. Change it before
adoption: moving it afterwards leaves the authkey behind and the controller
stops recognising the device.

It is written to a per-process `state.json.tmp.<pid>` and renamed into place
only when the write and the close both succeeded, so a power cut or a full
overlay never leaves a half-file behind: the save fails and the old file stays.
That matters because a `state.json` that will not parse, or has no 32-hex-digit authkey for
an adopted device, is read at startup as "start from defaults": the device comes back up
unadopted, with the well-known key, and says so on stderr. A running openUF ignores such a
file instead, keeping what it has in memory (it is no Forget: the WLANs stay).

The file holds the authkey, so it is `0600`, or `0660` with group `openuf` when
`bootstrap_adopt_user` is set (that account reads it before `set-adopt` rewrites
it). Every save sets the mode before the key is written. An older install left
it `0644`; re-running `install.sh install` removes the world bits at once.


```json
{
  "adopted":    false,
  "authkey":    "ba86f2bbe107c7c57eb5f2690775c712",
  "cfgversion": "",
  "inform_url": "http://unifi:8080/inform",
  "use_gcm":    false,
  "upgrade_requested_version": "",
  "upgrade_requested_url":     "",
  "blocked_stas": []
}
```

| Field | Description |
|---|---|
| `adopted` | `true` after successful adoption; `false` resets `authkey` to default on load |
| `authkey` | 32 hex chars (16-byte AES-128 key); default = pre-adoption key |
| `cfgversion` | Opaque string the controller uses to push config updates |
| `upgrade_requested_version` / `upgrade_requested_url` | Set when the controller sends an `upgrade` command; stored for visibility only — openUF never downloads or flashes firmware (see below) |
| `inform_url` | URL for the inform heartbeat (every 10 s, or the interval the controller's `noop` names). Seeded from `conf.lua` on a first boot (or after a factory reset) and overwritten by the controller or by `syswrapper.sh set-inform`; once present here it always wins over `conf.lua` |
| `use_gcm` | `true` when the controller has requested AES-128-GCM encryption (`use_aes_gcm=true` in mgmt_cfg) |
| `blocked_stas` | MACs blocked from the controller's Clients view; re-applied to nftables on startup and to hostapd's deny list, so blocks survive restarts. The deny list is checked once a minute, at once when one of hostapd's control sockets in `/var/run/hostapd/` is replaced (hostapd restarted or an SSID rebuilt), and every heartbeat for 60 s after a config push or a Forget. A reload openUF did not run that keeps the SSID (LuCI, `wifi reload` by hand) is caught within a minute; until then the client can associate, but nftables drops its traffic. Replaced by the controller's `blocked_sta` list on every config push, so it can't drift from the controller's list |
| `guest_wlans`, `guest_authorized`, `guest_portal`, `guest_token`, `guest_selfrun`, `guest_vaps_down`, `guest_wg_ips` | Guest portal state (⚠️ lab-validated only). `guest_wlans`: the wlanconf ids of the guest WLANs while the controller has the portal on, replaced on every config push. `guest_authorized`: each MAC the controller sent `authorize-guest` for, with the time it arrived; `unauthorize-guest` removes it and disconnects the guest. This map is where each station's `authorized` on a portal WLAN comes from (`true` everywhere else), and it fills the `authorized` nft set. It holds at most 512 entries; past that the oldest goes, and the controller re-authorizes it on the next heartbeat if its guest record is still active. `guest_portal`: the guest WLANs' rules as translated (`chains`), whether the portal is on (`portal`), its URL and the guest WLANs' ids (`wlans`), present while any guest WLAN has rules. `guest_token`: generated once, then reported while the portal is on. `guest_selfrun`: `pass` or `off`, from `mgmt_cfg`'s `selfrun_guest_mode`. `guest_vaps_down`: the guest WLANs `off` took down, until the controller answers again. `guest_wg_ips`: the walled garden's domain entries as resolved, `{allowed = {name = {ip, …}}, restricted = …}` — kept so a reboot rebuilds the rules without waiting on DNS, and so a name that stops resolving keeps the addresses it had. See § Guest portal |
| `sta_rates` | Each client's own WiFi Speed Limit from `rate-update` (`up`/`down` in kbps, `-1` = no limit that way), for clients associated to this AP only. A client's entry goes when it leaves or reconnects, as the firmware's per-station class does; the controller sends it again on every connect |
| `swvlan_backup` | Original `ports` strings of the stock `switch_vlan` sections, snapshotted before per-port VLAN assignment first modifies them; used to restore them (see § 6) |
| `swvlan_stripped` | The port tokens openUF has taken out of each stock `switch_vlan` section, so a port re-enabled or moved back returns without overwriting other edits to that section |
| `swvlan_added` | The tokens openUF has put into those sections, so it can take exactly them out again |
| `ip_mode`, `static_ip`, `static_netmask`, `static_gateway`, `static_dns` | The last "IP Settings" push the device applied. A push it could not apply (libuci refused the commit, the kernel refused the address, or the model map names no `lan_cpueth`) is logged and not recorded, so the record always matches what runs. `ip_mode` is `"static"` or `"dhcp"`; the `static_*` fields are set only in static mode and cleared on a revert to DHCP. `static_dns` is an array in the controller's primary/secondary order. A static push writes `proto=static`, `ipaddr`, `netmask`, `gateway` and `dns` on the UCI `network.lan` interface and runs `/etc/init.d/network reload`, so netifd stops its own DHCP client and owns the address, route and resolver; a revert to DHCP sets `proto=dhcp`, removes those options and reloads. A push that already matches UCI writes nothing. If the board has no UCI binding or no `lan` interface (or `lan` is neither `dhcp` nor `static`), openUF falls back to live `ip addr`/`ip route` and a `resolv.conf` write on `lan_cpueth`'s bridge (the port itself when it has none), and a reboot discards that. In static mode the record is re-applied on every start (a read-and-compare on the UCI path), because the controller does not re-push it (a matching `cfgversion` gets a `noop` back, carrying no `system_cfg` at all) — the same reason `blocked_stas` and `led_enabled` are reconciled at startup. On DHCP, DNS is left to the lease |

To reset to factory defaults:
```sh
syswrapper.sh reset-inform
```

A reset, or the controller's **Forget** (`setdefault`), also removes what the controller set up.
UniFi firmware erases its config and reboots. openUF undoes its own writes without the reboot:
- all `openuf_` wifi-iface and VLAN network sections, then `wifi reload`
- `minrssi_*`, `loadbalance_maxsta` and the stamped rate options on each `wifi-device`
- per-port VLANs, band steering, l2guard, the guest portal and the 11k-scan cron job
- Airtime Fairness and the LED are turned back on
- your own SSIDs that `use_only_unifi_wlan` disabled are switched back on

What stays: timezone and NTP (§ 6), each radio's channel, width, power and country, the
management address, and, after a Forget, the inform URL. A forgotten device keeps informing the same
controller and shows up there ready to adopt. A `reset-inform` goes back to conf.lua's
`inform_url`. If that names the controller by host name (the shipped `http://unifi:8080/inform`),
an L3 adoption fails with HTTP 400 (`invalid inform_ip`), so run
`syswrapper.sh set-inform http://<controller IP>:8080/inform` first.

Forget also deletes the device record on the controller. After re-adopting, set its name,
channels, channel width, port VLANs and LED again.

---

## 6. WiFi provisioning

When the controller pushes a config, `ucihelper.lua` applies it via OpenWrt UCI.  Only sections prefixed with `openuf_` are created or deleted.

A push whose WiFi pass fails (a raise, or a UCI commit libuci refuses) is applied once more from scratch, then given up on with a log line, as the UniFi firmware falls back from a fast apply to one full provision (U7LR 6.8.2). The pushed `cfgversion` is kept either way, as the firmware keeps it, so the controller does not re-send the push.

`use_only_unifi_wlan` (default `true`) additionally sets `disabled=1` on every *other* `wifi-iface`, so the radios carry only what the controller provisioned.  openUF stamps each SSID it turns off with `openuf_autodisabled=1`; setting the option back to `false` re-enables exactly those and leaves everything else as-is, so an SSID you had disabled yourself is never switched back on.  Set it to `false` from the start to keep hand-configured SSIDs broadcasting alongside the controller's.

A `wifi-iface` whose `mode` is not `ap` — an 802.11s mesh point, or a station interface — is exempt regardless. Those are *links*, not SSIDs competing on the air, and one of them may be the AP's own uplink: switching it off would take the device off the network entirely. If an earlier openUF had already stamped one, it is switched back on.

Settings carried through from the controller:

| Controller setting | Applied as |
|---|---|
| SSID, passphrase, security | `wifi-iface` ssid/key/encryption |
| Hide WiFi Name | `hidden` (hostapd `ignore_broadcast_ssid`) |
| MAC Address Filter | `macfilter` (`allow`/`deny`) + `maclist`; off removes both. An **Allow** filter with no addresses is `macfilter=allow` with no `maclist`, which OpenWrt turns into `macaddr_acl=1` and an empty accept file: every client is refused, as on the firmware (U7LR 6.8.2) |
| Lock to AP | the same `macfilter` + `maclist` on every **other** AP: the locked client is added to a deny list (`macfilter=deny` when the WLAN has no filter) and removed from an allow list, as the firmware keeps it on a separate deny list. The controller only sends a lock for a wireless client and while the AP it is locked to is online. A changed list restarts that WLAN's BSS on those APs, dropping their clients for a moment, as any MAC Address Filter change does: OpenWrt's `hostapd.uc` takes the files-only path only for the PSK, SAE and VLAN files, not the MAC lists. The firmware adds the entry live |
| WiFi Speed Limit (per WLAN, or per client) | `tc`, not a hostapd option: one HTB class **per client** on the SSID's netdev (download) and on its IFB (upload), see below. The WLAN's profile is stored as `openuf_ratelimit_down`/`openuf_ratelimit_up` (kbps) on the section; a client's own profile is `sta_rates` in `state.json` |
| WPA2 / WPA3 / WPA2-WPA3 mixed | `encryption=psk2`/`sae`/`sae-mixed`, from the pushed AKM set **plus** `wpa3.transition` — SAE replaces WPA-PSK on the wire, so the AKM alone cannot tell mixed from WPA3-only. Depends on openUF advertising `radio_caps2` bit `0x1` |
| SAE tuning | `sae.anti_clogging` → `sae_anti_clogging_threshold`, `sae.sync` → `sae_sync` (both as `hostapd_bss_options` raw lines), `sae.groups` → `sae_groups`; only on `sae`/`sae-mixed`. `sae.groups` needs the ucode wifi generator (25.12+); the raw lines work on 24.10 too. The controller sets them over REST only (`sae_anti_clogging`, `sae_sync`, `sae_groups`) |
| Enhanced Open (OWE) | `encryption=owe`, from `wpa.key.1.mgmt=OWE` with no `aaa.<n>.wpa`, or, as the firmware reads it, from a WLAN with no key management at all whose `wpa3.support=enabled` comes with `wpa3.transition=disabled` (an absent `wpa3.transition` counts as on and leaves the WLAN open). **Transition mode** arrives as two VAPs per radio with the same SSID (open + hidden OWE, linked by `owe_devname`). openUF writes them as one section with `owe_transition=1`, and OpenWrt's ucode generator (25.12+) builds both BSSes from it, naming the hidden one `<ssid>OWE`. Depends on openUF advertising `radio_caps2` bit `0x8`, which it does when `hostapd -vowe` passes |
| Private Pre-Shared Keys | One `wifi-station` section per key (`openuf_<vap>_psk<k>`: `iface` = the VAP's section, `mac` = `00:00:00:00:00:00`, `key`, `vid` unless the key's network is VLAN 1) and one `wifi-vlan` per VLAN (`openuf_<vap>_vlan<vid>`: `name`/`vid` = the VLAN id, `network` = `openuf_vlan<vid>`), plus `dynamic_vlan=1` on the VAP, from `aaa.<n>.wpa.psk_file.<k>.psk`/`.vlanid`. OpenWrt turns them into hostapd's `wpa_psk_file` and `vlan_file`; the client's netdev is `<vap ifname>-<vid>`. The WLAN's own `wpa.psk` (a random passphrase the controller generates) stays the section's `key`. Needs a hostapd with VLAN support (the full `wpad-*` builds have it) and a `lan_cpueth` to build the VLANs on. `psk_radius=2` (keys from RADIUS only) skips the WLAN. The controller's `sae_psk` list (`sae.psk.<n>.psk/.mac/.vlan/.id`) feeds the same sections: with a `mac` the `wifi-station` carries that MAC instead of `00:00:00:00:00:00`; the `ff:ff:ff:ff:ff:ff` entry is the WLAN's own key and is skipped; a key also sent as `psk_file` is created once |
| WPA-Enterprise (802.1X / RADIUS) | `encryption=wpa2+ccmp` / `wpa3` / `wpa3-mixed` / `wpa3-192`, chosen from the EAP AKM plus `wpa3.support`/`wpa3.transition`/`wpa3.enhanced_192` — the generator turns those into `auth_type` `eap`/`eap2`/`eap-eap2`/`eap192`. (`encryption=eap` looks right and is not: `auth_type` comes out `eap` but no `wpa` wildcard matches, so the BSS gets `wpa=0`.) Servers from `aaa.<n>.radius.auth.<k>.{ip,port,secret}` → `auth_server_addr` (list) / `auth_server_port` / `auth_server_shared_secret`, the `acct` twin → `acct_server_*`, `interim_update.{status,interval}` → `radius_acct_interim_interval`, `nas_identifier` → `nas_identifier`, `dynamic_vlan` → `dynamic_vlan`. No passphrase is ever written: the controller still sends a dummy `aaa.<n>.wpa.psk` on an EAP WLAN, and `wireless.<n>.security` reads `none` on the same push — neither is the discriminator. `ieee8021x`, `eapol_version` and the EAP key-mgmt list are the generator's own, so openUF writes none of them. `psk_radius=2` (PSK-from-RADIUS) is still skipped — that is a different feature |
| RADIUS MAC authentication / Dynamic Authorization | `aaa.<n>.radius.macacl.status=enabled` → a raw `macaddr_acl=2` line, plus the same `radius.auth.<k>.*` servers as above — written as raw `auth_server_addr`/`auth_server_port`/`auth_server_shared_secret` lines on an open, PSK or SAE WLAN, where the generator never emits the UCI options. `aaa.<n>.radius.das.*` and `radius.dad.*` → `radius_das_client=127.0.0.1 <secret>` and `radius_das_port` (3800 + the WLAN index) behind openUF's DAS dispatcher on `aaa.radius.dad.port`; without the dispatcher keys, `radius_das_client=<das.client> <das.secret>`. Declined: `macacl.format`, `macacl.emptypassword` (UniFi hostapd patches, absent from OpenWrt's binary). A WLAN that needs MAC authentication and cannot have it is skipped, not provisioned without it |
| MAC-based VLANs ("Virtual Network Override") | `aaa.<n>.accept_mac.<k>.{mac,vlanid}` → one `<mac> <vlanid>` line of a hostapd **accept-MAC list**, plus a `wifi-vlan` section per VLAN (`openuf_<vap>_vlan<vid>`, shared with the private-pre-shared-key path) and `dynamic_vlan=1` on the VAP so OpenWrt emits `vlan_no_bridge`. The list file is openUF's own, `/etc/openuf/macvlan-<wifi-iface section>`, rebuilt on every push and removed when the WLAN has no overrides. How it reaches hostapd depends on the WLAN's MAC Address Filter: with **no filter** a raw `accept_mac_file=` line (no `macaddr_acl`, so hostapd's default still admits unlisted clients); with **`macfilter=allow`** the schema's `macfile` option, which OpenWrt appends to the accept file it writes itself — openUF then drops those addresses from `maclist` so each appears once, and skips any override the allow list does not already permit; with **`macfilter=deny`** the raw line again, minus any address on the deny list (the accept list is checked first and would otherwise let it in). `accept_mac.status` is **not** read: the controller emits it exactly when there is at least one entry, so the entries are the whole signal. Needs `fw_caps 0x80000000` (claimed) plus a site-wide quorum — see README — and a `lan_cpueth` to build the VLANs on |
| Hotspot 2.0 / Passpoint | From the WLAN's embedded `hotspot2` object, pushed as `aaa.<n>.hs20.*`. Scalars become real wifi-iface options: `iw_enabled=1` (the generator's `iface_interworking()` gate, which emits `interworking=1`), `hs20=1`, `access_network_type`, `internet`/`asra`/`uesa` as 1/0, `venue_group`, `venue_type`, `disable_dgaf`, `hs20_deauth_req_timeout`, and `metrics.*` joined into one `hs20_wan_metrics` value (`<WAN info in hex>:<dl speed>:<ul speed>:<dl load>:<ul load>:<measurement>`). Every **cumulative** list is written as a raw `hostapd_bss_options` line instead: `ipaddr_type_availability`, `domain_name`, `venue_name=<lang>:<name>`, `venue_url=<i>:<url>`, `nai_realm=<encoding>,<realm>,<eap>[<id>:<val>]…`, `roaming_consortium=<oi>`, `anqp_3gpp_cell_net=<mcc>,<mnc>;…` (one line, semicolon-separated), `hs20_oper_friendly_name=<lang>:<text>`, `hs20_conn_capab=<proto>:<port>:<status>`. Needs `fw_caps` `0x800000` **and** `fw2_caps` `0x80000`; see the narrowings below |
| PMF (802.11w) | `ieee80211w` (0 disabled / 1 optional / 2 required) |
| Fast Roaming (802.11r) | `ieee80211r`. The controller carries **two** toggles — `ft.status` for the WLAN and `wpa3.ft.status` for the SAE akm alone (SAE pushes only). OpenWrt has one switch feeding hostapd's `key_mgmt`, and on `sae-mixed` it yields FT-PSK *and* FT-SAE together, so FT is enabled if **either** asks for it and a disagreement is logged. Both keys arrive `disabled` on a WPA3-only WLAN unless openUF advertises `radio_caps2` bit `0x2`, which it does wherever it advertises `0x1`. Key holders: `r0kh`/`r1kh` wildcard lists keyed with `aaa.<n>.iapp_key` (see below). Also `pmk_r1_push=1`, `reassociation_deadline=3000`, as UniFi firmware |
| BSS Transition (802.11v) | `bss_transition` — **needs a full `wpad` build** |
| 802.11k (per WLAN, `rrm_enabled`, REST only) | `ieee80211k`, `rrm_neighbor_report`, `rrm_beacon_report` = `1` when on; left unset (OpenWrt's default, off) when off. Band Steering and Roaming Assistant force all three on whatever the WLAN says. Neighbor reports list other APs only while usteer runs, since usteer is what fills hostapd's list (`ubus call hostapd.<iface> rrm_nr_list`) |
| Band Steering | `usteer` config, not a hostapd option. On when any WLAN's Band Steering is on, or the AP's own setting is Prefer 5G |
| Airtime Fairness (device panel) | Not UCI: `/sys/kernel/debug/ieee80211/phy*/airtime_flags`, `3` (TX+RX, the kernel default) for on and `0` for off, from `atf.mode`. Kept as `atf_enabled` in `state.json` and rewritten at every start, because debugfs resets to `3` on reboot. Forgetting the device puts `3` back. Depends on openUF advertising `wifi_caps` bit `0x20`, which it does when that debugfs file exists |
| Roaming Assistant (per WLAN, 5 GHz) | `openuf_roam_assist=<dBm>` on the 5 GHz section (openUF's own marker, absent when off); enforced by openUF over hostapd's ubus, not by a hostapd option — see below |
| Auto/Custom DTIM Period | `dtim_period` |
| U-APSD | `uapsd` (`0`/`1`; on 25.12 an alias of `uapsd_advertisement_enabled`). Off unless the WLAN enables it, the controller's default |
| Group Rekey Interval | `wpa_group_rekey` (seconds, `0` = never). WPA WLANs only. Without it hostapd's default (86400) applies. A WLAN may store 0, which means no rotation |
| Key caching (`auth_cache`, REST only, default **on**) | `okc` (`0`/`1`). Sent only on a WPA-Enterprise WLAN — a PSK WLAN's push carries no `auth_cache`, so nothing is written there and OpenWrt's own default applies (on for sae/owe and for FT). `disable_pmksa_caching` is not in the 25.12 schema, so an explicit `okc=0` is the whole of "off" that is available |
| TDLS (`tdls_prohibit`, REST only) | `tdls_prohibit` (`0`/`1`), 1:1. On every WLAN's push, so this always writes |
| Country IE / 802.11d (`country_beacon`, REST only) | per-**radio** `ieee80211d` (`0`/`1`). The wire key is per WLAN; `ieee80211d` is a wifi-device option, so openUF turns it on for a radio if **any** WLAN on that radio asks for it. A radio no WLAN carried the key for is left alone. It only reaches hostapd once a regulatory domain is set — the generator drops it otherwise, which is also what keeps hostapd from treating it as fatal. **On a 5 GHz radio the "off" setting is ignored and `ieee80211d=1` is written anyway**, because OpenWrt emits `ieee80211h=1` for every 5 GHz radio with a country and hostapd refuses the whole interface with *"Cannot enable IEEE 802.11h without IEEE 802.11d enabled"* — the symptom is `hostapd.add_iface failed` in `logread` and a radio with no SSID. openUF logs `Country IE off is not applicable on 5 GHz` once when it overrides. A radio whose band cannot be determined is treated as 5 GHz, for the same reason |
| Pairwise cipher (`wpa.1.pairwise`, from wlanconf `wpa_enc`, REST only) | the second token of `encryption`: `psk2+gcmp`, `psk2+ccmp256`, `wpa2+gcmp`, … `CCMP` (the controller's `auto` and `ccmp`) writes no suffix, since it is the generator's own default. `gcmp-256` never arrives — the controller refuses the value. **Gated on the radio's cipher suites**, read over `ucode -l nl80211` (`iw` 6.17 prints none): a cipher the phy does not report keeps the default and logs `controller asked for pairwise cipher … -- keeping …`, because hostapd treats an unprogrammable cipher as fatal and the BSS would never come up. Where two radios serve one band the band's set is the intersection; an unknown probe never vetoes. OWE, and the 192-bit suite (which the generator pins to GCMP-256 itself), are left alone |
| Multicast Enhancement | `multicast_to_unicast` |
| Minimum Data Rate | per-**radio** `basic_rate` / `supported_rates` / `legacy_rates` / `beacon_rate` |
| Multicast Suppression | nftables rules, not a hostapd option. `openuf_bcfilt`, `openuf_bcfilt_macs`, `openuf_bcfilt_bypass` and `openuf_mcast_suppress` on the section are the persisted record: the ruleset dies with a reboot, so openUF rebuilds it from those four options on every start, and again once netifd has a radio up |
| Proxy ARP | `proxy_arp` — **needs a full `wpad` build** |
| Client Isolation | `isolate` (hostapd `ap_isolate`) |
| Network / VLAN assignment | a per-VLAN bridge (`br-openuf<id>`) holding the tagged uplink sub-device (`eth1.<id>`), which the VAP joins — plus a `switch_vlan` trunk on swconfig boards. See below |
| Channel, TX power | `wifi-device` channel/txpower; the controller's **Auto** channel is written as the literal `channel=auto`, engaging hostapd ACS (the AP surveys the band at radio bring-up and picks the least-busy channel). **Auto** TX power *deletes* the `txpower` option (UCI has no auto value; absent = driver default/max), so reverting from a fixed dBm actually takes effect |
| Radio enable/disable (TX Power → Disabled) | `wifi-device` `disabled`; the radio's WLANs get `wifi-iface` `disabled` too, keeping their config for a later re-enable |
| Channel width | `wifi-device` htmode, from the radio's `ieee_mode` token, **clamped to what the radio can actually do** — see below |
| IoT Optimization: Lock 2.4 GHz to Channel 6 | nothing new — arrives as `channel=6` on the 2.4 GHz radio |
| IoT Optimization: DTIM Interval Lock | nothing new — arrives as `dtim_period=3` on the 2.4 GHz SSID |
| IoT Optimization: Force WiFi 4 Mode | `bss_load_update_period=0` (suppresses the QBSS Load IE) + an `openuf_iot` marker |
| Minimum RSSI | per-**radio**: `wifi-device` `rssi_reject_assoc_rssi` + `rssi_ignore_probe_request` at threshold + 3 dBm (stamped `openuf_minrssi`), plus openUF deauthenticating a client below the threshold for 30 s |
| Load balance (REST `radio_table[].loadbalance_enabled` + `maxsta`) | per-**radio** `wifi-device` `loadbalance_maxsta` (openUF's own option, no hostapd setting), deleted when off. openUF deauthenticates the most idle clients above it |
| WiFi Blackout Schedule (Settings → WiFi → *WLAN*) | per-WLAN `wifi-iface` `openuf_schedule` (openUF's own option, the firmware's `d=HH:MM-HH:MM` on-times, space-separated), absent without a schedule. Enforced by openUF with `ip link set <bss> down/up`, not by hostapd options |
| Per-port VLAN (Ports → *port* → Native VLAN) | swconfig `switch_vlan` sections named `openuf_swvlan<id>` — see below |
| Port disabled (Ports → *port* → Disable) | `switch.port.<n>.status=disabled`, with or without Port VLAN — see [Disabled ports](#disabled-ports) |

**Channel width is clamped to the hardware.** openUF presents itself as a
U6-InWall (802.11ax) whatever the host radios really are, so a controller will
happily push `ieee_mode=11nahe80` at an 802.11n/ac radio. Written to UCI
verbatim that produces a config file that looks perfectly correct and a hostapd
that refuses to start — no SSID on the air, and nothing in the config to explain
why. openUF therefore probes `iw phy` for each band's real PHY and maximum
width and clamps the request **downward only** (`HE80` → `VHT80` on an ac
radio, `HE40` → `HT40` on an n-only 2.4 GHz radio); a request the hardware can
already satisfy is never touched, and every clamp is logged:

```
openuf: radio0: controller asked for htmode HE80, hardware supports VHT80 -- clamped
```

If `iw` is unavailable or its output can't be parsed, the controller's value is
written through unchanged rather than clamped to a guess. The same probe supplies
each radio's real `max_txpower` (the ceiling the controller's TX Power slider
uses) instead of a static default.

**The PHY generation comes from the hardware, not from the wire.** What a real
controller actually sends is `radio.<n>.ieee_mode=11nght20` / `11naht40` — its
vocabulary is Atheros-era (the same push names the VAPs `ath0`/`ath1`/`ath2`),
and that `ht` is *not* a request for 802.11n. It is the only thing this key has
ever said: the **band** and the **width**. A real U6-InWall receiving `11naht40`
runs it as HE40. So openUF takes the width from the wire and the PHY from
`iw phy`, then clamps as above — a 2.4 GHz-capable ax radio given `11nght20`
gets `HE20`, an n-only one gets `HT20`. Reading the token literally pinned every
802.11ax radio to 802.11n permanently, which is invisible in the controller (it
shows the width, which was right) and visible only in `iw dev`. An explicit
`vht`/`he`/`eht` token, if one ever arrives, is honoured as written.

> **SSID punctuation is sanitized into the UCI section name.** A UCI section name may
> contain only `[A-Za-z0-9_]`, so an SSID of `Guest-WiFi` becomes the section
> `openuf_radio0_Guest_WiFi_<hash>` — the SSID *itself* is stored and broadcast unchanged.
> This matters because libuci enforces the rule **silently**: `set()` returns true,
> `commit()` returns true, and a section whose name contains anything else is discarded
> before it reaches `/etc/config`. An unsanitized character therefore costs the entire WLAN
> with nothing logged anywhere.
>
> The `<hash>` is four hex digits derived from the *original* SSID, and is appended only
> when the name had to be altered at all — `corp` stays `openuf_radio0_corp`. Without it,
> two SSIDs differing only in punctuation (`Guest WiFi` and `Guest-WiFi`) sanitized onto
> one section and the second silently overwrote the first.

**WPA-Enterprise: two narrowings worth knowing before you enable it.** Both are
limits of what the UCI schema can express, not of the RADIUS config the
controller sends.

- **One port and one shared secret per server list.** OpenWrt's generator writes
  `auth_server_port`/`auth_server_shared_secret` once and reuses them for every
  address in `auth_server_addr`, so two servers that differ in either cannot be
  expressed. openUF takes the port and secret from the **first** server, puts
  every later server that agrees into the list, and drops the rest with a log
  line naming the index (never the secret). Same for accounting. **A RadSec/TLS
  server is dropped too**, with a log line: OpenWrt's hostapd speaks no RADIUS
  over TLS, and treating the server as plain RADIUS would put the shared secret
  on the wire in the clear. A WLAN whose every auth server is dropped is
  skipped loudly rather than brought up as a BSS nobody can join.
- **A RADIUS-assigned VLAN only works for VLANs this AP already has.** openUF
  passes the profile's mode through as `dynamic_vlan` (1 optional / 2 required)
  but writes no `wifi-vlan` section for it, because the push enumerates no
  VLANs. hostapd's VLAN map therefore holds only the VLANs the WLAN itself or a
  private pre-shared key brought, and with "RADIUS assigned VLAN: required" a
  station assigned anything else is refused. That is deliberate: failing closed
  beats putting the client on the wrong network, past the segmentation the
  setting exists for.

RadSec certificates themselves are not implemented, and are ignored rather than
half-applied.

**On OpenWrt 24.10 and earlier** the generator is `/lib/netifd/hostapd.sh`, and openUF
writes the names it reads: `auth_server`/`auth_port`/`auth_secret`, the `acct_*` twins,
`acct_interval`, `nasid`, `dae_client`/`dae_secret`/`dae_port`, `auth_cache` for key caching.
Dynamic Authorization is set on Enterprise WLANs only there, MAC-based VLANs are not applied
on an open or Enhanced Open WLAN (logged), and a raw `hostapd_bss_options` line with a space (a
plugin's) is left out with a log line, since that script splits it in two.

### RADIUS MAC authentication and Dynamic Authorization (CoA / Disconnect)

Two settings of the same RADIUS profile, and **neither is limited to a
WPA-Enterprise WLAN** — the controller offers MAC Authentication on an open or
WPA-PSK WLAN just as readily, with no capability gate.

| Controller setting | Wire keys | UCI / hostapd |
|---|---|---|
| WLAN → Security → **MAC Authentication** | `aaa.<n>.radius.macacl.status` plus the full `aaa.<n>.radius.auth.<k>.*` block | `macaddr_acl=2`, and the auth servers as raw lines on a non-EAP WLAN |
| RADIUS profile → **RADIUS DAS** (needs accounting on) | `aaa.radius.dad.{status,port}`, `aaa.<n>.radius.das.*`, `aaa.<n>.radius.dad.client.<k>.*` | openUF's dispatcher on UDP 3799, in front of each WLAN's hostapd (`radius_das_client=127.0.0.1 <secret>`, `radius_das_port` 3800 + its index) |

- **It fails closed.** A WLAN that asks for MAC authentication and cannot have
  it is **not provisioned**: the log says `skipping WLAN "<ssid>" -- it requires
  RADIUS MAC authentication, and ...`, naming either the RADIUS problem or a
  `wpad` with no RADIUS client. An open WLAN brought up without its MAC ACL
  would admit everyone the setting exists to screen, so a missing WLAN an admin
  can see beats a silently open one.
- **The MAC *formatting* keys are declined**, because OpenWrt's hostapd has no
  option for them: it always sends the MAC lower-case colon-separated as both
  User-Name and User-Password. **A RADIUS server configured for another format
  will reject the client** — set the profile's MAC format to colon-separated
  lower case, or add that form to the server's user list.
- **Send CoA / Disconnect to the AP's address, UDP 3799**, as UniFi firmware
  takes it. Every accounting server of the profile may send, each with its own
  secret. The request must carry the WLAN's **NAS-Identifier**: the profile's
  own, or with the "BSSID" type the BSSID as 12 lower-case hex digits, which is
  what hostapd sends in its accounting. A request without one, from another
  address, or with the wrong secret is dropped and logged (`das: ...`, once a
  minute per kind). hostapd's own port (3800 + the index) now answers only the
  dispatcher, so a server that was pointed there must move to 3799.
- **A RADIUS-assigned VLAN is not honoured on a MAC-authenticated WLAN.** The
  profile's `dynamic_vlan` is written only on an Enterprise WLAN; on any other,
  `2` (required) would make hostapd reject every client of a WLAN that worked a
  moment earlier, since openUF writes no VLAN map for RADIUS-assigned VLANs.

Why the servers go in raw, how the dispatcher picks a WLAN, and what the
firmware does with each key: see
[the wire reference](docs/WIRE-REFERENCE.md#radius-mac-authentication-and-dynamic-authorization).

### MAC-based VLANs ("Virtual Network Override")

A client given a **Virtual Network Override** (on the client's own page, not on
a WLAN) belongs on that network's VLAN whatever SSID it joins. The controller
groups every overridden client by its override network and sends the whole map
to **every** WLAN, as `aaa.<n>.accept_mac.{status,<k>.{mac,vlanid}}`. The
override network must be a *corporate* network — the controller refuses a
VLAN-only one with `api.err.NetworkAssignedAsVlanOverrideIsNotCorporate`.

- **Two gates, and the second is site-wide.** `fw_caps` `0x80000000` is the
  device's own claim. Beside it the controller requires a ubios gateway that
  claims the bit or is one of 23 listed models (a UCG Ultra, model `UDRULT`, is
  both), **and** that no client-bearing AP or switch in the site fails to claim
  it. **One old AP therefore switches the feature off for every device in the
  site.**
- **An unlisted client is unaffected.** hostapd consults the accept-MAC list
  before `macaddr_acl`, and a match returns "accept" carrying that VLAN, so a
  file of its own assigns VLANs without restricting access.
- **Each VLAN also needs a `wifi-vlan` section**, because hostapd refuses a
  station whose VLAN is not in its `vlan_file` ("Invalid VLAN %d received from
  RADIUS server" in `logread`, however little RADIUS is involved). openUF builds
  them as the private-pre-shared-key path does, into the same `br-openuf<id>`,
  and one section serves both features when they name the same VLAN. An override
  whose VLAN openUF cannot build — no `lan_cpueth` — is left out and logged,
  never downgraded onto the SSID's own network.
- **The MAC Address Filter owns the same file**, so the route depends on it (see
  the UCI-mapping row above for the three cases). Two of them *narrow* the list:
  an override the allow list does not permit is skipped, and so is one the deny
  list names — the accept list is checked first and would otherwise let a denied
  client in.
- **Refused outright on a WLAN with RADIUS MAC authentication**, where an
  accept-list entry would return "accept" before the server is asked. openUF
  logs the WLAN and the count and writes nothing.
- **The file is written before anything points at it**, and every address is
  validated at the parser: an `accept_mac_file=` hostapd cannot read, or one
  malformed line, fails the whole BSS and the WLAN disappears.

⚠️ **Not confirmed:** the capture used a placeholder MAC belonging to no device,
so **no real client has been moved to a VLAN by MAC**. The validation lab can
never exercise this either — its site has no gateway, so its controller refuses
to emit the keys at all.

**Hotspot 2.0 / Passpoint: what openUF claims, what it drops.** A Passpoint
WLAN is a WPA-Enterprise WLAN with an ANQP/GAS profile on top, so everything in
the WPA-Enterprise section above applies first.

- **Two capability bits, one of them for a feature openUF does not have.** A
  Passpoint WLAN is refused with `api.err.DevicePasspointNotSupported` unless
  openUF claims `fw_caps` `0x800000` *and* `fw2_caps` `0x80000` (RadSec), which
  it does when the local hostapd has the interworking options and `CONFIG_HS20`,
  although it implements no RadSec. The trade, stated rather than hidden: the
  claim makes a RadSec RADIUS server arrive with `tls=enabled` and its
  certificate *filenames*, the only way openUF can tell it from a plaintext one — and it then
  drops that server with a log instead of sending the shared secret in the
  clear. Without the claim it was indistinguishable.
- **Lists are raw hostapd lines, not UCI lists**, because OpenWrt joins a list
  option's values with spaces into one line, which is not what any cumulative
  interworking option means.
- **Dropped individually, never silently mangled.** Any value carrying a
  control character is dropped (it would end the hostapd config line and let
  the rest be read as further options), as is a language code longer than three
  characters, a roaming-consortium OI that is not 3–15 hex bytes, an MCC that
  is not three digits, a connection-capability status that is not
  open/closed/unknown, and an incomplete WAN-metrics block (it is all or
  nothing). A disabled NAI realm, and one with no EAP method, are left out.
- **Not implemented, because the controller does not send it on a WLAN:**
  HESSID, ANQP domain id, network auth type, terms-and-conditions, GAS timings
  and QoS maps all exist in the controller's standalone Hotspot 2.0 profile
  schema but not in the subset a WLAN carries, so no key ever arrives. OSU
  (online sign-up) and Passpoint icons are not implemented either, and could
  not be: OpenWrt's hostapd has no `osu_server_uri`, `osu_ssid` or `hs20_icon`
  option at all, and icons would need files on disk the controller transfers by
  another channel. An `esr` key is read by nothing, because the generator never
  emits it.
- **Only on an EAP WLAN.** hostapd refuses a configuration with `hs20=1` and
  anything but WPA2-Enterprise/CCMP, so an hs20 block arriving on a
  PSK WLAN is dropped with a log line rather than written out into a BSS that
  would never start.

**Fast Roaming (802.11r) and the `ft_psk_generate_local` trap.** openUF sets
`ieee80211r`, a `mobility_domain` derived from the SSID (so every AP computes the same one
with no coordination), `ft_over_ds=0`, and UniFi firmware's `pmk_r1_push=1` and
`reassociation_deadline=3000` (OpenWrt: 0 and 20000 TU) — and deliberately does **not** set
`ft_psk_generate_local`. That option looks harmless and is not:

- It means "derive PMK-R0/R1 locally from the PSK", which only exists for **FT-PSK**. FT-SAE
  derives PMK-R0 from the per-session SAE PMK, which no passphrase can reproduce, so its
  PMK-R1 has to be pulled from the origin AP over an `r0kh`/`r1kh` key-holder relationship.
- OpenWrt only configures those key holders when `ft_psk_generate_local` is **0**, and only
  defaults it to 0 when nothing has overridden it. Setting it to 1 therefore silently
  disables fast roaming for every WPA3 client on a `sae-mixed` WLAN — which is most of them.

Left unset, `hostapd.sh` / `ap.uc` key it on the auth type (`psk` → 1, anything else → 0),
and only at 0 do they write key holders. openUF supplies those as wildcard `r0kh`/`r1kh`
lists whose secret is the controller's `aaa.<n>.iapp_key`. That's a random 128-bit key per
WLAN, the same one UniFi firmware uses for its own inter-AP FT traffic, so every openUF AP on
the WLAN agrees with no coordination. If the push carries no `iapp_key` (`iapp_enabled` off),
OpenWrt falls back to deriving the key from `md5(mobility_domain/psk)`. That one works too,
but anyone who knows the passphrase can compute it. Fast transitions between openUF and real
UniFi APs are not possible: those learn their peers through a Ubiquiti-only hostapd
extension (PROTOCOL-VALIDATION.md, "802.11r key holders").

**How to tell whether a transition was actually fast**, since nothing in the controller
shows it — force one and read the target AP's log:

```sh
hostapd_cli -i <vap> bss_tm_req <sta-mac> pref=1 \
    neighbor=<target-bssid>,0x0000,<op-class>,<channel>,7 \
    disassoc_imminent=1 disassoc_timer=30
logread | grep AP-STA-CONNECTED
```

`auth_alg=ft` **and no `EAPOL-4WAY-HS-COMPLETED`** is a real fast transition. `auth_alg=sae`
followed by a 4-way handshake is the fallback — the client roamed, it just paid full
authentication for it. `hostapd_cli -i <vap> sta <mac>` shows the negotiated
`AKMSuiteSelector`: `00-0f-ac-4` is FT-PSK, `00-0f-ac-9` FT-SAE, `00-0f-ac-8` plain SAE.

If cross-AP roams always fall back to a full handshake and the target logs
`l2_packet_send - send: No such device or address`, hostapd's FT socket is stale. hostapd
binds its RRB socket (ethertype `0x88b7`, which carries the PMK-R1 pull and push between APs)
to `br-lan` once, at start, and keeps it across wifi reloads. If `br-lan` is replaced after
that (seen once, on an AP that had run for weeks; a clean reboot did not reproduce it), the socket stays bound to the old bridge. Check `/proc/net/packet`: the `Iface` column of the `88b7` row must show `br-lan`'s current
ifindex (`cat /sys/class/net/br-lan/ifindex`), not `-1`. Fix it with
`/etc/init.d/wpad restart; sleep 6; wifi up` (`wifi up` alone does not restart hostapd).

openUF does this itself (`rrbguard.lua`). Once a minute it reads `/proc/net/packet`; two
readings in a row with the `88b7` row on `-1` log `rrbguard: hostapd's 802.11r key-exchange
socket (0x88b7) has lost its interface`. The restart takes every SSID on the AP down for about
10 s, and a DFS radio for another 60 s of channel check, while the fault only makes roams
slower. So openUF runs it when no client is connected, or otherwise during the 04:00 local
hour, and at most once every 6 hours. `rrbguard: the 802.11r key-exchange socket is bound
again` confirms the repair. Nothing is spawned while the socket is healthy.

**VLAN-tagged SSIDs** (assigning a WiFi network to a non-native network) need three
things on the AP, and openUF builds all three:

1. a tagged sub-device on the uplink — `eth1.<vlan>`;
2. a **bridge** holding it, `br-openuf<vlan>`, which the VAP joins. This is the part
   that is easy to miss: point the VAP's network at the bare sub-device instead and
   netifd brings the interface up, `ip link` shows both netdevs, hostapd starts, and a
   client associates and gets *nothing* — because the VAP and the uplink are two
   separate masterless interfaces. Everything looks healthy except `ip link`'s missing
   `master`;
3. on swconfig boards, a `switch_vlan` **trunk** so the switch passes the VID at all.
   Without it an ASIC that filters unknown VIDs drops every frame (confirmed: 100%
   packet loss on an AR8327 until the entry existed). openUF tags exactly two ports —
   the CPU port and the uplink socket, the latter found at runtime by
   `sysinfo.uplink_phys_port()`. That is the whole path a tagged SSID's frames take
   (`VAP → br-openuf<id> → eth0.<id> → CPU → uplink → gateway`); no LAN socket is on it.
   If the uplink cannot be resolved openUF leaves any existing trunk alone rather than
   guessing.

   **On a DSA board step 3 does not exist and is not needed.** With bridge VLAN
   filtering off — the OpenWrt default, and the state a `config bridge-vlan`-free
   `br-lan` is in — the switch passes tagged frames straight through, and the
   sub-device on the uplink socket (`wan.<vlan>` on an AX3000T) takes its VID
   before the bridge ever sees it. Steps 1 and 2 are the whole path there.

> **Why not simply tag every socket.** openUF used to, and it broke every untagged
> wired client behind an AP running a tagged SSID: on the `ar8216`/`ar8226`/`ar8229`/
> `ar8236` driver family the tag flag is one **global per-port bitmask**, not a property
> of (port, VLAN), so tagging a socket into VLAN 10 made it egress-tagged in VLAN 1 too
> and the host plugged into it went deaf while still transmitting. The AR8327 has a real
> per-(port, VLAN) table and showed none of it. A consequence worth knowing on the
> global-bitmask chips: a port cannot be untagged in VLAN 1 *and* tagged in VLAN 10, so
> running a tagged wireless VLAN necessarily leaves the **uplink** socket egress-tagged
> for VLAN 1 as well. UniFi gateways accept that, and it is confined to the one port
> facing the gateway. Details in
> [PROTOCOL-VALIDATION.md](PROTOCOL-VALIDATION.md#a-tagged-ssids-trunk-deafened-every-wired-client-on-the-ap).

> **Keep VLAN ids below the switch's VLAN table size.** netifd has no `vid` option
> (`strings /sbin/netifd` lists only `vlan` and `ports`), so a `switch_vlan` section's
> `vlan` value is *both* the table slot and the VLAN id. Small switches have small
> tables — the TL-WDR3500's AR8229 reports `vlans: 16` in `swconfig dev switch0 help` —
> and a section naming a slot the hardware lacks is skipped by netifd **silently**.
> openUF reads that size and logs the mismatch instead of writing config that will be
> ignored. Whether it actually breaks traffic depends on the ASIC: the AR8327 filters
> unknown VIDs and needs the entry, the AR8229 forwards them and the SSID works without
> one. Choosing a VLAN id under 16 keeps both boards properly configured.

Changing a network's VLAN id, or deleting the WLAN, tears the old bridge and interface
down again — only `openuf_`-prefixed sections are ever removed.

**Per-port VLAN assignment** must be switched on twice: once on the device
(Devices → *AP* → Settings → IP Settings → **Port VLAN**, which is what flips the wire's
`switch.status`/`switch.vlan.status` gates), then per port under **Ports**. Until the
device-level box is ticked the per-port VLAN controls stay greyed out and nothing reaches
the wire.

On **swconfig** boards (ath79-era) a VLAN the board already defines (VLAN 1 at least) is
edited in place; any other gets its own `openuf_swvlan<id>` section holding the sockets, the
CPU port and the uplink socket, both tagged. The controller's `untagged`/`tagged`/`exclude`
modes become swconfig's `1`, `1t` and omitted. While the uplink socket cannot be identified,
nothing is changed until the next config push.

**Only AR8327/AR8337 switches get tagged ports.** The others have one tag flag per socket, so
a socket tagged in one VLAN would be tagged in its native VLAN too and the host behind it
would go deaf; there openUF applies the Native VLAN only and logs it.

**On a DSA board it works differently, and deliberately not via `config bridge-vlan`.**
The socket assigned to VLAN 10 is moved out of `br-lan` and into `br-openuf10` — the
bridge that already holds the tagged uplink sub-device `wan.10`, and the IoT VAP if a
tagged SSID sits on the same VLAN:

```
device on lan3 --untagged--> lan3 -> br-openuf10 -> wan.10 --tagged--> uplink -> gateway
```

That a wired port and a wireless client on VLAN 10 land in the *same* bridge is the point,
not a coincidence: they are one broadcast domain and the controller models them as one
network. `br-lan` keeps the uplink socket, the unassigned sockets and the AP's management
address, untouched.

The `bridge-vlan` + `vlan_filtering` route was rejected for two reasons, both worth knowing
if you are tempted to add it: `br-lan` carries the AP's own management address, so turning
`vlan_filtering` on there means every VLAN — the management one included — must be declared
exactly right or the device is stranded at the far end of a cable; and it would silently
fight the tagged-SSID path, since `wan.10` takes VLAN 10 frames before `br-lan` ever sees
them, so a `bridge-vlan` declaring VLAN 10 would receive nothing while looking perfectly
correct. The full reasoning, netifd bugs included, is in
[PROTOCOL-VALIDATION.md](PROTOCOL-VALIDATION.md#restoring-learning-1). The
VLAN bridge itself *is* VLAN-aware (below), but with no `bridge-vlan` sections, which
avoids both problems.

Scope on DSA: **Native VLAN only.** A bridge gives a port exactly one untagged home, which
is what a Native VLAN is and what an AP's downstream socket needs. A port given nothing but
*tagged* VLANs is refused with a log line rather than half-applied. (The controller's default
"Tagged VLAN Management: Allow All" marks every non-native VLAN tagged — that is a default,
not a request, and is not warned about.)

Reversibility on DSA is `st.dsa_brlan_ports`: `br-lan`'s port list exactly as the board
shipped it, snapshotted once before the first socket moves. Unticking **Port VLAN** puts it
back verbatim and returns the sockets from the VLAN bridges.

> Unticking the box is what triggers that teardown, and it needs a config push to act on —
> the controller sends one when you hit **Apply Changes**, not merely when the device
> reconnects. Note the off signal is an *absence*: a device that has had Port VLAN on and
> then has it unticked receives a `system_cfg` with no `switch.*` keys at all rather than
> the gates set to `disabled`. openUF treats that as off only while it holds a ledger, so
> there is something to undo.

#### Disabled ports

- **swconfig:** the port is taken out of every `switch_vlan` section, so it passes nothing.
  Its link stays up (the firmware switches the PHY off; OpenWrt's switch drivers offer no
  such setting). A board with no `switch_vlan` sections is not touched.
- **DSA:** the socket leaves `br-lan` and its VLAN bridge and its link is set down.
- The uplink socket is never disabled, nor on DSA the AP's own interface
  (`dev.conf.net.lan_cpueth`), and nothing changes while it cannot be told which
  socket that is. A disabled socket stays disabled across reboots: **moving the uplink cable
  into it takes the AP off the network** until the cable goes back into an enabled one.

> **Reassigning a port does not re-address the device plugged into it.** Moving a socket
> between bridges is invisible to the attached host: its link never drops, so it keeps the
> lease it already had — now on the wrong subnet — and simply goes quiet. Bounce the port
> (`ip link set lan2 down; ip link set lan2 up`) to make it re-DHCP. Verify the move with a
> reply from the device (ping it from another network), not with `/proc/net/dev`: those
> counters see only what reaches the CPU, so they look right while the switch drops the
> device's frames in hardware. `ethtool -S <socket>` shows the drops: `RxFiltering` climbing
> with `RxUnicast` means the switch is discarding the device's unicast.

**openUF turns MAC learning off on every socket it moves**, with a `config device` section
named `openuf_brport<vid>_<socket>`. On a VLAN-unaware bridge, without it the port is a
one-way street. Now that the bridge is VLAN-aware (below), learning on was measured to work
too. The override stays because the nftables tap keys on it.

`br-openuf<vid>` is a *software* bridge — `wan.10` is an 8021q device the switch knows
nothing about — but the moved socket is still a real port on the same ASIC as the uplink,
and that ASIC has **one** address table. Let it learn the attached device against `lan2`
and a reply arriving VLAN-tagged on the uplink port *hits that entry*; since `lan2` is no
longer in the uplink's bridge port matrix, the switch resolves the frame in hardware and
drops it rather than passing it to the CPU, where the software bridge would have delivered
it. It is the same one-FDB hazard as the tagged uplink's own `learning '0'`, reached from
the other side.

The failure is brutal to diagnose because **outbound is perfect throughout**: with learning
on, DHCP DISCOVERs leave the socket, arrive on the tagged uplink and go out correctly tagged
— and nothing comes back, not even on the physical port, because a frame dropped in hardware
never reaches the CPU to be captured, so every counter, every log line and the controller all
say the port move worked. With learning off: DISCOVER → OFFER → REQUEST → ACK in 2 ms.

Two consequences worth knowing:

- The socket's hosts stop showing up in `bridge fdb show dev <socket>`, which is where every
  wired-host answer comes from — so `port_table` publishes an empty `mac_table` for that
  port and the controller credits the client to whoever else saw the MAC, which in practice
  is the gateway. **openUF works around this with an nftables tap** (below); you do not have
  to do anything, but it is why a `bridge openuf_learn` table exists on a board with an
  assigned socket.
- **The VLAN bridge is VLAN-aware** (`vlan_filtering '1'` on `openuf_brdev<vid>`, set only
  while it holds a socket). This is the other direction of the same hazard: with every bridge
  VLAN-unaware, the uplink (learning on in `br-lan`) files the gateway in the shared table,
  and every unicast frame the attached device sends to it is dropped in hardware. A
  VLAN-aware socket looks frames up under its own VLAN (1, the kernel default), where the
  uplink never learns, so they reach the CPU. There are no `bridge-vlan` sections, so netifd
  keeps VLAN 1 on every member, including the VAPs wpad recreates. Applying it reloads the
  network, which bounces the socket's link once.
- **`br-lan` holds a host entry for each host on that VLAN** (`bridge fdb show` lists
  `<mac> dev br-lan master br-lan permanent`; `/tmp/openuf-hostfdb` records which ones openUF
  added). Without them the uplink floods the gateway's traffic for those hosts, still tagged,
  out of every other `br-lan` socket
  ([evidence](PROTOCOL-VALIDATION.md#the-vlans-hosts-need-a-host-entry-on-the-uplink-bridge)).
  openUF adds them for the VLAN bridge's live stations and the assigned socket's hosts, and
  withdraws them within a heartbeat of a host leaving. Stopping openUF removes them. The catch:
  a device that keeps its MAC while moving from that VLAN to the management network on the
  same AP is unreachable from `br-lan`'s ports until then.
- **A live reassignment converges slowly.** An entry the ASIC learned while the socket was
  still in `br-lan` is already there, cannot be deleted (`bridge fdb del … self` answers
  `No such file or directory`, `bridge fdb flush` answers `Not supported`) and does not
  clear on a link bounce. It ages out on its own — measured at ~140 s — and the port works
  from that moment. If a freshly moved port looks dead, wait three minutes before
  suspecting anything else.

### Where the hosts behind an assigned socket come from

With the FDB empty for that socket, openUF observes it somewhere else: a bridge-family
nftables rule that files each frame's source address into a dynamic set.

```
# nft list table bridge openuf_learn
table bridge openuf_learn {
	set portmacs {
		type ifname . ether_addr
		flags dynamic,timeout
		timeout 5m
		elements = { "lan2" . 00:00:5e:00:53:07 expires 4m34s10ms }
	}
	chain learn {
		type filter hook prerouting priority dstnat; policy accept;
		iifname "lan2" update @portmacs { iifname . ether saddr }
	}
}
```

It works for the same reason the original bug existed: the socket is in a bridge whose other
member is a software device, so it cannot be hardware-offloaded and **every one of its
frames reaches the CPU**. The rule has no verdict and the chain's policy is `accept` — it
observes and never decides. The 5 minute set timeout is the bridge's own FDB ageing time, so
a host disappears from the report exactly as long after unplugging as it used to.

One set and one rule cover every assigned socket, and the table is rebuilt from scratch
whenever an assignment changes, torn down when the last one goes, and reinstalled at openUF
startup (nftables keeps nothing across a reboot). The bridge FDB always wins where it has an
answer — the tap is a fallback for a socket the kernel cannot speak for, never a second
opinion about one it can.

A quiet device is reported a little later than it used to be: the FDB knew a host the
instant the bridge saw a frame from it, and so does the tap, but a device that transmits
once a minute is now invisible for up to that long after a restart. Nothing that talks more
often than the 5 minute timeout is affected.

### Why the tap also collects addresses

Reporting *who* is behind the socket is only half of it. The controller decides which
**network** a wired client belongs to by walking the site's layer-2 networks and keeping the
client only where the network's VLAN id matches the `vlan` on the reported row, defaulting
to 1. It does not use the port's configured native VLAN for this, and it does not use the
IP it already holds from the gateway.

So openUF reports two things it could not otherwise know for an assigned socket:

- **`mac_table[].vlan`** — read off the bridge the socket was moved into (`br-openuf<vid>`
  names its own VLAN), omitted for the management VLAN since the controller drops a `vlan`
  of 1 on arrival.
- **`mac_table[].ip`** — from the tap's `portips` set. The AP holds no address on that VLAN,
  so `/proc/net/arp` can never answer for a host behind the socket; without this the client
  is listed with no address of its own.

With both, an IoT device on an assigned socket shows up under the right port, at the right
link speed, with the right address, on the right network. Verified live against a UCG Ultra
running Network 10.6.

> Some attached devices still need a power cycle afterwards. A Trådfri hub put through
> several link bounces during this investigation stopped transmitting entirely — zero
> packets in 60 s on a live 100 Mbps link — and only a power cycle brought it back.

Three things must line up or the port is skipped rather than guessed at:

- `dev.conf.vlan` must exist in your modelmap (`cpu_lan` + a `ports` name→number map).
  Without it openUF has no idea what the physical switch ports are, and guessing strands
  the device.
- the port needs a `swport` in `dev.conf.net.ports`, naming its `dev.conf.vlan.ports` key.
- the port must not be the uplink — reassigning the uplink's VLAN would cut the device off
  the network, so that is refused outright. On a modelmap that declares sockets rather
  than netdevs, the uplink is whichever socket the default gateway is reached through
  (found in the switch's ARL table); if that cannot be determined, **every** port is
  refused rather than risking the wrong one.

Because assigning a port to a VLAN means removing it from the stock VLAN's port list
(swconfig allows one *untagged* VLAN per port), this is the one place openUF modifies UCI
sections it did not create: a port moved untagged onto an openUF VLAN loses its untagged
membership in every other `switch_vlan` section, and an explicit *exclude* drops the
port's membership from that VLAN. Two safety refusals apply — an exclude that would leave
the port untagged **nowhere** is ignored, and the management VLAN is never stripped of
its last downstream port. openUF snapshots the original `ports` strings into `state.json`
(`swvlan_backup`) before the first change, and `switchvlan.restore()` puts them back.
Unticking the device-level **Port VLAN** box runs that restore automatically: both gates at
`disabled` is the explicit off signal, and a push that carries no `switch.*` block at all
also counts as off **while openUF holds a reversibility ledger** — a device that has had Port
VLAN on and then has it unticked gets exactly that, a full `system_cfg` with the keys simply
gone. With no ledger, nothing is torn down, so an older controller cannot trigger a teardown
openUF never applied. Inspect the result with `uci show network` and
`swconfig dev switch0 show`.

> The generated UCI is unit-tested, but **openUF has no switch hardware to verify against** —
> that these sections actually program the switch ASIC, and that
> `/etc/init.d/network reload` behaves on real ath79, are unconfirmed.

**Band Steering** has two switches in the controller: the per-WLAN toggle, and the AP's
own setting in its device panel (Off / Prefer 5G / Balance). Either one turns steering on
for the whole AP, because usteer is a single daemon. Balance is not supported (see
Troubleshooting). Steering itself is `usteer`'s decision, not openUF's: openUF configures the daemon
(`usteer.local.band_steering_interval`: `0` when off, unset so usteer's own
default applies when on) and forces 802.11k neighbour reports plus
`bss_transition=1` onto every VAP, since usteer cannot work without them. If a client is
not being steered, check `ubus call usteer get_clients` for a 5 GHz sighting of it and
`ubus call hostapd.<iface> get_clients` for its `rrm` bits and the BSS-Transition bit in
`extended_capabilities` — a client with neither cannot be steered by any AP, and usteer's
per-BSS `roam_events` counters do not increment for BTM-driven band steers, so they are
not a useful health check. A successful steer looks like
`BSS-TM-RESP <sta> status_code=0 target_bssid=<the 5 GHz BSSID>` in `logread`.

**Roaming Assistant** (Settings → WiFi → *WLAN* → Advanced, 5 GHz) moves a weak client to
an AP that hears it clearly better. It does nothing to a client that has no better AP to go
to. It is per WLAN and runs in openUF (`openuf/roamassist.lua`), not in usteer, because usteer's own
roam trigger can only be switched on for the whole device. For each client on a WLAN with it on:

1. Its signal has been below the WLAN's threshold for 30 s, it has been associated for at
   least 60 s, and it was not moved in the last 120 s.
2. Another openUF AP on the same SSID and band hears it at or above the threshold **and** at
   least `roam_assist_diff_db` (default 8) dB louder. usteer shares those readings
   between APs. If no AP qualifies, nothing is sent, and the client is looked at again after 30 s.
3. openUF sends an 802.11v BSS Transition request naming that AP. A client still associated
   10 s later is disassociated, with a 30 s ban on the weak BSS only, so it cannot bounce straight
   back. That is also how a client without 802.11v gets moved.

It needs `usteer` running on every AP (openUF starts it whenever Roaming Assistant or Band
Steering is on) and a full `wpad` build. Each action is logged:
`logread | grep roamassist`. usteer's readings are up to two minutes old, so a client that has
just walked away can be pointed at an AP that is no longer better. The disassociation then
lets it pick for itself, which is where a UniFi AP would leave it too.

| Setting | Meaning |
|---|---|
| `roam_assist_diff_db` | How much louder (dB) the other AP must hear the client. Default 8 |

The **Environment** tab (Insights → AirView) is fed from `iw dev <ifname> scan dump`, the
kernel's passive BSS cache. That cache is filled from beacons the radio overhears **on the
channel it is already serving**, so on its own the tab lists near-channel neighbours and
nothing else — openUF never dwells off-channel behind your clients' backs. Measured on an
AX3000T: 6 neighbours on a 2.4 GHz radio on ch 11, and exactly 1 on a 5 GHz radio on ch 44.
On the Archer C5's 5 GHz radio the passive cache held **nothing at all**.

Two fields in that view are read out of the beacon rather than out of a summary line,
because `iw` 6.17 — what both boards run — prints no summary line for either:

* **Ch. Width** comes from the neighbour's own HT and VHT operation elements. There is no
  `BSS operating channel width:` line on this `iw`, so before this every neighbour was
  reported at the 20 MHz default, two real 80 MHz APs included.
* **Age** also accepts `last seen: <n>s [boottime]`, which some entries carry *instead of*
  `n ms ago`. Those used to fall back to 0 — "seen this instant" — which keeps a long-gone
  AP in the view, since the controller drops anything with age ≥ 30 as stale.

**Sibling openUF APs are not rogues.** The controller takes the reporting AP's word for
which scanned BSSes belong to the site — it never checks its own devices' BSSIDs — so without
help every other openUF AP broadcasting your SSID showed up as *"a third-party access point
broadcasting your network's SSID"*. Each openUF VAP therefore beacons a small vendor element
carrying its device MAC (hostapd `vendor_elements`, which OpenWrt 25.12's wifi scripts pass through), and a scan that
hears it reports that BSS as a UniFi AP of the site; it then leaves the Environment list, as
a real UniFi AP's would. openUF also recognises a genuine UniFi AP from the Ubiquiti element
it beacons (OUI `00:15:6d`, its device MAC in TLV `0x81`), so on a mixed site openUF reports it
as a UniFi AP of the site. The reverse does not hold: a real UniFi AP still reports openUF APs
as third-party, since openUF does not beacon Ubiquiti's sibling element. A UniFi AP that belongs to a
different site is tagged too; the controller finds no such device in this site and falls back
to its usual SSID check, so it changes nothing there. The element is read once per BSSID,
not every heartbeat: a sibling's tag is kept for an hour, and a BSS without one is read again
after ten minutes. So an AP that starts beaconing the element under a BSSID already seen (a
neighbour just switched to openUF) can stay flagged for up to ten minutes.

**Show Access Point Name in Beacon** (per WLAN, in the controller) adds the firmware's own
element after the sibling one: Ubiquiti OUI `00:15:6d`, type `01`, then the device name as the
controller sends it in `resolv.host.1.name`, cleaned as the firmware cleans it (whitespace runs
collapsed, anything outside `a-z A-Z 0-9 _ . -` and space dropped, `UBNT` if nothing is left)
and cut at 124 bytes. With no name pushed, no element is sent. It is not the WPS Device Name,
and WPS stays off. Check it with `grep vendor_elements /var/run/hostapd-phy*.conf`: a BSS with
the toggle on carries `…00156d01<name in hex>`.

openUF closes that gap the way Ubiquiti's Channel AI describes — *"neighbor reports and
automated RRM scans"* — rather than by scanning. Every `rrm_request_interval` seconds
(default 3600) it asks **one** 802.11k-capable client for an active beacon measurement: the
*client* leaves the channel, sweeps, and reports what it saw, while the AP keeps serving.
One answer returned 15 BSSes across both bands at once, and a client sitting on 5 GHz
routinely reports 2.4 GHz too — so a single report enriches both radios. It took that
empty 5 GHz list from 0 neighbours to 4, one of them an AP the radio cannot hear at all.

| Setting | Meaning |
|---|---|
| `rrm_enrichment` | `true` by default. Set `false` to never send a beacon request. Switching it off also tears down the background collector on the next cycle, and `/etc/init.d/openuf stop` does the same |
| `rrm_request_interval` | Seconds between requests, across all radios and clients combined — they are asked one at a time, round-robin. Default 3600. hostapd writes each answer to syslog as ~15 long `BEACON-RESP-RX` lines, so a short interval pushes everything else out of `logread`. The controller keeps a reported neighbour for about a day, so going below an hour buys nothing visible |

Reports are collected two ways, into one spool, `/tmp/openuf-rrm.jsonl`, which openUF
drains and truncates on every inform:

- A detached `ubus subscribe hostapd.*` child. hostapd's ubus notification carries only the
  BSSID, channel and signal.
- One `hostapd_cli -i <bss> -a /tmp/openuf-bresp.sh` per BSS (from `hostapd-utils`, already a
  dependency). hostapd's **control socket** sends the whole report as `BEACON-RESP-RX`,
  including the neighbour's own beacon as the client heard it. That is where the SSID,
  security and channel width come from. A monitor exits when its interface is torn down
  (`wifi down`/`up`, or a config push that rebuilds it), and openUF starts a new one within
  a minute. A `wifi reload` that changes nothing keeps them. Each uses about 0.9 MB.
  The same hook also passes hostapd's `DFS-*` events, for the radar report below; it drops
  everything else, so the spool stays beacon reports and DFS lines only.

Because the monitors are the only source of the DFS radar event, they also run when a radio
is on (or can land on) a DFS channel with `rrm_enrichment` off — see
[DFS radar reporting](#dfs-radar-reporting). The `ubus subscribe` child is not started in
that case: the radar event comes off the control socket.

hostapd sends every report both ways, and the two copies can reach the spool on different
informs. A bodiless copy never erases the SSID, security, width or channel the full one
proved for the same BSSID.

Signal comes from the report's RCPI byte. Some clients write signed dBm there instead
(seen live: every neighbour at −11 to −26 dBm). openUF works out per client which form it
uses, by comparing what the client reports for its own AP with hostapd's measurement of
that client (`iw dev <if> station get <sta>`).

Both are reparented to init, so they outlive the daemon. openUF kills them explicitly on
service stop, on uninstall, and when `rrm_enrichment` is turned off. If you ever find the
subscriber running with openUF stopped (`pgrep -f 'ubus subscribe hostapd'`), nothing is
draining the file and it will grow: `kill $(pgrep -f '[u]bus subscribe hostapd')
$(pgrep -f '[h]ostapd_cli .*-a /tmp/openuf-bresp.sh')` and delete it (busybox on OpenWrt
25.12 has no `pkill`).

Only clients advertising **active or passive** beacon measurement are ever asked. Clients
advertising *beacon-table* only are skipped on purpose: the one real example acknowledged
every request at the MAC layer and never sent a report, and hostapd refuses a passive
request for such a client outright. In practice this is a minority of clients — of 13
surveyed across two APs, 9 had no 802.11k at all — so this supplements the passive cache
and never replaces it.

The request names the operating class the *client* can measure: 81 (2.4 GHz) for a station
on a 2.4 GHz BSS, 115 (5 GHz U-NII-1) for one on 5 GHz. A dual-band client answers 115 for
both bands, which is where the cross-band bonus above comes from — but a 2.4 GHz-only
client answers it with report mode `0x02`, *incapable*, and nothing else.

Capability bits are not a promise, either: a client can advertise every measurement mode
and still refuse them all. hostapd only notifies openUF when a report body arrives, so
such a station is indistinguishable from one that never answers — after two unanswered
requests it is left alone for six hours, then tried once more. Any report at all puts it
straight back into the rotation.

Rows sourced this way carry what the client's report proves, and no more:

- **WiFi Name** comes from the SSID element. A hidden network, or a report that arrived only
  over ubus, has none, and the controller then shows the BSSID.
- **Security** is `wpa2` (RSN element), `wpa` (WPA element) or `open` (privacy bit clear).
  Clients cut long beacons short, sometimes without saying so, and some send only a few
  elements, so a missing RSN element is unknown, not absent. In that case the cell stays blank: openUF never reports `wep` and
  will not invent a security mode it did not measure. An earlier draft defaulted to `open`
  and told the operator that four WPA2 neighbours were unencrypted.
- **Ch. Width** comes from VHT operation on 5 GHz and HT operation on 2.4 GHz, decided exactly
  as for the AP's own scan. Clients may send only some elements, so a 5 GHz body without VHT
  operation gives no width. If unknown, the width is 20 MHz (every BSS occupies at least that much).
- **Channel** is the primary from HT operation. Clients put an 80 MHz BSS's *centre*
  channel (42 for a BSS on 36) in the report itself.

Two kinds of reported BSS are left out. One is **this AP's own BSSIDs**, which its clients
naturally report. The other is **sibling APs** (usteer's remote nodes). A UniFi AP never lists
either. Once the SSID is known, an untagged sibling carrying the site's SSID is what the
controller flags as *"a third-party access point broadcasting your network's SSID"*. If usteer
is not answering, a reported BSS carrying one of this site's SSIDs is listed **without** its
name, for the same reason. The trade: an evil twin that only a client ever saw is not flagged.

To see the machinery: `pgrep -f 'ubus subscribe hostapd'` and `pgrep -f '[h]ostapd_cli'` are
the collectors that receive the reports (hostapd delivers them as ubus *notifications*, so `ubus listen` shows nothing
— only `ubus subscribe` works), `logread | grep BEACON-REQ-TX-STATUS` shows requests going
out, and `/tmp/openuf-rrm.jsonl` is the spool, drained on every inform.

Use the controller's Airtime Scan ("Scan Now", the `spectrum-scan` command) when you want
a full sweep with per-channel utilization and noise. A UniFi AP takes its WLANs down for
the scan (minutes, per the controller's warning) and uses Qualcomm spectral analysis.
openUF keeps the WLANs up: it scans one channel at a time (`iw dev <if> scan freq <f>
duration 200 ap-force`, about 200 ms away), goes back to its own channel for 0.3 s, and
moves on. Clients see round trips of a few hundred ms during their band's part of the
scan, but stay connected; a two-band AP takes about 30 s. The figures come from the
radio's channel survey (busy time over that 200 ms listen, and the noise floor), so they
are coarser than a UniFi AP's: good for spotting a busy channel, not for identifying an
interferer. The log shows `inform: cmd: spectrum-scan`.
It's in AirView → Environment → Airtime Scan. The AP reports the scan as running for the
length of the sweep, and the controller refuses a second request until then.
A refusal that lasts much longer means the AP isn't informing. The panel keeps showing
"Scanning..." until you reload the page; the results are there after the reload. The
controller's own scan settings in the payload (`spectrum-cfg`) are not applied.

The controller's `scan` command (REST `cmd/devmgr {"cmd":"scan","mac":…}`, optionally with
`radio_name` or `freq`) and Radio AI's full scan (`scan_band`) also sweep for real: openUF
runs `iw dev <if> scan ap-force` on the requested radio or band before the next inform.
Each request is logged, e.g. `inform: scan_band: scanned 1 of 1 radio(s)`, and an iw
refusal is logged as `iw refused to scan <if>`.

### Auto-channel limits: the site's DFS switch and channel blacklist

Settings → Radios carries two things that only matter while a radio is on **Auto**: whether
auto-channel may land on a DFS channel, and a per-band list of channels it must not pick.
The controller sends both per radio, and only to a device claiming `wifi_caps2` `0x10`
(`supportsAcsDfs()`), which openUF does since 2026-10-27.

| Wire key | When it is sent | UCI (`wifi-device`) | hostapd |
|---|---|---|---|
| `radio.<n>.acsdfs=enabled\|disabled` | 5 GHz radio, always | `acs_exclude_dfs` 0/1 | `acs_exclude_dfs` |
| `radio.<n>.blklst=12,2,13,…` | any radio, only while its channel is `auto` | `chanlist` (+ `openuf_chanlist`) | `chanlist` |
| (none) | 2.4 GHz radio on `auto` | `chanlist` `1 6 11` minus the blacklist | `chanlist` |

`blklst` is a **blacklist**, and hostapd has no blacklist — only `chanlist`, the list ACS may
choose from. So openUF inverts it against the channels the radio's regdomain actually allows,
read from `iw phy` (which already drops what the domain forbids, and openUF drops "no IR"
channels on top: an AP may not beacon there). The order the controller sends does not matter;
the list is written ascending.

On **2.4 GHz, Auto picks only from 1, 6 and 11**, as on UniFi firmware, whose driver does
the same. The blacklist comes off those three. Only a blacklist naming all three of them
opens the rest of the band (minus the blacklist). A `chanlist` you set by hand stays, unless
the site pushes a blacklist.

Three deliberate refusals:

- **A blacklist that excludes nothing the radio could have used** (say channel 14 in a
  regdomain without it) writes no `chanlist` at all, instead of churning the band's whole
  channel list into UCI on every push.
- **A blacklist that leaves no candidate** leaves auto-channel unrestricted, and says so: an
  ACS with no candidate is a radio that does not come up.
- **A radio on Auto whose UCI declares no `band`/`hwmode`** is left alone. The band would
  have to be guessed from the channel, and `auto` is not a channel — the guess answers
  "5 GHz" for every radio, which would hand a 2.4 GHz radio a list of 5 GHz channels. With a
  blacklist this is logged.

`openuf_chanlist` records that openUF wrote the list, so when the site clears its blacklist
(the key simply vanishes) or the radio is pinned to a channel, the `chanlist` is removed
again — while a `chanlist` set by hand on an unstamped radio is never removed.

`acsdfs` is inert on a radio pinned to a fixed channel: written, visible in UCI, and read by
nothing until that radio is switched back to Auto. U7LR 6.8.2 does the same work
through `wifitool <dev> block_acs_channel`, with the DFS list hardcoded for `acsdfs=disabled`.

### DFS radar reporting

On a DFS channel (52–144) the radio must leave the channel for 30 minutes when it detects
radar. hostapd does that by itself; what was missing is telling the controller, which
otherwise logs nothing and the channel change looks unexplained.

openUF reads `DFS-RADAR-DETECTED` off hostapd's control socket — the same
`hostapd_cli -a /tmp/openuf-bresp.sh` monitors the 802.11k enrichment uses — and sends it
as the AP's own event:

```
inform_as_notif = true, notif_reason = "event",
notif_payload = {event_string = "EVT_AP_RadarDetected",
                 channel = "100", freq = 5500, vap = "phy1-ap0"}
```

The controller logs *"&lt;AP&gt; detected radar on channel 100 (5500 MHz)"* under the wlan
subsystem and raises the matching alert. `channel` is a **string** and `freq` a number,
because that is how 10.6.106's handler reads them; with either missing the controller
discards the event. The channel is derived from `freq`, which is where the radar was seen —
not the BSS's centre frequency (`cf1`), which differs on a wide channel.

Nothing to configure. There is no switch for it, and it does not need
`capability=notif,notif-assoc-stat`: unlike the connection and roam reports, the controller
asked for nothing. Because the monitors are the only producer, they are kept running
whenever a radio is on a DFS channel or set to `auto` on 5 GHz, even with
`rrm_enrichment = false` and `assoc_tracker = false`.

What to expect in the log:

```
inform: DFS radar detected on channel 100 (5500 MHz) on phy1-ap0 -- reported to the controller
```

One detection is reported once even when the radio carries several BSSes (hostapd prints the
event on each BSS's socket). At most 16 events are queued if the controller is unreachable;
a failed POST keeps them for the next heartbeat.

The other DFS events (`DFS-CAC-START`, `DFS-CAC-COMPLETED`, `DFS-NEW-CHANNEL`,
`DFS-NOP-FINISHED`) reach the spool too, and are dropped: 10.6.106 has no handler for them.
They are let through so that `grep DFS- /tmp/openuf-rrm.jsonl` after a hostapd start on a
DFS channel shows the path works without waiting for real radar.

### WiFi Connectivity (connection stages)

Insights → AirView → Connectivity shows each client connection as five stages:
Association, Authentication, DHCP, DNS and Success, each with a success ratio and a latency.
The controller can't see any of that itself. A UniFi AP sends one *notif inform* per
connection attempt (`STA_ASSOC_TRACKER`), and the controller asks for them in every
`mgmt_cfg` (`capability=notif,notif-assoc-stat`). Without them the view reads 0 % with
"Initial WiFi Connections (0)". That means no data, not failed connections.

| Setting | Meaning |
|---|---|
| `assoc_tracker` | `true` by default, and also when the key is missing from an older `conf.lua`. Set `false` to send nothing; the nft table is removed on the next cycle |

Where each stage comes from:

| Stage | Source |
|---|---|
| Association, Authentication | hostapd's `auth`, `assoc` and `sta-authorized` ubus notifications, timestamped from `/proc/uptime` as they arrive (10 ms resolution). `sta-authorized` arrives after the 4-way handshake |
| DHCP | The station's first DHCP request, and the server's unicast ACK or else the station's first frame from a real IPv4 source address |
| DNS, Success | The station's first DNS query and the first DNS answer sent back to it, with a packet count |

The DHCP and DNS stages come from `table bridge openuf_assoc`. It has five dynamic sets keyed
on the station MAC (`dhcp_req`, `dhcp_ack`, `ip_seen`, `dns_q`, `dns_resp`), filled with
`add`, which never refreshes an element. So each element's remaining `expires` dates the
first matching frame to the millisecond, and its counter counts the rest. The table never
drops or changes a frame. Each set holds at most 4096 MACs (the wired side's count too); a
full set records nothing new until elements expire, so an attempt that starts then may get
no event or a false DHCP or DNS failure. When hostapd reports a new 802.11 authentication, the event collector
clears that station's elements right away, before the station can send any data.

The verdict is reached once the station gets a DNS answer (success). Otherwise it comes when
the station leaves or 30 s have passed since it was authorized:

- DHCP request but no lease: a DHCP failure.
- DNS queries but no answer: a DNS failure.
- Associated but never authorized (a wrong passphrase looks like this): a WPA failure.
- A fast (802.11r) roam with no DNS: "soft failure, roam". The controller counts that as
  a successful connection.
- Each decided attempt is logged as `openuf: assoctrack: <mac> <ifname> vap=<vap> -> <verdict>`
  (`logread | grep assoctrack`; `no event` is the rule below).
- **No DHCP and no DNS at all: nothing is sent.** The controller's Success rule needs DNS
  answers, so a sensor that never resolves a name can't pass, and openUF won't invent a
  pass or a failure for it.

The collector is the same detached `ubus subscribe hostapd.*` that 802.11k enrichment uses
(above). It now runs from `/tmp/openuf-collect.sh` and keeps running while either feature is
on. Each notif is its own inform POST, sent after the regular heartbeat, at most 8 per
cycle; a backlog of more than 64 drops the oldest.

Troubleshooting:
- `grep notif_assoc_stat /etc/openuf/state.json` must read `true`. It is set from the
  controller's `mgmt_cfg`. A Force Provision resends it.
- `nft list table bridge openuf_assoc` must exist. Its sets fill while a client connects.
  `nft -t list table bridge openuf_assoc` shows `size 4096` on every set; a table an older
  openUF left is rebuilt once at startup (`rebuilding bridge openuf_assoc` in the log).
- `head /tmp/openuf-rrm.jsonl` lines must start with a number (the uptime stamp). Unstamped
  lines come from a collector an older openUF started. It is replaced within a minute.
  The file is drained every 250 ms and the collector drops probe requests, which nothing
  reads, so it is usually empty; lines appear around a connection or a beacon report.
- A connection on a BSS that has no `vap_table` entry yet (right after a config push) is
  dropped rather than filed under the wrong band.

**Multicast Suppression** (Settings → WiFi → [WLAN] → Advanced; the control the
controller used to call "Multicast and Broadcast Blocker") has no hostapd or OpenWrt
equivalent — hostapd can suppress group-addressed frames wholesale but has no notion of
an allow-list, a bypass list or a rate — so openUF enforces all of it with nftables, in
its own `bridge openuf_bcfilt` table (separate from the client-blocking `bridge openuf`
table, which is rebuilt wholesale on every block/unblock and would otherwise wipe these
rules).

The control has three positions and **the wire never names the mode**. Both keys need
`wifi_caps2 0x400000`, which openUF claims:

| Mode | Keys that arrive | What openUF does |
|---|---|---|
| Off | nothing | nothing; the table is left empty |
| Conservative | `wireless.<n>.multicast.suppressor=enabled` **only** | rate-limits group-addressed frames leaving that VAP: `limit rate over 100/second burst 50 packets drop` |
| Aggressive | that key **plus** `wireless.<n>.bcfilt.status`, `bcfilt.bypass_types=ARP\|NSNA\|DHCPV4\|DHCPV6` and the `bcfilt.<k>.mac` allow-list | drops group-addressed frames leaving that VAP unless the *sender's* MAC is allow-listed, after letting the four bypass types through |
| (older controller) | `bcfilt.status` with no suppressor key | the pre-2026-10 behaviour, unchanged — see the warning below |

So Aggressive is distinguished from Conservative by the *presence of the `bcfilt` block*,
not by any value. The allow-list the controller sends is not only the one you typed: it
adds every UniFi device MAC in the site and the gateway's LAN peers, which is why the UI
says gateways need not be added by hand.

The four bypass types become four `accept` rules placed **before** the drop, each pinned
to that VAP's own `oifname`: `ether type arp`, `ether type ip6 icmpv6 type { nd-neighbor-solicit,
nd-neighbor-advert }`, `ether type ip udp dport { 67, 68 }` and `ether type ip6 udp dport
{ 546, 547 }`. That is what makes the controller's own description true — "Limits
multicast and broadcast traffic to reduce WiFi airtime usage. Conservative prevents
storms; Aggressive blocks all except DHCP and ARP".

**The Conservative rate is openUF's own number, not the controller's.** The wire carries
a bare `enabled` with no parameters, so 100 packets/second with a 50-packet burst was
chosen against a measurement: both production bridges carry 1.4–3.6 multicast frames per
second at idle (read from `/sys/class/net/<br>/statistics/multicast` over 60 s on an
ath79 and a filogic board), so the ceiling sits roughly 30× above real discovery traffic
while still capping what a storm can take. It is a ceiling, not a target. If your site
needs a different one, it is the `LIMIT_RATE`/`LIMIT_BURST` pair at the top of
`openuf/bcfilter.lua`.

The rules name each VAP's netdev, and netifd reports that name only once it has finished
setting up the radio, a few seconds after a push's `wifi reload` or at boot. A radio's VAPs
therefore get their rules on the first heartbeat after `ubus call network.wireless status`
shows it `up` and not `pending` (logged as `bcfilter: radios up (...) -- rebuilding`), and
pass group traffic unfiltered until then. A WLAN its blackout schedule switches off and on
keeps its rules, since its name does not change.

This needs **`kmod-nft-bridge`**, as does the L2 hardening below. The `meta pkttype` rule
is a bridge-family `meta` match, and `nft_meta_bridge` is a separate module that
`nftables` does not depend on — absent from a stock filogic *and* ath79 image alike. The
failure is quiet in the worst way: the table, the chain and the per-VAP allow-list set
are all created and populated, and only that rule is rejected, so the control reads
as enabled in the controller and `nft list table bridge openuf_bcfilt` shows a table that
filters nothing. openUF logs `nft rejected the pkttype rule for <ifname> -- install
kmod-nft-bridge` when this happens.

> **A controller that sends no bypass types still breaks DHCP for wireless clients
> unless you add the DHCP server's MAC to the excepted-devices list.** That is Ubiquiti's
> own documented behaviour for the older control, and openUF reproduces it faithfully
> rather than inventing an exemption that controller never asked for — a silent exemption
> would be harder to debug than the documented breakage, and would change a WLAN that was
> working as documented. Aggressive on a current controller does send the bypass types, so
> there the carve-out is the controller's instruction, not openUF's guess. Inspect the live
> rules with `nft list table bridge openuf_bcfilt`.

**Minimum Data Rate** is set per WLAN in the controller but OpenWrt's rate options
(`basic_rate`, `supported_rates`, `legacy_rates`, `beacon_rate`) are `wifi-device`
options, so two WLANs sharing a radio cannot each get their own floor. openUF applies
the most permissive of them — the lowest floor, CCK still allowed if any WLAN allows
it — because the stricter choice would silently lock clients out of a co-hosted WLAN
that was meant to admit them. Give a WLAN its own radio if it needs its floor enforced
exactly. Note also that the floor is enforced by making it the sole *basic* rate (a
station must support every basic rate to associate); the "advertising rates" sub-toggle
additionally trims `supported_rates`. Rate options openUF writes are stamped with an
`openuf_rates` marker on the radio section: turning the control off (the wire simply
omits every `minrate_*` key) tears down exactly the marked options, while rate options
you hand-tuned on an unmarked radio are never touched.

Minimum RSSI is a *radio* setting in the controller UI (Devices → AP → Radios), not a per-WLAN one. The wire value is the dBm threshold + 95; openUF converts it back. It works in two halves, as on a UniFi AP: hostapd ignores probe requests and refuses association below the threshold **+ 3 dB** (`rssi_reject_assoc_rssi`, `rssi_ignore_probe_request` on the `wifi-device`, stamped `openuf_minrssi`), and a connected client whose average signal stays below the threshold for **30 s** is deauthenticated once. Changing the setting restarts that radio, as any `wifi-device` option does. The controller signals *disable* by omitting the whole `stamgr.<n>` block from the next config push; openUF treats that as an explicit off, clears `minrssi_enabled` and removes the stamped hostapd options (the stored threshold stays parked for a later re-enable). Hand-set `rssi_reject_assoc_rssi` values on a radio without the stamp are left alone.

Load balance caps the clients on one radio. 10.6's UI has no control for it, so set it on the device over REST: `PUT /api/s/<site>/rest/device/<device_id>` with the whole `radio_table`, the radio's entry carrying `"loadbalance_enabled": true, "maxsta": <1-200>`. It arrives in the same `stamgr.<n>` block as Minimum RSSI, and openUF stores the cap as `loadbalance_maxsta` on the `wifi-device`. On each heartbeat, a radio with more clients than the cap (over all its SSIDs) has the excess deauthenticated once, the clients with the longest `inactive time` first, as UniFi's firmware does. It refuses no association: a kicked client may rejoin, and the next heartbeat kicks whichever client is then the most idle.

A WLAN's WiFi Blackout Schedule takes it off the air during the windows you set. The controller turns the windows into the times the WLAN is on, one key per block (`wireless.<n>.schedule_<day>.<i>=HHMM-HHMM`), and openUF stores them on the WLAN's `wifi-iface` as `openuf_schedule`. On every heartbeat, a WLAN outside its on-times has its BSS netdevs taken down (`ip link set <bss> down`), as UniFi's firmware does with `ifconfig`. When an on-time starts, they come back up and hostapd is told to start their beacons again (`hostapd_cli raw STOP_AP` + `update_beacon`). A WLAN's VLAN netdevs (`<bss>-<vid>`, from Private Pre-Shared Keys or MAC-based VLANs) go down with it, since mac80211 closes them with their BSS, and nothing else brings them back. openUF brings up each one listed in hostapd's `/var/run/hostapd-<bss>.vlan` together with the BSS. It holds hostapd (`kill -STOP`, at most 2 s) while doing so: hostapd reinstalls every group key of the BSS when it sees it come up, and the key of a VLAN still down is refused, which would break broadcast to that VLAN's clients until the next group rekey. A bring-up in which a VLAN netdev stays down is undone and retried. Times are the site's timezone, which openUF already applies to the system. Both ends of an on-time count as on, so a blackout from 22:00 takes effect at 22:01. Nothing is taken down until a controller answer has confirmed the AP's clock (`/var/run/openuf.clock-ok`), so a box that booted with a stale clock keeps its WLANs up meanwhile. The BSSes it took down are listed in `state.json` (`sched_vaps_down`), so a restart in between still brings them back. The `syswrapper.sh schedule-action` cron job the controller sends is not installed: the heartbeat does that check.

A **WiFi Speed Limit** profile caps each client on the SSID at the profile's rates, not the SSID as a whole, as UniFi firmware does (read from 4.0.15's `libubnt`) and as the controller's UI describes it. Every heartbeat openUF gives each client listed on a limited SSID its own HTB class, matched on its MAC address: download on the SSID's netdev, upload on an IFB device its incoming frames are redirected to. Both directions are queued, with an `fq_codel` leaf per client, so latency stays low at the cap. A client that connected since the last heartbeat shares a class at the WLAN's rate until then. Broadcast and multicast are not shaped. A client's own profile (Clients → *client* → WiFi Speed Limit), and a guest's limit from the portal, arrive as `rate-update` whenever the client connects, roams or reconnects, and replace the WLAN's limit for that client, also on an SSID without one. Two firmware behaviours carried over on purpose: moving a client back to the Default profile lifts its limit altogether until it reconnects (the controller sends `-1`), and the controller's 64 kbps guaranteed minimum is not applied. A client joining or leaving changes only its own class.

The reported **country code** comes from the wifi-device's UCI `country` option (the
regulatory domain OpenWrt programs), mapped best-effort from ISO alpha-2 to the numeric
code the controller expects; an absent or unrecognized regdomain falls back to 840 (US),
the value that used to be hardcoded for every deployment.

The **IoT Optimization** panel (Settings → WiFi → *WLAN* → IoT Optimization) is mostly controller-side sugar: two of its three toggles just set values the protocol already had — channel 6 on the 2.4 GHz radio, and DTIM 3 — so they need no dedicated support. "Force WiFi 4 Mode" additionally drops the WLAN's 5 GHz vap, pins WPA2, and turns off PMF, BSS Transition, proxy ARP, fast roaming and band steering; those all arrive as their ordinary keys. Note that it does *not* narrow the radio: the shared 2.4 GHz radio keeps whatever channel width it is configured for, so `htmode` is untouched.

To verify provisioned SSIDs:
```sh
uci show wireless | grep openuf_
```

To remove all provisioned SSIDs:
```sh
lua -e "dofile('/opt/openuf/ucihelper.lua').wlan_clear()"
# or simply reset-inform and re-adopt
```

### Roaming events

Insights → AirView → Roaming lists each client move between APs: Success or Failed (with the
disconnect time), and the Fast Roaming, Roaming Assistant and Minimum RSSI tags. A UniFi AP
reports arrivals and departures as they happen (`association`, `sta_leave`, `sta_roam`
notifs), and the controller pairs the two within 10 s. openUF does the same whenever it sends
the connection-stage notifs above, and only then claims `wifi_caps2` `0x2000`, which tells the
controller to use those reports instead of guessing roams from heartbeats.

| Event | Sent by | When |
|---|---|---|
| `association` | the new AP | hostapd reports the client authorized; carries the signal and the auth algorithm (`ft` = Fast Roaming) |
| `sta_leave` | the old AP | hostapd reports a disassociation; carries why openUF sent it away, if it did (Minimum RSSI kick, Roaming Assistant) |
| `sta_roam` | the old AP | the client's address arrives from the uplink while hostapd still lists it: it is behind another AP now |

- A departure arriving more than a second before its arrival makes the roam Failed, so these
  are sent the moment they happen, not with the 10 s heartbeat. The inform daemon looks at the
  event collector every 250 ms for that.
- The `sta_roam` signal comes from `bridge monitor fdb` (package `ip-bridge`), started with
  the event collector. A client roaming by 802.11r tells its old AP nothing, and hostapd keeps
  it listed for 6–40 s, past the controller's 10 s window. Without `ip-bridge` such roams are
  still reported by the new AP, but the old AP's late `sta_leave` misses the pairing and the
  roam is not listed.
- A move between the bands of one AP is not a roam, as on a UniFi AP.
- Turn it off with `assoc_tracker = false` (it goes with the connection stages). The capability
  bit goes too, and the controller falls back to guessing roams from heartbeats.

### DNS Assistance (opt-in)

Per WLAN under Advanced: Off, Auto or Manual (up to two IPv4 servers). Off by default, because
while on it takes over the DNS of every client on the WLANs that enable it. The controller
pushes it only to an AP claiming `fw3_caps` `0x8`; openUF claims that only when both of these hold,
and otherwise the controller warns "Some access points do not support DNS Assistance" and pushes nothing:

1. `dns_assistance = true` in `conf.lua`
2. `/usr/sbin/dnsmasq` exists

```sh
apk add dnsmasq
service dnsmasq stop; service dnsmasq disable    # openUF runs its own copy; the stock one would fight your DHCP server
# set dns_assistance = true in /opt/openuf/conf.lua, then
/etc/init.d/openuf restart
```

No Force Provision was needed on hardware: the setting arrives with the next push and the
redirect is up about 12 s after the WLAN is saved.

What it does. The stock firmware is opaque, so this is openUF's reading of the controller's
tooltip ("resolving queries locally; if latency is high or queries fail, redirected to reliable
DNS servers"), not a copy of it. A private `dnsmasq` (port 5354, `cache-size=150`, `strict-order`,
own conf and pid file in `/tmp`) asks the AP's own resolver first and moves to the next server
when that one fails: the two Manual servers, or **1.1.1.1 and 8.8.8.8 in Auto**, which is openUF's
choice because the controller names none. A stateless `bridge openuf_dnsassist` table rewrites
a client's query for that resolver to the AP, and the answer back to look like the resolver's.
The wire keys are in [WIRE-REFERENCE](docs/WIRE-REFERENCE.md); the evidence is in
[PROTOCOL-VALIDATION](PROTOCOL-VALIDATION.md#dns-assistance-needs-no-nat).

| Setting | Meaning |
|---|---|
| `dns_assistance` | `false` by default, and also when the key is missing. `true` claims the capability when `dnsmasq` is installed |

Scope, plainly:

- **One resolver is intercepted**: the first nameserver in the AP's `resolv.conf` (the gateway on a
  normal setup). With no conntrack the reply rewrite has to know whom the client asked. A client that
  asks anyone else (a hardcoded 8.8.8.8, a Pi-hole handed out by DHCP), uses DoH or DoT, or queries over
  IPv6 is left alone.
- **Only the bridge that holds the AP's IPv4 address** is served. A WLAN on a VLAN bridge has no address
  on the AP, so the redirected packet has no way back; it is named in the log and left alone.
- **Fails open.** Every heartbeat checks that `dnsmasq` is alive; if it is gone the redirect is removed
  (clients go straight to the gateway again) and the start is retried at most once a minute.
- Turning the mode off, deleting the WLAN, or `dns_assistance = false` removes the table, stops
  `dnsmasq` and deletes its files within one cycle.
- The controller refuses it on Captive Portal and IoT-optimised WLANs; openUF enforces nothing extra.
- Costs a `dnsmasq` process (~270 KB binary, one more resident process) and nothing when off.

Check it:

```sh
nft list table bridge openuf_dnsassist     # one prerouting rule per WLAN interface, one output rule
pgrep -f openuf-dnsassist.conf             # the private dnsmasq
cat /tmp/openuf-dnsassist.conf             # its upstream order
logread | grep dnsassist
```

Tested on one board (Xiaomi AX3000T, OpenWrt 25.12.5) with UDP and TCP from a client, a cache hit on
the repeat query, failover when the AP's path to the gateway's DNS was blocked, and the full teardown.
Not tested: Auto mode on hardware, and a second board family.

### L2 hardening: BPDU and VLAN-tag drop on the SSIDs

Every full push also carries an `ebtables.*` block, the literal ebtables fragments stock
firmware replays. It amounts to two rules on every VAP:

- **BPDU drop, both ways.** Frames to the Bridge Group Address `01:80:c2:00:00:00`,
  where STP BPDUs go. With STP off (OpenWrt's default) the bridge *forwards* them, so
  without this rule a wireless client could inject BPDUs into the wired LAN.
- **VLAN-tag drop, inbound.** A wireless client may not send 802.1Q-tagged frames, so
  there is no VLAN hopping from the air.

`l2guard.lua` enforces both as nftables rules in a dedicated `bridge openuf_l2guard`
table, on the AP-mode VAP netdevs only (station and mesh interfaces are left out). The
controller's bridge-wide `--vlan-id <n>` rule is deliberately narrowed to the VAPs. On a
DSA board openUF's tagged uplink sits on the bridge itself (`br-lan.<vid>`), so a
bridge-wide tag drop would cut a tagged SSID's uplink.

The intent and the VAP list are recorded in `state.json` (`l2guard`), and the table is
rebuilt on every start. The daemon also re-reads the VAP list once a minute and rebuilds
when it changed. That covers an SSID added by a push whose `wifi reload` had not
finished yet, and wireless coming up after the daemon at boot. A factory reset
(`setdefault`, or `syswrapper.sh reset-inform`) removes the table.

Needs **`kmod-nft-bridge`**: `iifname`/`oifname` in the bridge family live in
`nft_meta_bridge`. Without it every rule is rejected and openUF logs
`l2guard: nft rejected the … rule … kmod-nft-bridge`. Check with:

```sh
nft list table bridge openuf_l2guard
```

### Guest portal (Hotspot): ⚠️ lab-validated only

Never run against a real guest WLAN on hardware; treat it as a preview. It turns on by
itself when the controller pushes a WLAN with **Guest Network** checked, **with the
portal on or off**: the controller sends its guest `ebtables.*` rules either way. It turns
off, removing everything, when the guest WLAN goes away, or on a factory reset.

**What runs.** `guestportal.lua` replays the pushed `GUESTIN`/`GUESTOUT` rules as nftables,
rule by rule, in the chain and position the push gives each one (`-I` heads the chain,
`-A` ends it), and each chain's policy as its last rule. UniFi firmware does the same
(U7LR 6.8.2 replays every pushed rule as is). `bridge openuf_guest` hooks every live
netdev of the guest WLANs.

| | Portal off (`GUESTIN -P ACCEPT`) | Portal on (`GUESTIN -P DROP`) |
|---|---|---|
| Allowed | everything not dropped below | EAPOL, the portal's ports on the controller, broadcast DHCP, ARP, DNS, the walled garden |
| Dropped | IPv6, other broadcast, multicast, the restricted subnets (`10/8`, `172.16/12`, `192.168/16` by default), DNS to a server off the **Restrict DNS** list | the same, and everything else from a guest not yet authorized |
| Plain HTTP | passes | marked and handed to the bridge's own IP stack (the portal redirect) |

**Restricting a guest network takes effect now.** Before, openUF ignored a guest WLAN's
rules unless the portal was on. A WLAN flagged **Guest Network** loses IPv6 and its reach
into private subnets, which can surprise on a network that was flagged without meaning
it. Unicast DHCP renewals to a gateway inside a restricted subnet are dropped too; the
client falls back to a broadcast, as with UniFi firmware.

A MAC in the `authorized` set (filled from `state.json`'s `guest_authorized`) is accepted
in `authorized_guests` (any host other than the AP), but the restricted subnets come
before it.

**The walled garden ("Pre-Authorization Access").** The controller splits the site's
`allowed_subnet_<n>` / `restricted_subnet_<n>` list by what each entry *looks like*, not
by which list it is in, and sends the two halves by different routes:

| Entry | How it arrives | What openUF does |
|---|---|---|
| IP or CIDR | `ebtables.<n>.cmd` — `-I GUESTIN -p 0x800 --ip-dst <net> -j ACCEPT` and its `-I GUESTOUT … --ip-src` twin, or `-A GUESTIN … -j DROP` for a restricted one | replayed like every other rule |
| domain name | `dnsmasq.walled_garden.1.site.<n>.{allowed,restricted}`, plus empty `ALLOWED_DOMAIN_IN` / `ALLOWED_DOMAIN_OUT` / `RESTRICTED_DOMAIN_IN` chains the firmware would fill | resolved on the AP with `nslookup`; the addresses fill those three chains |

- **Re-resolution is on the controller's own cadence.** Along with the garden it pushes
  `*/10 * * * *  syswrapper.sh refresh-walled-garden 1`. openUF does that work in the
  inform loop (`GUEST_WG_INTERVAL`, 600 s) and on every config push, so `sysconf.lua`
  installs no crontab line for the job — the same treatment `syswrapper.sh
  schedule-action` gets. Each name is asked twice per round, as the firmware's
  `walled_action.sh` does, so a round-robin record does not shrink the set.

`nslookup` **blocks**, and the inform loop is single-threaded, so the garden is bounded
on three sides — a dead resolver must not cost the AP its heartbeat:

| Bound | Value | What it does |
|---|---|---|
| `guestportal.WG_MAX_SITES` | 32 per list | names past it are dropped with a log line naming the first one |
| `inform.GUEST_WG_BUDGET` | 5 s per pass | past it no further name is asked; the rest keep their last answer, exactly as a name that failed to resolve does. One name can overrun by a single lookup |
| the name list's signature | — | a push repeats the whole garden whether or not it changed, and a Force Provision loop repeats it every few seconds. An unchanged list inside the refresh window is not re-asked at all |

A pass that ran out of time opens a two-minute window (`GUEST_WG_RETRY`) instead of the
usual ten, so the names it never reached are picked up soon — without letting the pushes
in between re-ask. On the Archer C5 a blackholed lookup takes 5 s (musl's resolver cap),
so the worst a push can cost is about 10 s.

The answers live in `state.json` as `guest_wg_ips` (`{allowed = {name = {ip, …}},
restricted = …}`), which makes two things true: a reboot rebuilds the rules from the last
good answers instead of waiting on DNS, and a name that *stops* resolving keeps the
addresses it had. A name that has never resolved is simply not enforced, and the log says
which one.

`ip openuf_guest` redirects the marked HTTP to port **8820**. The inform daemon answers
there between heartbeats with a `302` to the controller's portal, adding:
- `?id=<guest MAC>`, looked up in `/proc/net/arp`;
- `&ap=<AP MAC>`;
- `&t=<now>`: the controller refuses a `t` more than 60 s off its own clock, so the AP's clock must be right;
- `&url=<what the guest asked for>`;
- `&ssid=…`.

Logging in on the portal makes the controller send `authorize-guest`. The guest is let
through within one heartbeat.

When a guest's authorization ends (`unauthorize-guest`: an admin revoked it, it expired or
it went over its quota), openUF takes the MAC out of the `authorized` set and disconnects the
guest from every SSID, as UniFi firmware does. On reconnecting, the device's
captive-portal check runs again and shows the portal. A repeat for the same MAC within 60 s
is not kicked again.

**Per-guest speed limit.** When a guest is authorized with a limit (a REST
`authorize-guest` with `up`/`down` in kbps, or the guest's user group), the controller
sends `rate-update` right after `authorize-guest`, and again whenever the guest reconnects.
It is a client's own WiFi Speed Limit like any other (see "WiFi Speed Limit" above): a
queue per direction for that MAC, `-1` meaning unlimited that way.

**Without the controller (`selfrun_guest_mode`).** Every `mgmt_cfg` carries
`selfrun_guest_mode`. It is `pass` unless the site's `config.properties` sets
`config.selfrun_guest_mode` to something else, and then it is `off`. openUF does what
UniFi firmware does (read from its `mcad` and `syswrapper.sh`, builds 3.9.27–4.0.15):
selfrun starts after **3 informs in a row** go unanswered (`GUEST_SELFRUN_FAILS`). With the
backoff (10, 20, 40 s) that is about 70 s after the last answer, or about 130 s when the
controller answered HTTP 503 (it is shedding load, so the wait goes to 60 s at once). Selfrun ends with the first
answer, and it only does anything while the portal is on.
- **`pass`, or never received:** openUF adds `accept` to the `selfrun` chain, which
  `authorized_guests` jumps to last (the firmware appends `-j ACCEPT` to
  `AUTHORIZED_GUESTS`). Every guest then gets through, as an authorized one would: the
  restricted subnets and the AP itself stay behind the portal's rules. Nobody could log in meanwhile, because
  the portal is the controller's. The first answer empties the chain again.
- **`off`:** the guest WLANs are taken down (`ip link set <vap> down`) and brought back up
  with the first answer: the netdev comes up and hostapd is told to start its beacon again
  (`hostapd_cli raw STOP_AP` + `update_beacon`, as when a Blackout Schedule ends). Their
  names are kept in `st.guest_vaps_down`, so a daemon restart in between leaves them down
  until the controller answers, and then brings them up. One whose beacon does not restart
  goes down again and stays in that list, and every later answer tries again.
- One deliberate difference: when the controller comes back, UniFi firmware forgets every
  authorized guest and waits for the controller to re-authorize them. openUF keeps its
  list, and the controller re-sends `authorize-guest` for the same guests anyway.
- `off` is tested on hardware (ath9k, ath10k, mt76) on its own, with a temporary WLAN; the
  rest of the guest portal has not run on hardware. Without `hostapd-utils` the WLANs cannot
  come back on the air: they stay down, and the log says so once.

The daemon also reports a random `guest_token`. Without one, the controller refuses
every portal login on the AP and logs "Missing Guest Token in AP[…] during guest
authorization".

**Where it differs from UniFi firmware, on purpose:**
- **DNS passes on to the server the guest asked.** UniFi firmware answers an
  unauthorized guest's DNS itself (`REDIRECT_DNS`); openUF runs no resolver, so that chain
  accepts instead. A **Restrict DNS** list still comes first: a server off it is dropped.
- **HTTPS is dropped, not answered.** The client's plain-HTTP connectivity check is what
  finds the portal.
- **The redirect needs an IPv4 address on the guest network's bridge.** The answer
  leaves from there. A guest WLAN on a VLAN where the AP has no address keeps its
  guests blocked, and they never see the portal.
- **The walled garden is IPv4 only and resolved on the AP.** AAAA answers are
  discarded, because both the firmware's chains and openUF's are IPv4. A name whose
  answer differs from the client's — a CDN, geo-DNS, short-TTL round robin — can be
  reachable at an address openUF never saw, and the ten-minute refresh is the only thing
  that catches up. UniFi firmware has exactly the same limit; a DNS-intercepting garden
  would need a resolver on the AP, which openUF does not run.
- **A domain-only restricted list never arrives.** The controller emits the whole
  `dnsmasq.walled_garden` block only when the *allowed* list contains at least one
  domain (10.6.106), so restricted domains alone are dropped on its side. Put one
  allowed domain in the list, or express the restriction as a subnet.

**Needs** `kmod-nft-bridge` (for `iifname`/`oifname`), and `kmod-nft-nat` for the
redirect. firewall4 already pulls in `kmod-nft-nat`.

**Check it:**

    nft list table bridge openuf_guest      # selfrun is empty unless guests are let through
    nft list table ip openuf_guest          # portal on only
    netstat -lnt | grep 8820                # portal on only

**Log lines and what they mean:**
- `guestportal: … not bridged`: those guests are blocked but not redirected.
- `nft rejected …`: a rule failed. The log says which one and why.
- `guestportal: 3 informs unanswered, selfrun_guest_mode=pass -- letting guests through`:
  the portal is open until the controller answers again
  (`… guest portal enforced again`).
- `guestportal: 3 informs unanswered, selfrun_guest_mode=off -- guest WLANs down (…)`:
  the guest WLANs are down until the controller answers again
  (`guestportal: guest WLANs back up (…)`).
- `guestportal: unrecognised guest rule shape`: the controller pushed a rule openUF
  doesn't know. It was not applied; the rest of its chain was.
- `guestportal: stored guest rules predate this version -- asking the controller to push
  again`: once, after upgrading from v0.13.0 or earlier with a guest portal on. The
  kernel keeps the old rules until that push arrives (within one inform).
- `guestportal: walled garden: <name> did not resolve -- keeping the last N address(es)`:
  DNS failed for that name this round; the rules it had still stand.
- `guestportal: walled garden: <name> did not resolve and has no earlier answer -- not
  enforced`: that site is not in the garden at all. Check the AP's own resolver
  (`nslookup <name>` on the device) before blaming openUF.
- `guestportal: ignoring malformed walled-garden site`: the name did not pass openUF's
  check (spaces, an IPv4 literal, a label over 63 characters). It never reaches a
  command line.
- `guestportal: walled garden: out of time at <name> -- the names from here on keep
  their last answer until the next refresh`: the pass spent its `GUEST_WG_BUDGET`. The
  usual cause is a resolver that is not answering; check `nslookup <name>` on the
  device. The remaining names are retried two minutes later.
- `guestportal: walled garden: more than 32 allowed sites pushed`: the list is longer
  than `WG_MAX_SITES`. Express the tail as subnets instead.
- `guestportal: walled-garden addresses changed -- rebuilding`: the ten-minute refresh
  found a different address set and rebuilt the chains.

**Check the garden:**

    nft list chain bridge openuf_guest allowed_domain_in    # resolved allowed sites
    nft list chain bridge openuf_guest allowed_domain_out   # their replies
    grep -o '"guest_wg_ips":[^}]*}}' /etc/openuf/state.json # the last good answers

### Hairpin on SSIDs with Proxy ARP or Multicast Enhancement

OpenWrt forces `ap_isolate=1` on any BSS with `proxy_arp` or `multicast_to_unicast`
(`/usr/share/ucode/wifi/ap.uc`), whatever UCI `isolate` says. Two clients of that BSS
then reach each other only by hairpinning through the bridge. hostapd turns
`brport/hairpin_mode` on (and `proxyarp_wifi` for Proxy ARP) when it sets up the BSS.
A later reconfigure that re-adds the port to the bridge resets both flags to 0, and
nothing in OpenWrt sets them again. Same-radio clients are then cut off from each other
without any log line.

`l2guard.lua` checks every BSS in `/var/run/hostapd-phy*.conf` once a minute and writes a
flag only when it reads wrong. Each correction is logged as
`l2guard: re-asserted hairpin_mode on <ifname>`. That line means the race happened. It is
not an openUF fault.

**With Client Isolation on, hairpin must be off** instead, or the bridge hands the
clients' frames back to each other. netifd sets it that way, but hostapd turns it on for
Proxy ARP, so openUF clears it on every WLAN whose `isolate` (or `ap_isolate`) is set and
logs `cleared hairpin_mode on <ifname>`. When netifd does not answer, or does not yet name
the netdev, it leaves the flag as it is. Expect up to a minute after a push before the flag is right.

### usteer's AP-to-AP sync stays off the air

usteerd tells the other APs what it sees by broadcasting its whole station table every
second to `255.255.255.255:16720` (or `ff02::4150` with usteer's `ipv6` option). It also
sends a short update for every MAC it has not seen before. The table lists every device
heard in a probe request over the last 120 s, so phones passing by make up most of it.
On a live two-AP site that came to 7 KB per message: five IP fragments, each copied by
Multicast Enhancement into one unicast frame per client. Every client received about
16 KB/s that only the other AP needs, which kept dozing phones awake and cost a weak
client about 1.5 % of the radio's airtime.

While openUF runs usteerd (`usteer.local.openuf_active=1`), `usteer.lua` installs the
`bridge openuf_usteer` table. Its postrouting chain drops these datagrams where they
leave through a VAP, whether this AP or the other one sent them. The later fragments carry no
UDP header, so they are matched as non-first fragments of a UDP broadcast. The other AP still
receives everything over the wired uplink. The table is rebuilt once a minute when the
VAP list changes, and removed when usteerd is stopped. It needs `kmod-nft-bridge`.
Check it with `nft list table bridge openuf_usteer`.

### Controller-managed system settings (timezone, NTP, nightly scan)

Every full `system_cfg` push also carries three blocks, which `sysconf.lua` applies:

| Wire keys | Applied to | Undo trail |
|---|---|---|
| `system.timezone` (and its twin `locale.timezone`), a POSIX TZ string such as `CET-1CEST,M3.5.0,M10.5.0/3` | UCI `system.@system[0].timezone`, then `/etc/init.d/system reload`. The stale Olson `zonename` is moved aside, because it now names a different zone | `openuf_timezone_orig` / `openuf_zonename_orig` on the same section (the first original is kept) |
| `ntpclient.status`, `ntpclient.<n>.server` | UCI `system.ntp.server` (a list, in slot order), then `/etc/init.d/sysntpd restart`. An explicit `ntpclient.status=disabled` puts the board's own list back | `openuf_ntp_orig` + the `openuf_ntp_managed` marker on `system.ntp` |
| `cron.<n>.job.<m>.schedule` / `.cmd` | A marked block in `/etc/crontabs/root` (`# openuf-cron-begin` … `# openuf-cron-end`), then `cron enable` + `restart`. Lines outside the markers are never touched. The block is removed once a push stops carrying jobs | the markers themselves |

Nothing is written when the pushed value already matches, so the identical pushes of
a steady state cost no flash writes. Malformed values (a timezone with a quote, a
server name with a space, a schedule that is not five plain fields) are logged and
refused.

**Cron runs only commands openUF provides.** 10.6.106 can push exactly four, and this
is the whole list (every `syswrapper.sh` string in the controller — see
PROTOCOL-VALIDATION.md § *Firmware as a source*):

| Pushed command | Schedule | Pushed when | openUF |
|---|---|---|---|
| `syswrapper.sh schedule-action` | `1-59/5 * * * *` | any WLAN has a schedule | **No crontab line:** the WiFi Blackout Schedule is re-checked on every heartbeat (`wlansched.lua`) |
| `syswrapper.sh refresh-walled-garden 1` | `*/10 * * * *` | a guest portal with a walled garden | **No crontab line:** the garden's domains are re-resolved on the same ten minutes (`inform._guest_wg_resync`) |
| `syswrapper.sh dfs-reset` | `0 2 * * *` | a 5 GHz radio pinned to a DFS channel the site's country allows | **Installed** — see below |
| `syswrapper.sh 11k-scan` | `0 4 * * *` | Fast Roaming on any WLAN | **Installed** — see below |

Anything else is logged as `not a command this build provides` and never written: crond
runs it as root. The pushed `cron.<n>.user` is ignored, since that account does not
exist here.

`syswrapper.sh 11k-scan` does not scan by itself. As UniFi firmware does (`elevenk_scan`),
it picks two scan times within the next hour: the first 10 s plus a random delay out,
the second 10 s plus another random delay after that. It writes them, one epoch per
line, to `/tmp/openuf-scan-request`, replacing any request still pending. On the first
heartbeat after a time falls due, the inform daemon
runs `iw dev <if> scan ap-force` on every reported radio right before building the
payload, so that inform's `scan_table` carries the fresh results. (`ap-force` sweeps
the same channels as a plain scan on both tested boards, and it guards against a
driver that refuses to scan on a beaconing AP.) A radio where iw refuses logs
`iw refused to scan <if>`, and the count leaves it out. A scan time more than ten minutes
in the past (say, one left behind by a stopped daemon) is dropped rather than fired at
boot. Running `syswrapper.sh 11k-scan` by hand schedules the same two scans within the hour
(it prints both delays). To scan on the next heartbeat instead, write the current time
as the only line:

```sh
date +%s > /tmp/openuf-scan-request
logread -e openuf | grep 11k-scan   # "11k-scan requested -- scanned 2 radio(s)"
```

#### `dfs-reset`: back onto a pinned DFS channel

A radar detection takes a 5 GHz radio off its channel for at least 30 minutes, and
nothing brings it back: the radio keeps serving clients on whatever channel the driver
moved to, so a planned DFS cell quietly stays wrong until someone re-provisions the AP.
That is what this job is for, and the controller schedules it on its own as soon as a
radio is pinned to a DFS channel — no configuration here.

Like `11k-scan`, the hook does no radio work. It writes one timestamp to
`/tmp/openuf-dfs-reset-request` and the inform daemon acts on the next heartbeat; a
request older than 30 minutes (the daemon or the AP was down when crond fired) is
dropped rather than carried out hours late. Per enabled 5 GHz radio, in the order the
UniFi firmware's own `dfs_reset` checks:

1. the radio must be **pinned**: a channel of `auto` (or `0`) is the controller's
   intent to let the driver choose, and is left alone, silently;
2. the live channel (`iw dev <if> info`) is compared with the configured one
   (`wireless.<radio>.channel`) — equal means there is nothing to do, which is the
   case on every night but the one after a radar hit;
3. if the configured channel is a DFS channel, mac80211's per-channel state
   (`iw phy phyN channels`) must not be `unavailable` — that is the non-occupancy
   list, and the kernel would refuse the switch. The job logs how long is left and
   waits for the next night;
4. otherwise the BSS is told to move: `hostapd_cli -i <bss> chan_switch 5 <freq>
   sec_channel_offset=± center_freq1=<c> bandwidth=<w> ht|vht`, rebuilt from the live
   operating width so an 80 MHz cell comes back as 80 MHz.

UCI is never written — it already holds the configured channel. The radio does go
quiet for the channel-availability check on arrival (60 s on most DFS channels), which
is why the controller schedules this at 02:00.

```sh
/usr/bin/syswrapper.sh dfs-reset               # ask for it now
logread -e openuf | grep dfs-reset
# "phy1-ap0 switching back from channel 36 to the configured 100 (5500 ...)"
# "100 is still on the non-occupancy list for another 1766 s -- waiting for the next run"
iw phy phy1 channels | grep -A5 "5500 MHz"     # the kernel's own DFS state
```

To take a board back from the controller's timezone, copy `openuf_timezone_orig` back
to `timezone` (`uci get system.@system[0].openuf_timezone_orig`). For NTP, copy
`openuf_ntp_orig` back to `server`, delete both stamps, and run `uci commit system`.
The controller re-applies its values on the next full push. Three things remove
the marked cron block: `install.sh uninstall`, a controller *Forget* (`setdefault`) and
`syswrapper.sh reset-inform`. All three leave the timezone and NTP values in place:
those are sane settings for the board either way, and the originals stay stamped.

---

## 7. LLDP topology

`lldpd` must be running for topology announcements to work. openUF queries `lldpctl -f json0`
and reports each neighbour in every inform, under the `port_idx` of the socket it was heard on,
so the controller can tell the upstream switch from the devices cabled below the AP.

**openUF sets which ports lldpd listens on** (`lldpd.config.interface`), once at daemon start:
each socket that is its own netdev (DSA: `wan lan2 lan3 lan4` on the AX3000T), or `lan_cpueth`
on a swconfig board, whose sockets all reach the CPU through it (the switch's ARL then says which
socket a neighbour is on). Never `br-lan`: a bridge keeps LLDP frames at its ports, so lldpd on
`br-lan` advertises but hears nobody. It writes and reloads lldpd only when the list differs, and
logs `lldp: lldpd listens on …`. A list you set by hand is replaced at the next start.

Check LLDP status:
```sh
uci get lldpd.config.interface   # the ports openUF set
uci get lldpd.config.cid_interface   # lan_cpueth
lldpcli show chassis             # ChassisID: the adopted MAC
lldpctl                          # show neighbours
lldpctl -f json0                 # what openUF reads
```

If `lldpd` is absent or returns no neighbors, `lldp.lua` returns an empty table — non-fatal. A
neighbour whose socket cannot be named (on a switch, a MAC the ARL has not learned) is reported
without a `port_idx`, and the controller places it nowhere.

The neighbour table is included in every inform, but `lldpctl` is only re-run
once a minute rather than on every 10-second heartbeat: `lldpd` advertises on a
30-second interval, so polling it faster only cost a process spawn and a JSON
decode. A topology change — a new neighbour, or a moved cable — can therefore
take up to a minute to show up on the controller's map, and so can the first
neighbour on a port that had none. Only an answer from `lldpd` is cached: when
`lldpd` isn't running yet, `lldpctl` prints nothing, so a device that starts
before `lldpd` picks its neighbours up on the very next heartbeat.

### lldpd's chassis ID is `lan_cpueth`

**openUF also sets `lldpd.config.cid_interface` to `lan_cpueth`** in the same pass, so lldpd
advertises the MAC the controller adopted the device under, and logs `lldp: lldpd takes its
chassis id from …`. A different value set by hand is replaced at the next start. lldpd
restarts once when it changes (`-C` is a command-line flag).

**Without it the controller cannot place the AP on its topology map**, and shows some
unrelated device (here the ISP's uplink) as the AP's Parent Device. `lldpd`, left to itself,
picks its chassis ID from whichever interface it likes — in practice `eth0` — so the upstream
gateway learns the AP under a MAC no adopted device carries, and silently declines to join the
two:

| Board | `eth0` | `lan_cpueth` | Default chassis ID |
|---|---|---|---|
| TL-WDR3500 v1 | LAN trunk | `eth0` | matches identity by accident |
| Archer C5 v1 | unused WAN socket | `eth1` | **`eth0`, wrong** |
| Mi Router AX3000T | DSA conduit | `wan` | **`eth0`, wrong** |

With the chassis ID right, the controller resolves the uplink on the next LLDP advertisement:
an Archer C5 went from no `uplink_mac` at all to `Cloud Gateway Ultra, port 4`. openUF names
the port, not the network: on DSA `br-lan` carries `eth0`'s MAC, so `cid_interface='lan'`
reproduces the mismatch.

**openUF closes the other half of this itself.** The same two-MAC split has a second
symptom that LLDP does not cover: openUF reports its IP from the *bridge* `lan_cpueth` is
enslaved to (a bridge member carries no address of its own), so on a DSA board it announced
itself under the socket's MAC while every frame it sent, and the ARP entry for the address
it reported, carried `br-lan`'s. The gateway sees one device claiming the IP and another
using it, and raises **"IP Address Conflict — multiple devices are using the same
address"** against a network that is perfectly configured.

`ucihelper.ensure_bridge_identity` runs once at daemon start and pins the bridge's
`macaddr` to `lan_cpueth`'s MAC when — and only when — the two differ, so identity, LLDP
and management traffic all agree, the way they do on a real UniFi AP. Boards where they
already match (every swconfig one) are untouched and no reload is issued. It logs what it
pinned; adoption is keyed on `lan_cpueth`'s MAC, which it never changes.

> If the board takes its management address by **DHCP**, the new L2 identity means a new
> lease and possibly a new address. The adoption survives and openUF reports the new
> address on the next inform, but expect the change.

Verify the two agree:
```sh
lldpcli show chassis | grep ChassisID          # lldpd's identity
grep -o '"mac":"[^"]*"' /etc/openuf/state.json # openUF's identity
```

---

## 8. Troubleshooting

| Symptom | Likely cause |
|---|---|
| Device doesn't appear in UniFi Discover, or WiFiman's Discovery tab lists it without model or name | `announce.lua` not running (`l2_announce = false` turns it off, responder included), or UDP port 10001 blocked. A failed listener bind is logged once (`announce: cannot listen on udp/10001`) and the broadcast carries on |
| Controller shows device as "Disconnected" | `inform.lua` not running, or wrong `inform_url` |
| Controller shows device as "Disconnected", and the log says `inform: waiting for an IPv4 address on <port> or its bridge` | No inform goes out while the device has no IPv4 address on `dev.conf.net.lan_cpueth` or the bridge it belongs to, as on UniFi firmware. Normal for a few seconds at boot while DHCP runs; if it stays, check `ip -4 addr` and that `lan_cpueth` names the port in the management bridge. The next heartbeat after an address arrives informs, and logs `inform: address <ip>` |
| Adoption fails with SSH error | SSH not reachable from controller, or root password not set — run `passwd root` on the device, or reinstall with `--bootstrap-adopt` |
| Device stays stuck at "Adopting" forever | No AES-GCM backend — `lua-openssl` missing or built without AEAD support. The CLI `openssl-util` fallback is CBC-only and will not work (see § 1) |
| Controller rejects device ("firmware incompatible") | Adjust `fw.ver` in `ufmodel/u6iw.lua` |
| hostapd fails: "unknown configuration item 'bss_transition'" | A `wpad-basic-*` build is installed. Re-run `sh install.sh install`, or swap it by hand: `apk add wpad-mbedtls '!wpad-basic-mbedtls'` (opkg: `opkg remove wpad-basic-mbedtls && opkg install wpad-mbedtls`), then `/etc/init.d/wpad restart` |
| SSIDs stay up after the AP's uplink cable is pulled | Expected, and what UniFi firmware does with the same config. The firmware drops its SSIDs on uplink loss only when the controller pushes `connectivity.status=enabled`, and the controller pushes that only to devices that claim wireless uplink (`wifi_caps` `0x1`). openUF can't do wireless uplink, so it gets `disabled`. See PROTOCOL-VALIDATION.md § `connectivity.*` |
| Multicast Suppression is on in the controller but nothing is filtered | `nft list table bridge openuf_bcfilt` shows the mode: `limit rate over` rules mean Conservative, `drop` rules mean Aggressive, an empty chain means nothing arrived. Rules missing for one radio's VAPs mean netifd has not finished setting it up: `ubus call network.wireless status` shows it `pending` or not `up`. An empty chain with the control on and every radio up means the keys were not pushed — Force Provision, and check `uci show wireless \| grep -E "openuf_mcast_suppress\|openuf_bcfilt"`. A table with the sets and no `meta pkttype` rule is the missing `kmod-nft-bridge`, which openUF logs by name |
| Aggressive suppression still breaks DHCP or ARP | Check the controller actually sent the carve-out: the push must carry `wireless.<n>.bcfilt.bypass_types`, and the live rules must show four `accept` lines **above** the drop for that VAP. An older controller sends `bcfilt.status` alone, in which case the drop applies to DHCP and ARP too — Ubiquiti's documented behaviour for that control — and the DHCP server's MAC has to go on the excepted-devices list |
| Conservative suppression drops traffic that was fine before | The ceiling is 100 packets/second with a 50-packet burst, and it is openUF's number, not the controller's — the wire sends none. Measured idle rates are 1.4–3.6 frames/s, so a site hitting it has real group-addressed volume. Raise `LIMIT_RATE`/`LIMIT_BURST` at the top of `openuf/bcfilter.lua`, or set the WLAN to Off |
| openUF does not start; `logread` says "not starting: /usr/sbin/hostapd has no 802.11v" | Deliberate: with a `wpad-basic-*` build every controller-pushed WLAN would take its radio down, so the init script refuses and the device's own WiFi keeps working. Swap in a full build as in the row above, then `/etc/init.d/openuf start` |
| An Enhanced Open WLAN is missing from the AP, or a transition one is plain open | The radio does not claim `radio_caps2` bit `0x8`. Check `hostapd -vowe; echo $?` (must print 0; `wpad-basic-*` or `-mini` builds may lack OWE) and that `/usr/share/ucode/wifi/hostapd.uc` exists (OpenWrt 25.12+). Force Provision after fixing it |
| A WLAN change from the controller never reached the AP | `logread \| grep -E "wifi apply failed\|full provision failed"`. One `wifi apply failed` line followed by nothing is a transient failure the retry recovered from. `full provision failed too` means both tries failed and the WLANs still run the previous config: the message names the cause. Fix it, then Force Provision, since the controller will not resend that push by itself |
| A WEP WLAN is missing, with `skipping WLAN … it is WEP` in `logread` | Deliberate: OpenWrt's hostapd is built without WEP (`unsupported WEP parameter`), and bringing the SSID up open instead would hand out the network unencrypted. Use WPA2 or Enhanced Open |
| A WLAN with Private Pre-Shared Keys is missing, or a key does not work | Missing: openUF does not claim `wifi_caps` bit `0x100000` (the controller logs "PPSK is not supported … will be skipped"). `grep -c vlanid= /usr/share/ucode/wifi/ap.uc` and `grep -c "from wpa_psk_file" /usr/sbin/hostapd` must both be non-zero. A VLAN key does not work: `uci show wireless | grep psk` should list it, `cat /var/run/hostapd-<ifname>.psk` should have its `vlanid=` line, and `logread | grep "from wpa_psk_file"` shows the VLAN hostapd assigned. openUF logs a key it left out because the VLAN had no network |
| A WPA-Enterprise WLAN is on the air but no client can authenticate | Read hostapd's own truth: `grep -E "wpa_key_mgmt\|auth_server_addr\|auth_server_port\|acct_server_addr\|radius_acct_interim_interval\|dynamic_vlan\|nas_identifier\|wpa_passphrase" /var/run/hostapd-phy*.conf`. Expect `wpa_key_mgmt=WPA-EAP` (plus `FT-EAP` with 802.11r), the server lines, and **no** `wpa_passphrase`. `logread \| grep -i radius` shows what hostapd made of each exchange. If the server lines are there but nothing is answered, the AP cannot reach the server, or its shared secret differs — the server's own log is the place to look, and openUF never logs a secret |
| A WPA-Enterprise WLAN exists but `hostapd-phy*.conf` has no `auth_server_addr` | On OpenWrt 24.10 and earlier, an openUF older than this wrote option names that release ignores: update and Force Provision. Otherwise a `wpad-basic-*` build: it has no RADIUS client. openUF logs `WLAN "<ssid>" is WPA-Enterprise, but this hostapd has no RADIUS client` and provisions anyway, since the controller applies no capability gate here. `grep -c auth_server_addr /usr/sbin/hostapd` must be non-zero; swap in a full `wpad-*` as in the `bss_transition` row above |
| A WPA-Enterprise WLAN is skipped with `no usable RADIUS authentication server` | Every server the profile names was dropped. The log line gives the reason per index: a RadSec/TLS server (not supported), no usable IPv4 address, or a missing/oversized shared secret. A second server dropped for `has its own port/secret` is the schema limit described in § 6 |
| A Passpoint WLAN cannot be saved: `api.err.DevicePasspointNotSupported` | The controller needs **both** Hotspot 2.0 (`fw_caps` `0x800000`) and RadSec (`fw2_caps` `0x80000`) claimed. openUF claims them only when `/usr/share/ucode/wifi/ap.uc` knows `iw_enabled` and the hostapd binary carries `hs20_conn_capab` (`grep -c hs20_conn_capab /usr/sbin/hostapd`) — a `wpad-basic-*` build has neither, so swap in a full `wpad-*`. The capability fields openUF reports are in the inform payload (`tools/heartbeat-probe.lua`) |
| A Passpoint WLAN is on the air but clients see no ANQP data | Read hostapd's own truth: `grep -E "^(interworking|hs20|nai_realm|venue_name|venue_url|roaming_consortium|domain_name|anqp_3gpp_cell_net|hs20_oper_friendly_name|hs20_conn_capab|hs20_wan_metrics)=" /var/run/hostapd-phy*.conf`. New wifi-iface options need a **Force Provision** from the controller; a restart alone does not apply them. Plain `iw` will not show you the elements — ANQP answers are sent on request, not beaconed |
| The Passpoint WLAN's BSS does not come up at all after a profile change | A malformed value in a hostapd config is a **parse error, and hostapd then refuses the whole BSS**, not just the line. `logread | grep -i "Line \|Invalid"` right after a provision names the offending line. If it is one openUF wrote, report it: every mapped line is validated against a real hostapd, so a rejected one is a bug, not a setting |
| A WLAN with MAC Authentication on never appears | It is skipped on purpose when openUF cannot set the ACL up. `logread | grep "requires RADIUS MAC authentication"` gives the reason: no usable RADIUS server in the profile, or a `wpad-basic-*` with no RADIUS client (`grep -c auth_server_addr /usr/sbin/hostapd`). Provisioning it without the ACL would leave the WLAN open to everyone |
| Every client is rejected on a MAC-authenticated WLAN | The RADIUS server is being asked in a format it does not know. OpenWrt's hostapd always sends the MAC lower-case colon-separated as both User-Name and User-Password; the controller's `radius.macacl.format` (and `emptypassword`) only reach UniFi's own patched hostapd and are ignored here. Match the server's user list to `00:00:5e:00:53:01` (lower case, colon-separated), or set the profile's MAC format to colon-separated lower case |
| CoA/Disconnect from the RADIUS server does nothing | `logread \| grep das:` must show `listening on UDP 3799 for N WLAN(s)`; without it the WLAN's profile has no accounting server or "RADIUS DAS" is off (the controller sends the keys only then), or lua-openssl is missing (`no MD5`). A `das:` drop line names the reason: no NAS-Identifier in the request, no WLAN with that NAS-Identifier taking the sender with that secret, or not a Disconnect/CoA-Request. The sender must be one of the profile's accounting servers. `grep radius_das /var/run/hostapd-phy*.conf` should read `radius_das_client=127.0.0.1 ...` |
| EAP clients authenticate but are then refused | The RADIUS profile has "RADIUS assigned VLAN: required" (`dynamic_vlan=2` in `hostapd-phy*.conf`) and the server returned a VLAN this AP has no network for — `cat /var/run/hostapd-<ifname>.vlan` lists the only ones it can honour. Set the mode to optional, or put the WLAN on a network that already carries those VLANs |
| A client's Virtual Network Override does nothing | Every AP and switch in the site must claim `fw_caps 0x80000000`, beside a ubios gateway — one device without it disables the feature site-wide, so a non-openUF AP on an old firmware is enough. Check the controller's own view: `curl -sk -b … /api/s/default/stat/device` and test each `fw_caps` for the sign bit. If the gate passes, the keys arrive as `aaa.<n>.accept_mac.*`; `grep accept_mac` the `debug_dump_file` capture to see whether the controller sent them at all |
| The override arrives but the client stays on the SSID's network | Read the accept list hostapd actually loaded: `cat /etc/openuf/macvlan-openuf_*` (openUF's own file) and `cat /var/run/hostapd-<ifname>.maclist` (the one OpenWrt writes when the WLAN also has a MAC Address Filter). An address openUF refused is logged with the reason — a VLAN it could not build (no `lan_cpueth`), an allow list that does not permit it, a deny list that names it, or RADIUS MAC authentication on the WLAN, which refuses the whole feature |
| A WLAN with an override vanished from the air | `logread \| grep -i "maclist\|accept_mac"`. hostapd fails the whole BSS over an accept file it cannot read or a line it cannot parse, so this means the file went missing after it was written, or something else rewrote it. openUF writes the file before it emits the option and validates every address, so its own output cannot cause this |
| A 5 GHz radio is on the wrong channel after a radar hit and stays there | `sed -n '/openuf-cron-begin/,/openuf-cron-end/p' /etc/crontabs/root` must carry `0 2 * * * /usr/bin/syswrapper.sh dfs-reset`; if it does not, the controller is not pushing the job — it only does so for a radio pinned to a DFS channel the site's country allows (`uci get wireless.<radio>.channel` must be a number, not `auto`). Run `/usr/bin/syswrapper.sh dfs-reset` to ask for it now; `logread \| grep dfs-reset` gives the reason it was left alone. The commonest one is the non-occupancy list: `iw phy phy<N> channels` shows the channel as `DFS state: unavailable` with the time left, and openUF waits for that rather than announce a switch the kernel will refuse |
| Auto-channel still picks a DFS or blacklisted channel | Both keys only arrive for a radio whose channel is `auto`, and the blacklist half only then. `uci show wireless | grep -E "acs_exclude_dfs|chanlist"` shows what landed: the 5 GHz radio should carry `acs_exclude_dfs` matching Settings → Radios, and a radio on Auto in a site with a channel blacklist should carry a `chanlist` plus `openuf_chanlist=1`. Missing entirely: the controller is not sending them — `tools/heartbeat-probe.lua` must show `wifi_caps2` with bit `0x10` set (`0x2070` with roam reports on), and new wifi-device options need a **Force Provision**. Present in UCI but ACS ignores them: `grep -E "acs_exclude_dfs|chanlist" /var/run/hostapd-phy*.conf` — options reach hostapd only on a WiFi reload. `logread | grep -E "channel blacklist|auto-channel unrestricted"` names the three cases where openUF deliberately writes nothing (§ Auto-channel limits) |
| Band Steering has no effect | `usteer` not installed or not running — `/etc/init.d/usteer status` |
| Airtime Fairness switch does nothing | `ls /sys/kernel/debug/ieee80211/phy*/airtime_flags` must list a file per radio. Without it openUF does not claim `wifi_caps` bit `0x20` and the controller sends no `atf.*` at all (debugfs not mounted, or a kernel without `CONFIG_MAC80211_DEBUGFS`). `cat` it after a push: two flag names for on, none for off. A driver that does not schedule through mac80211 TXQs ignores the flags |
| No "Possible interference" warning, ever | Only ath9k radios report the counters it needs. `cat /sys/kernel/debug/ieee80211/phy*/ath9k/interrupt` shows `GTT` (tx timeouts) and `CST` (carrier-sense timeouts); the controller warns when either rises faster than 10 per second, at most every 5 minutes per radio. A healthy radio stays far below that. ath10k and mt76 keep no such counters, so their radios never warn. Debugfs must be mounted, as it is on OpenWrt by default |
| Log says `device Band Steering mode "equal" is not supported` | The AP's own Band Steering is set to Balance. usteer can only balance by rejecting associations, so openUF does not map it. Use Prefer 5G or the per-WLAN toggle |
| Clients are steered 2.4 → 5 GHz with Band Steering off | `ubus call usteer get_config` must show `band_steering_interval: 0`. Any other value means usteer's default applies, and it steers. openUF writes the 0 on the next WiFi config push. Force Provision if it is missing |
| Roaming Assistant never moves a weak client | Expected when no other AP hears it clearly better. Check `ubus call usteer get_client_info '{"address":"<mac>"}'`: another AP (`<ip>#hostapd.*`) on the same SSID and band needs a signal at or above the threshold and at least `roam_assist_diff_db` stronger. No remote entries at all means the usteer instances are not peering — both APs need usteer running on the same L2 network. `logread \| grep roamassist` shows every action |
| A WiFi Blackout Schedule has no effect: the SSID stays up in its window | `uci show wireless \| grep openuf_schedule` must list the WLAN's on-times; if it doesn't, the push has not arrived. `ls /var/run/openuf.clock-ok`: without it the clock is not trusted yet and nothing is taken down (the controller's time and the AP's must agree within 60 s; check `date` and NTP). `logread \| grep wlansched` names every BSS taken down or brought back |
| A WLAN stays off the air after its blackout ended | `iw dev <bss> info` must show the SSID and a channel. If it shows neither, the beacon did not restart: `hostapd_cli -i <bss> raw STOP_AP; hostapd_cli -i <bss> update_beacon` does it by hand (openUF retries on every heartbeat). `hostapd_cli` comes from `hostapd-utils` |
| After a blackout or guest selfrun, clients on a private-key or MAC-override VLAN get no traffic, or no broadcast (ARP, mDNS) | `cat /sys/class/net/<bss>-<vid>/flags` must be odd (up). `hostapd` must not be stopped: `grep State /proc/$(pidof hostapd)/status` shows `S`, never `T` for more than 2 s. The VLAN's group key is in `/sys/kernel/debug/ieee80211/phy*/keys/*/ifindex` under the VLAN's name |
| hostapd logs "Failed to set beacon parameters" every few seconds | Expected while a WLAN is in its blackout window and usteer runs: usteer refreshes every BSS's neighbor list, and hostapd tries to rebuild the beacon of the BSS that is down. It stops when the window ends |
| A WiFi Speed Limit has no effect | `uci show wireless \| grep ratelimit` must show the WLAN's kbps; if not, the push has not arrived. `tc class show dev <bss>` must list a class `1:1` at the WLAN's rate and one class per connected client; `tc filter show dev <bss>` shows each client's MAC (as `match` keys at -16/-12). `logread \| grep "Speed Limit"` names any command `tc` rejected; it is retried after 5 minutes |
| Upload is capped but traffic is dropped rather than queued | `kmod-ifb` is missing (`logread \| grep kmod-ifb`): upload falls back to `police`. `apk add kmod-ifb`, then `/etc/init.d/openuf restart` |
| A client's own speed limit does not apply | The controller sends it only when the client (re)connects or its profile changes. `grep sta_rates /etc/openuf/state.json` shows what arrived. Reconnecting the client makes the controller send it again |
| Load Average or Memory Usage looks off | Load Average is `cat /proc/loadavg` as is. Memory Usage is `(MemTotal − MemFree) / MemTotal` from `/proc/meminfo`, so page cache counts as used, as on a UniFi AP. Neither shows on a device panel until the first inform after an upgrade |
| A command or config change takes a whole heartbeat to reach the AP | This is the STUN wake-up (README). `grep stun_url /etc/openuf/state.json` must show the controller's `stun://…:3478/`. After an upgrade it appears only with the next config push, so Force Provision once. `netstat -uanp \| grep lua` must list a UDP socket owned by the inform process, and the controller's device record must carry the same port as `connect_request_port`. The AP must be able to reach the controller on UDP 3478 and receive the reply. A log line `inform: stun: …` names a resolve or send failure; `cannot resolve <host>, using <ip>` means DNS failed and the request went to the address the name last resolved to. STUN stops after 3 unanswered informs and resumes when the controller answers. `ignoring packets from …` names a host whose packets openUF dropped: a reply that does not echo its transaction id, or a connection request from an address that is neither the STUN server nor one that answered it |
| A client's Power Save always reads off | openUF reports power save only on a radio where mac80211 tracks it: `cat /sys/kernel/debug/ieee80211/phy*/hwflags`. A radio listing `AP_LINK_PS` (ath10k, mt76) leaves it to the driver, which does not report it, so the controller reads off. Elsewhere `cat /sys/kernel/debug/ieee80211/<phy>/netdev:<bss>/stations/<mac>/flags` shows `PS_STA` while the client dozes. The controller's Fast Roaming (802.11r) flag per client comes from `hostapd_cli -i <bss> sta <mac>`: `AKMSuiteSelector` 00-0f-ac-3, -4, -9, -13, -19 or -25. openUF asks once per association, not every heartbeat: again when the client reconnects or moves to another SSID on the AP |
| A client you unblocked still cannot connect, or a blocked one still can | A block lives in two places: `nft list set bridge openuf blocked_macs` and hostapd's deny list on each SSID, `hostapd_cli -i <bss> deny_acl SHOW` (the BSS names are in `ls /var/run/hostapd/`). openUF re-checks hostapd's list on every heartbeat while anything is blocked and removes its own entries on unblock, but leaves MACs that the SSID's MAC filter (deny mode) lists. A client the SSID's MAC filter allows (allow mode) can still connect while blocked; nft then drops all its traffic, including to the AP itself where `kmod-nft-bridge` is installed (logread: `blocked clients can still reach the AP itself`) |
| Clients on one radio get disconnected when many are connected | Load balance is on for the radio: `uci get wireless.<radio>.loadbalance_maxsta` shows the cap. Above it, the clients with the longest `inactive time` (`iw dev <ifname> station dump`) are deauthenticated every heartbeat. Raise the cap or turn it off on the device (`loadbalance_enabled: false`) |
| A weak client cannot connect, or keeps getting disconnected | Check the radio's Minimum RSSI (Devices → AP → Radios). With it on, hostapd refuses association below the threshold + 3 dB (`grep rssi_ /var/run/hostapd-phy*.conf` shows the live value), and a client whose `signal avg` (`iw dev <ifname> station dump`) stays below the threshold for 30 s is deauthenticated. Lower the threshold, or move the client closer |
| A client shows poor WiFi Experience | The score is the UniFi firmware's formula: the lowest of three terms, all read from `iw dev <ifname> station dump`. The client's `satisfaction_reason` names the term that set it (1 signal, 2 phy rate, 16 retries). **Signal**: `signal avg` minus the radio's noise (`iw dev <ifname> survey dump`, the `[in use]` entry, taken as at least −96 dBm). Under 15 dB scores below 90, and under 7 dB below 50. **PHY rate**: the mean of `tx bitrate` and `rx bitrate`, in steps: ≤ 54 Mbit/s 80, ≤ 100 Mbit/s 85, ≤ 200 Mbit/s 90, ≤ 400 Mbit/s 95. A single-stream 2.4 GHz client therefore tops out at 85. `rx bitrate` is the last frame's rate, so a mostly idle client reads lower. **Retries**: Δ`tx retries` per Δ`tx packets` over the last full minute. Up to 25 % costs nothing and 100 % scores 0. Each frame dropped in that minute (Δ`tx failed`) then costs a point. On mt76, `tx failed` also counts the retries, so the drops are Δ(`tx failed` − `tx retries`). A new client has no full minute yet, so this term reads 100 for its first minute |
| A client's "TX Retries" reads 0.0 % | The controller computes it itself from the change in the client's `tx_retries` and `wifi_tx_attempts` (= `tx packets` in `iw dev <ifname> station dump`) between two informs. It stays 0.0 % while the client sends nothing or the driver counts no retries. openUF before 2026-10-13 did not send `tx_retries` per client, so every client read 0.0 % |
| Air Stats on an mt76 AP show billions of tx packets, or retries/drops near 50 % | A station's `tx retries`/`tx failed` read 4294967295 once (mt76 in OpenWrt 25.12 subtracts 1 from 0), and the controller added 2^32 to its cumulative per-band totals. openUF now reads such a value as 0. The totals already stored stay until the AP is forgotten and re-adopted |
| Clients on the same radio can't reach each other (a Cast/Google Home stereo pair or speaker group falls apart, AirPlay or printers vanish) while other clients are fine | The WLAN has Proxy ARP or Multicast Enhancement on, so OpenWrt forces `ap_isolate=1`, and the radio's bridge port lost its hairpin flag in a reconfigure (§ Hairpin). `cat /sys/class/net/<ifname>/brport/hairpin_mode` must be `1` on every BSS whose `/var/run/hostapd-phy*.conf` block has `ap_isolate=1`. openUF restores it within a minute and logs `re-asserted hairpin_mode` (a WLAN with Client Isolation on is meant to read `0`). On an older openUF, run `echo 1 >` on that file and on `proxyarp_wifi` |
| Idle clients score low on WiFi Experience, and every client receives the same ~16 KB/s even when nothing is using it | usteerd's broadcast sync, copied to each client by Multicast Enhancement (§ usteer's AP-to-AP sync). Compare a client's `tx bytes` in `iw dev <ifname> station dump` over 30 s across clients. `nft list table bridge openuf_usteer` must show three drop rules while usteerd runs. On an older openUF, the traffic reaches every client |
| A wired client behind the AP shows terabytes of usage in its 24 h / hourly / daily history, while its live totals look right | A controller collision, not an openUF counter. The controller writes a wired host that an AP reports in `port_table[].mac_table` into the per-client history with no byte counters. A UniFi gateway writes the same client with its own lifetime counter, so the controller adds that whole counter again on every AP inform. The history is wrong, the live totals and the port attribution are right. Expected: a real U6-IW goes through the same code. The only openUF-side fix would be to stop reporting wired hosts, so it is left as is (PROTOCOL-VALIDATION "A wired client's usage history grows") |
| `logread` is mostly `BEACON-RESP-RX` hex lines | hostapd logging each 802.11k beacon report openUF asked a client for. Raise `rrm_request_interval` (3600 s by default; older `conf.lua` files set 600), or set `rrm_enrichment = false` |
| A 5 GHz radio left its DFS channel and the controller logged nothing | The radar event comes off hostapd's control socket, so it needs a monitor attached: `pgrep -f '[h]ostapd_cli .*-a /tmp/openuf-bresp.sh'` must list one per BSS, and `hostapd-utils` must be installed. `grep DFS- /tmp/openuf-rrm.jsonl` right after a hostapd start on a DFS channel should show the CAC pair; if that is empty the monitors are not running. openUF logs `inform: DFS radar detected on channel …` for every event it reports |
| A radio's Ch. Util reads 0 % | Usually true: it is the busy share of the operating channel since the previous inform (~10 s), rounded to whole percent like UniFi firmware, so a quiet 5 GHz cell at 0.4 % shows 0. Check with two `iw dev <ifname> survey dump` readings 10 s apart (`[in use]` entry: Δ`channel busy time` / Δ`channel active time`). Before 2026-10-13 openUF sent the average since the radio came up, which hid every spike |
| The controller says "Some access points do not support DNS Assistance" | The AP does not claim `fw3_caps` `0x8`: `dns_assistance = true` is missing from `conf.lua`, `/usr/sbin/dnsmasq` is not installed, or openUF was not restarted afterwards |
| DNS Assistance is on but clients are not redirected (no `bridge openuf_dnsassist` table) | `logread | grep dnsassist` names the cause: the WLAN is on a VLAN bridge, the AP has no IPv4 nameserver, `dnsmasq` did not start (is another one holding port 5354, is the binary there), or `nft` rejected a statement (`kmod-nft-bridge`) |
| Some clients on a DNS Assistance WLAN bypass it | Only queries for the AP's first nameserver are steered. A client with another DNS server (DHCP option, hardcoded, DoH/DoT, IPv6) is not touched; see [§ DNS Assistance](#dns-assistance-opt-in) |
| Locate/LED does nothing | `dev.conf.led` is `nil` in your modelmap — set it to a path from `ls /sys/class/leds` |
| JSON decode error in controller logs | AES key mismatch — try `syswrapper.sh reset-inform` |
| `inform: parse error: refusing a CBC response to a GCM inform` (or the reverse) | The answer did not come in the mode the inform went out in, which the UniFi firmware refuses too. A real controller answers in the inform's own mode, so look for something else answering on the inform port. If it follows a changed GCM backend, `use_gcm` in `state.json` and `lua -e 'print(dofile("/opt/openuf/crypto.lua").gcm_available())'` (cwd `/opt/openuf`) tell you which mode goes out |
| `inform: parse error: payload is N bytes, the header says M`, or `packet version` | The response is cut short or padded, or not an inform packet. As above, check what answers on the inform port |
| `inform: setparam: refusing inform_url "…", not an http(s) URL` | The controller (or something holding the key) pushed an inform URL that cannot be informed to; the working one is kept. Check the controller's Inform Host override |
| `inform: parse error: ... inflate: truncated stream` | A compressed controller response arrived incomplete. One heartbeat is lost and the next retries, so an occasional line is harmless; a steady stream of them points at the link to the controller (an MTU or proxy problem), not at the device |
| `inform: POST failed: response over 1048576 bytes -- dropped`, or `parse error: ... over 1048576 bytes -- refused` | Something on the inform path answered with more than 1 MiB, or with a payload that decompresses past it. A real controller push is a few KB, so look for a proxy or another service answering on the inform port |
| Adopted device goes Offline and the log fills with `HTTP 400` | The identity MAC changed underneath the adoption — usually `dev.conf.net.lan_cpueth` now naming a different interface. openUF says so once per streak, naming the MAC it informs as. Forget the device in the controller and re-adopt, or point `lan_cpueth` back at the interface it was adopted under |
| Device adopts, reports ports and statistics, but no pushed WLAN is ever created | `libuci-lua` missing — every radio and WLAN read fails silently and `radio_table` goes out empty, so the controller has no radio to push onto. openUF says so at startup; `apk add libuci-lua` (or `opkg install`) and restart |
| SSID not appearing after adoption | Check `uci show wireless`, check `loglevel` in `/var/log/openuf.log` |
| `lldp_table` empty | `lldpd` not running — run `/etc/init.d/lldpd start` |
| A device on a port assigned to a VLAN gets DHCP and its broadcasts arrive, but nothing can reach it (DSA boards) | The switch drops its unicast in hardware: `ethtool -S <socket>` shows `RxFiltering` rising with `RxUnicast`. Check that `cat /sys/class/net/br-openuf<vid>/bridge/vlan_filtering` reads `1` and `uci get network.openuf_brdev<vid>.vlan_filtering` exists; a Force Provision writes it |
| Wired clients reach LAN peers but not the gateway or internet, while WiFi clients on the same AP are fine (DSA boards) | The VLAN-SSID bridge shares the physical uplink with `br-lan`, so the switch's single hardware FDB learns the router's MAC against the tagged port. openUF sets `learning '0'` on that port to prevent it — check `bridge fdb show` for the router's MAC carrying `offload` on `<uplink>.<vid>` instead of the bare uplink, and confirm `network.openuf_brport<vid>` exists |
| Controller's SSH login as `ubnt` fails; `logread` shows dropbear's "User 'ubnt' has invalid shell, rejected" or "has blank password, rejected" | An account made by an older installer. Re-run `sh install.sh install` (no flag needed) to list the shell and set the password. |
| Bootstrap account (`ubnt`) doesn't lock after adoption, or doesn't re-enable after a factory reset | `inform.lua` must be running for this — it's what detects the state change and runs `passwd -l`/`-u` (see § SSH prerequisite). Check `/var/log/openuf.log`. |

Log file: `/var/log/openuf.log`

For development testing without hardware, see `tools/test_controller.py`.

### Measuring what a heartbeat costs on the device

`tools/heartbeat-probe.lua` builds one real inform payload and reports every
process it spawns and every file it opens, broken down by command and path. It
builds its own payload in a throwaway process, so it is safe to run on a live,
adopted AP alongside `openuf`.

```sh
ssh root@<ap> 'cat > /tmp/heartbeat-probe.lua' < tools/heartbeat-probe.lua
ssh root@<ap> 'cd /opt/openuf && lua /tmp/heartbeat-probe.lua'
```

Read the **steady** figure, not the cold one: the first payload of a process
warms everything TTL-cached across heartbeats (the phy dump, the uplink lookup,
the LLDP neighbour list), so it overstates what openUF pays every ten seconds.
Add `payload` as an argument to also print the payload on stdout, which is how
you show a change is behaviour-neutral — build one before and after, and diff
them with the live counters (`time`, `uptime`, byte/packet counts, `signal`,
`tx_mcs`, `satisfaction_now`, `idletime`) scrubbed.

The probe measures the *build* half only. To confirm the daemon is still
informing, count outbound TCP connections — an AP originates almost nothing
else, so this rises once per heartbeat:

```sh
grep -A1 '^Tcp:' /proc/net/snmp | sed -n 2p | cut -d' ' -f6
```

Polling `netstat` for a connection to the controller does **not** work: a POST
is sub-second, and once-a-second sampling misses it on a perfectly healthy AP.
openUF logs nothing on success, so silence in `logread` is not evidence either.
