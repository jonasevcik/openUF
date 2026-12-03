#!/bin/sh
# openUF install/uninstall script
#
# Installs the Lua emulator onto a writable OpenWrt device.
# Run from the project root after transferring files to the device.
#
# Usage:
#   ./install.sh install    — copy files, enable service
#   ./install.sh uninstall  — remove files, disable service

INSTALL_DIR=/opt/openuf
STATE_DIR=/etc/openuf
BIN_LINK=/usr/bin/syswrapper.sh
INIT_SCRIPT=${OPENUF_INIT_SCRIPT:-/etc/init.d/openuf}

# ── Package manager ─────────────────────────────────────────────────────────
# OpenWrt 25.12 replaced opkg with apk. Both are supported: every package
# openUF needs is named identically in either feed, only the CLI differs.
# Hardcoding `apk` made every dependency check fail on a 24.10 device -- not
# loudly, but by reporting the whole list as missing and then failing to
# install it, which reads as "openUF needs nothing" right up until the daemon
# dies on a missing lua-cjson.
#
# Neither present (a stripped image, or `sh install.sh` on something that is
# not OpenWrt at all) degrades to "nothing is installed and nothing can be":
# openUF's own files still land and the warnings say exactly what to add by
# hand. pkg_add deliberately does NOT redirect output -- callers decide, and
# the REQUIRED install below wants the package manager's own error text on
# screen.
if command -v apk >/dev/null 2>&1; then
	PKG_CMD="apk add"
	pkg_installed() { apk info -e "$1" >/dev/null 2>&1; }
	pkg_add()       { apk add "$@"; }
	# pkg_replace <old> <new>: one transaction. The `!old` world constraint
	# makes apk drop the conflicting package as part of installing the new
	# one, and a failed resolve or fetch (offline, stale index) changes
	# nothing -- the old build stays and the radios keep working.
	pkg_replace()   { apk add "$2" "!$1"; }
elif command -v opkg >/dev/null 2>&1; then
	PKG_CMD="opkg install"
	pkg_installed() { opkg list-installed "$1" 2>/dev/null | grep -q "^$1 "; }
	pkg_add()       { opkg install "$@"; }
	# opkg has no atomic replace and refuses the new build while the old one
	# is installed (they conflict). Download it first, as proof the index
	# and the network work, before removing anything: `opkg download` exits
	# 0 even for a package that does not exist, so the file is the check.
	# A failed install after the removal puts the old build back.
	pkg_replace()   {
		_dl=/tmp/openuf-wpad.$$
		rm -rf "$_dl"; mkdir -p "$_dl"
		(cd "$_dl" && opkg download "$2" >/dev/null 2>&1)
		if ! ls "$_dl"/"$2"_*.ipk >/dev/null 2>&1; then
			rm -rf "$_dl"
			echo "could not download $2" >&2
			return 1
		fi
		rm -rf "$_dl"
		opkg remove "$1" >/dev/null 2>&1
		opkg install "$2" && return 0
		opkg install "$1" >/dev/null 2>&1 \
			|| echo "ERROR: $1 was removed and could not be put back: the radios have NO hostapd. Install one now: opkg install $1" >&2
		return 1
	}
else
	PKG_CMD="<no package manager found>"
	pkg_installed() { return 1; }
	pkg_add()       { return 1; }
	pkg_replace()   { return 1; }
fi

# ── Full wpad (hostapd) build ───────────────────────────────────────────────
# Not optional. The controller sends aaa.<n>.bss_transition with every WLAN,
# so ucihelper.lua always writes bss_transition ("1" or "0"), and the
# wifi-scripts emit it whenever it is set. wpad-basic-* is built without
# CONFIG_WNM: hostapd stops at "unknown configuration item 'bss_transition'"
# and the radio comes up with no WiFi at all (checked on OpenWrt 24.10.8 and
# 25.12.0, 2026-10-01).
#
# Full or basic is read off the binary, not the package name: a hand-built
# hostapd or a variant missing from the list below still counts. The marker
# is wnm_sleep_mode, a WNM configuration item. NOT bss_transition: a basic
# binary carries bss_transition_query_rx and friends (ubus/event names), so a
# grep for it matches basic builds too.
HOSTAPD_BIN=${OPENUF_HOSTAPD:-/usr/sbin/hostapd}
WPAD_INIT=${OPENUF_WPAD_INIT:-/etc/init.d/wpad}

hostapd_full() { grep -q wnm_sleep_mode "$HOSTAPD_BIN" 2>/dev/null; }

WPAD_VARIANTS="wpad-basic-mbedtls wpad-basic-wolfssl wpad-basic-openssl wpad-basic wpad-mini
hostapd-basic-mbedtls hostapd-basic-wolfssl hostapd-basic-openssl hostapd-basic hostapd-mini
wpad-mbedtls wpad-wolfssl wpad-openssl wpad wpad-mesh-mbedtls wpad-mesh-wolfssl wpad-mesh-openssl
hostapd-mbedtls hostapd-wolfssl hostapd-openssl hostapd"

# The installed hostapd/wpad package, or nothing (status 1).
wpad_installed() {
	for _p in $WPAD_VARIANTS; do
		if pkg_installed "$_p"; then printf '%s' "$_p"; return 0; fi
	done
	return 1
}

# The full build to put in place of $1: the same crypto library, so no second
# TLS library lands on the flash, and hostapd-* for a hostapd-* device (no
# supplicant). A name without a library (wpad-basic, wpad-mini: hostapd's
# internal crypto) gets openssl, which lua-openssl already puts on every
# openUF device.
full_wpad_for() {
	case "$1" in
		*-mbedtls) _lib=mbedtls ;;
		*-wolfssl) _lib=wolfssl ;;
		*)         _lib=openssl ;;
	esac
	case "$1" in
		hostapd*) printf 'hostapd-%s' "$_lib" ;;
		*)        printf 'wpad-%s' "$_lib" ;;
	esac
}

ensure_full_wpad() {
	hostapd_full && return 0
	_cur=$(wpad_installed) || _cur=""
	_want=$(full_wpad_for "$_cur")
	if [ -n "$_cur" ]; then
		echo "Replacing $_cur with $_want: a basic hostapd rejects the bss_transition option every controller WLAN carries ..."
		pkg_replace "$_cur" "$_want" || {
			echo "WARNING: could not replace $_cur with $_want. openUF will not start until a full build is installed: $PKG_CMD $_want"
			return 1
		}
	else
		echo "Installing $_want (no hostapd/wpad package found) ..."
		pkg_add "$_want" || {
			echo "WARNING: could not install $_want. openUF will not start until a full build is installed."
			return 1
		}
	fi
	# The package scripts swap the daemon, but netifd configured the radios
	# against the old one; `wifi up` alone does not re-exec hostapd.
	#
	# enable first. Upstream 24.10.8 and 25.12.0 ship the wpad init script in
	# hostapd-common, which a swap leaves installed and enabled, but a fork
	# saw one in a single apk transaction (removed build's prerm disabling
	# it after the new build's postinst enabled it) leave hostapd down at the
	# next boot. Idempotent, and a disabled wpad means no WiFi at all.
	if [ -x "$WPAD_INIT" ]; then
		"$WPAD_INIT" enable >/dev/null 2>&1
		"$WPAD_INIT" restart >/dev/null 2>&1
	fi
	command -v wifi >/dev/null 2>&1 && wifi up >/dev/null 2>&1
	hostapd_full && return 0
	echo "WARNING: $_want is installed but $HOSTAPD_BIN still has no 802.11v support."
	return 1
}

# ── Login shells ────────────────────────────────────────────────────────────
# dropbear accepts a login only when the account's shell is listed in
# /etc/shells ("User 'ubnt' has invalid shell, rejected", before the password
# is even asked), so the bootstrap account's adopt-shell.sh must be listed.
# OpenSSH, which the Docker lab runs, has no such check.
SHELLS_FILE=${OPENUF_SHELLS:-/etc/shells}

shells_add() {
	grep -qxF "$1" "$SHELLS_FILE" 2>/dev/null && return 0
	if [ ! -f "$SHELLS_FILE" ]; then
		# musl reads a missing file as "/bin/sh and /bin/csh"; root's shell
		# on OpenWrt is /bin/ash. Creating the file with only our line would
		# take those away.
		printf '/bin/sh\n/bin/ash\n' > "$SHELLS_FILE" || return 1
	elif [ -s "$SHELLS_FILE" ] && [ -n "$(tail -c 1 "$SHELLS_FILE")" ]; then
		echo >> "$SHELLS_FILE" || return 1
	fi
	echo "$1" >> "$SHELLS_FILE"
}

# Whole-line, fixed-string removal; every other line stays.
shells_remove() {
	grep -qxF "$1" "$SHELLS_FILE" 2>/dev/null || return 0
	_t=$(mktemp 2>/dev/null)
	if [ ! -f "$_t" ]; then
		echo "Warning: mktemp failed, leaving $SHELLS_FILE alone."
		return 1
	fi
	grep -vxF -e "$1" "$SHELLS_FILE" > "$_t"
	# 1 is an empty result, legitimate here. 2 is an error: the temp file is
	# then partial, and copying it back would drop root's own shell.
	if [ "$?" -le 1 ]; then
		cat "$_t" > "$SHELLS_FILE"
		_rc=$?
	else
		echo "Warning: could not rewrite $SHELLS_FILE, leaving it alone."
		_rc=1
	fi
	rm -f "$_t"
	return "$_rc"
}

# ── Required packages and the service ───────────────────────────────────────
REQUIRED_PKGS="lua lua-cjson luasocket lua-openssl luabitop libuci-lua iw"

# The required packages that are not installed, space-separated. iw is read
# off the command, not the package: iw-full provides it, and opkg (24.10.8)
# then lists no package named iw and refuses to install one ("Package iw
# wants to install file /usr/sbin/iw ... already provided by iw-full"),
# which failed the whole dependency install. apk counts iw-full as iw.
required_missing() {
	_m=""
	for _p in $REQUIRED_PKGS; do
		if [ "$_p" = iw ]; then
			command -v iw >/dev/null 2>&1 && continue
		elif pkg_installed "$_p"; then
			continue
		fi
		_m="$_m $_p"
	done
	printf '%s' "${_m# }"
}

# Start the daemon, or restart it when it already runs. procd ignores a
# start whose instances have not changed, and openUF's command line never
# does: a re-install over a running daemon left the old code in memory until
# the next reboot. restart on a stopped service works too, but prints a ubus
# "Not found" for the delete, hence the check.
start_openuf() {
	if "$INIT_SCRIPT" running >/dev/null 2>&1; then
		"$INIT_SCRIPT" restart
	else
		"$INIT_SCRIPT" start
	fi
}

# The tests source this file for the functions above and stop here.
[ -n "${OPENUF_INSTALL_SOURCE_ONLY:-}" ] && return 0

# ── Options ─────────────────────────────────────────────────────────────────
# The action comes first, flags after it. An unknown flag is an error rather
# than ignored: a mistyped --bootstrap-adopt used to install silently, without
# the account it was asked for and with no hint that it had been dropped.
ACTION=${1:-}
[ $# -gt 0 ] && shift
BOOTSTRAP_ADOPT=0
for _opt in "$@"; do
	case "$_opt" in
		--bootstrap-adopt) BOOTSTRAP_ADOPT=1 ;;
		*) echo "ERROR: unknown option: $_opt" >&2
		   echo "Usage: $0 <install|uninstall> [--bootstrap-adopt]" >&2
		   exit 1 ;;
	esac
done

case "$ACTION" in

	# ────────────────────────────────────────────────────────────────────────
	install)
		echo "Installing openUF to $INSTALL_DIR ..."

		# Free space on the filesystem holding $INSTALL_DIR, in KB. Used to
		# decide whether an OPTIONAL package can be afforded -- see below.
		overlay_free_kb() {
			df -k "$1" 2>/dev/null | awk 'NR==2 {print $4}'
		}

		# Feature packages are only installed when there is room to spare
		# AFTERWARDS. On a small-flash board they are collectively bigger than
		# openUF itself (nftables alone drags in ~210 KB of kernel modules), and
		# filling the overlay to 100% is far worse than losing one feature: it
		# breaks state.json writes, apk's own database, and any later upgrade.
		# Threshold is deliberately generous -- jffs2 needs slack to garbage
		# collect at all.
		OPTIONAL_MIN_FREE_KB=400
		try_optional() {
			pkg=$1; feature=$2
			if pkg_installed "$pkg"; then return 0; fi
			free=$(overlay_free_kb "$INSTALL_DIR")
			if [ -n "$free" ] && [ "$free" -lt "$OPTIONAL_MIN_FREE_KB" ]; then
				echo "SKIP $pkg (${free}KB free, need ${OPTIONAL_MIN_FREE_KB}KB): $feature"
				echo "     Bake it into your firmware image instead, or free space."
				return 0
			fi
			echo "Installing $pkg ($feature) ..."
			pkg_add "$pkg" >/dev/null 2>&1 \
				|| echo "WARNING: failed to install $pkg -- $feature will not function."
		}

		# ── openUF's own files go in FIRST ───────────────────────────────
		# Deliberately before any package install. The feature packages below
		# are collectively larger than openUF, and on a small-flash board
		# installing them first fills the overlay and leaves the product
		# itself unable to be copied at all -- observed on a 512 KB overlay,
		# where nftables' kernel modules alone (~210 KB) starved out the 126 KB
		# of Lua and the install "succeeded" with no /opt/openuf on disk.
		# Product first means a space shortage costs a feature, never openUF.

		# An existing conf.lua is the DEVICE'S, and survives. It carries the
		# modelmap selection, l2_announce and bootstrap_adopt_user -- all
		# hand-set per board and none of them re-derivable. Overwriting it
		# resets the board to generic-dualband-ap, which on an adopted AP means
		# a different lan_cpueth, a different identity MAC, and a device the
		# controller stops recognising. That hazard is why re-running the
		# installer to pick up a new dependency was previously unsafe -- and
		# why a live AP ended up without `tc` at all, because nobody dared.
		# The shipped default lands beside it as conf.lua.dist for reference.
		mkdir -p "$INSTALL_DIR"
		KEEP_CONF=
		if [ -f "$INSTALL_DIR/conf.lua" ]; then
			KEEP_CONF=$(mktemp) && cp "$INSTALL_DIR/conf.lua" "$KEEP_CONF"
		fi
		cp -r openuf/* "$INSTALL_DIR/" || {
			echo "ERROR: failed to copy openUF into $INSTALL_DIR"
			echo "  Free space: $(overlay_free_kb "$INSTALL_DIR")KB. openUF needs ~130KB"
			echo "  (comment-stripped) plus room for state and logs."
			# Put the device's own conf.lua back before giving up. A partial
			# copy on a full overlay could have overwritten it already, and
			# bailing out with only the shipped default in place would reset
			# the board's modelmap -- the identity MAC with it.
			[ -n "$KEEP_CONF" ] && cp "$KEEP_CONF" "$INSTALL_DIR/conf.lua" 2>/dev/null
			[ -n "$KEEP_CONF" ] && rm -f "$KEEP_CONF"
			exit 1
		}
		rm -rf "$INSTALL_DIR/etc"
		if [ -n "$KEEP_CONF" ]; then
			mv "$INSTALL_DIR/conf.lua" "$INSTALL_DIR/conf.lua.dist"
			cp "$KEEP_CONF" "$INSTALL_DIR/conf.lua" && rm -f "$KEEP_CONF"
			echo "Kept the existing conf.lua (shipped default -> conf.lua.dist)."
		fi

		# Release tarballs arrive already comment-stripped (tools/dist.sh).
		# When installing from a git clone, strip on the way in using the same
		# tool so the device gets the same lean tree -- roughly half the bytes,
		# and flash is scarce. conf.lua and the modelmaps keep their comments:
		# they are the files meant to be hand-edited on the device.
		if [ -f tools/strip.lua ] && command -v lua >/dev/null 2>&1; then
			echo "Stripping comments from installed Lua ..."
			for f in $(find "$INSTALL_DIR" -name '*.lua' \
				! -name conf.lua ! -path "$INSTALL_DIR/modelmap/*"); do
				lua tools/strip.lua "$f" > "$f.stripped" \
					&& mv "$f.stripped" "$f"
			done
		fi

		# Create state directory
		mkdir -p "$STATE_DIR"
		# An older install left state.json (the authkey) world-readable. The
		# daemon's next save fixes the mode; this covers the time until then.
		# The group bits stay: the bootstrap account may read through them.
		[ -f "$STATE_DIR/state.json" ] && chmod o= "$STATE_DIR/state.json"

		# Keep the device's identity across a firmware upgrade.
		# sysupgrade preserves /etc/config and a short built-in list; it knows
		# nothing about $STATE_DIR or conf.lua, so a stock `sysupgrade` drops
		# state.json -- mac, authkey, cfgversion, swvlan_backup -- and the
		# board's modelmap selection along with it. The device comes back up
		# unadopted, as a generic dualband AP, and the controller no longer
		# recognises it. Verified on a live Archer C5: `sysupgrade -b` produced
		# 29 entries and neither file was among them.
		# The Lua itself is deliberately NOT preserved -- it is reinstalled
		# from this script, and carrying an old tree onto a new OpenWrt is how
		# you get a silent version mismatch.
		SYSUPGRADE_CONF=/etc/sysupgrade.conf
		for keep in "$STATE_DIR/" "$INSTALL_DIR/conf.lua"; do
			if ! grep -qxF "$keep" "$SYSUPGRADE_CONF" 2>/dev/null; then
				# A hand-edited file need not end in a newline, and
				# appending straight onto one that does not splices our
				# path onto the user's last line: their entry is
				# destroyed and ours is never registered.  `tail -c1` is
				# empty exactly when the file already ends in a newline
				# (command substitution strips it), so this terminates
				# the last line only when it needs it.
				if [ -s "$SYSUPGRADE_CONF" ] \
					&& [ -n "$(tail -c1 "$SYSUPGRADE_CONF" 2>/dev/null)" ]; then
					echo >> "$SYSUPGRADE_CONF"
				fi
				echo "$keep" >> "$SYSUPGRADE_CONF"
				echo "Registered $keep with sysupgrade (survives a firmware upgrade)."
			fi
		done

		# Symlink syswrapper.sh into PATH
		ln -sf "$INSTALL_DIR/hook/syswrapper.sh" "$BIN_LINK"
		chmod +x "$BIN_LINK"

		# Install init.d service
		cp openuf/etc/init.d/openuf "$INIT_SCRIPT"
		chmod +x "$INIT_SCRIPT"

		# ── Dependencies, now that openUF itself is safely installed ──────
		# REQUIRED: openUF cannot function without these. They may already be
		# baked into the firmware image (the only way to fit them on a small
		# board), so a present package is silently fine.
		#
		# lua-openssl provides AES-128-CBC/GCM (luacrypto was dropped from the
		# feeds) and is effectively mandatory: the controller will not finish
		# provisioning a device that has never sent a genuine GCM inform. There
		# is no Lua zlib binding in 25.12, so inform-response decompression is
		# handled in-tree by openuf/inflate.lua and needs no package.
		#
		# libuci-lua provides require("uci"), which every wireless read and
		# write goes through (ucihelper.lua, switchvlan.lua, usteer.lua). It is
		# NOT pulled in by `lua`, and its absence is the most invisible failure
		# openUF has: every ucihelper call is pcall-wrapped -- correctly, since
		# a UCI error must not take the inform loop down -- so the device
		# adopts, reports its ports and its statistics and looks perfectly
		# healthy, while radio_table goes out EMPTY and the controller has no
		# radio to push a WLAN onto. Nothing logs and nothing errors.
		MISSING=$(required_missing)
		if [ -n "$MISSING" ]; then
			echo "Installing required packages: $MISSING"
			pkg_add $MISSING || {
				echo "WARNING: failed to install: $MISSING"
				echo "  Install them by hand with: $PKG_CMD $MISSING"
				echo "  Without lua-openssl in particular, adoption cannot complete"
				echo "  (the controller requires a genuine AES-128-GCM inform)."
			}
		fi

		# OPTIONAL: each one silently disables exactly one feature when absent
		# -- provisioning still reports success while the feature does nothing
		# -- so they are installed when affordable rather than merely mentioned.
		# Only where the board declares gpio LEDs its running kernel cannot drive:
	# a Xiaomi AX3000T's case LED is a gpio pair the stock filogic image has no
	# driver for, so /sys/class/leds holds only the mt76 radio LEDs -- which on
	# that board are wired to nothing. Locate then "succeeds" against an LED
	# that does not physically exist. 9 KB, and pointless on a board whose LEDs
	# already registered, hence the check rather than an unconditional install.
	if [ -d /sys/bus/platform/devices/leds ] \
		&& ! ls /sys/class/leds 2>/dev/null | grep -qv '^mt76-'; then
		try_optional kmod-leds-gpio "status LED (Locate, Manage > LED)"
	fi
	try_optional lldpd         "LLDP topology / neighbour discovery"
		try_optional hostapd-utils "Minimum RSSI, client kick, block-deauth"
		try_optional usteer        "Band Steering"
		try_optional ip-bridge     "wired clients behind the AP, roam reports (bridge fdb)"
		try_optional nftables      "client Block/Unblock + Multicast/Broadcast Blocker"
		# ...and the Blocker half additionally needs the bridge family's `meta`
		# expression, which lives in nft_meta_bridge and is NOT pulled in by
		# nftables. Missing on a stock filogic AND ath79 image alike. Without
		# it the table, chain and allow-list set all build fine and only the
		# drop rule is rejected, so the control reports success everywhere and
		# blocks nothing. firewall.lua's block-sta uses `ether saddr` only,
		# needs no module, and is unaffected -- which is what hid this.
		try_optional kmod-nft-bridge "Multicast/Broadcast Blocker (bridge meta)"
		# shaper.lua shells out to `tc` for the WiFi Speed Limit, and nothing
		# installed it -- busybox has no tc. tc-tiny is enough (htb + fq_codel).
		try_optional tc-tiny       "WiFi Speed Limit (tc)"
		# ...and the UPLINK half is queued on an IFB device the SSID's ingress
		# is redirected to (sch_ingress + act_mirred, both in kmod-sched-core).
		# Without kmod-ifb it falls back to policing, which needs the act_police
		# action: a separate module, and not in every image (a filogic board has
		# no act_police, so `tc filter ... police` fails with "Failed to load TC
		# action module").
		try_optional kmod-ifb "WiFi Speed Limit, upload half (queued)"
		try_optional kmod-sched-act-police "WiFi Speed Limit, upload fallback (tc police)"
		# inform.lua detects an out-of-process state.json write (syswrapper's
		# SSH set-adopt, a manual reset-inform) with `stat -c %Y`. Some builds
		# ship no stat applet at all -- confirmed on a real WDR3500 -- and
		# without it those changes go unnoticed until openUF is restarted.
		# Cheaper than this package: enable busybox's own stat applet.
		if ! command -v stat >/dev/null 2>&1; then
			try_optional coreutils-stat "state-file change detection (stat)"
		fi

		# luasec, but only when it is actually needed: inform.lua TLS-wraps the
		# socket for an https:// inform URL and fails with a clear error
		# without it. The UniFi default is plain http on 8080, so installing it
		# unconditionally would spend flash on a feature almost nobody uses --
		# hence the check against the URL openUF will really use: the adopted
		# state file if there is one, otherwise conf.lua's default. (state.json
		# escapes its slashes, which does not affect the scheme match.)
		INFORM_URL=$(sed -n 's/.*"inform_url":"\([^"]*\)".*/\1/p' \
			"$STATE_DIR/state.json" 2>/dev/null | head -1)
		if [ -z "$INFORM_URL" ]; then
			INFORM_URL=$(sed -n 's/.*inform_url[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
				"$INSTALL_DIR/conf.lua" 2>/dev/null | head -1)
		fi
		case "$INFORM_URL" in
			https*) try_optional luasec "TLS for the https:// inform URL" ;;
		esac

		# A full wpad build (see ensure_full_wpad at the top). A device that
		# already has one -- wpad-mbedtls is the 25.12 default on many
		# targets -- is left alone, so no SSID bounces for nothing.
		ensure_full_wpad

		# Enable and start services
		"$INIT_SCRIPT" enable 2>/dev/null
		start_openuf

		# Enable lldpd
		if [ -f /etc/init.d/lldpd ]; then
			/etc/init.d/lldpd enable
			/etc/init.d/lldpd start
		else
			echo "WARNING: lldpd init script not found; install lldpd and run:"
			echo "  /etc/init.d/lldpd enable && /etc/init.d/lldpd start"
		fi

		# busybox passwd, not `openssl passwd`: OpenWrt ships no openssl CLI
		# by default, and the empty hash that left was refused by dropbear
		# ("has blank password, rejected").
		set_ubnt_password() { printf 'ubnt\nubnt\n' | passwd ubnt >/dev/null 2>&1; }

		# ── Optional: --bootstrap-adopt ──────────────────────────────────
		# Creates a temporary, non-root SSH account (ubnt/ubnt) matching real
		# Ubiquiti hardware's factory-default login, so first adoption can
		# complete without presetting a root password. Scoped to only ever
		# run `syswrapper.sh set-adopt` (see hook/adopt-shell.sh) and only
		# able to write $STATE_DIR -- no other privilege. Self-locks once the
		# device is adopted and re-enables on factory reset (see
		# inform.lua's M._sync_bootstrap_account). See USAGE.md.
		if [ "$BOOTSTRAP_ADOPT" = 1 ]; then
			echo "Setting up SSH bootstrap adoption account (ubnt/ubnt) ..."

			ALREADY_ADOPTED=0
			if [ -f "$STATE_DIR/state.json" ] \
				&& grep -q '"adopted":true' "$STATE_DIR/state.json"; then
				ALREADY_ADOPTED=1
			fi

			if [ "$ALREADY_ADOPTED" = "1" ]; then
				echo "  Device is already adopted -- skipping account creation."
			elif grep -q "^ubnt:" /etc/passwd 2>/dev/null; then
				echo "  ubnt account already exists -- leaving as-is."
			else
				# Dedicated group so $STATE_DIR can be made group-writable by
				# the bootstrap account without granting it anything else.
				BA_GID=900
				while grep -q "^[^:]*:[^:]*:$BA_GID:" /etc/group 2>/dev/null; do
					BA_GID=$((BA_GID + 1))
				done
				echo "openuf:x:$BA_GID:" >> /etc/group

				BA_UID=900
				while awk -F: -v id="$BA_UID" \
					'$3==id{f=1} END{exit !f}' /etc/passwd 2>/dev/null; do
					BA_UID=$((BA_UID + 1))
				done

				ADOPT_SHELL="$INSTALL_DIR/hook/adopt-shell.sh"
				chmod +x "$ADOPT_SHELL"

				echo "ubnt:x:$BA_UID:$BA_GID:openuf bootstrap adoption:$STATE_DIR:$ADOPT_SHELL" \
					>> /etc/passwd
				# Locked ("*") until passwd sets it, so a failure leaves no
				# login rather than a blank one.
				echo "ubnt:*:::::::" >> /etc/shadow
				set_ubnt_password \
					|| echo "  WARNING: could not set the ubnt password; the account stays locked."

				chgrp "$BA_GID" "$STATE_DIR"
				chmod g+w "$STATE_DIR"

				# Group-writable directory alone only covers *creating* a new
				# state.json. If one somehow already exists owned by root
				# (e.g. an admin ran `syswrapper.sh reset-inform` by hand
				# before ever using this account), ubnt can't write to it --
				# opening an existing file for writing needs permission on
				# the file itself, not just the directory. Pre-create it
				# group-writable so this works regardless of which side
				# (root or ubnt) writes to it first and thereafter.
				# 0660, not 0664: it holds the authkey. state.lua keeps this
				# mode and group on every save (its share_group).
				[ -f "$STATE_DIR/state.json" ] || : > "$STATE_DIR/state.json"
				chgrp "$BA_GID" "$STATE_DIR/state.json"
				chmod 660 "$STATE_DIR/state.json"

				# Tell the running daemon this account exists and should be
				# locked/unlocked to track adopted state.
				sed -i 's/bootstrap_adopt_user = nil/bootstrap_adopt_user = "ubnt"/' \
					"$INSTALL_DIR/conf.lua"

				echo "  Created non-root 'ubnt' account (password: ubnt),"
				echo "  restricted to running 'syswrapper.sh set-adopt' only."
				echo "  It self-locks once the device is adopted and"
				echo "  re-enables on factory reset."
			fi
		fi

		# Outside the flag: an account made by an earlier install needs both
		# repairs as much as a new one. That install listed no shell and,
		# on an image without the openssl CLI, left an empty hash ("!" once
		# inform has locked it); the lock state is kept.
		if grep -q "^ubnt:.*:$INSTALL_DIR/hook/adopt-shell.sh\$" /etc/passwd 2>/dev/null; then
			shells_add "$INSTALL_DIR/hook/adopt-shell.sh" \
				|| echo "WARNING: could not add adopt-shell.sh to $SHELLS_FILE; dropbear will refuse the ubnt login."
			if grep -q "^ubnt:" /etc/shadow 2>/dev/null; then
				case "$(awk -F: '$1 == "ubnt" { print $2 }' /etc/shadow)" in
					"")  set_ubnt_password ;;
					"!") set_ubnt_password && passwd -l ubnt >/dev/null 2>&1 ;;
				esac
			fi
		fi

		echo "Done.  Check status with: logread -e openuf"
		echo ""
		echo "Next steps:"
		echo "  1. If controller is on a different subnet:"
		echo "       syswrapper.sh set-inform http://<controller>:8080/inform"
		echo "  2. Open the UniFi controller → Devices → click Adopt"
		;;

	# ────────────────────────────────────────────────────────────────────────
	uninstall)
		echo "Uninstalling openUF ..."

		# Stop and disable service
		if [ -f "$INIT_SCRIPT" ]; then
			"$INIT_SCRIPT" stop  2>/dev/null
			"$INIT_SCRIPT" disable 2>/dev/null
			rm -f "$INIT_SCRIPT"
		fi

		# Remove symlink
		rm -f "$BIN_LINK"

		# The controller's cron jobs (sysconf.lua) call the symlink just
		# removed; take openUF's marked block out of root's crontab so crond
		# does not fail on it every night. Lines outside the markers stay.
		if grep -q '^# openuf-cron-begin' /etc/crontabs/root 2>/dev/null; then
			sed -i '/^# openuf-cron-begin/,/^# openuf-cron-end$/d' /etc/crontabs/root
			/etc/init.d/cron restart 2>/dev/null
			echo "Removed openUF's controller cron jobs from /etc/crontabs/root."
		fi

		# Remove the SSH bootstrap account/group if present (hygiene --
		# symmetric with what install --bootstrap-adopt added, regardless of
		# whether that flag is passed here).
		if grep -q "^ubnt:" /etc/passwd 2>/dev/null; then
			sed -i '/^ubnt:/d' /etc/passwd
			sed -i '/^ubnt:/d' /etc/shadow
			echo "Removed SSH bootstrap account 'ubnt'."
		fi
		if grep -q "^openuf:" /etc/group 2>/dev/null; then
			sed -i '/^openuf:/d' /etc/group
		fi
		shells_remove "$INSTALL_DIR/hook/adopt-shell.sh"

		# Drop the sysupgrade keep-list entry for conf.lua: that file goes
		# with $INSTALL_DIR (below), and a line pointing at nothing is just
		# litter in a file the user may also hand-edit.
		# $STATE_DIR/ deliberately stays registered. The directory outlives
		# this uninstall by design -- see the message at the end -- so that a
		# later reinstall still finds the authkey, and un-registering it would
		# hand the next sysupgrade precisely the deletion the entry exists to
		# prevent. It is also not necessarily ours: an admin may have added
		# that line by hand before openUF was ever installed. Should the user
		# later remove the directory themselves, the stale line costs nothing
		# -- add_conffiles swallows find's error and returns 0.
		# Fixed-string, whole-line matching -- the mirror of the grep -qxF
		# the install branch adds them with. Not sed: the entry contains the
		# delimiter, and busybox sed's -i is not the same animal as GNU's.
		if [ -f /etc/sysupgrade.conf ]; then
			SU_TMP=$(mktemp 2>/dev/null)
			if [ ! -f "$SU_TMP" ]; then
				echo "Warning: mktemp failed, leaving /etc/sysupgrade.conf alone."
			else
				grep -vxF -e "$INSTALL_DIR/conf.lua" \
					/etc/sysupgrade.conf > "$SU_TMP"
				su_rc=$?
				# 0 is matches; 1 is an empty result, legitimate here (the
				# file held nothing else). 2 is an error, and the temp file
				# is then whatever got written before it -- on these boards
				# a full /tmp tmpfs is the likely cause. Copying that back
				# would silently drop the user's own keep entries, and they
				# would find out at the next firmware upgrade.
				if [ "$su_rc" -le 1 ]; then
					cat "$SU_TMP" > /etc/sysupgrade.conf
				else
					echo "Warning: could not rewrite /etc/sysupgrade.conf," \
						"leaving it alone."
				fi
				rm -f "$SU_TMP"
			fi
		fi

		# Remove installed files (leave state dir so authkey is preserved)
		rm -rf "$INSTALL_DIR"

		echo "Done.  State dir $STATE_DIR left intact (remove manually if needed)."
		;;

	# ────────────────────────────────────────────────────────────────────────
	*)
		echo ""
		echo "Usage: $0 <install|uninstall> [--bootstrap-adopt]"
		echo ""
		echo "  install    Copy files to $INSTALL_DIR, create init.d service,"
		echo "             symlink syswrapper.sh to $BIN_LINK"
		echo ""
		echo "  install --bootstrap-adopt"
		echo "             Also create a temporary, non-root SSH account"
		echo "             (ubnt/ubnt) restricted to running 'set-adopt' only,"
		echo "             so first adoption works without presetting a root"
		echo "             password. Self-locks once adopted. See USAGE.md."
		echo ""
		echo "  uninstall  Remove installed files and service."
		echo "             State directory ($STATE_DIR) is preserved."
		echo "             Removes the bootstrap account if present."
		echo ""
		;;
esac
