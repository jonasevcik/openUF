-- Tests for openuf/ucihelper.lua (UCI-backed WiFi provisioning, VLAN tagging).
-- Run from project root: lua tests/run_tests.lua
--
-- Uses an in-memory mock UCI cursor (mirrors the subset of the real `uci`
-- Lua binding's API that ucihelper.lua relies on: cursor:foreach/set/get/delete/commit,
-- including option-level delete(config, section, option)).

local ucihelper = dofile("openuf/ucihelper.lua")

local function new_mock_uci()
	local db           = {}  -- db[config][section] = { [".name"]=.., [".type"]=.., key=val, ... }
	local section_order = {} -- section_order[config] = {name, ...} (foreach iteration order)

	local cursor = {}

	function cursor:set(config, section, a, b)
		-- libuci accepts only [A-Za-z0-9_] in a section name, and enforces it
		-- SILENTLY: set() returns true, commit() returns true, and the section
		-- is discarded before it ever reaches /etc/config. A permissive mock
		-- therefore hides the one bug this can cause -- and did: wlan_add's
		-- sanitizer kept "-", so every SSID with a hyphen provisioned nothing
		-- while every test passed. Fail loudly here instead.
		if not tostring(section):match("^[%w_]+$") then
			error("mock uci: invalid section name '" .. tostring(section)
				.. "' -- libuci would silently discard this", 2)
		end
		db[config] = db[config] or {}
		if not db[config][section] then
			db[config][section] = {[".name"] = section}
			section_order[config] = section_order[config] or {}
			section_order[config][#section_order[config] + 1] = section
		end
		if b == nil then
			db[config][section][".type"] = a
		elseif type(b) == "table" then
			-- Real libuci-lua raises on an empty list (OpenWrt 25.12):
			-- "Cannot set an uci option to an empty table value".
			if next(b) == nil then
				error("Cannot set an uci option to an empty table value", 2)
			end
			-- Real libuci stringifies list elements on the way through UCI;
			-- mirror that, so no test can pin a native-number representation
			-- the production binding never returns.
			local list = {}
			for i, v in ipairs(b) do list[i] = tostring(v) end
			db[config][section][a] = list
		else
			db[config][section][a] = b
		end
	end

	function cursor:foreach(config, stype, fn)
		for _, name in ipairs(section_order[config] or {}) do
			local s = db[config][name]
			if s and s[".type"] == stype then fn(s) end
		end
	end

	function cursor:delete(config, section, option)
		if option ~= nil then
			if db[config] and db[config][section] then
				db[config][section][option] = nil
			end
			return
		end
		if db[config] then db[config][section] = nil end
		if section_order[config] then
			for i, name in ipairs(section_order[config]) do
				if name == section then table.remove(section_order[config], i); break end
			end
		end
	end

	function cursor:get(config, section, option)
		local s = db[config] and db[config][section]
		local v = s and s[option]
		-- Real libuci returns (nil, "Entry not found") for a miss, and that
		-- second value is a live hazard: tonumber(cursor:get(...)) without
		-- parens takes it as the base argument and throws on the first run,
		-- when the section does not exist yet. A single-value mock hides it
		-- until real hardware finds it.
		if v == nil then return nil, "Entry not found" end
		return v
	end

	-- Commits are recorded, not applied (the mock db is always-live): the
	-- counter is the only way any test can notice a DROPPED commit, which
	-- on a real device strands staged config in the cursor.
	local commits = {}
	function cursor:commit(config)
		commits[config] = (commits[config] or 0) + 1
	end

	return {mock = {cursor = function() return cursor end}, db = db, commits = commits}
end

-- Fresh mock UCI + neutral injectable seams for each test.
-- fn receives (db, cmds): db is the mock UCI backing store, cmds the list of
-- shell commands ucihelper._run_cmd was asked to execute (e.g. "wifi reload")
-- -- capture, don't discard: the reload and its ordering are load-bearing.
-- _bcfilter/_shaper are stubbed to no-ops BY DEFAULT: without stubs
-- apply_config get_sibling()-loads the real openuf/bcfilter.lua + shaper.lua
-- from disk, whose default _exec is os.execute -- i.e. this suite used to
-- run real `nft`/`tc` commands on any Linux host. Tests that need to capture
-- the enforcement calls override the stubs inside fn; every seam (including
-- those and get_ifname_for_vap) is restored here even when fn raises, so a
-- failing test cannot leak its stubs into later ones.
-- Suppress a function's stderr. ensure_bridge_identity reports what it pins,
-- which is right on a device and noise in a test run.
local function silently(fn)
	local real = io.stderr
	io.stderr = {write = function() end}
	local ok, err = pcall(fn)
	io.stderr = real
	if not ok then error(err, 0) end
end
-- The same, handing back fn's result.
local function silently_ret(fn)
	local real = io.stderr
	io.stderr = {write = function() end}
	local ok, res = pcall(fn)
	io.stderr = real
	if not ok then error(res, 0) end
	return res
end

local function with_ucihelper(fn)
	local m = new_mock_uci()
	local cmds = {}
	local orig_uci, orig_popen, orig_read, orig_run =
		ucihelper._uci, ucihelper._popen, ucihelper._read_file, ucihelper._run_cmd
	local orig_bcf, orig_shaper, orig_ifnames_vap =
		ucihelper._bcfilter, ucihelper._shaper, ucihelper.get_ifnames_for_vap
	ucihelper._uci = m.mock
	ucihelper._popen = function() return "" end       -- no live ifname resolution in tests
	-- Hardware capability probing is cached (it describes hardware); clear it
	-- so a test that feeds a canned `iw phy` dump can't leak those caps into
	-- every later test's clamping decisions.
	ucihelper._phy_caps_cache = nil
	ucihelper._read_file = function() return nil end
	ucihelper._run_cmd = function(cmd) cmds[#cmds + 1] = cmd; return true end
	ucihelper._bcfilter = {reconcile = function() end}
	ucihelper._shaper   = {reconcile = function() end}
	local ok, err = pcall(fn, m.db, cmds, m.commits)
	ucihelper._uci, ucihelper._popen, ucihelper._read_file, ucihelper._run_cmd =
		orig_uci, orig_popen, orig_read, orig_run
	ucihelper._bcfilter, ucihelper._shaper, ucihelper.get_ifnames_for_vap =
		orig_bcf, orig_shaper, orig_ifnames_vap
	ucihelper._phy_caps_cache = nil
	ucihelper._bcfilt_wanted, ucihelper._bcfilt_radios = false, nil
	ucihelper.end_pass()
	if not ok then error(err, 2) end
end

-- Seed the `wifi-device` sections every real device already has in
-- /etc/config/wireless. rf_config refuses to touch a radio with no section
-- (writing one would CREATE a phantom radio no driver backs), so any test
-- driving radio config has to start from radios that exist -- which is also
-- the only state apply_config ever sees on hardware: the controller's radio
-- names are echoes of the phynames openUF itself reported from UCI.
local function seed_radios(names)
	local cursor = ucihelper._uci.cursor()
	for _, r in ipairs(names or {"radio0", "radio1"}) do
		cursor:set("wireless", r, "wifi-device")
	end
end

-- Real `iw phy` output from the project's target hardware (TP-Link Archer C5
-- v1, OpenWrt 25.12.5): an ath9k 2.4GHz radio (HT40, no VHT/HE) reporting as
-- "Band 1", and an ath10k 5GHz radio (VHT80, explicitly NOT 160, no HE)
-- reporting as "Band 2". Trimmed to the lines the parser reads -- the band
-- indexes are deliberately kept in their real, inverted-looking order.
local ARCHER_C5_IW_PHY = [[
Wiphy phy1
	Band 1:
		Capabilities: 0x11ef
			RX LDPC
			HT20/HT40
		HT TX/RX MCS rate indexes supported: 0-15
		Frequencies:
			* 2412.0 MHz [1] (20.0 dBm)
			* 2437.0 MHz [6] (20.0 dBm)
			* 2472.0 MHz [13] (20.0 dBm)
	Supported extended features:
		* [ RRM ]: RRM
		* [ CAN_REPLACE_PTK0 ]: can replace PTK 0 when rekeying
Wiphy phy0
	Band 2:
		Capabilities: 0x19ef
			RX LDPC
			HT20/HT40
		VHT Capabilities (0x338001b2):
			Max MPDU length: 11454
			Supported Channel Width: neither 160 nor 80+80
		Frequencies:
			* 5180.0 MHz [36] (23.0 dBm)
			* 5260.0 MHz [52] (24.0 dBm) (radar detection)
			* 5745.0 MHz [149] (30.0 dBm)
			* 5845.0 MHz [169] (27.0 dBm) (no IR)
	Supported extended features:
		* [ VHT_IBSS ]: VHT-IBSS
		* [ RRM ]: RRM
		* [ AIRTIME_FAIRNESS ]: airtime fairness
]]

-- Real `iw phy` output from a Xiaomi Mi Router AX3000T (mediatek/filogic,
-- MT7981, OpenWrt 25.12.5): mt76 radios that are HE on BOTH bands -- phy1 is
-- 5GHz with VHT160, phy0 is 2.4GHz with HE but only HT40 channels. Trimmed to
-- the lines the parser reads, band indexes kept in their real order.
--
-- The 2.4GHz half is the point: every earlier board here was HT-only there,
-- so "HE implies 80MHz" was never wrong before this hardware arrived.
local AX3000T_IW_PHY = [[
Wiphy phy1
	Band 2:
		Capabilities: 0x9ff
			HT20/HT40
		VHT Capabilities (0x339a59f6):
			Supported Channel Width: 160 MHz
		HE Iftypes: AP
			HE PHY Capabilities: (0x0c204e926f12afd0000c00):
				20MHz in 160/80+80MHz HE PPDU
		Frequencies:
			* 5180.0 MHz [36] (20.0 dBm)
			* 5745.0 MHz [149] (20.0 dBm) (no IR)
			* 5845.0 MHz [169] (disabled)
	Supported extended features:
		* [ BEACON_RATE_LEGACY ]: legacy beacon rate setting
Wiphy phy0
	Band 1:
		Capabilities: 0x9ff
			HT20/HT40
		HE Iftypes: AP
			HE PHY Capabilities: (0x02204e926f09afc8000c00):
				HE40/2.4GHz
		Frequencies:
			* 2412.0 MHz [1] (20.0 dBm)
			* 2437.0 MHz [6] (20.0 dBm)
			* 2472.0 MHz [13] (20.0 dBm) (no IR)
	Supported extended features:
		* [ BEACON_RATE_LEGACY ]: legacy beacon rate setting
]]

-- Real cipher-suite output from the same two boards, read over ucode's
-- nl80211 binding on 2026-10-26 (`iw` 6.17 prints no Supported Ciphers block
-- on 25.12, which is why the probe is a separate command at all). The
-- selectors are IEEE 802.11 Table 12-4's 0x000FAC<n>.
--
-- The Archer C5 is the interesting one and is not what anyone would guess:
-- its OLDER ath9k 2.4GHz radio (phy1) reports GCMP, GCMP-256 and CCMP-256,
-- while its newer ath10k 5GHz radio (phy0) reports none of them. So a
-- controller asking for GCMP has to be honoured on one band of this board and
-- refused on the other -- refusing is what keeps hostapd from failing to start
-- and taking the BSS off the air entirely.
local ARCHER_C5_CIPHERS = "phy0 1027073 1027077 1027074 1027076 1027078 "
	.. "1027085 1027083 1027084\n"
	.. "phy1 1027073 1027077 1027074 1027076 1027082 1027080 1027081 "
	.. "1027078 1027085 1027083 1027084\n"

-- The AX3000T's mt76 phys report the full set on both bands.
local AX3000T_CIPHERS = "phy0 1027076 1027080 1027081 1027082\n"
	.. "phy1 1027076 1027080 1027081 1027082\n"

-- Route each of phy_caps's two probes to its own fixture. Anything else (the
-- ubus/ifname reads with_ucihelper stubs out) stays empty.
local function phy_probe(iw_out, cipher_out)
	return function(cmd)
		if tostring(cmd):match("^iw phy") then return iw_out end
		if tostring(cmd):match("^ucode ") then return cipher_out or "" end
		return ""
	end
end

-- The same board if its 2.4GHz driver COULD set the beacon frame rate, to pin
-- the capability gate in both directions. Only that phy's extended-feature
-- list differs -- BEACON_RATE_LEGACY is reported per phy, and the gate has to
-- read the flag off the phy serving the band being configured, not off any
-- phy in the device.
local IW_PHY_WITH_BEACON_RATE = (ARCHER_C5_IW_PHY:gsub(
	"%* %[ CAN_REPLACE_PTK0 %]: can replace PTK 0 when rekeying",
	"* [ BEACON_RATE_LEGACY ]: legacy beacon rate"))

return {
	{
		name = "ucihelper: wlan_add defaults network to lan",
		fn = function()
			with_ucihelper(function(db)
				ucihelper.wlan_add("radio0", "myssid", "wpa2", "hunter22")
				assert_eq(db.wireless.openuf_radio0_myssid.network, "lan", "defaults to lan")
			end)
		end
	},
	{
		name = "ucihelper: an SSID with punctuation still lands in a valid UCI section",
		fn = function()
			-- A UCI section name may contain only [A-Za-z0-9_]. libuci enforces
			-- it silently: set() returns true, commit() returns true, and the
			-- section never reaches /etc/config. So an unsanitized character
			-- costs the whole WLAN with nothing reported anywhere -- confirmed
			-- live, where an SSID of "openuf-verify" pushed correctly, parsed
			-- correctly, and simply never provisioned. Hyphens are common in
			-- SSIDs; this was a wide hole.
			for _, ssid in ipairs({"openuf-verify", "Guest WiFi", "caf\195\169!",
					"a.b:c", "5GHz-Fast"}) do
				with_ucihelper(function(db)
					ucihelper.wlan_add("radio0", ssid, "wpa2", "hunter22")
					local found
					for name in pairs(db.wireless or {}) do
						if name:match("^openuf_radio0_") then found = name end
					end
					assert_not_nil(found, ssid .. ": a section was created")
					assert_true(found:match("^[%w_]+$") ~= nil,
						ssid .. ": section name " .. tostring(found)
							.. " is valid for libuci")
					assert_eq(db.wireless[found].ssid, ssid,
						ssid .. ": the SSID itself is stored unmangled")
				end)
			end
		end
	},
	{
		name = "ucihelper: wlan_add sets explicit network and wlanconf_id",
		fn = function()
			with_ucihelper(function(db)
				ucihelper.wlan_add("radio0", "guest", "open", nil, nil,
					"openuf_vlan20", "6a540dd2ffb26b8537ec967d")
				local s = db.wireless.openuf_radio0_guest
				assert_eq(s.network, "openuf_vlan20", "network set")
				assert_eq(s.openuf_wlanconf_id, "6a540dd2ffb26b8537ec967d", "wlanconf_id stashed")
			end)
		end
	},
	{
		name = "ucihelper: wlan_add keeps the same SSID on two radios as separate sections",
		fn = function()
			-- Regression test: broadcasting one SSID on both 2.4GHz and 5GHz
			-- simultaneously (the controller UI's default "Radio Band: 2.4 GHz
			-- + 5 GHz") calls wlan_add() once per radio with an identical
			-- ssid. Section names keyed purely by SSID collapsed both calls
			-- into the same UCI section, so the second call's "device"
			-- silently overwrote the first -- confirmed live against a real
			-- controller: only the last-processed radio's VAP survived.
			with_ucihelper(function(db)
				ucihelper.wlan_add("radio0", "dualband", "wpa2", "hunter22")
				ucihelper.wlan_add("radio1", "dualband", "wpa2", "hunter22")
				local s0 = db.wireless.openuf_radio0_dualband
				local s1 = db.wireless.openuf_radio1_dualband
				assert_true(s0 ~= nil, "radio0 section survives")
				assert_true(s1 ~= nil, "radio1 section survives")
				assert_eq(s0.device, "radio0", "radio0 section bound to radio0")
				assert_eq(s1.device, "radio1", "radio1 section bound to radio1")
			end)
		end
	},
	{
		name = "ucihelper: ensure_vlan_network bridges the tagged uplink (21.02+)",
		fn = function()
			-- The bridge is the entire point. Confirmed live on OpenWrt
			-- 25.12: with only `config interface` + the bare sub-device, both
			-- eth1.20 and the VAP come up as separate masterless netdevs --
			-- netifd even logs "Interface 'openuf_vlan20' is now up" -- and a
			-- client associates to a WLAN with no path to anything. Every
			-- layer looks healthy; only `ip link` shows the missing master.
			with_ucihelper(function(db)
				-- A `config device` section is what marks a 21.02+ netifd.
				-- Seeded through the cursor so the mock's own iteration order
				-- sees it, exactly as libuci's foreach would.
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "type", "bridge")
				local name = ucihelper.ensure_vlan_network("eth1", 20)
				assert_eq(name, "openuf_vlan20", "section name")

				local br = db.network.openuf_brdev20
				assert_true(br ~= nil, "a bridge device section is created")
				assert_eq(br[".type"], "device", "as a `config device` section")
				assert_eq(br.type, "bridge", "of type bridge")
				assert_eq(br.name, "br-openuf20", "named br-openuf<vid>")
				assert_eq(br.ports[1], "eth1.20", "with the tagged uplink as its port")

				local iface = db.network.openuf_vlan20
				assert_eq(iface.device, "br-openuf20", "the interface points at the bridge")
				assert_eq(iface.proto, "none", "proto none -- the AP needs no address here")
				assert_eq(iface.ifname, nil,
					"no stale ifname: netifd would bridge the raw sub-device instead")
			end)
		end
	},
	{
		name = "ucihelper: ensure_vlan_network turns learning off on the tagged uplink port",
		fn = function()
			-- On a DSA board the untagged uplink and its VLAN sub-device are
			-- ONE physical port on ONE hardware switch with ONE FDB. Left
			-- learning, that switch files the upstream router's MAC under the
			-- VLAN bridge -- `dev wan.10 offload master br-openuf10` -- and
			-- every WIRED client's traffic to the gateway is hardware-
			-- forwarded into the VLAN domain and dropped, while WiFi clients
			-- take the software path and stay fine. Confirmed live on an
			-- AX3000T (2026-09-03): LAN peers reachable, gateway and internet
			-- dead, controller config completely clean.
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "type", "bridge")
				ucihelper.ensure_vlan_network("wan", 10)

				local port = db.network.openuf_brport10
				assert_true(port ~= nil, "the uplink port gets its own device section")
				assert_eq(port[".type"], "device", "as a `config device` section")
				assert_eq(port.name, "wan.10", "naming the tagged uplink sub-device")
				assert_eq(port.learning, "0", "with MAC learning off")
			end)
		end
	},
	{
		name = "ucihelper: the learning override does not re-dirty a steady-state push",
		fn = function()
			-- A rewrite every inform would reload the network every inform,
			-- bouncing the uplink and the inform connection with it.
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "type", "bridge")
				ucihelper.ensure_vlan_network("wan", 10)
				ucihelper._network_dirty = false
				ucihelper.ensure_vlan_network("wan", 10)
				assert_eq(ucihelper._network_dirty, false,
					"an unchanged push leaves the learning override alone")
			end)
		end
	},
	{
		name = "ucihelper: prune_vlan_networks takes the uplink port override with it",
		fn = function()
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "type", "bridge")
				ucihelper.ensure_vlan_network("wan", 10)
				assert_true(db.network.openuf_brport10 ~= nil, "precondition")

				ucihelper.prune_vlan_networks({})
				assert_eq(db.network.openuf_brport10, nil,
					"learning off must not outlive the bridge that needed it")
				assert_eq(db.network.openuf_brdev10, nil, "bridge gone")
				assert_eq(db.network.openuf_vlan10, nil, "interface gone")
			end)
		end
	},
	{
		name = "ucihelper: the management bridge is pinned to the identity MAC",
		fn = function()
			-- openUF takes its MAC from lan_cpueth and its reported IP from the
			-- bridge that port is enslaved to. On DSA those are different
			-- netdevs with different MACs, so the AP announces one identity and
			-- sources every frame from another -- and the gateway raises an IP
			-- conflict between the device and itself.
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "type", "bridge")
				c:set("network", "br_lan", "name", "br-lan")
				ucihelper._read_file = function(path)
					if path:match("/wan/master/uevent") then return "INTERFACE=br-lan\n" end
					if path:match("/wan/address")    then return "00:00:5e:00:53:01\n" end
					if path:match("/br%-lan/address") then return "00:00:5e:00:53:02\n" end
				end
				local changed
				silently(function()
					changed = ucihelper.ensure_bridge_identity({net = {lan_cpueth = "wan"}})
				end)
				assert_true(changed, "reported a change")
				assert_eq(db.network.br_lan.macaddr, "00:00:5e:00:53:01",
					"the bridge now carries the MAC openUF identifies as")
				assert_true(ucihelper._network_dirty, "and netifd must be told")
			end)
		end
	},
	{
		name = "ucihelper: a board whose port and bridge already agree is left alone",
		fn = function()
			-- Every swconfig board: eth1 and br-lan read the same address, which
			-- is why this divergence went unnoticed until the first DSA board.
			-- Acting there would rewrite UCI and bounce the network for nothing.
			with_ucihelper(function(db, cmds)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "type", "bridge")
				c:set("network", "br_lan", "name", "br-lan")
				local asked_master = false
				ucihelper._read_file = function(path)
					if path:match("/eth1/master/uevent") then
						asked_master = true
						return "INTERFACE=br-lan\n"
					end
					return "00:00:5e:00:53:04\n"
				end
				assert_false(ucihelper.ensure_bridge_identity({net = {lan_cpueth = "eth1"}}),
					"nothing to reconcile")
				assert_true(asked_master, "the bridge was found, so the MACs were compared")
				assert_eq(db.network.br_lan.macaddr, nil, "no macaddr written")
				assert_eq(#cmds, 0, "and no reload")
			end)
		end
	},
	{
		name = "ucihelper: pinning the bridge identity is idempotent",
		fn = function()
			-- Runs on every daemon start. A second pass must not re-dirty the
			-- network and bounce the uplink the inform connection rides on.
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "type", "bridge")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "macaddr", "00:00:5e:00:53:01")
				ucihelper._read_file = function(path)
					if path:match("/wan/master/uevent") then return "INTERFACE=br-lan\n" end
					if path:match("/wan/address")     then return "00:00:5e:00:53:01\n" end
					if path:match("/br%-lan/address") then return "00:00:5e:00:53:02\n" end
				end
				ucihelper._network_dirty = false
				assert_false(ucihelper.ensure_bridge_identity({net = {lan_cpueth = "wan"}}),
					"already pinned")
				assert_false(ucihelper._network_dirty or false, "no reload requested")
			end)
		end
	},
	{
		name = "ucihelper: a port that carries its own address is never touched",
		fn = function()
			-- No bridge means no divergence to reconcile -- and no section to
			-- write to. Guessing one would pin a MAC onto the wrong device.
			with_ucihelper(function(db)
				-- A bridge section and a MAC that DOES differ are both present:
				-- the only thing stopping this from being written is that the
				-- port has no master, so the test fails if that check is lost.
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "type", "bridge")
				c:set("network", "br_lan", "name", "br-lan")
				ucihelper._read_file = function(path)
					if path:match("/wan/address")     then return "00:00:5e:00:53:01\n" end
					if path:match("/br%-lan/address") then return "00:00:5e:00:53:02\n" end
				end
				assert_false(ucihelper.ensure_bridge_identity({net = {lan_cpueth = "wan"}}),
					"nothing to do")
				assert_eq(db.network.br_lan.macaddr, nil, "and nothing was pinned")
			end)
		end
	},
	{
		name = "ucihelper: prune_vlan_networks also takes switchvlan's per-socket overrides",
		fn = function()
			-- switchvlan writes `openuf_brport<vid>_<socket>` for every wired
			-- socket it moves into the VLAN bridge. Deleting the VLAN sends
			-- those sockets back to br-lan, and an override left behind would
			-- keep MAC learning off on a port no openUF bridge owns -- which
			-- costs that port its host list in port_table and says nothing.
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "type", "bridge")
				ucihelper.ensure_vlan_network("wan", 10)
				c:set("network", "openuf_brport10_lan2", "device")
				c:set("network", "openuf_brport10_lan2", "name", "lan2")
				c:set("network", "openuf_brport10_lan2", "learning", "0")

				ucihelper.prune_vlan_networks({})
				assert_eq(db.network.openuf_brport10_lan2, nil,
					"the socket override went with the bridge")
			end)
		end
	},
	{
		name = "ucihelper: a surviving VLAN keeps its per-socket overrides",
		fn = function()
			-- The sweep is per-VLAN, not a blanket prefix delete: pruning one
			-- VLAN must not disarm another's sockets.
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "type", "bridge")
				ucihelper.ensure_vlan_network("wan", 10)
				c:set("network", "openuf_brport10_lan2", "device")
				c:set("network", "openuf_brport10_lan2", "name", "lan2")
				c:set("network", "openuf_brport10_lan2", "learning", "0")

				ucihelper.prune_vlan_networks({[10] = true})
				assert_true(db.network.openuf_brport10_lan2 ~= nil,
					"VLAN 10 is still wanted, so its socket override stays")
			end)
		end
	},
	{
		name = "ucihelper: keep_wired spares the bridges that hold a socket, and only those",
		fn = function()
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				c:set("network", "br_lan", "type", "bridge")
				ucihelper.ensure_vlan_network("wan", 10)
				ucihelper.ensure_vlan_network("wan", 20)
				c:set("network", "openuf_brdev20", "ports", {"wan.20", "lan2"})
				local push = {radio_table = {}, vap_table = {}, network_table = {}}
				ucihelper.apply_config(push, {net = {lan_cpueth = "wan"}}, {keep_wired = true})
				assert_true(db.network.openuf_brdev20 ~= nil, "a socket is in it")
				assert_nil(db.network.openuf_brdev10, "uplink only")
				ucihelper.apply_config(push, {net = {lan_cpueth = "wan"}})
				assert_nil(db.network.openuf_brdev20, "without it, pruned")
			end)
		end
	},
	{
		name = "ucihelper: ensure_vlan_network uses pre-21.02 bridge syntax when that is what the box speaks",
		fn = function()
			-- No `config device` section and no interface carrying `device`
			-- means old netifd, where the interface IS the bridge.
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "lan", "interface")
				c:set("network", "lan", "ifname", "eth0")
				c:set("network", "lan", "proto", "static")
				ucihelper.ensure_vlan_network("eth1", 20)
				local iface = db.network.openuf_vlan20
				assert_eq(iface.type, "bridge", "the interface itself is the bridge")
				assert_eq(iface.ifname, "eth1.20", "with the tagged uplink as its member")
				assert_eq(iface.proto, "none", "proto none")
				assert_eq(db.network.openuf_brdev20, nil,
					"and no `config device` section, which old netifd cannot read")
			end)
		end
	},
	{
		name = "ucihelper: apply_config reloads the network only when a VLAN changed",
		fn = function()
			with_ucihelper(function(db, cmds)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				local resp = {
					radio_table = {},
					vap_table = {{ssid = "iot", radio = "radio0", security = "wpa2",
						x_passphrase = "hunter22", vlan_enabled = true, vlan = 20}},
				}
				local cfg = {net = {lan_cpueth = "eth1"}}
				ucihelper.apply_config(resp, cfg)
				local reloads = 0
				for _, c in ipairs(cmds) do
					if c:find("network reload", 1, true) then reloads = reloads + 1 end
				end
				assert_eq(reloads, 1, "the new bridge is pushed to netifd")

				-- Steady state: the controller re-sends the same config every
				-- inform. Reloading the network each time bounces the uplink
				-- and with it the inform connection.
				local before = #cmds
				ucihelper.apply_config(resp, cfg)
				local again = 0
				for i = before + 1, #cmds do
					if cmds[i]:find("network reload", 1, true) then again = again + 1 end
				end
				assert_eq(again, 0, "an unchanged push issues no network reload")
			end)
		end
	},
	{
		-- libuci reports a failed commit as (false, msg), not a raise. Taken
		-- as success, the reload brought the OLD wireless config back up and
		-- inform never retried the push.
		name = "ucihelper: apply_config raises on a failed wireless commit, before any reload",
		fn = function()
			with_ucihelper(function(_, cmds)
				local c = ucihelper._uci.cursor()
				local real_commit = c.commit
				c.commit = function(self, config)
					if config == "wireless" then return false, "Permission denied" end
					return real_commit(self, config)
				end
				local ok, err = pcall(ucihelper.apply_config, {radio_table = {},
					vap_table = {{ssid = "home", radio = "radio0", security = "wpa2",
						x_passphrase = "hunter22"}}}, {net = {lan_cpueth = "eth1"}})
				c.commit = real_commit
				assert_false(ok, "the failed commit raises")
				assert_contains(tostring(err), "Permission denied", "with libuci's message")
				for _, cmd in ipairs(cmds) do
					assert_false(cmd:find("wifi reload", 1, true) ~= nil,
						"no reload of the unchanged config")
				end
			end)
		end
	},
	{
		name = "ucihelper: ensure_vlan_network is idempotent",
		fn = function()
			with_ucihelper(function(db)
				local a = ucihelper.ensure_vlan_network("eth1", 20)
				local b = ucihelper.ensure_vlan_network("eth1", 20)
				assert_eq(a, b, "same section name returned")
				local count = 0
				for _ in pairs(db.network) do count = count + 1 end
				assert_eq(count, 1, "only one network section created")
			end)
		end
	},
	{
		name = "ucihelper: apply_config tags a VAP from the vlan set on the vap itself",
		fn = function()
			-- The controller derives the VLAN from aaa.<n>.br.devname
			-- ("br0.20") onto the vap; there is no separate network object on
			-- the wire. (This test used to feed a resp.network_table that a
			-- real controller never sends, so it pinned a join that could
			-- never run in production.)
			with_ucihelper(function(db)
				local resp = {
					cfgversion = "2",
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", vlan = 20, vlan_enabled = true},
					},
				}
				ucihelper.apply_config(resp, {net = {lan_cpueth = "eth1"}})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.network, "openuf_vlan20", "VAP bound to VLAN network")
				assert_eq(db.network.openuf_vlan20.ifname, "eth1.20", "VLAN interface created")
			end)
		end
	},
	{
		name = "ucihelper: apply_config falls back to lan when vlan_enabled is false",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "open",
						 vlan = 20, vlan_enabled = false},
					},
				}
				ucihelper.apply_config(resp, {net = {lan_cpueth = "eth1"}})
				assert_eq(db.wireless.openuf_radio0_corp.network, "lan", "falls back to lan")
			end)
		end
	},
	{
		name = "ucihelper: apply_config falls back to lan without cfg (no cpueth)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "open",
						 vlan = 20, vlan_enabled = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.network, "lan",
					"no cpueth available -- can't tag, falls back to lan")
			end)
		end
	},
	{
		name = "ucihelper: apply_config derives mobility_domain from fast_roaming_enabled",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", fast_roaming_enabled = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.ieee80211r, "1", "FT enabled")
				assert_eq(s.mobility_domain, ucihelper.derive_mobility_domain("corp"),
					"mobility_domain derived from the ssid")
				assert_eq(#s.mobility_domain, 4, "mobility_domain is 4 hex chars")
				assert_eq(s.ft_over_ds, "0", "over-DS disabled by default")
				-- UniFi firmware's FT template (4.0.15).
				assert_eq(s.pmk_r1_push, "1", "PMK-R1 push on, as UniFi")
				assert_eq(s.reassociation_deadline, "3000",
					"3000 TU deadline, as UniFi (OpenWrt default 20000)")
				-- Deliberately absent. Forcing it to "1" is FT-PSK-only local
				-- key generation, and setting it at all stops OpenWrt
				-- configuring the r0kh/r1kh key holders FT-SAE cannot work
				-- without -- which silently cost every WPA3 client its fast
				-- roaming. OpenWrt's own default already keys on auth_type.
				assert_nil(s.ft_psk_generate_local,
					"left to OpenWrt, which picks per auth_type (psk -> 1, sae -> 0)")
			end)
		end
	},
	{
		name = "ucihelper: a WPA3 WLAN is left able to configure FT key holders",
		fn = function()
			-- The failure this pins is invisible in UCI and on the air: the
			-- WLAN advertises FT-SAE and the right mobility domain, and the
			-- transition still falls back to a full SAE + 4-way. It hinges
			-- entirely on openUF NOT pinning ft_psk_generate_local, because
			-- OpenWrt only derives r0kh/r1kh when that option is 0 -- and it
			-- only defaults it to 0 when nothing overrode it.
			for _, sec in ipairs({"wpa3", "wpa2/wpa3", "wpa2"}) do
				with_ucihelper(function(db)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = sec,
						 x_passphrase = "hunter22", fast_roaming_enabled = true},
					}}, nil)
					local s = db.wireless.openuf_radio0_corp
					assert_eq(s.ieee80211r, "1", sec .. ": FT enabled")
					assert_nil(s.ft_psk_generate_local,
						sec .. ": openUF does not pin the key-generation mode")
				end)
			end
		end
	},
	{
		name = "ucihelper: the controller's iapp_key becomes the FT key-holder secret",
		fn = function()
			local key = "00112233445566778899aabbccddeeff"
			with_ucihelper(function(db)
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2/wpa3",
					 x_passphrase = "hunter22", fast_roaming_enabled = true,
					 iapp_key = key},
				}}, nil)
				local s = db.wireless.openuf_radio0_corp
				-- The wildcard forms OpenWrt itself generates, with the
				-- controller's key in place of md5(mobility_domain/psk).
				assert_eq(type(s.r0kh), "table", "r0kh is a UCI list")
				assert_eq(#s.r0kh, 1, "one wildcard R0KH")
				assert_eq(s.r0kh[1], "ff:ff:ff:ff:ff:ff,*," .. key, "r0kh carries iapp_key")
				assert_eq(type(s.r1kh), "table", "r1kh is a UCI list")
				assert_eq(s.r1kh[1], "00:00:00:00:00:00,00:00:00:00:00:00," .. key,
					"r1kh carries iapp_key")
				assert_nil(s.ft_psk_generate_local,
					"still left to OpenWrt, which only reads r0kh/r1kh when it is 0")
			end)
			-- No key: nothing written, so OpenWrt's own derivation runs.
			with_ucihelper(function(db)
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2/wpa3",
					 x_passphrase = "hunter22", fast_roaming_enabled = true},
				}}, nil)
				assert_nil(db.wireless.openuf_radio0_corp.r0kh, "no iapp_key -> no r0kh")
				assert_nil(db.wireless.openuf_radio0_corp.r1kh, "no iapp_key -> no r1kh")
			end)
			-- FT off: the key is pushed regardless, but means nothing here.
			with_ucihelper(function(db)
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2/wpa3",
					 x_passphrase = "hunter22", fast_roaming_enabled = false,
					 iapp_key = key},
				}}, nil)
				assert_nil(db.wireless.openuf_radio0_corp.r0kh, "FT off -> no r0kh")
			end)
		end
	},
	{
		name = "ucihelper: wpa3.ft.status alone still enables 802.11r",
		fn = function()
			with_ucihelper(function(db)
				-- The controller asked for FT on the SAE akm while the
				-- WLAN-level toggle is off. OpenWrt has one switch, so the
				-- request is honoured rather than dropped -- ignoring it
				-- would silently deny roaming the controller enabled.
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2/wpa3",
						 x_passphrase = "hunter22",
						 fast_roaming_enabled = false,
						 wpa3_fast_roaming_enabled = true},
					},
				}, nil)
				assert_eq(db.wireless.openuf_radio0_corp.ieee80211r, "1",
					"FT enabled from the SAE toggle alone")
				assert_eq(db.wireless.openuf_radio0_corp.mobility_domain,
					ucihelper.derive_mobility_domain("corp"),
					"and the mobility domain comes with it")
			end)
		end
	},
	{
		name = "ucihelper: wpa3.ft.status=disabled does not drop FT the WLAN asked for",
		fn = function()
			with_ucihelper(function(db)
				-- The inexpressible case: FT-PSK wanted, FT-SAE not. OpenWrt
				-- cannot split them, so FT stays on -- dropping it would
				-- break roaming for every WPA2 client on the WLAN.
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2/wpa3",
						 x_passphrase = "hunter22",
						 fast_roaming_enabled = true,
						 wpa3_fast_roaming_enabled = false},
					},
				}, nil)
				assert_eq(db.wireless.openuf_radio0_corp.ieee80211r, "1",
					"FT kept for the akm that did ask for it")
			end)
		end
	},
	{
		name = "ucihelper: both FT toggles off leaves 802.11r off",
		fn = function()
			with_ucihelper(function(db)
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2/wpa3",
						 x_passphrase = "hunter22",
						 fast_roaming_enabled = false,
						 wpa3_fast_roaming_enabled = false},
					},
				}, nil)
				assert_eq(db.wireless.openuf_radio0_corp.ieee80211r, nil,
					"neither toggle set -- no ieee80211r written")
				assert_eq(db.wireless.openuf_radio0_corp.mobility_domain, nil,
					"and no mobility domain")
				assert_nil(db.wireless.openuf_radio0_corp.pmk_r1_push,
					"nor the FT push")
				assert_nil(db.wireless.openuf_radio0_corp.reassociation_deadline,
					"nor the FT deadline")
			end)
		end
	},
	{
		name = "ucihelper: derive_mobility_domain is stable across independent APs",
		fn = function()
			with_ucihelper(function(db)
				local resp1 = {
					radio_table = {},
					vap_table = {{ssid = "corp", radio = "radio0", security = "wpa2",
						x_passphrase = "hunter22", fast_roaming_enabled = true}},
				}
				ucihelper.apply_config(resp1, nil)
				local first = db.wireless.openuf_radio0_corp.mobility_domain

				local resp2 = {
					radio_table = {},
					vap_table = {{ssid = "corp", radio = "radio1", security = "wpa2",
						x_passphrase = "hunter22", fast_roaming_enabled = true}},
				}
				ucihelper.apply_config(resp2, nil)
				local second = db.wireless.openuf_radio1_corp.mobility_domain

				assert_eq(first, second,
					"same ssid yields same mobility_domain regardless of radio")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes bss_transition from vap.bss_transition",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bss_transition = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_transition, "1", "bss_transition enabled")
				assert_eq(s.ieee80211v, nil, "deprecated ieee80211v option never written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes bss_transition=0 (explicit off), not omitted",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bss_transition = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_transition, "0", "bss_transition explicitly disabled")
			end)
		end
	},
	{
		name = "ucihelper: apply_config omits bss_transition when absent from the vap",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_transition, nil, "no bss_transition option written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes dtim_period from vap.dtim_period",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", dtim_period = 3},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.dtim_period, "3", "custom dtim_period written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config omits dtim_period when absent (Auto DTIM)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.dtim_period, nil, "no dtim_period option written -- leaves hostapd default")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes ieee80211w from vap.pmf (enabled/optional)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", pmf_status = "enabled", pmf_mode = 1},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.ieee80211w, "1", "PMF optional -> ieee80211w=1")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes ieee80211w=2 for PMF required",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa3",
						 x_passphrase = "hunter22", pmf_status = "enabled", pmf_mode = 2},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.ieee80211w, "2", "PMF required -> ieee80211w=2")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes explicit ieee80211w=0 when PMF disabled",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", pmf_status = "disabled", pmf_mode = 0},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.ieee80211w, "0", "PMF disabled -> explicit ieee80211w=0")
			end)
		end
	},
	{
		name = "ucihelper: apply_config omits ieee80211w when no pmf block present",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.ieee80211w, nil, "no pmf -> ieee80211w unset")
			end)
		end
	},
	{
		name = "ucihelper: get_ifname_for_vap matches the VAP by SSID, not radio position",
		fn = function()
			local orig = ucihelper._popen
			ucihelper._popen = function()
				return '{"radio0":{"interfaces":['
					.. '{"ifname":"wlan0","config":{"ssid":"corp"}},'
					.. '{"ifname":"wlan0-1","config":{"ssid":"guest"}}]}}'
			end
			local corp  = ucihelper.get_ifname_for_vap("radio0", "corp")
			local guest = ucihelper.get_ifname_for_vap("radio0", "guest")
			local miss  = ucihelper.get_ifname_for_vap("radio0", "nosuch")
			ucihelper._popen = orig
			assert_eq(corp, "wlan0", "first VAP resolved by its SSID")
			assert_eq(guest, "wlan0-1", "second VAP resolved by its SSID")
			-- Ambiguous: two interfaces, neither matching. Guessing would apply
			-- one SSID's filter to another.
			assert_eq(miss, nil, "no guess when the SSID is absent and >1 candidate")
		end
	},
	{
		name = "ucihelper: get_ifname_for_vap falls back to a radio's only interface",
		fn = function()
			local orig = ucihelper._popen
			-- No config.ssid reported at all -- but with a single VAP on the
			-- radio there is no other interface it could be.
			ucihelper._popen = function()
				return '{"radio0":{"interfaces":[{"ifname":"wlan0"}]}}'
			end
			local got = ucihelper.get_ifname_for_vap("radio0", "corp")
			ucihelper._popen = orig
			assert_eq(got, "wlan0", "unambiguous single interface is used")
		end
	},
	{
		name = "ucihelper: wlanconf_ifnames lists the live netdevs of the named WLANs, enabled only",
		fn = function()
			with_ucihelper(function(db)
				local mock = ucihelper._uci.cursor()
				local function iface(name, dev, ssid, id, disabled)
					mock:set("wireless", name, "wifi-iface")
					mock:set("wireless", name, "device", dev)
					mock:set("wireless", name, "ssid", ssid)
					if id then mock:set("wireless", name, "openuf_wlanconf_id", id) end
					if disabled then mock:set("wireless", name, "disabled", "1") end
				end
				iface("openuf_radio0_guest", "radio0", "Guest", "w1")
				iface("openuf_radio1_guest", "radio1", "Guest", "w1")
				iface("openuf_radio0_home", "radio0", "Home", "w2")
				iface("openuf_radio0_off", "radio0", "Off", "w1", true)
				iface("default_radio0", "radio0", "OpenWrt")
				ucihelper.get_ifnames_for_vap = function(radio, ssid)
					if ssid == "Guest" then return {radio == "radio0" and "phy0-ap1" or "phy1-ap1"} end
					return {"phy0-ap0"}
				end
				local got = ucihelper.wlanconf_ifnames({w1 = true})
				assert_eq(#got, 2, "both radios of the guest WLAN, not the disabled one or the others")
				assert_eq(got[1].ifname .. "/" .. got[1].ssid, "phy0-ap1/Guest", "first")
				assert_eq(got[2].ifname, "phy1-ap1", "second")
				assert_eq(#ucihelper.wlanconf_ifnames({}), 0, "no ids: nothing")
				assert_eq(#ucihelper.wlanconf_ifnames(nil), 0, "nil: nothing")
			end)
		end
	},
	{
		name = "ucihelper: schedule_vaps reads back each enabled scheduled WLAN's BSS netdevs and lines",
		fn = function()
			with_ucihelper(function(db)
				local mock = ucihelper._uci.cursor()
				local function iface(name, ssid, id, sched, disabled)
					mock:set("wireless", name, "wifi-iface")
					mock:set("wireless", name, "device", "radio0")
					mock:set("wireless", name, "ssid", ssid)
					if id then mock:set("wireless", name, "openuf_wlanconf_id", id) end
					if sched then mock:set("wireless", name, "openuf_schedule", sched) end
					if disabled then mock:set("wireless", name, "disabled", "1") end
				end
				iface("openuf_radio0_kids", "Kids", "w1", "0=00:00-23:59 1=07:00-21:00")
				iface("openuf_radio0_home", "Home", "w2")
				iface("openuf_radio0_off", "Off", "w3", "0=00:00-23:59", true)
				iface("default_radio0", "OpenWrt", nil, "0=00:00-23:59")
				iface("openuf_radio0_gone", "Gone", "w4", "0=00:00-23:59")
				local orig = ucihelper.get_ifnames_for_vap
				ucihelper._vlan_parent["phy0-ap1-10"] = "phy0-ap1"
				ucihelper.get_ifnames_for_vap = function(_, ssid)
					if ssid == "Kids" then return {"phy0-ap1", "phy0-ap2", "phy0-ap1-10"} end
					if ssid == "Gone" then return {} end
					return {"phy0-ap0"}
				end
				local ok, err = pcall(function()
					local got = ucihelper.schedule_vaps()
					assert_eq(#got, 1, "only the enabled openUF WLAN with a schedule that is live")
					assert_eq(table.concat(got[1].ifnames, " "), "phy0-ap1 phy0-ap2",
						"its BSS and OWE netdevs, not a PPSK VLAN netdev")
					assert_eq(table.concat(got[1].lines, " "), "0=00:00-23:59 1=07:00-21:00", "its lines")
				end)
				ucihelper.get_ifnames_for_vap = orig
				ucihelper._vlan_parent["phy0-ap1-10"] = nil
				if not ok then error(err, 0) end
			end)
		end
	},
	{
		name = "ucihelper: apply_config records the blocker on the section and reconciles nft",
		fn = function()
			with_ucihelper(function(db)
				local got
				ucihelper._bcfilter = {reconcile = function(rules) got = rules end}
				-- get_ifnames_for_vap goes through _popen, stubbed to "" by the
				-- harness, so resolve it directly here instead.
				local orig = ucihelper.get_ifnames_for_vap
				ucihelper.get_ifnames_for_vap = function(radio, ssid)
					if radio == "radio0" and ssid == "corp" then return {"wlan0"} end
					return {}
				end
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bcfilt_enabled = true,
						 bcfilt_macs = {"01:00:5e:00:00:fb", "aa:bb:cc:dd:ee:ff"}},
					},
				}
				ucihelper.apply_config(resp, nil)
				ucihelper.get_ifnames_for_vap = orig
				ucihelper._bcfilter = nil

				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.openuf_bcfilt, "1", "blocker state recorded in UCI")
				assert_eq(s.openuf_bcfilt_macs, "01:00:5e:00:00:fb aa:bb:cc:dd:ee:ff",
					"allow-list recorded in UCI")
				assert_eq(#got, 1, "one nft rule reconciled")
				assert_eq(got[1].ifname, "wlan0", "rule targets the vap's own netdev")
				assert_eq(#got[1].macs, 2, "both allow-listed MACs carried through")
			end)
		end
	},
	{
		name = "ucihelper: Aggressive suppression carries the bypass types through to nft",
		fn = function()
			with_ucihelper(function(db)
				local got
				ucihelper._bcfilter = {reconcile = function(rules) got = rules end}
				local orig = ucihelper.get_ifnames_for_vap
				ucihelper.get_ifnames_for_vap = function(radio, ssid)
					if radio == "radio0" and ssid == "corp" then return {"wlan0"} end
					return {}
				end
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22", bcfilt_enabled = true,
					 mcast_suppressor = true,
					 bcfilt_macs = {"00:00:5e:00:53:01"},
					 bcfilt_bypass = {DHCPV4 = true, ARP = true}},
				}}, nil)
				ucihelper.get_ifnames_for_vap = orig
				ucihelper._bcfilter = nil

				local s = db.wireless.openuf_radio0_corp
				-- Stamped sorted, so the startup reapply rebuilds the identical
				-- ruleset and `uci show` reads the same twice.
				assert_eq(s.openuf_bcfilt_bypass, "ARP DHCPV4", "bypass types recorded sorted")
				assert_eq(s.openuf_mcast_suppress, "1", "suppression recorded")
				assert_eq(#got, 1, "one rule")
				assert_eq(got[1].bypass.ARP, true, "ARP reaches bcfilter")
				assert_eq(got[1].bypass.DHCPV4, true, "DHCPv4 reaches bcfilter")
				assert_eq(got[1].limit, nil, "Aggressive blocks, it does not rate-limit")
			end)
		end
	},
	{
		name = "ucihelper: Conservative suppression reconciles a rate limit, not a block",
		fn = function()
			with_ucihelper(function(db)
				local got
				ucihelper._bcfilter = {reconcile = function(rules) got = rules end}
				local orig = ucihelper.get_ifnames_for_vap
				ucihelper.get_ifnames_for_vap = function(radio, ssid)
					if radio == "radio0" and ssid == "corp" then return {"wlan0"} end
					return {}
				end
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22", mcast_suppressor = true},
				}}, nil)
				ucihelper.get_ifnames_for_vap = orig
				ucihelper._bcfilter = nil

				assert_eq(db.wireless.openuf_radio0_corp.openuf_mcast_suppress, "1",
					"recorded on")
				assert_eq(#got, 1, "one rule")
				assert_eq(got[1].limit, true, "and it is the rate ceiling")
				assert_eq(got[1].macs, nil, "no allow-list is involved")
			end)
		end
	},
	{
		name = "ucihelper: a shrunk allow-list or withdrawn bypass list leaves no stamp behind",
		fn = function()
			-- These options are the ONLY record reapply_runtime_rules has, so a
			-- stale one would come back after a reboot as rules the admin had
			-- just removed. What prevents it is that apply_config wlan_clear()s
			-- every openuf_ section and rebuilds it, rather than any delete here
			-- -- which is worth pinning, since it is what lets the stamps above
			-- be written conditionally.
			with_ucihelper(function(db)
				local orig = ucihelper.get_ifnames_for_vap
				ucihelper.get_ifnames_for_vap = function() return {"wlan0"} end
				ucihelper._bcfilter = {reconcile = function() end}
				local function push(vap) ucihelper.apply_config(
					{radio_table = {}, vap_table = {vap}}, nil) end

				push({ssid = "corp", radio = "radio0", security = "wpa2",
					x_passphrase = "hunter22", bcfilt_enabled = true,
					bcfilt_macs = {"00:00:5e:00:53:01"},
					bcfilt_bypass = {ARP = true}})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.openuf_bcfilt_macs, "00:00:5e:00:53:01", "stamped first")
				assert_eq(s.openuf_bcfilt_bypass, "ARP", "stamped first")

				push({ssid = "corp", radio = "radio0", security = "wpa2",
					x_passphrase = "hunter22", bcfilt_enabled = true})
				s = db.wireless.openuf_radio0_corp
				assert_eq(s.openuf_bcfilt_macs, nil, "emptied allow-list is removed")
				assert_eq(s.openuf_bcfilt_bypass, nil, "withdrawn bypass types are removed")
				assert_eq(s.openuf_bcfilt, "1", "the control itself is untouched")

				ucihelper.get_ifnames_for_vap = orig
				ucihelper._bcfilter = nil
			end)
		end
	},
	{
		name = "ucihelper: reapply_runtime_rules rebuilds both suppression modes from UCI",
		fn = function()
			with_ucihelper(function()
				local c = ucihelper._uci.cursor()
				for _, v in ipairs({{"corp", "1", "ARP DHCPV4 DHCPV6 NSNA", "1"},
						{"iot", "0", nil, "1"}}) do
					local sec = "openuf_radio0_" .. v[1]
					c:set("wireless", sec, "wifi-iface")
					c:set("wireless", sec, "device", "radio0")
					c:set("wireless", sec, "ssid", v[1])
					c:set("wireless", sec, "openuf_bcfilt", v[2])
					if v[3] then c:set("wireless", sec, "openuf_bcfilt_bypass", v[3]) end
					c:set("wireless", sec, "openuf_mcast_suppress", v[4])
				end
				local bc
				ucihelper._bcfilter = {reconcile = function(r) bc = r end}
				ucihelper.get_ifnames_for_vap = function(_, ssid)
					if ssid == "corp" then return {"wlan0"} end
					if ssid == "iot" then return {"wlan1"} end
					return {}
				end

				ucihelper.reapply_runtime_rules()

				local by = {}
				for _, r in ipairs(bc) do by[r.ifname] = r end
				assert_eq(by.wlan0.limit, nil, "the Aggressive VAP still blocks")
				assert_eq(by.wlan0.bypass.NSNA, true, "with its bypass types restored")
				assert_eq(by.wlan1.limit, true, "the Conservative VAP rate-limits")
			end)
		end
	},
	{
		name = "ucihelper: DNS Assistance is stamped, handed to dnsassist per netdev, and rebuilt from the stamps",
		fn = function()
			with_ucihelper(function(db)
				local got
				ucihelper._dnsassist = {reconcile = function(rules) got = rules end}
				ucihelper.get_ifnames_for_vap = function(radio, ssid)
					if ssid == "corp" then return {"wlan0"} end
					if ssid == "iot" then return {"wlan1"} end
					return {}
				end
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2", x_passphrase = "hunter22",
					 dns_assist = {servers = {"198.51.100.7", "198.51.100.8"}}},
					{ssid = "iot", radio = "radio0", security = "wpa2", x_passphrase = "hunter22",
					 dns_assist = {}},
					{ssid = "plain", radio = "radio0", security = "wpa2", x_passphrase = "hunter22"},
				}}, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.openuf_dns_assist, "1", "recorded on")
				assert_eq(s.openuf_dns_servers, "198.51.100.7 198.51.100.8", "Manual servers, in order")
				assert_eq(db.wireless.openuf_radio0_iot.openuf_dns_servers, nil, "Auto has no servers")
				assert_eq(db.wireless.openuf_radio0_plain.openuf_dns_assist, nil, "Off leaves no stamp")
				local by = {}
				for _, r in ipairs(got) do by[r.ifname] = r end
				assert_eq(#got, 2, "only the two WLANs that asked")
				assert_eq(by.wlan0.servers[2], "198.51.100.8", "servers reach dnsassist")
				assert_nil(by.wlan1.servers, "Auto reaches it as nil")

				-- The startup reapply rebuilds the identical rules from the stamps.
				got = nil
				ucihelper.reapply_runtime_rules()
				by = {}
				for _, r in ipairs(got) do by[r.ifname] = r end
				assert_eq(#got, 2, "same two after a reboot")
				assert_eq(by.wlan0.servers[1], "198.51.100.7", "Manual restored")
				assert_nil(by.wlan1.servers, "Auto restored")
				ucihelper._dnsassist = nil
			end)
		end
	},
	{
		name = "ucihelper: DNS Assistance off still reconciles, so the previous redirect is torn down",
		fn = function()
			with_ucihelper(function()
				local got
				ucihelper._dnsassist = {reconcile = function(rules) got = rules end}
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2", x_passphrase = "hunter22"},
				}}, nil)
				ucihelper._dnsassist = nil
				assert_not_nil(got, "reconcile called")
				assert_eq(#got, 0, "with no rules")
			end)
		end
	},
	{
		name = "ucihelper: apply_config reconciles an empty ruleset when the blocker is off",
		fn = function()
			with_ucihelper(function(db)
				-- Must still reconcile: turning the control off has to tear the
				-- previous ruleset down, not leave it silently in force.
				local got
				ucihelper._bcfilter = {reconcile = function(rules) got = rules end}
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bcfilt_enabled = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				ucihelper._bcfilter = nil
				assert_eq(db.wireless.openuf_radio0_corp.openuf_bcfilt, "0", "recorded off")
				assert_true(got ~= nil, "reconcile still called")
				assert_eq(#got, 0, "no rules")
			end)
		end
	},
	{
		-- A1: the blocker is live KERNEL state (nftables) with no UCI option
		-- OpenWrt applies. A reboot discards it, and the controller never
		-- re-pushes: cfgversion matches on the first inform, so the reply is a
		-- noop with no system_cfg and apply_config never runs again. The
		-- openuf_bcfilt* stamps are the only record of what was configured.
		name = "ucihelper: reapply_runtime_rules rebuilds the blocker from UCI",
		fn = function()
			with_ucihelper(function()
				local c = ucihelper._uci.cursor()
				c:set("wireless", "openuf_radio0_corp", "wifi-iface")
				c:set("wireless", "openuf_radio0_corp", "device", "radio0")
				c:set("wireless", "openuf_radio0_corp", "ssid", "corp")
				c:set("wireless", "openuf_radio0_corp", "openuf_bcfilt", "1")
				c:set("wireless", "openuf_radio0_corp", "openuf_bcfilt_macs",
					"01:00:5e:00:00:fb aa:bb:cc:dd:ee:ff")
				c:set("wireless", "openuf_radio0_corp", "openuf_ratelimit_down", "33000")
				c:set("wireless", "openuf_radio0_corp", "openuf_ratelimit_up", "17000")
				local bc
				ucihelper._bcfilter = {reconcile = function(r) bc = r end}
				ucihelper.get_ifnames_for_vap = function(radio, ssid)
					if radio == "radio0" and ssid == "corp" then return {"wlan0"} end
					return {}
				end

				local n = ucihelper.reapply_runtime_rules()

				assert_eq(n, 1, "one managed vap found")
				assert_eq(#bc, 1, "the blocker ruleset is rebuilt")
				assert_eq(bc[1].ifname, "wlan0", "on the vap's own netdev")
				assert_eq(#bc[1].macs, 2, "both allow-listed MACs come back")
				assert_eq(bc[1].macs[1], "01:00:5e:00:00:fb", "in the order recorded")
			end)
		end
	},
	{
		name = "ucihelper: reapply_runtime_rules leaves unmanaged and disabled sections alone",
		fn = function()
			with_ucihelper(function()
				local c = ucihelper._uci.cursor()
				-- Hand-configured SSID: openUF never provisioned it and must
				-- not shape or filter it.
				c:set("wireless", "homelab", "wifi-iface")
				c:set("wireless", "homelab", "device", "radio0")
				c:set("wireless", "homelab", "ssid", "homelab")
				c:set("wireless", "homelab", "openuf_ratelimit_down", "1000")
				-- Managed but switched off: the reload that disabled it took
				-- its netdev, and every qdisc and nft rule naming it went too.
				c:set("wireless", "openuf_radio0_old", "wifi-iface")
				c:set("wireless", "openuf_radio0_old", "device", "radio0")
				c:set("wireless", "openuf_radio0_old", "ssid", "old")
				c:set("wireless", "openuf_radio0_old", "disabled", "1")
				c:set("wireless", "openuf_radio0_old", "openuf_bcfilt", "1")
				local bc
				ucihelper._bcfilter = {reconcile = function(r) bc = r end}
				ucihelper.get_ifnames_for_vap = function() return {"wlan0"} end

				assert_eq(ucihelper.reapply_runtime_rules(), 0, "neither section qualifies")
				-- Still reconciled, with nothing: it rebuilds from scratch, so
				-- an empty list is what tears a stale ruleset down.
				assert_true(bc ~= nil, "still reconciled")
				assert_eq(#bc, 0, "no blocker rules")
			end)
		end
	},
	{
		name = "ucihelper: reapply_runtime_rules skips a vap whose netdev cannot be resolved",
		fn = function()
			with_ucihelper(function()
				local c = ucihelper._uci.cursor()
				c:set("wireless", "openuf_radio0_corp", "wifi-iface")
				c:set("wireless", "openuf_radio0_corp", "device", "radio0")
				c:set("wireless", "openuf_radio0_corp", "ssid", "corp")
				c:set("wireless", "openuf_radio0_corp", "openuf_bcfilt", "1")
				local bc
				ucihelper._bcfilter = {reconcile = function(r) bc = r end}
				-- Radio down, wifi not up yet, no ubus: all ordinary, and a
				-- rule with a nil ifname would be worse than no rule.
				ucihelper.get_ifnames_for_vap = function() return {} end
				assert_eq(ucihelper.reapply_runtime_rules(), 0, "unresolvable vap is skipped")
				assert_eq(#bc, 0, "no rule is built without a netdev name")
			end)
		end
	},
	{
		name = "ucihelper: ifname_isolation says for each netdev netifd lists whether it isolates clients",
		fn = function()
			with_ucihelper(function()
				ucihelper._popen = function(cmd)
					if cmd:find("hostapd bss_info", 1, true) then
						return '{"owe_transition_ifname":"phy1-ap9"}'
					end
					return [[{
					"radio0": {"up": true, "interfaces": [
						{"ifname": "phy0-ap0", "config": {"isolate": true}},
						{"ifname": "phy0-ap1", "config": {"isolate": false}},
						{"ifname": "phy0-ap2", "config": {}},
						{"config": {"isolate": true}}]},
					"radio1": {"up": true, "interfaces": [
						{"ifname": "phy1-ap0", "config": {"isolate": "1"}},
						{"ifname": "phy1-ap1", "config": {"isolate": 1}},
						{"ifname": "phy1-ap2", "config": {"ap_isolate": true}},
						{"ifname": "phy1-ap3", "config": {"isolate": true, "owe_transition": true}}]}}]]
				end
				local got = ucihelper.ifname_isolation()
				local rows = {}
				for k, v in pairs(got) do rows[#rows + 1] = k .. "=" .. tostring(v) end
				table.sort(rows)
				assert_eq(table.concat(rows, " "),
					"phy0-ap0=true phy0-ap1=false phy0-ap2=false phy1-ap0=true phy1-ap1=true "
					.. "phy1-ap2=true phy1-ap3=true phy1-ap9=true",
					"every listed netdev, the Enhanced Open peer included; an unlisted one is absent")
				ucihelper._popen = function() return "" end
				assert_eq(ucihelper.ifname_isolation(), nil, "no answer")
			end)
		end
	},
	{
		name = "ucihelper: settled_radios lists the radios netifd finished setting up",
		fn = function()
			with_ucihelper(function()
				-- The fields netifd's wireless-device.uc status() reports.
				ucihelper._popen = function() return [[{
					"radio1": {"up": true, "pending": false, "interfaces": []},
					"radio0": {"up": true, "pending": false, "interfaces": []},
					"radio2": {"up": false, "pending": false, "interfaces": []}}]] end
				local r, p = ucihelper.settled_radios()
				assert_eq(r, "radio0 radio1", "up radios, sorted; a down one is left out")
				assert_eq(p, false, "nothing pending")
				ucihelper._popen = function() return [[{
					"radio0": {"up": true, "pending": false},
					"radio1": {"up": false, "pending": true}}]] end
				r, p = ucihelper.settled_radios()
				assert_eq(r, "radio0", "a radio being set up is not settled")
				assert_eq(p, true, "and says so")
				ucihelper._popen = function() return "" end
				r, p = ucihelper.settled_radios()
				assert_eq(r, "", "no answer: nothing settled")
				assert_eq(p, false, "and nothing known to be pending")
			end)
		end
	},
	{
		-- netifd brings a reloaded radio up asynchronously and lists its VAPs
		-- with no netdev until hostapd has them, so the ruleset apply_config
		-- builds right after `wifi reload` misses them. The heartbeat adds them
		-- once netifd says the radio is up, and stays quiet otherwise.
		name = "ucihelper: blocker_resync adds the VAPs of a radio netifd finished after the push",
		fn = function()
			with_ucihelper(function()
				local function status(r0, ifname)
					return '{"radio0": {"up": ' .. (r0 == "up" and "true" or "false")
						.. ', "pending": ' .. (r0 == "setup" and "true" or "false")
						.. ', "interfaces": [{"section": "openuf_radio0_corp", '
						.. '"config": {"ssid": "corp", "mode": "ap"}'
						.. (ifname and (', "ifname": "' .. ifname .. '"') or "") .. '}]}}'
				end
				local live, calls = status("setup", nil), 0
				ucihelper._popen = function(cmd)
					if cmd:find("network.wireless status", 1, true) then calls = calls + 1 end
					return live
				end
				-- Counted from the reload on: what apply_config read before it
				-- is not what the rules are built from.
				ucihelper._run_cmd = function(cmd)
					if cmd == "wifi reload" then calls = 0 end
					return true
				end
				local builds = {}
				ucihelper._bcfilter = {reconcile = function(r) builds[#builds + 1] = r end}

				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22", bcfilt_enabled = true},
				}}, nil)
				assert_eq(#builds, 1, "built after the reload")
				assert_eq(#builds[1], 0, "with no rule: the radio is still being set up")
				assert_eq(calls, 1, "the netdevs and the settled radios share one netifd answer")
				assert_eq(ucihelper._ws_pass, false, "apply_config closes the pass it opened")

				local function tick()
					ucihelper.begin_pass()
					local r = ucihelper.blocker_resync()
					ucihelper.end_pass()
					return r
				end
				assert_eq(silently_ret(tick), false, "still pending: wait")
				live = status("up", "phy0-ap0")
				assert_eq(silently_ret(tick), true, "radio up: rebuild")
				assert_eq(#builds, 2, "one more build")
				assert_eq(builds[2][1] and builds[2][1].ifname, "phy0-ap0", "now on the VAP's netdev")
				calls = 0
				assert_eq(silently_ret(tick), false, "settled and unchanged: nothing to do")
				assert_eq(calls, 1, "for one netifd answer, the one the heartbeat reads anyway")
				assert_eq(#builds, 2, "no rebuild")
			end)
		end
	},
	{
		-- A reload under way takes its radio's netdev names away until netifd
		-- marks it up: a rebuild then would drop that radio's rules for the
		-- seconds the setup takes, and build them again after.
		name = "ucihelper: blocker_resync waits while a radio is being set up",
		fn = function()
			with_ucihelper(function()
				local live = '{"radio0": {"up": true, "pending": false}, '
					.. '"radio1": {"up": true, "pending": false}}'
				ucihelper._popen = function() return live end
				ucihelper.get_ifnames_for_vap = function(radio) return {radio .. "-ap"} end
				local builds = 0
				ucihelper._bcfilter = {reconcile = function() builds = builds + 1 end}
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "a", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22", bcfilt_enabled = true},
					{ssid = "b", radio = "radio1", security = "wpa2",
					 x_passphrase = "hunter22", bcfilt_enabled = true},
				}}, nil)
				assert_eq(ucihelper._bcfilt_radios, "radio0 radio1", "built on both")
				live = '{"radio0": {"up": true, "pending": false}, '
					.. '"radio1": {"up": false, "pending": true}}'
				assert_eq(silently_ret(ucihelper.blocker_resync), false, "radio1 pending: wait")
				assert_eq(builds, 1, "no rebuild mid-setup")
				live = '{"radio0": {"up": true, "pending": false}, '
					.. '"radio1": {"up": true, "pending": false}}'
				assert_eq(silently_ret(ucihelper.blocker_resync), false,
					"back up on the same set: nothing to do")
			end)
		end
	},
	{
		name = "ucihelper: blocker_resync does nothing while no WLAN asks for the blocker",
		fn = function()
			with_ucihelper(function()
				local calls = 0
				ucihelper._popen = function() calls = calls + 1; return "" end
				local builds = 0
				ucihelper._bcfilter = {reconcile = function() builds = builds + 1 end}
				ucihelper.get_ifnames_for_vap = function() return {} end
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22", bcfilt_enabled = false},
				}}, nil)
				calls = 0
				ucihelper._popen = function()
					calls = calls + 1
					return '{"radio0": {"up": true, "pending": false}}'
				end
				assert_eq(ucihelper.blocker_resync(), false, "nothing wanted")
				assert_eq(calls, 0, "and netifd is not even asked")
				assert_eq(builds, 1, "only apply_config's own build")
			end)
		end
	},
	{
		-- At boot the daemon can start before netifd has brought wireless up:
		-- the startup reapply finds every netdev missing, and the stamps say a
		-- WLAN wants the blocker, so the heartbeat builds it once the radio is up.
		name = "ucihelper: the startup reapply on unsettled wireless is completed by blocker_resync",
		fn = function()
			with_ucihelper(function()
				local c = ucihelper._uci.cursor()
				c:set("wireless", "openuf_radio0_iot", "wifi-iface")
				c:set("wireless", "openuf_radio0_iot", "device", "radio0")
				c:set("wireless", "openuf_radio0_iot", "ssid", "iot")
				c:set("wireless", "openuf_radio0_iot", "openuf_mcast_suppress", "1")
				local live = '{"radio0": {"up": false, "pending": false, "interfaces": []}}'
				ucihelper._popen = function() return live end
				local resolved = {}
				ucihelper.get_ifnames_for_vap = function() return resolved end
				local builds = {}
				ucihelper._bcfilter = {reconcile = function(r) builds[#builds + 1] = r end}
				assert_eq(ucihelper.reapply_runtime_rules(), 0, "nothing resolvable at boot")
				assert_eq(silently_ret(ucihelper.blocker_resync), false, "radio still down")
				live = '{"radio0": {"up": true, "pending": false, "interfaces": []}}'
				resolved = {"phy0-ap0"}
				assert_eq(silently_ret(ucihelper.blocker_resync), true, "radio up: rebuild")
				assert_eq(builds[2][1].limit, true, "the Conservative rule is built")
				assert_eq(silently_ret(ucihelper.blocker_resync), false, "once")
			end)
		end
	},
	{
		name = "ucihelper: apply_config issues wifi reload BEFORE the bcfilter reconcile",
		fn = function()
			-- The ordering is load-bearing: the blocker resolves live netdev
			-- names that only exist after netifd brings the interfaces back
			-- up. Reconciling first would resolve nothing and silently skip
			-- every rule. Record shell commands and reconcile calls into ONE
			-- ordered list to pin the sequence.
			with_ucihelper(function(db, cmds)
				ucihelper._bcfilter = {reconcile = function()
					cmds[#cmds + 1] = "<bcfilter.reconcile>" end}
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local pos = {}
				for i, c in ipairs(cmds) do
					if c:find("wifi reload", 1, true) then pos.reload = pos.reload or i end
					if c == "<bcfilter.reconcile>" then pos.bcf = i end
				end
				assert_true(pos.reload ~= nil, "wifi reload issued")
				assert_true(pos.bcf ~= nil and pos.reload < pos.bcf,
					"bcfilter reconciled after the reload")
			end)
		end
	},
	{
		-- WiFi Speed Limit is per client, so it is applied every heartbeat
		-- from the stations build_json lists (inform._shaper_resync); the
		-- WLAN's limit reaches it on the vap row, from the stamps, and never
		-- leaves the device.
		name = "ucihelper: get_vap_table carries the WLAN's speed limit from its stamps",
		fn = function()
			with_ucihelper(function()
				seed_radios()
				local c = ucihelper._uci.cursor()
				c:set("wireless", "openuf_radio0_corp", "wifi-iface")
				c:set("wireless", "openuf_radio0_corp", "device", "radio0")
				c:set("wireless", "openuf_radio0_corp", "ssid", "corp")
				c:set("wireless", "openuf_radio0_corp", "openuf_wlanconf_id", "abc")
				c:set("wireless", "openuf_radio0_corp", "openuf_ratelimit_down", "33000")
				c:set("wireless", "openuf_radio0_corp", "openuf_ratelimit_up", "17000")
				c:set("wireless", "openuf_radio0_iot", "wifi-iface")
				c:set("wireless", "openuf_radio0_iot", "device", "radio0")
				c:set("wireless", "openuf_radio0_iot", "ssid", "iot")
				c:set("wireless", "openuf_radio0_iot", "openuf_wlanconf_id", "def")
				local by = {}
				for _, v in ipairs(ucihelper.get_vap_table()) do by[v.essid] = v end
				assert_eq(by.corp.ratelimit_down, 33000, "download kbps, as a number")
				assert_eq(by.corp.ratelimit_up, 17000, "upload kbps")
				assert_nil(by.iot.ratelimit_down, "no stamp: no limit")
				assert_nil(by.iot.ratelimit_up)
			end)
		end
	},
	{
		name = "ucihelper: rf_config and apply_config commit the wireless config",
		fn = function()
			-- The mock db is always-live, so a dropped cursor:commit is
			-- invisible to every value assertion -- on a real device it
			-- strands the whole push in the uncommitted cursor. The counter
			-- is the only signal.
			with_ucihelper(function(db, cmds, commits)
				seed_radios()
				ucihelper.rf_config("radio0", "HT40", 6, 20)
				assert_eq(commits.wireless, 1, "rf_config commits wireless")
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_true((commits.wireless or 0) >= 2,
					"apply_config commits wireless before the wifi reload")
			end)
		end
	},
	{
		name = "ucihelper: derive_rates makes the floor the sole basic rate",
		fn = function()
			local r = ucihelper.derive_rates(12000, false, false)
			assert_eq(#r.basic_rate, 1, "exactly one basic rate")
			assert_eq(r.basic_rate[1], 12000, "the floor itself is the basic rate")
			assert_eq(r.legacy_rates, "0", "CCK excluded -> legacy_rates off")
			assert_eq(r.supported_rates, nil, "supported_rates untouched without drop_below")
		end
	},
	{
		name = "ucihelper: derive_rates drops rates below the floor when asked",
		fn = function()
			local r = ucihelper.derive_rates(12000, false, true)
			assert_eq(r.supported_rates[1], 12000, "advertised set starts at the floor")
			assert_eq(r.supported_rates[#r.supported_rates], 54000, "and runs to the top")
			for _, rate in ipairs(r.supported_rates) do
				assert_true(rate >= 12000, "no advertised rate below the floor")
			end
		end
	},
	{
		name = "ucihelper: derive_rates keeps CCK rates on the ladder when allowed",
		fn = function()
			local r = ucihelper.derive_rates(1000, true, true)
			assert_eq(r.supported_rates[1], 1000, "1 Mbps CCK retained")
			assert_eq(r.legacy_rates, "1", "legacy rates allowed")
		end
	},
	{
		name = "ucihelper: derive_rates returns nil rather than an empty rate list",
		fn = function()
			-- A floor above every rate on the ladder would otherwise produce an
			-- empty basic_rate and leave hostapd unable to start the BSS.
			assert_eq(ucihelper.derive_rates(99000, true, true), nil, "no rates -> nil")
			assert_eq(ucihelper.derive_rates(nil, true, true), nil, "no floor -> nil")
		end
	},
	{
		name = "ucihelper: apply_config writes radio-level rates from a vap's minrate_data",
		fn = function()
			with_ucihelper(function(db)
				seed_radios()
				local resp = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 12000,
						 minrate_cck = false, beacon_rate = 12000,
						 minrate_below_disable = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				local r = db.wireless.radio0
				assert_eq(r.basic_rate[1], "12000", "floor written as the basic rate")
				assert_eq(r.legacy_rates, "0", "CCK off")
				-- beacon_rate is the one option OpenWrt does NOT divide by 100.
				assert_eq(r.beacon_rate, "120", "12000 kb/s -> 120 (100-kbps units)")
			end)
		end
	},
	{
		name = "ucihelper: apply_config takes the lowest floor across VAPs on one radio",
		fn = function()
			with_ucihelper(function(db)
				seed_radios()
				-- Two WLANs share radio0 with different floors. Applying the
				-- stricter 12 Mbps would lock out clients the 1 Mbps WLAN is
				-- meant to admit, so the permissive floor has to win.
				local resp = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "fast", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 12000,
						 minrate_cck = false, minrate_below_disable = true},
						{ssid = "iot", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 1000,
						 minrate_cck = true, minrate_below_disable = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				local r = db.wireless.radio0
				assert_eq(r.basic_rate[1], "1000", "lowest floor wins")
				assert_eq(r.legacy_rates, "1", "CCK allowed because one WLAN allows it")
				assert_eq(r.supported_rates, nil, "not all WLANs asked to drop lower rates")
			end)
		end
	},
	{
		name = "ucihelper: apply_config leaves radio rates alone when no VAP has a floor",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local r = db.wireless.radio0 or {}
				assert_eq(r.basic_rate, nil, "no basic_rate written")
				assert_eq(r.legacy_rates, nil, "no legacy_rates written")
				assert_eq(r.beacon_rate, nil, "no beacon_rate written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config tears down rate options when Minimum Data Rate is turned off",
		fn = function()
			-- The wire signals "control off" by omitting every minrate_* key,
			-- so the off-push arrives with no floor on any VAP. Before the
			-- fix that meant rates=nil -> skip -> the old basic_rate kept
			-- excluding slow clients forever.
			with_ucihelper(function(db)
				seed_radios()
				local on = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 12000,
						 minrate_cck = false, beacon_rate = 12000,
						 minrate_below_disable = true},
					},
				}
				ucihelper.apply_config(on, nil)
				assert_eq(db.wireless.radio0.openuf_rates, "1", "managed section marked")
				assert_eq(db.wireless.radio0.basic_rate[1], "12000", "floor applied")

				local off = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(off, nil)
				local r = db.wireless.radio0
				assert_eq(r.basic_rate, nil, "basic_rate torn down")
				assert_eq(r.supported_rates, nil, "supported_rates torn down")
				assert_eq(r.legacy_rates, nil, "legacy_rates torn down")
				assert_eq(r.beacon_rate, nil, "beacon_rate torn down")
				assert_eq(r.openuf_rates, nil, "marker removed")
			end)
		end
	},
	{
		name = "ucihelper: apply_config never touches hand-tuned rates on an unmarked radio",
		fn = function()
			-- A user's own basic_rate in /etc/config/wireless, never written
			-- by openUF (no openuf_rates marker), must survive a floor-less
			-- push -- absent-when-off is indistinguishable from never-managed
			-- without the marker, so only marked sections are torn down.
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "basic_rate", {6000})
				local resp = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.radio0.basic_rate[1], "6000",
					"hand-tuned basic_rate preserved on an unmarked section")
			end)
		end
	},
	{
		name = "ucihelper: apply_config drops supported_rates when only the drop-below sub-toggle reverts",
		fn = function()
			-- The sub-toggle can turn off while the floor stays on: the next
			-- push has minrate_data but no drop-below. supported_rates from
			-- the stricter earlier push must be deleted, not skipped.
			with_ucihelper(function(db)
				seed_radios()
				local strict = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 12000,
						 minrate_cck = false, minrate_below_disable = true},
					},
				}
				ucihelper.apply_config(strict, nil)
				assert_true(db.wireless.radio0.supported_rates ~= nil, "strict push trims the advertised set")

				local relaxed = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 12000,
						 minrate_cck = false, minrate_below_disable = false},
					},
				}
				ucihelper.apply_config(relaxed, nil)
				local r = db.wireless.radio0
				assert_eq(r.supported_rates, nil, "supported_rates deleted when drop-below reverts")
				assert_eq(r.basic_rate[1], "12000", "floor still applied")
				assert_eq(r.openuf_rates, "1", "section still marked while the floor is on")
			end)
		end
	},
	{
		name = "ucihelper: a single VAP with minrate_below_disable absent stays permissive",
		fn = function()
			-- The wire can carry minrate_data without minrate_below_disable
			-- (absent -> nil at parse). Absent must mean "don't trim the
			-- advertised set" -- the old init read it as strict for a single
			-- VAP and then flipped to permissive when a second identical VAP
			-- joined the radio, contradicting the most-permissive contract.
			with_ucihelper(function(db)
				seed_radios()
				local resp = {
					radio_table = {{name = "radio0"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 12000,
						 minrate_cck = false},  -- no minrate_below_disable
					},
				}
				ucihelper.apply_config(resp, nil)
				local r = db.wireless.radio0
				assert_eq(r.supported_rates, nil,
					"absent drop-below key -> advertised set not trimmed")
				assert_eq(r.basic_rate[1], "12000", "floor still applied")
			end)
		end
	},
	{
		name = "ucihelper: apply_config keeps each radio's floor separate",
		fn = function()
			with_ucihelper(function(db)
				seed_radios()
				local resp = {
					radio_table = {{name = "radio0"}, {name = "radio1"}},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 1000,
						 minrate_cck = true},
						{ssid = "corp", radio = "radio1", security = "wpa2",
						 x_passphrase = "hunter22", minrate_data = 24000,
						 minrate_cck = nil},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.radio0.basic_rate[1], "1000", "2.4GHz floor")
				assert_eq(db.wireless.radio1.basic_rate[1], "24000", "5GHz floor")
			end)
		end
	},
	{
		name = "ucihelper: apply_config beacons the sibling-AP IE on every VAP, removes it without one",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil, {peer_ie = "dd0d026f556f55460100005e005320"})
				assert_eq(db.wireless.openuf_radio0_corp.vendor_elements,
					"dd0d026f556f55460100005e005320", "IE written verbatim")
				ucihelper.apply_config(resp, nil, {})
				assert_eq(db.wireless.openuf_radio0_corp.vendor_elements, nil,
					"unknown identity: no stale IE left announcing an old one")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes proxy_arp from vap.proxy_arp",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", proxy_arp = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.proxy_arp, "1", "proxy ARP enabled")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes proxy_arp=0 (explicit off)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", proxy_arp = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.proxy_arp, "0", "proxy ARP explicitly off")
			end)
		end
	},
	{
		name = "ucihelper: apply_config leaves proxy_arp unset when the vap has none",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.proxy_arp, nil, "no proxy_arp written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes isolate from vap.l2_isolation",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", l2_isolation = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.isolate, "1", "client isolation enabled")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes isolate=0 (explicit off)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", l2_isolation = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.isolate, "0", "client isolation explicitly off")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes hidden from vap.hide_ssid",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", hide_ssid = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.hidden, "1", "SSID hidden")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes hidden=0 (explicit off)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", hide_ssid = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.openuf_radio0_corp.hidden, "0", "SSID explicitly broadcast")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes macfilter/maclist from the MAC filter",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22",
						 mac_filter_policy = "allow",
						 mac_filter_list = {"00:11:22:33:44:55", "66:77:88:99:aa:bb"}},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.macfilter, "allow", "policy written")
				-- Asserted by index: maclist must reach UCI as a real list, not
				-- a stringified table.
				assert_eq(s.maclist[1], "00:11:22:33:44:55", "first MAC in the list")
				assert_eq(s.maclist[2], "66:77:88:99:aa:bb", "second MAC in the list")
			end)
		end
	},
	{
		name = "ucihelper: an Allow filter with no addresses denies everyone, a Deny one no one",
		fn = function()
			with_ucihelper(function(db)
				local function push(policy, list)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", mac_filter_policy = policy,
						 mac_filter_list = list},
					}}, nil)
					return db.wireless.openuf_radio0_corp
				end
				-- Stock (U7LR 6.8.2 ubntbox) sets the policy and adds one MAC
				-- per entry, so an empty allow list denies every station.
				-- OpenWrt's ap.uc does the same for macfilter=allow with no
				-- maclist: macaddr_acl=1 and an empty accept_mac_file.
				push("allow", {"00:00:5e:00:53:01"})
				local s = push("allow", {})
				assert_eq(s.macfilter, "allow", "the policy stays allow, never off")
				assert_nil(s.maclist, "no list, and the previous address is gone")
				s = push("deny", {})
				assert_eq(s.macfilter, "deny", "deny policy written")
				assert_nil(s.maclist, "an empty deny list is no list")
			end)
		end
	},
	{
		name = "ucihelper: apply_config OMITS macfilter when the filter is off",
		fn = function()
			with_ucihelper(function(db)
				-- Not macfilter="disable": OpenWrt's own schema declares this
				-- option as enum ["allow","deny"], and 25.12's validator does
				-- not ignore an out-of-enum value -- it aborts the entire radio
				-- setup, so both radios come up with no interfaces and not one
				-- SSID reaches the air. Seen for real on an Archer C5 v1
				-- running 25.12.5:
				--   wifi-scripts: macfilter: disable has to be one of
				--     [ "allow", "deny" ]
				--   netifd: radio0 (4179): Died
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_true(s ~= nil, "vap section still created")
				assert_nil(s.macfilter, "no filter -> option absent, never 'disable'")
				assert_nil(s.maclist, "and no stale maclist left behind")
			end)
		end
	},
	{
		name = "ucihelper: turning the MAC filter off lifts a previously pushed one",
		fn = function()
			with_ucihelper(function(db)
				local function push(vap)
					ucihelper.apply_config({radio_table = {}, vap_table = {vap}}, nil)
				end
				push({ssid = "corp", radio = "radio0", security = "wpa2",
					x_passphrase = "hunter22", mac_filter_policy = "allow",
					mac_filter_list = {"02:11:22:33:44:55"}})
				assert_eq(db.wireless.openuf_radio0_corp.macfilter, "allow",
					"filter applied on the first push")
				push({ssid = "corp", radio = "radio0", security = "wpa2",
					x_passphrase = "hunter22"})
				local s = db.wireless.openuf_radio0_corp
				assert_nil(s.macfilter, "second push lifts the filter")
				assert_nil(s.maclist, "and clears the list it was filtering on")
			end)
		end
	},
	{
		name = "ucihelper: apply_config stamps the speed limit on the section",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22",
						 ratelimit_down_kbps = 33000, ratelimit_up_kbps = 17000},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.openuf_ratelimit_down, "33000", "downlink kbps recorded")
				assert_eq(s.openuf_ratelimit_up, "17000", "uplink kbps recorded")
			end)
		end
	},
	{
		name = "ucihelper: apply_config leaves no speed-limit stamp when uncapped",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.openuf_ratelimit_down, nil, "no downlink stamp")
				assert_eq(s.openuf_ratelimit_up, nil, "no uplink stamp")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes multicast_to_unicast from vap.mcast_enhance",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", mcast_enhance = true},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.multicast_to_unicast, "1", "mcast enhancement enabled")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes multicast_to_unicast=0 (explicit off)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", mcast_enhance = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.multicast_to_unicast, "0", "mcast enhancement explicitly off")
			end)
		end
	},
	{
		name = "ucihelper: apply_config omits multicast_to_unicast when absent",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.multicast_to_unicast, nil, "no mcast field -> option unset")
			end)
		end
	},
	{
		name = "ucihelper: apply_config maps security=wpa2/wpa3 to encryption sae-mixed",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2/wpa3",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.encryption, "sae-mixed", "mixed -> sae-mixed")
				assert_eq(s.key, "hunter22", "passphrase still written for sae-mixed")
			end)
		end
	},
	{
		name = "ucihelper: apply_config maps security=wpa3 to encryption sae",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa3",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.encryption, "sae", "wpa3 -> sae")
			end)
		end
	},
	{
		name = "ucihelper: apply_config forces 802.11k/BSS-Transition on when band steering is active",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bss_transition = false},
					},
				}
				ucihelper.apply_config(resp, nil, {band_steering_active = true})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_transition, "1", "forced on despite vap.bss_transition=false")
				assert_eq(s.ieee80211k, "1", "802.11k forced on")
				assert_eq(s.rrm_neighbor_report, "1", "rrm_neighbor_report forced on")
				assert_eq(s.rrm_beacon_report, "1", "rrm_beacon_report forced on")
				assert_eq(s.wnm_sleep_mode, "1", "wnm_sleep_mode forced on")
			end)
		end
	},
	{
		name = "ucihelper: apply_config forces 802.11k/BSS-Transition on for Roaming Assistant alone",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bss_transition = false},
					},
				}
				ucihelper.apply_config(resp, nil, {roam_assist_active = true})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_transition, "1", "bss_transition forced on")
				assert_eq(s.ieee80211k, "1", "802.11k forced on")
				assert_eq(s.rrm_neighbor_report, "1", "neighbor reports forced on")
			end)
		end
	},
	{
		name = "ucihelper: Roaming Assistant's threshold is stamped on its vap only, and read back",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0", "radio1"})
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio1", security = "wpa2",
						 x_passphrase = "hunter22", roam_assist_enabled = true,
						 roam_assist_rssi = -72},
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", roam_assist_enabled = false},
					},
				}
				ucihelper.apply_config(resp, nil, {roam_assist_active = true})
				assert_eq(db.wireless.openuf_radio1_corp.openuf_roam_assist, "-72", "stamped")
				assert_nil(db.wireless.openuf_radio0_corp.openuf_roam_assist, "absent where off")
				local by_radio = {}
				for _, v in ipairs(ucihelper.get_vap_table()) do by_radio[v.radio_name] = v end
				assert_eq(by_radio.radio1.roam_assist_rssi, -72, "read back as a number")
				assert_nil(by_radio.radio0.roam_assist_rssi, "nil where off")
			end)
		end
	},
	{
		name = "ucihelper: switching Roaming Assistant off removes the stamp",
		fn = function()
			with_ucihelper(function(db)
				local function push(on)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio1", security = "wpa2",
						 x_passphrase = "hunter22", roam_assist_enabled = on,
						 roam_assist_rssi = on and -75 or nil},
					}}, nil, {})
				end
				push(true)
				assert_eq(db.wireless.openuf_radio1_corp.openuf_roam_assist, "-75", "on")
				push(false)
				assert_nil(db.wireless.openuf_radio1_corp.openuf_roam_assist, "gone once off")
			end)
		end
	},
	{
		name = "ucihelper: apply_config respects per-vap bss_transition when band steering is off",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bss_transition = false},
					},
				}
				ucihelper.apply_config(resp, nil, {band_steering_active = false})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_transition, "0", "per-vap setting respected, not forced")
				assert_eq(s.ieee80211k, nil, "802.11k not forced on")
			end)
		end
	},
	{
		name = "ucihelper: apply_config respects per-vap bss_transition when opts is nil",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", bss_transition = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_transition, "0", "per-vap setting respected without opts")
			end)
		end
	},
	{
		-- U6-LR 6.7.54 ax_wifi.ko Set_Ubnt_Advertisement_AP_Name_Proc: dd,
		-- n+4, 00 15 6d 01, then the name; at most 124 bytes of it.
		name = "ucihelper: ap_name_ie_hex builds the firmware's Ubiquiti AP-name element",
		fn = function()
			assert_eq(ucihelper.ap_name_ie_hex("Lab"), "dd0700156d014c6162", "dd 07 00:15:6d 01 'Lab'")
			assert_eq(ucihelper.ap_name_ie_hex("AP 1"), "dd0800156d0141502031", "length is name + 4")
			assert_eq(ucihelper.ap_name_ie_hex(""), nil, "empty name: no element")
			assert_eq(ucihelper.ap_name_ie_hex(nil), nil, "no name: no element")
			assert_eq(ucihelper.ap_name_ie_hex(42), nil, "not a string: no element")
			local long = ucihelper.ap_name_ie_hex(string.rep("a", 130))
			assert_eq(long:sub(1, 12), "dd8000156d01", "cut to 124 bytes: length byte 0x80")
			assert_eq(#long, 2 * (2 + 128), "the whole element is 130 bytes")
			assert_eq(long, ucihelper.ap_name_ie_hex(string.rep("a", 124)), "the first 124 bytes")
			assert_eq(ucihelper.ap_name_ie_hex(string.rep("b", 124)):sub(1, 4), "dd80",
				"124 bytes fit whole")
		end
	},
	{
		name = "ucihelper: apply_config beacons the AP name after the sibling IE when advertise_ap_name is on",
		fn = function()
			with_ucihelper(function(db)
				local peer = "dd0d026f556f55460100005e005320"
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", advertise_ap_name = true},
					},
				}
				ucihelper.apply_config(resp, nil, {device_name = "Hall", peer_ie = peer})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.vendor_elements, peer .. "dd0800156d0148616c6c", "both elements, sibling first")
				assert_eq(s.wps_device_name, nil, "no WPS device name")
				assert_eq(s.ap_setup_locked, nil, "no WPS setup lock")
				ucihelper.apply_config(resp, nil, {device_name = "Hall"})
				assert_eq(db.wireless.openuf_radio0_corp.vendor_elements, "dd0800156d0148616c6c",
					"the name alone without an identity MAC")
			end)
		end
	},
	{
		name = "ucihelper: apply_config beacons no name without one, or with advertise_ap_name off",
		fn = function()
			with_ucihelper(function(db)
				local peer = "dd0d026f556f55460100005e005320"
				local on = {ssid = "corp", radio = "radio0", security = "wpa2",
					x_passphrase = "hunter22", advertise_ap_name = true}
				local off = {ssid = "guest", radio = "radio0", security = "wpa2",
					x_passphrase = "hunter22", advertise_ap_name = false}
				local unset = {ssid = "iot", radio = "radio0", security = "wpa2",
					x_passphrase = "hunter22"}
				local resp = {radio_table = {}, vap_table = {on, off, unset}}
				ucihelper.apply_config(resp, nil, {peer_ie = peer})
				assert_eq(db.wireless.openuf_radio0_corp.vendor_elements, peer,
					"no controller name: no element")
				assert_eq(db.wireless.openuf_radio0_corp.wps_device_name, nil, "and no stand-in name")
				ucihelper.apply_config(resp, nil, {device_name = "Hall", peer_ie = peer})
				assert_eq(db.wireless.openuf_radio0_guest.vendor_elements, peer, "toggle off: no name")
				assert_eq(db.wireless.openuf_radio0_iot.vendor_elements, peer, "toggle absent: no name")
				ucihelper.apply_config(resp, nil, {})
				assert_eq(db.wireless.openuf_radio0_corp.vendor_elements, nil, "nothing to beacon: removed")
			end)
		end
	},
	{
		-- Verified 2026-09-10 on an Archer C5 (ath79) and an AX3000T
		-- (filogic), both OpenWrt 25.12.5: neither name appears in the
		-- wifi-iface schema, in /usr/share/ucode/wifi/, or in hostapd.sh's
		-- config_add_* lists -- the three places a wifi-iface option can be
		-- declared. openUF wrote both anyway; UCI stored them and the
		-- generator dropped them without a word. A negative test, so the
		-- write cannot quietly come back on the strength of the names being
		-- real hostapd keys -- which they are, just not UCI ones.
		name = "ucihelper: apply_config does not write UCI options OpenWrt has no schema for",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa3",
						 x_passphrase = "hunter22", sae_anti_clogging = 12, sae_sync = 20},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.sae_anti_clogging_threshold, nil,
					"sae_anti_clogging_threshold is not a UCI option and is not written")
				assert_eq(s.sae_sync, nil,
					"sae_sync is not a UCI option and is not written")
				-- The WLAN itself must still provision normally.
				assert_eq(s.ssid, "corp", "the vap is still written")
				assert_eq(s.encryption, "sae", "and still gets its WPA3 encryption")
			end)
		end
	},
	{
		name = "ucihelper: get_vap_table omits foreign SSIDs that are switched off",
		fn = function()
			-- OpenWrt's stock default_radioN sections, which
			-- use_only_unifi_wlan disables during provisioning. They have no
			-- BSS on the air, and reporting them cost more than a wasted
			-- entry: the nested sta_table is built per RADIO, so every real
			-- station on that radio was attributed to the phantom VAP too,
			-- duplicating its traffic and retry counters. Confirmed on real
			-- hardware -- one live SSID was reported as four VAPs.
			with_ucihelper(function()
				seed_radios({"radio0", "radio1"})
				local cursor = ucihelper._uci.cursor()
				for _, r in ipairs({"radio0", "radio1"}) do
					local name = "default_" .. r
					cursor:set("wireless", name, "wifi-iface")
					cursor:set("wireless", name, "device", r)
					cursor:set("wireless", name, "ssid", "OpenWrt")
					cursor:set("wireless", name, "disabled", "1")
				end
				ucihelper.wlan_add("radio0", "corp", "wpa2", "hunter22", nil, nil, "wlan-1")
				local vaps = ucihelper.get_vap_table()
				assert_eq(#vaps, 1, "only the live, openUF-managed vap is reported")
				assert_eq(vaps[1].essid, "corp", "and it is the right one")
			end)
		end
	},
	{
		name = "ucihelper: get_vap_table still reports an openUF vap the controller disabled",
		fn = function()
			-- The other side of the same rule: a WLAN the controller itself
			-- switched off must keep appearing (as disabled), or the UI would
			-- show it vanishing off the device entirely.
			with_ucihelper(function()
				seed_radios({"radio0"})
				ucihelper.wlan_add("radio0", "corp", "wpa2", "hunter22", nil, nil, "wlan-1")
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "openuf_radio0_corp", "disabled", "1")
				local vaps = ucihelper.get_vap_table()
				assert_eq(#vaps, 1, "still reported")
				assert_eq(vaps[1].disabled, true, "and reported as disabled")
			end)
		end
	},
	{
		name = "ucihelper: get_vap_table gives each VAP on a radio its OWN bssid",
		fn = function()
			-- Regression test: the bssid was resolved with
			-- get_ifname_for_radio, i.e. the radio's FIRST netdev, so two
			-- SSIDs on one radio both reported wlan0's address. netifd derives
			-- the second VAP's BSSID from the first with the
			-- locally-administered bit set, so the controller saw two BSSes
			-- claiming one address. The per-VAP lookup already existed (it was
			-- added for sta_table) and this field was simply left behind on it.
			with_ucihelper(function()
				seed_radios({"radio0"})
				ucihelper._popen = function()
					return '{"radio0":{"interfaces":['
						.. '{"ifname":"wlan0","config":{"ssid":"corp"}},'
						.. '{"ifname":"wlan0-1","config":{"ssid":"guest"}}]}}'
				end
				ucihelper._read_file = function(path)
					if path == "/sys/class/net/wlan0/address"   then return "aa:bb:cc:dd:ee:00\n" end
					if path == "/sys/class/net/wlan0-1/address" then return "ae:bb:cc:dd:ee:00\n" end
					return nil
				end
				ucihelper.wlan_add("radio0", "corp", "wpa2", "hunter22", nil, nil, "wlan-1")
				ucihelper.wlan_add("radio0", "guest", "wpa2", "hunter22", nil, nil, "wlan-2")
				local vaps = ucihelper.get_vap_table()
				table.sort(vaps, function(a, b) return a.essid < b.essid end)
				assert_eq(#vaps, 2, "both vaps reported")
				assert_eq(vaps[1].bssid, "aa:bb:cc:dd:ee:00", "corp reports wlan0's address")
				assert_eq(vaps[2].bssid, "ae:bb:cc:dd:ee:00", "guest reports its OWN, wlan0-1's")
			end)
		end
	},
	{
		name = "ucihelper: get_vap_table echoes the wlanconf id as both id and wlanconf_id",
		fn = function()
			-- Regression test: the controller's vapInformProcessor silently
			-- drops any usage=user vap whose "id" (the wlanconf ObjectId,
			-- pushed in system_cfg as aaa.<n>.id) is missing -- and the
			-- nested sta_table goes with it, so no wireless client ever
			-- reached the Clients list. Note "id" must be the *wlanconf* id,
			-- not the networkconf id this field used to (mis)carry.
			with_ucihelper(function(db)
				ucihelper.wlan_add("radio0", "corp", "wpa2", "hunter22", nil,
					"openuf_vlan20", "wlan-1")
				local vaps = ucihelper.get_vap_table()
				assert_eq(#vaps, 1, "one vap")
				assert_eq(vaps[1].id, "wlan-1", "id echoes the wlanconf id")
				assert_eq(vaps[1].wlanconf_id, "wlan-1", "wlanconf_id matches id")
			end)
		end
	},
	{
		name = "ucihelper: get_vap_table reports radio as the band, not the UCI device name",
		fn = function()
			-- Regression test: the controller's stats pipeline
			-- (com.ubnt.service.system.QDcGUYAmLvJwylXw) parses vap_table's
			-- "radio" field through the same band-parsing enum as
			-- radio_table's "radio" field (com.ubnt.g.f.e.rYtJfMBbtgWvku:
			-- "ng"/"na"/"ad"/"6e") -- sending the raw UCI device name
			-- ("radio0") there instead logs "unexpected radio[radio0]
			-- while processing stats" on every inform. "radio_name" is the
			-- separate field that legitimately holds the UCI device name.
			with_ucihelper(function(db)
				local uci = ucihelper._uci
				local cursor = uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "channel", "6")
				cursor:set("wireless", "radio1", "wifi-device")
				cursor:set("wireless", "radio1", "channel", "36")
				ucihelper.wlan_add("radio0", "corp24", "wpa2", "hunter22")
				ucihelper.wlan_add("radio1", "corp5", "wpa2", "hunter22")
				local vaps = ucihelper.get_vap_table()
				table.sort(vaps, function(a, b) return a.essid < b.essid end)
				assert_eq(vaps[1].radio, "ng", "2.4GHz vap reports band ng")
				assert_eq(vaps[1].radio_name, "radio0", "2.4GHz vap keeps UCI device name separately")
				assert_eq(vaps[2].radio, "na", "5GHz vap reports band na")
				assert_eq(vaps[2].radio_name, "radio1", "5GHz vap keeps UCI device name separately")
			end)
		end
	},
	{
		name = "ucihelper: get_radio_table includes capability defaults",
		fn = function()
			with_ucihelper(function(db)
				local uci = ucihelper._uci
				local cursor = uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "channel", "6")
				local radios = ucihelper.get_radio_table()
				assert_eq(#radios, 1, "one radio")
				assert_eq(radios[1].builtin_ant_gain, ucihelper.RADIO_DEFAULTS.builtin_ant_gain,
					"builtin_ant_gain default")
				assert_eq(radios[1].max_txpower, ucihelper.RADIO_DEFAULTS.max_txpower,
					"max_txpower default")
			end)
		end
	},
	{
		name = "ucihelper: get_radio_table derives radio band from channel",
		fn = function()
			with_ucihelper(function(db)
				local uci = ucihelper._uci
				local cursor = uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "channel", "6")
				cursor:set("wireless", "radio1", "wifi-device")
				cursor:set("wireless", "radio1", "channel", "36")
				local radios = ucihelper.get_radio_table()
				assert_eq(radios[1].radio, "ng", "channel 6 is 2.4GHz")
				assert_eq(radios[2].radio, "na", "channel 36 is 5GHz")
			end)
		end
	},
	{
		-- "Minimum RSSI" (Devices -> [AP] -> Radios) is per-radio, not
		-- per-SSID -- confirmed live 2026-07-14 via the controller's
		-- stamgr.<n>.minrssi.* wire keys, a section indexed the same as
		-- radio.<n> (separate from vap_table/aaa.<n>/wireless.<n>).
		name = "ucihelper: apply_config writes minrssi UCI options from radio_table",
		fn = function()
			with_ucihelper(function(db)
				seed_radios()
				local resp = {
					vap_table = {},
					radio_table = {
						{name = "radio0", min_rssi_enabled = true, min_rssi = 15},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.radio0
				assert_eq(s.minrssi_enabled, "1", "minrssi_enabled written")
				assert_eq(s.minrssi_rssi, "15", "minrssi_rssi written as raw wire units")
			end)
		end
	},
	{
		name = "ucihelper: Minimum RSSI's refusal is stamped, follows the threshold and leaves hand-set values alone",
		fn = function()
			with_ucihelper(function(db)
				seed_radios()
				local function push(entry)
					ucihelper.apply_config({vap_table = {}, radio_table = {entry}}, nil)
				end
				push({name = "radio0", min_rssi_enabled = true, min_rssi = 10})  -- -85 dBm
				local s = db.wireless.radio0
				assert_eq(s.rssi_reject_assoc_rssi, "-82", "threshold + 3 dB")
				assert_eq(s.rssi_ignore_probe_request, "-82", "probes too")
				assert_eq(s.openuf_minrssi, "1", "stamped")

				push({name = "radio0", min_rssi_enabled = true})  -- no value: the parked one
				assert_eq(db.wireless.radio0.rssi_reject_assoc_rssi, "-82",
					"the stored threshold, the same one the kick reads back")

				push({name = "radio0", min_rssi_enabled = false})
				s = db.wireless.radio0
				assert_nil(s.rssi_reject_assoc_rssi, "off: removed")
				assert_nil(s.rssi_ignore_probe_request, "off: removed")
				assert_nil(s.openuf_minrssi, "off: stamp removed")

				db.wireless.radio1.rssi_reject_assoc_rssi = "-90"  -- set by hand
				ucihelper.apply_config({vap_table = {}, radio_table = {
					{name = "radio1", min_rssi_enabled = false}}}, nil)
				assert_eq(db.wireless.radio1.rssi_reject_assoc_rssi, "-90",
					"an unstamped radio keeps its own value")
				ucihelper.apply_config({vap_table = {}, radio_table = {
					{name = "radio1", channel = 36}}}, nil)
				assert_eq(db.wireless.radio1.rssi_reject_assoc_rssi, "-90",
					"no Minimum RSSI keys at all: untouched")
			end)
		end
	},
	{
		name = "ucihelper: apply_config omits minrssi UCI options when disabled/absent",
		fn = function()
			with_ucihelper(function(db)
				seed_radios()
				local resp = {
					vap_table = {},
					radio_table = {{name = "radio0", channel = 6}},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.radio0
				assert_eq(s.minrssi_rssi, nil, "no minrssi_rssi written when absent from radio_table")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes htmode from radio.htmode (channel width)",
		fn = function()
			with_ucihelper(function(db)
				seed_radios()
				local resp = {
					vap_table = {},
					radio_table = {
						{name = "radio0", htmode = "HT40", channel = 6},
						{name = "radio1", htmode = "VHT80", channel = 36},
					},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.radio0.htmode, "HT40", "2.4GHz htmode written")
				assert_eq(db.wireless.radio1.htmode, "VHT80", "5GHz htmode written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config leaves htmode untouched when radio.htmode is absent",
		fn = function()
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "htmode", "VHT80")
				local resp = {
					vap_table = {},
					radio_table = {{name = "radio0", channel = 6}},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.radio0.htmode, "VHT80",
					"pre-existing htmode preserved when the controller sends no ieee_mode")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes channel 6 from the IoT channel lock",
		fn = function()
			-- "Lock 2.4 GHz to Channel 6 (All APs)" reaches the device as
			-- radio.<n>.channel=6 (CONFIRMED live 2026-07-18) -- no dedicated
			-- key, so this regression-locks the plain channel path it rides.
			with_ucihelper(function(db)
				seed_radios()
				local resp = {
					vap_table = {},
					radio_table = {{name = "radio0", channel = 6}},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.radio0.channel, "6", "channel 6 written")
			end)
		end
	},
	{
		name = "ucihelper: band_for_channel boundaries -- 14 stays ng, 36 is na",
		fn = function()
			-- Only the 2.4GHz side was ever pinned end-to-end; an inverted
			-- mapping on the 5GHz side would have passed the whole suite.
			assert_eq(ucihelper.band_for_channel(1), "ng", "channel 1 (2.4GHz lower edge)")
			assert_eq(ucihelper.band_for_channel(14), "ng", "channel 14 (2.4GHz upper edge, JP)")
			assert_eq(ucihelper.band_for_channel(36), "na", "channel 36 (5GHz lower edge)")
			assert_eq(ucihelper.band_for_channel(165), "na", "channel 165 (5GHz upper)")
			assert_eq(ucihelper.band_for_channel("auto"), "na",
				"non-numeric falls back to na (config-first band_for_device handles it upstream)")
		end
	},
	{
		name = "ucihelper: a missing cjson disables ifname lookups with ONE loud warning",
		fn = function()
			-- Without cjson the ubus JSON can't be parsed: every ifname
			-- lookup returns nil and the Multicast/Broadcast Blocker + WiFi
			-- Speed Limit silently no-op while apply_config reports success.
			-- The degradation must be loud (once), never silent. Fresh module
			-- instance: the cjson probe is cached per instance.
			local fresh = dofile("openuf/ucihelper.lua")
			fresh._load_cjson = function() return nil end
			fresh._popen = function() return '{"radio0":{"interfaces":[{"ifname":"wlan0"}]}}' end
			local buf = {}
			local real = io.stderr
			io.stderr = {write = function(_, s) buf[#buf + 1] = s end}
			local r1 = fresh.get_ifname_for_radio("radio0")
			local r2 = fresh.get_ifname_for_vap("radio0", "corp")
			io.stderr = real
			local out = table.concat(buf)
			assert_nil(r1, "radio lookup degrades to nil")
			assert_nil(r2, "vap lookup degrades to nil")
			assert_contains(out, "lua-cjson unavailable", "warning names the cause")
			assert_contains(out, "NOT be enforced", "warning names the consequence")
			local _, count = out:gsub("lua%-cjson unavailable", "")
			assert_eq(count, 1, "warned exactly once, not per call")
		end
	},
	{
		name = "ucihelper: get_radio_table derives the band config-first when channel is auto",
		fn = function()
			-- With channel=auto (ACS) the channel number can't identify the
			-- band, and the old channel-only mapping reported every ACS radio
			-- as "na" (5GHz). The section's own declaration is authoritative:
			-- `band` on modern OpenWrt, `hwmode` on older releases.
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "channel", "auto")
				cursor:set("wireless", "radio0", "band", "2g")
				cursor:set("wireless", "radio1", "wifi-device")
				cursor:set("wireless", "radio1", "channel", "auto")
				cursor:set("wireless", "radio1", "hwmode", "11g")
				cursor:set("wireless", "radio2", "wifi-device")
				cursor:set("wireless", "radio2", "channel", "auto")
				cursor:set("wireless", "radio2", "band", "5g")
				cursor:set("wireless", "radio3", "wifi-device")
				cursor:set("wireless", "radio3", "channel", "6")
				local radios = ucihelper.get_radio_table()
				assert_eq(radios[1].radio, "ng", "band=2g wins over channel=auto (was misreported na)")
				assert_eq(radios[2].radio, "ng", "hwmode=11g wins over channel=auto")
				assert_eq(radios[3].radio, "na", "band=5g respected")
				assert_eq(radios[4].radio, "ng", "numeric channel fallback unchanged")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes the literal channel=auto (ACS) over a stale fixed channel",
		fn = function()
			-- The controller sends radio.<n>.channel=auto for the Auto
			-- setting; the parser passes it through verbatim so this write
			-- replaces any previously pushed fixed channel -- skipping the
			-- write here would leave the old number silently overriding the
			-- user's switch back to Auto.
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "channel", "11")
				local resp = {
					vap_table = {},
					radio_table = {{name = "radio0", channel = "auto"}},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.radio0.channel, "auto",
					"stale fixed channel replaced by auto (hostapd ACS)")
			end)
		end
	},
	{
		name = "ucihelper: apply_config deletes a stale fixed txpower when the controller reverts to Auto",
		fn = function()
			-- "Transmit Power: Auto" arrives as the literal radio.<n>.txpower=auto.
			-- UCI has no auto txpower value (absent option = driver default),
			-- so the revert must DELETE the option -- skipping the write left
			-- the old fixed dBm silently overriding the user's Auto choice.
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "txpower", "17")
				local resp = {
					vap_table = {},
					radio_table = {{name = "radio0", tx_power = "auto"}},
				}
				ucihelper.apply_config(resp, nil)
				assert_eq(db.wireless.radio0.txpower, nil,
					"stale fixed txpower deleted on revert to Auto")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes bss_load_update_period/openuf_iot (Force WiFi 4)",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", iot = true, qbssload = false},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_load_update_period, "0", "QBSS Load element suppressed")
				assert_eq(s.openuf_iot, "1", "WiFi-4-compat state recorded")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes uapsd 0/1 and leaves it alone when absent",
		fn = function()
			for _, c in ipairs({{false, "0"}, {true, "1"}, {nil, nil}}) do
				with_ucihelper(function(db)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", uapsd = c[1]},
					}}, nil)
					assert_eq(db.wireless.openuf_radio0_corp.uapsd, c[2],
						"uapsd=" .. tostring(c[1]))
				end)
			end
		end
	},
	{
		name = "ucihelper: apply_config writes the SAE tuning keys only on an SAE WLAN",
		fn = function()
			for _, sec in ipairs({"wpa3", "wpa2/wpa3", "wpa2"}) do
				with_ucihelper(function(db)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = sec,
						 x_passphrase = "hunter22", sae_anti_clogging = "5",
						 sae_sync = "7", sae_groups = "19 20"},
					}}, nil)
					local s = db.wireless.openuf_radio0_corp
					if sec == "wpa2" then
						assert_eq(s.sae_groups, nil, "wpa2: no groups")
						assert_eq(s.hostapd_bss_options, nil, "wpa2: no raw options")
					else
						assert_eq(s.sae_groups, "19 20", sec .. ": groups")
						assert_eq(table.concat(s.hostapd_bss_options, ","),
							"sae_anti_clogging_threshold=5,sae_sync=7", sec .. ": raw options")
					end
				end)
			end
		end
	},
	{
		name = "ucihelper: an EAP vap gets its RADIUS servers and no passphrase",
		fn = function()
			with_ucihelper(function(db)
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
					 -- x_passphrase is nil off the wire for an EAP WLAN; set
					 -- here on purpose, to pin that it still cannot reach UCI.
					 x_passphrase = "hunter22",
					 radius = {
						auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
						acct = {{ip = "192.0.2.11", port = "1813", secret = "b"}},
						interim_interval = "600", nas_id = "ap-office",
						dynamic_vlan = "2",
					 }},
				}}, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.encryption, "wpa2+ccmp", "encryption")
				assert_nil(s.key, "an EAP BSS must carry no passphrase")
				assert_eq(table.concat(s.auth_server_addr, " "), "192.0.2.10", "auth server")
				assert_eq(s.auth_server_port, "1812", "auth port")
				assert_eq(s.auth_server_shared_secret, "a", "auth secret")
				assert_eq(table.concat(s.acct_server_addr, " "), "192.0.2.11", "acct server")
				assert_eq(s.acct_server_port, "1813", "acct port")
				assert_eq(s.acct_server_shared_secret, "b", "acct secret")
				assert_eq(s.radius_acct_interim_interval, "600", "interim interval")
				assert_eq(s.nas_identifier, "ap-office", "NAS id")
				assert_eq(s.dynamic_vlan, "2", "dynamic VLAN")
				-- Nothing invented: the wire carries none of these.
				for _, k in ipairs({"ownip", "dynamic_own_ip_addr", "eap_reauth_period",
						"radius_request_cui", "radius_das_client", "radius_das_port",
						"eap_server", "ieee8021x", "wpa_key_mgmt"}) do
					assert_nil(s[k], k .. " is not written")
				end
			end)
		end
	},
	{
		name = "ucihelper: each enterprise security value maps to its own encryption",
		fn = function()
			-- Verified against 25.12's live ucode generator: iface.uc takes
			-- auth_type from the first `+` token of encryption, so these four
			-- strings are what produce eap / eap2 / eap-eap2 / eap192.
			for _, c in ipairs({
				{"wpa2-enterprise", "wpa2+ccmp"},
				{"wpa3-enterprise", "wpa3"},
				{"wpa2/wpa3-enterprise", "wpa3-mixed"},
				{"wpa3-enterprise-192", "wpa3-192"},
			}) do
				with_ucihelper(function(db)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = c[1],
						 x_passphrase = "hunter22", radius = {
							auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {},
						 }},
					}}, nil)
					local s = db.wireless.openuf_radio0_corp
					assert_eq(s.encryption, c[2], c[1] .. " -> encryption")
					assert_nil(s.key, c[1] .. ": no passphrase")
				end)
			end
		end
	},
	{
		name = "ucihelper: extra RADIUS servers join the list only when port and secret match",
		fn = function()
			-- ap.uc re-appends the SAME auth_server_port/shared_secret after
			-- every auth_server_addr, so a server with its own port or secret
			-- cannot be expressed. Dropping it with a log beats authenticating
			-- against the wrong secret.
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
						 radius = {auth = {
							{ip = "192.0.2.10", port = "1812", secret = "a"},
							{ip = "192.0.2.20", port = "1812", secret = "a"},
							{ip = "192.0.2.30", port = "1812", secret = "different"},
							{ip = "192.0.2.40", port = "1645", secret = "a"},
						 }, acct = {}}},
					}}, nil)
				end)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(table.concat(s.auth_server_addr, " "), "192.0.2.10 192.0.2.20",
					"only the servers sharing port and secret")
				assert_eq(s.auth_server_shared_secret, "a", "the first server's secret")
			end)
		end
	},
	{
		name = "ucihelper: an EAP vap adds no raw hostapd lines and leaves the SAE ones intact",
		fn = function()
			-- hostapd_bss_options has more than one producer, so it is appended
			-- to, never assigned. Both WLANs in one push: the SAE lines must
			-- survive and the EAP section must get none.
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "home", radio = "radio0", security = "wpa3",
						 x_passphrase = "hunter22", sae_anti_clogging = "5",
						 sae_sync = "7"},
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
						 radius = {auth = {
							{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {}}},
					}}, nil)
				end)
				assert_eq(table.concat(db.wireless.openuf_radio0_home.hostapd_bss_options, ","),
					"sae_anti_clogging_threshold=5,sae_sync=7", "the SAE lines survive")
				assert_nil(db.wireless.openuf_radio0_corp.hostapd_bss_options,
					"the EAP vap adds none")
			end)
		end
	},
	{
		name = "ucihelper: PPSK still wins dynamic_vlan over a RADIUS profile",
		fn = function()
			-- They cannot meet (EAP and PSK live on disjoint encryption
			-- values), but "2" alongside PPSK would reject every local key
			-- without a VLAN, so the harmless branch has to be the one that wins.
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22",
						 ppsk = {{key = "userkey1"}},
						 radius = {auth = {
							{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {}, dynamic_vlan = "2"}},
					}}, nil)
				end)
				assert_eq(db.wireless.openuf_radio0_corp.dynamic_vlan, "1", "PPSK's value")
			end)
		end
	},
	{
		name = "ucihelper: an EAP vap's RADIUS options are gone on the next push",
		fn = function()
			-- No teardown code exists for these on purpose: apply_config
			-- wlan_clear()s every openuf_ section and rebuilds it, so a option
			-- the controller stops sending cannot persist. This pins that.
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
						 radius = {auth = {
							{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {}, nas_id = "ap-office", dynamic_vlan = "1"}},
					}}, nil)
				end)
				assert_eq(table.concat(
					db.wireless.openuf_radio0_corp.auth_server_addr, " "),
					"192.0.2.10", "written first")
				-- The same WLAN comes back as plain WPA2 (the admin changed its
				-- security), carrying no RADIUS keys at all.
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22"},
				}}, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.encryption, "psk2", "back to PSK")
				assert_eq(s.key, "hunter22", "with its passphrase")
				for _, k in ipairs({"auth_server_addr", "auth_server_port",
						"auth_server_shared_secret", "acct_server_addr",
						"radius_acct_interim_interval", "nas_identifier",
						"dynamic_vlan"}) do
					assert_nil(s[k], k .. " is gone")
				end
			end)
		end
	},
	{
		name = "ucihelper: RADIUS MAC authentication on an open vap goes in as raw lines",
		fn = function()
			-- ap.uc calls iface_authentication_server() only from its EAP branch
			-- (and from iface_ppsk), so on an open BSS the auth_server_* UCI
			-- options are stored and never reach hostapd. Raw per-BSS lines are
			-- the only route, and the port and secret repeat after each address
			-- because that is how hostapd reads them.
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "guest", radio = "radio0", security = "open",
						 mac_auth = true, radius = {
							auth = {{ip = "192.0.2.10", port = "1812", secret = "a"},
							        {ip = "192.0.2.11", port = "1812", secret = "a"}},
							acct = {{ip = "192.0.2.12", port = "1813", secret = "b"}},
							interim_interval = "600", dynamic_vlan = "2"}},
					}}, nil)
				end)
				local s = db.wireless.openuf_radio0_guest
				assert_eq(s.encryption, "none", "still an open BSS")
				assert_eq(table.concat(s.hostapd_bss_options, "\n"),
					"auth_server_addr=192.0.2.10\nauth_server_port=1812\n"
					.. "auth_server_shared_secret=a\n"
					.. "auth_server_addr=192.0.2.11\nauth_server_port=1812\n"
					.. "auth_server_shared_secret=a\nmacaddr_acl=2",
					"the server triplets, then the RADIUS MAC ACL")
				assert_nil(s.auth_server_addr,
					"and nothing through UCI, where it would be dropped")
				-- Accounting is different: iface_accounting_server() runs for every
				-- auth type, so those options work as options.
				assert_eq(table.concat(s.acct_server_addr, " "), "192.0.2.12",
					"the accounting server still goes through UCI")
				assert_eq(s.radius_acct_interim_interval, "600", "and its interval")
				-- hostapd needs a vlan_file before it can put a station on a
				-- RADIUS-assigned VLAN, and openUF writes no wifi-vlan sections, so
				-- "2" (required) here would reject every client on the WLAN.
				assert_nil(s.dynamic_vlan, "the RADIUS VLAN mode is not honoured")
			end)
		end
	},
	{
		-- OpenWrt 24.10's hostapd.sh reads the old option names and ignores
		-- the canonical ones without a word (checked by running it).
		name = "ucihelper: on a legacy wifi generator the RADIUS options take the names it reads",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._read_file = function(path)
					if path == "/lib/netifd/hostapd.sh" then return "append_auth_server" end
				end
				local plugins = ucihelper._plugins
				ucihelper._plugins = {vap_options = function(extra)
					local t = extra.hostapd_bss_options or {}
					t[#t + 1] = "a=b c"
					t[#t + 1] = "d=e"
					extra.hostapd_bss_options = t
				end}
				local ok, err = pcall(silently, function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise", wlanconf_id = "w1",
						 radius = {auth = {{ip = "192.0.2.10", port = "1812", secret = "s e c"}},
							acct = {{ip = "192.0.2.12", port = "1813", secret = "b"}},
							interim_interval = "600", nas_id = "ap",
							das = {client = "127.0.0.1", secret = "hop it", port = "3801",
								dispatch = {port = "3799", from = {}}}}},
						{ssid = "guest", radio = "radio0", security = "open", mac_auth = true,
						 wlanconf_id = "w2",
						 radius = {auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {},
							das = {client = "192.0.2.11", secret = "x", port = "3802"}}},
					}}, nil)
				end)
				ucihelper._plugins = plugins
				assert_true(ok, tostring(err))
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.auth_server[1], "192.0.2.10")
				assert_eq(s.auth_port, "1812")
				assert_eq(s.auth_secret, "s e c")
				assert_eq(s.acct_server[1], "192.0.2.12")
				assert_eq(s.acct_port, "1813")
				assert_eq(s.acct_secret, "b")
				assert_eq(s.acct_interval, "600")
				assert_eq(s.nasid, "ap")
				assert_eq(s.dae_client, "127.0.0.1")
				assert_eq(s.dae_secret, "hop it")
				assert_eq(s.dae_port, "3801")
				for _, k in ipairs({"auth_server_addr", "auth_server_shared_secret",
						"nas_identifier", "radius_das_client", "radius_das_port"}) do
					assert_nil(s[k], k)
				end
				assert_eq(table.concat(s.hostapd_bss_options, ","), "d=e",
					"a line with a space would be split into two")
				local g = db.wireless.openuf_radio0_guest
				assert_eq(g.auth_server[1], "192.0.2.10", "hostapd.sh adds the ACL itself")
				-- a MAC filter would put its own macaddr_acl after hostapd.sh's 2;
				-- the raw line comes last and wins
				assert_eq(table.concat(g.hostapd_bss_options, ","), "macaddr_acl=2,d=e",
					"no raw server lines")
				assert_nil(g.dae_client, "no DAS outside Enterprise there")
				assert_nil(g.radius_das_client)
				local port, plan = ucihelper.das_plan()
				assert_eq(port, 3799)
				assert_eq(#plan, 1)
				assert_eq(plan[1].secret, "hop it")
				assert_eq(plan[1].port, 3801)
				assert_eq(plan[1].nas_id, "ap")
			end)
		end
	},
	{
		name = "ucihelper: a legacy generator gets key caching by its name, and says what it cannot do",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._read_file = function(path)
					if path == "/lib/netifd/hostapd.sh" then return "append_auth_server" end
				end
				local write = ucihelper._write_file
				ucihelper._write_file = function() return true end
				local said, orig = {}, io.stderr
				io.stderr = {write = function(_, t) said[#said + 1] = t end}
				local ok, err = pcall(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise", okc = true,
						 radius = {auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}}, acct = {}}},
						{ssid = "guest", radio = "radio0", security = "open",
						 mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}},
					}, network_table = {}}, {net = {lan_cpueth = "eth1"}})
				end)
				io.stderr = orig
				ucihelper._write_file = write
				assert_true(ok, tostring(err))
				assert_eq(db.wireless.openuf_radio0_corp.auth_cache, "1")
				assert_nil(db.wireless.openuf_radio0_corp.okc)
				assert_contains(table.concat(said), "does not apply MAC-based VLANs")
				assert_not_nil(db.wireless.openuf_radio0_guest_vlan20, "planned, so it is the script that drops it")
			end)
		end
	},
	{
		name = "ucihelper: MAC authentication on an EAP vap keeps the UCI server options",
		fn = function()
			-- The same WLAN setting, on a WLAN whose encryption lands in ap.uc's
			-- EAP branch: there the generator emits the server block itself, so
			-- only macaddr_acl needs a raw line.
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
						 mac_auth = true, radius = {
							auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {}, dynamic_vlan = "2"}},
					}}, nil)
				end)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(table.concat(s.auth_server_addr, " "), "192.0.2.10",
					"the servers go through UCI")
				assert_eq(table.concat(s.hostapd_bss_options, ","), "macaddr_acl=2",
					"and only the MAC ACL is raw")
				assert_eq(s.dynamic_vlan, "2", "an EAP WLAN keeps its RADIUS VLAN mode")
			end)
		end
	},
	{
		name = "ucihelper: MAC authentication writes nothing unless the controller asks",
		fn = function()
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
						 radius = {auth = {{ip = "192.0.2.10", port = "1812",
						  secret = "a"}}, acct = {}}},
					}}, nil)
				end)
				local s = db.wireless.openuf_radio0_corp
				assert_nil(s.hostapd_bss_options, "no macaddr_acl line")
				assert_nil(s.macaddr_acl, "and no option of that name either")
			end)
		end
	},
	{
		name = "ucihelper: Dynamic Authorization joins the client and the secret",
		fn = function()
			-- radius_das_client holds both, separated by a space: hostapd takes the
			-- first token as the address and the rest of the line as the secret.
			-- ap.uc would do that join itself, but only inside its EAP branch, so
			-- radius_das_secret must never be written -- on a PSK or open BSS it
			-- would be stored and dropped, leaving hostapd a client with no
			-- secret. Written the same way for every auth type for that reason.
			for _, sec in ipairs({"wpa2-enterprise", "wpa2", "open"}) do
				with_ucihelper(function(db)
					silently(function()
						ucihelper.apply_config({radio_table = {}, vap_table = {
							{ssid = "corp", radio = "radio0", security = sec,
							 x_passphrase = sec == "wpa2" and "hunter22" or nil,
							 mac_auth = sec ~= "wpa2-enterprise" or nil,
							 radius = {
								auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
								acct = {},
								das = {client = "192.0.2.11", secret = "s3cret too",
								       port = "3801"}}},
						}}, nil)
					end)
					local s = db.wireless.openuf_radio0_corp
					assert_eq(s.radius_das_client, "192.0.2.11 s3cret too",
						sec .. ": address and secret on one line")
					assert_eq(s.radius_das_port, "3801", sec .. ": the port")
					assert_nil(s.radius_das_secret,
						sec .. ": never the option the generator may ignore")
				end)
			end
			-- No das block, no listener: hostapd's own radius_das_port default is
			-- 0, so leaving both out is the off state.
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
						 radius = {auth = {{ip = "192.0.2.10", port = "1812",
						  secret = "a"}}, acct = {}}},
					}}, nil)
				end)
				assert_nil(db.wireless.openuf_radio0_corp.radius_das_client,
					"no client without a das block")
				assert_nil(db.wireless.openuf_radio0_corp.radius_das_port, "no port either")
			end)
		end
	},
	{
		name = "ucihelper: a WLAN behind the DAS dispatcher stores its clients, das_plan reads them back",
		fn = function()
			with_ucihelper(function(db)
				silently(function()
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2-enterprise",
						 wlanconf_id = "w1",
						 radius = {
							auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {}, nas_id = "corp-ap",
							das = {client = "127.0.0.1", secret = "hop secret", port = "3801",
							       dispatch = {port = "3799", from = {
							         {cidr = "192.0.2.11/32", secret = "c"},
							         {cidr = "198.51.100.0/24", secret = "d d"}}}}}},
						{ssid = "open", radio = "radio0", security = "open", wlanconf_id = "w2",
						 mac_auth = true,
						 radius = {
							auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {},
							das = {client = "127.0.0.1", secret = "h2", port = "3802",
							       dispatch = {port = "3799", from = {}}}}},
						{ssid = "direct", radio = "radio0", security = "wpa2-enterprise",
						 wlanconf_id = "w3",
						 radius = {
							auth = {{ip = "192.0.2.10", port = "1812", secret = "a"}},
							acct = {},
							das = {client = "192.0.2.11", secret = "b", port = "3803"}}},
					}}, nil)
				end)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.radius_das_client, "127.0.0.1 hop secret", "hostapd hears the dispatcher")
				assert_eq(s.openuf_das_dispatch, "3799", "the dispatcher's port")
				assert_eq(s.openuf_das_from[2], "198.51.100.0/24 d d", "its clients")
				assert_nil(db.wireless.openuf_radio0_direct.openuf_das_dispatch, "none for a direct one")
				local port, plan = ucihelper.das_plan()
				assert_eq(port, 3799, "port")
				assert_eq(#plan, 2, "the two WLANs behind it, not the direct one")
				local by = {}
				for _, e in ipairs(plan) do by[e.ssid] = e end
				assert_eq(by.corp.port, 3801, "hostapd's port")
				assert_eq(by.corp.secret, "hop secret", "hostapd's secret")
				assert_eq(by.corp.nas_id, "corp-ap", "the pushed NAS-Identifier")
				assert_eq(by.corp.device, "radio0", "where its BSSID is looked up")
				assert_eq(#by.corp.from, 2, "both clients")
				assert_nil(by.open.nas_id, "none pushed: the BSSID")
				assert_eq(#by.open.from, 0, "no clients")
			end)
			with_ucihelper(function()
				assert_nil(ucihelper.das_plan(), "no WLAN, no port")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes wpa_group_rekey and leaves it alone when absent",
		fn = function()
			for _, c in ipairs({{"3600", "3600"}, {"0", "0"}, {nil, nil}}) do
				with_ucihelper(function(db)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", group_rekey = c[1]},
					}}, nil)
					assert_eq(db.wireless.openuf_radio0_corp.wpa_group_rekey, c[2],
						"group_rekey=" .. tostring(c[1]))
				end)
			end
		end
	},
	{
		name = "ucihelper: apply_config turns 802.11k on from the WLAN's own toggle, and only then",
		fn = function()
			local K = {"ieee80211k", "rrm_neighbor_report", "rrm_beacon_report"}
			for _, c in ipairs({{true, "1"}, {false, nil}, {nil, nil}}) do
				with_ucihelper(function(db)
					ucihelper.apply_config({radio_table = {}, vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", rrm = c[1]},
					}}, nil)
					for _, k in ipairs(K) do
						assert_eq(db.wireless.openuf_radio0_corp[k], c[2],
							k .. " with rrm=" .. tostring(c[1]))
					end
				end)
			end
			-- Band Steering still forces it on, whatever the WLAN says.
			with_ucihelper(function(db)
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "corp", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22", rrm = false},
				}}, nil, {band_steering_active = true})
				for _, k in ipairs(K) do
					assert_eq(db.wireless.openuf_radio0_corp[k], "1", k .. " under steering")
				end
			end)
		end
	},
	{
		name = "ucihelper: apply_config omits the Force WiFi 4 options when the vap has neither",
		fn = function()
			with_ucihelper(function(db)
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, nil)
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.bss_load_update_period, nil, "no bss_load_update_period written")
				assert_eq(s.openuf_iot, nil, "no openuf_iot marker written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config disables a radio and its VAP, and round-trips it back",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._uci.cursor():set("wireless", "radio0", "wifi-device")
				ucihelper.apply_config({
					radio_table = {{name = "radio0", disabled = true}},
					vap_table   = {{ssid = "net", radio = "radio0",
						security = "wpa2", x_passphrase = "hunter22", disabled = true}},
				}, nil)
				assert_eq(db.wireless.radio0.disabled, "1", "wifi-device disabled")
				assert_eq(db.wireless.openuf_radio0_net.disabled, "1", "wifi-iface disabled")
				-- The outbound radio_table/vap_table already read `disabled`
				-- off UCI, so the controller sees its own push reflected back.
				assert_true(ucihelper.get_radio_table()[1].disabled, "reported back as disabled")
			end)
		end
	},
	{
		name = "ucihelper: apply_config re-enables explicitly, but leaves UCI alone when unset",
		fn = function()
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "disabled", "1")

				-- nil means "the wire did not say" -- a radio the user disabled
				-- by hand must survive a push that never mentions status.
				ucihelper.apply_config({radio_table = {{name = "radio0", channel = 6}},
					vap_table = {}}, nil)
				assert_eq(db.wireless.radio0.disabled, "1", "untouched when disabled is nil")

				-- An explicit enabled must clear it, or a radio could never be
				-- switched back on from the controller.
				ucihelper.apply_config({radio_table = {{name = "radio0", disabled = false}},
					vap_table = {}}, nil)
				assert_eq(db.wireless.radio0.disabled, "0", "explicit enable clears it")
			end)
		end
	},
	{
		name = "ucihelper: an applied htmode round-trips back out via get_radio_table().ht",
		fn = function()
			-- radio_table[].ht is what build_json turns into the outbound
			-- spectrum_table width. Before ieee_mode was parsed, openUF only
			-- ever echoed a width it had never applied.
			with_ucihelper(function()
				-- The wifi-device section already exists on a real device;
				-- rf_config only mutates it.
				ucihelper._uci.cursor():set("wireless", "radio0", "wifi-device")
				local resp = {
					vap_table = {},
					radio_table = {{name = "radio0", htmode = "HT40", channel = 6}},
				}
				ucihelper.apply_config(resp, nil)
				local radios = ucihelper.get_radio_table()
				assert_eq(radios[1].ht, "HT40", "applied htmode reported back as ht")
			end)
		end
	},
	{
		name = "ucihelper: use_only_unifi_wlan disables hand-configured SSIDs, not openuf_ ones",
		fn = function()
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "default_radio0", "wifi-iface")
				cursor:set("wireless", "default_radio0", "ssid", "MyOwnWiFi")
				local resp = {
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22"},
					},
				}
				ucihelper.apply_config(resp, {config = {use_only_unifi_wlan = true}})
				assert_eq(db.wireless.default_radio0.disabled, "1", "user SSID disabled")
				assert_eq(db.wireless.default_radio0.openuf_autodisabled, "1", "and stamped")
				assert_eq(db.wireless.openuf_radio0_corp.disabled, nil,
					"openUF's own vap is never disabled")
			end)
		end
	},
	{
		name = "ucihelper: use_only_unifi_wlan=false leaves hand-configured SSIDs alone",
		fn = function()
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "default_radio0", "wifi-iface")
				cursor:set("wireless", "default_radio0", "ssid", "MyOwnWiFi")
				ucihelper.apply_config({radio_table = {}, vap_table = {}},
					{config = {use_only_unifi_wlan = false}})
				assert_eq(db.wireless.default_radio0.disabled, nil, "left untouched")
			end)
		end
	},
	{
		name = "ucihelper: turning use_only_unifi_wlan off re-enables only what openUF disabled",
		fn = function()
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "mine", "wifi-iface")
				cursor:set("wireless", "theirs", "wifi-iface")
				-- An SSID the user disabled themselves: never stamped, so it
				-- must not be switched back on behind their back.
				cursor:set("wireless", "theirs", "disabled", "1")

				ucihelper.set_wlan_exclusive(true)
				assert_eq(db.wireless.mine.disabled, "1", "ours disabled")
				assert_eq(db.wireless.theirs.openuf_autodisabled, nil,
					"already-disabled SSID not stamped")

				ucihelper.set_wlan_exclusive(false)
				assert_eq(db.wireless.mine.disabled, "0", "re-enabled")
				assert_eq(db.wireless.theirs.disabled, "1",
					"user's own disabled SSID stays disabled")
			end)
		end
	},
	{
		name = "ucihelper: use_only_unifi_wlan commits nothing once the SSIDs are already off",
		fn = function()
			-- Every push calls this, and after the first one each branch is a
			-- no-op -- but it used to commit regardless, so the steady state
			-- rewrote /etc/config/wireless on the overlay for no change at all.
			with_ucihelper(function(db, cmds, commits)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "theirs", "wifi-iface")

				ucihelper.set_wlan_exclusive(true)
				assert_eq(db.wireless.theirs.disabled, "1", "disabled on the first pass")
				assert_eq(commits.wireless, 1, "which is a change, so it commits")

				ucihelper.set_wlan_exclusive(true)
				ucihelper.set_wlan_exclusive(true)
				assert_eq(commits.wireless, 1, "and then nothing more to write")

				-- A real change still reaches the flash.
				ucihelper.set_wlan_exclusive(false)
				assert_eq(db.wireless.theirs.disabled, "0", "re-enabled")
				assert_eq(commits.wireless, 2, "and committed")
			end)
		end
	},
	{
		name = "ucihelper: use_only_unifi_wlan never switches off a mesh or station link",
		fn = function()
			-- The option is about SSIDs COMPETING with the controller's on the
			-- air. A mesh point or a station interface is a link, not a
			-- competing SSID -- and it may be this AP's own uplink, in which
			-- case disabling it takes the device off the network with no way
			-- back short of a serial console.
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "mesh0", "wifi-iface")
				cursor:set("wireless", "mesh0", "mode", "mesh")
				cursor:set("wireless", "backhaul", "wifi-iface")
				cursor:set("wireless", "backhaul", "mode", "sta")
				-- An ordinary foreign SSID, and one that says so explicitly:
				-- both are still fair game.
				cursor:set("wireless", "theirs", "wifi-iface")
				cursor:set("wireless", "explicit_ap", "wifi-iface")
				cursor:set("wireless", "explicit_ap", "mode", "ap")

				ucihelper.set_wlan_exclusive(true)
				assert_eq(db.wireless.mesh0.disabled, nil, "the mesh point is left alone")
				assert_eq(db.wireless.backhaul.disabled, nil, "and so is the station link")
				assert_eq(db.wireless.theirs.disabled, "1", "a foreign SSID is still disabled")
				assert_eq(db.wireless.explicit_ap.disabled, "1",
					"including one that names mode=ap explicitly")
			end)
		end
	},
	{
		name = "ucihelper: a mesh link openUF had already disabled is switched back on",
		fn = function()
			-- The other half of the exemption: a device that ran an older
			-- openUF has the stamp on its backhaul already. Exempting it has
			-- to repair that, not freeze it -- and it has to happen while
			-- use_only_unifi_wlan is still ON, since that is the state the
			-- device is in.
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "mesh0", "wifi-iface")
				cursor:set("wireless", "mesh0", "mode", "mesh")
				cursor:set("wireless", "mesh0", "disabled", "1")
				cursor:set("wireless", "mesh0", "openuf_autodisabled", "1")

				ucihelper.set_wlan_exclusive(true)
				assert_eq(db.wireless.mesh0.disabled, "0", "switched back on")
				assert_eq(db.wireless.mesh0.openuf_autodisabled, "0", "and the stamp cleared")
			end)
		end
	},
	{
		name = "ucihelper: get_vap_table does not report a mesh link as a phantom VAP",
		fn = function()
			-- A non-AP iface has no SSID to report and is not a BSS the
			-- controller can provision; it went out as a nameless VAP with no
			-- clients.
			with_ucihelper(function()
				seed_radios({"radio0"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "mesh0", "wifi-iface")
				cursor:set("wireless", "mesh0", "device", "radio0")
				cursor:set("wireless", "mesh0", "mode", "mesh")
				ucihelper.wlan_add("radio0", "corp", "wpa2", "hunter22", nil, nil, "wlan-1")
				local vaps = ucihelper.get_vap_table()
				assert_eq(#vaps, 1, "only the real access point is reported")
				assert_eq(vaps[1].essid, "corp", "and it is the right one")
			end)
		end
	},
	{
		name = "ucihelper: a missing cfg is treated as use_only_unifi_wlan=false",
		fn = function()
			with_ucihelper(function(db)
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "default_radio0", "wifi-iface")
				ucihelper.apply_config({radio_table = {}, vap_table = {}}, nil)
				assert_eq(db.wireless.default_radio0.disabled, nil,
					"no cfg threaded through -- must not disable a stranger's SSID")
			end)
		end
	},
	{
		name = "ucihelper: get_radio_table echoes minrssi_enabled/minrssi_rssi as raw UCI values",
		fn = function()
			with_ucihelper(function(db)
				local uci = ucihelper._uci
				local cursor = uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "channel", "6")
				cursor:set("wireless", "radio0", "minrssi_enabled", "1")
				cursor:set("wireless", "radio0", "minrssi_rssi", "15")
				cursor:set("wireless", "radio1", "wifi-device")
				cursor:set("wireless", "radio1", "channel", "36")
				local radios = ucihelper.get_radio_table()
				assert_eq(radios[1].min_rssi_enabled, true, "radio0 minrssi enabled")
				assert_eq(radios[1].min_rssi_raw, 15, "radio0 minrssi raw wire value")
				assert_eq(radios[2].min_rssi_enabled, false, "radio1 minrssi not enabled")
				assert_eq(radios[2].min_rssi_raw, nil, "radio1 has no minrssi_rssi set")
			end)
		end
	},
	{
		name = "ucihelper: get_radio_table reads Load balance's cap back",
		fn = function()
			with_ucihelper(function()
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "loadbalance_maxsta", "3")
				cursor:set("wireless", "radio1", "wifi-device")
				local radios = ucihelper.get_radio_table()
				assert_eq(radios[1].loadbalance_maxsta, 3, "radio0's cap, as a number")
				assert_nil(radios[2].loadbalance_maxsta, "radio1: off")
			end)
		end
	},
	{
		name = "ucihelper: get_radio_table reports only the modelmap's hwassign radios",
		fn = function()
			with_ucihelper(function()
				seed_radios({"radio0", "radio1", "radio2"})
				local all = ucihelper.get_radio_table()
				assert_eq(#all, 3, "no hwassign -> every wifi-device is reported")
				local some = ucihelper.get_radio_table({"radio0", "radio1"})
				assert_eq(#some, 2, "hwassign filters the report")
				assert_eq(some[1].name, "radio0", "kept radio0")
				assert_eq(some[2].name, "radio1", "kept radio1")
				assert_eq(#ucihelper.get_radio_table({}), 3,
					"empty hwassign means unset, not 'report nothing'")
			end)
		end
	},
	{
		name = "ucihelper: rf_config refuses to create a radio this device does not have",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				-- Every rf_config write is a cursor:set on a named section,
				-- which in UCI CREATES it. A controller naming a phy we don't
				-- have (stale device record, config cloned off another AP, a
				-- model whose radio count differs from the real hardware)
				-- would otherwise materialize a phantom wifi-device that no
				-- driver backs -- and get_radio_table would then report it
				-- back as a real radio, forever.
				local ok = ucihelper.rf_config("radio7", "HT20", 11, 20)
				assert_eq(ok, false, "reports the refusal to its caller")
				assert_nil(db.wireless.radio7, "no phantom section created")
				assert_true(ucihelper.rf_config("radio0", "HT20", 11, 20) ~= false,
					"a radio that exists is still configured")
				assert_eq(db.wireless.radio0.channel, "11", "real radio written")
			end)
		end
	},
	{
		name = "ucihelper: apply_config skips unknown radios but still applies known ones",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				ucihelper.apply_config({
					vap_table = {},
					radio_table = {
						{name = "radio9", htmode = "HT20", channel = 1},
						{name = "radio0", htmode = "HT40", channel = 11},
					},
				}, nil)
				assert_nil(db.wireless.radio9, "unknown radio ignored")
				assert_eq(db.wireless.radio0.htmode, "HT40",
					"one bad entry does not abort the rest of the push")
			end)
		end
	},
	{
		name = "ucihelper: phy_caps parses real iw phy output per band, not per Band index",
		fn = function()
			with_ucihelper(function()
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				local caps = ucihelper.phy_caps()
				assert_not_nil(caps.ng, "2.4GHz band recognized from its frequencies")
				assert_not_nil(caps.na, "5GHz band recognized from its frequencies")
				assert_eq(caps.ng.max_kind, 1, "ath9k 2.4GHz is HT-only")
				assert_eq(caps.ng.max_width, 40, "ath9k 2.4GHz tops out at HT40")
				assert_eq(caps.na.max_kind, 2, "ath10k 5GHz is VHT, not HE")
				assert_eq(caps.na.max_width, 80,
					"'neither 160 nor 80+80' must not be read as 160 support")
				assert_eq(caps.ng.max_txpower, 20, "2.4GHz max dBm")
				assert_eq(caps.na.max_txpower, 30, "5GHz max dBm across usable channels")
				assert_eq(tostring(caps.na.max_txpower), "30",
					"whole dBm, not the 30.0 float `iw` prints")
				-- The ACS candidate list (rf_config's chanlist). 169 is "no
				-- IR": it still counts toward max_txpower above, but an AP may
				-- not beacon there, so it is not a channel ACS may pick.
				assert_eq(table.concat(caps.ng.channels, ","), "1,6,13",
					"every usable 2.4GHz channel, in order")
				assert_eq(table.concat(caps.na.channels, ","), "36,52,149",
					"'no IR' is excluded from the candidate channels")
			end)
		end
	},
	{
		-- radio.<n>.acsdfs / radio.<n>.blklst, the site's auto-channel DFS
		-- switch and channel blacklist (wifi_caps2 0x10). hostapd has no
		-- blacklist, so the blacklist is inverted against the band's own legal
		-- channel list -- read from the same `iw phy` output phy_caps parses.
		name = "ucihelper: rf_config turns the controller's channel blacklist into a chanlist",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				seed_radios({"radio0", "radio1"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "band", "2g")
				cursor:set("wireless", "radio1", "band", "5g")
				-- 2.4GHz: the default "conservative" site preset blacklists
				-- everything but 1/6/11, and this phy only has 1, 6 and 13.
				ucihelper.rf_config("radio0", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, {2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 14})
				local cl = db.wireless.radio0.chanlist
				assert_eq(#cl, 2, "only the channels this radio has and the site allows")
				assert_eq(cl[1], "1", "channel 1 kept")
				assert_eq(cl[2], "6", "channel 6 kept")
				assert_eq(db.wireless.radio0.openuf_chanlist, "1", "openUF stamps what it wrote")
				-- 5GHz, same push: acsdfs=disabled is its own hostapd flag,
				-- not part of the candidate list.
				ucihelper.rf_config("radio1", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, true, nil)
				assert_eq(db.wireless.radio1.acs_exclude_dfs, "1", "ACS must skip DFS")
				assert_nil(db.wireless.radio1.chanlist, "no blacklist, no chanlist")
				-- A 5 GHz blacklist naming only what the regdomain already
				-- withholds narrows nothing, so it writes nothing rather than
				-- churning the band's whole channel list into UCI every push.
				ucihelper.rf_config("radio1", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, {165})
				assert_nil(db.wireless.radio1.chanlist,
					"a blacklist this radio has nothing in common with writes no chanlist")
				ucihelper.rf_config("radio1", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, false, nil)
				assert_eq(db.wireless.radio1.acs_exclude_dfs, "0", "DFS allowed again")
			end)
		end
	},
	{
		name = "ucihelper: the chanlist is torn down when the blacklist leaves the wire",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				seed_radios({"radio0", "radio1"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio1", "band", "5g")
				ucihelper.rf_config("radio1", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, {52})
				assert_eq(table.concat(db.wireless.radio1.chanlist, ","), "36,149", "narrowed")
				-- The site clearing its blacklist is the key simply vanishing.
				ucihelper.rf_config("radio1", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, nil)
				assert_nil(db.wireless.radio1.chanlist, "chanlist removed with the blacklist")
				assert_nil(db.wireless.radio1.openuf_chanlist, "stamp removed too")
				-- A chanlist openUF never wrote is the user's own and stays,
				-- on 2.4 GHz too, where Auto otherwise means 1/6/11.
				cursor:set("wireless", "radio1", "chanlist", {"149"})
				ucihelper.rf_config("radio1", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, nil)
				assert_eq(db.wireless.radio1.chanlist[1], "149", "hand-set chanlist untouched")
				cursor:set("wireless", "radio0", "band", "2g")
				cursor:set("wireless", "radio0", "chanlist", {"13"})
				ucihelper.rf_config("radio0", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, nil)
				assert_eq(table.concat(db.wireless.radio0.chanlist, ","), "13",
					"the 1/6/11 default does not replace a hand-set list")
			end)
		end
	},
	{
		-- U7LR 6.8.2 ubntbox 0x462968: 2.4 GHz ACS considers 1, 6 and 11 only
		-- (driver acs_2g_allch 0) unless the blacklist names all three; the
		-- blacklist comes off whichever set that leaves.
		name = "ucihelper: 2.4 GHz auto-channel picks from 1/6/11 unless all three are blacklisted",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._popen = function() return ARCHER_C5_IW_PHY .. [[
Wiphy phy2
	Band 1:
		Capabilities: 0x11ef
			HT20/HT40
		Frequencies:
			* 2417.0 MHz [2] (20.0 dBm)
			* 2462.0 MHz [11] (20.0 dBm)
]]
				end
				seed_radios({"radio0"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "band", "2g")
				local function run(chan, blk)
					ucihelper.rf_config("radio0", nil, chan, nil, nil, nil, nil, nil,
						nil, nil, nil, nil, blk)
					local cl = db.wireless.radio0.chanlist
					return cl and table.concat(cl, ",") or "-"
				end
				-- Legal here: 1, 2, 6, 11, 13.
				assert_eq(run("auto", nil), "1,6,11", "no blacklist: 1/6/11")
				assert_eq(db.wireless.radio0.openuf_chanlist, "1", "stamped")
				assert_eq(run("auto", {14}), "1,6,11", "a blacklist without 1/6/11 keeps all three")
				assert_eq(run("auto", {6}), "1,11", "a blacklisted 6 comes off")
				assert_eq(run("auto", {1, 11}), "6", "only 6 left")
				assert_eq(run("auto", {1, 6}), "11", "two of the three do not open the band")
				assert_eq(run("auto", {1, 6, 11}), "2,13",
					"all three blacklisted: the whole band minus the blacklist")
				assert_eq(run("auto", {1, 6, 11, 2}), "13", "still minus the blacklist")
				-- A pinned channel runs no ACS: no candidate list, nothing in
				-- hostapd's config to restart the radio over.
				assert_eq(run(11, nil), "-", "fixed channel: no chanlist")
				assert_nil(db.wireless.radio0.openuf_chanlist, "and the stamp is gone")
				assert_eq(run("auto", nil), "1,6,11", "back on Auto: 1/6/11 again")
			end)
		end
	},
	{
		name = "ucihelper: two radios on one band contribute their channels to one candidate list",
		fn = function()
			with_ucihelper(function()
				-- The mirror image of the cipher intersection below: a channel
				-- the hosting radio cannot use is dropped by ACS itself, but a
				-- channel missing from the list is one ACS can never pick.
				ucihelper._popen = function() return ARCHER_C5_IW_PHY .. [[
Wiphy phy2
	Band 1:
		Capabilities: 0x11ef
			HT20/HT40
		Frequencies:
			* 2462.0 MHz [11] (20.0 dBm)
]]
				end
				ucihelper._phy_caps_cache = nil
				assert_eq(table.concat(ucihelper.phy_caps().ng.channels, ","), "1,6,11,13",
					"both phys' channels, deduped and sorted")
			end)
		end
	},
	{
		name = "ucihelper: an unknown or fully blacklisted channel set leaves auto-channel alone",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "band", "2g")
				-- No `iw` output at all: narrowing on a guess could hand ACS a
				-- list with nothing usable on it. Distinguished from the
				-- fully-blacklisted case below by what it logs -- the outcome
				-- is the same, the cause is not.
				ucihelper._popen = function() return "" end
				local real, log = io.stderr, {}
				io.stderr = {write = function(_, ...)
					for _, s in ipairs({...}) do log[#log + 1] = s end
				end}
				local ok, err = pcall(ucihelper.rf_config, "radio0", nil, "auto", nil,
					nil, nil, nil, nil, nil, nil, nil, nil, {2})
				io.stderr = real
				assert_true(ok, "rf_config survives an unreadable channel list: " .. tostring(err))
				assert_true(table.concat(log):find("cannot read", 1, true) ~= nil,
					"logged as unreadable, not as a blacklist that covers everything")
				assert_nil(db.wireless.radio0.chanlist, "unknown channel set: no chanlist")
				assert_nil(db.wireless.radio0.openuf_chanlist, "and nothing stamped")
				-- A radio on ACS whose section declares no band: band_for_device
				-- falls back to the channel number, and "auto" is not one, so
				-- it answers "na" for any radio. Narrowing on that guess would
				-- hand a 2.4 GHz radio a list of 5 GHz channels -- an ACS with
				-- nothing it can tune.
				ucihelper._phy_caps_cache = nil
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				local cur = ucihelper._uci.cursor()
				cur:delete("wireless", "radio0", "band")
				ucihelper.rf_config("radio0", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, {2})
				assert_nil(db.wireless.radio0.chanlist, "a guessed band writes nothing")
				cur:set("wireless", "radio0", "band", "2g")

				-- Every channel the radio has, blacklisted.
				ucihelper._phy_caps_cache = nil
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				ucihelper.rf_config("radio0", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, {1, 6, 13})
				assert_nil(db.wireless.radio0.chanlist, "empty candidate list is never written")
				-- No band and no blacklist: nothing to narrow, nothing to say.
				cur:delete("wireless", "radio0", "band")
				log = {}
				io.stderr = {write = function(_, ...)
					for _, s in ipairs({...}) do log[#log + 1] = s end
				end}
				ucihelper.rf_config("radio0", nil, "auto", nil, nil, nil, nil, nil,
					nil, nil, nil, nil, nil)
				io.stderr = real
				assert_nil(db.wireless.radio0.chanlist, "unknown band: no 1/6/11 guess")
				assert_eq(#log, 0, "and no log line without a blacklist to ignore")
			end)
		end
	},
	{
		name = "ucihelper: rf_config writes the controller's regdomain to UCI",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				ucihelper.rf_config("radio0", nil, 36, nil, nil, nil, nil, nil, "CZ")
				assert_eq(db.wireless.radio0.country, "CZ", "regdomain written")
			end)
		end
	},
	{
		name = "ucihelper: a regdomain change invalidates the cached driver capabilities",
		fn = function()
			with_ucihelper(function()
				-- Per-channel dBm limits are regdomain-derived, so max_txpower
				-- read under the old domain is stale the moment it changes.
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				seed_radios({"radio0"})
				ucihelper.phy_caps()
				assert_true(ucihelper._phy_caps_cache ~= nil, "capabilities cached")
				ucihelper.rf_config("radio0", nil, nil, nil, nil, nil, nil, nil, "CZ")
				assert_nil(ucihelper._phy_caps_cache, "cache dropped on a regdomain change")
			end)
		end
	},
	{
		name = "ucihelper: an unchanged regdomain does not churn the capability cache",
		fn = function()
			with_ucihelper(function()
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				seed_radios({"radio0"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "country", "CZ")
				ucihelper.phy_caps()
				ucihelper.rf_config("radio0", nil, 36, nil, nil, nil, nil, nil, "CZ")
				assert_true(ucihelper._phy_caps_cache ~= nil,
					"same country -> cache kept, no re-probe every push")
			end)
		end
	},
	{
		name = "ucihelper: rf_config skips beacon_rate on a driver that cannot set it",
		fn = function()
			with_ucihelper(function(db)
				-- hostapd does not ignore an unsupported beacon rate, it
				-- refuses to start the interface -- one option takes the whole
				-- band off the air. Real Archer C5 v1, 2.4GHz ath9k:
				--   nl80211: Driver does not support setting Beacon frame rate
				--   Failed to set beacon parameters
				--   Interface initialization failed
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				seed_radios({"radio1"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio1", "band", "2g")
				ucihelper.rf_config("radio1", nil, nil, nil, nil, nil,
					{basic_rate = {"1000"}, beacon_rate = 1000})
				assert_eq(db.wireless.radio1.basic_rate[1], "1000",
					"the rate floor itself still applies")
				assert_nil(db.wireless.radio1.beacon_rate,
					"beacon_rate withheld from a driver without BEACON_RATE_LEGACY")
			end)
		end
	},
	{
		name = "ucihelper: rf_config writes beacon_rate where the driver supports it",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._popen = function() return IW_PHY_WITH_BEACON_RATE end
				seed_radios({"radio1"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio1", "band", "2g")
				ucihelper.rf_config("radio1", nil, nil, nil, nil, nil,
					{basic_rate = {"12000"}, beacon_rate = 12000})
				assert_eq(db.wireless.radio1.beacon_rate, "120",
					"written, and converted to hostapd's 100-kbps units")
			end)
		end
	},
	{
		name = "ucihelper: rf_config writes beacon_rate when capability is unknown",
		fn = function()
			with_ucihelper(function(db)
				-- No iw output: do what the controller asked rather than
				-- withhold config on a guess.
				ucihelper._popen = function() return "" end
				seed_radios({"radio1"})
				ucihelper.rf_config("radio1", nil, nil, nil, nil, nil,
					{basic_rate = {"12000"}, beacon_rate = 12000})
				assert_eq(db.wireless.radio1.beacon_rate, "120",
					"unknown capability -> unchanged behavior")
			end)
		end
	},
	{
		name = "ucihelper: 2.4GHz caps at 40MHz even on an HE radio",
		fn = function()
			-- An HE 2.4GHz radio is HE *and* 40MHz-only; the band has no
			-- 80MHz channel to widen into. Deriving the width from the PHY
			-- alone reported 80 here, and clamp_htmode only narrows to 40 for
			-- kind "HT", so a pushed HE80 reached hostapd unchanged -- which
			-- treats a width it cannot program as fatal and never starts the
			-- radio. Every earlier board was HT-only on 2.4GHz, so nothing
			-- could reach this until real 802.11ax hardware did.
			with_ucihelper(function()
				ucihelper._popen = function() return AX3000T_IW_PHY end
				local caps = ucihelper.phy_caps()
				assert_eq(caps.ng.max_kind, 3, "the 2.4GHz radio really is HE")
				assert_eq(caps.ng.max_width, 40, "and still tops out at 40MHz")
				assert_eq(ucihelper.clamp_htmode("ng", "HE80"), "HE40",
					"a wide 2.4GHz push is narrowed, not passed through")
				local out, requested = ucihelper.clamp_htmode("ng", "HE40")
				assert_eq(out, "HE40", "HE40 fits and is left alone")
				assert_nil(requested, "so nothing is reported as clamped")
			end)
		end
	},
	{
		name = "ucihelper: the 2.4GHz cap does not narrow 5GHz on the same board",
		fn = function()
			-- The cap is keyed on the band, not applied device-wide: this
			-- board's 5GHz radio is VHT160 and must stay that way.
			with_ucihelper(function()
				ucihelper._popen = function() return AX3000T_IW_PHY end
				local caps = ucihelper.phy_caps()
				assert_eq(caps.na.max_width, 160, "5GHz keeps its 160MHz")
				assert_eq(caps.na.max_kind, 3, "and its HE")
				assert_eq(ucihelper.clamp_htmode("na", "HE160"), "HE160",
					"an HE160 push on 5GHz is honoured")
				assert_eq(ucihelper.clamp_htmode("na", "HE80"), "HE80", "as is HE80")
			end)
		end
	},
	{
		name = "ucihelper: clamp_htmode drops HE/VHT the hardware cannot do",
		fn = function()
			with_ucihelper(function()
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				-- The whole point of the fix: openUF claims to be a WiFi-6
				-- U6-InWall, so an HE push at ath9k/ath10k is the expected
				-- case, not an edge case.
				assert_eq(ucihelper.clamp_htmode("na", "HE80"), "VHT80",
					"HE80 -> VHT80 on a VHT-only 5GHz radio")
				assert_eq(ucihelper.clamp_htmode("ng", "HE40"), "HT40",
					"HE40 -> HT40 on an HT-only 2.4GHz radio")
				assert_eq(ucihelper.clamp_htmode("ng", "VHT80"), "HT40",
					"width clamps too: no VHT and no 80MHz on 2.4GHz")
				assert_eq(ucihelper.clamp_htmode("na", "HE160"), "VHT80",
					"160MHz clamps to the radio's real 80MHz ceiling")
			end)
		end
	},
	{
		name = "ucihelper: clamp_htmode never widens or upgrades what was asked for",
		fn = function()
			with_ucihelper(function()
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				local hit, orig = ucihelper.clamp_htmode("na", "HT20")
				assert_eq(hit, "HT20", "a request below the ceiling is left alone")
				assert_nil(orig, "no clamp reported when nothing changed")
				assert_eq(ucihelper.clamp_htmode("na", "VHT40"), "VHT40", "VHT40 fits")
				assert_eq(ucihelper.clamp_htmode("na", "NOHT"), "NOHT",
					"non <PHY><width> values pass through untouched")
			end)
		end
	},
	{
		name = "ucihelper: clamp_htmode leaves the request alone when caps are unknown",
		fn = function()
			with_ucihelper(function()
				-- No `iw`, or output this parser doesn't understand: the
				-- controller's request must survive unmodified rather than be
				-- clamped to a guess.
				ucihelper._popen = function() return "" end
				assert_eq(ucihelper.clamp_htmode("na", "HE80"), "HE80",
					"unknown capability -> unchanged")
			end)
		end
	},
	{
		name = "ucihelper: rf_config writes the clamped htmode to UCI",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "band", "5g")
				cursor:set("wireless", "radio1", "wifi-device")
				cursor:set("wireless", "radio1", "band", "2g")
				ucihelper.rf_config("radio0", "HE80", 36)
				ucihelper.rf_config("radio1", "HE20", 6)
				assert_eq(db.wireless.radio0.htmode, "VHT80",
					"5GHz radio gets the clamped mode, not the pushed HE80")
				assert_eq(db.wireless.radio1.htmode, "HT20", "2.4GHz radio clamped to HT20")
			end)
		end
	},
	{
		name = "ucihelper: get_radio_table reports the driver's real max_txpower",
		fn = function()
			with_ucihelper(function()
				ucihelper._popen = function() return ARCHER_C5_IW_PHY end
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "band", "5g")
				cursor:set("wireless", "radio1", "wifi-device")
				cursor:set("wireless", "radio1", "band", "2g")
				local radios = ucihelper.get_radio_table()
				assert_eq(radios[1].max_txpower, 30, "5GHz radio reports its own ceiling")
				assert_eq(radios[2].max_txpower, 20, "2.4GHz radio reports its own ceiling")
			end)
		end
	},
	{
		name = "ucihelper: get_radio_table falls back to the static max_txpower default",
		fn = function()
			with_ucihelper(function()
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "wifi-device")
				cursor:set("wireless", "radio0", "band", "5g")
				local radios = ucihelper.get_radio_table()
				assert_eq(radios[1].max_txpower, ucihelper.RADIO_DEFAULTS.max_txpower,
					"no iw output -> documented default, not nil")
			end)
		end
	},
	{
		name = "ucihelper: kick_station issues a single hostapd_cli deauthenticate",
		fn = function()
			with_ucihelper(function(db)
				local calls = {}
				ucihelper._run_cmd = function(cmd) calls[#calls + 1] = cmd; return true end
				ucihelper.kick_station("wlan0", "aa:bb:cc:dd:ee:ff")
				assert_eq(#calls, 1, "exactly one command run")
				assert_true(calls[1]:find("hostapd_cli", 1, true) ~= nil, "uses hostapd_cli")
				assert_true(calls[1]:find("-i wlan0", 1, true) ~= nil, "targets the given interface")
				assert_true(calls[1]:find("deauthenticate aa:bb:cc:dd:ee:ff", 1, true) ~= nil,
					"deauthenticates the given mac")
				-- Both go into a command line: nothing else gets that far.
				assert_false(ucihelper.kick_station("wlan0; reboot", "aa:bb:cc:dd:ee:ff"), "bad ifname")
				assert_false(ucihelper.kick_station("-i", "aa:bb:cc:dd:ee:ff"), "option-like ifname")
				assert_false(ucihelper.kick_station("wlan0", "aa:bb:cc:dd:ee:ff;reboot"), "bad mac")
				assert_eq(#calls, 1, "and runs nothing")
			end)
		end
	},
	{
		name = "ucihelper: changing a WLAN's VLAN tears the old L2 down",
		fn = function()
			-- Confirmed live: moving the IoT network from VLAN 20 to 10 in
			-- the controller left br-openuf20 and its eth1.20 member behind
			-- on both APs -- a bridge with a tagged sub-device sitting on the
			-- trunk forever, and a running config that no longer matches what
			-- the controller asked for.
			with_ucihelper(function(db, cmds)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				local cfg = {net = {lan_cpueth = "eth1"}}
				local function push(vlan)
					return {radio_table = {}, vap_table = {
						{ssid = "iot", radio = "radio0", security = "wpa2",
						 x_passphrase = "hunter22", vlan_enabled = true, vlan = vlan}}}
				end

				ucihelper.apply_config(push(20), cfg)
				assert_not_nil(db.network.openuf_vlan20, "VLAN 20 L2 created")
				assert_not_nil(db.network.openuf_brdev20, "with its bridge")

				ucihelper.apply_config(push(10), cfg)
				assert_not_nil(db.network.openuf_vlan10, "VLAN 10 L2 created")
				assert_not_nil(db.network.openuf_brdev10, "with its bridge")
				assert_nil(db.network.openuf_vlan20, "VLAN 20 interface removed")
				assert_nil(db.network.openuf_brdev20, "VLAN 20 bridge removed")
			end)
		end
	},
	{
		name = "ucihelper: removing the last tagged WLAN removes its VLAN L2",
		fn = function()
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				local cfg = {net = {lan_cpueth = "eth1"}}
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "iot", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22", vlan_enabled = true, vlan = 20}}}, cfg)
				assert_not_nil(db.network.openuf_vlan20, "created")

				-- The WLAN is gone; an untagged one remains.
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "home", radio = "radio0", security = "wpa2",
					 x_passphrase = "hunter22"}}}, cfg)
				assert_nil(db.network.openuf_vlan20, "interface torn down")
				assert_nil(db.network.openuf_brdev20, "bridge torn down")
			end)
		end
	},
	{
		name = "ucihelper: the prune never touches a hand-made VLAN interface",
		fn = function()
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "iot_vlan99", "interface")
				c:set("network", "iot_vlan99", "device", "br-iot99")
				ucihelper.prune_vlan_networks({})
				assert_not_nil(db.network.iot_vlan99,
					"only openuf_-prefixed sections are ever deleted")
			end)
		end
	},
	{
		name = "ucihelper: a regdomain change does not leave the old domain's caps cached forever",
		fn = function()
			-- rf_config dropped the cache when it wrote a new country -- but
			-- the DRIVER only picks the domain up when `wifi reload` restarts
			-- the radios, later in the same apply_config pass and
			-- asynchronously at that. rf_config re-reads the caps moments
			-- later (clamp_htmode, the beacon_rate check), so the cache came
			-- straight back holding the OLD domain's channel list, DFS flags
			-- and TX power limits -- and kept them until the daemon restarted.
			-- The max_txpower reported to the controller, i.e. the bound on
			-- its TX Power slider, was then the wrong regdomain's.
			local orig_popen, orig_time = ucihelper._popen, ucihelper._time
			local reads, clock = 0, 1000
			local function count_iw_read(cmd)
				if tostring(cmd):match("^iw phy") then reads = reads + 1 end
				return ""
			end
			ucihelper._time = function() return clock end
			-- Only the `iw phy` read is counted: phy_caps also runs the
			-- nl80211 cipher probe, and this test is about the caching of
			-- the capability read, not about how many commands it takes.
			ucihelper._popen = count_iw_read
			ucihelper._phy_caps_cache = nil
			ucihelper._phy_caps_read_at = nil
			ucihelper._phy_caps_unstable_until = nil

			ucihelper.phy_caps()
			ucihelper.phy_caps()
			assert_eq(reads, 1, "normally read once and cached")

			with_ucihelper(function()
				seed_radios({"radio0"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "band", "5g")
				ucihelper._time = function() return clock end
				-- Only the `iw phy` read is counted: phy_caps also runs the
			-- nl80211 cipher probe, and this test is about the caching of
			-- the capability read, not about how many commands it takes.
			ucihelper._popen = count_iw_read
				ucihelper.rf_config("radio0", nil, nil, nil, nil, nil, nil, nil, "PA")
			end)
			-- Only the `iw phy` read is counted: phy_caps also runs the
			-- nl80211 cipher probe, and this test is about the caching of
			-- the capability read, not about how many commands it takes.
			ucihelper._popen = count_iw_read

			reads = 0
			ucihelper.phy_caps()
			assert_eq(reads, 1, "the write itself drops the cache")
			ucihelper.phy_caps()
			assert_eq(reads, 1, "and a re-read moments later is still cached")

			-- One heartbeat later, still inside the settle window: re-read,
			-- because by now `wifi reload` may have landed.
			clock = clock + 10
			ucihelper.phy_caps()
			assert_eq(reads, 2, "re-read once the reload has had time to land")

			-- Past the window: back to cache-forever, no more re-reads.
			clock = clock + 3600
			ucihelper.phy_caps()
			local settled = reads
			ucihelper.phy_caps()
			clock = clock + 3600
			ucihelper.phy_caps()
			assert_eq(reads, settled, "and once settled it is cached again")

			ucihelper._popen, ucihelper._time = orig_popen, orig_time
			ucihelper._phy_caps_cache = nil
			ucihelper._phy_caps_read_at = nil
			ucihelper._phy_caps_unstable_until = nil
		end
	},
	{
		name = "ucihelper: one ubus status call serves a whole payload, and none crosses a reload",
		fn = function()
			-- get_ifname_for_radio/get_ifname_for_vap each forked
			-- `ubus call network.wireless status` afresh: once per VAP in
			-- get_vap_table, once per radio, once per VAP again -- ten
			-- identical forks per heartbeat on a two-radio, four-SSID box.
			local orig = ucihelper._popen
			local calls = 0
			ucihelper._popen = function()
				calls = calls + 1
				return '{"radio0":{"interfaces":['
					.. '{"ifname":"wlan0","config":{"ssid":"corp"}},'
					.. '{"ifname":"wlan0-1","config":{"ssid":"guest"}}]}}'
			end

			-- Outside a pass: unchanged, one fork per call. That is what keeps
			-- the suite's per-test _popen stubs independent of one another.
			ucihelper.get_ifname_for_vap("radio0", "corp")
			ucihelper.get_ifname_for_vap("radio0", "guest")
			assert_eq(calls, 2, "no pass open -- every call forks, as before")

			calls = 0
			ucihelper.begin_pass()
			assert_eq(ucihelper.get_ifname_for_vap("radio0", "corp"), "wlan0", "first lookup")
			assert_eq(ucihelper.get_ifname_for_vap("radio0", "guest"), "wlan0-1", "second lookup")
			assert_eq(ucihelper.get_ifname_for_radio("radio0"), "wlan0", "and a radio lookup")
			assert_eq(calls, 1, "one fork for the whole pass")

			-- A `wifi reload` drops it: netifd may hand the interfaces new
			-- netdev names on the way back up, and reusing a name read before
			-- the reload would point the blocker and the shaper at the old one.
			ucihelper._ws_cache = nil
			ucihelper.get_ifname_for_vap("radio0", "corp")
			assert_eq(calls, 2, "a dropped cache is re-read even inside the pass")

			ucihelper.end_pass()
			calls = 0
			ucihelper.get_ifname_for_vap("radio0", "corp")
			ucihelper.get_ifname_for_vap("radio0", "corp")
			assert_eq(calls, 2, "and the pass really is closed")
			ucihelper._popen = orig
		end
	},
	{
		name = "ucihelper: apply_config drops the ifname cache after wifi reload",
		fn = function()
			with_ucihelper(function(db, cmds)
				ucihelper.begin_pass()
				ucihelper._ws_cache = {status = {radio0 = {interfaces = {}}}}
				ucihelper.apply_config({radio_table = {}, vap_table = {}}, {config = {}})
				assert_nil(ucihelper._ws_cache,
					"a name read before the reload is never reused after it")
				ucihelper.end_pass()
			end)
		end
	},
	{
		name = "ucihelper: two SSIDs differing only in punctuation get two sections",
		fn = function()
			-- A UCI section name may contain only [A-Za-z0-9_], so the SSID is
			-- sanitized into one -- and that is lossy: "Guest WiFi",
			-- "Guest-WiFi" and "Guest_WiFi" all became
			-- openuf_radio0_Guest_WiFi. Two of them on one radio shared a
			-- section and the second silently overwrote the first, which is
			-- the same collapse the per-radio keying exists to prevent, one
			-- level down.
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				ucihelper.wlan_add("radio0", "Guest WiFi", "wpa2", "hunter22", nil, nil, "wlan-1")
				ucihelper.wlan_add("radio0", "Guest-WiFi", "wpa2", "hunter22", nil, nil, "wlan-2")

				local found = {}
				for name, sec in pairs(db.wireless or {}) do
					if type(sec) == "table" and sec.ssid then found[sec.ssid] = name end
				end
				assert_eq(found["Guest WiFi"] ~= nil, true, "the first SSID survives")
				assert_eq(found["Guest-WiFi"] ~= nil, true, "and so does the second")
				assert_true(found["Guest WiFi"] ~= found["Guest-WiFi"],
					"in two DIFFERENT sections")
			end)
		end
	},
	{
		name = "ucihelper: an SSID needing no sanitizing keeps the section name it always had",
		fn = function()
			-- The suffix is added only when the name was ALTERED, so nothing
			-- already deployed is renamed by this.
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				ucihelper.wlan_add("radio0", "corp", "wpa2", "hunter22", nil, nil, "wlan-1")
				assert_true(db.wireless.openuf_radio0_corp ~= nil,
					"a clean SSID is still openuf_<radio>_<ssid>")
			end)
		end
	},
	{
		name = "ucihelper: one wireless read serves a whole payload, and hwassign still filters",
		fn = function()
			-- get_radio_table was called twice per heartbeat -- once by
			-- build_json with the modelmap's hwassign, once by get_vap_table
			-- with none -- so /etc/config/wireless was loaded through a fresh
			-- cursor twice for one answer.
			with_ucihelper(function(db)
				seed_radios({"radio0", "radio1", "radio2"})
				local seed = ucihelper._uci.cursor()
				for _, r in ipairs({"radio0", "radio1", "radio2"}) do
					seed:set("wireless", r, "country", "CZ")
				end
				local reads = 0
				local real_cursor = ucihelper._uci.cursor
				ucihelper._uci.cursor = function(...)
					reads = reads + 1
					return real_cursor(...)
				end

				-- No pass open: every call reads, exactly as before.
				ucihelper.end_pass()
				ucihelper.get_radio_table()
				ucihelper.get_radio_table()
				assert_eq(reads, 2, "no pass open -- every call reads, as before")

				reads = 0
				ucihelper.begin_pass()
				local all      = ucihelper.get_radio_table()
				local assigned = ucihelper.get_radio_table({"radio0", "radio1"})
				assert_eq(reads, 1, "one wireless read for the whole payload")

				-- The trap: the two callers want DIFFERENT filtering of the
				-- same rows. A memo holding the filtered result would change
				-- which radios vap_table can resolve against.
				assert_eq(#all, 3, "get_vap_table's call still sees every radio")
				assert_eq(#assigned, 2, "and build_json's still honours hwassign")
				assert_eq(assigned[1].name, "radio0", "the assigned ones")
				assert_eq(assigned[2].name, "radio1", "and only those")

				-- Each caller gets its own tables: build_json writes the
				-- hardware caps onto what it gets and strips the internal
				-- fields, which must not reach the other caller or the memo.
				assigned[1].country = nil
				assigned[1].nss     = 3
				local again = ucihelper.get_radio_table()
				assert_eq(again[1].country, "CZ", "a caller's writes do not reach the memo")
				assert_nil(again[1].nss, "nor its added fields")
				assert_eq(all[1].country, "CZ", "nor the other caller's copy")

				ucihelper.end_pass()
				reads = 0
				ucihelper.get_radio_table()
				ucihelper.get_radio_table()
				assert_eq(reads, 2, "the pass is closed -- every call reads again")

				ucihelper._uci.cursor = real_cursor
			end)
		end
	},
	{
		name = "ucihelper: a pass reads the wireless config once for the schedule check and the payload",
		fn = function()
			-- schedule_vaps runs every tick, get_vap_table and get_radio_table
			-- every heartbeat; each opened its own cursor and walked the
			-- package again for the same answer.
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				local seed = ucihelper._uci.cursor()
				seed:set("wireless", "openuf_radio0_a", "wifi-iface")
				seed:set("wireless", "openuf_radio0_a", "device", "radio0")
				seed:set("wireless", "openuf_radio0_a", "ssid", "a")
				seed:set("wireless", "openuf_radio0_a", "openuf_wlanconf_id", "w1")
				seed:set("wireless", "openuf_radio0_a", "openuf_schedule", "mon|0000-0600")
				seed:set("wireless", "openuf_radio0_b", "wifi-iface")
				seed:set("wireless", "openuf_radio0_b", "device", "radio0")
				seed:set("wireless", "openuf_radio0_b", "ssid", "b")
				seed:set("wireless", "openuf_radio0_b", "openuf_wlanconf_id", "w2")
				ucihelper.get_ifnames_for_vap = function(_, ssid) return {"phy0-" .. ssid} end
				local cursors, walks = 0, 0
				local real_cursor = ucihelper._uci.cursor
				-- The mock hands out one shared cursor object: wrap its
				-- foreach once.
				local counted = {}
				ucihelper._uci.cursor = function(...)
					cursors = cursors + 1
					local c = real_cursor(...)
					if not counted[c] then
						counted[c] = true
						local real_foreach = c.foreach
						c.foreach = function(self, pkg, typ, fn)
							if typ == "wifi-iface" then walks = walks + 1 end
							return real_foreach(self, pkg, typ, fn)
						end
					end
					return c
				end
				local ok, err = pcall(function()
					ucihelper.end_pass()
					local before_s = ucihelper.schedule_vaps()
					local before_v = ucihelper.get_vap_table()
					assert_eq(walks, 2, "no pass open -- each reader walks, as before")

					cursors, walks = 0, 0
					assert_true(ucihelper.begin_pass(), "begin_pass opened the pass")
					assert_false(ucihelper.begin_pass(), "a nested begin_pass joins it")
					local s = ucihelper.schedule_vaps()
					local v = ucihelper.get_vap_table()
					ucihelper.get_radio_table()
					local w = ucihelper.wlanconf_ifnames({w2 = true})
					assert_eq(cursors, 1, "one cursor for the pass")
					assert_eq(walks, 1, "one walk of the wifi-iface sections")
					assert_eq(#s, 1, "the schedule check still sees its one VAP")
					assert_eq(s[1].ifnames[1], before_s[1].ifnames[1], "the same one")
					assert_eq(#v, #before_v, "the payload lists the same VAPs")
					for i = 1, #v do
						assert_eq(v[i].name, before_v[i].name, "in the same order")
						assert_eq(v[i].id, before_v[i].id, "with the same ids")
					end
					assert_eq(#w, 1, "and the guest lookup filters the shared rows")
					assert_eq(w[1].ssid, "b", "to the right VAP")

					ucihelper.end_pass()
					walks = 0
					ucihelper.schedule_vaps()
					ucihelper.schedule_vaps()
					assert_eq(walks, 2, "the pass is closed -- every call walks again")
				end)
				ucihelper._uci.cursor = real_cursor
				ucihelper.end_pass()
				if not ok then error(err, 0) end
			end)
		end
	},
	{
		name = "ucihelper: nothing read before a `wifi reload` is reused after it",
		fn = function()
			-- The radio rows come from the very config apply_config just
			-- rewrote, so the reload has to drop them along with the netdev
			-- names -- otherwise the enforcement that runs after the reload
			-- reads the config as it was before the push.
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				ucihelper.begin_pass()
				ucihelper.get_radio_table()
				assert_not_nil(ucihelper._pass_cache, "the pass is holding rows")
				pcall(ucihelper.apply_config, {}, nil, nil)
				assert_nil(ucihelper._pass_cache, "and the reload dropped them")
				ucihelper.end_pass()
			end)
		end
	},
	{
		name = "ucihelper: ap_ifnames lists AP-mode VAP netdevs in radio order and skips sta/mesh backhauls",
		fn = function()
			local orig = ucihelper._popen
			ucihelper._popen = function()
				return '{"radio1":{"up":true,"interfaces":[{"section":"a","ifname":"phy1-ap0","config":{"mode":"ap","ssid":"x"}},'
					.. '{"section":"b","ifname":"phy1-sta0","config":{"mode":"sta","ssid":"up"}}]},'
					.. '"radio0":{"up":true,"interfaces":[{"section":"c","ifname":"phy0-ap0","config":{"ssid":"x"}},'
					.. '{"section":"d","ifname":"phy0-mesh0","config":{"mode":"mesh","mesh_id":"m"}},'
					.. '{"section":"e","config":{"mode":"ap","ssid":"pending"}}]}}'
			end
			ucihelper.end_pass()
			local ok, names = pcall(ucihelper.ap_ifnames)
			ucihelper._popen = orig
			assert_true(ok, tostring(names))
			assert_eq(table.concat(names, ","), "phy0-ap0,phy1-ap0", "AP VAPs only, radio0 first; an interface without an ifname yet is skipped")
			ucihelper._popen = function() return "" end
			assert_eq(#ucihelper.ap_ifnames(), 0, "no ubus answer -> empty")
			ucihelper._popen = orig
		end
	},
	{
		name = "ucihelper: two radios on one band expose only the ciphers BOTH can program",
		fn = function()
			with_ucihelper(function()
				-- Rare, but real: a 2.4GHz-only phy beside a dual-band one.
				-- A WLAN on that band can land on either radio, so the band's
				-- cipher set has to be the intersection -- a union would hand
				-- one radio a cipher it cannot program, and hostapd treats
				-- that as fatal.
				local two = ARCHER_C5_IW_PHY .. [[
Wiphy phy2
	Band 1:
		Capabilities: 0x11ef
			HT20/HT40
		Frequencies:
			* 2412.0 MHz [1] (20.0 dBm)
]]
				ucihelper._popen = phy_probe(two, ARCHER_C5_CIPHERS
					.. "phy2 1027076 1027082\n")
				ucihelper._phy_caps_cache = nil
				assert_true(ucihelper.cipher_ok("ng", "ccmp256"),
					"both 2.4GHz phys report CCMP-256")
				assert_false(ucihelper.cipher_ok("ng", "gcmp"),
					"only one of them reports GCMP, so the band does not")

				-- And a phy the probe said nothing about makes the band
				-- unknown rather than empty: unknown never vetoes.
				ucihelper._popen = phy_probe(two, ARCHER_C5_CIPHERS)
				ucihelper._phy_caps_cache = nil
				assert_true(ucihelper.cipher_ok("ng", "gcmp"),
					"one unprobed phy on the band -> unknown, not a veto")
			end)
		end
	},
	{
		name = "ucihelper: the controller's pairwise cipher is honoured only where the radio can program it",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._popen = phy_probe(ARCHER_C5_IW_PHY, ARCHER_C5_CIPHERS)
				ucihelper._phy_caps_cache = nil
				seed_radios({"radio0", "radio1"})
				local cursor = ucihelper._uci.cursor()
				cursor:set("wireless", "radio0", "band", "5g")
				cursor:set("wireless", "radio1", "band", "2g")
				local warn = {}
				local real = io.stderr
				io.stderr = {write = function(_, s) warn[#warn + 1] = s end}
				local ok, err = pcall(ucihelper.apply_config, {
					radio_table = {},
					vap_table = {
						{ssid = "net", radio = "radio0", security = "wpa2",
						 x_passphrase = "secret", pairwise = "gcmp"},
						{ssid = "net", radio = "radio1", security = "wpa2",
						 x_passphrase = "secret", pairwise = "gcmp"},
					},
				}, nil)
				io.stderr = real
				if not ok then error(err, 0) end
				assert_eq(db.wireless.openuf_radio1_net.encryption, "psk2+gcmp",
					"the ath9k 2.4GHz radio reports GCMP, so the suffix is written")
				assert_eq(db.wireless.openuf_radio1_net.key, "secret",
					"and the passphrase still reaches the suffixed section")
				assert_eq(db.wireless.openuf_radio0_net.encryption, "psk2",
					"the ath10k 5GHz radio does not, so the default stands")
				assert_eq(db.wireless.openuf_radio0_net.key, "secret",
					"the refused WLAN is still a working WPA2 WLAN")
				assert_true(table.concat(warn):find("does not support it", 1, true) ~= nil,
					"and the refusal is logged, not silent")
			end)
		end
	},
	{
		name = "ucihelper: an unknown cipher probe never vetoes a pairwise cipher",
		fn = function()
			with_ucihelper(function(db)
				-- No ucode, no nl80211 binding, unparseable output: openUF
				-- must not refuse the controller's request because a probe
				-- failed -- the same contract every other clamp here keeps.
				ucihelper._popen = phy_probe(ARCHER_C5_IW_PHY, "")
				ucihelper._phy_caps_cache = nil
				seed_radios({"radio0"})
				ucihelper._uci.cursor():set("wireless", "radio0", "band", "5g")
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {{ssid = "net", radio = "radio0",
						security = "wpa2", pairwise = "ccmp256"}},
				}, nil)
				assert_eq(db.wireless.openuf_radio0_net.encryption, "psk2+ccmp256",
					"unknown capabilities leave the controller's request alone")
			end)
		end
	},
	{
		name = "ucihelper: a cipher suffix never lands on an EAP, OWE or 192-bit WLAN's base",
		fn = function()
			with_ucihelper(function(db)
				ucihelper._popen = phy_probe(AX3000T_IW_PHY, AX3000T_CIPHERS)
				ucihelper._phy_caps_cache = nil
				seed_radios({"radio0"})
				ucihelper._uci.cursor():set("wireless", "radio0", "band", "5g")
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {
						-- SECURITY_MAP already suffixes this one; a second
						-- suffix after the first would be ignored outright.
						{ssid = "eap", radio = "radio0",
						 security = "wpa2-enterprise", pairwise = "gcmp",
						 radius = {auth = {{ip = "192.0.2.10", port = 1812,
							secret = "shh"}}}},
						-- 192-bit pins GCMP-256 in the generator itself.
						{ssid = "suiteb", radio = "radio0",
						 security = "wpa3-enterprise-192", pairwise = "gcmp",
						 radius = {auth = {{ip = "192.0.2.10", port = 1812,
							secret = "shh"}}}},
						{ssid = "open", radio = "radio0", security = "owe",
						 pairwise = "gcmp"},
					},
				}, nil)
				assert_eq(db.wireless.openuf_radio0_eap.encryption, "wpa2+gcmp",
					"the EAP base keeps its single, replaced cipher suffix")
				assert_nil(db.wireless.openuf_radio0_eap.key,
					"and an EAP BSS still carries no passphrase")
				assert_eq(db.wireless.openuf_radio0_suiteb.encryption, "wpa3-192",
					"192-bit is left exactly as the generator wants it")
				assert_eq(db.wireless.openuf_radio0_open.encryption, "owe",
					"OWE has no pairwise cipher to override")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes okc and tdls_prohibit per WLAN",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0"})
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {
						{ssid = "corp", radio = "radio0", security = "wpa2",
						 okc = true, tdls_prohibit = true},
						{ssid = "guest", radio = "radio0", security = "wpa2",
						 okc = false, tdls_prohibit = false},
						{ssid = "bare", radio = "radio0", security = "wpa2"},
					},
				}, nil)
				assert_eq(db.wireless.openuf_radio0_corp.okc, "1", "auth_cache on")
				assert_eq(db.wireless.openuf_radio0_corp.tdls_prohibit, "1", "TDLS forbidden")
				assert_eq(db.wireless.openuf_radio0_guest.okc, "0",
					"off is written explicitly, not left to OpenWrt's default")
				assert_eq(db.wireless.openuf_radio0_guest.tdls_prohibit, "0", "TDLS allowed")
				assert_nil(db.wireless.openuf_radio0_bare.okc,
					"a WLAN the controller sent no auth_cache for is left alone")
				assert_nil(db.wireless.openuf_radio0_bare.tdls_prohibit, "same for TDLS")
			end)
		end
	},
	{
		name = "ucihelper: country_beacon collapses per-WLAN to one ieee80211d per radio",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0", "radio1", "radio2", "radio3"})
				-- Bands matter here: ieee80211d=0 is refused on 5 GHz (see the
				-- 802.11h test below), so the radios that are meant to end up
				-- at 0 have to be 2.4 GHz ones.
				local c = ucihelper._uci.cursor()
				for _, r in ipairs({"radio0", "radio1", "radio2", "radio3"}) do
					c:set("wireless", r, "band", "2g")
				end
				ucihelper.apply_config({
					radio_table = {{name = "radio0"}, {name = "radio1"},
						{name = "radio2"}, {name = "radio3"}},
					vap_table = {
						-- radio0: one WLAN wants the Country IE, one does not.
						-- The permissive fold wins -- the element is an
						-- advertisement, not a restriction.
						{ssid = "a", radio = "radio0", security = "wpa2",
						 country_beacon = false},
						{ssid = "b", radio = "radio0", security = "wpa2",
						 country_beacon = true},
						-- radio1 repeats radio0 in the opposite ORDER, which
						-- is what distinguishes the permissive fold from a
						-- plain last-one-wins assignment.
						{ssid = "c", radio = "radio1", security = "wpa2",
						 country_beacon = true},
						{ssid = "c2", radio = "radio1", security = "wpa2",
						 country_beacon = false},
						{ssid = "e", radio = "radio3", security = "wpa2",
						 country_beacon = false},
						-- radio2's WLAN carries the key not at all.
						{ssid = "d", radio = "radio2", security = "wpa2"},
					},
				}, nil)
				assert_eq(db.wireless.radio0.ieee80211d, "1",
					"any WLAN on the radio asking for it is enough")
				assert_eq(db.wireless.radio1.ieee80211d, "1",
					"and the order the WLANs arrive in makes no difference")
				assert_eq(db.wireless.radio3.ieee80211d, "0",
					"nobody asked: written off, so the applied state is visible")
				assert_nil(db.wireless.radio2.ieee80211d,
					"a radio no WLAN carried the key for is left alone")
			end)
		end
	},
	{
		-- A production outage, both boards, 2026-10-27: hostapd refuses the
		-- whole interface with "Cannot enable IEEE 802.11h without IEEE
		-- 802.11d enabled", and hostapd.uc emits ieee80211h=1 for every
		-- hw_mode 'a' radio with a country. The failure is
		-- `hostapd.add_iface failed` -- the 5 GHz phy stays down -- and it
		-- lands at the next `wifi reload`, not at the push that wrote the
		-- option, which is why the provision looked clean.
		name = "ucihelper: the Country IE is never turned off on a 5 GHz radio",
		fn = function()
			with_ucihelper(function(db)
				seed_radios({"radio0", "radio1", "radio2", "radio3", "radio4"})
				local c = ucihelper._uci.cursor()
				c:set("wireless", "radio0", "band", "5g")
				c:set("wireless", "radio1", "band", "2g")
				c:set("wireless", "radio2", "hwmode", "11a")
				c:set("wireless", "radio3", "channel", "36")
				-- radio4: no band, no hwmode, channel auto -- the band is not
				-- knowable, so it must NOT be the one that takes a radio down.
				c:set("wireless", "radio4", "channel", "auto")
				-- An earlier openUF left this radio at the value that breaks
				-- hostapd; the next push has to repair it, not leave it.
				c:set("wireless", "radio0", "ieee80211d", "0")
				ucihelper.apply_config({
					radio_table = {{name = "radio0"}, {name = "radio1"},
						{name = "radio2"}, {name = "radio3"}, {name = "radio4"}},
					vap_table = {
						{ssid = "a", radio = "radio0", security = "wpa2",
						 country_beacon = false},
						{ssid = "b", radio = "radio1", security = "wpa2",
						 country_beacon = false},
						{ssid = "c", radio = "radio2", security = "wpa2",
						 country_beacon = false},
						{ssid = "d", radio = "radio3", security = "wpa2",
						 country_beacon = false},
						{ssid = "e", radio = "radio4", security = "wpa2",
						 country_beacon = false},
					},
				}, nil)
				assert_eq(db.wireless.radio0.ieee80211d, "1",
					"band=5g: the controller's 'off' cannot be honoured, and the"
					.. " stale 0 is repaired")
				assert_eq(db.wireless.radio1.ieee80211d, "0",
					"band=2g: honoured, no 802.11h there")
				assert_eq(db.wireless.radio2.ieee80211d, "1", "hwmode=11a")
				assert_eq(db.wireless.radio3.ieee80211d, "1", "channel 36")
				assert_eq(db.wireless.radio4.ieee80211d, "1",
					"band unknown: treated as 5 GHz, because the cost of"
					.. " guessing wrong is a radio with no SSID on the air")
			end)
		end
	},
	{
		name = "ucihelper: apply_config writes an OWE WLAN as encryption=owe, transition as owe_transition=1",
		fn = function()
			with_ucihelper(function(db)
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {
						{ssid = "plain", radio = "radio0", security = "owe"},
						{ssid = "trans", radio = "radio0", security = "owe",
						 owe_transition = true, x_passphrase = "ignored"},
					},
				}, nil)
				local p = db.wireless.openuf_radio0_plain
				assert_eq(p.encryption, "owe", "OWE, not an open network")
				assert_nil(p.owe_transition, "pure OWE has no open BSS beside it")
				local t = db.wireless.openuf_radio0_trans
				assert_eq(t.encryption, "owe", "transition is written as owe too")
				assert_eq(t.owe_transition, "1", "the generator adds the open BSS")
				assert_nil(t.key, "OWE has no key")
			end)
		end
	},
	{
		name = "ucihelper: get_ifnames_for_vap adds an OWE transition section's open BSS from hostapd",
		fn = function()
			local orig = ucihelper._popen
			local calls = {}
			ucihelper._popen = function(cmd)
				calls[#calls + 1] = cmd
				if cmd:find("network.wireless status", 1, true) then
					return '{"radio0":{"interfaces":['
						.. '{"ifname":"phy0-ap0","config":{"ssid":"corp"}},'
						.. '{"ifname":"phy0-ap1","config":{"ssid":"cafe","encryption":"owe","owe_transition":true}}]}}'
				end
				if cmd:find('"iface":"phy0-ap1"', 1, true) then
					return '{"wpa":"2","wpa_key_mgmt":"OWE","owe_transition_ifname":"phy0-ap2"}'
				end
				return ""
			end
			ucihelper.end_pass()
			local ok, err = pcall(function()
				local cafe = ucihelper.get_ifnames_for_vap("radio0", "cafe")
				assert_eq(table.concat(cafe, ","), "phy0-ap1,phy0-ap2",
					"the section's own (OWE) netdev, then the open BSS")
				calls = {}
				local corp = ucihelper.get_ifnames_for_vap("radio0", "corp")
				assert_eq(table.concat(corp, ","), "phy0-ap0", "an ordinary VAP has one")
				for _, c in ipairs(calls) do
					assert_true(c:find("bss_info", 1, true) == nil,
						"and costs no hostapd call")
				end
				assert_eq(#ucihelper.get_ifnames_for_vap("radio0", "nosuch"), 0,
					"an unresolvable VAP has none")
				assert_eq(table.concat(ucihelper.ap_ifnames(), ","),
					"phy0-ap0,phy0-ap1,phy0-ap2", "l2guard covers the open BSS too")
			end)
			ucihelper._popen = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: apply_config writes private pre-shared keys as wifi-station + wifi-vlan sections",
		fn = function()
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("network", "br_lan", "device")
				c:set("network", "br_lan", "name", "br-lan")
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {{ssid = "keys", radio = "radio0", security = "wpa2",
						x_passphrase = "basepass123", ppsk = {
							{key = "keydefault1"},
							{key = "keyvlan20a", vid = 20},
							{key = "keyvlan30a", vid = 30},
							{key = "keyvlan20b", vid = 20},
						}}},
				}, {net = {lan_cpueth = "eth1"}})
				local iface = "openuf_radio0_keys"
				local w = db.wireless
				assert_eq(w[iface].key, "basepass123", "the WLAN's own key stays")
				assert_eq(w[iface].network, "lan", "the VAP itself is untagged")
				assert_eq(w[iface].dynamic_vlan, "1", "mirrors the wire's dynamic_vlan=1")

				local s1 = w[iface .. "_psk1"]
				assert_eq(s1[".type"], "wifi-station", "a station section per key")
				assert_eq(s1.iface[1], iface, "tied to its VAP: without iface netifd applies it to every VAP")
				assert_eq(s1.mac[1], "00:00:00:00:00:00", "any client may use the key")
				assert_eq(s1.key, "keydefault1", "the passphrase")
				assert_nil(s1.vid, "no vid: the VAP's own network")
				assert_eq(w[iface .. "_psk2"].vid, "20", "key 2 on VLAN 20")
				assert_eq(w[iface .. "_psk4"].vid, "20", "key 4 shares VLAN 20")

				local v20 = w[iface .. "_vlan20"]
				assert_eq(v20[".type"], "wifi-vlan", "one wifi-vlan per VLAN")
				assert_eq(v20.iface[1], iface, "tied to its VAP")
				assert_eq(v20.vid, "20", "vid")
				assert_eq(v20.name, "20", "netdev <vap>-20")
				assert_eq(v20.network[1], "openuf_vlan20", "bridged into VLAN 20's network")
				assert_eq(w[iface .. "_vlan30"].network[1], "openuf_vlan30", "and 30's")
				assert_not_nil(db.network.openuf_vlan20, "VLAN 20 got its L2")
				assert_not_nil(db.network.openuf_vlan30, "VLAN 30 too, and neither was pruned")
				local nvlan = 0
				for _, sec in pairs(w) do
					if sec[".type"] == "wifi-vlan" then nvlan = nvlan + 1 end
				end
				assert_eq(nvlan, 2, "VLAN 20 once, though two keys use it")
			end)
		end
	},
	{
		name = "ucihelper: a station-bound private key becomes a wifi-station for that MAC only",
		fn = function()
			with_ucihelper(function(db)
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {{ssid = "keys", radio = "radio0", security = "wpa3",
						x_passphrase = "basepass123", ppsk = {
							{key = "anystation1"},
							{key = "stationkey1", mac = "aa:bb:cc:dd:ee:01"},
						}}},
				}, {net = {lan_cpueth = "eth1"}})
				local w = db.wireless
				assert_eq(w.openuf_radio0_keys_psk1.mac[1], "00:00:00:00:00:00", "any station")
				assert_eq(w.openuf_radio0_keys_psk2.mac[1], "aa:bb:cc:dd:ee:01", "that station")
				assert_eq(w.openuf_radio0_keys_psk2.key, "stationkey1", "its key")
			end)
		end
	},
	{
		name = "ucihelper: a key whose VLAN has no network is left out, not put on the VAP's",
		fn = function()
			with_ucihelper(function(db)
				-- No lan_cpueth: openUF cannot build any VLAN here. The VLAN
				-- key's client would otherwise land on the untagged LAN.
				ucihelper.apply_config({
					radio_table = {},
					vap_table = {{ssid = "keys", radio = "radio0", security = "wpa2",
						x_passphrase = "basepass123", ppsk = {
							{key = "keyvlan20a", vid = 20},
							{key = "keydefault1"},
						}}},
				}, nil)
				local w = db.wireless
				assert_nil(w.openuf_radio0_keys_psk1, "the VLAN key is not provisioned")
				assert_nil(w.openuf_radio0_keys_vlan20, "nor its VLAN")
				assert_eq(w.openuf_radio0_keys_psk2.key, "keydefault1", "the untagged key is")
			end)
		end
	},
	{
		name = "ucihelper: keys and VLANs go away with their VAP, the user's own stay",
		fn = function()
			with_ucihelper(function(db)
				local c = ucihelper._uci.cursor()
				c:set("wireless", "mine", "wifi-station")
				c:set("wireless", "mine", "key", "userkey99")
				local keys = {{ssid = "keys", radio = "radio0", security = "wpa2",
					x_passphrase = "basepass123", ppsk = {{key = "keyvlan20a", vid = 20}}},
					{ssid = "other", radio = "radio1", security = "wpa2",
					x_passphrase = "basepass123", ppsk = {{key = "keyother1"}}}}
				local cfg = {net = {lan_cpueth = "eth1"}}
				ucihelper.apply_config({radio_table = {}, vap_table = keys}, cfg)
				assert_not_nil(db.wireless.openuf_radio0_keys_psk1, "fixture: provisioned")

				ucihelper.wlan_clear("radio1")
				assert_nil(db.wireless.openuf_radio1_other_psk1, "radio1's key goes with radio1")
				assert_not_nil(db.wireless.openuf_radio0_keys_psk1, "radio0's stays")
				assert_not_nil(db.wireless.openuf_radio0_keys_vlan20, "and its VLAN")

				-- The controller turns PPSK off: the next push has no keys.
				ucihelper.apply_config({radio_table = {}, vap_table = {
					{ssid = "keys", radio = "radio0", security = "wpa2",
					 x_passphrase = "basepass123"}}}, cfg)
				assert_nil(db.wireless.openuf_radio0_keys_psk1, "key gone")
				assert_nil(db.wireless.openuf_radio0_keys_vlan20, "VLAN gone")
				assert_nil(db.wireless.openuf_radio0_keys.dynamic_vlan, "dynamic_vlan gone")
				assert_nil(db.network.openuf_vlan20, "and the VLAN's L2 pruned")
				assert_eq(db.wireless.mine.key, "userkey99", "the user's own station untouched")
			end)
		end
	},
	{
		name = "ucihelper: a key's VLAN netdev counts as the VAP's, and maps back to its BSS",
		fn = function()
			local orig = ucihelper._popen
			ucihelper._popen = function(cmd)
				if cmd:find("network.wireless status", 1, true) then
					return '{"radio0":{"interfaces":['
						.. '{"ifname":"phy0-ap0","config":{"ssid":"keys"},'
						.. '"vlans":[{"section":"openuf_radio0_keys_vlan20","ifname":"phy0-ap0-20"},'
						.. '{"section":"openuf_radio0_keys_vlan30"}]}]}}'
				end
				return ""
			end
			ucihelper.end_pass()
			local ok, err = pcall(function()
				assert_eq(table.concat(ucihelper.get_ifnames_for_vap("radio0", "keys"), ","),
					"phy0-ap0,phy0-ap0-20", "a VLAN not up yet has no ifname and is skipped")
				assert_eq(table.concat(ucihelper.ap_ifnames(), ","), "phy0-ap0,phy0-ap0-20",
					"l2guard covers it too")
				assert_eq(ucihelper.bss_ifname("phy0-ap0-20"), "phy0-ap0",
					"hostapd lives on the VAP")
				assert_eq(ucihelper.bss_ifname("phy0-ap0"), "phy0-ap0", "a VAP is its own")
			end)
			ucihelper._popen = orig
			ucihelper._vlan_parent = {}
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: MAC-based VLANs become an accept file, its VLAN sections and a raw accept_mac_file line",
		fn = function()
			local files, removed = {}, {}
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function(path, c) files[path] = c; return true end
			ucihelper._remove_file = function(path) removed[path] = true end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {{ssid = "home", radio = "radio0", security = "wpa2",
							x_passphrase = "basepass123", mac_vlans = {
								{mac = "00:00:5e:00:53:01", vid = 20},
								{mac = "00:00:5e:00:53:02", vid = 30},
								{mac = "00:00:5e:00:53:03", vid = 20},
							}}},
					}, {net = {lan_cpueth = "eth1"}})
					local iface = "openuf_radio0_home"
					local w = db.wireless
					local path = "/etc/openuf/macvlan-" .. iface
					assert_eq(table.concat(w[iface].hostapd_bss_options, ","),
						"accept_mac_file=" .. path,
						"hostapd is pointed at openUF's own file, not OpenWrt's maclist")
					assert_nil(w[iface].macfile, "macfile is only for the allow-filter case")
					assert_nil(w[iface].macaddr_acl,
						"and nothing restricts access: unlisted clients still join")
					assert_eq(w[iface].dynamic_vlan, "1",
						"so ap.uc emits vlan_no_bridge and netifd keeps the bridge")
					-- The LEADING blank line is load-bearing: without it the
					-- allow-list case joins openUF's first line onto the last
					-- address ap.uc wrote, and hostapd reads that silently as
					-- the WRONG station. See mac_vlan_plan.
					assert_eq(files[path],
						"\n# openUF: MAC-based VLANs. Rebuilt on every config push."
						.. "\n00:00:5e:00:53:01 20\n00:00:5e:00:53:02 30"
						.. "\n00:00:5e:00:53:03 20\n",
						"<mac> <vid> per line, in the order the controller sent them")
					assert_eq(w[iface .. "_vlan20"].network[1], "openuf_vlan20",
						"VLAN 20 is in hostapd's vlan_file, or the station is refused")
					assert_eq(w[iface .. "_vlan30"].network[1], "openuf_vlan30", "and 30")
					local nvlan = 0
					for _, sec in pairs(w) do
						if sec[".type"] == "wifi-vlan" then nvlan = nvlan + 1 end
					end
					assert_eq(nvlan, 2, "VLAN 20 once, though two clients use it")
					assert_not_nil(db.network.openuf_vlan20, "VLAN 20 got its L2")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: a push rewrites the wireless config once, whatever the WLAN count",
		fn = function()
			-- /etc/config/wireless lives on the overlay, and the boards openUF
			-- targets have around 5 MB of it free. wlan_add, ppsk_add and
			-- mac_vlans_add each used to open their own cursor and commit it, so
			-- this push (three WLANs, one with private pre-shared keys, one with
			-- MAC-based VLANs) rewrote the file five times for one set of final
			-- contents. The commit counter is the only way to see it.
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function() return true end
			ucihelper._remove_file = function() end
			local ok, err = pcall(function()
				with_ucihelper(function(db, cmds, commits)
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {
							{ssid = "home", radio = "radio0", security = "wpa2",
							 x_passphrase = "basepass123"},
							{ssid = "keys", radio = "radio0", security = "wpa2",
							 x_passphrase = "basepass123",
							 ppsk = {{key = "clientpass1", vid = 20},
							         {key = "clientpass2", vid = 30}}},
							{ssid = "mapped", radio = "radio0", security = "wpa2",
							 x_passphrase = "basepass123",
							 mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 40}}},
						},
					}, {net = {lan_cpueth = "eth1"}})
					-- One for wlan_clear's teardown, one for everything the VAP
					-- loop staged. Not one per WLAN, and not three for the WLAN
					-- that carries keys and overrides.
					assert_eq(commits.wireless, 2,
						"wlan_clear, then the whole VAP loop in a single commit")
					-- And the config itself is unchanged by the deferral.
					assert_not_nil(db.wireless.openuf_radio0_home, "the plain WLAN")
					assert_eq(db.wireless.openuf_radio0_keys_psk1.key, "clientpass1",
						"the private pre-shared keys still landed")
					assert_not_nil(db.wireless.openuf_radio0_mapped_vlan40,
						"and the MAC-based VLAN's section")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: the plugin list is read once for the VAP loop, not once per WLAN",
		fn = function()
			-- plugins.vap_options walks the enabled list before its
			-- "#list == 0" early return, and that walk opens
			-- /etc/openuf/plugins.enabled -- so an install with no plugins at
			-- all used to pay one file open per WLAN per push. apply_config
			-- opens a plugin pass around the loop; this counts the opens.
			local plugins = dofile("openuf/plugins.lua")
			local reads = 0
			plugins._read_file = function(path)
				if path == plugins.LIST then reads = reads + 1 end
				return nil
			end
			local op = ucihelper._plugins
			ucihelper._plugins = plugins
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					local vaps = {}
					for i = 1, 8 do
						vaps[i] = {ssid = "wlan" .. i, radio = "radio0",
							security = "wpa2", x_passphrase = "basepass123"}
					end
					ucihelper.apply_config({radio_table = {}, vap_table = vaps},
						{config = {}})
					assert_eq(reads, 1, "one list read for eight WLANs")
					assert_not_nil(db.wireless.openuf_radio0_wlan8,
						"and every WLAN was still provisioned")
				end)
				-- The pass does not outlive the push.
				assert_eq(plugins._pass, false, "apply_config closed the pass")
			end)
			ucihelper._plugins = op
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: one VLAN section per VLAN, not per overridden client",
		fn = function()
			-- vlan_section derives the section name from the VID alone, so the
			-- written config was always right -- but the loop ran it once per
			-- ENTRY, and the controller's list is per client. 30 clients on 3
			-- VLANs issued 150 cursor:set calls for 15 options' worth of config.
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function() return true end
			ucihelper._remove_file = function() end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					local cursor = ucihelper._uci.cursor()
					local real_set, sets = cursor.set, 0
					cursor.set = function(self, config, section, ...)
						if config == "wireless"
								and tostring(section):find("_vlan", 1, true) then
							sets = sets + 1
						end
						return real_set(self, config, section, ...)
					end
					local entries = {}
					for i = 1, 30 do
						entries[i] = {mac = ("00:00:5e:00:53:%02x"):format(i),
							vid = 20 + (i % 3) * 10}
					end
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {{ssid = "home", radio = "radio0",
							security = "wpa2", x_passphrase = "basepass123",
							mac_vlans = entries}},
					}, {net = {lan_cpueth = "eth1"}})
					cursor.set = real_set
					-- The type plus iface/name/vid/network, per distinct VLAN.
					assert_eq(sets, 15, "five sets per distinct VLAN, not per client")
					local nvlan = 0
					for _, sec in pairs(db.wireless) do
						if sec[".type"] == "wifi-vlan" then nvlan = nvlan + 1 end
					end
					assert_eq(nvlan, 3, "and still a section for each of the three")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: the accept file is not rewritten when its bytes are already there",
		fn = function()
			-- Another flash write on every push for a list that changes only when
			-- the admin edits it.
			local body = "\n# openUF: MAC-based VLANs. Rebuilt on every config push."
				.. "\n00:00:5e:00:53:01 20\n"
			local writes = 0
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function() writes = writes + 1; return true end
			ucihelper._remove_file = function() end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					local orig_read = ucihelper._read_file
					ucihelper._read_file = function(path)
						if path == "/etc/openuf/macvlan-openuf_radio0_home" then
							return body
						end
						return orig_read(path)
					end
					local vaps = {{ssid = "home", radio = "radio0", security = "wpa2",
						x_passphrase = "basepass123",
						mac_filter_policy = "allow",
						mac_filter_list = {"00:00:5e:00:53:01", "00:00:5e:00:53:09"},
						mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}}}
					ucihelper.apply_config({radio_table = {}, vap_table = vaps},
						{net = {lan_cpueth = "eth1"}})
					ucihelper._read_file = orig_read
					local w = db.wireless
					local iface = "openuf_radio0_home"
					assert_eq(writes, 0, "identical bytes: no write")
					-- Only the write is skipped. Everything the push hands ap.uc
					-- still has to happen, or the mapped station gets two lines.
					assert_eq(w[iface].macfile, "/etc/openuf/macvlan-" .. iface,
						"hostapd is still pointed at the file")
					assert_eq(table.concat(w[iface].maclist, ","), "00:00:5e:00:53:09",
						"and the mapped address still left the maclist")
					assert_not_nil(w[iface .. "_vlan20"], "its VLAN section too")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: with an allow filter the entries go in via macfile and leave the maclist",
		fn = function()
			local files = {}
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function(path, c) files[path] = c; return true end
			ucihelper._remove_file = function() end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					local vaps = {{ssid = "home", radio = "radio0", security = "wpa2",
						x_passphrase = "basepass123",
						mac_filter_policy = "allow",
						mac_filter_list = {"00:00:5E:00:53:01", "00:00:5e:00:53:09"},
						mac_vlans = {
							{mac = "00:00:5e:00:53:01", vid = 20},
							-- Not in the allow list: it could not join anyway,
							-- and an accept entry would let it.
							{mac = "00:00:5e:00:53:02", vid = 30},
						}}}
					ucihelper.apply_config({radio_table = {}, vap_table = vaps},
						{net = {lan_cpueth = "eth1"}})
					local iface = "openuf_radio0_home"
					local w = db.wireless
					local path = "/etc/openuf/macvlan-" .. iface
					assert_eq(w[iface].macfile, path,
						"ap.uc appends it to the accept file it writes itself")
					assert_nil(w[iface].hostapd_bss_options,
						"no second accept_mac_file: one address, one line")
					assert_eq(table.concat(w[iface].maclist, ","), "00:00:5e:00:53:09",
						"the mapped address left the maclist, carrying its VLAN instead")
					assert_eq(files[path],
						"\n# openUF: MAC-based VLANs. Rebuilt on every config push."
						.. "\n00:00:5e:00:53:01 20\n",
						"and only the allowed client is mapped")
					assert_nil(w[iface .. "_vlan30"],
						"the refused entry got no VLAN section either")
					assert_eq(#vaps[1].mac_filter_list, 2,
						"and the vap's own filter list was not emptied under it")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: a denied MAC is never given a VLAN, since the accept list is checked first",
		fn = function()
			local files = {}
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function(path, c) files[path] = c; return true end
			ucihelper._remove_file = function() end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {{ssid = "home", radio = "radio0", security = "wpa2",
							x_passphrase = "basepass123",
							mac_filter_policy = "deny",
							mac_filter_list = {"00:00:5e:00:53:02"},
							mac_vlans = {
								{mac = "00:00:5e:00:53:01", vid = 20},
								{mac = "00:00:5e:00:53:02", vid = 30},
							}}},
					}, {net = {lan_cpueth = "eth1"}})
					local iface = "openuf_radio0_home"
					local w = db.wireless
					local path = "/etc/openuf/macvlan-" .. iface
					assert_eq(table.concat(w[iface].hostapd_bss_options, ","),
						"accept_mac_file=" .. path, "the deny file is a different one")
					assert_eq(table.concat(w[iface].maclist, ","), "00:00:5e:00:53:02",
						"the deny list is untouched")
					assert_eq(files[path],
						"\n# openUF: MAC-based VLANs. Rebuilt on every config push."
						.. "\n00:00:5e:00:53:01 20\n",
						"the denied client would have been let in by an accept entry")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: RADIUS MAC authentication refuses MAC-based VLANs outright",
		fn = function()
			local files, removed = {}, {}
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function(path, c) files[path] = c; return true end
			ucihelper._remove_file = function(path) removed[path] = true end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {{ssid = "home", radio = "radio0", security = "wpa2",
							x_passphrase = "basepass123", mac_auth = true,
							radius = {auth = {{ip = "192.0.2.10", port = "1812",
								secret = "sec"}}, acct = {}},
							mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}}},
					}, {net = {lan_cpueth = "eth1"}})
					local iface = "openuf_radio0_home"
					local w = db.wireless
					local path = "/etc/openuf/macvlan-" .. iface
					assert_nil(files[path], "no accept file is written")
					assert_true(removed[path], "and a stale one is taken off the flash")
					local raw = table.concat(w[iface].hostapd_bss_options, ",")
					assert_true(raw:find("macaddr_acl=2", 1, true) ~= nil,
						"the RADIUS ACL is in place")
					assert_nil(raw:find("accept_mac_file", 1, true),
						"and no accept entry, which would skip the lookup")
					assert_nil(w[iface .. "_vlan20"], "and no VLAN section")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: an override whose VLAN has no network is left out, and the last one withdraws the file",
		fn = function()
			local files, removed = {}, {}
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function(path, c) files[path] = c; return true end
			ucihelper._remove_file = function(path) removed[path] = true end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					-- No lan_cpueth, so openUF can build no VLAN at all. A client
					-- left on the VAP's own network would be across the very
					-- segmentation the override exists to cross.
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {{ssid = "home", radio = "radio0", security = "wpa2",
							x_passphrase = "basepass123",
							mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}}},
					}, nil)
					local iface = "openuf_radio0_home"
					local path = "/etc/openuf/macvlan-" .. iface
					assert_nil(files[path], "nothing is written")
					assert_true(removed[path], "the file goes")
					assert_nil(db.wireless[iface].hostapd_bss_options,
						"and hostapd is pointed at no file, which would sink the BSS")
					assert_nil(db.wireless[iface].dynamic_vlan, "no VLAN options either")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: an open WLAN gets vlan_no_bridge raw, where ap.uc would never emit it",
		fn = function()
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function() return true end
			ucihelper._remove_file = function() end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {
							{ssid = "guest", radio = "radio0", security = "open",
								mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}},
							{ssid = "home", radio = "radio0", security = "wpa2",
								x_passphrase = "basepass123",
								mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}},
						},
					}, {net = {lan_cpueth = "eth1"}})
					local g = db.wireless.openuf_radio0_guest
					-- ap.uc sets vlan_possible only for psk/sae/eap, and
					-- vlan_no_bridge sits behind it -- so without this line
					-- hostapd bridges the VLAN netdev into its own brvlan20.
					assert_true(table.concat(g.hostapd_bss_options, ","):find(
						"vlan_no_bridge=1", 1, true) ~= nil,
						"the open BSS says so itself")
					assert_nil(g.dynamic_vlan, "and asks for no dynamic VLANs")
					local h = db.wireless.openuf_radio0_home
					assert_eq(h.dynamic_vlan, "1", "the WPA2 BSS lets ap.uc do it")
					assert_nil(table.concat(h.hostapd_bss_options, ","):find(
						"vlan_no_bridge", 1, true),
						"and does not repeat the option")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: a MAC-based VLAN and a private pre-shared key share one VLAN section",
		fn = function()
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function() return true end
			ucihelper._remove_file = function() end
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {{ssid = "home", radio = "radio0", security = "wpa2",
							x_passphrase = "basepass123",
							ppsk = {{key = "keyvlan20a", vid = 20}},
							mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}}},
					}, {net = {lan_cpueth = "eth1"}})
					local w = db.wireless
					local nvlan = 0
					for _, sec in pairs(w) do
						if sec[".type"] == "wifi-vlan" then nvlan = nvlan + 1 end
					end
					assert_eq(nvlan, 1,
						"one section, or vlan_file would carry VLAN 20 twice")
					assert_eq(w.openuf_radio0_home_vlan20.network[1], "openuf_vlan20",
						"and it still names the VLAN's network")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
	{
		name = "ucihelper: a failed accept-file write leaves the WLAN alone rather than sinking it",
		fn = function()
			local ow, orm = ucihelper._write_file, ucihelper._remove_file
			ucihelper._write_file = function() return false end
			ucihelper._remove_file = function() end
			local logged
			local ok, err = pcall(function()
				with_ucihelper(function(db)
					local buf = {}
					local real = io.stderr
					io.stderr = {write = function(_, t) buf[#buf + 1] = t end}
					ucihelper.apply_config({
						radio_table = {},
						vap_table = {{ssid = "home", radio = "radio0",
							security = "wpa2", x_passphrase = "basepass123",
							mac_vlans = {{mac = "00:00:5e:00:53:01", vid = 20}}}},
					}, {net = {lan_cpueth = "eth1"}})
					io.stderr = real
					logged = table.concat(buf)
					local w = db.wireless.openuf_radio0_home
					assert_not_nil(w, "the WLAN is still provisioned")
					-- accept_mac_file naming a file hostapd cannot read is not a
					-- degraded feature: config_file.c fails the whole BSS.
					assert_nil(w.hostapd_bss_options, "but hostapd is pointed nowhere")
					assert_nil(db.wireless.openuf_radio0_home_vlan20, "and no VLAN section")
					assert_contains(logged, "MAC-based VLANs left unapplied",
						"and the reason is logged")
				end)
			end)
			ucihelper._write_file, ucihelper._remove_file = ow, orm
			if not ok then error(err, 0) end
		end
	},
}
