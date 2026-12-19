-- Integration test: inform.build_json() produces a well-formed payload.
-- Tests the full JSON structure without needing a real controller.
-- Run from project root: lua tests/run_tests.lua

OPENUF_TEST_MODE = true
dofile("openuf/lib/lib.lua")

local cjson  = require("cjson")
local state  = dofile("openuf/state.lua")
local inform = dofile("openuf/inform.lua")

-- build_json looks the inform URL's host up; keep the suite off the network.
inform._dns_toip = function() return nil end

local function fixture(name)
	local f = io.open("tests/fixtures/" .. name, "r")
	if not f then return "" end
	local s = f:read("*a"); f:close(); return s
end

-- Inject sysinfo fixtures via inform's exposed _sysinfo reference
-- (inform.lua loads its own sysinfo instance; M._sysinfo is that instance)
-- with_clients: when true, sta_table()/radio_stats() return real fixture data
-- (2 connected clients, one in-use channel survey entry) instead of empty.
-- with_wired: when true, mac_table()'s bridge fdb/arp/dhcp-lease sources
-- return real fixture data (2 wired hosts) instead of empty.
-- with_scan: when true, scan_table()'s `iw scan dump` source returns real
-- fixture data (2 neighboring networks) instead of empty; "peer" also has the
-- first one identified as a sibling openUF AP.
-- with_radio_caps: when true, radio_caps()'s `iw dev ... info` / `iw phy ...
-- info` sources return a real 5GHz (VHT+HE+DFS+160MHz) fixture instead of
-- empty.
local function inject_sysinfo(with_clients, with_wired, with_scan, with_radio_caps)
	-- Caches whose whole point is to outlive a heartbeat: swapping the
	-- fixtures underneath them is exactly what they are not built for, so each
	-- payload starts from a clean one. (with_fixtures in test_sysinfo.lua does
	-- the same, on the way in and out.)
	inform._sysinfo._phy_info_cache = {}
	inform._sysinfo._uplink_cache   = {}
	inform._sysinfo._ps_phy_cache   = {}
	inform._sysinfo._peer_cache     = {}
	inform._sysinfo._akm_cache      = {}
	inform._sysinfo.end_pass()
	inform._sysinfo._read_file = function(path)
		if path:find("uptime")  then return fixture("proc_uptime.txt")  end
		-- mac80211 debugfs: a radio that tracks power save itself (no
		-- AP_LINK_PS), the first client dozing.
		if with_clients and path == "/sys/class/net/wlan0/phy80211/name" then return "phy0\n" end
		if with_clients and path == "/sys/kernel/debug/ieee80211/phy0/hwflags" then
			return "SIGNAL_DBM\nAMPDU_AGGREGATION\nMFP_CAPABLE\n"
		end
		if with_clients and path == "/sys/kernel/debug/ieee80211/phy0/netdev:wlan0/stations/aa:bb:cc:dd:ee:ff/flags" then
			return "AUTH\nASSOC\nPS_STA\nAUTHORIZED\n"
		end
		if with_clients and path == "/sys/kernel/debug/ieee80211/phy0/netdev:wlan0/stations/11:22:33:44:55:66/flags" then
			return "AUTH\nASSOC\nAUTHORIZED\n"
		end
		-- An ath9k radio's interrupt counts (sysinfo.radio_timeouts).
		if with_clients and path == "/sys/kernel/debug/ieee80211/phy0/ath9k/interrupt" then
			return "                 SWBA:  468345888\n                  CST:     263611\n"
				.. "                  GTT:     312203\n"
		end
		if path:find("meminfo") then return fixture("proc_meminfo.txt") end
		if path == "/proc/loadavg" then return "0.42 0.17 0.05 1/63 1234\n" end
		if path:find("net/dev") then return fixture("proc_net_dev.txt") end
		if with_wired and path:find("net/arp")     then return fixture("proc_net_arp.txt") end
		if with_wired and path:find("dhcp.leases") then return fixture("dhcp_leases.txt")  end
		return ""
	end
	inform._sysinfo._run_cmd = function(cmd)
		-- Keyed on the interface, like the real `iw dev <if> station dump`.
		-- A blanket match would return the same stations for every netdev,
		-- which is precisely the failure mode this suite needs to be able to
		-- see: a second WLAN on a radio must come back empty, not with the
		-- first WLAN's clients.
		if with_clients and cmd:find("dev wlan0 station dump", 1, true) then
			return fixture("iw_station_dump.txt")
		end
		if cmd:find("station dump") then return "" end
		-- hostapd: the first client on FT-SAE, the second on plain PSK.
		if with_clients and cmd:find("hostapd_cli -i $b all_sta", 1, true) and cmd:find(" wlan0", 1, true) then
			return "aa:bb:cc:dd:ee:ff\nflags=[AUTH][ASSOC][AUTHORIZED]\nAKMSuiteSelector=00-0f-ac-9\n"
				.. "11:22:33:44:55:66\nflags=[AUTH][ASSOC][AUTHORIZED]\nAKMSuiteSelector=00-0f-ac-2\n"
		end
		if with_clients and cmd:find("survey dump") then
			return fixture("iw_survey_dump.txt")
		end
		if with_wired and cmd:find("bridge fdb show") then
			return fixture("bridge_fdb_dump.txt")
		end
		if with_scan and cmd:find("scan dump") then
			return fixture("iw_scan_dump.txt")
		end
		if with_scan == "peer" and cmd:find("ucode -e", 1, true) then
			return "aa:bb:cc:dd:ee:01 00:00:5e:00:53:20\n"
		end
		if with_radio_caps and cmd:find("dev wlan0 info") then
			return fixture("iw_dev_info.txt")
		end
		if with_radio_caps and cmd:find("phy phy0 info") then
			return fixture("iw_phy_info_5g.txt")
		end
		return ""
	end
	-- Return empty neighbor list (no lldpd on dev machine). The neighbour list
	-- is TTL-cached for a minute, so a test that fed it a real lldpctl reply
	-- would otherwise keep answering for the tests after it.
	inform._lldp._run_cmd = function() return "" end
	inform._lldp._neighbours_cache = nil
end

-- Inject a mock ucihelper so build_json's radio/vap/stats wiring can be
-- exercised without a real UCI environment.
-- Set by a test to replace the per-VAP netdev resolution below for one build.
local ifnames_override

local function inject_ucihelper()
	inform._ucihelper = {
		get_radio_table = function()
			return {
				-- channel is numeric, mirroring the real get_radio_table's
				-- tonumber coercion (the literal "auto" is the only
				-- non-numeric value that passes through).
				{ name = "radio0", radio = "ng", channel = 6, ht = "HT20", tx_power = "20",
				  disabled = false, builtin_antenna = true, builtin_ant_gain = 3,
				  max_txpower = 20 },
			}
		end,
		get_vap_table = function()
			return {
				{ name = "openuf_test", essid = "test", radio = "ng", radio_name = "radio0",
				  encryption = "psk2", disabled = false, bssid = "aa:bb:cc:00:00:01",
				  channel = 6, tx_power = "20", usage = "user" },
			}
		end,
		-- Strict on purpose: real get_ifname_for_radio() resolves a UCI
		-- device name ("radio0"/"radio1"), not the band vap.radio reports
		-- ("ng"/"na") -- returning nil for anything else catches a caller
		-- that regresses back to passing vap.radio here (sta_table would
		-- silently stay empty on every real inform).
		get_ifname_for_radio = function(radio) if radio == "radio0" then return "wlan0" end return nil end,
		-- Per-VAP resolution, keyed on BOTH radio and ssid, the way the real
		-- one matches SSIDs inside a radio's interface list. Modelled per-SSID
		-- so a second WLAN on the same radio gets its own netdev -- a mock
		-- that ignored the ssid would happily pass a build that hands every
		-- vap on a radio the first vap's clients, which is the live bug this
		-- guards.
		get_ifnames_for_vap = function(radio, ssid)
			if ifnames_override then return ifnames_override(radio, ssid) end
			if radio ~= "radio0" then return {} end
			if ssid == "test" then return {"wlan0"} end
			if ssid == "guest" then return {"wlan0-1"} end
			return {}
		end,
	}
end

-- Minimal ufhw matching the u6iw model
local ufhw = {
	uap = {
		platform = "U6IW",
		model    = "U6IW",
		fw       = {pre="U6IW.", ver="6.6.55", buildtime="230801.1200", factoryver="6.5.28"},
		required_version = "6.0.0",
		bootver  = "",
	}
}

local function build(opts)
	inject_sysinfo(opts and opts.with_clients, opts and opts.with_wired, opts and opts.with_scan,
		opts and opts.with_radio_caps)
	if opts and opts.with_uci then inject_ucihelper() end
	-- vap_id: the wlanconf id the fixture vap echoes (get_vap_table's `id`).
	if opts and opts.vap_id then
		local get = inform._ucihelper.get_vap_table
		inform._ucihelper.get_vap_table = function()
			local vaps = get()
			for _, v in ipairs(vaps) do v.id, v.wlanconf_id = opts.vap_id, opts.vap_id end
			return vaps
		end
	end
	-- vap_patch: edit the fixture vaps in place (bssid, essid, ...).
	if opts and opts.vap_patch then
		local get = inform._ucihelper.get_vap_table
		inform._ucihelper.get_vap_table = function()
			local vaps = get()
			opts.vap_patch(vaps)
			return vaps
		end
	end
	local st = {
		authkey    = state.DEFAULT_KEY,
		adopted    = opts and opts.adopted or false,
		cfgversion = opts and opts.cfgversion or "",
		inform_url = "http://10.0.0.1:8080/inform",
		mac        = "aa:bb:cc:dd:ee:ff",
		ip         = "192.168.1.100",
		hostname   = "testap",
		locating   = opts and opts.locating,
	}
	for k, v in pairs(opts and opts.st or {}) do st[k] = v end
	local json_str = inform.build_json(st, nil, ufhw)
	return cjson.decode(json_str), st, json_str
end

-- fw_caps as openUF claims it: 0x80101110, which is this negative 32-bit
-- integer. Written out rather than as a hex literal, because on Lua 5.1
-- (the target) 0x80101110 is a positive double and would not compare.
local MAC_VLAN_FW_CAPS = -2146430704

-- A socket-shaped modelmap: one port_idx per physical switch socket, and no
-- static uplink flag -- which socket the cable is in is detected from the
-- switch's ARL table. `map` is the board's swconfig port numbering.
local function switch_cfg(map)
	local ports = {}
	for i, label in ipairs({"lan1", "lan2", "lan3", "lan4", "wan"}) do
		if map[label] then ports[#ports + 1] = {idx = i, swport = label} end
	end
	return {
		net  = {lan_cpueth = "eth1", lan_vlanid = 1, ports = ports},
		vlan = {cpu_lan = 0, ports = map},
	}
end

-- WDR3500 as cabled today: four LAN sockets on physical 1-4, uplink in 4.
local WDR_MAP    = {lan1 = 1, lan2 = 2, lan3 = 3, lan4 = 4}
-- Archer C5: the WAN socket is physical 1 and the LAN sockets are 2-5, with
-- the uplink in physical 2 -- a different socket, same detection.
local ARCHER_MAP = {lan1 = 2, lan2 = 3, lan3 = 4, lan4 = 5, wan = 1}

-- build() for a board with a switch: same payload, plus the swconfig capture,
-- default route and ARP table that per-socket reporting reads.
local function build_switch(opts)
	opts = opts or {}
	inject_sysinfo(opts.with_clients, false, false, false)
	if opts.lldp then inform._lldp._run_cmd = function() return opts.lldp end end
	local base_read = inform._sysinfo._read_file
	local base_cmd  = inform._sysinfo._run_cmd
	inform._sysinfo._read_file = function(path)
		if path:find("net/arp") then
			return opts.arp or fixture("proc_net_arp_switch.txt")
		end
		return base_read(path)
	end
	inform._sysinfo._run_cmd = function(cmd)
		if cmd:find("swconfig") then return opts.swconfig or "" end
		if cmd:find("ip route") then
			return "default via " .. (opts.gateway or "10.0.0.1") .. " dev br-lan \n"
		end
		return base_cmd(cmd)
	end
	local st = {
		authkey    = state.DEFAULT_KEY,
		adopted    = true,
		cfgversion = "",
		inform_url = "http://10.0.0.1:8080/inform",
		mac        = opts.mac or "aa:bb:cc:00:11:22",
		ip         = "10.0.0.2",
		hostname   = "testap",
	}
	return cjson.decode(inform.build_json(st, opts.cfg, ufhw))
end

-- A DSA board's modelmap: no switch map at all (there is no swconfig switch
-- to map), one netdev per socket, and no static uplink flag -- the uplink is
-- detected from the bridge FDB. Modelled on the Xiaomi AX3000T, whose four
-- sockets are wan/lan2/lan3/lan4 in br-lan.
local DSA_CFG = {
	net = {
		lan_cpueth = "wan", lan_vlanid = 1,
		ports = {
			{idx = 1, ifname = "wan"},
			{idx = 2, ifname = "lan2"},
			{idx = 3, ifname = "lan3"},
			{idx = 4, ifname = "lan4"},
		},
	},
}

-- build() for a DSA board: no swconfig output at all (there is no such
-- binary), so everything comes from sysfs per socket plus the bridge FDB.
-- opts.fdb overrides the captured `bridge fdb show br br-lan`.
-- opts.master maps an ifname to the bridge it is enslaved to, for the one case
-- where they are not all in br-lan: a socket openUF has moved into a VLAN
-- bridge. opts.fdb_by_br gives that bridge its own FDB dump.
-- Commands the last build_dsa() run forked, by kind. Lets a test assert on the
-- COST of a payload, not only its content -- which is the only way to pin that
-- build_json actually threads the shared FDB dump down to the port loop.
local dsa_forks = {}

local function build_dsa(opts)
	opts = opts or {}
	dsa_forks = {fdb_br = 0, fdb_dev = 0, uptime = 0, fdb_br_names = {}}
	inject_sysinfo(false, false, false, false)
	if opts.lldp then inform._lldp._run_cmd = function() return opts.lldp end end
	local base_read = inform._sysinfo._read_file
	local base_cmd  = inform._sysinfo._run_cmd
	inform._sysinfo._read_file = function(path)
		if path:find("net/arp") then return fixture("proc_net_arp_dsa.txt") end
		if path == "/proc/uptime" then dsa_forks.uptime = dsa_forks.uptime + 1 end
		local m = path:match("^/sys/class/net/([^/]+)/master/uevent$")
		if m then
			return "INTERFACE=" .. ((opts.master or {})[m] or "br-lan") .. "\n"
		end
		return base_read(path)
	end
	inform._sysinfo._run_cmd = function(cmd)
		if cmd:find("swconfig") then return "" end   -- no such binary on DSA
		if cmd:find("ip route") then
			return "default via 192.0.2.1 dev br-lan \n"
		end
		local fdb = opts.fdb or fixture("bridge_fdb_br_dsa.txt")
		local br = cmd:match("bridge fdb show br (%S+)")
		if br then
			dsa_forks.fdb_br = dsa_forks.fdb_br + 1
			dsa_forks.fdb_br_names[br] = (dsa_forks.fdb_br_names[br] or 0) + 1
			if br ~= "br-lan" then return (opts.fdb_by_br or {})[br] or "" end
			return fdb
		end
		-- `bridge fdb show dev <socket>`: on DSA each socket is its own
		-- bridge port, so the per-port FDB is the per-socket host list. Derived
		-- from the SAME dump rather than canned separately -- they are one
		-- kernel table, and a stub that let them disagree would hide exactly
		-- the substitution build_json now makes between them.
		local dev = cmd:match("bridge fdb show dev (%S+)")
		if dev then
			dsa_forks.fdb_dev = dsa_forks.fdb_dev + 1
			local lines = {}
			for line in fdb:gmatch("[^\n]+") do
				if line:match("dev%s+(%S+)") == dev then lines[#lines + 1] = line end
			end
			return table.concat(lines, "\n") .. "\n"
		end
		return base_cmd(cmd)
	end
	-- Per-socket sysfs: the uplink is up at gigabit, the rest are empty.
	local orig_rf = inform._read_file
	inform._read_file = function(path)
		local iface = path:match("/sys/class/net/([^/]+)/")
		if iface == (opts.live or "wan") then
			if path:find("speed")   then return "1000\n" end
			if path:find("duplex")  then return "full\n" end
			if path:find("carrier") then return "1\n"    end
		elseif iface then
			if path:find("speed")   then return "-1\n"   end
			if path:find("carrier") then return "0\n"    end
		end
		return nil
	end
	local st = {
		authkey = state.DEFAULT_KEY, adopted = true, cfgversion = "",
		inform_url = "http://192.0.2.1:8080/inform",
		mac = "00:00:5e:00:53:16", ip = "192.0.2.4", hostname = "testap",
	}
	local ok, out = pcall(function()
		return cjson.decode(inform.build_json(st, opts.cfg or DSA_CFG, ufhw))
	end)
	inform._read_file = orig_rf
	if not ok then error(out, 0) end
	return out
end

-- Index a payload's port_table by port_idx.
local function by_idx(port_table)
	local out = {}
	for _, p in ipairs(port_table) do out[p.port_idx] = p end
	return out
end

return {
	{
		name = "inform json: _type is 'state'",
		fn = function()
			local d = build()
			assert_eq(d._type, "state", "_type")
		end
	},
	{
		name = "inform json: required top-level fields present",
		fn = function()
			local d = build()
			for _, field in ipairs({"mac","serial","model","platform","hostname",
				"ip","version","uptime","time","mem_total","mem_used"}) do
				assert_not_nil(d[field], "field present: " .. field)
			end
		end
	},
	{
		name = "inform json: mac matches state",
		fn = function()
			local d = build()
			assert_eq(d.mac, "aa:bb:cc:dd:ee:ff", "mac")
		end
	},
	{
		name = "inform json: serial is mac without colons",
		fn = function()
			local d = build()
			assert_eq(d.serial, "aabbccddeeff", "serial")
		end
	},
	{
		name = "inform json: model and platform match u6iw",
		fn = function()
			local d = build()
			assert_eq(d.model,    "U6IW", "model")
			assert_eq(d.platform, "U6IW", "platform")
		end
	},
	{
		name = "inform json: version is the bare fw.ver, no model prefix",
		fn = function()
			-- Not model-prefixed: the controller compares this against its
			-- firmware catalog's own bare "version" field with strict string
			-- equality, so a "U6IW."-prefixed value never matches even when
			-- the numeric version is identical (see openuf/inform.lua).
			local d = build()
			assert_eq(d.version, "6.6.55", "version is bare fw.ver")
		end
	},
	{
		name = "inform json: default=true when not adopted",
		fn = function()
			local d = build({adopted = false})
			assert_true(d["default"], "default true when not adopted")
		end
	},
	{
		name = "inform json: default=false when adopted",
		fn = function()
			local d = build({adopted = true})
			assert_false(d["default"], "default false when adopted")
		end
	},
	{
		name = "inform json: uptime from fixture is 12345",
		fn = function()
			local d = build()
			assert_eq(d.uptime, 12345, "uptime from /proc/uptime fixture")
		end
	},
	{
		name = "inform json: mem_total and mem_used from fixture (bytes)",
		fn = function()
			local d = build()
			assert_eq(d.mem_total, 131072 * 1024, "mem_total bytes")
			assert_eq(d.mem_used, (131072 - 65536) * 1024, "mem_used = (total - free) bytes")
		end
	},
	{
		name = "inform json: if_table is a list",
		fn = function()
			local d = build()
			assert_not_nil(d.if_table, "if_table present")
			assert_true(type(d.if_table) == "table", "if_table is table")
			-- Fixture has lo, eth0, eth1
			assert_true(#d.if_table >= 3, "at least 3 interfaces")
		end
	},
	{
		name = "inform json: if_table entries have required fields",
		fn = function()
			local d = build()
			local eth0
			for _, iface in ipairs(d.if_table) do
				if iface.name == "eth0" then eth0 = iface end
			end
			assert_not_nil(eth0, "eth0 in if_table")
			assert_not_nil(eth0.rx_bytes,  "eth0 rx_bytes")
			assert_not_nil(eth0.tx_bytes,  "eth0 tx_bytes")
		end
	},
	{
		name = "inform json: cfgversion reflects state",
		fn = function()
			local d = build({cfgversion = "abc123"})
			assert_eq(d.cfgversion, "abc123", "cfgversion")
		end
	},
	{
		name = "inform json: inform_url present",
		fn = function()
			local d = build()
			assert_eq(d.inform_url, "http://10.0.0.1:8080/inform", "inform_url")
		end
	},
	{
		name = "inform json: lldp_table is a list (may be empty without lldpd)",
		fn = function()
			local d = build()
			assert_not_nil(d.lldp_table, "lldp_table present")
			assert_true(type(d.lldp_table) == "table", "lldp_table is table")
		end
	},
	{
		name = "inform json: lldp_table uses the real controller's field names",
		fn = function()
			-- Can't use build() here: inject_sysinfo() (which it always
			-- calls first) resets _lldp._run_cmd to return "" every time,
			-- so the lldpctl fixture override must be set after that and
			-- build_json() called directly.
			inject_sysinfo(false)
			inform._lldp._run_cmd = function(cmd)
				if cmd:find("lldpctl") then
					local f = io.open("tests/fixtures/lldpctl_json0.json", "r")
					local s = f:read("*a"); f:close(); return s
				end
				return ""
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			local nbr = d.lldp_table[1]
			assert_eq(#d.lldp_table, 3, "one entry per neighbour")
			assert_eq(nbr.chassis_id, "00:00:5e:00:53:01", "chassis_id")
			assert_eq(nbr.port_id, "00:00:5e:00:53:01", "port_id")
			assert_eq(nbr.local_port_name, "up0", "local_port_name (was 'port')")
			assert_eq(nbr.port_descr, "qp2", "port_descr")
			assert_eq(nbr.chassis_descr, "Peer p2",
				"chassis_descr comes from the System Description TLV (chassis.descr), not chassis.name")
			assert_eq(nbr.is_wired, true, "is_wired always true for LLDP")
			assert_true(nbr.system_name == nil, "system_name is not a real wire field")
			assert_true(nbr.port == nil, "port is not a real wire field (renamed local_port_name)")
			inform._lldp._run_cmd = function() return "" end
		end
	},
	{
		name = "inform json: an LLDP neighbour carries the port_idx of the DSA socket it was heard on",
		fn = function()
			-- The controller files the neighbour on the is_uplink port_idx as
			-- this AP's uplink and any other as a downlink. The kernel ifindex
			-- sent before named nothing in port_table: `wan` is ifindex 3 on
			-- the AX3000T, which is port_idx 3, lan3 -- the gateway became a
			-- downlink and a neighbour on a downstream socket could become the
			-- uplink.
			local lldp = fixture("lldpctl_json0.json"):gsub('"up0"', '"lan2"'):gsub('"up1"', '"wan"')
			local d = build_dsa({lldp = lldp})
			local p = by_idx(d.port_table)
			assert_true(p[1].is_uplink, "precondition: wan is the uplink socket")
			assert_eq(#d.lldp_table, 3, "every neighbour is reported")
			assert_eq(d.lldp_table[1].local_port_idx, 2, "heard on lan2")
			assert_eq(d.lldp_table[2].local_port_idx, 2, "two neighbours on one socket")
			assert_eq(d.lldp_table[3].local_port_name, "wan", "heard on wan")
			assert_eq(d.lldp_table[3].local_port_idx, 1, "the uplink's port_idx")
		end
	},
	{
		name = "inform json: on a switch an LLDP neighbour is placed on its socket through the ARL",
		fn = function()
			-- lldpd hears every socket through the CPU netdev, so the name
			-- says nothing; the switch's address table says where the
			-- neighbour's MAC was learned. Not learned: no port_idx at all,
			-- which the controller passes over, rather than a guess.
			local lldp = fixture("lldpctl_json0.json"):gsub('"up%d"', '"eth1"')
				:gsub("00:00:5e:00:53:01", "aa:bb:cc:dd:ee:12")   -- ARL: physical 4
				:gsub("00:00:5e:00:53:02", "aa:bb:cc:dd:ee:ff")   -- ARL: physical 2
			local d = build_switch({
				cfg = switch_cfg(ARCHER_MAP),
				swconfig = fixture("swconfig_show_ar8327.txt"),
				lldp = lldp,
			})
			local p = by_idx(d.port_table)
			assert_true(p[1].is_uplink, "precondition: lan1 (physical 2) is the uplink")
			assert_eq(#d.lldp_table, 3, "every neighbour is reported")
			assert_eq(d.lldp_table[1].local_port_idx, 3, "physical 4 is lan3")
			assert_eq(d.lldp_table[2].local_port_idx, 1, "physical 2 is the uplink socket")
			assert_nil(d.lldp_table[3].local_port_idx, "a MAC the switch has not learned names no socket")
			assert_eq(d.lldp_table[3].local_port_name, "eth1", "the netdev lldpd heard it on")
		end
	},
	{
		name = "inform json: two ports on one netdev do not name a socket for LLDP",
		fn = function()
			local lldp = fixture("lldpctl_json0.json"):gsub('"up%d"', '"eth0"')
			local d = build_dsa({lldp = lldp, cfg = {net = {lan_cpueth = "eth0", ports = {
				{idx = 1, ifname = "eth0"}, {idx = 2, ifname = "eth0"}}}}})
			assert_eq(#d.lldp_table, 3, "reported")
			assert_nil(d.lldp_table[1].local_port_idx, "ambiguous netdev: no port_idx")
		end
	},
	{
		name = "inform json: locating defaults to false",
		fn = function()
			local d = build()
			assert_false(d.locating, "locating false by default")
		end
	},
	{
		name = "inform json: locating reflects state.locating",
		fn = function()
			local d = build({locating = true})
			assert_true(d.locating, "locating true from state")
		end
	},
	{
		name = "inform json: system-stats present with cpu/mem/uptime (real capture key/shape)",
		fn = function()
			local d = build()
			-- Real devices report this under the hyphenated key "system-stats"
			-- (verified against a real captured USG payload).
			local stats = d["system-stats"]
			assert_not_nil(stats, "system-stats present")
			assert_not_nil(stats.cpu, "cpu field present")
			assert_not_nil(stats.uptime, "uptime field present")
			-- meminfo fixture: total=131072kB, free=65536kB -> 50% used
			assert_eq(stats.mem, "50", "mem percent computed from meminfo fixture")
		end
	},
	{
		name = "inform json: sys_stats carries load averages and memory bytes as the firmware sends them",
		fn = function()
			local d = build()
			local ss = d.sys_stats
			assert_not_nil(ss, "sys_stats present beside system-stats")
			-- /proc/loadavg's own strings: the UI parses and rounds them.
			assert_eq(ss.loadavg_1, "0.42", "1 min")
			assert_eq(ss.loadavg_5, "0.17", "5 min")
			assert_eq(ss.loadavg_15, "0.05", "15 min")
			-- meminfo fixture, in bytes: total 131072 kB, free 65536 kB,
			-- buffers 2048 kB. Used is total - free, as sysinfo() gives it.
			assert_eq(ss.mem_total, 134217728, "mem_total")
			assert_eq(ss.mem_used, 67108864, "mem_used")
			assert_eq(ss.mem_buffer, 2097152, "mem_buffer")
		end
	},
	{
		name = "inform json: connect_request_ip/port are the STUN mapping, as strings, only while it runs",
		fn = function()
			local real = inform._stun_c
			inform._stun_c = nil
			local d = build()
			assert_eq(d.connect_request_ip, nil, "no STUN client: no ip")
			assert_eq(d.connect_request_port, nil, "no STUN client: no port")
			-- A running client without a response yet.
			inform._stun_c = {sock = {}}
			d = build()
			assert_eq(d.connect_request_port, nil, "no mapping yet")
			inform._stun_c = {sock = {}, mapped_ip = "192.0.2.3", mapped_port = 41234}
			local ok, err = pcall(function()
				d = build()
				assert_eq(d.connect_request_ip, "192.0.2.3", "ip")
				-- The firmware sends both as JSON strings; the controller
				-- parses either (getInt).
				assert_eq(d.connect_request_port, "41234", "port, a string")
			end)
			inform._stun_c = real
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: inform_ip is the controller's IPv4, resolved once per TTL for a name",
		fn = function()
			local real_dns, real_time = inform._dns_toip, inform._time
			local lookups, now = 0, 1000
			inform._time = function() return now end
			inform._dns_toip = function(h)
				lookups = lookups + 1
				if h == "unifi" then return "192.0.2.9" end
				return nil, "host not found"
			end
			local function ip_for(url) return inform._inform_ip(url) end
			local ok, err = pcall(function()
				inform._inform_ip_cache = nil
				assert_eq(ip_for("http://192.0.2.7:8080/inform"), "192.0.2.7", "literal passes through")
				assert_eq(lookups, 0, "no lookup for a literal")
				assert_eq(ip_for("http://unifi:8080/inform"), "192.0.2.9", "name resolves")
				assert_eq(ip_for("http://unifi:8080/inform"), "192.0.2.9", "cached")
				assert_eq(lookups, 1, "one lookup inside the TTL")
				now = now + inform.INFORM_IP_TTL
				ip_for("http://unifi:8080/inform")
				assert_eq(lookups, 2, "looked up again after the TTL")
				assert_eq(ip_for("http://nowhere.invalid/inform"), nil, "unresolvable: no field")
				assert_eq(ip_for("http://nowhere.invalid/inform"), nil, "failure cached too")
				assert_eq(lookups, 3, "a failed lookup is remembered for the TTL")
				assert_eq(ip_for("http://[2001:db8::1]:8080/inform"), nil, "IPv6 literal: no field")
				-- And it rides the payload.
				inform._inform_ip_cache = nil
				local d = build({st = {inform_url = "http://192.0.2.7:8080/inform"}})
				assert_eq(d.inform_ip, "192.0.2.7", "inform_ip in build_json")
			end)
			inform._dns_toip, inform._time = real_dns, real_time
			inform._inform_ip_cache = nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: a second WLAN on the same radio does not inherit the first's clients",
		fn = function()
			-- The live bug: with "Home LAN" and a brand-new "Home IoT" both on
			-- radio1, the IoT WLAN reported nine connected clients -- every one
			-- of them the other WLAN's, showing the other network's IP
			-- addresses in the controller UI. sta_table was resolved per RADIO
			-- (get_ifname_for_radio returns whichever interface netifd lists
			-- first), so every secondary vap on a radio got the first vap's
			-- station dump, and with it the traffic counters, satisfaction and
			-- num_sta. The device-level aggregates double-counted too.
			inject_sysinfo(true)          -- fixture: 2 clients, on wlan0 only
			inject_ucihelper()
			local ufuci = inform._ucihelper
			local orig_vaps = ufuci.get_vap_table
			ufuci.get_vap_table = function()
				return {
					{name = "openuf_test", essid = "test", radio = "ng",
					 radio_name = "radio0", encryption = "psk2", disabled = false,
					 bssid = "aa:bb:cc:00:00:01", channel = 6, usage = "user"},
					-- Same radio, different SSID -- the IoT case.
					{name = "openuf_guest", essid = "guest", radio = "ng",
					 radio_name = "radio0", encryption = "psk2", disabled = false,
					 bssid = "aa:bb:cc:00:00:02", channel = 6, usage = "user"},
				}
			end
			local st = {authkey = state.DEFAULT_KEY, adopted = true, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap"}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			ufuci.get_vap_table = orig_vaps

			local by_essid = {}
			for _, v in ipairs(d.vap_table) do by_essid[v.essid] = v end
			assert_eq(by_essid["test"].num_sta, 2,
				"the WLAN whose netdev has the stations reports them")
			assert_eq(by_essid["guest"].num_sta, 0,
				"the other WLAN on the same radio reports none of them")
			assert_eq(#by_essid["guest"].sta_table, 0,
				"and nests no borrowed sta_table entries")
		end
	},
	{
		name = "inform json: vap_table num_sta reflects connected clients",
		fn = function()
			local d = build({with_uci = true, with_clients = true})
			assert_eq(#d.vap_table, 1, "one vap")
			assert_eq(d.vap_table[1].num_sta, 2, "two clients from fixture")
		end
	},
	{
		name = "inform json: vap_table num_sta is 0 with no clients",
		fn = function()
			local d = build({with_uci = true, with_clients = false})
			assert_eq(d.vap_table[1].num_sta, 0, "no clients")
		end
	},
	{
		name = "inform json: vap_table avg_client_signal averages connected clients' signal",
		fn = function()
			local d = build({with_uci = true, with_clients = true})
			-- fixture clients: -62 dBm and -75 dBm -> floor(-137/2) = -69
			assert_eq(d.vap_table[1].avg_client_signal, -69, "mean of the two fixture clients' signal")
		end
	},
	{
		name = "inform json: vap_table avg_client_signal is omitted with no clients",
		fn = function()
			local d = build({with_uci = true, with_clients = false})
			assert_true(d.vap_table[1].avg_client_signal == nil,
				"no clients means no valid average to report")
		end
	},
	{
		name = "inform json: radio_table_stats carries per-radio TX counters and retry pct",
		fn = function()
			-- Without these the controller's own entry ended up
			-- tx_packets=243, tx_retries=0, tx_retries_pct=100 -- rendering a
			-- permanent "TX Retries: High (100%)" on an AP whose real rate is
			-- a few percent. It does not derive them from the vap_table copies
			-- it already holds.
			local d = build({with_uci = true, with_clients = true})
			local rs = d.radio_table_stats[1]
			local vap = d.vap_table[1]
			assert_eq(rs.tx_packets, vap.tx_packets, "radio sums its VAPs' packets")
			assert_eq(rs.tx_retries, vap.tx_retries, "and their retries")
			local attempts = rs.tx_packets + rs.tx_retries
			assert_eq(rs.tx_retries_pct, math.floor(rs.tx_retries * 100 / attempts + 0.5),
				"pct is retries over total attempts, matching sta_table's definition")
			assert_true(rs.tx_retries_pct >= 0 and rs.tx_retries_pct <= 100,
				"and is a percentage")
		end
	},
	{
		name = "inform json: wifi_tx_attempts/dropped are reported per VAP and per radio",
		fn = function()
			-- The controller aggregates this pair upward into stat.ap
			-- ("<band>-wifi_tx_attempts", "radio0-wifi_tx_attempts", ...) and
			-- divides them to get a rate. openUF sent them per STATION only,
			-- so every aggregate sat at 0 and the division degenerated into
			-- the permanent "TX Retries: High (100%)" on the Devices view.
			local d = build({with_uci = true, with_clients = true})
			local vap, rs = d.vap_table[1], d.radio_table_stats[1]
			assert_eq(vap.wifi_tx_attempts, vap.tx_packets,
				"attempts are the frames sent, retries not included, as sta_table defines them")
			assert_eq(vap.wifi_tx_dropped, vap.tx_dropped, "dropped is the driver's drop count")
			assert_eq(rs.wifi_tx_attempts, vap.wifi_tx_attempts,
				"radio sums its VAPs' attempts")
			assert_eq(rs.wifi_tx_dropped, vap.wifi_tx_dropped, "and their drops")
			-- The per-station field this aggregates must still be there.
			assert_not_nil(vap.sta_table[1].wifi_tx_attempts, "per-station copy kept")
		end
	},
	{
		name = "inform json: an OWE transition vap reports the clients of both its BSSes",
		fn = function()
			-- Transition mode is one section and two netdevs: OWE-capable
			-- clients sit on the hidden OWE BSS, the rest on the open one.
			local orig_sta = inform._sysinfo.sta_table
			inform._sysinfo.sta_table = function(ifname)
				if ifname == "wlan0" then
					return {{mac = "aa:bb:cc:dd:ee:01", signal = -50, tx_packets = 1}}
				end
				if ifname == "wlan0-2" then
					return {{mac = "aa:bb:cc:dd:ee:02", signal = -60, tx_packets = 1}}
				end
				return {}
			end
			ifnames_override = function(radio, ssid)
				if radio == "radio0" and ssid == "test" then return {"wlan0", "wlan0-2"} end
				return {}
			end
			local ok, err = pcall(function()
				local d = build({with_uci = true, with_clients = true})
				local vap
				for _, v in ipairs(d.vap_table) do if v.essid == "test" then vap = v end end
				assert_not_nil(vap, "fixture sanity: the vap exists")
				assert_eq(vap.num_sta, 2, "one client per BSS, both counted")
				assert_eq(#vap.sta_table, 2, "and both listed")
			end)
			inform._sysinfo.sta_table, ifnames_override = orig_sta, nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: no retry percentage is reported when nothing was transmitted",
		fn = function()
			-- A client associated but idle: 0% and 100% are both lies about a
			-- radio that has transmitted nothing, so the field is absent.
			-- (Built with clients so radio_table_stats entries exist at all --
			-- with none, this would assert on nothing.)
			local orig = inform._sysinfo.sta_table
			inform._sysinfo.sta_table = function()
				return {{mac = "aa:bb:cc:dd:ee:01", signal = -50,
					tx_packets = 0, tx_retries = 0, rx_packets = 0,
					tx_bytes = 0, rx_bytes = 0}}
			end
			local ok, err = pcall(function()
				local d = build({with_uci = true, with_clients = true})
				local rs = d.radio_table_stats[1]
				assert_not_nil(rs, "fixture sanity: a radio entry exists to check")
				assert_eq(rs.tx_packets, 0, "and it really did transmit nothing")
				assert_true(rs.tx_retries_pct == nil, "no attempts -> no percentage")
			end)
			inform._sysinfo.sta_table = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: satisfaction is rolled up to the vap, its radio and the device",
		fn = function()
			-- The controller does not derive these from the per-client scores
			-- it already holds: without them the Devices list showed
			-- "No Clients" in the Experience column on an AP with eight
			-- connected clients, each individually scored in the Clients view.
			local d = build({with_uci = true, with_clients = true})
			local vap = d.vap_table[1]
			local sum, n = 0, 0
			for _, s in ipairs(vap.sta_table) do sum, n = sum + s.satisfaction, n + 1 end
			assert_eq(n, 2, "two clients scored")
			assert_eq(vap.satisfaction, math.floor(sum / n),
				"the vap's score is the clients' mean, truncated as the firmware does")
			assert_eq(d.satisfaction, vap.satisfaction,
				"one vap: the device's score is the vap's")
			local radio
			for _, r in ipairs(d.radio_table) do
				if r.name == d.vap_table[1].radio_name then radio = r end
			end
			assert_not_nil(radio, "the vap's radio is reported")
			assert_eq(radio.athstats.satisfaction, vap.satisfaction,
				"its radio carries the same score in athstats")
			local reasons, anomalies = 0, 0
			for _, v in pairs(vap.reasons_bar_chart) do reasons = reasons + v end
			for _, v in pairs(vap.anomalies_bar_chart) do anomalies = anomalies + v end
			assert_eq(reasons, 2, "each client limited by one term is counted once")
			assert_eq(vap.reasons_bar_chart.phy_rate, 2, "both by their phy rate")
			assert_eq(anomalies, 0, "no anomalies on these clients")
			assert_eq(vap.anomalies_bar_chart.weak_signal, 0, "every anomaly key is sent")
		end
	},
	{
		name = "inform json: satisfaction is -1, not absent or zero, when nothing is connected",
		fn = function()
			-- 0 would read as "terrible experience". The firmware sends -1,
			-- which the controller's stat archiver skips; absent would leave
			-- the device's last score standing (it copies the field only
			-- when present).
			local d = build({with_uci = true, with_clients = false})
			assert_eq(d.vap_table[1].satisfaction, -1, "no vap score without clients")
			assert_eq(d.satisfaction, -1, "no device score either")
			for _, r in ipairs(d.radio_table) do
				if r.athstats then
					assert_eq(r.athstats.satisfaction, -1, "nor a radio score")
				end
			end
			assert_eq(d.vap_table[1].reasons_bar_chart.signal, 0, "the charts are sent, all zero")
		end
	},
	{
		name = "inform json: vap_table carries cu_total/cu_self_rx/cu_self_tx/cu_interf from its radio",
		fn = function()
			local d = build({with_uci = true, with_clients = true})
			-- same fixture survey data as the radio_table_stats test: cu_total=37,
			-- cu_self_rx=18, cu_self_tx=9, cu_interf=10
			assert_eq(d.vap_table[1].cu_total, 37, "vap cu_total matches its radio's radio_table_stats")
			assert_eq(d.vap_table[1].cu_self_rx, 18, "vap cu_self_rx matches its radio's radio_table_stats")
			assert_eq(d.vap_table[1].cu_self_tx, 9, "vap cu_self_tx matches its radio's radio_table_stats")
			assert_eq(d.vap_table[1].cu_interf, 10, "vap cu_interf matches its radio's radio_table_stats")
		end
	},
	{
		name = "inform json: sta authorized follows the guest ledger on a portal WLAN only",
		fn = function()
			-- The controller unauthorizes any station on a portal WLAN that
			-- reports authorized without a guest record, and treats an absent
			-- `authorized` as true (PROTOCOL-VALIDATION.md, "Guest portal").
			local by_mac = function(d)
				local out = {}
				for _, s in ipairs(d.vap_table[1].sta_table) do out[s.mac] = s.authorized end
				return out
			end
			local ledger = {["aa:bb:cc:dd:ee:ff"] = 1700000000}
			local a = by_mac(build({with_uci = true, with_clients = true, vap_id = "w1",
				st = {guest_wlans = {w1 = true}, guest_authorized = ledger}}))
			assert_eq(a["aa:bb:cc:dd:ee:ff"], true, "authorized guest reports true")
			assert_eq(a["11:22:33:44:55:66"], false, "unknown guest reports false, not absent")
			local b = by_mac(build({with_uci = true, with_clients = true, vap_id = "w1",
				st = {guest_wlans = {other = true}, guest_authorized = {}}}))
			assert_eq(b["11:22:33:44:55:66"], true, "a WLAN without the portal reports true")
			local c = by_mac(build({with_uci = true, with_clients = true}))
			assert_eq(c["11:22:33:44:55:66"], true, "no guest record at all reports true")
		end
	},
	{
		name = "inform json: guest_token is reported while the portal is on, only",
		fn = function()
			-- Without it the controller refuses every portal login on this AP
			-- ("Missing Guest Token in AP[..] during guest authorization").
			local tok = string.rep("ab", 16)
			local on = build({st = {guest_portal = {enabled = true, portal = true}, guest_token = tok}})
			assert_eq(on.guest_token, tok, "portal on")
			local rules = build({st = {guest_portal = {enabled = true, portal = false}, guest_token = tok}})
			assert_eq(rules.guest_token, nil, "guest rules without the portal: not reported")
			local off = build({st = {guest_token = tok}})
			assert_eq(off.guest_token, nil, "portal off: not reported")
		end
	},
	{
		name = "inform json: vap_table nests connected clients as sta_table",
		fn = function()
			inform._sta_stats_cache = {}
			local d = build({with_uci = true, with_clients = true})
			local sta_table = d.vap_table[1].sta_table
			assert_eq(#sta_table, 2, "two entries in sta_table")
			assert_eq(sta_table[1].mac, "aa:bb:cc:dd:ee:ff", "first client mac")
			assert_eq(sta_table[1].ap_mac, "aa:bb:cc:dd:ee:ff", "ap_mac from device mac")
			-- Numeric, matching radio_table: the payload used to mix a live
			-- numeric radio_table channel with a raw UCI *string* here
			-- (including the literal "auto" on ACS radios).
			assert_eq(sta_table[1].channel, 6, "channel from vap, numeric")
			assert_eq(sta_table[1].radio, "ng", "radio from vap (the band, matching vap.radio)")
			assert_true(sta_table[1].active, "active true for a station iw actually lists")
			assert_eq(sta_table[1].signal, -62, "signal from station dump")
			-- rssi is the SNR over the in-use survey noise, as the firmware
			-- sends it; noise is that floor.
			assert_eq(sta_table[1].rssi, 33, "rssi = signal - noise (-62 - -95)")
			assert_eq(sta_table[1].noise, -95, "noise from the in-use survey entry")
			assert_eq(sta_table[1].state, 0x10, "dozing station: state bit 0x10")
			assert_eq(sta_table[2].state, 0, "awake station: state 0")
			assert_eq(sta_table[1].is_11r, true, "FT-SAE AKM: is_11r")
			assert_eq(sta_table[2].is_11r, nil, "PSK AKM: is_11r absent, as the firmware omits it")
			-- UniFi firmware sends none of these, and the controller reads
			-- them only off a mesh uplink's entry: absent, not invented.
			for _, k in ipairs({"capacity", "throughput", "linkscore", "multicast"}) do
				assert_eq(sta_table[1][k], nil, k .. " is not sent")
			end
			-- Cumulative per-client counters -- confirmed real field names via
			-- the decompiled vapInformProcessor (com.ubnt.service.devmgr.c.
			-- KHUkYjHujLgFBD), which copies these straight off each incoming
			-- sta_table entry and computes its own deltas between informs.
			assert_eq(sta_table[1].rx_bytes, 45678, "rx_bytes from station dump")
			assert_eq(sta_table[1].tx_bytes, 98765, "tx_bytes from station dump")
			assert_eq(sta_table[1].rx_packets, 312, "rx_packets from station dump")
			assert_eq(sta_table[1].tx_packets, 287, "tx_packets from station dump")
			-- tx_rate/rx_rate: controller expects Kbps, iw reports Mbit/s
			assert_eq(sta_table[1].tx_rate, 144400, "tx_rate converted to Kbps from 144.4 Mbit/s")
			assert_eq(sta_table[1].rx_rate, 72200, "rx_rate converted to Kbps from 72.2 Mbit/s")
			assert_eq(sta_table[1].uptime, 3600, "uptime from iw's connected time")
			assert_eq(sta_table[1].idletime, 0, "idletime floored from inactive_ms (120ms -> 0s)")
			-- tx_mcs/rx_mcs: part of the same controller-side wifi-experience-
			-- score input DTO (com.ubnt.service.l.e.AQODNNoMmBlFpWXX) as
			-- tx_rate/rx_rate/signal above. Real wire name is "tx_mcs", not
			-- "tx_mcs_index" (that's only the ucore-message JSON name).
			assert_eq(sta_table[1].tx_mcs, 15, "tx_mcs parsed from iw's 'MCS 15'")
			assert_eq(sta_table[1].rx_mcs, 7, "rx_mcs parsed from iw's 'MCS 7'")
			-- radio_proto/nss: confirmed real per-station wire fields, read
			-- independently of tx_mcs/rx_mcs by the real controller's client
			-- updater (com.ubnt.service.devmgr.TtZhv, confirmed via
			-- decompile) -- without these every station showed as generation
			-- "g" (the controller's own fallback) with no MIMO/stream count,
			-- regardless of tx_mcs/rx_mcs.
			assert_eq(sta_table[1].radio_proto, "n", "radio_proto from iw's bare 'MCS 15' (plain HT)")
			assert_eq(sta_table[1].nss, 2, "nss from MCS 15 -> floor(15/8)+1")
			-- is_11n/is_11ac/is_11ax/is_11be: the fields that ACTUALLY drive
			-- the live (still-connected) client's displayed generation --
			-- confirmed via decompile (com.ubnt.service.devmgr.HCKpgcBFPLu ->
			-- com.ubnt.g.s.jRsSex) that radio_proto's own string value is
			-- ignored entirely for a live client; only these booleans matter.
			assert_true(sta_table[1].is_11n, "plain HT (bare MCS) sets is_11n")
			assert_false(sta_table[1].is_11ac, "not VHT")
			assert_false(sta_table[1].is_11ax, "not HE")
			assert_false(sta_table[1].is_11be, "not EHT")
			-- The client panel's "TX Retries" is the controller's delta of
			-- tx_retries over retries + wifi_tx_attempts + dropped (devmgr
			-- TtZhv): without tx_retries per station it read 0.0 % for
			-- every client. Attempts are the 287 frames sent; 4 retries.
			local st = sta_table[1]
			assert_eq(st.tx_retries, 4, "tx_retries is sent per station")
			assert_eq(st.wifi_tx_attempts, 287, "wifi_tx_attempts = tx_packets, retries not included")
			assert_not_nil(st.wifi_tx_dropped, "wifi_tx_dropped is sent per station")
			-- exact value round-trips through cjson's %.14g float encoding,
			-- so compare with a tolerance rather than bit-for-bit equality
			assert_true(math.abs(st.wifi_tx_retries_percentage
				- 4 * 100 / (287 + 4 + st.wifi_tx_dropped)) < 1e-10,
				"wifi_tx_retries_percentage = retries / (retries + attempts + dropped)")
			-- satisfaction (satisfaction.lua): signal avg -63 dBm is far
			-- above the noise floor (100), the mean of 144.4 and 72.2
			-- Mbit/s is 108300 kbps (90), and the retry window has no
			-- minute yet (100).
			assert_eq(sta_table[1].satisfaction, 90, "the phy rate binds")
			assert_eq(sta_table[1].satisfaction_now, 90, "satisfaction_now matches satisfaction")
			assert_eq(sta_table[1].satisfaction_reason, 2, "reason: phy_rate")
			assert_eq(sta_table[1].anomalies, 0, "no anomalies")
		end
	},
	{
		name = "inform json: build_json closes a ucihelper pass it opened, never one it joined",
		fn = function()
			-- _tick holds one pass from its first resync to the payload; the
			-- payload closing it would leave the rest of the cycle uncached.
			local open, ends = false, 0
			local function pass_mock()
				inject_ucihelper()
				inform._ucihelper.begin_pass = function()
					if open then return false end
					open = true
					return true
				end
				inform._ucihelper.end_pass = function() open = false; ends = ends + 1 end
			end
			pass_mock()
			open = true
			build({})
			assert_true(open, "a joined pass is still open after the payload")
			assert_eq(ends, 0, "and build_json never ended it")
			open = false
			pass_mock()
			build({})
			assert_false(open, "called on its own, it closes the pass it opened")
			assert_eq(ends, 1, "once")
		end
	},
	{
		name = "inform json: a steady station's AKM is asked of hostapd once, not every heartbeat",
		fn = function()
			inform._sta_stats_cache = {}
			local d, st = build({with_uci = true, with_clients = true})
			local runs = 0
			local base = inform._sysinfo._run_cmd
			inform._sysinfo._run_cmd = function(cmd)
				if cmd:find("hostapd_cli", 1, true) then runs = runs + 1 end
				return base(cmd)
			end
			inform._sysinfo.end_pass()
			local d2 = cjson.decode(inform.build_json(st, nil, ufhw))
			inform._sysinfo._run_cmd = base
			assert_eq(runs, 0, "second heartbeat: no hostapd_cli")
			local t1, t2 = d.vap_table[1].sta_table, d2.vap_table[1].sta_table
			assert_eq(t2[1].is_11r, true, "FT-SAE still reported from the cache")
			assert_eq(t2[2].is_11r, t1[2].is_11r, "PSK unchanged")
		end
	},
	{
		name = "inform json: sta state, is_11r and noise are left out when nothing can say",
		fn = function()
			inform._sta_stats_cache = {}
			local si = inform._sysinfo
			local orig_ps, orig_akms, orig_rs = si.sta_powersave, si.sta_akms, si.radio_stats
			-- A radio that tracks power save in the driver (AP_LINK_PS), no
			-- hostapd_cli, and no survey reading.
			si.sta_powersave = function() return nil end
			si.sta_akms      = function() return {} end
			si.radio_stats   = function() return {} end
			local ok, err = pcall(function()
				local s = build({with_uci = true, with_clients = true}).vap_table[1].sta_table[1]
				assert_eq(s.state, nil, "no power-save reading: state absent, not 0")
				assert_eq(s.is_11r, nil, "no AKM: is_11r absent")
				assert_eq(s.noise, nil, "no survey: noise absent")
				assert_eq(s.rssi, 34, "rssi over the -96 floor the firmware clamps to (-62 - -96)")
			end)
			si.sta_powersave, si.sta_akms, si.radio_stats = orig_ps, orig_akms, orig_rs
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: vap_table aggregates per-VAP traffic/retry counters from connected stations",
		fn = function()
			-- Real field names confirmed via the decompiled vap-stats DTO
			-- (cVbZoFIZsWYaVCquTr$QCtdvLKOBb) -- the controller UI's
			-- per-device "Air Stats" panel (Tx/Rx Pkts/Bytes, Tx/Rx Retry/
			-- Dropped) reads these. iw(8) only exposes per-station counters,
			-- not an already-aggregated per-VAP one, so build_json sums
			-- across sta_table. Fixture has two stations: rx_bytes
			-- 45678+1024, tx_bytes 98765+2048, rx_packets 312+8, tx_packets
			-- 287+12, tx_retries 4+0, tx_failed(->tx_dropped) 0+0.
			local d = build({with_uci = true, with_clients = true})
			local vap = d.vap_table[1]
			assert_eq(vap.rx_bytes,   46702, "rx_bytes summed across stations")
			assert_eq(vap.tx_bytes,  100813, "tx_bytes summed across stations")
			assert_eq(vap.rx_packets,   320, "rx_packets summed across stations")
			assert_eq(vap.tx_packets,   299, "tx_packets summed across stations")
			assert_eq(vap.tx_retries,     4, "tx_retries summed across stations")
			assert_eq(vap.tx_dropped,     0, "tx_dropped summed from tx_failed across stations")
		end
	},
	{
		name = "inform json: vap_table traffic/retry counters are 0 with no clients",
		fn = function()
			local d = build({with_uci = true, with_clients = false})
			local vap = d.vap_table[1]
			assert_eq(vap.rx_bytes, 0, "no clients -> zero rx_bytes")
			assert_eq(vap.tx_bytes, 0, "no clients -> zero tx_bytes")
			assert_eq(vap.tx_retries, 0, "no clients -> zero tx_retries")
		end
	},
	{
		name = "inform json: the per-station cache forgets a station that left",
		fn = function()
			-- _sta_stats_cache is keyed by CLIENT MAC and was never emptied,
			-- so on a daemon that runs for months in a place with transient
			-- clients it only ever grew. A station back after the window is a
			-- fresh association and starts a fresh WiFi Experience window.
			inform._sta_stats_cache = {}
			local orig_time = inform._time
			inform._time = function() return 1000 end
			build({with_uci = true, with_clients = true})   -- seeds one station
			local seeded = 0
			for _ in pairs(inform._sta_stats_cache) do seeded = seeded + 1 end
			assert_eq(seeded, 2, "both connected stations are cached")

			-- A later payload on which that station no longer appears.
			inform._time = function() return 1000 + inform.STA_STATS_FORGET_AFTER + 1 end
			build({with_uci = true})                        -- no clients this time
			local left = 0
			for _ in pairs(inform._sta_stats_cache) do left = left + 1 end
			assert_eq(left, 0, "and dropped once it has been gone for the whole window")

			inform._time = orig_time
			inform._sta_stats_cache = {}
		end
	},
	{
		name = "inform json: satisfaction follows the firmware's terms through real counters",
		fn = function()
			inform._sta_stats_cache = {}
			inform._sysinfo._driver_cache = {}
			local orig_time = inform._time
			local t = 1000
			inform._time = function() return t end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local last_vap
			local base_read = inform._sysinfo._read_file
			-- One inform, ten seconds after the last: c = {signal, avg,
			-- noise, tx/rx rate, lifetime tx packets/retries/failed, driver}.
			local function inform_once(c)
				inject_ucihelper()
				inform._sysinfo._phy_info_cache = {}
				inform._sysinfo._read_file = function(path)
					if path:find("/device/uevent", 1, true) then
						return "DRIVER=" .. c.driver .. "\n"
					end
					return base_read(path)
				end
				inform._sysinfo._run_cmd = function(cmd)
					if cmd:find("station dump") then
						return "Station 00:00:5e:00:53:01 (on wlan0)\n" ..
							"\ttx packets:\t" .. c.packets .. "\n" ..
							"\ttx retries:\t" .. c.retries .. "\n" ..
							"\ttx failed:\t" .. c.failed .. "\n" ..
							"\tsignal:  \t" .. c.signal .. " [-60, -61] dBm\n" ..
							(c.avg and ("\tsignal avg:\t" .. c.avg .. " [-60, -61] dBm\n") or "") ..
							"\ttx bitrate:\t" .. c.tx .. "\n" ..
							"\trx bitrate:\t" .. c.rx .. "\n"
					end
					if cmd:find("survey dump") then
						return "Survey data from wlan0\n\tfrequency:\t5180 MHz [in use]\n" ..
							"\tnoise:\t" .. c.noise .. " dBm\n"
					end
					if cmd:find("dev wlan0 info") then return fixture("iw_dev_info.txt") end
					if cmd:find("phy phy0 info") then return fixture("iw_phy_info_5g.txt") end
					return ""
				end
				t = t + 10
				local d = cjson.decode(inform.build_json(st, nil, ufhw))
				last_vap = d.vap_table[1]
				local sta = d.vap_table[1].sta_table[1]
				return sta.satisfaction, sta.satisfaction_reason, sta.anomalies
			end
			local VHT = "866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2"
			local function client(o)
				local c = {signal = -60, noise = -90, tx = VHT, rx = VHT,
					packets = 1000, retries = 0, failed = 0, driver = "ath9k"}
				for k, v in pairs(o) do c[k] = v end
				return c
			end
			local function step(c, pkts, retries, failed)
				c.packets, c.retries, c.failed =
					c.packets + pkts, c.retries + retries, c.failed + failed
			end

			-- Retries: judged over the last completed minute, and only then.
			inform._sta_stats_cache = {}
			local c = client{}
			assert_eq(inform_once(c), 100, "a clean VHT client at 30 dB SNR")
			for _ = 1, 5 do
				step(c, 100, 40, 5)
				assert_eq(inform_once(c), 100, "40 % retries: no minute completed yet")
			end
			step(c, 100, 40, 5)
			local score, reason, anomalies = inform_once(c)
			assert_eq(score, 50, "the minute: 40 % retries -> 80, less 30 drops")
			assert_eq(reason, 16, "reason: wifi_retries")
			assert_eq(anomalies, 0, "50 is not yet an anomaly")
			step(c, 100, 0, 0)
			assert_eq(inform_once(c), 50, "the minute's score holds until the next one")

			-- mt76's tx failed counts failed attempts, not drops.
			inform._sta_stats_cache = {}
			inform._sysinfo._driver_cache = {}
			c = client{driver = "mt798x-wmac"}
			inform_once(c)
			for _ = 1, 6 do step(c, 100, 40, 40) end
			t = t + 50
			assert_eq(inform_once(c), 80, "mt76: retries judged, failed attempts not counted as drops")
			assert_eq(last_vap.tx_dropped, 0, "nor in the VAP's drops")
			for _ = 1, 6 do step(c, 100, 40, 42) end
			t = t + 50
			assert_eq(inform_once(c), 68, "mt76: failed beyond the retries are drops: 80 less 12")
			assert_eq(last_vap.tx_dropped, 12, "and the VAP reports those 12, not 492")
			assert_eq(last_vap.wifi_tx_dropped, 12, "as does the pair the controller divides")
			-- An underflowed counter (count - 1 with count 0) is no 2^32 retries.
			c.retries, c.failed = 4294967295, 4294967295
			inform_once(c)
			assert_eq(last_vap.tx_retries, 0, "no 2^32 jump in the VAP's retries")
			assert_true(last_vap.wifi_tx_attempts < 2147483648, "nor in its attempts")
			inform._sysinfo._driver_cache = {}

			-- SNR: the averaged signal over a noise floor taken as no lower than -96.
			inform._sta_stats_cache = {}
			assert_eq(inform_once(client{signal = -80, noise = -107}), 91,
				"ath9k's -107 floor is taken as -96: SNR 16")
			inform._sta_stats_cache = {}
			assert_eq(inform_once(client{signal = -50, avg = -84, noise = -94}), 65,
				"the running average, not the last frame: SNR 10")
			inform._sta_stats_cache = {}
			score, reason, anomalies = inform_once(client{signal = -90, noise = -94})
			assert_eq(score, 0, "SNR 4: no signal")
			assert_eq(anomalies, 1, "weak_signal")

			-- PHY: the mean of the two rates, in absolute steps.
			inform._sta_stats_cache = {}
			score, reason = inform_once(client{tx = "65.0 MBit/s MCS 7", rx = "72.2 MBit/s MCS 7 short GI"})
			assert_eq(score, 85, "a 2.4 GHz single-stream client at its top rate")
			assert_eq(reason, 2, "reason: phy_rate")

			inform._time = orig_time
			inform._sta_stats_cache = {}
		end
	},
	{
		name = "inform json: radio_table_stats derived from survey dump",
		fn = function()
			local d = build({with_uci = true, with_clients = true})
			assert_eq(#d.radio_table_stats, 1, "one radio_table_stats entry")
			assert_eq(d.radio_table_stats[1].name, "radio0", "keyed by radio name")
			assert_eq(d.radio_table_stats[1].cu_total, 37, "cu_total = busy/total*100")
			assert_eq(d.radio_table_stats[1].cu_self_rx, 18, "cu_self_rx = channel_time_rx/total*100")
			assert_eq(d.radio_table_stats[1].cu_self_tx, 9, "cu_self_tx = channel_time_tx/total*100")
			assert_eq(d.radio_table_stats[1].cu_interf, 10, "cu_interf = cu_total - cu_self_rx - cu_self_tx")
		end
	},
	{
		name = "inform json: radio_table entries carry a nested athstats object for the stat archiver",
		fn = function()
			local d = build({with_uci = true, with_clients = true})
			local radio = d.radio_table[1]
			assert_not_nil(radio.athstats, "radio_table entry has athstats")
			assert_eq(radio.athstats.cu_total, 37, "athstats.cu_total matches radio_table_stats")
			assert_eq(radio.athstats.cu_self_rx, 18, "athstats.cu_self_rx matches radio_table_stats")
			assert_eq(radio.athstats.cu_self_tx, 9, "athstats.cu_self_tx matches radio_table_stats")
			assert_eq(radio.athstats.cu_interf, 10, "athstats.cu_interf matches radio_table_stats")
		end
	},
	{
		-- A UniFi AP reports utilisation over its last ~1 s (umac.ko diffs the
		-- MIB counters every 10 beacons), not since the radio came up.
		name = "inform json: channel utilisation is the delta since the previous inform",
		fn = function()
			local orig = inform._sysinfo.radio_stats
			local cur
			inform._sysinfo.radio_stats = function() return {cur} end
			local function at(freq, active, busy, rx, tx)
				cur = {freq = freq, in_use = true, noise = -95, channel_time = active,
				       channel_time_busy = busy, channel_time_rx = rx, channel_time_tx = tx}
				local a = build({with_uci = true, with_clients = true}).radio_table[1].athstats
				return a.cu_total, a.cu_self_rx, a.cu_self_tx, a.cu_interf
			end
			inform._cu_cache = {}
			-- first reading: everything since bring-up (25% lifetime average)
			local t, rx, tx, i = at(2412, 40000, 10000, 9000, 200)
			assert_eq(t, 25, "first reading: the counters as they stand")
			-- next 10 s: 8 s busy, the lifetime average would say 26%
			t, rx, tx, i = at(2412, 50000, 18000, 9500, 3200)
			assert_eq(t, 80, "cu_total over the last window")
			assert_eq(rx, 5, "cu_self_rx over the last window")
			assert_eq(tx, 30, "cu_self_tx over the last window")
			assert_eq(i, 45, "cu_interf from the windowed values")
			-- rounded like the firmware: 6 ms busy of 1000 is 0.6%, reported as 1
			t = at(2412, 51000, 18006, 9500, 3200)
			assert_eq(t, 1, "0.6% rounds to 1, as the firmware's +128>>8 does")
			-- no new active time: repeat the previous figures, don't invent 0%
			t = at(2412, 51000, 18006, 9500, 3200)
			assert_eq(t, 1, "a stalled reading repeats the previous result")
			-- radio restarted: counters went backwards, take them as they stand
			t = at(2412, 2000, 1000, 100, 100)
			assert_eq(t, 50, "after a restart: everything since the restart")
			-- channel change: no delta across two channels
			t = at(2437, 4000, 1400, 100, 100)
			assert_eq(t, 35, "after a channel change: the new channel's counters, not a delta (20)")
			inform._sysinfo.radio_stats = orig
			inform._cu_cache = {}
		end
	},
	{
		-- The controller logs "Possible interference" when athstats.ast_txto
		-- or ast_cst rises faster than 10/s; it diffs the raw counts itself.
		name = "inform json: athstats carries ath9k's tx and carrier-sense timeout counts",
		fn = function()
			local d = build({with_uci = true, with_clients = true})
			local radio = d.radio_table[1]
			assert_eq(radio.athstats.ast_txto, 312203, "ast_txto = GTT")
			assert_eq(radio.athstats.ast_cst, 263611, "ast_cst = CST")
			assert_nil(radio.athstats.ast_be_xmit, "no beacon count: no source")
			-- Not ath9k (or no debugfs): absent, never a made-up 0.
			local orig = inform._sysinfo.radio_timeouts
			inform._sysinfo.radio_timeouts = function() return nil end
			d = build({with_uci = true, with_clients = true})
			inform._sysinfo.radio_timeouts = orig
			assert_nil(d.radio_table[1].athstats.ast_txto, "no counter: no ast_txto")
			assert_nil(d.radio_table[1].athstats.ast_cst, "no counter: no ast_cst")
			assert_eq(d.radio_table[1].athstats.cu_total, 37, "the rest of athstats unchanged")
		end
	},
	{
		-- "Minimum RSSI" (Devices -> [AP] -> Radios) is per-radio -- confirmed
		-- live 2026-07-14. min_rssi/min_rssi_enabled are the confirmed
		-- outbound field names (decompiled alongside radio_caps/tx_power/
		-- athstats in the same DTO). The UCI-stored value is raw wire units
		-- (an offset from the driver's noise floor, not dBm) -- build_json
		-- converts it using the live noise reading from radio_stats()'s
		-- survey dump (fixture noise: -95 dBm; raw 25 -> -95+25 = -70 dBm).
		name = "inform json: radio_table converts min_rssi from raw wire units to dBm using live noise floor",
		fn = function()
			inject_sysinfo(true)
			inject_ucihelper()
			inform._ucihelper.get_radio_table = function()
				return {
					{ name = "radio0", radio = "ng", channel = "6", ht = "HT20", tx_power = "20",
					  disabled = false, builtin_antenna = true, builtin_ant_gain = 3,
					  max_txpower = 20, min_rssi_enabled = true, min_rssi_raw = 25 },
				}
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			assert_eq(d.radio_table[1].min_rssi_enabled, true, "min_rssi_enabled echoed")
			assert_eq(d.radio_table[1].min_rssi, -70, "min_rssi converted: 25 + (-95 noise) = -70 dBm")
			assert_nil(d.radio_table[1].min_rssi_raw, "raw wire units not leaked into the outbound payload")
		end
	},
	{
		-- Inconsistent UCI (flag set, threshold missing -- hand-edit or an
		-- interrupted write) used to be `nil + noise`, killing the whole
		-- inform build.
		name = "inform json: min_rssi_enabled without a raw value doesn't kill the build",
		fn = function()
			inject_sysinfo(true)
			inject_ucihelper()
			inform._ucihelper.get_radio_table = function()
				return {
					{ name = "radio0", radio = "ng", channel = "6",
					  min_rssi_enabled = true },  -- no min_rssi_raw
				}
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			assert_eq(d.radio_table[1].min_rssi_enabled, true, "flag still echoed")
			assert_nil(d.radio_table[1].min_rssi, "no min_rssi emitted without a raw value")
		end
	},
	{
		-- The raw-units cleanup used to sit inside the ifname-resolved branch,
		-- so a radio whose netdev couldn't be resolved (radio down, ubus
		-- unavailable) leaked the internal wire-units field to the controller.
		name = "inform json: min_rssi_raw doesn't leak into the payload when ifname is unresolvable",
		fn = function()
			inject_sysinfo(true)
			inject_ucihelper()
			inform._ucihelper.get_radio_table = function()
				return {
					-- "radio9": the mock get_ifname_for_radio resolves only
					-- radio0, so this radio's ifname lookup fails.
					{ name = "radio9", radio = "ng", channel = "6",
					  min_rssi_enabled = true, min_rssi_raw = 15 },
				}
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			assert_nil(d.radio_table[1].min_rssi_raw, "internal raw field stripped even without an ifname")
		end
	},
	{
		-- Enforcement: a station below the radio's minrssi threshold for 30 s
		-- gets a single deauth via ucihelper.kick_station (stamgr's 30
		-- consecutive 1 s samples, openuf/minrssi.lua) -- a one-shot kick,
		-- not a persistent block, so it's deliberately separate from
		-- firewall.lua's block-sta feature (no nftables, no state.json).
		name = "inform json: stations below the radio's minrssi threshold for 30 s get kicked, others don't",
		fn = function()
			inject_sysinfo(true)  -- fixture: aa:bb:cc:dd:ee:ff at -62 dBm, 11:22:33:44:55:66 at -75 dBm
			inject_ucihelper()
			inform._minrssi._low_since = {}
			inform._ucihelper.get_radio_table = function()
				return {
					{ name = "radio0", radio = "ng", channel = "6",
					  min_rssi_enabled = true, min_rssi_raw = 25 },  -- threshold: 25 - 95 = -70 dBm
				}
			end
			local kicked = {}
			inform._ucihelper.kick_station = function(ifname, mac)
				kicked[#kicked + 1] = {ifname = ifname, mac = mac}
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local orig_time = inform._time
			local ok, err = pcall(function()
				for _, t in ipairs({1000, 1010, 1020}) do
					inform._time = function() return t end
					inform.build_json(st, nil, ufhw)
				end
				assert_eq(#kicked, 0, "20 s below: not yet")
				inform._time = function() return 1030 end
				inform.build_json(st, nil, ufhw)
				assert_eq(#kicked, 1, "30 s below: exactly one station kicked")
				assert_eq(kicked[1].mac, "11:22:33:44:55:66", "the -75 dBm station (below -70 threshold) is kicked")
				assert_eq(kicked[1].ifname, "wlan0", "kicked on the resolved live ifname")
				local k = inform._assoctrack._kicks["11:22:33:44:55:66"]
				assert_true(k ~= nil and k.bits == 16, "its departure will carry assoc_status 16 (Minimum RSSI)")
				assert_nil(inform._assoctrack._kicks["aa:bb:cc:dd:ee:ff"], "not the station left alone")
			end)
			inform._time = orig_time
			if not ok then error(err, 0) end
		end
	},
	{
		-- A station reported as roamed away (sta_roam) is left out of the
		-- heartbeat while hostapd still lists it: listed, the controller sees
		-- it move back and away again, and 10.6 writes that as a second,
		-- tag-less roam (seen live, 2026-10-14).
		name = "inform json: a station that roamed away is not reported while hostapd still lists it",
		fn = function()
			local at = inform._assoctrack
			local o_roamed = at._roamed
			local ok, err = pcall(function()
				-- Marked later than any frame the fixture reports: not heard since.
				at._roamed = {["11:22:33:44:55:66"] = 1e12}
				local d = build({with_clients = true, with_uci = true})
				local macs = {}
				for _, v in ipairs(d.vap_table) do
					for _, sta in ipairs(v.sta_table or {}) do macs[sta.mac] = true end
				end
				assert_nil(macs["11:22:33:44:55:66"], "the roamed station is left out")
				assert_true(macs["aa:bb:cc:dd:ee:ff"], "the other one is reported")
				assert_true(at._roamed["11:22:33:44:55:66"] ~= nil, "still marked: hostapd still lists it")
			end)
			at._roamed = o_roamed
			if not ok then error(err, 0) end
		end
	},
	{
		-- Load balance (openuf/loadbalance.lua): above the radio's cap the most
		-- idle stations get the one-shot deauth, not counting one Minimum RSSI
		-- kicks in the same pass; the cap never reaches the payload.
		name = "inform json: Load balance kicks the most idle stations above the radio's cap",
		fn = function()
			inject_sysinfo(true)
			inject_ucihelper()
			local orig_sta = inform._sysinfo.sta_table
			inform._sysinfo.sta_table = function(ifname)
				if ifname ~= "wlan0" then return {} end
				return {
					{mac = "00:00:5e:00:53:01", signal = -50, inactive_ms = 100, tx_packets = 1},
					{mac = "00:00:5e:00:53:02", signal = -55, inactive_ms = 9000, tx_packets = 1},
					{mac = "00:00:5e:00:53:03", signal = -60, inactive_ms = 4000, tx_packets = 1},
					{mac = "00:00:5e:00:53:04", signal = -85, inactive_ms = 20000, tx_packets = 1},
				}
			end
			local radio = {name = "radio0", radio = "ng", channel = "6", loadbalance_maxsta = 2}
			inform._ucihelper.get_radio_table = function()
				local r = {}
				for k, v in pairs(radio) do r[k] = v end
				return {r}
			end
			local kicked = {}
			inform._ucihelper.kick_station = function(ifname, mac)
				kicked[#kicked + 1] = mac
			end
			inform._minrssi._low_since = {}
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local ok, err = pcall(function()
				local d = cjson.decode(inform.build_json(st, nil, ufhw))
				table.sort(kicked)
				assert_eq(table.concat(kicked, ","), "00:00:5e:00:53:02,00:00:5e:00:53:04",
					"four on a cap of two: the two most idle")
				assert_nil(d.radio_table[1].loadbalance_maxsta, "internal cap stripped from the payload")

				-- Minimum RSSI (-70 dBm) has had .04 below for a minute: it is
				-- kicked for that, and the three left are one over the cap.
				kicked = {}
				radio.min_rssi_enabled, radio.min_rssi_raw = true, 25
				inform._minrssi._low_since = {["00:00:5e:00:53:04"] = os.time() - 60}
				inform.build_json(st, nil, ufhw)
				table.sort(kicked)
				assert_eq(table.concat(kicked, ","), "00:00:5e:00:53:02,00:00:5e:00:53:04",
					"Minimum RSSI's kick, then the most idle of the three left")

				kicked = {}
				radio.min_rssi_enabled, radio.min_rssi_raw = nil, nil
				radio.loadbalance_maxsta = nil
				inform.build_json(st, nil, ufhw)
				assert_eq(#kicked, 0, "off: no kicks")
			end)
			inform._sysinfo.sta_table = orig_sta
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: a client on a private pre-shared key's VLAN is reported, and kicked via its BSS",
		fn = function()
			-- The VLAN netdev lists its own stations (the VAP's station dump
			-- does not), but hostapd's control socket is the VAP's.
			inject_sysinfo(true)
			inject_ucihelper()
			local orig_sta = inform._sysinfo.sta_table
			inform._sysinfo.sta_table = function(ifname)
				if ifname == "wlan0" then
					return {{mac = "aa:bb:cc:dd:ee:01", signal = -50, tx_packets = 1}}
				end
				if ifname == "wlan0-20" then
					-- Its last frame was loud; its average is what counts.
					return {{mac = "aa:bb:cc:dd:ee:02", signal = -65, signal_avg = -80, tx_packets = 1}}
				end
				return {}
			end
			ifnames_override = function(radio, ssid)
				if radio == "radio0" and ssid == "test" then return {"wlan0", "wlan0-20"} end
				return {}
			end
			inform._ucihelper.bss_ifname = function(ifname)
				return ifname == "wlan0-20" and "wlan0" or ifname
			end
			inform._ucihelper.get_radio_table = function()
				return {{name = "radio0", radio = "ng", channel = "6",
					min_rssi_enabled = true, min_rssi_raw = 25}}  -- -70 dBm
			end
			local kicked = {}
			inform._ucihelper.kick_station = function(ifname, mac)
				kicked[#kicked + 1] = {ifname = ifname, mac = mac}
			end
			inform._minrssi._low_since = {["aa:bb:cc:dd:ee:02"] = os.time() - 60}  -- below for a minute
			local ok, err = pcall(function()
				local st = {
					authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
					inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
					ip = "192.168.1.100", hostname = "testap",
				}
				local d = cjson.decode(inform.build_json(st, nil, ufhw))
				local vap
				for _, v in ipairs(d.vap_table) do if v.essid == "test" then vap = v end end
				assert_eq(vap.num_sta, 2, "the VLAN client is counted")
				assert_eq(#kicked, 1, "the VLAN client's -80 dBm average is below -70")
				assert_eq(kicked[1].mac, "aa:bb:cc:dd:ee:02", "that one")
				assert_eq(kicked[1].ifname, "wlan0", "through the VAP's hostapd, not wlan0-20")
			end)
			inform._sysinfo.sta_table, ifnames_override = orig_sta, nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: Roaming Assistant gets one observation per station of its vap, and the threshold never leaks",
		fn = function()
			inject_sysinfo(true)  -- aa:bb:cc:dd:ee:ff at -62 dBm (3600 s), 11:22:33:44:55:66 at -75 dBm (42 s)
			inject_ucihelper()
			local base = inform._ucihelper.get_vap_table
			inform._ucihelper.get_vap_table = function()
				local v = base()
				v[1].roam_assist_rssi = -70
				return v
			end
			local seen, seen_now, seen_opts
			local orig = inform._roamassist
			inform._roamassist = {tick = function(o, now, opts) seen, seen_now, seen_opts = o, now, opts end}
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, {config = {roam_assist_diff_db = 6}}, ufhw))
			inform._roamassist = orig
			assert_eq(#seen, 2, "both stations observed")
			local by_mac = {}
			for _, o in ipairs(seen) do by_mac[o.mac] = o end
			local o = by_mac["11:22:33:44:55:66"]
			assert_eq(o.ifname, "wlan0", "live ifname")
			assert_eq(o.ssid, "test", "vap essid")
			assert_eq(o.signal, -75, "signal")
			assert_eq(o.connected_sec, 42, "connected time")
			assert_eq(o.threshold, -70, "the vap's threshold")
			assert_true(type(seen_now) == "number", "a clock")
			assert_eq(seen_opts.diff_db, 6, "conf override passed through")
			assert_nil(d.vap_table[1].roam_assist_rssi, "internal threshold stripped from the payload")
		end
	},
	{
		name = "inform json: a station below Minimum RSSI is not also handed to Roaming Assistant",
		fn = function()
			inject_sysinfo(true)  -- aa:bb:cc:dd:ee:ff at -62 dBm, 11:22:33:44:55:66 at -75 dBm
			inject_ucihelper()
			inform._minrssi._low_since = {}
			local base = inform._ucihelper.get_vap_table
			inform._ucihelper.get_vap_table = function()
				local v = base()
				v[1].roam_assist_rssi = -60
				return v
			end
			inform._ucihelper.get_radio_table = function()
				return {{name = "radio0", radio = "ng", channel = "6",
					min_rssi_enabled = true, min_rssi_raw = 25}}  -- -70 dBm
			end
			local seen
			local orig = inform._roamassist
			inform._roamassist = {tick = function(o) seen = o end}
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local ok, err = pcall(inform.build_json, st, nil, ufhw)
			inform._roamassist = orig
			if not ok then error(err, 0) end
			assert_eq(#seen, 1, "only the station above Minimum RSSI")
			assert_eq(seen[1].mac, "aa:bb:cc:dd:ee:ff", "the -62 dBm one")
			assert_eq(inform._minrssi._low_since["11:22:33:44:55:66"] ~= nil, true,
				"the -75 dBm one is Minimum RSSI's")
		end
	},
	{
		name = "inform json: no Roaming Assistant pass when no vap has it on",
		fn = function()
			inject_sysinfo(true)
			inject_ucihelper()
			local called = false
			local orig = inform._roamassist
			inform._roamassist = {tick = function() called = true end}
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			inform.build_json(st, nil, ufhw)
			inform._roamassist = orig
			assert_false(called, "tick not called")
		end
	},
	{
		name = "inform json: no stations kicked when the radio's minrssi is disabled",
		fn = function()
			inject_sysinfo(true)
			inject_ucihelper()  -- default mock radio_table has no min_rssi_enabled
			local kicked = {}
			inform._ucihelper.kick_station = function(ifname, mac)
				kicked[#kicked + 1] = {ifname = ifname, mac = mac}
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			inform.build_json(st, nil, ufhw)
			assert_eq(#kicked, 0, "no stations kicked when minrssi is not enabled")
		end
	},
	{
		name = "inform json: empty list fields serialize as JSON arrays, not objects",
		fn = function()
			-- cjson encodes an empty Lua table as {} (a JSON object); the
			-- controller's DTOs type these fields as lists. Only a raw-string
			-- assertion can see the difference -- every other test in this
			-- file decodes first, which erases exactly this distinction.
			inject_sysinfo(false)
			-- A previously injected _ucihelper mock would populate the very
			-- tables this test needs empty -- park it for the duration.
			local orig_uci = inform._ucihelper
			inform._ucihelper = nil
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local ok, json_str = pcall(inform.build_json, st, nil, ufhw)
			inform._ucihelper = orig_uci
			assert_true(ok, "build_json succeeded: " .. tostring(json_str))
			for _, field in ipairs({"vap_table", "radio_table", "radio_table_stats",
					"scan_radio_table", "lldp_table"}) do
				assert_contains(json_str, '"' .. field .. '":[]',
					field .. " serializes as an empty ARRAY")
			end
		end
	},
	{
		name = "inform json: _fix_empty_arrays rewrites {} to [] on old-cjson targets",
		fn = function()
			-- The validation container's lua-cjson has neither empty_array_mt
			-- nor the empty_array sentinel, so the metatable route degrades
			-- to {} exactly on the real target -- the string post-pass is
			-- what actually fixes the wire there. Pin it directly.
			local fixed = inform._fix_empty_arrays(
				'{"vap_table":{},"sta_table":{},"x":1,"nested":{"mac_table":{}}}')
			assert_eq(fixed,
				'{"vap_table":[],"sta_table":[],"x":1,"nested":{"mac_table":[]}}',
				"every known list field rewritten, other keys untouched")
			-- A non-list field named similarly must be untouched, and a quoted
			-- occurrence inside a STRING VALUE cannot match (cjson escapes the
			-- quotes there).
			local hostile = '{"ssid":"evil\\"sta_table\\":{}","sta_table":{}}'
			assert_eq(inform._fix_empty_arrays(hostile),
				'{"ssid":"evil\\"sta_table\\":{}","sta_table":[]}',
				"escaped quotes inside string values never match")
			assert_eq(inform._fix_empty_arrays(
				'{"other":{},"my_sta_table":{},"sta_tables":{},"sta_table":{"a":{}}}'),
				'{"other":{},"my_sta_table":{},"sta_tables":{},"sta_table":{"a":{}}}',
				"other empty objects and look-alike keys keep their braces")
			local long = '{"a_very_long_field_name_ending_in_sta_table":{},"radio_table_stats":{}}'
			assert_eq(inform._fix_empty_arrays(long),
				'{"a_very_long_field_name_ending_in_sta_table":{},"radio_table_stats":[]}',
				"a long look-alike keeps its braces, the longest listed name is rewritten")
			local same = '{"x":{},"y":1}'
			assert_eq(inform._fix_empty_arrays(same), same, "nothing to rewrite")
			for _, f in ipairs({"if_table", "radio_table", "radio_table_stats",
					"vap_table", "scan_radio_table", "port_table", "lldp_table",
					"sta_table", "mac_table", "scan_table"}) do
				assert_eq(inform._fix_empty_arrays('{"' .. f .. '":{}}'),
					'{"' .. f .. '":[]}', f .. " is a list")
			end
		end
	},
	{
		name = "inform json: country_code derived from the radio's UCI regdomain",
		fn = function()
			inject_sysinfo(false)
			inject_ucihelper()
			inform._ucihelper.get_radio_table = function()
				return {
					{ name = "radio0", radio = "ng", channel = 6, country = "CZ" },
				}
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			assert_eq(d.country_code, 203, "UCI country=CZ -> ISO numeric 203 (was hardcoded 840)")
			assert_nil(d.radio_table[1].country, "internal country field stripped from the payload")
		end
	},
	{
		name = "inform json: country_code falls back to 840 without a UCI regdomain",
		fn = function()
			local d = build({with_uci = true})
			assert_eq(d.country_code, 840, "no country option anywhere -> historic US default")
		end
	},
	{
		name = "inform json: one walk of radio_table settles both the country and the DFS flag",
		fn = function()
			-- The two per-device facts derived from radio_table (country_code
			-- and M._dfs_radio) used to be two separate ipairs passes over
			-- the same table. One pass now, stopping as soon as both are
			-- settled -- counted through is_dfs_channel, the only fork-free
			-- seam the loop calls per radio.
			local real_is_dfs = inform._rrmscan.is_dfs_channel
			local calls = 0
			inform._rrmscan.is_dfs_channel = function(ch)
				calls = calls + 1
				return real_is_dfs(ch)
			end
			local o_dfs = inform._dfs_radio
			local radios
			inject_sysinfo(false)
			inject_ucihelper()
			inform._ucihelper.get_radio_table = function()
				local out = {}
				for i, r in ipairs(radios) do
					out[i] = {name = "radio" .. (i - 1), radio = r.radio,
						channel = r.channel, country = r.country, ht = "HT20",
						tx_power = "20", disabled = false, max_txpower = 20}
				end
				return out
			end
			local function run()
				calls = 0
				local st = {
					authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
					inform_url = "http://10.0.0.1:8080/inform",
					mac = "00:00:5e:00:53:01", ip = "192.0.2.3",
					hostname = "testap",
				}
				return cjson.decode(inform.build_json(st, nil, ufhw))
			end
			local ok, err = pcall(function()
				-- The first radio answers both questions, so the second is
				-- never looked at: one is_dfs_channel call, not two.
				radios = {
					{radio = "na", channel = 100, country = "CZ"},
					{radio = "ng", channel = 6},
				}
				local d = run()
				assert_eq(d.country_code, 203, "CZ off the first radio")
				assert_true(inform._dfs_radio, "channel 100 is DFS")
				assert_eq(calls, 1, "the walk stopped at the radio that settled both")

				-- Neither fact is settled by the 2.4 radio's channel, so the
				-- walk goes on and finds the DFS one behind it.
				radios = {
					{radio = "ng", channel = 6, country = "CZ"},
					{radio = "na", channel = 100},
				}
				d = run()
				assert_eq(d.country_code, 203, "still CZ")
				assert_true(inform._dfs_radio, "the second radio is the DFS one")
				assert_eq(calls, 2, "both channels tested")

				-- A country option that is not in the ISO table still settles
				-- the question on the radio that carries it, exactly as the
				-- old loop's unconditional `break` did -- the fallback wins
				-- and the second radio's CZ is not consulted.
				radios = {
					{radio = "na", channel = 36, country = "ZZ"},
					{radio = "ng", channel = 6, country = "CZ"},
				}
				d = run()
				assert_eq(d.country_code, 840, "unknown regdomain -> the 840 fallback")
				assert_false(inform._dfs_radio, "36 and 6 are not DFS")
				assert_eq(calls, 2, "and both radios were walked, since DFS never settled")
			end)
			inform._rrmscan.is_dfs_channel = real_is_dfs
			inform._dfs_radio = o_dfs
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: the Hotspot 2.0 probe is read once per payload",
		fn = function()
			-- fw_caps 0x800000 and fw2_caps 0x80000 are the same probe; it is
			-- cached in sysinfo, so this is about not asking twice per build.
			local orig = inform._sysinfo.hs20_supported
			local asked = 0
			inform._sysinfo.hs20_supported = function()
				asked = asked + 1
				return true
			end
			local ok, err = pcall(function()
				local d = build()
				assert_eq(asked, 1, "one read for both masks")
				assert_eq(d.fw_caps, MAC_VLAN_FW_CAPS + 0x800000, "the bit is still set")
				assert_eq(d.fw2_caps, 0x80000, "and so is RadSec's")
			end)
			inform._sysinfo.hs20_supported = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: ACS radio's band is re-derived from the live channel (real ucihelper)",
		fn = function()
			-- The inject_ucihelper mock hardcodes radio="ng" and so bypasses
			-- the real band derivation entirely -- this test wires the REAL
			-- ucihelper to a minimal mock cursor instead. Worst case on
			-- purpose: UCI holds only channel=auto (no band, no hwmode), for
			-- which the config-first derivation still guesses "na" -- but the
			-- live iw fixture has negotiated channel 6, which must win.
			-- Pre-fix the payload reported this 2.4GHz radio as "na" (5GHz).
			inject_sysinfo(false, false, false, true)  -- with_radio_caps
			local real_uci = dofile("openuf/ucihelper.lua")
			local sections = {
				{[".name"] = "radio0", [".type"] = "wifi-device", channel = "auto"},
				{[".name"] = "openuf_radio0_test", [".type"] = "wifi-iface",
				 device = "radio0", ssid = "test", encryption = "psk2"},
			}
			real_uci._uci = {cursor = function() return {
				foreach = function(_, config, stype, fn)
					if config ~= "wireless" then return end
					for _, s in ipairs(sections) do
						if s[".type"] == stype then fn(s) end
					end
				end,
				get = function() return nil end,
				set = function() end,
				delete = function() end,
				commit = function() end,
			} end}
			real_uci._popen = function(cmd)
				if cmd:find("network.wireless", 1, true) then
					return '{"radio0":{"interfaces":[{"ifname":"wlan0"}]}}'
				end
				return ""
			end
			real_uci._read_file = function() return nil end
			real_uci._run_cmd = function() return true end

			local orig = inform._ucihelper
			inform._ucihelper = real_uci
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			inform._ucihelper = orig
			assert_eq(d.radio_table[1].channel, 6, "live negotiated channel reported, not 'auto'")
			assert_eq(d.radio_table[1].radio, "ng", "band re-derived from the live channel")
			-- The vap inherits the same live correction -- its UCI echo was
			-- the literal string "auto" here, and used to go out as-is.
			assert_eq(d.vap_table[1].channel, 6, "vap channel overridden with the live value")
			assert_eq(d.vap_table[1].radio, "ng", "vap band matches the corrected radio band")
			-- 20 MHz: no secondary channel, and the firmware leaves it out.
			assert_nil(d.vap_table[1].extchannel, "no extchannel at 20 MHz")
			assert_nil(d.radio_table[1].extchannel, "extchannel is a vap field only")
			-- tx_power has the same UCI-echo problem: the option is absent
			-- while Transmit Power is Auto, so both copies stayed nil.
			assert_eq(d.radio_table[1].tx_power, 20, "radio reports the live driver TX power")
			assert_eq(d.vap_table[1].tx_power, 20, "and the vap inherits the same correction")
		end
	},
	{
		name = "inform json: a 40 MHz 2.4GHz vap reports its secondary channel side as extchannel",
		fn = function()
			-- HT40- on channel 11: the secondary 20 MHz is channel 7, below.
			-- The UI centres the channel at channel + 2 * extchannel = 9.
			inject_sysinfo(false, false, false, true)
			inform._sysinfo._run_cmd = function(cmd)
				if cmd:find("dev wlan0 info") then
					return (fixture("iw_dev_info.txt"):gsub(
						"channel 6 %(2437 MHz%), width: 20 MHz, center1: 2437 MHz",
						"channel 11 (2462 MHz), width: 40 MHz, center1: 2452 MHz"))
				end
				if cmd:find("phy phy0 info") then return fixture("iw_phy_info_2g.txt") end
				return ""
			end
			local real_uci = dofile("openuf/ucihelper.lua")
			local sections = {
				{[".name"] = "radio0", [".type"] = "wifi-device", channel = "11"},
				{[".name"] = "openuf_radio0_test", [".type"] = "wifi-iface",
				 device = "radio0", ssid = "test", encryption = "psk2"},
			}
			real_uci._uci = {cursor = function() return {
				foreach = function(_, config, stype, fn)
					if config ~= "wireless" then return end
					for _, s in ipairs(sections) do
						if s[".type"] == stype then fn(s) end
					end
				end,
				get = function() return nil end,
				set = function() end,
				delete = function() end,
				commit = function() end,
			} end}
			real_uci._popen = function(cmd)
				if cmd:find("network.wireless", 1, true) then
					return '{"radio0":{"interfaces":[{"ifname":"wlan0"}]}}'
				end
				return ""
			end
			real_uci._read_file = function() return nil end
			real_uci._run_cmd = function() return true end

			local orig = inform._ucihelper
			inform._ucihelper = real_uci
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			inform._ucihelper = orig
			assert_eq(d.vap_table[1].channel, 11, "live channel")
			assert_eq(d.vap_table[1].extchannel, -1, "secondary below the primary")
			assert_nil(d.radio_table[1].extchannel, "not a radio_table field")
		end
	},
	{
		name = "inform json: a 5GHz ACS radio's band re-derives to na from the live channel",
		fn = function()
			-- The na twin of the "ng" re-derivation test above: without it an
			-- inverted band mapping on the 5GHz side passes the whole suite.
			-- Same real-ucihelper wiring, but the live iw fixture negotiated
			-- channel 36 (5180 MHz).
			inject_sysinfo(false, false, false, true)
			inform._sysinfo._run_cmd = function(cmd)
				if cmd:find("dev wlan0 info") then return fixture("iw_dev_info_5g.txt") end
				if cmd:find("phy phy0 info") then return fixture("iw_phy_info_5g.txt") end
				return ""
			end
			local real_uci = dofile("openuf/ucihelper.lua")
			local sections = {
				{[".name"] = "radio1", [".type"] = "wifi-device", channel = "auto"},
			}
			real_uci._uci = {cursor = function() return {
				foreach = function(_, config, stype, fn)
					if config ~= "wireless" then return end
					for _, s in ipairs(sections) do
						if s[".type"] == stype then fn(s) end
					end
				end,
				get = function() return nil end,
				set = function() end,
				delete = function() end,
				commit = function() end,
			} end}
			real_uci._popen = function(cmd)
				if cmd:find("network.wireless", 1, true) then
					return '{"radio1":{"interfaces":[{"ifname":"wlan0"}]}}'
				end
				return ""
			end
			real_uci._read_file = function() return nil end
			real_uci._run_cmd = function() return true end

			local orig = inform._ucihelper
			inform._ucihelper = real_uci
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			inform._ucihelper = orig
			assert_eq(d.radio_table[1].channel, 36, "live negotiated 5GHz channel reported")
			assert_eq(d.radio_table[1].radio, "na", "band re-derived to na from channel 36")
		end
	},
	{
		name = "inform json: radio_table carries spectrum_table when cached from a prior spectrum-scan cmd",
		fn = function()
			inform._spectrum_cache = {
				radio0 = {
					table = { { channel = 6, center_freq = 2437, width = 20, utilization = 37, interference = -95 } },
					table_time = os.time() - 90,
				},
			}
			local d = build({with_uci = true, with_clients = true})
			-- On radio_table, beside athstats: the controller builds its own
			-- radio_table_stats from radio_table and drops it anywhere else.
			local rts = d.radio_table[1]
			assert_eq(rts.name, "radio0", "radio_table entry for the cached radio")
			assert_true(d.radio_table_stats[1].spectrum_table == nil, "not in radio_table_stats")
			-- spectrum_scanning is device-level, not per-radio. The
			-- controller sets it on queuing the scan and clears it from this.
			assert_eq(d.spectrum_scanning, false, "spectrum_scanning false once results are cached")
			inform._spectrum_pending = true
			local d_pending = build({with_uci = true, with_clients = true})
			inform._spectrum_pending = false
			assert_eq(d_pending.spectrum_scanning, true, "true while a scan is pending")
			assert_true(d.spectrum_scan_timestamp == nil,
				"spectrum_scan_timestamp is the controller's own (ms, quick-scan)")
			-- The controller stores now - spectrum_table_time and the UI
			-- reads that as the scan's epoch: the AP sends the AGE.
			assert_true(rts.spectrum_table_time >= 90 and rts.spectrum_table_time <= 92,
				"spectrum_table_time is the age in seconds, got " .. tostring(rts.spectrum_table_time))
			assert_eq(#rts.spectrum_table, 1, "one spectrum_table entry")
			assert_eq(rts.spectrum_table[1].channel, 6, "spectrum_table entry channel")
			inform._spectrum_cache = {}
		end
	},
	{
		name = "inform json: radio_table omits spectrum_table without a prior spectrum-scan cmd",
		fn = function()
			inform._spectrum_cache = {}
			local d = build({with_uci = true, with_clients = true})
			assert_true(d.radio_table[1].spectrum_table == nil and d.radio_table[1].spectrum_table_time == nil,
				"no spectrum_table until a spectrum-scan cmd has run")
		end
	},
	{
		name = "inform json: radio_table includes capability defaults",
		fn = function()
			local d = build({with_uci = true})
			assert_eq(d.radio_table[1].builtin_ant_gain, 3, "builtin_ant_gain")
			assert_eq(d.radio_table[1].max_txpower, 20, "max_txpower")
		end
	},
	{
		name = "inform json: radio_table carries hardware capability fields from iw phy info",
		fn = function()
			-- Confirmed via decompile (com.ubnt.service.devmgr.PGOcbDWlbnYQdFW,
			-- copyAttrsIfPresent): the controller reads nss/is_11ac/is_11ax/
			-- is_11be/has_dfs/has_fccdfs/has_ht160 directly off each radio_table
			-- entry, independent of radio_caps/radio_caps2 -- without these,
			-- the Radios (channel-planning) tab's MIMO/capability filters
			-- excluded the device entirely, "We Couldn't Find a Match".
			inject_sysinfo(false, false, false, true)
			inject_ucihelper()
			-- Mock channel deliberately 11 while the iw fixture negotiated 6:
			-- with both at 6 (the old shape) the "live overrides UCI" claim
			-- below was indistinguishable from a plain echo of the mock.
			inform._ucihelper.get_radio_table = function()
				return {
					{ name = "radio0", radio = "ng", channel = 11, ht = "HT20", tx_power = "20",
					  disabled = false, builtin_antenna = true, builtin_ant_gain = 3,
					  max_txpower = 20 },
				}
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			local r = d.radio_table[1]
			assert_true(r.is_11ac, "VHT Capabilities present in the 5GHz fixture")
			assert_true(r.is_11ax, "HE PHY Capabilities present")
			assert_false(r.is_11be, "no EHT PHY Capabilities in the fixture")
			assert_true(r.has_dfs, "radar detection present on several channels")
			assert_true(r.has_fccdfs, "has_fccdfs mirrors has_dfs")
			assert_true(r.has_ht160, "'Supported Channel Width: 160 MHz, 80+80 MHz'")
			assert_eq(r.nss, 2, "nss from 'HT TX Max spatial streams: 2'")
			assert_eq(r.channel, 6, "live channel from 'iw dev' overrides UCI's 11")
		end
	},
	{
		name = "inform json: radio_table entries carry the correct radio_caps MIMO bitmask",
		fn = function()
			-- radio_caps is a genuine separate integer field (confirmed via
			-- decompile, `uCthhvfQNZ3.getInt("radio_caps", 0)`), not the
			-- flattened is_11ac/nss/etc. booleans -- openUF previously always
			-- left it at the controller's own default of 0, which is why the
			-- Radios tab's MIMO column stayed blank and its 1x1-4x4 filter
			-- excluded every radio outright ("We Couldn't Find a Match").
			-- The bit layout is NOT "value == nss" (confirmed live: sending
			-- radio_caps=2 for a 2x2 radio still showed blank/excluded) --
			-- it's a bitmask, reverse engineered by calling the controller's
			-- own live MIMO decoder (webpack module 927316's `e7` export)
			-- directly with a sweep of single-bit values: bit 3 (0x8) ->
			-- "1x1", bit 4 (0x10) -> "2x2", bit 5 (0x20) -> "3x3", bit 26
			-- (0x4000000) -> "4x4", checked highest-first when multiple bits
			-- are set. Confirmed live end-to-end 2026-07-14: a genuinely 2x2
			-- radio_caps=0x10 now renders "2x2" in the MIMO column and is
			-- included by the 2x2 filter checkbox.
			local d = build({with_uci = true, with_radio_caps = true})
			local r = d.radio_table[1]
			assert_eq(r.nss, 2, "fixture radio is 2x2 (nss=2)")
			assert_eq(r.radio_caps, 0x10, "radio_caps carries the bit 4 (0x10) MIMO flag for a 2x2 radio")
		end
	},
	{
		name = "inform json: radio_table carries radio_caps2 bits 0x1 (WPA3), 0x2 (WPA3 FT), 0x8 (OWE)",
		fn = function()
			-- This bit is the ONLY thing that makes the controller provision
			-- WPA3/SAE to a device. Traced through the 10.4.57 bytecode:
			-- the config generator (QSAkfnbfInKJ) calls radio.CVir(), which
			-- is (1 & ZPjpXpgFhJSgqk().orElse(0)) == 1; that accessor returns
			-- impl field iBjnA, fed from builder field SuUD, whose only
			-- setter the radio parser calls with getInt("radio_caps2").
			-- radio_caps goes somewhere else entirely (builder kJeOrfqt ->
			-- impl DbisCuTqoItCGd -> accessor FJaWnIAautY, the MIMO column).
			--
			-- Confirmed live end-to-end 2026-08-01 on real hardware: with
			-- this field absent every WPA3 WLAN was silently downgraded to
			-- WPA-PSK; adding it flipped the very next push to
			-- wpa.key.1.mgmt=SAE + wpa3.support/transition + sae.*, and both
			-- APs came up with hostapd key_mgmt "SAE FT-SAE WPA-PSK
			-- WPA-PSK-SHA256 FT-PSK". Losing this bit re-breaks WPA3
			-- entirely, and nothing else on the wire would say so.
			-- Gated on real SAE support, so both arms are pinned: claiming
			-- the bit on a build whose hostapd cannot do SAE would make the
			-- controller push a config the radio then fails to start.
			local prev = inform._sysinfo._sae_supported_cache
			local prev_owe = inform._sysinfo._owe_supported_cache
			inform._sysinfo._sae_supported_cache = true
			inform._sysinfo._owe_supported_cache = false
			local d = build({with_uci = true, with_radio_caps = true})
			assert_eq(#d.radio_table > 0, true, "fixture produced radios")
			for _, r in ipairs(d.radio_table) do
				assert_eq(r.radio_caps2 % 2, 1,
					"SAE-capable: radio_caps2 bit 0x1 set, so the controller provisions WPA3")
				-- Bit 0x2 is FT with WPA3. Without it the controller forces
				-- wpa3.ft.status=disabled on every SAE WLAN, and ft.status too
				-- on WPA3-only ones (lab capture, 2026-09-27).
				assert_eq(math.floor(r.radio_caps2 / 2) % 2, 1,
					"SAE-capable: radio_caps2 bit 0x2 set, so 802.11r survives on WPA3")
				assert_eq(r.radio_caps2, 0x3,
					"no other radio_caps2 bit claimed: each one needs an implementation")
			end

			inform._sysinfo._sae_supported_cache = false
			local d2 = build({with_uci = true, with_radio_caps = true})
			for _, r in ipairs(d2.radio_table) do
				assert_eq(r.radio_caps2, 0,
					"no SAE: the bit is NOT claimed, so no unrunnable config is pushed")
			end

			-- Bit 0x8 is Enhanced Open, probed on its own: without it an OWE
			-- WLAN is not provisioned at all, and a transition one goes out
			-- as plain open (lab capture, 2026-09-27).
			inform._sysinfo._sae_supported_cache = true
			inform._sysinfo._owe_supported_cache = true
			local d3 = build({with_uci = true, with_radio_caps = true})
			for _, r in ipairs(d3.radio_table) do
				assert_eq(r.radio_caps2, 0xB, "SAE + OWE: 0x1 | 0x2 | 0x8")
			end
			inform._sysinfo._sae_supported_cache = false
			local d4 = build({with_uci = true, with_radio_caps = true})
			for _, r in ipairs(d4.radio_table) do
				assert_eq(r.radio_caps2, 0x8, "OWE does not depend on SAE")
			end
			inform._sysinfo._sae_supported_cache = prev
			inform._sysinfo._owe_supported_cache = prev_owe
		end
	},
	{
		name = "inform json: radio_caps2 is reported for a radio with no live interface",
		fn = function()
			-- A fresh install (OpenWrt's default SSIDs are disabled) or a
			-- Forget leaves no interface on any radio, and that is exactly
			-- when the controller builds its first config. Gated on a live
			-- interface, radio_caps2 was missing then, and the first push
			-- came down WPA2-only and without Enhanced Open. Stock mcad sends
			-- it for every board radio whatever the VAPs are doing.
			local prev = inform._sysinfo._sae_supported_cache
			local prev_owe = inform._sysinfo._owe_supported_cache
			inform._sysinfo._sae_supported_cache = true
			inform._sysinfo._owe_supported_cache = true
			inject_sysinfo(false, false, false, true)
			inject_ucihelper()
			inform._ucihelper.get_ifname_for_radio = function() return nil end
			local d = cjson.decode(inform.build_json({
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}, nil, ufhw))
			assert_eq(#d.radio_table > 0, true, "fixture produced radios")
			for _, r in ipairs(d.radio_table) do
				assert_eq(r.radio_caps2, 0xB, "SAE + OWE bits without a live interface")
				assert_eq(r.wpa3_supported, true, "wpa3_supported without a live interface")
			end
			inform._sysinfo._sae_supported_cache = prev
			inform._sysinfo._owe_supported_cache = prev_owe
		end
	},
	{
		name = "inform json: a sibling openUF AP's BSS is tagged is_unifi + serialno",
		fn = function()
			-- The controller (10.6.101, com.ubnt.service.aS.rhAW) never checks
			-- a scanned BSSID against the site's vap_tables: an entry without
			-- is_unifi whose SSID is one of the site's is a rogue, full stop.
			-- is_unifi + serialno resolves to the adopted device instead.
			local d = build({with_uci = true, with_scan = "peer"})
			local st = d.scan_radio_table[1].scan_table
			assert_eq(st[1].is_unifi, true, "the sibling is a UniFi AP")
			assert_eq(st[1].serialno, "00:00:5e:00:53:20", "resolved by its identity MAC, not its BSSID")
			assert_eq(st[2].is_unifi, nil, "no IE of ours: left for the controller's rogue check")
			assert_eq(st[2].serialno, nil, "...with no serialno")
		end
	},
	{
		name = "inform json: scan_radio_table reports neighboring networks per radio",
		fn = function()
			-- Confirmed real field names via the decompiled controller's
			-- ingestion DTOs (com.ubnt.service.aO.bLwwMKkr, literally named
			-- "PeerScan", and its consumer com.ubnt.service.aO.hhFgUVZPT) --
			-- a top-level scan_radio_table, one entry per radio, each
			-- carrying that radio's own scan_table list. Feeds Insights ->
			-- AirView -> Environment (stat/rogueap), distinct from the
			-- RF/spectrum-scan cmd's channel-utilization-only spectrum_table.
			-- Confirmed live 2026-07-14: the wire field is `age` (elapsed
			-- seconds), NOT `last_seen` -- the controller computes the
			-- absolute last_seen itself as (report_time - age), and drops
			-- any entry with age >= 30 as stale before it ever reaches the
			-- rogue-AP list, so sending an absolute timestamp under either
			-- name is silently ignored.
			local d = build({with_uci = true, with_scan = true})
			assert_eq(#d.scan_radio_table, 1, "one scan_radio_table entry (one configured radio)")
			local srt = d.scan_radio_table[1]
			assert_eq(srt.radio, "ng", "radio band from radio_table entry")
			assert_eq(srt.name, "radio0", "radio device name from radio_table entry")
			assert_eq(#srt.scan_table, 2, "two neighbor networks from the fixture")
			assert_eq(srt.scan_table[1].bssid, "aa:bb:cc:dd:ee:01", "first neighbor bssid")
			assert_eq(srt.scan_table[1].mac, "aa:bb:cc:dd:ee:01", "first neighbor mac mirrors bssid")
			assert_eq(srt.scan_table[1].band, "ng", "first neighbor band mirrors the parent radio's band")
			assert_eq(srt.scan_table[1].essid, "NeighborNet", "first neighbor essid")
			assert_eq(srt.scan_table[1].channel, 6, "first neighbor channel")
			assert_eq(srt.scan_table[1].signal, -55, "first neighbor signal")
			assert_eq(srt.scan_table[1].rssi, -55, "first neighbor rssi mirrors signal")
			assert_eq(srt.scan_table[1].security, "wpa2", "first neighbor security")
			assert_eq(srt.scan_table[1].age, 0, "first neighbor age (elapsed seconds, not a timestamp)")
			assert_eq(srt.scan_table[1].bw, 40, "first neighbor bw (Environment tab's Ch. Width column reads this directly)")
			assert_eq(srt.scan_table[2].bw, 20, "second neighbor bw defaults to 20 when iw reports no width")
			assert_eq(srt.scan_table[2].essid, "OpenGuestWifi", "second neighbor essid")
			assert_eq(srt.scan_table[2].security, "open", "second neighbor security")
		end
	},
	{
		name = "inform json: 802.11k beacon reports enrich scan_radio_table",
		fn = function()
			-- The whole point of rrmscan.lua: the passive `iw scan dump` cache
			-- only ever holds neighbours on the channel the radio is already
			-- serving, so BSSes a CLIENT saw off-channel have to reach the
			-- payload through here or they reach it not at all.
			local prev = inform._rrm_neighbours
			inform._rrm_neighbours = {
				-- a BSS the passive scan already found -- must NOT be
				-- duplicated, and must keep the scan's richer record
				{bssid = "aa:bb:cc:dd:ee:01", channel = 6, band = "ng",
				 signal = -70, seen_at = os.time()},
				-- one only the client could see
				{bssid = "00:00:5e:00:53:11", channel = 1, band = "ng",
				 signal = -73, seen_at = os.time()},
				-- and one on the other band, which belongs to no radio here
				{bssid = "00:00:5e:00:53:17", channel = 48, band = "na",
				 signal = -80, seen_at = os.time()},
			}
			local ok, d = pcall(build, {with_uci = true, with_scan = true})
			inform._rrm_neighbours = prev
			assert_true(ok, "build_json survives the merge")

			local srt = d.scan_radio_table[1]
			assert_eq(srt.radio, "ng", "the 2.4 GHz radio")
			local seen = {}
			for _, e in ipairs(srt.scan_table) do
				assert_nil(seen[e.bssid], "no BSSID appears twice: " .. tostring(e.bssid))
				seen[e.bssid] = e
			end
			assert_eq(#srt.scan_table, 3, "two scanned + one client-only neighbour")
			assert_eq(seen["aa:bb:cc:dd:ee:01"].essid, "NeighborNet",
				"the scanned record wins over the beacon report")
			assert_eq(seen["aa:bb:cc:dd:ee:01"].signal, -55, "and keeps its own signal")
			local added = seen["00:00:5e:00:53:11"]
			assert_not_nil(added, "the client-only neighbour reached the payload")
			assert_eq(added.channel, 1, "on the channel the client reported")
			assert_eq(added.signal, -73, "with the RCPI-derived signal")
			-- Without `band` the Environment tab filters the row out upstream
			-- of every visible filter, with no error and no visible cause.
			assert_eq(added.band, "ng", "band set or the row silently vanishes")
			assert_nil(seen["00:00:5e:00:53:17"],
				"a 5 GHz sighting is not filed under the 2.4 GHz radio")
		end
	},
	{
		-- A client reports the AP it sits on and its sibling APs like any
		-- other BSS. Listed, the AP showed up as its own neighbour, and a
		-- sibling carrying the site's SSID -- untagged, since the tag is in a
		-- vendor element past where a report's frame body is cut -- is what
		-- the controller flags as an impersonating rogue.
		name = "inform json: beacon reports of this AP and its siblings are skipped",
		fn = function()
			local prev_n, prev_sib = inform._rrm_neighbours, inform._rrmscan.sibling_bssids
			inform._rrm_neighbours = {
				{bssid = "00:00:5e:00:53:01", channel = 1, band = "ng", signal = -11,
				 seen_at = os.time(), essid = "SiteNet", security = "wpa2"},
				{bssid = "00:00:5e:00:53:02", channel = 11, band = "ng", signal = -60,
				 seen_at = os.time(), essid = "SiteNet", security = "wpa2"},
				{bssid = "00:00:5e:00:53:03", channel = 11, band = "ng", signal = -70,
				 seen_at = os.time(), essid = "SiteNet", security = "wpa2"},
				{bssid = "00:00:5e:00:53:04", channel = 6, band = "ng", signal = -80,
				 seen_at = os.time(), essid = "Elsewhere", security = "wpa2", bw = 40},
			}
			inform._rrmscan.sibling_bssids = function()
				return {["00:00:5e:00:53:02"] = true}
			end
			local ok, d = pcall(build, {with_uci = true, vap_patch = function(vaps)
				vaps[1].bssid, vaps[1].essid = "00:00:5E:00:53:01", "SiteNet"
			end})
			inform._rrm_neighbours, inform._rrmscan.sibling_bssids = prev_n, prev_sib
			assert_true(ok, "build_json survives: " .. tostring(d))
			local seen = {}
			for _, e in ipairs(d.scan_radio_table[1].scan_table) do seen[e.bssid] = e end
			assert_nil(seen["00:00:5e:00:53:01"], "this AP's own BSSID is skipped")
			assert_nil(seen["00:00:5e:00:53:02"], "a usteer sibling is skipped")
			assert_not_nil(seen["00:00:5e:00:53:03"], "an unknown BSS is still listed")
			assert_nil(seen["00:00:5e:00:53:03"].essid, "but not with the site's SSID")
			assert_eq(seen["00:00:5e:00:53:04"].essid, "Elsewhere", "a foreign SSID is carried")
			assert_eq(seen["00:00:5e:00:53:04"].bw, 40, "with its width")
		end
	},
	{
		name = "inform json: stale beacon reports never reach the payload",
		fn = function()
			-- The controller drops any entry with age >= 30 before it reaches
			-- the rogue-AP list, so carrying one is payload nobody reads.
			local prev = inform._rrm_neighbours
			inform._rrm_neighbours = {
				{bssid = "00:00:5e:00:53:11", channel = 1, band = "ng",
				 signal = -73, seen_at = os.time() - 120},
			}
			local ok, d = pcall(build, {with_uci = true, with_scan = true})
			inform._rrm_neighbours = prev
			assert_true(ok, "build_json survives")
			assert_eq(#d.scan_radio_table[1].scan_table, 2,
				"only the two scanned neighbours; the stale sighting is dropped")
		end
	},
	{
		name = "inform json: scan_radio_table entries have empty scan_table with no neighbors detected",
		fn = function()
			local d = build({with_uci = true})
			assert_eq(#d.scan_radio_table, 1, "one scan_radio_table entry")
			assert_eq(#d.scan_radio_table[1].scan_table, 0, "no neighbors without fixtures")
		end
	},
	{
		name = "inform json: fw_caps sets the switch, schedule, RADIUS-DAS and MAC-based-VLAN bits (0x80101110)",
		fn = function()
			-- Confirmed via decompiled controller 10.4.57: Device.hasQCASwitch()
			-- is hasFirmwareCapability(16) (gates the Ports view's projection
			-- of port_table), and Device.hasOWRTSwitch() is
			-- hasFirmwareCapability(256) (without it, the REST API's per-port
			-- VLAN validator rejects any port assignment with
			-- api.err.VlanTaggingUnsupportedByDevice -- see PROTOCOL-VALIDATION.md
			-- section 18). supportMultiBlockWlanSchedule() is
			-- hasFirmwareCapability(4096): a day's schedule blocks as
			-- schedule_<day>.<i> (wlansched.lua); schedule_invert (0x400000)
			-- stays unclaimed. 0x100000 is RADIUS Dynamic Authorization, which
			-- the config writer tests inline (VAZShipWTNxlo:567) and which brings
			-- aaa.<n>.radius.das.* to an accounting WLAN; hostapd is the CoA
			-- listener it needs (radius_das_port/radius_das_client).
			local d, _, raw = build()
			assert_eq(d.fw_caps, MAC_VLAN_FW_CAPS,
				"fw_caps bits 0x10 | 0x100 | 0x1000 | 0x100000 | 0x80000000 set")
			-- The SIGN is the point, and so is the absence of a fraction:
			-- fw_caps is a Java int on the controller side, so 0x80101110 has
			-- to go out as the negative it is, and as an integer literal.
			-- No trailing comma in the needle: cjson emits object keys in hash
			-- order, so fw_caps is sometimes the last one and followed by `}`.
			assert_true(raw:find('"fw_caps":-2146430704', 1, true) ~= nil,
				"and it is serialized as a negative integer, not 2148537104")
			assert_eq(d.fw2_caps, 0,
				"and no fw2_caps bit where Hotspot 2.0 is not supported")
		end
	},
	{
		name = "inform json: a Hotspot-2.0-capable hostapd adds fw_caps 0x800000 and fw2_caps 0x80000",
		fn = function()
			-- supportHotspot2() is hasFirmwareCapability(0x800000) and
			-- supportsRadSec() is hasFirmware2Capability(0x80000); the REST
			-- validator that admits a Passpoint profile onto a WLAN requires
			-- BOTH (supportsHotspot2Passpoint(), 10.6.106), so the two are
			-- claimed together, off the one probe.
			local orig = inform._sysinfo.hs20_supported
			inform._sysinfo.hs20_supported = function() return true end
			local ok, err = pcall(function()
				local d = build()
				assert_eq(d.fw_caps, MAC_VLAN_FW_CAPS + 0x800000,
					"the Hotspot 2.0 bit joins fw_caps")
				assert_eq(d.fw2_caps, 0x80000, "and RadSec is claimed for the gate")
			end)
			inform._sysinfo.hs20_supported = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: wifi_caps2 claims exactly advertise-name (0x40), assisted roaming (0x20), ACS DFS (0x10) and multicast suppression (0x400000)",
		fn = function()
			-- Confirmed via decompiling the controller: Device.
			-- supportAdvertisingDeviceNameInBeacon() is hasWifiCapability2(64)
			-- -- a SEPARATE bitmask from fw_caps/wifi_caps -- and gates whether
			-- wireless.<n>.advertise_ap_name is ever pushed to system_cfg at
			-- all for "Show Access Point Name in Beacon". supportsAssistedRoaming()
			-- is hasWifiCapability2(32) and gates wireless.<n>.btm_disassoc
			-- (Roaming Assistant). supportsAcsDfs() is hasWifiCapability2(16)
			-- and gates radio.<n>.acsdfs AND radio.<n>.blklst, the site's
			-- auto-channel DFS switch and channel blacklist.
			-- supportsMulticastSuppressor() is hasWifiCapability2(0x400000) and
			-- gates wireless.<n>.multicast.suppressor plus, on Aggressive,
			-- wireless.<n>.bcfilt.bypass_types. No other bit is claimed (see
			-- PROTOCOL-VALIDATION.md for the ones this device does not implement).
			local d = build()
			assert_eq(d.wifi_caps2, 0x400070,
				"wifi_caps2 is exactly 0x400000|0x40|0x20|0x10")
		end
	},
	{
		name = "inform json: fw3_caps 0x8 (DNS Assistance) is claimed only on opt-in with dnsmasq installed",
		fn = function()
			-- supportsDnsAssistance() is hasFirmware3Capability(8) (10.6.106).
			-- A default install must look exactly as it did: no fw3_caps field.
			local da = inform._dnsassist
			local orig = da._exists
			local function json(cfg)
				inject_sysinfo()
				local st = {authkey = state.DEFAULT_KEY, inform_url = "http://10.0.0.1:8080/inform",
					mac = "aa:bb:cc:dd:ee:ff"}
				return cjson.decode(inform.build_json(st, cfg, ufhw))
			end
			local ok, err = pcall(function()
				da._reset()
				da._exists = function() return true end
				assert_nil(json(nil).fw3_caps, "no cfg: not claimed")
				assert_nil(json({config = {}}).fw3_caps, "default off: not claimed")
				assert_eq(json({config = {dns_assistance = true}}).fw3_caps, 0x8, "opted in: claimed")
				da._reset()
				da._exists = function() return false end
				assert_nil(json({config = {dns_assistance = true}}).fw3_caps, "no dnsmasq: not claimed")
			end)
			da._exists = orig
			da._reset()
			if not ok then error(err, 0) end
		end
	},
	{
		-- supportsRoamTopologyStats() is hasWifiCapability2(8192) (10.6.106).
		-- With it the controller takes roams only from this AP's roam reports,
		-- so it is claimed exactly while those are sent: when the controller
		-- asked for connection notifs and conf.lua has not vetoed them.
		name = "inform json: wifi_caps2 adds 0x2000 only while roam reports are sent",
		fn = function()
			assert_eq(build().wifi_caps2, 0x400070, "not asked: no claim")
			assert_eq(build({st = {notif_assoc_stat = true}}).wifi_caps2, 0x402070, "asked: claimed")
			inject_sysinfo()
			local st = {authkey = state.DEFAULT_KEY, inform_url = "http://10.0.0.1:8080/inform",
				mac = "aa:bb:cc:dd:ee:ff", notif_assoc_stat = true}
			local d = cjson.decode(inform.build_json(st, {config = {assoc_tracker = false}}, ufhw))
			assert_eq(d.wifi_caps2, 0x400070, "assoc_tracker = false: no claim")
		end
	},
	{
		name = "inform json: wifi_caps claims band steering (0x4), per-VAP pairs (0x8), spectrum scan (0x10), ATF (0x20), PPSK (0x100000), Lock to AP (0x1000000)",
		fn = function()
			-- Device.supportBandsteering() is hasWifiCapability(4): without it
			-- the device-level bandsteering.* block is never emitted.
			-- supportVapBasedBandsteering() (8) keeps it on when some WLAN has
			-- no 2.4/5 GHz pair. The other wifi_caps bits gate features openUF
			-- does not implement (PROTOCOL-VALIDATION.md, Capability bitmasks).
			local o = inform._airtime.supported
			local o_ppsk = inform._sysinfo._ppsk_supported_cache
			inform._sysinfo._ppsk_supported_cache = false
			inform._airtime.supported = function() return false end
			local d = build()
			inform._airtime.supported = function() return true end
			local d2 = build()
			inform._sysinfo._ppsk_supported_cache = true
			local d3 = build()
			inform._airtime.supported = function() return false end
			local d4 = build()
			inform._airtime.supported = o
			inform._sysinfo._ppsk_supported_cache = o_ppsk
			-- supportSpectrumScan() is hasWifiCapability(16): without it the
			-- controller refuses spectrum-scan and stat/spectrum-scan skips the AP.
			-- supportLockAp() is hasWifiCapability(0x1000000): without it on every
			-- AP of the site the controller refuses "Lock to AP".
			assert_eq(d.wifi_caps, 0x100001C, "wifi_caps is exactly 0x1000000|0x4|0x8|0x10")
			-- supportATFConfig() is hasWifiCapability(32): the atf.* block.
			assert_eq(d2.wifi_caps, 0x100003C, "plus 0x20 where airtime_flags can be switched")
			-- supportWpaPpsk() is hasWifiCapability(0x100000): without it a
			-- WLAN with Private Pre-Shared Keys is skipped entirely.
			assert_eq(d3.wifi_caps, 0x110003C, "plus 0x100000 where hostapd can do per-key VLANs")
			assert_eq(d4.wifi_caps, 0x110001C, "PPSK does not depend on airtime")
		end
	},
	{
		name = "inform json: port_table has one entry per configured port, 1-based port_idx",
		fn = function()
			-- No cfg passed (build() always calls build_json with cfg=nil), so
			-- port_table falls back to the default {uplink=eth0, lan=eth1} --
			-- matching proc_net_dev.txt's interfaces.
			local d = build()
			assert_not_nil(d.port_table, "port_table present")
			assert_eq(#d.port_table, 2, "two ports (uplink + lan) from the fallback default")
			assert_eq(d.port_table[1].port_idx, 1, "first port_idx is 1-based")
			assert_eq(d.port_table[2].port_idx, 2, "second port_idx")
		end
	},
	{
		name = "inform json: port_table reports the link speed the kernel negotiated",
		fn = function()
			-- speed/full_duplex used to be hardcoded 1000/full, so the Ports
			-- view claimed "GbE" on every device and every board regardless of
			-- what the link actually came up at -- a reported metric that was
			-- never measured.
			local orig = inform._read_file
			inform._read_file = function(path)
				if path == "/sys/class/net/eth0/speed"  then return "100\n"  end
				if path == "/sys/class/net/eth0/duplex" then return "half\n" end
				if path == "/sys/class/net/eth1/speed"  then return "1000\n" end
				if path == "/sys/class/net/eth1/duplex" then return "full\n" end
				return nil
			end
			local ok, err = pcall(function()
				local d = build()
				assert_eq(d.port_table[1].speed, 100, "uplink reports its real 100Mbit link")
				assert_false(d.port_table[1].full_duplex, "and its real half duplex")
				assert_eq(d.port_table[2].speed, 1000, "the gigabit port reports 1000")
				assert_true(d.port_table[2].full_duplex, "and full duplex")
			end)
			inform._read_file = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: port_table reports one entry per socket, at the socket's own speed",
		fn = function()
			-- The board has four sockets behind a switch and two CPU netdevs.
			-- Reporting a netdev as "the port" reported the internal
			-- SoC<->switch link -- always 1000/full -- so a WDR3500 whose
			-- uplink socket had negotiated 100baseT told the controller GbE,
			-- contradicting the gateway's own view of the same cable.
			local d = build_switch({
				cfg = switch_cfg(WDR_MAP),
				swconfig = fixture("swconfig_show_ar9344.txt"),
			})
			assert_eq(#d.port_table, 4, "one entry per socket, not one per netdev")
			local p = by_idx(d.port_table)
			assert_eq(p[4].speed, 100, "the uplink socket's real 100baseT link")
			assert_true(p[4].full_duplex, "and its duplex")
			assert_eq(p[3].speed, 100, "a downstream socket reports its own speed")
			assert_false(p[1].up, "an empty socket has no link")
			assert_eq(p[1].speed, 0, "and no speed, rather than the 1000 fallback")
		end
	},
	{
		name = "inform json: is_uplink follows the cable, not the modelmap",
		fn = function()
			-- Same code, same network, two boards with the cable in different
			-- sockets. Nothing in either modelmap names an uplink: getting it
			-- wrong would either hide the real uplink's traffic or report the
			-- whole LAN segment as hosts plugged into the AP.
			local d = build_switch({
				cfg = switch_cfg(WDR_MAP),
				swconfig = fixture("swconfig_show_ar9344.txt"),
			})
			local p = by_idx(d.port_table)
			assert_true(p[4].is_uplink, "physical 4 carries the gateway here")
			assert_false(p[3].is_uplink, "and no other socket claims to")

			local d2 = build_switch({
				cfg = switch_cfg(ARCHER_MAP),
				swconfig = fixture("swconfig_show_ar8327.txt"),
			})
			local p2 = by_idx(d2.port_table)
			assert_eq(#d2.port_table, 5, "four LAN sockets plus the WAN socket")
			assert_true(p2[1].is_uplink, "lan1 (physical 2) carries the gateway on this board")
			assert_false(p2[4].is_uplink, "not the socket the other board used")
		end
	},
	{
		name = "inform json: a DSA board reports each socket from its own netdev",
		fn = function()
			-- No swconfig, no ARL, and none needed: on DSA every socket is a
			-- netdev, so sysfs is already per-socket rather than describing
			-- the internal CPU link the way it does on ath79.
			local d = build_dsa()
			assert_eq(#d.port_table, 4, "one entry per socket")
			local p = by_idx(d.port_table)
			assert_true(p[1].up, "the cabled socket is up")
			assert_eq(p[1].speed, 1000, "at the speed it negotiated")
			assert_true(p[1].full_duplex, "and its duplex")
			assert_false(p[2].up, "an empty socket has no link")
			assert_eq(p[2].speed, 0, "and no speed, rather than the 1000 fallback")
		end
	},
	{
		name = "inform json: is_uplink follows the cable on DSA too",
		fn = function()
			-- The same discipline the swconfig path established, on the only
			-- source a DSA board has for it. A modelmap constant would be
			-- wrong the moment the cable moves, and the socket wrongly
			-- treated as downstream reports the whole LAN as plugged into it.
			local d = build_dsa()
			local p = by_idx(d.port_table)
			assert_true(p[1].is_uplink, "wan carries the gateway as cabled today")
			assert_true(p[1].mac_table == nil, "so it reports no hosts of its own")
			assert_false(p[2].is_uplink, "and no other socket claims to")

			-- Cable moved to lan3. Nothing in the modelmap changed.
			local moved = build_dsa({
				live = "lan3",
				fdb  = "00:00:5e:00:53:12 dev lan3 master br-lan \n"
					.. "aa:bb:cc:dd:ee:01 dev lan3 master br-lan \n",
			})
			local q = by_idx(moved.port_table)
			assert_true(q[3].is_uplink, "the flag followed the cable to lan3")
			assert_false(q[1].is_uplink, "and left wan")
			assert_true(q[3].mac_table == nil, "lan3 now suppresses its hosts")
			assert_eq(#q[1].mac_table, 0, "and wan reports its own again")
		end
	},
	{
		name = "inform json: an undetectable DSA uplink falls back, never to nobody",
		fn = function()
			-- Detection that names a socket this board does not report (a
			-- guest bridge port, a stale FDB) must not silently leave every
			-- entry unflagged: the uplink would then publish a mac_table of
			-- the entire far side, which is strictly worse than the static
			-- flag the modelmap can still carry.
			local cfg = {
				net = {
					lan_cpueth = "wan", lan_vlanid = 1,
					ports = {
						{idx = 1, ifname = "wan", uplink = true},
						{idx = 2, ifname = "lan2"},
					},
				},
			}
			local d = build_dsa({cfg = cfg,
				fdb = "00:00:5e:00:53:12 dev tap0 master br-lan \n"})
			local p = by_idx(d.port_table)
			assert_true(p[1].is_uplink, "fell back to the modelmap's own flag")
			assert_false(p[2].is_uplink, "and only that one")

			-- Gateway not learned at all: same fallback.
			local d2 = build_dsa({cfg = cfg, fdb = ""})
			assert_true(by_idx(d2.port_table)[1].is_uplink, "empty FDB falls back too")
		end
	},
	{
		name = "inform json: DSA wired hosts are reported on the socket they are on",
		fn = function()
			-- The per-port bridge FDB is already per-socket here, so no ARL
			-- equivalent is needed for the host list -- only for deciding
			-- which socket to suppress. The captured dump has nothing on lan3
			-- (that board had one cable in it), so a host is added explicitly
			-- rather than fabricated into the capture.
			local d = build_dsa({fdb = fixture("bridge_fdb_br_dsa.txt")
				.. "aa:bb:cc:dd:ee:01 dev lan3 master br-lan \n"})
			local p = by_idx(d.port_table)
			assert_eq(#p[3].mac_table, 1, "the host plugged into lan3")
			assert_eq(p[3].mac_table[1].mac, "aa:bb:cc:dd:ee:01", "its mac")
			assert_eq(#p[2].mac_table, 0, "and nothing on the empty socket")
		end
	},
	{
		name = "inform json: a socket moved to a VLAN bridge still reports its hosts",
		fn = function()
			-- The socket the controller assigned to a port VLAN is not a port
			-- of the management bridge any more -- switchvlan.dsa_apply moved
			-- it into br-openuf<vid>. Asking the uplink bridge about it (which
			-- is what the port loop used to do for EVERY socket) finds nothing,
			-- the port publishes an empty mac_table, and the controller credits
			-- the client to the gateway instead of to this AP's port 2.
			local d = build_dsa({
				master   = {lan2 = "br-openuf10"},
				fdb_by_br = {["br-openuf10"] =
					"00:00:5e:00:53:07 dev lan2 master br-openuf10 \n"},
				fdb = fixture("bridge_fdb_br_dsa.txt")
					.. "00:00:5e:00:53:08 dev lan3 master br-lan \n",
			})
			local p = by_idx(d.port_table)
			assert_eq(#p[2].mac_table, 1, "the host behind the moved socket")
			assert_eq(p[2].mac_table[1].mac, "00:00:5e:00:53:07", "its mac")
			-- The sockets still in the management bridge are unchanged, and
			-- the uplink question is still answered from that bridge's dump.
			assert_eq(#p[3].mac_table, 1, "a socket still in br-lan reports as before")
			assert_eq(p[3].mac_table[1].mac, "00:00:5e:00:53:08", "its mac")
			assert_true(p[1].is_uplink, "and the uplink is still detected")
			-- One dump per BRIDGE, not one per socket: three sockets live in
			-- br-lan and share its dump, the fourth costs one dump of its own.
			assert_eq(dsa_forks.fdb_br, 2, "one FDB dump per distinct bridge")
			assert_eq(dsa_forks.fdb_br_names["br-lan"], 1, "br-lan dumped once")
			assert_eq(dsa_forks.fdb_br_names["br-openuf10"], 1, "the VLAN bridge once")
			assert_eq(dsa_forks.fdb_dev, 0, "and still no per-socket fork")
		end
	},
	{
		name = "inform json: a host behind a VLAN-assigned socket is labelled with that VLAN",
		fn = function()
			-- The field that decides which NETWORK the controller files the
			-- client under. It walks the site's layer-2 networks and keeps a
			-- reported host only where the network's VLAN equals the row's
			-- `vlan`, defaulting to 1 -- so without this every host landed in
			-- the untagged network no matter which socket reported it, and the
			-- IoT device on an assigned socket was listed under the management
			-- LAN while its port, its IP and the controller's own Native VLAN
			-- column all said otherwise.
			local d = build_dsa({
				master   = {lan2 = "br-openuf10"},
				fdb_by_br = {["br-openuf10"] =
					"00:00:5e:00:53:07 dev lan2 master br-openuf10 \n"},
				fdb = fixture("bridge_fdb_br_dsa.txt")
					.. "00:00:5e:00:53:08 dev lan3 master br-lan \n",
			})
			local p = by_idx(d.port_table)
			assert_eq(p[2].mac_table[1].vlan, 10,
				"the VLAN read off the bridge openUF moved the socket into")
			-- A socket still in the management bridge carries no vlan at all:
			-- the controller drops a vlan of 1 on arrival, so sending it says
			-- nothing and costs bytes every heartbeat.
			assert_true(p[3].mac_table[1].vlan == nil,
				"a socket on the management VLAN is left unlabelled")
		end
	},
	{
		name = "inform json: a DSA payload dumps the bridge FDB once, not once per socket",
		fn = function()
			-- build_json already dumps the whole bridge FDB to find the uplink
			-- socket, and that dump carries every socket's hosts. Each socket
			-- forked `bridge fdb show dev <socket>` for a subset of it anyway.
			-- Asserting the host lists alone cannot catch a regression here:
			-- both sources are the same kernel table and give the same answer,
			-- so only the fork count says which one was asked.
			build_dsa({fdb = fixture("bridge_fdb_br_dsa.txt")
				.. "aa:bb:cc:dd:ee:01 dev lan3 master br-lan \n"})
			assert_eq(dsa_forks.fdb_br, 1, "one dump of the kernel FDB per payload")
			assert_eq(dsa_forks.fdb_dev, 0, "and no per-socket fork at all")
			-- The payload's very first question is the uptime, and scan_table
			-- asks it again per radio as its CLOCK_BOOTTIME reference. The pass
			-- has to be open before that first call, not partway down the
			-- function -- measuring a real heartbeat on hardware is what caught
			-- it still being read twice.
			assert_eq(dsa_forks.uptime, 1, "and /proc/uptime is read once for the payload")
		end
	},
	{
		name = "inform json: wired hosts are reported on the socket they are actually on",
		fn = function()
			-- The bridge FDB puts every wired host behind the one CPU netdev;
			-- only the switch's ARL table says which socket each is on. Until
			-- this, hosts plugged into an AP were reported by nobody and the
			-- controller attributed them to the gateway's port instead.
			local d = build_switch({
				cfg = switch_cfg(WDR_MAP),
				swconfig = fixture("swconfig_show_ar9344.txt"),
			})
			local p = by_idx(d.port_table)
			assert_eq(#p[3].mac_table, 1, "the host on socket 3")
			assert_eq(p[3].mac_table[1].mac, "aa:bb:cc:dd:ee:0c", "its mac")
			assert_eq(p[3].mac_table[1].ip, "10.0.0.50", "its ip, joined from arp")
			assert_eq(#p[2].mac_table, 0, "a socket with nothing on it reports no hosts")
			-- The uplink socket has learned the entire LAN, gateway included.
			assert_true(p[4].mac_table == nil,
				"the uplink reports no hosts -- everything there is on the far side")
		end
	},
	{
		name = "inform json: hosts on a socket outside the management VLAN are not reported",
		fn = function()
			-- The Archer C5's WAN socket is live and has learned a host, but
			-- sits on VLAN 2 with its CPU port down: that host is not on the
			-- LAN it would be listed in.
			local d = build_switch({
				cfg = switch_cfg(ARCHER_MAP),
				swconfig = fixture("swconfig_show_ar8327.txt"),
			})
			local p = by_idx(d.port_table)
			assert_true(p[5].up, "the WAN socket has link and is reported")
			assert_true(p[5].mac_table == nil, "but its host is not a client of this LAN")
			assert_eq(p[5].is_uplink, false, "and it is not the uplink")
		end
	},
	{
		name = "inform json: a socket's own MACs and wireless stations are never wired hosts",
		fn = function()
			-- A wireless client bridged into br-lan is learned by the switch
			-- on the CPU port, but a station that roamed or a device's own MAC
			-- appearing on a socket must not turn into a wired client of it.
			local capture = table.concat({
				"Global attributes:",
				"\tarl_table: address resolution table",
				"Port 0: MAC aa:bb:cc:00:00:01",
				"Port 3: MAC aa:bb:cc:dd:ee:ff",   -- a connected station
				"Port 3: MAC aa:bb:cc:00:11:22",   -- this device's own mac
				"Port 3: MAC aa:bb:cc:dd:ee:0c",   -- an actual wired host
				"Port 4: MAC aa:bb:cc:00:00:01",   -- the gateway
				"",
				"Port 3:",
				"\tpvid: 1",
				"\tlink: port:3 link:up speed:1000baseT full-duplex auto",
				"Port 4:",
				"\tpvid: 1",
				"\tlink: port:4 link:up speed:1000baseT full-duplex auto",
				"",
			}, "\n")
			local d = build_switch({
				cfg = switch_cfg(WDR_MAP),
				swconfig = capture,
				with_clients = true,
				with_uci = true,
				gateway = "10.0.0.1",
				arp = "IP address       HW type     Flags       HW address            Mask     Device\n"
					.. "10.0.0.1         0x1         0x2         aa:bb:cc:00:00:01     *        br-lan\n",
			})
			local p = by_idx(d.port_table)
			assert_eq(#p[3].mac_table, 1, "only the real wired host survives")
			assert_eq(p[3].mac_table[1].mac, "aa:bb:cc:dd:ee:0c", "the wired host")
		end
	},
	{
		name = "inform json: port counters come from the switch, falling back to the CPU netdev",
		fn = function()
			-- Per-port MIB counters where the driver exposes them (AR9344).
			local d = build_switch({
				cfg = switch_cfg(WDR_MAP),
				swconfig = fixture("swconfig_show_ar9344.txt"),
			})
			local p = by_idx(d.port_table)
			assert_eq(p[3].rx_bytes, 45338209, "socket 3's own RxGoodByte")
			assert_eq(p[3].tx_bytes, 1183354521, "socket 3's own TxByte")

			-- An AR8327 with MIB polling off has none. The uplink falls back
			-- to the CPU netdev, whose totals all crossed that one socket; a
			-- downstream socket has no honest stand-in and reports 0.
			local d2 = build_switch({
				cfg = switch_cfg(ARCHER_MAP),
				swconfig = fixture("swconfig_show_ar8327.txt"),
			})
			local p2 = by_idx(d2.port_table)
			assert_eq(p2[1].rx_bytes, 1024, "the uplink borrows eth1's counters")
			assert_eq(p2[1].tx_packets, 8, "including packets")
			assert_eq(p2[3].rx_bytes, 0, "a downstream socket reports 0, not the CPU total")
			assert_eq(p2[3].tx_bytes, 0, "in both directions")
		end
	},
	{
		name = "inform json: a socket with its own PHY is reported alongside the switch's",
		fn = function()
			-- Not every socket is behind the switch. The TL-WDR3500's four LAN
			-- sockets are, but its WAN socket has its own MAC and PHY and
			-- shows up only as a netdev (`eth1`) -- so the board's five
			-- sockets need a mixed modelmap, and reporting four of them made
			-- the Ports view disagree with the panel.
			local cfg = switch_cfg(WDR_MAP)
			cfg.net.ports[#cfg.net.ports + 1] = {idx = 5, ifname = "eth0"}
			local orig = inform._read_file
			inform._read_file = function(path)
				-- Its own PHY, so sysfs is the socket's real link here -- not
				-- the CPU's, which is what sysfs answers on a switch port.
				if path == "/sys/class/net/eth0/carrier" then return "1\n" end
				if path == "/sys/class/net/eth0/speed"   then return "100\n" end
				if path == "/sys/class/net/eth0/duplex"  then return "full\n" end
				return nil
			end
			local ok, err = pcall(function()
				local d = build_switch({
					cfg = cfg,
					swconfig = fixture("swconfig_show_ar9344.txt"),
				})
				assert_eq(#d.port_table, 5, "four switch sockets plus the PHY-direct one")
				local p = by_idx(d.port_table)
				assert_eq(p[5].speed, 100, "its own negotiated speed, from sysfs")
				assert_true(p[5].up, "and its own link state")
				assert_eq(p[5].rx_bytes, 9876543, "counters from its netdev")
				assert_false(p[5].is_uplink, "the uplink is still the socket the cable is in")
				assert_true(p[4].is_uplink, "which the switch found")
			end)
			inform._read_file = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: without a readable switch the netdev port shape is unchanged",
		fn = function()
			-- No swconfig (a DSA board, a missing binary, a container): the
			-- modelmap's ifname entries and everything read from sysfs behave
			-- exactly as before, rather than a socket list built on guesses.
			local d = build_switch({
				cfg = {
					net = {lan_cpueth = "eth1", ports = {
						{idx = 1, ifname = "eth0", uplink = true},
						{idx = 2, ifname = "eth1", swport = "lan1"},
					}},
					vlan = {cpu_lan = 0, ports = {lan1 = 1}},
				},
				swconfig = "",
			})
			assert_eq(#d.port_table, 2, "the modelmap's netdev ports")
			local p = by_idx(d.port_table)
			assert_true(p[1].is_uplink, "the statically flagged uplink is honoured")
			assert_eq(p[2].rx_bytes, 1024, "counters from eth1 in /proc/net/dev")
			assert_not_nil(p[2].mac_table, "downstream ports still carry a mac_table")
		end
	},
	{
		name = "inform json: a port with no carrier is reported down, at speed 0",
		fn = function()
			-- Existence in /proc/net/dev is not link state: an unused socket is
			-- present and idle. Seen on a real TL-WDR3500 whose unused WAN
			-- socket (eth1, carrier 0, kernel speed -1) went out as
			-- "up, 1000 Mbps".
			local orig = inform._read_file
			inform._read_file = function(path)
				if path == "/sys/class/net/eth0/carrier" then return "1\n" end
				if path == "/sys/class/net/eth0/speed"   then return "100\n" end
				if path == "/sys/class/net/eth1/carrier" then return "0\n" end
				if path == "/sys/class/net/eth1/speed"   then return "-1\n" end
				return nil
			end
			local ok, err = pcall(function()
				local d = build()
				assert_true(d.port_table[1].up, "eth0 has carrier -> up")
				assert_eq(d.port_table[1].speed, 100, "and its real negotiated speed")
				assert_false(d.port_table[2].up, "eth1 has no carrier -> down")
				assert_eq(d.port_table[2].speed, 0, "a down port has no speed, not the fallback")
				assert_false(d.port_table[2].full_duplex, "nor a duplex")
			end)
			inform._read_file = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: link state falls back to operstate, then to existence",
		fn = function()
			local orig = inform._read_file
			-- No carrier file, but operstate present.
			inform._read_file = function(path)
				if path:find("/operstate") then
					return path:find("eth1") and "down\n" or "up\n"
				end
				return nil
			end
			local ok, err = pcall(function()
				local d = build()
				assert_true(d.port_table[1].up, "operstate up")
				assert_false(d.port_table[2].up, "operstate down")
			end)
			-- Neither file readable: fall back to the netdev existing at all,
			-- which is the pre-existing behaviour.
			inform._read_file = function() return nil end
			local ok2, err2 = pcall(function()
				local d = build()
				assert_true(d.port_table[1].up, "unknown link state -> existence")
			end)
			inform._read_file = orig
			if not ok then error(err, 0) end
			if not ok2 then error(err2, 0) end
		end
	},
	{
		name = "inform json: port_table falls back when the kernel reports no speed",
		fn = function()
			-- A down interface, or a virtual device with no PHY, makes the
			-- kernel return an error or -1 for speed; neither may be sent as a
			-- link rate.
			local orig = inform._read_file
			inform._read_file = function(path)
				if path:find("/speed") then return "-1\n" end
				return nil
			end
			local ok, err = pcall(function()
				local d = build()
				assert_eq(d.port_table[1].speed, 1000, "-1 is 'unknown', not a speed")
				assert_true(d.port_table[1].full_duplex, "duplex defaults to full when unknown")
			end)
			inform._read_file = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform json: port_table marks exactly the uplink port is_uplink",
		fn = function()
			local d = build()
			assert_true(d.port_table[1].is_uplink, "port 1 (wan/eth0) is the uplink")
			assert_false(d.port_table[2].is_uplink, "port 2 (lan/eth1) is not the uplink")
		end
	},
	{
		name = "inform json: port_table's uplink port carries no mac_table",
		fn = function()
			local d = build({with_wired = true})
			local uplink = d.port_table[1]
			assert_true(uplink.mac_table == nil or #uplink.mac_table == 0,
				"uplink port never reports wired clients -- the controller skips client creation on it")
		end
	},
	{
		name = "inform json: port_table's downstream port reports wired hosts from the bridge fdb",
		fn = function()
			local d = build({with_wired = true})
			local lan = d.port_table[2]
			assert_not_nil(lan.mac_table, "lan port has a mac_table")
			assert_eq(#lan.mac_table, 2, "two wired hosts from the fixture")
			assert_eq(lan.mac_table[1].mac, "aa:bb:cc:dd:ee:01", "first wired host mac")
			assert_eq(lan.mac_table[1].ip, "192.168.1.50", "first wired host ip from arp")
			assert_eq(lan.mac_table[1].hostname, "laptop", "first wired host hostname from dhcp leases")
			assert_eq(lan.mac_table[2].mac, "aa:bb:cc:dd:ee:02", "second wired host mac")
			assert_true(lan.mac_table[2].hostname == nil, "second wired host has no dhcp lease -- hostname stays nil")
		end
	},
	{
		name = "inform json: port_table's downstream port is empty without wired-client fixtures",
		fn = function()
			local d = build()
			assert_eq(#d.port_table[2].mac_table, 0, "no wired hosts without fixtures")
		end
	},
	{
		name = "inform json: a wireless station is never double-reported as a wired client",
		fn = function()
			-- One of the bridge-fdb-learned MACs coincides with a currently
			-- associated wireless station -- this must be excluded from
			-- port_table's mac_table even though it's also bridged into
			-- br-lan (and thus visible in the bridge FDB), or the same client
			-- would appear twice: once correctly as wireless, once wrongly
			-- as wired.
			inject_sysinfo(false, true)
			inject_ucihelper()
			inform._sysinfo._run_cmd = function(cmd)
				if cmd:find("station dump") then
					return "Station aa:bb:cc:dd:ee:01 (on wlan0)\n" ..
						"\tsignal:  \t-60 dBm\n\ttx bitrate:\t144.4 MBit/s\n"
				end
				if cmd:find("bridge fdb show") then
					return fixture("bridge_fdb_dump.txt")
				end
				return ""
			end
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform", mac = "aa:bb:cc:dd:ee:ff",
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			assert_eq(d.vap_table[1].num_sta, 1, "the station is reported wirelessly")
			local wired_macs = {}
			for _, host in ipairs(d.port_table[2].mac_table) do wired_macs[host.mac] = true end
			assert_true(not wired_macs["aa:bb:cc:dd:ee:01"],
				"the same MAC is excluded from the wired mac_table -- reported wireless-only")
			assert_true(wired_macs["aa:bb:cc:dd:ee:02"],
				"an unrelated bridge-learned host is still reported as wired")
		end
	},
	{
		name = "inform json: the device's own MAC is never reported as a wired client of itself",
		fn = function()
			-- proc_net_dev.txt's eth1 has a real MAC in /sys/class/net/eth1/address
			-- via inject_sysinfo's _read_file stub returning "" for that path
			-- (no MAC) -- so self-exclusion here is driven by st.mac matching
			-- one of bridge_fdb_dump.txt's fixture MACs directly.
			inject_sysinfo(false, true)
			local st = {
				authkey = state.DEFAULT_KEY, adopted = false, cfgversion = "",
				inform_url = "http://10.0.0.1:8080/inform",
				mac = "aa:bb:cc:dd:ee:01",  -- coincides with a bridge_fdb_dump.txt MAC
				ip = "192.168.1.100", hostname = "testap",
			}
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			local wired_macs = {}
			for _, host in ipairs(d.port_table[2].mac_table) do wired_macs[host.mac] = true end
			assert_true(not wired_macs["aa:bb:cc:dd:ee:01"], "device's own MAC excluded from its own mac_table")
			assert_true(wired_macs["aa:bb:cc:dd:ee:02"], "the other bridge-learned host is still reported")
		end
	},
	{
		-- A connection event names its BSS by the hostapd netdev; the
		-- controller resolves it against vap_table `name`. build_json is the
		-- one place that knows both, so it records the mapping -- and the
		-- device identity every notif inform repeats.
		name = "build_json: records the BSS -> vap name map and the notif identity",
		fn = function()
			inform._vap_by_ifname, inform._notif_identity = {}, nil
			local p = build({with_uci = true, with_clients = true, adopted = true})
			assert_eq(inform._vap_by_ifname["wlan0"], "openuf_test", "wlan0 is the vap named openuf_test")
			local id = inform._notif_identity
			assert_true(type(id) == "table", "identity captured")
			assert_eq(id.mac, p.mac, "same mac as the state inform")
			assert_eq(id.model, p.model, "model")
			assert_eq(id.version, p.version, "firmware version")
			assert_eq(id.cfgversion, p.cfgversion, "cfgversion")
			assert_eq(id.serial, p.serial, "serial")
		end
	},
	{
		name = "inform: _host_fdb_want asks for the VLAN side's live hosts only",
		fn = function()
			local si = inform._sysinfo
			local keys = {"bridge_vlan_filtering", "bridge_of", "nft_tap", "bridge_fdb_ports"}
			local saved = {}
			for _, k in ipairs(keys) do saved[k] = si[k] end
			local aware = {["br-lan"] = false, ["br-openuf10"] = true, ["br-openuf20"] = false}
			local master = {["phy0-ap1"] = "br-openuf10", ["phy0-ap0"] = "br-lan",
				["phy1-ap1"] = "br-openuf20"}
			local tap_reads = 0
			si.bridge_vlan_filtering = function(b) return aware[b] end
			si.bridge_of = function(i) return master[i] end
			si.nft_tap = function()
				tap_reads = tap_reads + 1
				return {macs = {lan2 = {"00:00:5e:00:53:21"}, lan3 = {"00:00:5e:00:53:22"}}}
			end
			si.bridge_fdb_ports = function() return {["00:00:5e:00:53:13"] = "wan"} end
			local ok, err = pcall(function()
				local want = inform._host_fdb_want("br-lan", {
					["00:00:5e:00:53:11"] = "phy0-ap1",  -- station, VLAN-aware bridge
					["00:00:5e:00:53:12"] = "phy0-ap0",  -- station on the uplink bridge
					["00:00:5e:00:53:14"] = "phy1-ap1",  -- WLAN-only VLAN: VLAN-unaware
					["00:00:5e:00:53:13"] = "phy0-ap1",  -- also learned by the uplink bridge
				}, {
					{ifname = "lan2", bridge = "br-openuf10", up = true},
					{ifname = "lan3", bridge = "br-openuf10", up = false},
				}, {})
				local got = {}
				for mac in pairs(want) do got[#got + 1] = mac end
				table.sort(got)
				assert_eq(table.concat(got, ","), "00:00:5e:00:53:11,00:00:5e:00:53:21",
					"live station and tapped host with carrier, nothing else")
				local reads = tap_reads
				inform._host_fdb_want("br-lan", {}, {}, {})
				assert_eq(tap_reads, reads, "no moved socket, no nft read")
				aware["br-lan"] = true
				assert_eq(next(inform._host_fdb_want("br-lan", {["00:00:5e:00:53:11"] = "phy0-ap1"},
					{}, {})), nil, "VLAN-aware uplink bridge: nothing")
			end)
			for _, k in ipairs(keys) do si[k] = saved[k] end
			if not ok then error(err, 0) end
		end
	},
}
