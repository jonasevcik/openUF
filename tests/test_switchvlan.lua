-- Tests for openuf/switchvlan.lua (per-port VLAN assignment, swconfig boards).
-- Run from project root: lua tests/run_tests.lua
--
-- In-memory mock UCI cursor, same shape as test_ucihelper.lua's plus the
-- cursor:get() switchvlan.lua needs for its no-op check.

local switchvlan = dofile("openuf/switchvlan.lua")

local function new_mock_uci()
	local db, order = {}, {}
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
			order[config] = order[config] or {}
			order[config][#order[config] + 1] = section
		end
		if b == nil then db[config][section][".type"] = a
		else db[config][section][a] = b end
	end

	function cursor:get(config, section, key)
		local s = db[config] and db[config][section]
		local v = s and s[key]
		-- Real libuci returns (nil, "Entry not found") for a miss. Mirroring
		-- that matters: a caller writing tonumber(cursor:get(...)) without
		-- parens passes the message string as tonumber's base and throws on
		-- the very first run. A single-value mock made that unreachable in
		-- tests and it only surfaced on real hardware.
		if v == nil then return nil, "Entry not found" end
		return v
	end

	function cursor:foreach(config, stype, fn)
		for _, name in ipairs(order[config] or {}) do
			local s = db[config][name]
			if s and s[".type"] == stype then fn(s) end
		end
	end

	function cursor:delete(config, section, option)
		-- libuci's delete takes an optional option name and then removes only
		-- that option. Ignoring it here would delete the whole section and
		-- make an option teardown look like a section teardown.
		if option ~= nil then
			if db[config] and db[config][section] then db[config][section][option] = nil end
			return
		end
		if db[config] then db[config][section] = nil end
		for i, name in ipairs(order[config] or {}) do
			if name == section then table.remove(order[config], i) break end
		end
	end

	-- Recorded, not applied -- the counter lets tests catch a dropped commit.
	local commits = {}
	function cursor:commit(config)
		commits[config] = (commits[config] or 0) + 1
	end

	return {mock = {cursor = function() return cursor end}, db = db, cursor = cursor,
		commits = commits}
end

local AR8337 = "switch0: mdio.0:1f(Atheros AR8337), ports: 7 (cpu @ 0), vlans: 4096\n"

-- Run fn with `swconfig help` answering `help`.
local function with_switch(help, fn)
	local orig = switchvlan._popen
	switchvlan._popen = function() return help end
	local ok, err = pcall(fn)
	switchvlan._popen = orig
	if not ok then error(err, 0) end
end

-- A board with a real swconfig switch and a stock VLAN 1 section.
local function swconfig_board()
	local u = new_mock_uci()
	u.cursor:set("network", "sw0", "switch")
	u.cursor:set("network", "sw0", "name", "switch0")
	u.cursor:set("network", "stock_vlan1", "switch_vlan")
	u.cursor:set("network", "stock_vlan1", "vlan", "1")
	u.cursor:set("network", "stock_vlan1", "ports", "0t 1 2 3 4")
	return u
end

local CFG = {
	net  = {lan_vlanid = 1, ports = {
		{idx = 1, ifname = "eth0", uplink = true},
		{idx = 2, ifname = "eth1", swport = "lan1"},
	}},
	vlan = {cpu_lan = 0, cpu_wan = 6, ports = {lan1 = 1, lan2 = 2, lan3 = 3, lan4 = 4, wan = 5}},
}

-- Port 2 native VLAN 20, VLAN 1 excluded -- the live-captured C3 shape.
local function override()
	return {
		enabled = true,
		vlans   = {[1] = {mode = "untagged", enabled = true},
		           [20] = {mode = "tagged", enabled = true}},
		ports   = {[2] = {pvid = 20, vlans = {[1] = "exclude", [20] = "untagged"}}},
	}
end

-- A DSA board: no `config switch`, no `config bridge-vlan`, a br-lan device
-- section holding the four sockets, and the bridge a tagged SSID already
-- built for VLAN 10. Modelled on the Xiaomi AX3000T.
local function dsa_board()
	local u = new_mock_uci()
	u.cursor:set("network", "brlan", "device")
	u.cursor:set("network", "brlan", "type", "bridge")
	u.cursor:set("network", "brlan", "name", "br-lan")
	u.cursor:set("network", "brlan", "ports", {"lan2", "lan3", "lan4", "wan"})
	u.cursor:set("network", "openuf_brdev10", "device")
	u.cursor:set("network", "openuf_brdev10", "type", "bridge")
	u.cursor:set("network", "openuf_brdev10", "name", "br-openuf10")
	u.cursor:set("network", "openuf_brdev10", "ports", {"wan.10"})
	return u
end

local DSA_CFG = {
	net = {lan_name = "lan", lan_cpueth = "wan", lan_vlanid = 1, ports = {
		{idx = 1, ifname = "wan"},
		{idx = 2, ifname = "lan2"},
		{idx = 3, ifname = "lan3"},
		{idx = 4, ifname = "lan4"},
	}},
}

-- Port 3 (lan3) assigned native VLAN 10.
local function dsa_push(port_idx, vid)
	return {
		enabled = true,
		vlans   = {[vid] = {mode = "tagged", enabled = true}},
		ports   = {[port_idx] = {pvid = vid,
			vlans = {[1] = "exclude", [vid] = "untagged"}}},
	}
end

local function ports_of(u, section)
	local v = u.db.network[section].ports
	if type(v) == "string" then return {v} end
	return v or {}
end

local function joined(u, section)
	return table.concat(ports_of(u, section), ",")
end

-- Every command run, in order, with an nft script expanded into its
-- statements (see fake_nft).
local function with_capture(fn)
	local cmds = {}
	local orig = switchvlan._exec
	local exec, r = fake_nft()
	switchvlan._exec = function(c)
		local seen = #r.cmds
		local rc = exec(c)
		if c:find("^nft %-f ") then
			for i = seen + 1, #r.cmds do cmds[#cmds + 1] = r.cmds[i] end
		else
			cmds[#cmds + 1] = c
		end
		return rc
	end
	local ok, err = pcall(fn, cmds)
	switchvlan._exec = orig
	switchvlan._uci = nil
	if not ok then error(err, 0) end
end

-- Point the host-entry ledger at a scratch file for the length of fn.
local function with_ledger(fn)
	local path = os.tmpname()
	os.remove(path)
	local orig = switchvlan.HOST_FDB_LEDGER
	switchvlan.HOST_FDB_LEDGER, switchvlan._host_fdb = path, nil
	local ok, err = pcall(fn, path)
	switchvlan.HOST_FDB_LEDGER, switchvlan._host_fdb = orig, nil
	os.remove(path)
	if not ok then error(err, 0) end
end

local function silently(fn)
	local real = io.stderr
	io.stderr = {write = function() end}
	local ok, err = pcall(fn)
	io.stderr = real
	if not ok then error(err, 0) end
end

return {
	{
		name = "switchvlan: physical_port walks port_idx -> swport -> physical",
		fn = function()
			assert_eq(switchvlan.physical_port(CFG, 2), 1, "port_idx 2 is lan1, physical 1")
			assert_nil(switchvlan.physical_port(CFG, 1), "uplink port is never mappable")
			assert_nil(switchvlan.physical_port(CFG, 9), "unknown port_idx")
			assert_nil(switchvlan.physical_port({}, 2), "no dev.conf.vlan at all")
		end
	},
	{
		name = "switchvlan: build_ports renders swconfig membership syntax",
		fn = function()
			-- untagged -> bare number, tagged -> Nt, exclude -> omitted.
			-- The CPU port is always tagged in.
			assert_eq(switchvlan.build_ports(CFG, 20, {[2] = "untagged"}), "0t 1",
				"untagged member")
			assert_eq(switchvlan.build_ports(CFG, 20, {[2] = "tagged"}), "0t 1t",
				"tagged member")
			assert_nil(switchvlan.build_ports(CFG, 1, {[2] = "exclude"}),
				"a VLAN with only exclusions is not written at all")
		end
	},
	{
		name = "switchvlan: apply writes an openuf-prefixed section and reloads",
		fn = function()
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				assert_true(switchvlan.apply(override(), CFG, st), "apply reports a change")
				local sec = u.db.network.openuf_swvlan20
				assert_not_nil(sec, "openuf_swvlan20 section created")
				-- netifd on these builds has no `vid` option (confirmed with
				-- `strings /sbin/netifd`), so this value is both the table
				-- slot and the VLAN ID -- see vlan_table_size.
				assert_eq(sec.vlan, "20", "VLAN id written")
				assert_eq(sec.ports, "0t 1", "port 2 (physical 1) untagged, CPU tagged")
				assert_eq(sec.device, "switch0", "bound to the switch device")
				assert_eq(#cmds, 1, "one reload")
				assert_contains(cmds[1], "/etc/init.d/network reload", "reload, not restart")
			end)
		end
	},
	{
		name = "switchvlan: apply is idempotent -- no second commit or reload",
		fn = function()
			-- Every steady-state setparam re-carries this block. Reloading the
			-- network on each one would bounce the uplink every inform.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(override(), CFG, st)
				assert_eq(#cmds, 1, "first apply reloads")
				assert_eq(u.commits.network, 1, "first apply commits network")
				assert_false(switchvlan.apply(override(), CFG, st), "second apply is a no-op")
				assert_eq(#cmds, 1, "no second reload")
				assert_eq(u.commits.network, 1, "no second commit either")
			end)
		end
	},
	{
		name = "switchvlan: apply strips the moved port from the stock VLAN; restore puts it back",
		fn = function()
			-- The C3 override moves physical port 1 to native VLAN 20 and
			-- excludes it from VLAN 1. swconfig allows ONE untagged VLAN per
			-- port, so the port must leave stock VLAN 1's list -- before the
			-- fix it stayed untagged in both sections (invalid config, the
			-- port move could not work) and restore()'s stock-rewrite branch
			-- was dead code, with this very test pinning the broken state.
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(override(), CFG, st)
				assert_eq(st.swvlan_backup["1"], "0t 1 2 3 4",
					"stock VLAN 1 snapshotted BEFORE the strip")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4",
					"moved port removed from the stock VLAN's list")
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 1",
					"port untagged in its new VLAN")

				assert_true(switchvlan.restore(st), "restore reports a change")
				assert_nil(u.db.network.openuf_swvlan20, "openUF's section removed")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 1 2 3 4",
					"stock ports restored from the ledger (branch finally live)")
				assert_nil(st.swvlan_backup, "ledger cleared")
			end)
		end
	},
	{
		-- The controller's "Disabled" port: switch.port.<n>.status=disabled with
		-- both Port VLAN gates off (captured on 10.6.106).
		name = "switchvlan: a disabled port leaves every VLAN, and comes back",
		fn = function()
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				local off = {enabled = false, disabled = true, vlans = {},
					ports = {[2] = {disabled = true, vlans = {}}}}
				assert_true(switchvlan.apply(off, CFG, st), "changed")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4", "out of the stock VLAN")
				assert_false(switchvlan.apply(off, CFG, st), "a repeated push changes nothing")
				assert_eq(#cmds, 1, "one reload")
				-- Re-enabled while a tagged SSID keeps apply() in play.
				local on = {enabled = false, vlans = {}, ports = {}}
				assert_true(switchvlan.apply(on, CFG, st, {20}, 5), "changed back")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4 1", "what was taken is put back")
				assert_nil(next(st.swvlan_stripped), "nothing left taken")
			end)
		end
	},
	{
		-- An older openUF left only swvlan_backup behind: its strips are what
		-- the backup has and the section lacks.
		name = "switchvlan: a ledger from before swvlan_stripped still gets its ports back",
		fn = function()
			local cfg = {net = {lan_vlanid = 1, ports = {{idx = 1, uplink = true},
				{idx = 2, swport = "lan1"}, {idx = 3, swport = "lan2"}}}, vlan = CFG.vlan}
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				u.cursor:set("network", "stock_vlan1", "ports", "0t 2 3 4")   -- lan1 moved
				local st = {swvlan_backup = {["1"] = "0t 1 2 3 4"}}
				switchvlan.apply({enabled = false, disabled = true, vlans = {},
					ports = {[3] = {disabled = true, vlans = {}}}}, cfg, st)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 3 4 1", "lan1 back, lan2 off")
				-- and a later hand edit is not undone by the old backup
				u.cursor:set("network", "stock_vlan1", "ports", "0t 3 1")
				switchvlan.apply({enabled = false, vlans = {}, ports = {}}, cfg, st, {20}, 5)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 3 1 2", "4 stays out")
			end)
		end
	},
	{
		-- With the uplink unknown no socket is openUF's to move, so nothing
		-- may be half undone either.
		name = "switchvlan/dsa: an unknown uplink changes nothing, VLAN filtering included",
		fn = function()
			with_ledger(function()
				with_capture(function(cmds)
					local u = dsa_board()
					switchvlan._uci = u.mock
					local st = {}
					silently(function() switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, nil, nil, "wan") end)
					local n = #cmds
					silently(function()
						assert_false(switchvlan.apply({enabled = false, disabled = true, vlans = {},
							ports = {[4] = {disabled = true, vlans = {}}}}, DSA_CFG, st, nil, nil, nil))
					end)
					assert_eq(u.db.network.openuf_brdev10.vlan_filtering, "1", "still VLAN-aware")
					assert_eq(joined(u, "openuf_brdev10"), "wan.10,lan3", "still assigned")
					assert_eq(#cmds, n, "nothing run")
				end)
			end)
		end
	},
	{
		-- The captured push for "Native VLAN = 20" also carries VLAN 1 tagged
		-- on the port. A second switch_vlan section for VLAN 1 would win over
		-- the stock one and take the uplink out of it.
		name = "switchvlan: a moved port is edited into the stock VLAN, and its new VLAN reaches the uplink",
		fn = function()
			with_switch(AR8337, function()
			local cfg = {net = {lan_vlanid = 1, ports = {{idx = 1, swport = "lan1"}, {idx = 2, swport = "lan2"}}},
				vlan = CFG.vlan}
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				u.cursor:set("network", "stock_vlan1", "ports", "0 2 3 4")   -- uplink in socket 2
				local st = {}
				local sw = {enabled = true, vlans = {}, ports = {[2] = {vlans = {[1] = "tagged", [20] = "untagged"}}}}
				assert_true(switchvlan.apply(sw, cfg, st, {}, 3), "applied")
				-- idx 2 = lan2 = physical 2; the uplink is physical 3
				assert_eq(u.db.network.stock_vlan1.ports, "0 2t 3 4", "tagged in VLAN 1")
				assert_nil(u.db.network.openuf_swvlan1, "no second section for VLAN 1")
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 2 3t", "new VLAN reaches the uplink")
				assert_false(switchvlan.apply(sw, cfg, st, {}, 3), "a repeat changes nothing")
				-- moved home again
				assert_true(switchvlan.apply({enabled = true, vlans = {}, ports = {}}, cfg, st, {}, 3))
				assert_eq(u.db.network.stock_vlan1.ports, "0 3 4 2", "untagged again")
				assert_nil(u.db.network.openuf_swvlan20)
				assert_nil(next(st.swvlan_added), "nothing of openUF's left in it")
				assert_nil(next(st.swvlan_stripped))
			end)
			end)
		end
	},
	{
		name = "switchvlan: a switch with one tag flag per port gets the Native VLAN only",
		fn = function()
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local orig = switchvlan._popen
				switchvlan._popen = function()
					return "switch0: mdio.0:1f(Atheros AR8229), ports: 5 (cpu @ 0), vlans: 128\n"
				end
				local ok, err = pcall(silently, function()
					switchvlan.apply({enabled = true, vlans = {}, ports = {
						[2] = {vlans = {[1] = "tagged", [20] = "untagged", [30] = "tagged"}}}}, CFG, {})
				end)
				switchvlan._popen = orig
				assert_true(ok, tostring(err))
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4", "gone, not tagged")
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 1")
				assert_nil(u.db.network.openuf_swvlan30, "nothing tagged to program")
			end)
		end
	},
	{
		name = "switchvlan: a port keeps its untagged home unless it gets another",
		fn = function()
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				switchvlan.apply({enabled = true, vlans = {},
					ports = {[2] = {vlans = {[1] = "tagged"}}}}, CFG, {})
				assert_eq(u.db.network.stock_vlan1.ports, "0t 1 2 3 4", "still untagged in VLAN 1")
			end)
		end
	},
	{
		name = "switchvlan: a VLAN the board already defines is extended, not defined twice",
		fn = function()
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				u.cursor:set("network", "stock_vlan2", "switch_vlan")
				u.cursor:set("network", "stock_vlan2", "vlan", "2")
				u.cursor:set("network", "stock_vlan2", "ports", "3 4")
				local st = {}
				switchvlan.apply({enabled = false, vlans = {}, ports = {}}, CFG, st, {2}, 5)
				assert_eq(u.db.network.stock_vlan2.ports, "3 4 0t 5t", "CPU and uplink added")
				assert_nil(u.db.network.openuf_swvlan2)
				switchvlan.apply({enabled = false, vlans = {}, ports = {}}, CFG, st, {20}, 5)
				assert_eq(u.db.network.stock_vlan2.ports, "3 4", "taken out again with the SSID")
			end)
		end
	},
	{
		-- The C5's stock VLAN 2 is the WAN socket and the WAN's CPU port.
		name = "switchvlan: the board's WAN VLAN is neither joined nor taken a port for",
		fn = function()
			with_switch(AR8337, function() with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				u.cursor:set("network", "stock_vlan2", "switch_vlan")
				u.cursor:set("network", "stock_vlan2", "vlan", "2")
				u.cursor:set("network", "stock_vlan2", "ports", "5 6")
				silently(function()
					switchvlan.apply({enabled = true, vlans = {},
						ports = {[2] = {vlans = {[2] = "untagged"}}}}, CFG, {}, {2}, 4)
				end)
				assert_eq(u.db.network.stock_vlan2.ports, "5 6", "untouched")
				assert_nil(u.db.network.openuf_swvlan2)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 1 2 3 4", "the port stays where it is")
			end) end)
		end
	},
	{
		-- cpu_wan absent from the modelmap: the WAN socket alone marks it
		name = "switchvlan: a VLAN holding the WAN socket is the WAN's",
		fn = function()
			local cfg = {net = CFG.net, vlan = {cpu_lan = 0, ports = CFG.vlan.ports}}
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				u.cursor:set("network", "stock_vlan2", "switch_vlan")
				u.cursor:set("network", "stock_vlan2", "vlan", "2")
				u.cursor:set("network", "stock_vlan2", "ports", "0t 5")
				silently(function()
					switchvlan.apply({enabled = false, vlans = {}, ports = {}}, cfg, {}, {2}, 4)
				end)
				assert_eq(u.db.network.stock_vlan2.ports, "0t 5")
			end)
		end
	},
	{
		name = "switchvlan: a Native VLAN past the switch's table leaves the port where it is",
		fn = function()
			with_switch("switch0: mdio.0:1f(Atheros AR8229), ports: 5 (cpu @ 0), vlans: 16\n", function()
				with_capture(function()
					local u = swconfig_board()
					switchvlan._uci = u.mock
					silently(function()
						switchvlan.apply({enabled = true, vlans = {},
							ports = {[2] = {vlans = {[20] = "untagged"}}}}, CFG, {})
					end)
					assert_eq(u.db.network.stock_vlan1.ports, "0t 1 2 3 4")
					assert_nil(u.db.network.openuf_swvlan20)
				end)
			end)
		end
	},
	{
		name = "switchvlan: an unreadable switch gets no tagged ports",
		fn = function()
			with_switch("", function() with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				silently(function()
					switchvlan.apply({enabled = true, vlans = {},
						ports = {[2] = {vlans = {[30] = "tagged"}}}}, CFG, {})
				end)
				assert_nil(u.db.network.openuf_swvlan30)
			end) end)
		end
	},
	{
		name = "switchvlan: with the uplink socket unknown nothing in the switch changes",
		fn = function()
			local cfg = {net = {lan_vlanid = 1, ports = {{idx = 2, swport = "lan1"}}}, vlan = CFG.vlan}
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(override(), cfg, st, {}, 4)
				local n = #cmds
				silently(function() assert_false(switchvlan.apply(override(), cfg, st, {})) end)
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 1 4t", "kept")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4", "kept")
				assert_eq(#cmds, n)
			end)
		end
	},
	{
		name = "switchvlan: a hand edit to a stock VLAN survives later pushes",
		fn = function()
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply({enabled = false, disabled = true, vlans = {},
					ports = {[2] = {disabled = true, vlans = {}}}}, CFG, st)
				u.cursor:set("network", "stock_vlan1", "ports", "0t 2 3")
				switchvlan.apply({enabled = false, vlans = {}, ports = {}}, CFG, st, {20}, 5)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 1",
					"port 4 stays out, port 1 comes back")
			end)
		end
	},
	{
		-- announce and the uplink lookup both go through this interface's bridge
		name = "switchvlan/dsa: the AP's own interface is never disabled",
		fn = function()
			local cfg = {net = {lan_name = "lan", lan_cpueth = "lan2", lan_vlanid = 1,
				ports = DSA_CFG.net.ports}}
			with_ledger(function()
				with_capture(function(cmds)
					local u = dsa_board()
					switchvlan._uci = u.mock
					silently(function()
						assert_false(switchvlan.apply({enabled = false, disabled = true, vlans = {},
							ports = {[2] = {disabled = true, vlans = {}}}}, cfg, {}, nil, nil, "wan"))
					end)
					assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan", "left alone")
					assert_eq(#cmds, 0, "nothing run")
				end)
			end)
		end
	},
	{
		name = "switchvlan: a disabled port is left out of openUF's own VLAN sections",
		fn = function()
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local sw = override()
				sw.disabled, sw.ports[2].disabled = true, true
				switchvlan.apply(sw, CFG, {})
				assert_nil(u.db.network.openuf_swvlan20, "no member left for VLAN 20")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4", "nor in VLAN 1")
			end)
		end
	},
	{
		-- A momentarily empty ARL table must neither cut the uplink nor turn a
		-- disabled socket back on.
		name = "switchvlan: an unknown uplink holds the stock VLANs as they are",
		fn = function()
			local cfg = {net = {lan_vlanid = 1, ports = {{idx = 2, swport = "lan1"}}},
				vlan = CFG.vlan}
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st, off = {}, {enabled = false, disabled = true, vlans = {},
					ports = {[2] = {disabled = true, vlans = {}}}}
				silently(function() switchvlan.apply(off, cfg, st) end)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 1 2 3 4", "refused")
				switchvlan.apply(off, cfg, st, nil, 4)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4", "applied once known")
				silently(function() assert_false(switchvlan.apply(off, cfg, st), "held") end)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4", "still off")
				assert_eq(#cmds, 1, "one reload")
				switchvlan.apply(off, cfg, st, nil, 1)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 2 3 4 1",
					"the uplink moved into it: never disabled")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a disabled socket leaves br-lan, goes down, and comes back",
		fn = function()
			with_ledger(function()
				with_capture(function(cmds)
					local u = dsa_board()
					switchvlan._uci = u.mock
					local st = {}
					local off = {enabled = false, disabled = true, vlans = {},
						ports = {[3] = {disabled = true, vlans = {}}}}
					-- lan4 was taken out of br-lan by hand: not openUF's to move
					u.cursor:set("network", "brlan", "ports", {"lan2", "lan3", "wan"})
					silently(function() assert_true(switchvlan.apply(off, DSA_CFG, st, nil, nil, "wan"), "changed") end)
					assert_eq(joined(u, "brlan"), "lan2,wan", "out of br-lan")
					assert_eq(joined(u, "openuf_brdev10"), "wan.10", "in no VLAN bridge")
					assert_contains(table.concat(cmds, "\n"), "ip link set dev lan3 down", "link down")
					assert_nil(table.concat(cmds, "\n"):find("dev wan down", 1, true), "never the uplink")
					assert_nil(table.concat(cmds, "\n"):find("dev lan2 down", 1, true), "nor an enabled socket")
					local n = #cmds
					assert_false(switchvlan.apply(off, DSA_CFG, st, nil, nil, "wan"), "steady")
					assert_eq(#cmds, n, "nothing run again")
					-- Re-enabled while Port VLAN stays off.
					switchvlan.apply({enabled = false, disabled = true, vlans = {},
						ports = {[2] = {disabled = true, vlans = {}}}}, DSA_CFG, st, nil, nil, "wan")
					assert_eq(joined(u, "brlan"), "wan,lan3", "lan3 home, lan4 still the user's")
					local all = table.concat(cmds, "\n")
					assert_contains(all, "ip link set dev lan3 up", "and up again")
					switchvlan.apply({enabled = false, disabled = true, vlans = {},
						ports = {[4] = {disabled = true, vlans = {}},
							[2] = {disabled = true, vlans = {}}}}, DSA_CFG, st, nil, nil, "wan")
					assert_nil(table.concat(cmds, "\n"):find("lan4", 1, true),
						"a socket openUF did not take out is never downed")
					switchvlan.restore(st, DSA_CFG)
					assert_eq(joined(u, "brlan"), "lan2,lan3,wan", "restored")
					assert_contains(table.concat(cmds, "\n"), "ip link set dev lan2 up", "and up")
				end)
			end)
		end
	},
	{
		name = "switchvlan/dsa: a disabled socket is taken out of its VLAN bridge, the uplink never",
		fn = function()
			with_ledger(function()
				with_capture(function()
					local u = dsa_board()
					switchvlan._uci = u.mock
					local st = {}
					local sw = dsa_push(3, 10)
					silently(function() switchvlan.apply(sw, DSA_CFG, st, nil, nil, "wan") end)
					assert_eq(joined(u, "openuf_brdev10"), "wan.10,lan3", "assigned")
					sw.disabled, sw.ports[3].disabled = true, true
					sw.ports[1] = {disabled = true, vlans = {}}
					silently(function() switchvlan.apply(sw, DSA_CFG, st, nil, nil, "wan") end)
					assert_eq(joined(u, "openuf_brdev10"), "wan.10", "out of the VLAN bridge")
					assert_eq(joined(u, "brlan"), "lan2,lan4,wan", "and not home; wan stays")
				end)
			end)
		end
	},
	{
		name = "switchvlan: exclude drops a tagged stock membership even without a new untagged home",
		fn = function()
			-- "Block All" on a tagged VLAN: the port keeps its untagged home
			-- in VLAN 1, so dropping the tagged membership strands nothing.
			with_capture(function(cmds)
				local u = swconfig_board()
				u.cursor:set("network", "stock_vlan30", "switch_vlan")
				u.cursor:set("network", "stock_vlan30", "vlan", "30")
				u.cursor:set("network", "stock_vlan30", "ports", "0t 1t 2t")
				switchvlan._uci = u.mock
				local sw = {enabled = true,
					vlans = {[30] = {mode = "tagged", enabled = true}},
					ports = {[2] = {vlans = {[30] = "exclude"}}}}
				assert_true(switchvlan.apply(sw, CFG, {}), "strip reports a change")
				assert_eq(u.db.network.stock_vlan30.ports, "0t 2t",
					"tagged membership dropped on exclude")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 1 2 3 4",
					"untagged home untouched")
				assert_eq(#cmds, 1, "one reload")
			end)
		end
	},
	{
		name = "switchvlan: an untagged membership is never stripped without a new untagged home",
		fn = function()
			-- exclude from the port's ONLY untagged VLAN, with no new home in
			-- the push: honoring it would leave the port untagged nowhere.
			-- Refuse rather than strand.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local sw = {enabled = true,
					vlans = {[1] = {mode = "untagged", enabled = true}},
					ports = {[2] = {vlans = {[1] = "exclude"}}}}
				assert_false(switchvlan.apply(sw, CFG, {}), "nothing to change")
				assert_eq(u.db.network.stock_vlan1.ports, "0t 1 2 3 4",
					"homeless exclude leaves the untagged membership alone")
				assert_eq(#cmds, 0, "no reload")
			end)
		end
	},
	{
		name = "switchvlan: the management VLAN keeps its last downstream port",
		fn = function()
			-- A one-port board: stripping the sole downstream port off the
			-- management VLAN would cut the switch off the network even
			-- though the port has a new untagged home.
			with_capture(function()
				local u = new_mock_uci()
				u.cursor:set("network", "sw0", "switch")
				u.cursor:set("network", "sw0", "name", "switch0")
				u.cursor:set("network", "stock_vlan1", "switch_vlan")
				u.cursor:set("network", "stock_vlan1", "vlan", "1")
				u.cursor:set("network", "stock_vlan1", "ports", "0t 1")
				switchvlan._uci = u.mock
				silently(function()
					switchvlan.apply(override(), CFG, {})
				end)
				assert_eq(u.db.network.stock_vlan1.ports, "0t 1",
					"management VLAN strip refused, not applied")
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 1",
					"the new VLAN section is still written")
			end)
		end
	},
	{
		name = "switchvlan: apply deletes an orphaned openuf_swvlan section when its VLAN leaves the wire",
		fn = function()
			-- Removing a per-port override in the controller drops the port's
			-- keys from the wire (the C4 capture shape) while the feature
			-- stays enabled. Before the fix the push early-returned on "no
			-- overrides" and the orphan section kept programming VLAN 20.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(override(), CFG, st)
				assert_not_nil(u.db.network.openuf_swvlan20, "section exists after the first push")
				assert_eq(#cmds, 1, "first apply reloads")

				local shrunk = {enabled = true,
					vlans = {[1] = {mode = "untagged", enabled = true}},
					ports = {}}
				assert_true(switchvlan.apply(shrunk, CFG, st), "reconcile reports a change")
				assert_nil(u.db.network.openuf_swvlan20, "orphan section deleted")
				assert_eq(#cmds, 2, "reconcile reloads once")

				assert_false(switchvlan.apply(shrunk, CFG, st), "steady-state stays a no-op")
				assert_eq(#cmds, 2, "no third reload")
			end)
		end
	},
	{
		name = "switchvlan: apply deletes a section whose VLAN shrank to exclusions-only",
		fn = function()
			-- A VLAN still on the wire but with every member excluded renders
			-- to no ports string at all -- its section must go the same way
			-- as one whose VLAN left the wire entirely.
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(override(), CFG, st)
				assert_not_nil(u.db.network.openuf_swvlan20, "section exists after the first push")

				local excluded = {enabled = true,
					vlans = {[20] = {mode = "tagged", enabled = true}},
					ports = {[2] = {vlans = {[20] = "exclude"}}}}
				assert_true(switchvlan.apply(excluded, CFG, st), "reconcile reports a change")
				assert_nil(u.db.network.openuf_swvlan20, "exclusions-only VLAN loses its section")
			end)
		end
	},
	{
		name = "switchvlan: restore is a no-op with nothing to undo",
		fn = function()
			-- handle_response now routes every explicit-disable push here, so
			-- a steady-state disabled controller must not bounce the network:
			-- no openuf_ sections, no ledger -> no commit, no reload.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				assert_false(switchvlan.restore({}), "nothing to restore")
				assert_false(switchvlan.restore(nil), "nil state tolerated")
				assert_eq(#cmds, 0, "no reload issued")
				assert_nil(u.commits.network, "no commit issued either")
			end)
		end
	},
	{
		name = "switchvlan: apply refuses on a DSA board",
		fn = function()
			with_capture(function(cmds)
				local u = new_mock_uci()
				u.cursor:set("network", "br0v20", "bridge-vlan")
				switchvlan._uci = u.mock
				assert_eq(switchvlan.detect_backend(u.cursor), "dsa", "DSA detected")
				silently(function()
					assert_false(switchvlan.apply(override(), CFG, {}), "no apply on DSA")
				end)
				assert_eq(#cmds, 0, "no command issued -- bridge-vlan is unverifiable here")
			end)
		end
	},
	{
		name = "switchvlan: apply refuses without dev.conf.vlan",
		fn = function()
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				silently(function()
					assert_false(switchvlan.apply(override(), {net = CFG.net}, {}),
						"a guessed switch port map would strand the device")
				end)
				assert_eq(#cmds, 0, "no command issued")
			end)
		end
	},
	{
		name = "switchvlan: apply skips ports with no swport rather than defaulting",
		fn = function()
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local cfg = {net = {lan_vlanid = 1, ports = {
					{idx = 2, ifname = "eth1"},   -- no swport
				}}, vlan = CFG.vlan}
				silently(function()
					assert_false(switchvlan.apply(override(), cfg, {}), "nothing applied")
				end)
				assert_eq(#cmds, 0, "an unmappable port is skipped, never guessed at")
			end)
		end
	},
	{
		name = "switchvlan: apply never touches the uplink port",
		fn = function()
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local sw = {
					enabled = true,
					vlans   = {[20] = {mode = "tagged", enabled = true}},
					-- port_idx 1 is the uplink -- reassigning its VLAN strands
					-- the device.
					ports   = {[1] = {pvid = 20, vlans = {[20] = "untagged"}}},
				}
				-- The uplink here is given a valid swport ON PURPOSE, so the
				-- ONLY thing that can reject it is the uplink guard. With the
				-- production modelmaps (which give uplinks no swport) this test
				-- would pass even with the guard deleted -- mutation-tested.
				local cfg = {net = {lan_vlanid = 1, ports = {
					{idx = 1, ifname = "eth0", uplink = true, swport = "wan"},
					{idx = 2, ifname = "eth1", swport = "lan1"},
				}}, vlan = CFG.vlan}
				silently(function()
					assert_false(switchvlan.apply(sw, cfg, {}), "uplink override ignored")
				end)
				assert_eq(#cmds, 0, "no command issued")
			end)
		end
	},
	{
		name = "switchvlan: apply never touches the socket the uplink cable is in",
		fn = function()
			-- A socket-shaped modelmap names no uplink: which socket carries
			-- it is detected at runtime (sysinfo.uplink_phys_port) and passed
			-- in. Moving that socket's VLAN strands the device just as surely
			-- as moving a statically declared uplink would.
			local cfg = {net = {lan_vlanid = 1, ports = {
				{idx = 1, swport = "lan1"},   -- physical 1
				{idx = 2, swport = "lan2"},   -- physical 2 -- the cable is here
			}}, vlan = CFG.vlan}
			local sw = {
				enabled = true,
				vlans   = {[20] = {mode = "tagged", enabled = true}},
				ports   = {[2] = {pvid = 20, vlans = {[20] = "untagged"}}},
			}
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				silently(function()
					assert_false(switchvlan.apply(sw, cfg, {}, nil, 2),
						"the override lands on the uplink socket and is refused")
				end)
				assert_eq(#cmds, 0, "no command issued")
			end)
			-- The same push on a board whose cable is elsewhere is applied.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				silently(function()
					assert_true(switchvlan.apply(sw, cfg, {}, nil, 1),
						"a downstream socket is assignable")
				end)
				assert_true(#cmds > 0, "the switch is reloaded")
			end)
		end
	},
	{
		name = "switchvlan: a dynamic-uplink board fails closed when the uplink is unknown",
		fn = function()
			-- No static uplink flag and no detected socket: any port could be
			-- the one carrying the device's own management traffic. Refusing
			-- every port loses a feature; guessing loses the device.
			local cfg = {net = {lan_vlanid = 1, ports = {
				{idx = 1, swport = "lan1"},
				{idx = 2, swport = "lan2"},
			}}, vlan = CFG.vlan}
			assert_nil(switchvlan.physical_port(cfg, 2, nil),
				"no port resolves without a known uplink")
			-- A modelmap that DOES name its uplink statically is unaffected --
			-- it already told openUF which port to protect.
			assert_eq(switchvlan.physical_port(CFG, 2, nil), 1,
				"a static-uplink board still resolves its downstream ports")
		end
	},
	{
		name = "switchvlan: MIB polling is switched on only when the driver has it off",
		fn = function()
			-- Per-port byte counters exist only while the ar8xxx driver polls
			-- the MIB, and an AR8327 ships with the interval at 0 -- so that
			-- board's Ports view read 0 B on every socket while an AR9344's
			-- was populated. Never turned off, and never touched on a board
			-- that has no such knob.
			local cfg = {vlan = {cpu_lan = 0, ports = {lan1 = 1}}}
			local orig = switchvlan._popen
			local ok, err = pcall(function()
				with_capture(function(cmds)
					switchvlan._popen = function() return "0\n" end
					silently(function()
						assert_true(switchvlan.enable_mib_polling(cfg), "polling off -> enabled")
					end)
					assert_eq(#cmds, 1, "one command")
					assert_true(cmds[1]:find("set ar8xxx_mib_poll_interval 500", 1, true) ~= nil,
						"sets the poll interval: " .. cmds[1])
				end)
				with_capture(function(cmds)
					switchvlan._popen = function() return "500\n" end
					assert_false(switchvlan.enable_mib_polling(cfg), "already polling -> untouched")
					assert_eq(#cmds, 0, "no command")
				end)
				with_capture(function(cmds)
					switchvlan._popen = function() return 'Unknown attribute "x"\n' end
					assert_false(switchvlan.enable_mib_polling(cfg), "no such knob -> untouched")
					assert_eq(#cmds, 0, "no command")
				end)
				with_capture(function(cmds)
					switchvlan._popen = function() return "0\n" end
					assert_false(switchvlan.enable_mib_polling({vlan = {mib_poll_ms = false}}),
						"explicit opt-out is honoured")
					assert_false(switchvlan.enable_mib_polling({}), "no switch map -> no switch")
					assert_eq(#cmds, 0, "no command")
				end)
			end)
			switchvlan._popen = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "switchvlan: apply is a no-op when gated off or absent",
		fn = function()
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				assert_false(switchvlan.apply(nil, CFG, {}), "nil block")
				local off = override()
				off.enabled = false
				assert_false(switchvlan.apply(off, CFG, {}), "gated off")
				local bare = override()
				bare.ports = {}
				assert_false(switchvlan.apply(bare, CFG, {}), "gate on but no override")
				assert_eq(#cmds, 0, "no command in any case")
			end)
		end
	},
	{
		name = "switchvlan: a tagged SSID's VLAN gets trunked even with per-port VLAN off",
		fn = function()
			-- The IoT-network case. Per-port VLAN is untouched in the
			-- controller (sw is nil), but a WLAN sits on VLAN 20, and the
			-- switch drops every VID it has no entry for once enable_vlan is
			-- set -- the stock config on both validated boards. Confirmed
			-- live: 100% loss to the VLAN's gateway without this section, 0%
			-- with it.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				assert_true(switchvlan.apply(nil, CFG, {}, {20}, 4),
					"a wireless VLAN alone is reason enough to program the switch")
				local sec = u.db.network.openuf_swvlan20
				assert_true(sec ~= nil, "a switch_vlan section is written for VLAN 20")
				assert_eq(sec.vlan, "20", "for the right VID")
				-- CPU + the uplink socket, and nothing else: that is the whole
				-- path a tagged SSID's frames take. Tagging the other sockets
				-- is not merely useless -- on an ar8216-family switch the tag
				-- flag is one global per-port bitmask shared by every VLAN, so
				-- it makes untagged wired clients on those sockets deaf.
				assert_eq(sec.ports, "0t 4t", "CPU + uplink tagged, nothing else")
				assert_eq(#cmds, 1, "one network reload")
			end)
		end
	},
	{
		name = "switchvlan: an unknown uplink holds the trunk instead of writing a guess",
		fn = function()
			-- Nothing to trunk through, so no section -- and emphatically not
			-- the old fallback of tagging every socket, which is what broke
			-- wired clients on the AR8229.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				silently(function()
					assert_false(switchvlan.apply(nil, CFG, {}, {20}),
						"no uplink, no trunk, no reload")
				end)
				assert_true(u.db.network.openuf_swvlan20 == nil,
					"no section is invented")
				assert_eq(#cmds, 0, "and the network is not reloaded")
			end)
		end
	},
	{
		name = "switchvlan: a transient unknown uplink does not tear down a working trunk",
		fn = function()
			-- The flap guard. Uplink detection reads the switch ARL and
			-- /proc/net/arp; an empty ARP cache for one inform is enough to
			-- return nil. If that fell through to the reconcile pass it would
			-- delete a good trunk and reload, then rewrite it on the next
			-- inform and reload again -- bouncing the IoT WLAN forever.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				assert_true(switchvlan.apply(nil, CFG, {}, {20}, 4), "trunk written")
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 4t", "as expected")
				local before = #cmds

				silently(function()
					assert_false(switchvlan.apply(nil, CFG, {}, {20}),
						"the uplink went unknown: nothing changes")
				end)
				assert_true(u.db.network.openuf_swvlan20 ~= nil,
					"the existing trunk survives an unresolvable uplink")
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 4t", "unmodified")
				assert_eq(#cmds, before, "and no second network reload")
			end)
		end
	},
	{
		name = "switchvlan: a VLAN that really left the wire is still reconciled away",
		fn = function()
			-- The other half of the hold: holding must not become a leak. When
			-- the uplink IS known, a VID the push no longer names still loses
			-- its section -- the hold has to be scoped to the unresolvable
			-- case, not to every absence.
			--
			-- Moving the SSID from VLAN 20 to 30 rather than deleting it
			-- outright, because an empty wireless_vlans with no switch push
			-- returns before the reconcile by design; inform.lua routes that
			-- case to restore() instead.
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				assert_true(switchvlan.apply(nil, CFG, {}, {20}, 4), "trunk written")
				assert_true(switchvlan.apply(nil, CFG, {}, {30}, 4),
					"the SSID moved to another VLAN")
				assert_true(u.db.network.openuf_swvlan20 == nil,
					"VLAN 20's section goes with it")
				assert_eq(u.db.network.openuf_swvlan30.ports, "0t 4t",
					"and VLAN 30 gets the trunk")
			end)
		end
	},
	{
		name = "switchvlan: the reversibility ledger records stock sections only",
		fn = function()
			-- A second push happens with openUF's own sections already in UCI.
			-- Snapshotting those as if they were the board's original state
			-- makes the ledger lie about what to restore to.
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(nil, CFG, st, {20}, 4)
				st.swvlan_backup = nil          -- force a fresh snapshot
				switchvlan.apply(nil, CFG, st, {20, 30}, 4)
				assert_eq(st.swvlan_backup["1"], "0t 1 2 3 4",
					"the stock VLAN 1 section is in the ledger")
				assert_true(st.swvlan_backup["20"] == nil,
					"openUF's own openuf_swvlan20 is not")
			end)
		end
	},
	{
		name = "switchvlan: a per-port assignment wins over the blanket trunk for the same VID",
		fn = function()
			-- Both features can name VLAN 20. Two sections for one VID is a
			-- config the switch cannot honour, so the specific one -- which
			-- may mark a socket untagged -- takes it.
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local sw = override()
				sw.ports = {[2] = {vlans = {[20] = "untagged"}}}
				switchvlan.apply(sw, CFG, {}, {20})
				assert_eq(u.db.network.openuf_swvlan20.ports, "0t 1",
					"the per-port membership, not the trunk")
			end)
		end
	},
	{
		name = "switchvlan: no wireless VLAN and no switch push changes nothing",
		fn = function()
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				assert_false(switchvlan.apply(nil, CFG, {}, {}), "empty vlan list")
				assert_false(switchvlan.apply(nil, CFG, {}, nil), "no vlan list at all")
				assert_eq(#cmds, 0, "no reload, no section")
			end)
		end
	},
	{
		name = "switchvlan: a VLAN beyond the switch's table is refused, loudly",
		fn = function()
			-- The AR8229 on the second validation AP reports "vlans: 16".
			-- netifd has no `vid` option, so the section's `vlan` is both the
			-- table slot and the VLAN ID: asking for 20 on a 16-entry table
			-- writes a section netifd skips in total silence. Better to say
			-- so than to leave a WLAN that associates and passes nothing.
			with_capture(function(cmds)
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local orig = switchvlan._popen
				switchvlan._popen = function()
					return "switch0: mdio.0:1f(Atheros AR8229), ports: 5 (cpu @ 0), vlans: 16\n"
				end
				local msg = {}
				local real = io.stderr
				io.stderr = {write = function(_, s) msg[#msg + 1] = s end}
				local ok = pcall(switchvlan.apply, nil, CFG, {}, {20}, 4)
				io.stderr = real
				switchvlan._popen = orig
				assert_true(ok, "no error thrown")
				assert_nil(u.db.network.openuf_swvlan20,
					"no section written -- netifd would ignore it anyway")
				assert_eq(#cmds, 0, "and no pointless reload")
				assert_contains(table.concat(msg), "exceeds this switch",
					"the reason is logged")
			end)
		end
	},
	{
		name = "switchvlan: a VLAN inside the table is programmed normally",
		fn = function()
			with_capture(function()
				local u = swconfig_board()
				switchvlan._uci = u.mock
				local orig = switchvlan._popen
				switchvlan._popen = function()
					return "switch0: ports: 5 (cpu @ 0), vlans: 16\n"
				end
				switchvlan.apply(nil, CFG, {}, {8}, 4)
				switchvlan._popen = orig
				assert_not_nil(u.db.network.openuf_swvlan8, "VLAN 8 fits in 16 entries")
				assert_eq(u.db.network.openuf_swvlan8.vlan, "8", "written as the id")
			end)
		end
	},
	{
		name = "switchvlan/dsa: an assigned socket moves from br-lan into the VLAN's bridge",
		fn = function()
			-- The whole feature. lan3 leaves br-lan and joins br-openuf10 --
			-- the same bridge the tagged SSID's wan.10 is already in, because
			-- a wired and a wireless client on VLAN 10 are one broadcast
			-- domain and the controller models them as one network.
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				local st = {}
				local changed = switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				assert_true(changed, "UCI changed")
				assert_eq(joined(u, "brlan"), "lan2,lan4,wan", "lan3 left br-lan")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10,lan3",
					"and joined the VLAN 10 bridge, behind its tagged uplink")
				-- Searched for rather than taken as the last command: the tap
				-- reconcile runs after the reload, so position is not the
				-- claim being made here -- "exactly once" is.
				local reloads = 0
				for _, c in ipairs(cmds) do
					if c == "/etc/init.d/network reload 2>/dev/null" then
						reloads = reloads + 1
					end
				end
				assert_eq(reloads, 1, "network reloaded once")
				assert_eq(table.concat(st.dsa_brlan_ports, ","), "lan2,lan3,lan4,wan",
					"br-lan's original ports are in the ledger, pristine")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a moved socket gets an nft tap to report its hosts from",
		fn = function()
			-- The other half of `learning '0'`. With the FDB emptied for this
			-- socket there is nothing left for port_table to read, so the
			-- assignment also installs the bridge-family tap sysinfo reads
			-- instead -- otherwise the port silently reports no clients and
			-- the controller credits them to the gateway.
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, {}, {}, nil, "wan")
				local nft = {}
				for _, c in ipairs(cmds) do
					if c:find("^nft ") then nft[#nft + 1] = c end
				end
				assert_eq(#nft, 9, "delete, table, two sets, chain, three rules")
				assert_eq(nft[2], "nft delete table bridge openuf_learn",
					"rebuilt from scratch, like firewall.reconcile")
				assert_eq(nft[3], "nft add table bridge openuf_learn", "the table")
				assert_eq(nft[4], "nft add set bridge openuf_learn portmacs "
					.. "{ type ifname . ether_addr; flags dynamic,timeout; timeout 5m; }",
					"who is behind the socket")
				assert_eq(nft[5], "nft add set bridge openuf_learn portips "
					.. "{ type ifname . ether_addr . ipv4_addr; flags dynamic,timeout; timeout 5m; }",
					"and which address they hold -- what the network label needs")
				assert_eq(nft[6], "nft add chain bridge openuf_learn learn "
					.. "{ type filter hook prerouting priority -300; policy accept; }",
					"observing, never deciding")
				assert_eq(nft[7], "nft add rule bridge openuf_learn learn "
					.. "iifname { \"lan3\" } update @portmacs "
					.. "{ iifname . ether saddr }",
					"and only the socket that actually lost its learning")
				assert_eq(nft[8], "nft add rule bridge openuf_learn learn "
					.. "iifname { \"lan3\" } arp saddr ip != 0.0.0.0 "
					.. "update @portips { iifname . ether saddr . arp saddr ip }",
					"addresses from ARP, excluding the 0.0.0.0 of a probe")
			end)
		end
	},
	{
		name = "switchvlan/dsa: addresses are harvested from IPv4 as well as ARP",
		fn = function()
			-- A host that has finished DHCP may never ARP again inside the set
			-- timeout, and would then be reported with no address at all.
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, {}, {}, nil, "wan")
				local last
				for _, c in ipairs(cmds) do
					if c:find("^nft add rule") then last = c end
				end
				assert_eq(last, "nft add rule bridge openuf_learn learn "
					.. "iifname { \"lan3\" } ip saddr != 0.0.0.0 "
					.. "update @portips { iifname . ether saddr . ip saddr }",
					"the IPv4 source rule, excluding a DHCP DISCOVER's 0.0.0.0")
			end)
		end
	},
	{
		name = "switchvlan/dsa: every tapped socket shares one set and one rule",
		fn = function()
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				local push = dsa_push(3, 10)
				push.ports[2] = {pvid = 10, vlans = {[1] = "exclude", [10] = "untagged"}}
				switchvlan.apply(push, DSA_CFG, {}, {}, nil, "wan")
				local rule
				for _, c in ipairs(cmds) do
					if c:find("add rule", 1, true) then rule = c end
				end
				assert_not_nil(rule, "a rule was written")
				assert_true(rule:find('{ "lan2", "lan3" }', 1, true) ~= nil,
					"both sockets in one iifname set, sorted -- not a rule each")
			end)
		end
	},
	{
		name = "switchvlan/dsa: restore takes the tap down with the assignment",
		fn = function()
			-- A tap left standing would keep filing MACs for a socket that is
			-- back in br-lan and learning again, and mac_table prefers the FDB
			-- -- so it would leak rather than mislead. Tear it down anyway:
			-- an observer nothing reads is a per-frame cost for nothing.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, {dsa_brlan_ports = nil}, {}, nil, "wan")
			end)
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				switchvlan.restore({dsa_brlan_ports = {"lan2", "lan3", "lan4", "wan"}}, DSA_CFG)
				local nft = {}
				for _, c in ipairs(cmds) do
					if c:find("^nft ") then nft[#nft + 1] = c end
				end
				assert_eq(table.concat(nft, "\n"), "nft add table bridge openuf_learn\n"
					.. "nft delete table bridge openuf_learn",
					"the table goes and nothing replaces it")
			end)
		end
	},
	{
		name = "switchvlan/dsa: the tap is rebuilt from UCI alone, for startup",
		fn = function()
			-- nftables state does not survive a reboot. inform.run calls this
			-- with no push and no state, so the sections dsa_apply left behind
			-- have to be the whole record of what to reinstall.
			local u = dsa_board()
			u.cursor:set("network", "openuf_brport10_lan3", "device")
			u.cursor:set("network", "openuf_brport10_lan3", "name", "lan3")
			u.cursor:set("network", "openuf_brport10_lan3", "learning", "0")
			-- ucihelper's tagged-uplink section is the same prefix without the
			-- socket suffix, and is NOT a tapped socket.
			u.cursor:set("network", "openuf_brport10", "device")
			u.cursor:set("network", "openuf_brport10", "name", "wan.10")
			u.cursor:set("network", "openuf_brport10", "learning", "0")
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				assert_true(switchvlan.reconcile_mac_taps(u.cursor), "a tap was installed")
				local rule
				for _, c in ipairs(cmds) do
					if c:find("add rule", 1, true) then rule = c end
				end
				assert_not_nil(rule, "a rule was written")
				assert_true(rule:find('{ "lan3" }', 1, true) ~= nil,
					"the moved socket is tapped")
				assert_true(rule:find("wan.10", 1, true) == nil,
					"the tagged uplink sub-device is not a socket and is not tapped")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a tap that already matches is left alone",
		fn = function()
			-- Rebuilding empties both sets, and everything in them was learned
			-- from traffic that has already happened -- so the socket reports
			-- NO clients until each host next speaks, and a host reported
			-- before its address is known is filed under the wrong network.
			-- openUF restarts far more often than an assignment changes.
			local u = dsa_board()
			u.cursor:set("network", "openuf_brport10_lan3", "device")
			u.cursor:set("network", "openuf_brport10_lan3", "name", "lan3")
			u.cursor:set("network", "openuf_brport10_lan3", "learning", "0")
			local orig = switchvlan._popen
			switchvlan._popen = function()
				return "table bridge openuf_learn {\n\tchain learn {\n"
					.. "\t\ttype filter hook prerouting priority dstnat; policy accept;\n"
					.. "\t\tiifname \"lan3\" update @portmacs { iifname . ether saddr }\n"
					.. "\t\tiifname \"lan3\" arp saddr ip != 0.0.0.0 update @portips "
					.. "{ iifname . ether saddr . arp saddr ip }\n\t}\n}\n"
			end
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				assert_true(switchvlan.reconcile_mac_taps(u.cursor), "the tap stands")
				assert_eq(#cmds, 0, "and not one nft command was run")
			end)
			switchvlan._popen = orig
		end
	},
	{
		name = "switchvlan/dsa: a tap covering the wrong sockets is rebuilt",
		fn = function()
			-- The converse, and the reason the check compares the socket list
			-- rather than merely noticing that a table exists.
			local u = dsa_board()
			u.cursor:set("network", "openuf_brport10_lan3", "device")
			u.cursor:set("network", "openuf_brport10_lan3", "name", "lan3")
			u.cursor:set("network", "openuf_brport10_lan3", "learning", "0")
			local orig = switchvlan._popen
			switchvlan._popen = function()
				return "table bridge openuf_learn {\n\tchain learn {\n"
					.. "\t\tiifname \"lan4\" update @portmacs { iifname . ether saddr }\n"
					.. "\t\tiifname \"lan4\" arp saddr ip != 0.0.0.0 update @portips "
					.. "{ iifname . ether saddr . arp saddr ip }\n\t}\n}\n"
			end
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				switchvlan.reconcile_mac_taps(u.cursor)
				assert_true(#cmds > 0, "a stale tap is replaced")
				assert_eq(cmds[2], "nft delete table bridge openuf_learn",
					"starting with the teardown")
			end)
			switchvlan._popen = orig
		end
	},
	{
		name = "switchvlan/dsa: a tap nft rejects is not reported as installed",
		fn = function()
			local u = dsa_board()
			u.cursor:set("network", "openuf_brport10_lan3", "device")
			u.cursor:set("network", "openuf_brport10_lan3", "name", "lan3")
			u.cursor:set("network", "openuf_brport10_lan3", "learning", "0")
			local orig, orig_err = switchvlan._exec, io.stderr
			switchvlan._exec = fake_nft(function(l) return l:find("update @portips", 1, true) end)
			io.stderr = {write = function() end}
			switchvlan._uci = u.mock
			local ok = switchvlan.reconcile_mac_taps(u.cursor)
			switchvlan._exec, io.stderr, switchvlan._uci = orig, orig_err, nil
			assert_false(ok, "an address rule is missing: the tap is not whole")
		end
	},
	{
		name = "switchvlan/dsa: nothing to tap tears the table down and adds nothing",
		fn = function()
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				assert_true(switchvlan.reconcile_mac_taps(u.cursor) == false,
					"no sockets, no tap")
				assert_eq(table.concat(cmds, "\n"), "nft add table bridge openuf_learn\n"
					.. "nft delete table bridge openuf_learn", "only the teardown")
			end)
		end
	},
	{
		name = "switchvlan/dsa: the uplink socket is never reassigned",
		fn = function()
			-- The rule that keeps the AP reachable. Moving the socket the
			-- gateway is behind into an isolated bridge strands the device at
			-- the far end of a cable with no way back.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				silently(function()
					local changed = switchvlan.apply(dsa_push(1, 10), DSA_CFG, {}, {}, nil, "wan")
					assert_false(changed, "nothing applied")
				end)
				assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan", "br-lan untouched")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10", "and the uplink stayed put")
			end)
		end
	},
	{
		name = "switchvlan/dsa: an unknown uplink refuses every port, not just the uplink",
		fn = function()
			-- Fail closed. If the bridge FDB cannot say which socket faces the
			-- gateway -- an ARP cache that has not populated yet is enough --
			-- then applying ANY assignment is a coin flip on whether the one
			-- being moved is the uplink.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				silently(function()
					assert_false(switchvlan.apply(dsa_push(3, 10), DSA_CFG, {}, {}, nil, nil),
						"nothing applied without a known uplink")
				end)
				assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan", "br-lan untouched")
			end)
		end
	},
	{
		name = "switchvlan/dsa: un-assigning a socket brings it back to br-lan",
		fn = function()
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				assert_eq(joined(u, "brlan"), "lan2,lan4,wan", "moved out")

				-- Same push with the port assignment removed.
				local off = {enabled = true, vlans = {}, ports = {}}
				local changed = switchvlan.apply(off, DSA_CFG, st, {}, nil, "wan")
				assert_true(changed, "the reconcile changed UCI")
				assert_eq(joined(u, "brlan"), "lan2,lan4,wan,lan3", "lan3 is back in br-lan")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10",
					"and out of the VLAN bridge, which keeps its tagged uplink")
			end)
		end
	},
	{
		name = "switchvlan/dsa: restore puts br-lan back exactly as the board shipped it",
		fn = function()
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				assert_true(switchvlan.restore(st, DSA_CFG), "restore ran")
				assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan", "original port list, in order")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10",
					"the VLAN bridge survives -- a tagged SSID may still need it")
				assert_nil(st.dsa_brlan_ports, "ledger spent")
			end)
		end
	},
	{
		name = "switchvlan/dsa: restore names the bridge from the modelmap, not a constant",
		fn = function()
			-- dsa_apply moves sockets out of br-<lan_name>; a restore that
			-- went looking for a hardcoded "br-lan" would put nothing back on
			-- a board named anything else -- and report success while doing
			-- it, which is the worst shape a teardown can have.
			local u = new_mock_uci()
			u.cursor:set("network", "brhome", "device")
			u.cursor:set("network", "brhome", "type", "bridge")
			u.cursor:set("network", "brhome", "name", "br-home")
			u.cursor:set("network", "brhome", "ports", {"lan2", "lan3", "wan"})
			u.cursor:set("network", "openuf_brdev10", "device")
			u.cursor:set("network", "openuf_brdev10", "type", "bridge")
			u.cursor:set("network", "openuf_brdev10", "name", "br-openuf10")
			u.cursor:set("network", "openuf_brdev10", "ports", {"wan.10"})

			local cfg = {net = {lan_name = "home", lan_cpueth = "wan", lan_vlanid = 1,
				ports = {{idx = 1, ifname = "wan"}, {idx = 2, ifname = "lan2"},
					{idx = 3, ifname = "lan3"}}}}
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), cfg, st, {}, nil, "wan")
				assert_eq(joined(u, "brhome"), "lan2,wan", "lan3 moved out of br-home")
				assert_true(switchvlan.restore(st, cfg), "restore ran")
				assert_eq(joined(u, "brhome"), "lan2,lan3,wan", "and br-home got its list back")
			end)
		end
	},
	{
		name = "switchvlan/dsa: tearing down per-port VLAN leaves a tagged SSID's bridge alone",
		fn = function()
			-- The reason the swconfig path guards restore() behind "is a
			-- tagged SSID still using a trunk?" does not exist on DSA: the
			-- VLAN bridge belongs to ucihelper, restore() only hands br-lan
			-- its port list back, and the tagged uplink sub-device was never
			-- br-lan's to take. Gating on the wireless VLANs there left the
			-- ledger unspent and br-lan holding the port order openUF had
			-- left behind -- unticking Port VLAN looked like a no-op.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {10}, nil, "wan")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10,lan3", "socket moved in")

				assert_true(switchvlan.restore(st, DSA_CFG), "restore ran")
				assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan",
					"br-lan back to the board's own list, in the board's own order")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10",
					"the tagged SSID keeps its bridge and its uplink sub-device")
				assert_nil(st.dsa_brlan_ports, "and the ledger is spent")
			end)
		end
	},
	{
		name = "switchvlan/dsa: the ledger records the board's config, never openUF's own",
		fn = function()
			-- The failure this guards is silent and unrecoverable: snapshot
			-- after the first mutation and restore() faithfully puts back a
			-- br-lan that is already missing the moved socket, while
			-- reporting success. Same trap the swconfig ledger hit.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				local first = table.concat(st.dsa_brlan_ports, ",")
				-- A second push moves another socket; the ledger must not move.
				switchvlan.apply(dsa_push(4, 10), DSA_CFG, st, {}, nil, "wan")
				assert_eq(table.concat(st.dsa_brlan_ports, ","), first,
					"still the pristine list after a second mutation")
				assert_eq(first, "lan2,lan3,lan4,wan", "which is the board's own")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a tagged assignment is refused rather than half-applied",
		fn = function()
			-- A bridge gives a port exactly one untagged home, which is what a
			-- Native VLAN is. Tagged membership would need a <ifname>.<vid>
			-- sub-device; no AP port control emits it, so it is declined out
			-- loud instead of shipped unverified.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local push = {enabled = true, vlans = {[10] = {mode = "tagged"}},
					ports = {[3] = {pvid = 1, vlans = {[10] = "tagged"}}}}
				silently(function()
					assert_false(switchvlan.apply(push, DSA_CFG, {}, {}, nil, "wan"),
						"nothing applied")
				end)
				assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan", "br-lan untouched")
			end)

			-- ...but a port that DID get a native VLAN is not "refused"
			-- anything just because other VLANs came through tagged. The
			-- controller's default Tagged VLAN Management is "Allow All",
			-- which marks every non-native VLAN tagged -- warning on that
			-- logged a line per VLAN on every inform about a default nobody
			-- chose. Confirmed live: "port lan3 tagged into VLAN 1" fired
			-- twice a push for a port that had been assigned correctly.
			local u2 = dsa_board()
			with_capture(function()
				switchvlan._uci = u2.mock
				local push = {enabled = true, vlans = {[10] = {mode = "tagged"}},
					ports = {[3] = {pvid = 10,
						vlans = {[1] = "tagged", [10] = "untagged"}}}}
				local warned = false
				local real = io.stderr
				io.stderr = {write = function(_, t)
					if tostring(t):find("tagged") then warned = true end
				end}
				local ok = pcall(switchvlan.apply, push, DSA_CFG, {}, {}, nil, "wan")
				io.stderr = real
				assert_true(ok, "applied")
				assert_false(warned, "no tagged warning for a port with a native VLAN")
				assert_eq(joined(u2, "openuf_brdev10"), "wan.10,lan3", "and it moved")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a port left on the management VLAN stays in br-lan",
		fn = function()
			-- Its native VLAN already IS br-lan; moving it into a bridge of
			-- its own would cut it off from the AP's own network for nothing.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local push = {enabled = true, vlans = {[1] = {mode = "untagged"}},
					ports = {[3] = {pvid = 1, vlans = {[1] = "untagged"}}}}
				assert_false(switchvlan.apply(push, DSA_CFG, {}, {}, nil, "wan"),
					"no change")
				assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan", "lan3 stayed home")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a steady-state re-push changes nothing and reloads nothing",
		fn = function()
			-- Every inform carries the same switch block. Rewriting the
			-- bridges each time would reload the network every ~10s and bounce
			-- the wired client the feature exists to serve.
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				local n = #cmds
				assert_false(switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan"),
					"second identical push is a no-op")
				assert_eq(#cmds, n, "and issues no reload")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a moved socket gets MAC learning turned off",
		fn = function()
			-- The ASIC has one address table shared with br-lan's uplink. Let
			-- it learn the attached device against the moved socket and a
			-- reply arriving tagged on the uplink resolves in hardware to a
			-- port that is no longer in the uplink's bridge, so the switch
			-- drops it instead of punting it to the CPU. Outbound stays
			-- perfect throughout, which is why nothing else catches this.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, {}, {}, nil, "wan")
				local sec = u.db.network["openuf_brport10_lan3"]
				assert_true(sec ~= nil, "the socket has a bridge-port section")
				assert_eq(sec.name, "lan3", "naming the socket")
				assert_eq(sec.learning, "0", "with MAC learning off")
				assert_true(u.db.network["openuf_brport10"] == nil,
					"and it does not collide with ucihelper's uplink override")
			end)
		end
	},
	{
		name = "switchvlan/dsa: the learning override does not re-dirty a steady push",
		fn = function()
			-- Same reasoning as the bridge lists above: a write that looks
			-- like a change on every inform reloads the network every ~10 s.
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				local n = #cmds
				assert_false(switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan"),
					"second identical push is a no-op")
				assert_eq(#cmds, n, "and issues no reload")
				assert_eq(u.db.network["openuf_brport10_lan3"].learning, "0",
					"the override is still there, just not rewritten")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a socket sent home loses its learning override",
		fn = function()
			-- An override that outlives the assignment leaves a port back in
			-- br-lan with learning off, which silently costs that port its
			-- host list in port_table -- a regression with no symptom.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				assert_true(u.db.network["openuf_brport10_lan3"] ~= nil, "applied")
				switchvlan.apply({enabled = true, vlans = {}, ports = {}},
					DSA_CFG, st, {}, nil, "wan")
				assert_eq(joined(u, "brlan"), "lan2,lan4,wan,lan3", "lan3 came home")
				assert_true(u.db.network["openuf_brport10_lan3"] == nil,
					"and its learning override went with it")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a VLAN bridge holding a socket is VLAN-aware",
		fn = function()
			-- Every bridge VLAN-unaware means one ASIC address table keyed on
			-- VID 0: the uplink files the gateway there, and every unicast the
			-- socket's device sends to it hits that entry and is dropped in
			-- hardware (port MIB: RxFiltering == RxUnicast). VLAN-aware puts
			-- the socket's lookups on VID 1, where the uplink never learns.
			local u = dsa_board()
			with_capture(function(cmds)
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				assert_eq(u.db.network["openuf_brdev10"].vlan_filtering, "1",
					"the bridge the socket joined filters VLANs")
				assert_eq(u.db.network["brlan"].vlan_filtering, nil,
					"br-lan is never touched")
				local n = #cmds
				assert_false(switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan"),
					"a steady push does not re-dirty it")
				assert_eq(#cmds, n, "and issues no reload")
			end)
		end
	},
	{
		name = "switchvlan/dsa: a VLAN bridge with no socket stays VLAN-unaware",
		fn = function()
			-- A tagged SSID alone never touches the ASIC; flipping its bridge
			-- would only add a network reload.
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 20), DSA_CFG, st, {}, nil, "wan")
				assert_eq(u.db.network["openuf_brdev10"].vlan_filtering, nil,
					"VLAN 10's bridge holds only its uplink")
			end)
		end
	},
	{
		name = "switchvlan/dsa: the last socket leaving turns VLAN filtering off",
		fn = function()
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				switchvlan.apply({enabled = true, vlans = {}, ports = {}},
					DSA_CFG, st, {}, nil, "wan")
				assert_eq(u.db.network["openuf_brdev10"].vlan_filtering, nil,
					"back to VLAN-unaware")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10",
					"and the bridge itself is ucihelper's and stays")
			end)
		end
	},
	{
		name = "switchvlan/dsa: restore turns VLAN filtering off",
		fn = function()
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				switchvlan.restore(st, DSA_CFG)
				assert_eq(u.db.network["openuf_brdev10"].vlan_filtering, nil,
					"no VLAN filtering left behind")
				assert_eq(joined(u, "openuf_brdev10"), "wan.10", "bridge kept")
			end)
		end
	},
	{
		name = "switchvlan/dsa: restore leaves no learning override behind",
		fn = function()
			local u = dsa_board()
			with_capture(function()
				switchvlan._uci = u.mock
				local st = {}
				switchvlan.apply(dsa_push(3, 10), DSA_CFG, st, {}, nil, "wan")
				assert_true(u.db.network["openuf_brport10_lan3"] ~= nil, "applied")
				switchvlan.restore(st, DSA_CFG)
				assert_true(u.db.network["openuf_brport10_lan3"] == nil,
					"teardown removed it")
				assert_eq(joined(u, "brlan"), "lan2,lan3,lan4,wan",
					"and br-lan is back as the board shipped it")
			end)
		end
	},
	{
		name = "switchvlan/dsa: host entries are added once, recorded, and steady state forks nothing",
		fn = function()
			with_capture(function(cmds) with_ledger(function(path)
				local H1, H2 = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
				assert_eq(switchvlan.reconcile_host_fdb("br-lan", {[H1] = true, [H2] = true}, {}), 2,
					"two entries to add")
				local line = cmds[#cmds]
				assert_true(line:find("bridge fdb replace " .. H1 .. " dev br-lan self local", 1, true) ~= nil,
					"H1 added as a local entry on the bridge device")
				assert_true(line:find("bridge fdb replace " .. H2, 1, true) ~= nil, "H2 too, in the same fork")
				local before = #cmds
				assert_eq(switchvlan.reconcile_host_fdb("br-lan", {[H1] = true, [H2] = true},
					{[H1] = true, [H2] = true}), 0, "steady state")
				assert_eq(#cmds, before, "no fork when the kernel already matches")
				local f = io.open(path); local led = f:read("*a"); f:close()
				assert_true(led:find("br-lan " .. H1, 1, true) ~= nil, "ledger records H1")
			end) end)
		end
	},
	{
		name = "switchvlan/dsa: only recorded host entries are ever deleted",
		fn = function()
			with_capture(function(cmds) with_ledger(function()
				local H1, OTHER = "00:00:5e:00:53:01", "00:00:5e:00:53:09"
				switchvlan.reconcile_host_fdb("br-lan", {[H1] = true}, {})
				-- A fresh daemon reads the ledger back from tmpfs.
				switchvlan._host_fdb = nil
				assert_eq(switchvlan.reconcile_host_fdb("br-lan", {}, {[H1] = true, [OTHER] = true}), 1,
					"one delete")
				assert_true(cmds[#cmds]:find("bridge fdb del " .. H1 .. " dev br-lan self", 1, true) ~= nil,
					"the recorded entry goes")
				assert_true(cmds[#cmds]:find(OTHER, 1, true) == nil, "an entry openUF did not add stays")
				-- The delete did not take: retried, not orphaned.
				assert_eq(switchvlan.reconcile_host_fdb("br-lan", {}, {[H1] = true}), 1, "retried")
				-- Gone from the kernel: forgotten, and nothing more to run.
				assert_eq(switchvlan.reconcile_host_fdb("br-lan", {}, {}), 0, "settled")
				assert_eq(next(switchvlan._host_fdb), nil, "ledger empty")
			end) end)
		end
	},
	{
		name = "switchvlan/dsa: host_fdb_clear withdraws every recorded entry",
		fn = function()
			with_capture(function(cmds) with_ledger(function(path)
				local H1 = "00:00:5e:00:53:01"
				switchvlan.reconcile_host_fdb("br-lan", {[H1] = true}, {})
				switchvlan._host_fdb = nil
				assert_eq(switchvlan.host_fdb_clear(), 1, "one entry withdrawn")
				assert_true(cmds[#cmds]:find("bridge fdb del " .. H1 .. " dev br-lan self", 1, true) ~= nil,
					"from the bridge the ledger names")
				assert_true(io.open(path) == nil, "ledger removed")
			end) end)
		end
	},
	{
		name = "switchvlan/dsa: host entries never splice an unsafe name into the shell",
		fn = function()
			with_capture(function(cmds) with_ledger(function()
				assert_eq(switchvlan.reconcile_host_fdb("-br", {["00:00:5e:00:53:01"] = true}, {}), 0,
					"bad bridge")
				assert_eq(switchvlan.reconcile_host_fdb("br-lan", {["x; reboot"] = true}, {}), 0,
					"bad MAC")
				assert_eq(#cmds, 0, "nothing run")
			end) end)
		end
	},
}
