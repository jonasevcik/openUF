--[[
	LLDP topology data reader.

	Queries lldpd (the lldpd OpenWrt package) for neighbor information to
	include in the inform payload. The actual LLDP frame transmission is
	handled by lldpd itself; this module only reads its output.

	If lldpd / lldpctl is unavailable, all functions return empty tables —
	LLDP data is optional and its absence does not affect adoption or
	WiFi provisioning.

	Injectable: override M._run_cmd in tests to supply fixture output.
]]--

local cjson = require("cjson")

local M = {}
local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()

-- Injectable: override in tests to return fixture lldpctl output
M._run_cmd = util.capture

-- Injectable: override in tests to control elapsed time deterministically.
M._time = os.time

-- Injectable: UCI binding (nil = require("uci")) and the command runner for
-- lldpd's reload.
M._uci = nil
M._exec = os.execute

-- How long a neighbour list is reused. lldpd advertises on a 30-second TX
-- interval by default and the controller renders this as topology rather than
-- as a statistic, so re-forking lldpctl and cjson-decoding a full
-- chassis/port/capability tree on every 10-second heartbeat bought nothing.
-- The trade: a topology change -- a new neighbour, a moved cable -- reaches
-- the controller up to a minute late.
M.NEIGHBOURS_TTL = 60
M._neighbours_cache = nil

-- Returns a table of LLDP neighbours, one entry per neighbour heard:
-- {port, chassis_id, mac, port_id, port_descr, system_name, system_desc,
--  capabilities}. `port` is the local netdev lldpd heard it on; `mac` is the
-- address the neighbour's frames come from as far as LLDP says (its port id
-- when that is a MAC, else its chassis id when that is), for a switch's
-- address table to place it on a socket. {} without lldpd or neighbours.
function M.neighbors()
	local now = M._time()
	local c = M._neighbours_cache
	if c and (now - c.at) < M.NEIGHBOURS_TTL then return c.value end
	local value, answered = M._neighbors_uncached()
	-- Only an answer from lldpd is cached, including its "no neighbours"
	-- ({"lldp":[{}]}), which is the steady state on most ports. No lldpd, a
	-- failed fork or a truncated reply print nothing or unparsable JSON, and
	-- pinning that for a minute would blank the topology on a transient the
	-- very next heartbeat would have fixed.
	if answered then M._neighbours_cache = {value = value, at = now} end
	return value
end

-- `-f json0`, not `-f json`: json0 is lldpd's fixed-shape form, where every
-- level is an array and every interface entry names its port and carries one
-- neighbour. `-f json` keys interfaces and chassis by name and collapses a
-- single entry to an object, so its shape depends on what was heard. The
-- fixture tests/fixtures/lldpctl_json0.json is lldpd 1.0.22's (the APs').
M.CMD = "lldpctl -f json0"

-- First element of a json0 array, or {} -- lldpd emits a one-element array
-- where it means a single value.
local function first(v)
	return type(v) == "table" and type(v[1]) == "table" and v[1] or {}
end

local function str(s) return type(s) == "string" and s or "" end

-- A json0 leaf: {"value": "..."} wrapped in an array.
local function value(v) return str(first(v).value) end

-- The neighbour's MAC, from a json0 id ({"type": "mac", "value": ...}).
local function id_mac(id)
	local i = first(id)
	return i.type == "mac" and util.is_mac(i.value) and i.value:lower() or nil
end

-- Returns the neighbour list and whether lldpd actually answered.
function M._neighbors_uncached()
	local output = M._run_cmd(M.CMD)
	if not output or output == "" then return {}, false end

	local ok, data = pcall(cjson.decode, output)
	if not ok or type(data) ~= "table" or type(data.lldp) ~= "table" then
		return {}, false
	end
	-- {"lldp": [{}]} is lldpd's "no neighbours"; {"lldp": [{"interface":
	-- [...]}]} lists them. Anything else is not an lldpd answer.
	local root = data.lldp[1]
	if type(root) ~= "table" then return {}, false end
	local result = {}
	for _, iface in ipairs(type(root.interface) == "table" and root.interface or {}) do
		if type(iface) == "table" and type(iface.name) == "string" then
			result[#result + 1] = M._parse_neighbor(iface)
		end
	end
	return result, true
end

-- One json0 interface entry: the local port and the neighbour heard on it.
function M._parse_neighbor(iface)
	local chassis = first(iface.chassis)
	local port    = first(iface.port)

	local caps = {}
	for _, cap in ipairs(type(chassis.capability) == "table" and chassis.capability or {}) do
		if type(cap) == "table" and cap.enabled == true and type(cap.type) == "string" then
			caps[#caps + 1] = cap.type
		end
	end

	return {
		port         = iface.name,
		chassis_id   = str(first(chassis.id).value),
		mac          = id_mac(port.id) or id_mac(chassis.id),
		port_id      = str(first(port.id).value),
		port_descr   = value(port.descr),
		system_name  = value(chassis.name),
		system_desc  = value(chassis.descr),
		capabilities = caps,
	}
end

-- The netdevs lldpd should listen on: the board's wired ports. A socket that
-- is its own netdev (DSA, a plain NIC) is named; a switch's sockets all reach
-- the CPU through lan_cpueth, so that is named instead and the ARL tells them
-- apart. Never the bridge: link-local frames stop at its ports (lldpd bound
-- to br-lan sends but hears nothing). The firmware equally runs lldpd on its
-- board's ports (U7LR 6.8.2 ubntbox: `lldpd -d -M4 -I <lldpd.interface.N>`).
function M.wanted_interfaces(cfg)
	local net = cfg and cfg.net
	if type(net) ~= "table" then return {} end
	local out, seen, switched = {}, {}, false
	local function add(n)
		if util.valid_ifname(n) and not seen[n] then
			seen[n] = true
			out[#out + 1] = n
		end
	end
	for _, p in ipairs(type(net.ports) == "table" and net.ports or {}) do
		if p.ifname then add(p.ifname) elseif p.swport then switched = true end
	end
	if switched or #out == 0 then add(net.lan_cpueth) end
	return out
end

local function as_set(v)
	local set, n = {}, 0
	if type(v) == "string" then
		for w in v:gmatch("%S+") do if not set[w] then set[w] = true n = n + 1 end end
	elseif type(v) == "table" then
		for _, w in ipairs(v) do if not set[w] then set[w] = true n = n + 1 end end
	end
	return set, n
end

-- Point lldpd at the board's ports (wanted_interfaces), once at daemon start,
-- and take its chassis id from the identity netdev (net.lan_cpueth, whose MAC
-- the controller adopted). Without cid_interface lldpd advertises the MAC of
-- whichever port it finds first: on the Archer C5 that is eth0, not the
-- adopted eth1, so a neighbour learns a MAC no device record carries. A UniFi
-- AP has one MAC on every interface and cannot show that.
--
-- Read-and-compare: a device already set up so writes nothing and reloads
-- nothing; lldpd not installed (no lldpd.config) is left alone. lldpd's reload
-- re-applies its interface pattern without a restart, and restarts it when
-- cid_interface changed (that option is in the init script's restart hash,
-- since -C is a command-line flag). True when it changed a setting.
function M.ensure_interfaces(cfg)
	local want = M.wanted_interfaces(cfg)
	local cid = cfg and cfg.net and cfg.net.lan_cpueth
	if not util.valid_ifname(cid) then cid = nil end
	if #want == 0 and not cid then return false end
	local u = M._uci
	if not u then
		local ok, mod = pcall(require, "uci")
		if not ok then return false end
		u = mod
	end
	local cursor = u.cursor()
	if cursor:get("lldpd", "config") == nil then return false end
	local said = {}
	if #want > 0 then
		local have = cursor:get("lldpd", "config", "interface")
		local have_set, have_n = as_set(have)
		local same = have_n == #want
		for _, n in ipairs(want) do same = same and have_set[n] == true end
		if not same then
			cursor:set("lldpd", "config", "interface", want)
			said[#said + 1] = ("listens on %s (was %s)"):format(table.concat(want, " "),
				type(have) == "table" and table.concat(have, " ") or tostring(have or "every port"))
		end
	end
	if cid then
		local have = cursor:get("lldpd", "config", "cid_interface")
		local have_set, have_n = as_set(have)
		if not (have_n == 1 and have_set[cid]) then
			cursor:set("lldpd", "config", "cid_interface", cid)
			said[#said + 1] = ("takes its chassis id from %s (was %s)"):format(cid,
				type(have) == "table" and table.concat(have, " ") or tostring(have or "the first port"))
		end
	end
	if #said == 0 then return false end
	local ok, committed = pcall(cursor.commit, cursor, "lldpd")
	if not ok or committed == false then
		io.stderr:write("lldp: uci commit lldpd failed\n")
		return false
	end
	M._exec("/etc/init.d/lldpd reload >/dev/null 2>&1")
	io.stderr:write("lldp: lldpd " .. table.concat(said, ", ") .. "\n")
	return true
end

return M
