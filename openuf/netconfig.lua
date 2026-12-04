--[[
	Network interface configuration, driven by the controller's "IP Settings"
	(DHCP vs Static) push. Delivered via the inform response's `system_cfg`
	field -- a flat OpenWrt-UCI-style key=value blob (same format as
	`mgmt_cfg`, different keys), NOT the vap_table/network_table-shaped JSON
	used elsewhere. Confirmed live against a real controller: static IP is
	`netconf.1.ip`/`netconf.1.netmask`, gateway is `route.1.gateway`, DNS is
	`resolv.nameserver.N.ip`, and DHCP-vs-static is signalled by the
	presence/absence of `dhcpc.1.*` sub-keys (not an explicit flag) -- see
	PROTOCOL-VALIDATION.md.

	All operations are safe no-ops without an iface (unconfigured hardware),
	matching led.lua/ucihelper.lua's convention.
]]--

local M = {}
local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()

-- Injectable: shell command runner, for real `ip`/`udhcpc` invocations.
M._exec = os.execute

-- Injectable: file read, for the sysfs lookup of a port's bridge.
M._read_file = util.read_file

-- Overridable: where apply_dns() writes. On OpenWrt this is frequently a
-- symlink into /tmp that netifd owns; writing through it is still the right
-- move for a controller-pushed static config, since netifd has no lease to
-- re-assert over it.
M.RESOLV_CONF = "/etc/resolv.conf"

-- Injectable: UCI binding (nil = require("uci")). On a host without it (the
-- lab, CI) the live `ip` path below is used instead.
M._uci = nil

-- The management interface's UCI section. OpenWrt names it "lan"; a board
-- whose management interface is anything else keeps the live path.
M.LAN_SECTION = "lan"

-- Strict IPv4 dotted-quad check. DNS servers arrive straight off the wire and
-- are interpolated into a shell command in apply_dns(), so anything that isn't
-- four 0-255 octets is dropped rather than escaped.
local function is_ipv4(s)
	if type(s) ~= "string" then return false end
	local octets = {s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")}
	if #octets ~= 4 then return false end
	for _, o in ipairs(octets) do
		if #o > 3 or tonumber(o) > 255 then return false end
	end
	return true
end
-- Exported so inform.lua can refuse a malformed push before RECORDING it in
-- state.json, not only before running it.
M.is_ipv4 = is_ipv4


-- Convert a dotted-quad netmask ("255.255.255.0") to a CIDR prefix length.
-- Returns 24 (a common default) if netmask is nil/unparseable.
function M.netmask_to_prefix(netmask)
	if type(netmask) ~= "string" then return 24 end
	local bits = 0
	local octets = 0
	for octet in netmask:gmatch("%d+") do
		local n = tonumber(octet)
		if n then
			while n > 0 do
				bits = bits + (n % 2)
				n = math.floor(n / 2)
			end
			octets = octets + 1
		end
	end
	return octets == 4 and bits or 24
end

-- Replace /etc/resolv.conf with the controller-pushed nameservers.
-- servers: array of IPv4 strings in controller order (resolv.nameserver.<k>.ip,
-- sorted by <k>).
--
-- A nil/empty list is a no-op: the controller simply not sending nameservers
-- must never blank out working resolution. Same reasoning as apply_dhcp()'s
-- guard below -- absence of a key is not an instruction to tear something down.
function M.apply_dns(servers)
	if type(servers) ~= "table" or #servers == 0 then return false end
	local args = {}
	for _, ip in ipairs(servers) do
		if is_ipv4(ip) then args[#args + 1] = "'nameserver " .. ip .. "'" end
	end
	if #args == 0 then return false end
	M._exec(string.format("printf '%%s\\n' %s > %s 2>/dev/null",
		table.concat(args, " "), M.RESOLV_CONF))
	return true
end

-- A cursor and the management interface's section, or nil when this device has
-- no UCI binding, no `lan` interface, or a `lan` that is neither dhcp nor
-- static (pppoe and friends are not ours to take over).
local function lan_cursor()
	local u = M._uci
	if not u then
		local ok, mod = pcall(require, "uci")
		if not ok then return nil end
		u = mod
	end
	local ok, cursor = pcall(function() return u.cursor() end)
	if not ok or not cursor then return nil end
	local sec
	cursor:foreach("network", "interface", function(s)
		if s[".name"] == M.LAN_SECTION then sec = s end
	end)
	if not sec then return nil end
	local proto = sec.proto or "none"
	if proto ~= "dhcp" and proto ~= "static" then return nil end
	return cursor, sec
end

-- A UCI option as a plain list: `option dns 'x'` and `list dns 'x'` both
-- arrive as string or table.
local function as_list(v)
	if type(v) == "table" then return v end
	if type(v) == "string" and v ~= "" then
		local out = {}
		for w in v:gmatch("%S+") do out[#out + 1] = w end
		return out
	end
	return {}
end

local function same_list(a, b)
	if #a ~= #b then return false end
	for i = 1, #a do if a[i] ~= b[i] then return false end end
	return true
end

-- The device the `ip` fallback acts on. lan_cpueth names a bridge PORT on most
-- board maps (eth0, lan1, wan), and an address on a port is never answered:
-- the bridge owns the traffic. A port gives way to its master, as a genuine AP
-- puts the address on br0 itself. One sysfs read, no fork.
local function l3dev(iface)
	local m = util.master_of(iface, M._read_file)
	return util.valid_ifname(m) and m or iface
end

-- Write what the caller staged and hand it to netifd: `network reload` re-reads
-- /etc/config/network and restarts only what changed, which is what makes
-- netifd stop its own DHCP client for a static lan, or start one for dhcp.
-- False when libuci refuses the commit (it answers false and a message, not a
-- raise): the old lan still runs, and nothing is reloaded.
local function commit_network(cursor)
	local ok, committed, err = pcall(cursor.commit, cursor, "network")
	if not ok or committed == false then
		io.stderr:write(("netconfig: uci commit network failed: %s\n"):format(
			tostring(ok and err or committed)))
		return false
	end
	M._exec("/etc/init.d/network reload 2>/dev/null")
	return true
end

-- What a genuine AP does with a static push (`ubntbox`'s apply script: kill the
-- DHCP client, drop its inittab respawn, set the address, route and resolv.conf,
-- persist): the same through netifd -- `proto=static` on `lan`. netifd stops its
-- DHCP client, owns the address, route and resolver, and the setting survives
-- reboots and sysupgrade's config keep.
--
-- Read-and-compare first: a push that matches what is already in UCI (a
-- reaffirmation, openUF's own startup re-apply, or an AP that was static before
-- the controller ever spoke) writes nothing, commits nothing and reloads
-- nothing. Returns true when lan is static with these values afterwards, false
-- when the commit was refused, nil when the UCI path does not apply (the caller
-- falls back to `ip`).
local function apply_static_uci(ip, netmask, gateway, dns)
	local cursor, sec = lan_cursor()
	if not cursor then return nil end
	local mask = (netmask and netmask ~= "") and netmask or "255.255.255.0"
	local gw = (gateway and gateway ~= "" and gateway ~= "0.0.0.0") and gateway or nil
	local want_dns = {}
	for _, d in ipairs(type(dns) == "table" and dns or {}) do
		if is_ipv4(d) then want_dns[#want_dns + 1] = d end
	end
	local have_ip = as_list(sec.ipaddr)
	if sec.proto == "static" and #have_ip == 1 and have_ip[1] == ip
			and sec.netmask == mask and sec.gateway == gw
			and same_list(as_list(sec.dns), want_dns) then
		return true
	end
	cursor:set("network", M.LAN_SECTION, "proto", "static")
	cursor:set("network", M.LAN_SECTION, "ipaddr", ip)
	cursor:set("network", M.LAN_SECTION, "netmask", mask)
	if gw then cursor:set("network", M.LAN_SECTION, "gateway", gw)
	else cursor:delete("network", M.LAN_SECTION, "gateway") end
	if #want_dns > 0 then cursor:set("network", M.LAN_SECTION, "dns", want_dns)
	else cursor:delete("network", M.LAN_SECTION, "dns") end
	return commit_network(cursor)
end

-- Apply a static IPv4 address (+ optional gateway and DNS servers) to iface.
-- Replaces any existing address on iface -- callers are responsible for
-- deciding this is the right moment (e.g. a genuine controller push).
-- dns: optional array of nameserver IPs, applied via apply_dns().
-- True when the device runs the address afterwards, false when nothing was
-- applied: inform.lua records the static mode only on true.
function M.apply_static(iface, ip, netmask, gateway, dns)
	if not util.valid_ifname(iface) or not ip or ip == "0.0.0.0" then return false end
	-- Same rule as apply_dns, for the same reason: ip and gateway come off the
	-- wire and go into a command line, and before adoption that wire is plain
	-- HTTP under the well-known key. Refused whole rather than half-applied --
	-- an address with no route is not what was asked for. (The netmask only
	-- ever reaches the command as a digit count.)
	if not is_ipv4(ip) then return false end
	if gateway and gateway ~= "" and gateway ~= "0.0.0.0" and not is_ipv4(gateway) then
		return false
	end
	local via_uci = apply_static_uci(ip, netmask, gateway, dns)
	if via_uci ~= nil then return via_uci end
	iface = l3dev(iface)
	local prefix = M.netmask_to_prefix(netmask)
	M._exec(string.format("ip addr flush dev %s 2>/dev/null", iface))
	if not util.exec_ok(M._exec(string.format("ip addr add %s/%d dev %s 2>/dev/null",
			ip, prefix, iface))) then
		return false
	end
	if gateway and gateway ~= "0.0.0.0" then
		M._exec(string.format("ip route replace default via %s 2>/dev/null", gateway))
	end
	M.apply_dns(dns)
	return true
end

-- Release any static config and let a DHCP client re-acquire an address.
-- Best-effort: real hardware's netifd handles this natively; here we shell
-- out to udhcpc directly (present on both Alpine and OpenWrt).
function M.apply_dhcp(iface)
	if not util.valid_ifname(iface) then return false end
	local cursor, sec = lan_cursor()
	if cursor then
		-- The inverse of apply_static_uci: netifd starts its own DHCP client
		-- again (a genuine AP respawns udhcpc the same way) and takes the
		-- static options with it. Already dhcp: nothing to write.
		if sec.proto ~= "dhcp" then
			cursor:set("network", M.LAN_SECTION, "proto", "dhcp")
			for _, opt in ipairs({"ipaddr", "netmask", "gateway", "dns"}) do
				cursor:delete("network", M.LAN_SECTION, opt)
			end
			return commit_network(cursor)
		end
		return true
	end
	iface = l3dev(iface)
	M._exec(string.format("ip addr flush dev %s 2>/dev/null", iface))
	M._exec(string.format("udhcpc -i %s -n -q 2>/dev/null", iface))
	return true
end

return M
