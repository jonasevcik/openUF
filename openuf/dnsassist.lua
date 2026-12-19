--[[
	"DNS Assistance" (Settings -> WiFi -> [WLAN], 10.6.106): a per-WLAN mode
	(Off / Auto / Manual) whose own tooltip reads "Improves DNS response time
	by resolving queries locally. If latency is high or queries fail, requests
	are automatically redirected to reliable DNS servers". The controller
	pushes it, per WLAN, as

	    wireless.<n>.dns_cache.status=enabled
	    wireless.<n>.dns_bypass.status=enabled
	    wireless.<n>.dns_bypass.servers=<ip>,<ip>      (Manual only)

	and only to a device claiming fw3_caps 0x8 (hyFnQ.supportsDnsAssistance).
	openUF claims it only when conf.lua's dns_assistance is on AND dnsmasq is
	installed (M.supported), so a default install is untouched.

	WHAT STOCK DOES IS NOT KNOWN. The U6/U7 firmware is opaque, so the
	behaviour below is openUF's reading of that tooltip, not a copy:

	- a private dnsmasq (own conf, own port, own pid file) caches and forwards;
	- `strict-order`: it asks the AP's own resolver first and moves to the next
	  server only when that one fails or times out. The next servers are the
	  two the controller pushed (Manual), or 1.1.1.1 and 8.8.8.8 (Auto, openUF's
	  choice -- the controller names none);
	- a client's query for the AP's resolver is steered to that dnsmasq.

	THE STEERING needs no NAT and no conntrack, because neither is there: the
	Office AP's kernel has no NAT chain type at all, and bridged frames never
	reach the ip hooks (no br_netfilter). It is a stateless rewrite in the
	bridge family, proved on that AP 2026-12-19 for UDP and TCP:

	  prerouting  iifname <vap>, ip daddr <resolver>, port 53
	              -> ether daddr <bridge mac>, pkttype host (the frame is for
	                 the AP now), ip daddr <AP ip>, dport <PORT>
	  output      ip saddr <AP ip>, sport <PORT>
	              -> ip saddr <resolver>, sport 53 (the client sees its own
	                 resolver answer)

	nft fixes the IP and L4 checksums itself. With no conntrack the reply
	rewrite has to know which resolver the client asked, so exactly ONE is
	intercepted: the first nameserver in the AP's own resolv.conf (the
	gateway). A query to any other resolver (a hardcoded 8.8.8.8, DoH, DoT,
	IPv6) passes untouched, and so does everything from a client whose DHCP
	DNS is not that resolver.

	SCOPE. One bridge, the one holding the AP's IPv4 address. A WLAN on a VLAN
	bridge has no address on the AP, so the redirected packet has no L3 path
	back; such a WLAN is named in the log and left alone.

	FAILING OPEN. The rewrite blackholes DNS if the dnsmasq behind it is gone,
	so M.watch (every heartbeat, one /proc read) removes the rules and retries
	the start no more than once a minute. Nothing is steered unless the
	process is running.

	Mechanism mirrors bcfilter.lua: its own `bridge` table, rebuilt from scratch
	in one nft transaction. Needs kmod-nft-bridge only for `meta pkttype`,
	which it already needs for bcfilter.
]]--

local M = {}
local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()

-- Injectable seams.
M._exec       = os.execute
M._read_file  = util.read_file
M._capture    = util.capture
M._now        = os.time
M._exists     = function(path)
	local f = io.open(path, "r")
	if f then f:close() end
	return f ~= nil
end
M._write_file = function(path, s)
	local f = io.open(path, "w")
	if not f then return false end
	f:write(s)
	f:close()
	return true
end
M._remove     = os.remove

local NFT_TABLE  = "bridge openuf_dnsassist"
local DNSMASQ    = "/usr/sbin/dnsmasq"
local PORT       = 5354
local CONF       = "/tmp/openuf-dnsassist.conf"
local PIDFILE    = "/var/run/openuf-dnsassist.pid"
local RESOLVERS  = {"/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto", "/etc/resolv.conf"}
local AUTO_SERVERS = {"1.1.1.1", "8.8.8.8"}
local MAX_BYPASS = 2
local RETRY_SECONDS = 60

M.PORT = PORT
M.opt_in = false

local function log(msg) io.stderr:write("dnsassist: " .. msg .. "\n") end

local _have
-- Whether to claim fw3_caps 0x8: the operator opted in and dnsmasq is
-- installed. Records the answer for reconcile, which has no cfg of its own.
-- The binary probe is cached for the process; installing dnsmasq later needs
-- a restart of openUF, as USAGE.md says.
function M.supported(cfg)
	local on = cfg and cfg.config and cfg.config.dns_assistance == true
	if on then
		if _have == nil then _have = M._exists(DNSMASQ) end
		on = _have
	end
	M.opt_in = on and true or false
	return M.opt_in
end

-- Test hook: forget the cached binary probe.
function M._reset()
	_have = nil
	M.opt_in = false
	M._active, M._cleaned, M._last, M._retry_at = false, false, nil, 0
end

-- The first IPv4 nameserver the AP itself uses (the gateway, on a plain
-- DHCP AP).
function M._resolver()
	for _, path in ipairs(RESOLVERS) do
		local text = M._read_file(path)
		if text then
			for ip in text:gmatch("nameserver%s+(%S+)") do
				if util.is_ipv4(ip) then return ip end
			end
		end
	end
	return nil
end

-- The bridge a VAP is on, that bridge's MAC, and its IPv4 address (nil when it
-- has none, which is the VLAN-bridge case this module does not serve).
local function bridge_of(ifname)
	local br = util.master_of(ifname, M._read_file)
	if not br or not util.valid_ifname(br) then return nil end
	local mac = (M._read_file("/sys/class/net/" .. br .. "/address") or ""):match("^(%S+)")
	if not util.is_mac(mac) then return nil end
	local ip = M._capture("ip -f inet -o addr show dev " .. br):match("inet (%d+%.%d+%.%d+%.%d+)/")
	if not util.is_ipv4(ip) then return nil end
	return br, mac:lower(), ip
end

-- The servers dnsmasq falls back to, after the AP's own resolver: the ones the
-- controller pushed (Manual), first two distinct in WLAN order, else openUF's
-- defaults (Auto).
local function bypass_servers(rules, resolver)
	-- The AP's own resolver is already first in the list, so it is neither
	-- repeated nor counted against the two.
	local out, seen = {}, {[resolver] = true}
	for _, rule in ipairs(rules) do
		for _, s in ipairs(rule.servers or {}) do
			if util.is_ipv4(s) and not seen[s] and #out < MAX_BYPASS then
				seen[s] = true
				out[#out + 1] = s
			end
		end
	end
	if #out == 0 then
		for _, s in ipairs(AUTO_SERVERS) do out[#out + 1] = s end
	end
	return out
end

local function render_conf(ap_ip, servers)
	local lines = {
		"port=" .. PORT,
		"listen-address=" .. ap_ip,
		"bind-interfaces",
		"no-resolv",
		"no-hosts",
		"no-poll",
		"strict-order",
		"cache-size=150",
		"pid-file=" .. PIDFILE,
	}
	for _, s in ipairs(servers) do lines[#lines + 1] = "server=" .. s end
	return table.concat(lines, "\n") .. "\n"
end

local function pid()
	local p = (M._read_file(PIDFILE) or ""):match("^(%d+)")
	return p
end

-- Our dnsmasq is running: the pid file names a live process that is dnsmasq.
local function alive()
	local p = pid()
	if not p then return false end
	local cmd = M._read_file("/proc/" .. p .. "/cmdline")
	return cmd ~= nil and cmd:find("dnsmasq", 1, true) ~= nil
end

local function stop_daemon()
	local p = pid()
	if p then
		-- Waits for the exit, so a restart can bind the port again at once.
		M._exec("kill " .. p .. " 2>/dev/null; i=0; while [ -d /proc/" .. p ..
			" ] && [ $i -lt 5 ]; do sleep 1; i=$((i+1)); done")
	end
	M._remove(PIDFILE)
end

local function start_daemon()
	-- dnsmasq daemonises, so this returns at once; the pid file is written by
	-- the child, hence the one-second grace when it is not there yet.
	M._exec(DNSMASQ .. " --conf-file=" .. CONF ..
		"; [ -s " .. PIDFILE .. " ] || sleep 1")
	return alive()
end

local function teardown()
	util.nft_apply(NFT_TABLE, nil, M._exec)
	stop_daemon()
	M._remove(CONF)
	M._active = false
end

-- Statements for one bridge: every VAP in ifnames, one resolver.
local function nft_statements(ifnames, resolver, br_mac, ap_ip)
	local names = {}
	for _, n in ipairs(ifnames) do names[#names + 1] = '"' .. n .. '"' end
	local iif = "{ " .. table.concat(names, ", ") .. " }"
	local T = NFT_TABLE
	local stmts = {
		"add chain " .. T .. " pre { type filter hook prerouting priority -300; }",
		"add chain " .. T .. " out { type filter hook output priority 0; }",
	}
	for _, l4 in ipairs({"udp", "tcp"}) do
		stmts[#stmts + 1] = "add rule " .. T .. " pre iifname " .. iif .. " ip daddr "
			.. resolver .. " " .. l4 .. " dport 53 ether daddr set " .. br_mac
			.. " meta pkttype set host ip daddr set " .. ap_ip .. " " .. l4
			.. " dport set " .. PORT
		stmts[#stmts + 1] = "add rule " .. T .. " out ip saddr " .. ap_ip .. " " .. l4
			.. " sport " .. PORT .. " ip saddr set " .. resolver .. " " .. l4
			.. " sport set 53"
	end
	return stmts
end

M._active, M._cleaned, M._last, M._retry_at = false, false, nil, 0

-- Make the AP match rules, a list of {ifname = "phy1-ap0", servers = {...}}:
-- one per VAP with DNS Assistance on (servers nil means Auto). Empty or nil
-- tears everything down. The first call of a process also clears what an earlier
-- run left (its conf or pid file say so), since a table left by a crashed run
-- would steer DNS to nothing; a box that never used the feature forks nothing.
-- Returns true when the steering is in place.
function M.reconcile(rules)
	if not M.opt_in or type(rules) ~= "table" then rules = {} end
	M._last = rules

	local group
	for _, rule in ipairs(rules) do
		if not util.valid_ifname(rule.ifname) then
			log(("ignoring odd interface name %q"):format(tostring(rule.ifname)))
		else
			local br, mac, ip = bridge_of(rule.ifname)
			if not br then
				log(rule.ifname .. " is not on a bridge that holds an IPv4 address of this AP "
					.. "(a VLAN WLAN?): DNS Assistance does not apply to it")
			elseif group and group.br ~= br then
				log(rule.ifname .. " is on " .. br .. ", not " .. group.br .. ": only one bridge is served")
			else
				group = group or {br = br, mac = mac, ip = ip, ifnames = {}, rules = {}}
				group.ifnames[#group.ifnames + 1] = rule.ifname
				group.rules[#group.rules + 1] = rule
			end
		end
	end

	local resolver = group and M._resolver()
	if group and not resolver then
		log("the AP has no IPv4 nameserver to stand in for; DNS Assistance stays off")
	end
	if not (group and resolver) then
		-- A first call has to clear what a crashed or opted-out earlier run
		-- left (its conf or pid file say there is something), but must not fork
		-- nft for a box that never used the feature.
		if M._active or (not M._cleaned and (M._exists(CONF) or M._exists(PIDFILE))) then
			teardown()
		end
		M._cleaned = true
		return false
	end

	local servers = {resolver}
	for _, s in ipairs(bypass_servers(group.rules, resolver)) do
		servers[#servers + 1] = s
	end
	local conf = render_conf(group.ip, servers)
	local changed = M._read_file(CONF) ~= conf
	if changed then
		stop_daemon()
		if not M._write_file(CONF, conf) then
			log("cannot write " .. CONF)
			teardown()
			return false
		end
	end
	if (changed or not alive()) and not start_daemon() then
		log("dnsmasq did not start; DNS Assistance stays off (is " .. DNSMASQ .. " installed?)")
		teardown()
		M._cleaned = true
		M._retry_at = M._now() + RETRY_SECONDS
		return false
	end

	local ok, failed = util.nft_apply(NFT_TABLE,
		nft_statements(group.ifnames, resolver, group.mac, group.ip), M._exec)
	if not ok then
		for i, bad in pairs(failed) do
			if bad then log("nft rejected statement " .. i .. " -- install kmod-nft-bridge") break end
		end
		teardown()
		M._cleaned = true
		M._retry_at = M._now() + RETRY_SECONDS
		return false
	end
	M._active, M._cleaned, M._retry_at = true, true, 0
	return true
end

-- Heartbeat check, one /proc read while steering is on and nothing otherwise:
-- a dead dnsmasq behind the rules would blackhole DNS, so remove them (and
-- retry at most once a minute). Returns true when it acted.
function M.watch()
	if not M._active then
		-- Only a start or an nft failure arms the retry; a WLAN this module
		-- does not serve (a VLAN bridge) must not make it fork every minute.
		if M._retry_at > 0 and M._last and M._now() >= M._retry_at then
			M._retry_at = M._now() + RETRY_SECONDS
			return M.reconcile(M._last)
		end
		return false
	end
	if alive() then return false end
	log("dnsmasq is gone; removing the redirect and restarting it")
	util.nft_apply(NFT_TABLE, nil, M._exec)
	M._active = false
	M._retry_at = M._now() + RETRY_SECONDS
	M.reconcile(M._last or {})
	return true
end

-- One instance per process: inform.lua records the opt-in on it, and
-- ucihelper.lua (which loads its siblings by path) must reconcile the same one.
package.loaded["openuf.dnsassist"] = M
return M
