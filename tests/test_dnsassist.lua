-- Tests for openuf/dnsassist.lua ("DNS Assistance": a private dnsmasq plus a
-- stateless bridge-family steering of one resolver's queries to it). The nft
-- shape was proved on a real AX3000T (kernel 6.12, nftables 1.1.6) on
-- 2026-12-19: UDP and TCP, first query forwarded, repeat answered from cache.
-- Run from project root: lua tests/run_tests.lua

local util = dofile("openuf/util.lua")
package.loaded["openuf.util"] = util
local da = dofile("openuf/dnsassist.lua")

local AP_IP, BR_MAC, RESOLVER = "192.0.2.4", "00:00:5e:00:53:01", "192.0.2.1"
local CONF, PIDFILE = "/tmp/openuf-dnsassist.conf", "/var/run/openuf-dnsassist.pid"

-- A device: files by path, ifname -> bridge, and what the commands did.
local function with_device(opts, fn)
	opts = opts or {}
	local files = {
		["/tmp/resolv.conf.d/resolv.conf.auto"] = opts.resolv or ("nameserver " .. RESOLVER .. "\n"),
	}
	local masters = opts.masters or {["phy1-ap0"] = "br-lan", ["phy0-ap0"] = "br-lan"}
	for ifn, br in pairs(masters) do
		files["/sys/class/net/" .. ifn .. "/master/uevent"] = "INTERFACE=" .. br .. "\n"
		files["/sys/class/net/" .. br .. "/address"] = BR_MAC .. "\n"
	end
	local state = {files = files, cmds = {}, alive = false, starts = 0, kills = 0, now = 1000}
	local saved = {}
	for _, k in ipairs({"_exec", "_read_file", "_capture", "_now", "_exists", "_write_file", "_remove"}) do
		saved[k] = da[k]
	end
	local nft_exec, nft = fake_nft(opts.nft_fail)
	state.nft = nft
	da._read_file = function(p) return state.files[p] end
	da._write_file = function(p, s) state.files[p] = s return true end
	da._remove = function(p) state.files[p] = nil return true end
	da._exists = function(p)
		if p == "/usr/sbin/dnsmasq" then return opts.have_dnsmasq ~= false end
		return state.files[p] ~= nil
	end
	da._now = function() return state.now end
	da._capture = function(cmd)
		if cmd:find("ip -f inet -o addr show dev ", 1, true) then
			local br = cmd:match("dev (%S+)$")
			if opts.no_ip and opts.no_ip[br] then return "" end
			return "2: " .. br .. "    inet " .. AP_IP .. "/24 brd 192.0.2.255 scope global " .. br .. "\n"
		end
		return ""
	end
	da._exec = function(cmd)
		if cmd:match("^nft %-f") then return nft_exec(cmd) end
		state.cmds[#state.cmds + 1] = cmd
		if cmd:find("/usr/sbin/dnsmasq", 1, true) then
			state.starts = state.starts + 1
			if not opts.start_fails then
				state.alive = true
				state.files[PIDFILE] = "4242\n"
				state.files["/proc/4242/cmdline"] = "dnsmasq\0--conf-file=" .. CONF .. "\0"
			end
		elseif cmd:match("^kill ") then
			state.kills = state.kills + 1
			state.alive = false
			state.files["/proc/4242/cmdline"] = nil
		end
		return 0
	end
	da._reset()
	da.opt_in = opts.opt_in ~= false
	local ok, err = pcall(fn, state)
	for k, v in pairs(saved) do da[k] = v end
	da._reset()
	if not ok then error(err, 0) end
end

local function with_stderr(fn)
	local orig, buf = io.stderr, {}
	io.stderr = {write = function(_, ...)
		for _, v in ipairs({...}) do buf[#buf + 1] = tostring(v) end
	end}
	local ok, err = pcall(fn)
	io.stderr = orig
	if not ok then error(err, 0) end
	return table.concat(buf)
end

local function nft_text(state)
	return table.concat(state.nft.cmds, "\n")
end

return {
	{
		name = "dnsassist: supported only when opted in AND dnsmasq is installed",
		fn = function()
			with_device({have_dnsmasq = true}, function()
				assert_false(da.supported({config = {}}), "default off")
				assert_false(da.supported({config = {dns_assistance = false}}), "explicit off")
				assert_false(da.supported(nil), "no cfg")
				assert_true(da.supported({config = {dns_assistance = true}}), "opted in")
				assert_true(da.opt_in, "recorded for reconcile")
			end)
			with_device({have_dnsmasq = false}, function()
				assert_false(da.supported({config = {dns_assistance = true}}), "no binary")
				assert_false(da.opt_in, "so not recorded as on")
			end)
		end
	},
	{
		name = "dnsassist: reconcile writes the conf, starts dnsmasq, then installs the rewrite",
		fn = function()
			with_device({}, function(st)
				assert_true(da.reconcile({{ifname = "phy1-ap0"}, {ifname = "phy0-ap0"}}), "in place")
				local conf = st.files[CONF]
				assert_contains(conf, "port=5354\n", "private port")
				assert_contains(conf, "listen-address=" .. AP_IP .. "\n", "bound to the AP's address")
				assert_contains(conf, "strict-order\n", "own resolver first, others on failure")
				assert_contains(conf, "no-resolv\n", "ignores the AP's resolv.conf itself")
				assert_contains(conf, "pid-file=" .. PIDFILE .. "\n", "own pid file")
				-- Resolver first, then the Auto defaults.
				assert_contains(conf, "server=" .. RESOLVER .. "\nserver=1.1.1.1\nserver=8.8.8.8\n", "server order")
				assert_eq(st.starts, 1, "one dnsmasq")
				local nft = nft_text(st)
				assert_contains(nft, "add table bridge openuf_dnsassist", "own table")
				assert_contains(nft, "type filter hook prerouting priority -300", "ahead of the bridge")
				assert_contains(nft, 'iifname { "phy1-ap0", "phy0-ap0" } ip daddr ' .. RESOLVER
					.. " udp dport 53 ether daddr set " .. BR_MAC
					.. " meta pkttype set host ip daddr set " .. AP_IP .. " udp dport set 5354", "udp steer")
				assert_contains(nft, "tcp dport 53 ether daddr set", "tcp steer")
				assert_contains(nft, "out ip saddr " .. AP_IP .. " udp sport 5354 ip saddr set "
					.. RESOLVER .. " udp sport set 53", "udp reply")
				assert_contains(nft, "out ip saddr " .. AP_IP .. " tcp sport 5354 ip saddr set "
					.. RESOLVER .. " tcp sport set 53", "tcp reply")
			end)
		end
	},
	{
		name = "dnsassist: the daemon is up before the first steering rule exists",
		fn = function()
			with_device({}, function(st)
				local order = {}
				local exec = da._exec
				da._exec = function(cmd)
					order[#order + 1] = cmd:find("dnsmasq", 1, true) and "start"
						or (cmd:match("^nft %-f") and "nft" or "other")
					return exec(cmd)
				end
				da.reconcile({{ifname = "phy1-ap0"}})
				local first_start, first_nft
				for i, o in ipairs(order) do
					if o == "start" and not first_start then first_start = i end
					if o == "nft" and not first_nft then first_nft = i end
				end
				assert_true(first_start and first_nft and first_start < first_nft,
					"a steer with nothing behind it blackholes DNS")
			end)
		end
	},
	{
		name = "dnsassist: Manual servers replace the Auto defaults, at most two, no duplicates",
		fn = function()
			with_device({}, function(st)
				da.reconcile({
					{ifname = "phy1-ap0", servers = {"198.51.100.7", RESOLVER}},
					{ifname = "phy0-ap0", servers = {"198.51.100.8", "198.51.100.9"}},
				})
				local conf = st.files[CONF]
				assert_contains(conf, "server=" .. RESOLVER .. "\nserver=198.51.100.7\nserver=198.51.100.8\n", "first two distinct")
				assert_false(conf:find("1.1.1.1", 1, true) ~= nil, "no Auto default alongside Manual")
				assert_false(conf:find("198.51.100.9", 1, true) ~= nil, "third dropped")
				local _, n = conf:gsub("server=" .. RESOLVER:gsub("%.", "%%."), "")
				assert_eq(n, 1, "the AP's own resolver is listed once")
			end)
		end
	},
	{
		name = "dnsassist: an unchanged reconcile restarts nothing and rewrites no file",
		fn = function()
			with_device({}, function(st)
				da.reconcile({{ifname = "phy1-ap0"}})
				local starts, kills = st.starts, st.kills
				local writes = 0
				local w = da._write_file
				da._write_file = function(p, s) writes = writes + 1 return w(p, s) end
				assert_true(da.reconcile({{ifname = "phy1-ap0"}}), "still in place")
				assert_eq(st.starts, starts, "no second dnsmasq")
				assert_eq(st.kills, kills, "nothing killed")
				assert_eq(writes, 0, "no flash-or-tmpfs rewrite")
			end)
		end
	},
	{
		name = "dnsassist: a changed server list restarts dnsmasq before rebinding the port",
		fn = function()
			with_device({}, function(st)
				da.reconcile({{ifname = "phy1-ap0"}})
				da.reconcile({{ifname = "phy1-ap0", servers = {"198.51.100.7"}}})
				assert_eq(st.starts, 2, "restarted")
				assert_eq(st.kills, 1, "the old one was stopped")
				assert_contains(st.files[CONF], "server=198.51.100.7", "new list")
			end)
		end
	},
	{
		name = "dnsassist: no WLAN asking tears the table, the daemon and the conf down",
		fn = function()
			with_device({}, function(st)
				da.reconcile({{ifname = "phy1-ap0"}})
				assert_true(da._active, "active")
				assert_false(da.reconcile({}), "off")
				assert_false(da._active, "inactive")
				assert_nil(st.files[CONF], "conf removed")
				assert_nil(st.files[PIDFILE], "pid file removed")
				assert_false(st.alive, "dnsmasq stopped")
				assert_contains(st.nft.cmds[#st.nft.cmds] or "", "delete table bridge openuf_dnsassist", "table deleted")
			end)
		end
	},
	{
		name = "dnsassist: a box that never used the feature forks nothing, a stale one is cleared once",
		fn = function()
			with_device({}, function(st)
				da.reconcile({})
				da.reconcile(nil)
				assert_eq(st.nft.runs, 0, "nothing to clear, so no nft fork, now or per heartbeat")
			end)
			-- A crashed or opted-out earlier run left its conf (and table) behind.
			with_device({}, function(st)
				st.files[CONF] = "port=5354\n"
				da.reconcile({})
				assert_eq(st.nft.runs, 1, "the first call deletes the stale table")
				assert_nil(st.files[CONF], "and the conf")
				da.reconcile({})
				assert_eq(st.nft.runs, 1, "and only once")
			end)
		end
	},
	{
		name = "dnsassist: without the opt-in nothing is steered even if rules arrive",
		fn = function()
			with_device({opt_in = false}, function(st)
				assert_false(da.reconcile({{ifname = "phy1-ap0"}}), "refused")
				assert_eq(st.starts, 0, "no daemon")
				assert_nil(st.files[CONF], "no conf")
			end)
		end
	},
	{
		name = "dnsassist: a WLAN on a bridge with no IPv4 address is named and left alone",
		fn = function()
			with_device({masters = {["phy1-ap0"] = "br-lan", ["phy1-ap1"] = "br-openuf10"},
				no_ip = {["br-openuf10"] = true}}, function(st)
				local err = with_stderr(function()
					assert_true(da.reconcile({{ifname = "phy1-ap0"}, {ifname = "phy1-ap1"}}), "the served one works")
				end)
				assert_contains(err, "phy1-ap1", "named")
				assert_contains(err, "VLAN", "with the reason")
				assert_false(nft_text(st):find("phy1-ap1", 1, true) ~= nil, "no rule for it")
			end)
		end
	},
	{
		name = "dnsassist: a second bridge is refused with a log, not half-served",
		fn = function()
			with_device({masters = {["phy1-ap0"] = "br-lan", ["phy1-ap1"] = "br-iot"}}, function(st)
				local err = with_stderr(function()
					da.reconcile({{ifname = "phy1-ap0"}, {ifname = "phy1-ap1"}})
				end)
				assert_contains(err, "only one bridge", "said so")
				assert_false(nft_text(st):find("phy1-ap1", 1, true) ~= nil, "only the first bridge")
			end)
		end
	},
	{
		name = "dnsassist: no IPv4 nameserver means no steering, and says why",
		fn = function()
			with_device({resolv = "nameserver 2001:db8::1\n"}, function(st)
				local err = with_stderr(function()
					assert_false(da.reconcile({{ifname = "phy1-ap0"}}), "off")
				end)
				assert_contains(err, "no IPv4 nameserver", "reason")
				assert_eq(st.starts, 0, "no daemon")
			end)
		end
	},
	{
		name = "dnsassist: an odd interface name never reaches an nft line",
		fn = function()
			with_device({}, function(st)
				local err = with_stderr(function()
					da.reconcile({{ifname = 'x" drop #'}, {ifname = "phy1-ap0"}})
				end)
				assert_contains(err, "odd interface name", "logged")
				assert_false(nft_text(st):find("drop #", 1, true) ~= nil, "not spliced")
			end)
		end
	},
	{
		name = "dnsassist: a dnsmasq that will not start leaves no rule behind",
		fn = function()
			with_device({start_fails = true}, function(st)
				local err = with_stderr(function()
					assert_false(da.reconcile({{ifname = "phy1-ap0"}}), "off")
				end)
				assert_contains(err, "did not start", "logged")
				assert_false(nft_text(st):find("pkttype set host", 1, true) ~= nil, "no steering to nothing")
				assert_nil(st.files[CONF], "conf removed")
			end)
		end
	},
	{
		name = "dnsassist: an nft rejection tears the daemon down and says which package",
		fn = function()
			with_device({nft_fail = function(l) return l:find("pkttype set host", 1, true) ~= nil end}, function(st)
				local err = with_stderr(function()
					assert_false(da.reconcile({{ifname = "phy1-ap0"}}), "off")
				end)
				assert_contains(err, "kmod-nft-bridge", "names the fix")
				assert_false(da._active, "inactive")
				assert_false(st.alive, "daemon stopped")
			end)
		end
	},
	{
		name = "dnsassist: watch is free while idle and fails open when dnsmasq dies",
		fn = function()
			with_device({}, function(st)
				assert_false(da.watch(), "idle: nothing to do")
				da.reconcile({{ifname = "phy1-ap0"}})
				assert_false(da.watch(), "healthy: nothing to do")
				-- dnsmasq dies behind the rules.
				st.files["/proc/4242/cmdline"] = nil
				st.alive = false
				local runs = st.nft.runs
				local err = with_stderr(function() assert_true(da.watch(), "acted") end)
				assert_contains(err, "dnsmasq is gone", "logged")
				assert_true(st.nft.runs > runs, "the redirect was removed first")
				assert_true(da._active, "then restarted and steering again")
				assert_eq(st.starts, 2, "one restart")
			end)
		end
	},
	{
		name = "dnsassist: a failed restart retries no more than once a minute",
		fn = function()
			with_device({start_fails = true}, function(st)
				with_stderr(function() da.reconcile({{ifname = "phy1-ap0"}}) end)
				local starts = st.starts
				assert_false(da.watch(), "too soon")
				assert_eq(st.starts, starts, "no start inside the minute")
				st.now = st.now + 61
				with_stderr(function() da.watch() end)
				assert_eq(st.starts, starts + 1, "one retry after it")
			end)
		end
	},
	{
		name = "dnsassist: a WLAN this module does not serve never arms the retry",
		fn = function()
			with_device({masters = {["phy1-ap1"] = "br-openuf10"}, no_ip = {["br-openuf10"] = true}}, function(st)
				with_stderr(function() da.reconcile({{ifname = "phy1-ap1"}}) end)
				local runs = st.nft.runs
				st.now = st.now + 600
				assert_false(da.watch(), "nothing to retry")
				assert_eq(st.nft.runs, runs, "and no fork")
			end)
		end
	},
}
