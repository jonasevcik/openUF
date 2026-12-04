-- Tests for openuf/netconfig.lua (IP Settings: DHCP/Static network config).
-- Run from project root: lua tests/run_tests.lua

local netconfig = dofile("openuf/netconfig.lua")
-- No test reads the host's own sysfs: every interface has no master unless a
-- test says otherwise.
netconfig._read_file = function() return nil end

-- Runs fn(cmds) with eth0 a port of `master`; exec answers `rc` (default true).
local function with_master(master, fn, rc)
	local o_read, o_exec = netconfig._read_file, netconfig._exec
	local cmds = {}
	netconfig._read_file = function(path)
		if path == "/sys/class/net/eth0/master/uevent" and master then
			return "DEVTYPE=bridge\nINTERFACE=" .. master .. "\nIFINDEX=7\n"
		end
		return nil
	end
	netconfig._exec = function(c)
		cmds[#cmds + 1] = c
		if rc == nil then return true end
		return rc
	end
	local ok, err = pcall(fn, cmds)
	netconfig._read_file, netconfig._exec = o_read, o_exec
	if not ok then error(err, 0) end
end

local function with_capture(fn)
	local cmds = {}
	local orig = netconfig._exec
	netconfig._exec = function(cmd)
		cmds[#cmds + 1] = cmd
		return true
	end
	fn(cmds)
	netconfig._exec = orig
end

-- Minimal in-memory UCI cursor: one `network` package, sections by name.
-- refuse: commit answers false and a message, as libuci does for a write it
-- cannot make (a full overlay, a read-only /etc/config).
local function mock_uci(lan, refuse)
	local secs = {}
	if lan then
		lan[".name"], lan[".type"] = "lan", "interface"
		secs.lan = lan
	end
	local commits = 0
	local cursor = {}
	function cursor:foreach(config, stype, fn)
		for _, s in pairs(secs) do
			if s[".type"] == stype then fn(s) end
		end
	end
	function cursor:set(config, section, opt, val)
		if not section:match("^[%w_]+$") then error("bad section name " .. section) end
		secs[section][opt] = val
	end
	function cursor:delete(config, section, opt) secs[section][opt] = nil end
	function cursor:commit()
		if refuse then return false, "I/O error" end
		commits = commits + 1
		return true
	end
	return {mock = {cursor = function() return cursor end}, secs = secs,
		commits = function() return commits end}
end

local function with_uci(lan, fn, refuse)
	local m = mock_uci(lan, refuse)
	local orig_uci, orig_exec = netconfig._uci, netconfig._exec
	local cmds = {}
	netconfig._uci = m.mock
	netconfig._exec = function(c) cmds[#cmds + 1] = c; return true end
	local ok, err = pcall(fn, m, cmds)
	netconfig._uci, netconfig._exec = orig_uci, orig_exec
	if not ok then error(err, 0) end
end

return {
	{
		name = "netconfig: netmask_to_prefix converts common netmasks",
		fn = function()
			assert_eq(netconfig.netmask_to_prefix("255.255.255.0"), 24, "/24")
			assert_eq(netconfig.netmask_to_prefix("255.255.255.128"), 25, "/25")
			assert_eq(netconfig.netmask_to_prefix("255.255.0.0"), 16, "/16")
			assert_eq(netconfig.netmask_to_prefix("255.255.255.255"), 32, "/32")
		end
	},
	{
		name = "netconfig: netmask_to_prefix defaults to 24 for nil/malformed input",
		fn = function()
			assert_eq(netconfig.netmask_to_prefix(nil), 24, "nil defaults to /24")
			assert_eq(netconfig.netmask_to_prefix("not-a-netmask"), 24, "malformed defaults to /24")
		end
	},
	{
		name = "netconfig: apply_static returns false without iface or ip",
		fn = function()
			assert_false(netconfig.apply_static(nil, "10.0.0.5", "255.255.255.0"), "no-op without iface")
			assert_false(netconfig.apply_static("eth0", nil, "255.255.255.0"), "no-op without ip")
			assert_false(netconfig.apply_static("eth0", "0.0.0.0", "255.255.255.0"), "no-op for 0.0.0.0")
		end
	},
	{
		name = "netconfig: apply_static flushes and adds the address with correct prefix",
		fn = function()
			with_capture(function(cmds)
				local ok = netconfig.apply_static("eth0", "172.19.0.50", "255.255.255.0", "172.19.0.1")
				assert_true(ok, "apply_static returns true")
				assert_eq(#cmds, 3, "three shell commands")
				assert_contains(cmds[1], "ip addr flush dev eth0", "flush existing address")
				assert_contains(cmds[2], "ip addr add 172.19.0.50/24 dev eth0", "add static address with /24")
				assert_contains(cmds[3], "ip route replace default via 172.19.0.1", "set default route")
			end)
		end
	},
	{
		name = "netconfig: apply_static skips the route command without a gateway",
		fn = function()
			with_capture(function(cmds)
				netconfig.apply_static("eth0", "172.19.0.50", "255.255.255.0", nil)
				assert_eq(#cmds, 2, "no route command without gateway")
			end)
		end
	},
	{
		name = "netconfig: apply_static skips the route command for gateway 0.0.0.0",
		fn = function()
			with_capture(function(cmds)
				netconfig.apply_static("eth0", "172.19.0.50", "255.255.255.0", "0.0.0.0")
				assert_eq(#cmds, 2, "no route command for 0.0.0.0 gateway")
			end)
		end
	},
	{
		name = "netconfig: apply_dns writes nameservers in controller order",
		fn = function()
			with_capture(function(cmds)
				local ok = netconfig.apply_dns({"192.168.1.1", "8.8.8.8"})
				assert_true(ok, "apply_dns returns true")
				assert_eq(#cmds, 1, "one shell command")
				assert_contains(cmds[1], "'nameserver 192.168.1.1' 'nameserver 8.8.8.8'",
					"both servers, primary first")
				assert_contains(cmds[1], "> /etc/resolv.conf", "writes resolv.conf")
			end)
		end
	},
	{
		name = "netconfig: apply_dns is a no-op for nil/empty input",
		fn = function()
			with_capture(function(cmds)
				-- The controller omitting nameservers must never blank out
				-- working resolution.
				assert_false(netconfig.apply_dns(nil), "nil is a no-op")
				assert_false(netconfig.apply_dns({}), "empty list is a no-op")
				assert_eq(#cmds, 0, "no shell command issued")
			end)
		end
	},
	{
		name = "netconfig: apply_dns drops non-IPv4 entries rather than shelling them out",
		fn = function()
			with_capture(function(cmds)
				-- These values come straight off the wire and are interpolated
				-- into a shell command, so they must never reach it.
				assert_false(netconfig.apply_dns({"'; touch /tmp/pwned; '"}),
					"injection attempt rejected")
				assert_false(netconfig.apply_dns({"999.1.1.1"}), "out-of-range octet rejected")
				assert_false(netconfig.apply_dns({"not-an-ip"}), "garbage rejected")
				assert_eq(#cmds, 0, "no shell command issued")

				netconfig.apply_dns({"192.168.1.1", "nope"})
				assert_eq(#cmds, 1, "valid entry still applied")
				assert_contains(cmds[1], "'nameserver 192.168.1.1'", "valid server kept")
				assert_nil(cmds[1]:find("nope", 1, true), "invalid server dropped")
			end)
		end
	},
	{
		name = "netconfig: apply_static applies DNS alongside the address",
		fn = function()
			with_capture(function(cmds)
				netconfig.apply_static("eth0", "172.19.0.50", "255.255.255.0",
					"172.19.0.1", {"172.19.0.1"})
				assert_eq(#cmds, 4, "flush, add, route, resolv.conf")
				assert_contains(cmds[4], "'nameserver 172.19.0.1'", "DNS written last")
			end)
		end
	},
	{
		name = "netconfig: apply_static without DNS leaves resolv.conf alone",
		fn = function()
			with_capture(function(cmds)
				netconfig.apply_static("eth0", "172.19.0.50", "255.255.255.0", "172.19.0.1")
				assert_eq(#cmds, 3, "no resolv.conf write without DNS servers")
			end)
		end
	},
	{
		name = "netconfig: apply_dhcp returns false without iface",
		fn = function()
			assert_false(netconfig.apply_dhcp(nil), "no-op without iface")
		end
	},
	{
		name = "netconfig: apply_dhcp flushes the address and invokes udhcpc",
		fn = function()
			with_capture(function(cmds)
				local ok = netconfig.apply_dhcp("eth0")
				assert_true(ok, "apply_dhcp returns true")
				assert_eq(#cmds, 2, "two shell commands")
				assert_contains(cmds[1], "ip addr flush dev eth0", "flush existing address")
				assert_contains(cmds[2], "udhcpc -i eth0", "invoke udhcpc on the right interface")
			end)
		end
	},
	{
		name = "netconfig: apply_static refuses a malformed address rather than half-applying",
		fn = function()
			-- ip and gateway come off the wire and go into an `ip addr` /
			-- `ip route` command line -- and before adoption that wire is
			-- plain HTTP under the well-known default key. apply_dns already
			-- had this rule; the address half did not. Refused WHOLE: an
			-- address with no route is not what was asked for.
			local orig = netconfig._exec
			local cmds = {}
			netconfig._exec = function(c) cmds[#cmds + 1] = c; return true end

			assert_false(netconfig.apply_static("br-lan", "10.0.0.5; reboot", "255.255.255.0", "10.0.0.1"),
				"an injected command in the address is refused")
			assert_false(netconfig.apply_static("br-lan", "10.0.0.5", "255.255.255.0", "10.0.0.1; reboot"),
				"and so is one in the gateway")
			assert_eq(#cmds, 0, "and neither ran anything at all")

			assert_true(netconfig.apply_static("br-lan", "10.0.0.5", "255.255.255.0", "10.0.0.1"),
				"a well-formed push still applies")
			assert_true(#cmds > 0, "and does run")
			netconfig._exec = orig
		end
	},
	{
		name = "netconfig: static push on a dhcp lan sets proto=static in UCI and reloads, no ip commands",
		fn = function()
			with_uci({proto = "dhcp"}, function(m, cmds)
				assert_true(netconfig.apply_static("eth0", "192.0.2.50", "255.255.255.0",
					"192.0.2.1", {"192.0.2.1", "192.0.2.2"}), "applied")
				local lan = m.secs.lan
				assert_eq(lan.proto, "static", "proto flipped, so netifd stops its DHCP client")
				assert_eq(lan.ipaddr, "192.0.2.50", "address")
				assert_eq(lan.netmask, "255.255.255.0", "netmask")
				assert_eq(lan.gateway, "192.0.2.1", "gateway")
				assert_eq(#lan.dns, 2, "both nameservers as a list")
				assert_eq(m.commits(), 1, "one commit")
				assert_eq(#cmds, 1, "exactly one command")
				assert_contains(cmds[1], "/etc/init.d/network reload", "netifd re-reads the config")
			end)
		end
	},
	{
		name = "netconfig: a static push that matches UCI writes, commits and reloads nothing",
		fn = function()
			with_uci({proto = "static", ipaddr = "192.0.2.50", netmask = "255.255.255.0",
					gateway = "192.0.2.1", dns = {"192.0.2.1"}}, function(m, cmds)
				assert_true(netconfig.apply_static("eth0", "192.0.2.50", "255.255.255.0",
					"192.0.2.1", {"192.0.2.1"}), "still reports applied")
				assert_eq(m.commits(), 0, "no flash write")
				assert_eq(#cmds, 0, "no reload")
			end)
		end
	},
	{
		name = "netconfig: a changed static push rewrites UCI once; a missing gateway or dns is removed",
		fn = function()
			with_uci({proto = "static", ipaddr = "192.0.2.50", netmask = "255.255.255.0",
					gateway = "192.0.2.1", dns = {"192.0.2.1"}}, function(m, cmds)
				netconfig.apply_static("eth0", "192.0.2.60", "255.255.255.0", nil, nil)
				assert_eq(m.secs.lan.ipaddr, "192.0.2.60", "new address")
				assert_nil(m.secs.lan.gateway, "gateway option removed, not left stale")
				assert_nil(m.secs.lan.dns, "dns option removed")
				assert_eq(m.commits(), 1, "one commit")
				assert_eq(#cmds, 1, "one reload")
			end)
		end
	},
	{
		name = "netconfig: a CIDR ipaddr in UCI is rewritten to address plus netmask",
		fn = function()
			with_uci({proto = "static", ipaddr = "192.0.2.50/24"}, function(m)
				netconfig.apply_static("eth0", "192.0.2.50", "255.255.255.0", nil, nil)
				assert_eq(m.secs.lan.ipaddr, "192.0.2.50", "plain address")
				assert_eq(m.secs.lan.netmask, "255.255.255.0", "netmask option")
				assert_eq(m.commits(), 1, "rewritten")
			end)
		end
	},
	{
		name = "netconfig: UCI path is refused for a lan that is neither dhcp nor static, or absent: falls back to ip",
		fn = function()
			for _, lan in ipairs({{proto = "pppoe"}, false}) do
				with_uci(lan or nil, function(m, cmds)
					assert_true(netconfig.apply_static("eth0", "192.0.2.50", "255.255.255.0", "192.0.2.1"),
						"applied live")
					assert_contains(cmds[1], "ip addr flush dev eth0", "live path")
					assert_eq(m.commits(), 0, "UCI untouched")
				end)
			end
		end
	},
	{
		name = "netconfig: revert to dhcp restores proto=dhcp, drops the static options, reloads once",
		fn = function()
			with_uci({proto = "static", ipaddr = "192.0.2.50", netmask = "255.255.255.0",
					gateway = "192.0.2.1", dns = {"192.0.2.1"}}, function(m, cmds)
				assert_true(netconfig.apply_dhcp("eth0"), "applied")
				local lan = m.secs.lan
				assert_eq(lan.proto, "dhcp", "netifd starts its DHCP client again")
				assert_nil(lan.ipaddr, "address gone")
				assert_nil(lan.netmask, "netmask gone")
				assert_nil(lan.gateway, "gateway gone")
				assert_nil(lan.dns, "dns gone")
				assert_eq(m.commits(), 1, "one commit")
				assert_eq(#cmds, 1, "one command")
				assert_contains(cmds[1], "/etc/init.d/network reload", "reload, not a one-shot udhcpc")
			end)
		end
	},
	{
		name = "netconfig: dhcp push on a lan that is already dhcp writes nothing",
		fn = function()
			with_uci({proto = "dhcp"}, function(m, cmds)
				assert_true(netconfig.apply_dhcp("eth0"), "ok")
				assert_eq(m.commits(), 0, "no commit")
				assert_eq(#cmds, 0, "no command")
			end)
		end
	},
	{
		name = "netconfig: ip fallback puts the address on the port's bridge, not the port",
		fn = function()
			-- An address on a bridge port is never answered: the bridge owns
			-- the traffic. lan_cpueth names the port on most board maps.
			with_master("br-lan", function(cmds)
				assert_true(netconfig.apply_static("eth0", "192.0.2.10", "255.255.255.0", "192.0.2.1"),
					"applied")
				assert_eq(cmds[1], "ip addr flush dev br-lan 2>/dev/null", "flush the bridge")
				assert_eq(cmds[2], "ip addr add 192.0.2.10/24 dev br-lan 2>/dev/null", "add on the bridge")
			end)
			with_master("br-lan", function(cmds)
				assert_true(netconfig.apply_dhcp("eth0"), "dhcp")
				assert_eq(cmds[1], "ip addr flush dev br-lan 2>/dev/null", "dhcp: flush the bridge")
				assert_eq(cmds[2], "udhcpc -i br-lan -n -q 2>/dev/null", "dhcp: lease on the bridge")
			end)
			with_master(nil, function(cmds)
				netconfig.apply_static("br-lan", "192.0.2.10", "255.255.255.0")
				assert_eq(cmds[2], "ip addr add 192.0.2.10/24 dev br-lan 2>/dev/null",
					"no master: the interface as named")
			end)
		end
	},
	{
		name = "netconfig: a master or interface name that is not one never reaches a command",
		fn = function()
			with_master("br-lan;reboot", function(cmds)
				netconfig.apply_static("eth0", "192.0.2.10", "255.255.255.0")
				assert_eq(cmds[2], "ip addr add 192.0.2.10/24 dev eth0 2>/dev/null",
					"a bad master name is ignored")
			end)
			with_master(nil, function(cmds)
				assert_false(netconfig.apply_static("eth0;reboot", "192.0.2.10", "255.255.255.0"),
					"static refused")
				assert_false(netconfig.apply_dhcp("-eth0"), "dhcp refused")
				assert_eq(#cmds, 0, "nothing ran")
			end)
		end
	},
	{
		name = "netconfig: an address the kernel refuses is not applied",
		fn = function()
			with_master(nil, function(cmds)
				assert_false(netconfig.apply_static("eth0", "192.0.2.10", "255.255.255.0", "192.0.2.1"),
					"ip addr add failed")
				assert_eq(#cmds, 2, "no route or resolver after a failed address")
			end, 2)
		end
	},
	{
		name = "netconfig: a refused UCI commit is not applied and does not fall back to ip",
		fn = function()
			-- netifd still runs the old lan; an `ip addr` beside it would fight
			-- netifd's DHCP client and vanish at the next reboot.
			with_uci({proto = "dhcp"}, function(m, cmds)
				assert_false(netconfig.apply_static("eth0", "192.0.2.50", "255.255.255.0", "192.0.2.1"),
					"static not applied")
				assert_eq(#cmds, 0, "no reload, no ip commands")
			end, true)
			with_uci({proto = "static", ipaddr = "192.0.2.50", netmask = "255.255.255.0"}, function(m, cmds)
				assert_false(netconfig.apply_dhcp("eth0"), "dhcp not applied")
				assert_eq(#cmds, 0, "no reload, no udhcpc")
			end, true)
		end
	},
}
