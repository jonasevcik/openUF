--[[
	Ubiquiti L2 discovery broadcaster (UDP port 10001).

	Sends a TLV-encoded announce packet to 255.255.255.255 every 10 seconds.
	This makes the device visible in UniFi Discover / UBNT-Discovery before
	and after adoption. The same process answers the discovery requests other
	Ubiquiti tools send to this port, broadcast, unicast or to the IPv4
	multicast group (M.reply_for, M._join_multicast). IPv6 is not served.

	Can be loaded as a module (returns M) or run as a standalone script.
	When run as a script, call M.run(cfg) at the bottom of this file.
]]--


local M = {}
local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()
local bit = util.bit()

-- Discovery destination addresses and port
M.BROADCAST_ADDR = "255.255.255.255"
M.MULTICAST_ADDR = "233.89.188.1"
M.PORT = 10001

-- Appended to the firmware version strings in the discovery packet. One
-- definition: it used to be typed out twice, in build_packet and in the entry
-- point below, and the two could drift.
M.VERSION_SUFFIX = "-openUF-0.2"

-- Packet headers (version byte, command byte). ANNOUNCE is the unsolicited
-- broadcast; the others answer a discovery request (see M.reply_for).
M.HDR_ANNOUNCE      = {0x02, 0x06}
M.HDR_REPLY_V1      = {0x01, 0x00}
M.HDR_REPLY_V2      = {0x02, 0x09}
M.HDR_REPLY_TARGET  = {0x01, 0x04}

-- The same request from the same asker inside this many seconds gets no second
-- reply: the reply is ~100x the probe, so an answering AP is otherwise a UDP
-- reflector. Keyed on asker AND request type, because the UniFi app sends
-- 01 00 00 00 and 02 08 00 00 back to back from one address and port, once a
-- second (captured 2026-10-25), and needs an answer to each.
M.REPLY_MIN_GAP = 0.5

-- TLV type codes for the Ubiquiti discovery protocol
local PKT = {
	HW_ADDR        = 0x01,
	IP_ADDR        = 0x02,
	FWVER_VERBOSE  = 0x03,
	UPTIME         = 0x0a,
	HOSTNAME       = 0x0b,
	PLATFORM       = 0x0c,
	INC_COUNTER    = 0x12,
	HW_ADDR2       = 0x13,
	PLATFORM2      = 0x15,
	FWVER_SHORT    = 0x16,
	FWVER_FACTORY  = 0x1b,
}

-- Build TLV blob for types 0x17–0x1a.
-- 0x17 = IsDefault (1 = unadopted, 0 = adopted) — must reflect actual adoption state.
-- cfg.adopted controls the byte; defaults to unadopted (1) when not set.
local function make_blob_17_1a(adopted)
	return {
		0x17, 0x00, 0x01, adopted and 0x00 or 0x01,
		0x18, 0x00, 0x01, 0x00,
		0x19, 0x00, 0x01, 0x01,
		0x1a, 0x00, 0x01, 0x00,
	}
end

-- Build a complete announce packet as a Lua binary string.
--
-- cfg fields:
--   mac          {byte, ...}  6-element table of MAC bytes
--   ip           {byte, ...}  4-element table of IP bytes
--   hostname     string
--   platform     string       e.g. "U6IW"
--   fw_pre       string       e.g. "U6IW."
--   fw_ver       string       e.g. "6.6.55"
--   fw_buildtime string       e.g. "230801.1200"
--   fw_factoryver string      e.g. "6.5.28"
--   version_suffix string     appended after fw_ver in verbose/short strings
--   uptime       number       seconds since boot
--   counter      number       monotonically increasing send counter
function M.build_packet(cfg, hdr)
	-- Outer packet: 2-byte header + 2-byte length field (filled in at end)
	hdr = hdr or M.HDR_ANNOUNCE
	local packet = {hdr[1], hdr[2], 0x00, 0x00}
	local w

	-- 0x02: IP address (MAC + IP concatenated)
	w = ufpkt.init(PKT.IP_ADDR)
	ufpkt.cattbl(w, cfg.mac)
	ufpkt.cattbl(w, cfg.ip)
	ufpkt.finish(w, packet)

	-- 0x01: Hardware address
	w = ufpkt.init(PKT.HW_ADDR)
	ufpkt.cattbl(w, cfg.mac)
	ufpkt.finish(w, packet)

	-- 0x0a: Uptime (32-bit big-endian seconds)
	w = ufpkt.init(PKT.UPTIME)
	ufpkt.cattbl(w, ufpkt.gen4(cfg.uptime or 0))
	ufpkt.finish(w, packet)

	-- 0x0b: Hostname
	w = ufpkt.init(PKT.HOSTNAME)
	ufpkt.catstr(w, cfg.hostname or "openUF")
	ufpkt.finish(w, packet)

	-- 0x0c: Platform string
	w = ufpkt.init(PKT.PLATFORM)
	ufpkt.catstr(w, cfg.platform)
	ufpkt.finish(w, packet)

	-- 0x03: Firmware version verbose
	local suffix = cfg.version_suffix or M.VERSION_SUFFIX
	w = ufpkt.init(PKT.FWVER_VERBOSE)
	ufpkt.catstr(w, cfg.fw_pre)
	ufpkt.catstr(w, cfg.fw_ver)
	ufpkt.catstr(w, suffix .. ".")
	ufpkt.catstr(w, cfg.fw_buildtime)
	ufpkt.finish(w, packet)

	-- 0x16: Firmware version short
	w = ufpkt.init(PKT.FWVER_SHORT)
	ufpkt.catstr(w, cfg.fw_ver)
	ufpkt.catstr(w, suffix)
	ufpkt.finish(w, packet)

	-- 0x15: Platform2 (same as platform)
	w = ufpkt.init(PKT.PLATFORM2)
	ufpkt.catstr(w, cfg.platform)
	ufpkt.finish(w, packet)

	-- Opaque blob 0x17–0x1a (IsDefault reflects adoption state)
	ufpkt.cattbl(packet, make_blob_17_1a(cfg.adopted))

	-- 0x13: Hardware address 2
	w = ufpkt.init(PKT.HW_ADDR2)
	ufpkt.cattbl(w, cfg.mac)
	ufpkt.finish(w, packet)

	-- 0x12: Incrementing counter (32-bit big-endian)
	w = ufpkt.init(PKT.INC_COUNTER)
	ufpkt.cattbl(w, ufpkt.gen4(cfg.counter or 0))
	ufpkt.finish(w, packet)

	-- 0x1b: Factory firmware version
	w = ufpkt.init(PKT.FWVER_FACTORY)
	ufpkt.catstr(w, cfg.fw_factoryver)
	ufpkt.finish(w, packet)

	-- Write full 16-bit packet length (big-endian) into bytes 3–4.
	-- BUG IN ORIGINAL: packet[4] = (len & 0xff) only wrote the low byte.
	-- FIX: write both bytes so packets >= 256 bytes are described correctly.
	local plen = #packet - 4
	packet[3] = bit.band(bit.rshift(plen, 8), 0xff)	-- high byte
	packet[4] = bit.band(plen, 0xff)					-- low byte

	-- Serialise byte table to binary string
	local out = {}
	for _, byte in ipairs(packet) do
		out[#out + 1] = string.char(byte)
	end
	return table.concat(out)
end

-- Read MAC address from sysfs for the given interface.
-- Returns a 6-element byte table or nil on failure.
function M.get_mac(iface)
	iface = iface or "eth0"
	local f = io.open("/sys/class/net/" .. iface .. "/address", "r")
	if not f then return nil end
	local line = f:read("*l"); f:close()
	if not line then return nil end
	local mac = {}
	for byte in line:gmatch("[0-9a-fA-F]+") do
		mac[#mac + 1] = tonumber(byte, 16)
	end
	return #mac == 6 and mac or nil
end

-- Primary IPv4 of one netdev, as a 4-element byte table, or nil if it has none.
local function ipv4_of(iface)
	local out = M._popen("ip -4 addr show dev " .. iface)
	if type(out) ~= "string" then return nil end
	local a, b, c, d = out:match("inet (%d+)%.(%d+)%.(%d+)%.(%d+)")
	if not a then return nil end
	return {tonumber(a), tonumber(b), tonumber(c), tonumber(d)}
end

-- Read primary IPv4 address for the given interface.
-- Returns a 4-element byte table or nil on failure.
--
-- The configured interface (dev.conf.net.lan_cpueth) names the LAN *port* --
-- which is what VLAN provisioning and the port_table need -- but on any AP
-- whose LAN port is enslaved to a bridge (the normal OpenWrt layout: eth1 in
-- br-lan) that port carries no address at all: the L3 address lives on the
-- bridge. Asking only the port yields nil, and the callers' fallbacks are
-- silent and wrong -- announce.run() broadcasts 192.168.1.1 and inform.lua's
-- build_json reports ip "0.0.0.0", which a controller cannot adopt.
-- So: try the port, then the bridge it is a member of, before giving up.
--
-- Which netdev holds the address is remembered (M._holder) for HOLDER_TTL
-- seconds, so a walk asks one `ip` instead of the whole chain again -- four
-- forks on a swconfig trunk. When the remembered netdev has no address any
-- more, the chain is walked again at once.
--
-- And the answer itself is remembered against the text of
-- /proc/net/fib_trie (M._last), which inform reads every heartbeat: adding
-- or removing an IPv4 address adds or removes its /32 LOCAL entry there, and
-- a netdev going down drops its routes, so an unchanged trie means an
-- unchanged answer and no fork at all. 0.2 ms for the 515-byte trie on the
-- Archer C5, against about 8 ms for one `ip`. No address is never
-- remembered: a fork that failed reads the same as an address that is not
-- there yet, and the caller waits on it.
M.HOLDER_TTL = 300
M._holder = nil   -- {iface = <asked>, dev = <holds the address>, at = <M._now()>}
M._now = os.time
M.FIB_TRIE = "/proc/net/fib_trie"
M._last = nil     -- {iface = <asked>, trie = <fib_trie text>, ip = <byte table>}

-- The bridge a netdev is enslaved to, or nil.
local function master_of(iface)
	return util.master_of(iface, M._read_file)
end

-- iface's VLAN children ("eth0.1", "eth0.20"), from /proc/net/dev.
local function children_of(iface)
	local out, prefix = {}, iface .. "."
	for name in tostring(M._read_file("/proc/net/dev") or ""):gmatch("([^%s:]+):") do
		if name:sub(1, #prefix) == prefix then out[#out + 1] = name end
	end
	return out
end

-- The netdevs that may hold iface's address, nearest first.
local function candidates(iface)
	local c = {iface}
	-- One hop: the port is a bridge member and the address is on the bridge.
	c[#c + 1] = master_of(iface)
	-- Two hops: the port is a VLAN TRUNK, and it is the tagged sub-interface
	-- -- not the trunk itself -- that is enslaved to the bridge. That is the
	-- normal swconfig layout (eth0 -> eth0.1 -> br-lan), and lan_cpueth must
	-- name the trunk there so a pushed VLAN 20 becomes eth0.20 rather than
	-- eth0.1.20. Confirmed on a real TL-WDR3500, where naming the trunk made
	-- every inform report ip 0.0.0.0 until this hop existed.
	for _, child in ipairs(children_of(iface)) do
		c[#c + 1] = child
		c[#c + 1] = master_of(child)
	end
	return c
end

local function walk(iface)
	local h, now = M._holder, M._now()
	if h and h.iface == iface and now - h.at >= 0 and now - h.at < M.HOLDER_TTL then
		local ip = ipv4_of(h.dev)
		if ip then return ip end
	end
	M._holder = nil
	for _, dev in ipairs(candidates(iface)) do
		local ip = ipv4_of(dev)
		if ip then
			M._holder = {iface = iface, dev = dev, at = now}
			return ip
		end
	end
	return nil
end

function M.get_ip(iface)
	iface = iface or "eth0"
	-- Read BEFORE the walk: an address that changes between the two leaves a
	-- trie that differs from the next read, never one that matches it.
	local trie = M._read_file(M.FIB_TRIE)
	local l = M._last
	if l and trie and l.iface == iface and l.trie == trie then
		return {l.ip[1], l.ip[2], l.ip[3], l.ip[4]}
	end
	M._last = nil
	local ip = walk(iface)
	if ip and trie then
		M._last = {iface = iface, trie = trie, ip = {ip[1], ip[2], ip[3], ip[4]}}
	end
	return ip
end

-- Injectable: command execution that captures stdout (same seam convention
-- as ucihelper._popen), so tests can feed get_hostname() without a shell.
M._popen = util.capture

-- Injectable: file reader, same seam convention as ucihelper._read_file.
M._read_file = util.read_file

-- The device's real system hostname, or nil when unavailable/empty.
-- Used by the L2-discovery entry point below and by inform.lua's
-- _populate_net_info (the inform payload's top-level "hostname" field --
-- without it every openUF device shows up in the controller as "openUF").
--
-- /proc/sys/kernel/hostname is read FIRST, and the `hostname` command is only
-- a fallback: OpenWrt builds do not necessarily ship a `hostname` applet at
-- all (confirmed on a real Archer C5 running 25.12.5 -- busybox there has no
-- such applet), so the command-only version silently reported every such
-- device to the controller as "openUF" instead of its actual hostname. The
-- proc file is always present on Linux and needs no process spawn.
function M.get_hostname()
	local function clean(s)
		if type(s) ~= "string" then return nil end
		local line = s:match("([^\r\n]+)")           -- first line
		line = line and line:match("^%s*(.-)%s*$")   -- trimmed
		if not line or line == "" then return nil end
		return line
	end
	return clean(M._read_file("/proc/sys/kernel/hostname"))
		or clean(M._popen("hostname"))
end

-- Lazily loaded state module (injectable), for the adopted flag below. The
-- same sibling lookup inform.lua uses; nil when state.lua cannot be found.
M._state = nil
local function state_module()
	if M._state then return M._state end
	for _, p in ipairs({"state.lua", "openuf/state.lua"}) do
		local f = io.open(p, "r")
		if f then
			f:close()
			local ok, mod = pcall(dofile, p)
			if ok and type(mod) == "table" then
				M._state = mod
				return mod
			end
		end
	end
	return nil
end

-- Is the device adopted, per state.json? nil when that cannot be answered (no
-- state module, unreadable file), which callers treat as "leave the flag as it
-- is" -- and it starts out false, the value the packet always carried.
function M.adopted(state_file)
	-- `sm`, not `st`: the state MODULE, whose _state_file seam is being set
	-- here. A local called `st` would read as the state TABLE and trip
	-- test_state's "every field any module writes is registered" scan.
	local sm = state_module()
	if not sm then return nil end
	if state_file then sm._state_file = state_file end
	local ok, s = pcall(sm.load)
	if ok and type(s) == "table" then return s.adopted == true end
	return nil
end

-- Re-read, before each broadcast, the facts that change while the broadcaster
-- runs. The packet used to be built from startup values for the life of the
-- process:
--   • the IsDefault TLV said "unadopted" forever. run() was never handed
--     `adopted`, so the byte make_blob_17_1a's comment insists must reflect
--     adoption state never did;
--   • the IP was whatever the interface had at boot -- wrong after a DHCP
--     renewal or a controller-pushed static address;
--   • uptime counted seconds since the DAEMON started, not since boot.
-- Every read here is a proc file or one `ip` call.
--   cfg.iface       interface to read the IP from (optional)
--   cfg.state_file  state.json path for the adopted flag (optional)
-- A field whose source cannot be read keeps its previous value.
function M._refresh(cfg)
	if cfg.iface then
		local ip = M.get_ip(cfg.iface)
		if ip then cfg.ip = ip end
	end
	local hostname = M.get_hostname()
	if hostname then cfg.hostname = hostname end
	local up = M._read_file("/proc/uptime")
	local secs = up and tonumber(up:match("^(%S+)"))
	if secs then cfg.uptime = math.floor(secs) end
	local adopted = M.adopted(cfg.state_file)
	if adopted ~= nil then cfg.adopted = adopted end
	return cfg
end

-- The reply a received datagram deserves, or nil. Pure.
--
-- Ubiquiti's discovery tools (UniFi app, WiFiman's Discovery tab, the Device
-- Discovery Tool) broadcast a bare request to UDP 10001 and list whoever
-- answers. Captured 2026-10-25 from a UCG Ultra, broadcast or unicast, from an
-- ephemeral port:
--   01 00 00 00 -> 01 00 <len> <TLVs>      (replied from port 10001)
--   02 08 00 00 -> 02 09 <len> <TLVs>
-- and nothing for a v1 request with a nonzero length, `02 06 00 00`, or the
-- targeted `01 04`. The AP firmware (mcad, UAP BZ2 4.0.15) also answers a
-- targeted v1 request, `01 04 00 06 <mac>`, when the MAC is its own; that
-- one is firmware-confirmed for 4.0.15 only. Everything else is not a request,
-- notably our own broadcast (02 06) arriving back on the listener.
function M.reply_for(data, cfg)
	if type(data) ~= "string" then return nil end
	local ver, cmd, l1, l2 = data:byte(1, 4)
	if not (ver and l1 and l1 == 0) then return nil end
	if #data == 4 and l2 == 0 then
		if ver == 1 and cmd == 0 then return M.build_packet(cfg, M.HDR_REPLY_V1) end
		if ver == 2 and cmd == 8 then return M.build_packet(cfg, M.HDR_REPLY_V2) end
	elseif #data == 10 and ver == 1 and cmd == 4 and l2 == 6 and cfg.mac then
		local want = {}
		for i = 1, 6 do want[i] = string.char(cfg.mac[i] or 0) end
		if data:sub(5, 10) == table.concat(want) then
			return M.build_packet(cfg, M.HDR_REPLY_TARGET)
		end
	end
	return nil
end

-- Join the discovery multicast group on the LAN address, so requests sent to
-- 233.89.188.1:10001 arrive too (the UCG sends its probes there and to the
-- broadcast address; the firmware's mcad joins the same group). Idempotent: a
-- no-op while the address is unchanged, a re-join when it moves (DHCP renewal,
-- a pushed static address), a retry on the next call when the join failed. A
-- failure is logged once per distinct error. The group is IPv4 only; see
-- PROTOCOL-VALIDATION.md "Discovery requests" for the IPv6 gap.
M._joined = nil
M._join_err = nil
function M._join_multicast(udpl, cfg)
	local ip = cfg.ip and table.concat(cfg.ip, ".") or "0.0.0.0"
	if M._joined == ip then return end
	if M._joined then
		pcall(udpl.setoption, udpl, "ip-drop-membership",
			{multiaddr = M.MULTICAST_ADDR, interface = M._joined})
		M._joined = nil
	end
	local ok, err = udpl:setoption("ip-add-membership",
		{multiaddr = M.MULTICAST_ADDR, interface = ip})
	if ok then
		M._joined, M._join_err = ip, nil
	elseif M._join_err ~= tostring(err) then
		M._join_err = tostring(err)
		io.stderr:write("announce: cannot join " .. M.MULTICAST_ADDR .. " on " .. ip
			.. " (" .. M._join_err .. "); multicast requests go unanswered\n")
	end
end

-- Last reply time per asker address and request type, for REPLY_MIN_GAP.
M._last_reply = {}

-- Wait out `interval` seconds on the listener, answering each request that
-- arrives meanwhile: unicast to the asker's address and port, from port 10001
-- (the listener's own socket), as the UCG does. `socket` is LuaSocket (a seam).
function M._serve_requests(udpl, cfg, interval, socket)
	local deadline = socket.gettime() + interval
	while true do
		local remaining = deadline - socket.gettime()
		if remaining <= 0 then return end
		local readable = socket.select({udpl}, nil, remaining)
		if readable and readable[1] then
			local data, ip, port = udpl:receivefrom()
			-- Under 2 bytes there is no version/command to key on (and
			-- tostring() of a missing byte raises): dropped, as mcad drops
			-- an "invalid discover packet".
			if data and ip and #data >= 2 then
				local now = socket.gettime()
				local key = ip .. "/" .. tostring(data:byte(1)) .. "." .. tostring(data:byte(2))
				local last = M._last_reply[key]
				if not (last and now - last < M.REPLY_MIN_GAP)
						and M.reply_for(data, cfg) then
					-- Fresh figures (IP, uptime, adoption) for the reply itself.
					M._refresh(cfg)
					local reply = M.reply_for(data, cfg)
					local n = 0
					for _ in pairs(M._last_reply) do n = n + 1 end
					if n > 64 then M._last_reply = {} end
					M._last_reply[key] = now
					local sent, serr = udpl:sendto(reply, ip, port)
					if not sent then
						io.stderr:write("announce: reply to " .. tostring(ip) .. ":"
							.. tostring(port) .. " failed: " .. tostring(serr) .. "\n")
					end
				end
			end
		end
	end
end

-- Start the main announce loop (blocks forever).
-- cfg: same table as build_packet() requires, plus:
--   interval    number  seconds between sends (default 10)
--   iface       string  interface to re-read the IP from each tick
--   state_file  string  state.json path, for the adopted flag
function M.run(cfg)
	local socket = require("socket")

	local udpb = socket.udp()
	-- luasocket creates the underlying OS socket lazily on first real use
	-- (bind/connect/send), not in socket.udp() itself. setoption() before
	-- that point silently no-ops against fd -1, so SO_BROADCAST never
	-- actually gets set and the later setpeername() to a broadcast address
	-- fails with EACCES. Force real socket creation first via a bind.
	udpb:setsockname("*", 0)
	udpb:setoption("broadcast", true)
	-- sendto on the unconnected socket, NOT setpeername + send. At boot this
	-- process comes up before br-lan has an address; setpeername to the
	-- broadcast address then fails with ENETUNREACH -- RETURNING nil rather
	-- than raising -- and the first send raised "calling 'send' on bad self
	-- (udp{connected} expected)", which took the process down. procd
	-- respawned it five seconds later so it healed itself, but every boot
	-- logged a crash. A failed sendto is logged and simply retried next tick.

	-- The listener answers discovery requests (M.reply_for) for the daemon's
	-- whole life, adopted or not, as mcad does. If the bind fails the loop
	-- runs as before, broadcasting only, and says so once.
	-- udp4 where LuaSocket has it: a plain "*" bind falls back to an IPv6
	-- socket when the IPv4 one is taken, and the probes are IPv4 only.
	local udpl = (socket.udp4 or socket.udp)()
	local bound, berr = udpl:setsockname("*", M.PORT)
	if not bound then
		io.stderr:write("announce: cannot listen on udp/" .. M.PORT .. " ("
			.. tostring(berr) .. "); discovery requests go unanswered\n")
		udpl = nil
	end

	local counter  = cfg.counter or 0
	local interval = cfg.interval or 10

	while true do
		counter = counter + 1
		cfg.counter = counter
		-- Counted as before, for the case where /proc/uptime is unreadable;
		-- _refresh replaces it with the real figure whenever it can.
		cfg.uptime = (cfg.uptime or 0) + interval
		M._refresh(cfg)

		local ok, err = udpb:sendto(M.build_packet(cfg), M.BROADCAST_ADDR, M.PORT)
		if not ok then
			io.stderr:write("announce: send failed: " .. tostring(err) .. "\n")
		end
		if udpl then
			M._join_multicast(udpl, cfg)
			M._serve_requests(udpl, cfg, interval, socket)
		else
			socket.select(nil, nil, interval)
		end
	end
end

-- ─── Script entry point ───────────────────────────────────────────────────────
-- When run directly (lua announce.lua from the openuf/ directory), load config
-- and start the main loop. When loaded as a module via dofile/require, the
-- caller drives execution.

if not OPENUF_TEST_MODE then
	local ok, err = pcall(function()
		if not ufpkt then dofile("lib/lib.lua") end
		dofile("conf.lua")

		local ufhw = {}
		ufhw.uap = dofile("ufmodel/" .. dev.openuf.uap.ufmodel .. ".lua")

		local iface = dev.conf.net.lan_cpueth or "eth1"
		local mac   = M.get_mac(iface) or {0x24, 0xa4, 0x3c, 0x00, 0xd3, 0xad}
		local ip    = M.get_ip(iface)  or {192, 168, 1, 1}
		local hostname = M.get_hostname() or "openUF"
		-- conf.lua's state_file, honoured here the way inform.lua and
		-- hook/syswrapper.lua honour it, so all three agree on the file.
		local state_file = (config and type(config.state_file) == "string"
			and config.state_file ~= "") and config.state_file or nil

		M.run({
			mac           = mac,
			ip            = ip,
			hostname      = hostname,
			adopted       = M.adopted(state_file) or false,
			iface         = iface,
			state_file    = state_file,
			platform      = ufhw.uap.platform,
			fw_pre        = ufhw.uap.fw.pre,
			fw_ver        = ufhw.uap.fw.ver,
			fw_buildtime  = ufhw.uap.fw.buildtime,
			fw_factoryver = ufhw.uap.fw.factoryver,
			version_suffix = M.VERSION_SUFFIX,
		})
	end)
	if not ok then
		io.stderr:write("announce: " .. tostring(err) .. "\n")
		os.exit(1)
	end
end

return M
