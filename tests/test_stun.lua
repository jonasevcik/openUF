-- Tests for openuf/stun.lua: the STUN wake-up client's packets and timing.
-- Run from project root: lua tests/run_tests.lua

local stun = dofile("openuf/stun.lua")

local function hex(s)
	return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end))
end
local function unhex(h)
	return (h:gsub("%s", ""):gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end))
end

-- A Binding Response as the controller's jstun server builds it:
-- MAPPED-ADDRESS, CHANGED-ADDRESS, SOURCE-ADDRESS, each family 1.
local function response(ip, port, first)
	local a, b, c, d = ip:match("(%d+)%.(%d+)%.(%d+)%.(%d+)")
	local mapped = "0001 0008 0001" .. ("%04x"):format(port)
		.. ("%02x%02x%02x%02x"):format(a, b, c, d)
	local other = "0005 0008 0001 0d96 c0000201" .. "0004 0008 0001 0d96 c0000201"
	local attrs = first == "mapped_last" and (other .. mapped) or (mapped .. other)
	return unhex("0101 0024" .. string.rep("00", 16) .. attrs)
end

local WAKE = unhex("8888 0000" .. string.rep("00", 16))

-- A response as the server sends it: with the request's transaction id.
local function echo(pkt, sent)
	if pkt:byte(1) ~= 1 or #sent.data < 20 then return pkt end
	return pkt:sub(1, 4) .. sent.data:sub(5, 20) .. pkt:sub(21)
end

-- LuaSocket double: one UDP socket with a receive queue.
local function fake_socket(opts)
	opts = opts or {}
	local f = {sent = {}, queue = {}, opened = 0, closed = 0}
	f.dns = {toip = function(host)
		f.resolved = (f.resolved or 0) + 1
		if opts.no_dns or f.dns_down then return nil, "host not found" end
		if f.dns_throws then error("resolver crashed") end
		if f.dns_answer then return f.dns_answer end
		return host == "ctrl.example" and "192.0.2.10" or host
	end}
	f.udp = function()
		f.opened = f.opened + 1
		local s = {}
		function s:setsockname(addr, port) f.bound = addr .. ":" .. port; return 1 end
		function s:settimeout(t) f.timeout = t end
		function s:sendto(data, ip, port)
			if opts.send_fails then return nil, "network unreachable" end
			f.sent[#f.sent + 1] = {data = data, to = ip .. ":" .. port}
			return #data
		end
		function s:receivefrom()
			local p = table.remove(f.queue, 1)
			if p == nil then return nil, "timeout" end
			if type(p) == "table" then
				if p.err then return nil, p.err end
				return echo(p.pkt, f.sent[#f.sent] or {data = ""}), p.from, 3478
			end
			-- from the server last sent to
			local last = f.sent[#f.sent] or {to = "", data = ""}
			return echo(p, last), last.to:match("^[^:]*"), 3478
		end
		function s:close() f.closed = f.closed + 1 end
		return s
	end
	return f
end

return {
	{
		name = "stun: stun_url names the server, 3478 when it names no port",
		fn = function()
			local h, p = stun.parse_url("stun://192.0.2.4:3478/")
			assert_eq(h, "192.0.2.4", "host")
			assert_eq(p, 3478, "port")
			h, p = stun.parse_url("stun://ctrl.example:3479")
			assert_eq(h, "ctrl.example", "a name")
			assert_eq(p, 3479, "its port")
			h, p = stun.parse_url("stun://192.0.2.4/")
			assert_eq(p, 3478, "default port")
			assert_eq(stun.parse_url("http://192.0.2.4:3478/"), nil, "not stun://")
			assert_eq(stun.parse_url("stun://192.0.2.4:0/"), nil, "port 0")
			assert_eq(stun.parse_url("stun://192.0.2.4:70000/"), nil, "port out of range")
			assert_eq(stun.parse_url(""), nil, "empty")
			assert_eq(stun.parse_url(nil), nil, "absent")
		end
	},
	{
		name = "stun: the Binding Request is the firmware's 28 bytes",
		fn = function()
			-- mcad stun_send: type 1, length 8, zero transaction id,
			-- CHANGE-REQUEST (3) length 4 value 0. The controller rejects a
			-- request without CHANGE-REQUEST.
			assert_eq(hex(stun.request()),
				"00010008" .. string.rep("00", 16) .. "0003000400000000", "bytes")
		end
	},
	{
		name = "stun: a 0x8888 packet is a connection request",
		fn = function()
			assert_eq(stun.parse(WAKE), "wake", "the controller's 20 bytes")
			-- The simulator variant carries a MAC at offset 4; same type.
			local sim = unhex("8888 0000 00005e005302" .. string.rep("00", 10))
			assert_eq(stun.parse(sim), "wake", "with a MAC")
			assert_eq(stun.parse(unhex("8888 0000" .. string.rep("00", 15))), nil, "19 bytes is too short")
		end
	},
	{
		name = "stun: a Binding Response yields its MAPPED-ADDRESS",
		fn = function()
			local kind, ip, port = stun.parse(response("192.0.2.3", 41234))
			assert_eq(kind, "mapped", "kind")
			assert_eq(ip, "192.0.2.3", "ip")
			assert_eq(port, 41234, "port")
			kind, ip, port = stun.parse(response("198.51.100.7", 3, "mapped_last"))
			assert_eq(kind, "mapped", "found after other attributes")
			assert_eq(ip .. ":" .. port, "198.51.100.7:3", "and read from the right one")
			-- Truncated: the attribute runs past the datagram.
			local r = response("192.0.2.3", 41234)
			assert_eq(stun.parse(r:sub(1, 26)), nil, "truncated attribute")
			-- IPv6 family on this IPv4 socket.
			local v6 = unhex("0101 0018" .. string.rep("00", 16) .. "0001 0014 0002 a012"
				.. string.rep("00", 16))
			assert_eq(stun.parse(v6), nil, "family 2")
			-- A Binding Request (or anything else) is not ours to act on.
			assert_eq(stun.parse(stun.request()), nil, "a request")
			assert_eq(stun.parse("short"), nil, "under 20 bytes")
			assert_eq(stun.parse(response("192.0.2.3", 0)), nil, "port 0")
		end
	},
	{
		name = "stun: the client binds an ephemeral port and sends every 30 s",
		fn = function()
			local f = fake_socket()
			local c = stun.new(f)
			assert_true(stun.sync(c, "stun://ctrl.example:3478/", true), "opened")
			assert_eq(f.bound, "*:0", "0.0.0.0, ephemeral port")
			assert_eq(f.timeout, 0, "non-blocking")
			assert_true(stun.send_due(c, 100), "first send at once")
			assert_eq(f.sent[1].to, "192.0.2.10:3478", "to the resolved server")
			assert_eq(f.sent[1].data, stun.request(f.sent[1].data:sub(5, 20)), "the request")
			assert_false(stun.send_due(c, 129), "not before 30 s")
			assert_true(stun.send_due(c, 130), "at 30 s")
			assert_eq(#f.sent, 2, "two sent")
			assert_eq(f.resolved, 2, "the name resolved again for each send, as the firmware does")
			-- Same URL again: the same socket.
			stun.sync(c, "stun://ctrl.example:3478/", true)
			assert_eq(f.opened, 1, "no reopen")
		end
	},
	{
		name = "stun: a failed send, or a name that never resolved, retries in 5 s",
		fn = function()
			local f = fake_socket({send_fails = true})
			local c = stun.new(f)
			stun.sync(c, "stun://ctrl.example:3478/", true)
			local ok, err = stun.send_due(c, 100)
			assert_false(ok, "failed")
			assert_eq(err, "network unreachable", "says why")
			assert_false(stun.send_due(c, 104), "waits 5 s")
			stun.send_due(c, 105)
			assert_eq(f.resolved, 2, "re-resolved on the retry")
			f = fake_socket({no_dns = true})
			c = stun.new(f)
			stun.sync(c, "stun://ctrl.example:3478/", true)
			ok, err = stun.send_due(c, 100)
			assert_false(ok, "no address")
			assert_true(err:find("ctrl.example", 1, true) ~= nil, "names the host")
			assert_eq(#f.sent, 0, "nothing sent")
			assert_eq(c.next_send, 105, "retry in 5 s")
		end
	},
	{
		name = "stun: a failed lookup falls back to the last address the name resolved to",
		fn = function()
			local f = fake_socket()
			local c = stun.new(f)
			stun.sync(c, "stun://ctrl.example:3478/", true)
			assert_true(stun.send_due(c, 100), "resolved and sent")
			f.dns_down = true
			local ok, warn = stun.send_due(c, 130)
			assert_true(ok, "DNS down: still sent (U7LR 'use cached dns record')")
			assert_eq(f.sent[2].to, "192.0.2.10:3478", "to the last good address")
			assert_true(warn:find("ctrl.example", 1, true) and warn:find("192.0.2.10", 1, true),
				"says it could not resolve and where it sent instead")
			assert_eq(c.next_send, 160, "a normal 30 s wait, not the 5 s retry")
			f.dns_down, f.dns_throws = nil, true
			assert_true(stun.send_due(c, 160), "a resolver that raises is a failed lookup too")
			assert_eq(f.sent[3].to, "192.0.2.10:3478", "last good again")
			f.dns_throws, f.dns_answer = nil, "not-an-address"
			stun.send_due(c, 190)
			assert_eq(f.sent[4].to, "192.0.2.10:3478", "an answer that is no IPv4 address is a failure")
			f.dns_answer = "192.0.2.11"
			ok, warn = stun.send_due(c, 220)
			assert_true(ok and warn == nil, "resolved again: no complaint")
			assert_eq(f.sent[5].to, "192.0.2.11:3478", "the name moved: the next send follows it")
			-- A re-initialised socket keeps the address to fall back on.
			f.queue = {{err = "connection refused"}}
			stun.receive(c)
			stun.sync(c, "stun://ctrl.example:3478/", true)
			f.dns_down = true
			stun.send_due(c, 250)
			assert_eq(f.sent[6].to, "192.0.2.11:3478", "after a socket error")
			-- So does leaving and re-entering management on the same host...
			stun.sync(c, "stun://ctrl.example:3478/", false)
			stun.sync(c, "stun://ctrl.example:3478/", true)
			assert_true(stun.send_due(c, 260), "after selfrun")
			assert_eq(f.sent[7].to, "192.0.2.11:3478", "same host, same fallback")
			-- ...but another host never inherits it.
			stun.sync(c, "stun://other.example:3478/", true)
			ok = stun.send_due(c, 270)
			assert_false(ok, "a new name that never resolved sends nothing")
			assert_eq(#f.sent, 7, "nothing to the old host's address")
			assert_eq(c.next_send, 275, "and retries in 5 s")
		end
	},
	{
		name = "stun: an IPv4 literal is used as it is, with no lookup",
		fn = function()
			-- LuaSocket's toip sends a reverse (PTR) query for a literal:
			-- 3.7 ms on the Archer C5, every send.
			local f = fake_socket({no_dns = true})
			local c = stun.new(f)
			stun.sync(c, "stun://192.0.2.4:3478/", true)
			local ok, warn = stun.send_due(c, 100)
			assert_true(ok, "sent")
			assert_eq(warn, nil, "no complaint")
			assert_eq(f.sent[1].to, "192.0.2.4:3478", "to the literal")
			stun.send_due(c, 130)
			assert_eq(f.resolved, nil, "the resolver was never asked")
		end
	},
	{
		name = "stun: a response sets the fields and wakes once per change",
		fn = function()
			local f = fake_socket()
			local c = stun.new(f)
			stun.sync(c, "stun://192.0.2.4:3478/", true)
			stun.send_due(c, 1)
			assert_eq(stun.fields(c), nil, "nothing before a response")
			assert_false(stun.receive(c), "nothing queued")
			f.queue = {response("192.0.2.3", 41234)}
			assert_true(stun.receive(c), "a new mapping wakes")
			local ip, port = stun.fields(c)
			assert_eq(ip, "192.0.2.3", "connect_request_ip")
			assert_eq(port, "41234", "connect_request_port, a string as the firmware sends it")
			f.queue = {response("192.0.2.3", 41234)}
			assert_false(stun.receive(c), "the same mapping does not")
			f.queue = {response("192.0.2.3", 41235)}
			assert_true(stun.receive(c), "a changed port does")
			f.queue = {WAKE}
			assert_true(stun.receive(c), "a connection request does")
			f.queue = {unhex("0111 0000" .. string.rep("00", 16))}
			assert_false(stun.receive(c), "an error response does not")
			-- Many at once are drained in one read: one inform, not many.
			f.queue = {}
			for i = 1, 10 do f.queue[i] = WAKE end
			assert_true(stun.receive(c), "a burst")
			assert_eq(#f.queue, 0, "drained")
		end
	},
	{
		-- A connection request is 20 guessable bytes: from anywhere else it
		-- would let a neighbour drive informs, and a forged response would
		-- rewrite the address the controller is told.
		name = "stun: strangers are dropped and said once; a reply echoing the id is not one",
		fn = function()
			local f = fake_socket()
			local c = stun.new(f)
			stun.sync(c, "stun://192.0.2.4:3478/", true)
			f.queue = {{pkt = WAKE, from = "192.0.2.4"}}
			assert_false(stun.receive(c), "nothing sent yet, so nothing expected")
			stun.send_due(c, 100)
			local forged = {response("192.0.2.9", 1234), from = "192.0.2.66"}
			-- a queued string gets the id put in; raw keeps the zeros
			local raw = c.sock.receivefrom
			c.sock.receivefrom = function()
				c.sock.receivefrom = raw
				return forged[1], forged.from, 3478
			end
			local wake, warn = stun.receive(c)
			assert_false(wake)
			assert_contains(warn, "192.0.2.66")
			assert_eq(stun.fields(c), nil, "no mapping taken")
			f.queue = {{pkt = WAKE, from = "192.0.2.66"}}
			assert_false(stun.receive(c))
			assert_eq(select(2, stun.receive(c)), nil, "said once")
			-- a controller answering from another of its addresses
			f.queue = {{pkt = response("192.0.2.3", 41234), from = "198.51.100.4"}}
			assert_true(stun.receive(c), "the echoed id is enough")
			f.queue = {{pkt = WAKE, from = "198.51.100.4"}}
			assert_true(stun.receive(c), "and its wake is then heard")
			f.queue = {{pkt = WAKE, from = "192.0.2.4"}}
			assert_true(stun.receive(c), "as is the address sent to")
			-- a new socket forgets who answered and may warn again
			stun.sync(c, "stun://192.0.2.5:3478/", true)
			stun.send_due(c, 200)
			f.queue = {{pkt = WAKE, from = "198.51.100.4"}}
			local wake2, warn2 = stun.receive(c)
			assert_false(wake2)
			assert_contains(warn2, "198.51.100.4")
		end
	},
	{
		name = "stun: each socket has its own random transaction id",
		fn = function()
			local f = fake_socket()
			local c = stun.new(f)
			stun.sync(c, "stun://192.0.2.4:3478/", true)
			stun.send_due(c, 100)
			stun.send_due(c, 130)
			local first = f.sent[1].data:sub(5, 20)
			assert_eq(#first, 16)
			assert_true(first ~= string.rep(string.char(0), 16), "not the firmware's zeros")
			assert_eq(f.sent[2].data:sub(5, 20), first, "kept for the socket")
			stun.close(c)
			stun.sync(c, "stun://192.0.2.4:3478/", true)
			stun.send_due(c, 200)
			assert_true(f.sent[3].data:sub(5, 20) ~= first, "a new socket, a new one")
		end
	},
	{
		name = "stun: a socket error, no URL or not managed closes it",
		fn = function()
			local f = fake_socket()
			local c = stun.new(f)
			stun.sync(c, "stun://192.0.2.4:3478/", true)
			stun.send_due(c, 1)
			f.queue = {response("192.0.2.3", 41234)}
			stun.receive(c)
			f.queue = {{err = "connection refused"}}
			assert_false(stun.receive(c), "no wake")
			assert_eq(f.closed, 1, "closed")
			assert_eq(stun.fields(c), nil, "fields gone with it")
			stun.sync(c, "stun://192.0.2.4:3478/", true)
			assert_eq(f.opened, 2, "reopened on the next tick")
			stun.sync(c, "stun://192.0.2.5:3478/", true)
			assert_eq(f.opened, 3, "a new URL, a new socket")
			assert_eq(f.closed, 2, "the old one closed")
			stun.sync(c, "stun://192.0.2.5:3478/", false)
			assert_eq(f.closed, 3, "not managed: closed")
			assert_eq(c.sock, nil, "no socket")
			stun.sync(c, "stun://192.0.2.5:3478/", true)
			stun.sync(c, nil, true)
			assert_eq(c.sock, nil, "no URL: closed")
			assert_false(stun.send_due(c, 1000), "and nothing sent")
			assert_eq(stun.fields(nil), nil, "no client at all")
		end
	},
}
