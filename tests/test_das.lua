-- Tests for openuf/das.lua: the RADIUS Dynamic Authorization dispatcher.
-- Run from project root: lua tests/run_tests.lua
--
-- The digests come from the openssl(1) CLI, so the tests run without
-- lua-openssl; the packets below are built here, independently of the module.

local das = dofile("openuf/das.lua")

local function hex(s)
	return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end))
end
local function unhex(h)
	return (h:gsub("%s", ""):gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end))
end

local function openssl(args, data)
	local path = os.tmpname()
	local f = assert(io.open(path, "wb"))
	f:write(data)
	f:close()
	local p = assert(io.popen("openssl dgst -md5 -binary " .. args .. " " .. path))
	local out = p:read("*a")
	p:close()
	os.remove(path)
	assert(#out == 16, "openssl dgst gave " .. #out .. " bytes")
	return out
end
local function md5(data) return openssl("", data) end
local function hmac_md5(key, data)
	return openssl("-mac HMAC -macopt hexkey:" .. hex(key), data)
end
das._md5, das._hmac_md5 = md5, hmac_md5

local function with_stderr(fn)
	local real, buf = io.stderr, {}
	io.stderr = {write = function(_, ...) for _, s in ipairs({...}) do buf[#buf + 1] = s end end}
	local ok, err = pcall(fn)
	io.stderr = real
	if not ok then error(err, 0) end
	return table.concat(buf)
end

local function attr(t, v) return string.char(t, #v + 2) .. v end
local ZERO16 = string.rep("\0", 16)

-- An RFC 5176 request: MA first (over the packet with both zeroed), then
-- the Request Authenticator over the packet holding it.
local function request(code, id, attrs, secret, with_ma)
	local body = table.concat(attrs)
	local ma_at
	if with_ma then
		ma_at = #body
		body = body .. attr(80, ZERO16)
	end
	local len = 20 + #body
	local head = string.char(code, id, math.floor(len / 256), len % 256)
	if with_ma then
		local mac = hmac_md5(secret, head .. ZERO16 .. body)
		body = body:sub(1, ma_at + 2) .. mac
	end
	return head .. md5(head .. ZERO16 .. body .. secret) .. body
end

-- hostapd's answer (radius_msg_finish_das_resp): always with an MA.
local function answer(code, id, attrs, req_auth, secret)
	local body = table.concat(attrs) .. attr(80, ZERO16)
	local len = 20 + #body
	local head = string.char(code, id, math.floor(len / 256), len % 256)
	local mac = hmac_md5(secret, head .. req_auth .. body)
	body = body:sub(1, #body - 16) .. mac
	return head .. md5(head .. req_auth .. body .. secret) .. body
end

local function response_ok(pkt, req_auth, secret)
	local body_zero = pkt:sub(21, #pkt - 16) .. ZERO16
	local mac = hmac_md5(secret, pkt:sub(1, 4) .. req_auth .. body_zero)
	return pkt:sub(#pkt - 15) == mac
		and pkt:sub(5, 20) == md5(pkt:sub(1, 4) .. req_auth .. pkt:sub(21) .. secret)
end

local NAS = "00005e00530a"
local USER = attr(1, "alice")
local SESSION = attr(44, "0123456789abcdef")

-- LuaSocket double: the listening socket gets a queue; every other socket
-- records what it sent and returns what the test queues on it.
local function fake_socket()
	local f = {opened = {}, sent = {}}
	f.udp = function()
		local s = {queue = {}, out = {}, closed = false}
		function s:setsockname(addr, port) s.bound = addr .. ":" .. port return 1 end
		function s:settimeout() end
		function s:setpeername(ip, port) s.peer = ip .. ":" .. port return 1 end
		function s:send(d) s.out[#s.out + 1] = d return #d end
		function s:sendto(d, ip, port)
			f.sent[#f.sent + 1] = {data = d, to = ip .. ":" .. port}
			return #d
		end
		function s:receive()
			local q = table.remove(s.queue, 1)
			return q
		end
		function s:receivefrom()
			local q = table.remove(s.queue, 1)
			if not q then return nil, "timeout" end
			return q[1], q[2], q[3]
		end
		function s:close() s.closed = true end
		f.opened[#f.opened + 1] = s
		return s
	end
	return f
end

local function plan(entries) return das.compile(entries) end
local function nas_of(e) return e.nas_id or e.bssid end

local ONE = {
	{nas_id = nil, bssid = NAS, port = 3801, secret = "hop",
	 from = {"192.0.2.11/32 srv1", "198.51.100.0/24 srv2"}},
}

-- One request through a fresh dispatcher; returns srv, the fake socket
-- module, the forwarding socket (or nil) and what was logged.
local function relay(pkt, src, entries)
	local f = fake_socket()
	local srv = das.open(f, 3799)
	local p = plan(entries or ONE)
	srv.sock.queue = {{pkt, src or "192.0.2.11", 40000}}
	local log = with_stderr(function()
		das.step(srv, {[srv.sock] = true}, p, nas_of, 100)
	end)
	return srv, f, f.opened[2], log, p
end

return {
	{
		name = "das: parse locates the NAS-Identifier and Message-Authenticator, refuses the malformed",
		fn = function()
			local pkt = request(40, 7, {USER, attr(32, NAS), SESSION}, "s", true)
			local m = das.parse(pkt .. "junk")
			assert_eq(m.code, 40, "code")
			assert_eq(m.id, 7, "identifier")
			assert_eq(m.nas, NAS, "NAS-Identifier")
			assert_eq(m.data, pkt, "bytes past the length dropped")
			assert_eq(m.data:byte(m.ma), 80, "MA located")
			assert_nil(das.parse(pkt:sub(1, 19)), "shorter than a header")
			assert_nil(das.parse(pkt:sub(1, #pkt - 1)), "shorter than its length")
			assert_nil(das.parse(unhex("28010016") .. ZERO16 .. unhex("0105")), "attribute past the end")
			assert_nil(das.parse(unhex("28010016") .. ZERO16 .. unhex("0101")), "attribute length 1")
			assert_nil(das.parse(unhex("2801001a") .. ZERO16 .. unhex("5006") .. "abcd"),
				"an MA that is not 16 bytes")
			assert_nil(das.parse(nil), "nothing")
			assert_nil(das.parse(request(40, 1, {}, "s"):sub(1, 2) .. "\16\1" .. string.rep("x", 4096)),
				"declared length over 4096")
			assert_nil(das.parse(request(40, 1, {USER}, "s")).nas, "no NAS-Identifier")
		end
	},
	{
		name = "das: verify_request checks the authenticator and the MA with the secret",
		fn = function()
			for _, with_ma in ipairs({false, true}) do
				local m = das.parse(request(40, 1, {USER, attr(32, NAS)}, "sekrit", with_ma))
				assert_true(das.verify_request(m, "sekrit"), "the right secret")
				assert_false(das.verify_request(m, "other"), "a wrong one")
			end
			-- An MA that does not match while the authenticator does: the MA
			-- is part of what the authenticator hashes, so re-hash after.
			local pkt = request(40, 1, {USER, attr(32, NAS)}, "sekrit", true)
			local bad = pkt:sub(1, #pkt - 1) .. string.char((pkt:byte(#pkt) + 1) % 256)
			bad = bad:sub(1, 4) .. md5(bad:sub(1, 4) .. ZERO16 .. bad:sub(21) .. "sekrit") .. bad:sub(21)
			assert_false(das.verify_request(das.parse(bad), "sekrit"), "a forged MA")
			-- Without a digest backend nothing verifies.
			local real = das._md5
			das._md5 = function() return nil end
			assert_false(das.verify_request(das.parse(pkt), "sekrit"), "no MD5, no match")
			das._md5 = real
		end
	},
	{
		name = "das: sign_request and sign_response are what hostapd computes",
		fn = function()
			for _, with_ma in ipairs({false, true}) do
				local pkt = request(43, 9, {USER, attr(32, NAS), SESSION}, "srv", with_ma)
				local out = das.sign_request(das.parse(pkt), "hop")
				assert_eq(out, request(43, 9, {USER, attr(32, NAS), SESSION}, "hop", with_ma),
					"re-signed byte for byte")
			end
			local req_auth = string.rep("A", 16)
			local resp = answer(41, 9, {attr(101, "\0\0\0\201")}, string.rep("B", 16), "hop")
			local out = das.sign_response(das.parse(resp), req_auth, "srv")
			assert_true(response_ok(out, req_auth, "srv"), "verifies against the original request")
			assert_eq(out, answer(41, 9, {attr(101, "\0\0\0\201")}, req_auth, "srv"),
				"byte for byte")
		end
	},
	{
		name = "das: cidr, compile and the firmware's match order",
		fn = function()
			local net, bits = das.cidr("198.51.100.0/24")
			assert_eq(bits, 24, "prefix")
			assert_eq(net, ((198 * 256 + 51) * 256 + 100) * 256, "network")
			assert_eq(select(2, das.cidr("192.0.2.1")), 32, "bare address /32")
			assert_nil(das.cidr("192.0.2.0/33"), "over 32")
			assert_nil(das.cidr("192.0.2.256"), "not an address")
			local p = plan({
				{nas_id = "corp", port = 3801, secret = "h1", from = {"192.0.2.0/24 wrong", "192.0.2.11 right"}},
				{nas_id = "corp", port = 3802, secret = "h2", from = {"0.0.0.0/0 any"}},
				{nas_id = "corp-2", port = 3803, secret = "h3", from = {"192.0.2.11/32 right", "junk x"}},
			})
			assert_eq(#p[3].from, 1, "an unparsable client is left out")
			local function pick(nas, secret, src)
				local m = das.parse(request(40, 1, {attr(32, nas)}, secret))
				local e, c = das.match(p, src or "192.0.2.11", m, nas_of)
				return e and e.port, c and c.secret
			end
			local port, sec = pick("corp", "right")
			assert_eq(port, 3801, "the first WLAN of that NAS-Identifier")
			assert_eq(sec, "right", "its second client: the first holds the sender but fails the secret")
			assert_eq(pick("corp", "any"), 3802, "on to the next WLAN with the name")
			assert_eq(pick("corp", "right", "198.51.100.9"), nil, "nobody takes that sender with that secret")
			assert_eq(pick("corp", "any", "198.51.100.9"), 3802, "/0 takes every sender")
			assert_eq(pick("corp-2", "right"), 3803, "exact name")
			assert_eq(pick("corp-", "right"), nil, "a prefix of a name is not the name")
			assert_eq(pick("corp", "any", "2001:db8::1"), nil, "IPv4 only")
		end
	},
	{
		name = "das: a request goes to hostapd re-signed, the answer back re-signed",
		fn = function()
			local pkt = request(40, 5, {USER, attr(32, NAS), SESSION}, "srv1", true)
			local srv, f, fwd = relay(pkt)
			assert_eq(srv.sock.bound, "*:3799", "listening on the controller's port")
			assert_eq(fwd.peer, "127.0.0.1:3801", "to the WLAN's hostapd")
			assert_eq(fwd.out[1], request(40, 5, {USER, attr(32, NAS), SESSION}, "hop", true),
				"re-signed with hostapd's secret")
			local hop_auth = fwd.out[1]:sub(5, 20)
			fwd.queue = {answer(41, 5, {}, hop_auth, "hop")}
			das.step(srv, {[fwd] = true}, plan(ONE), nas_of, 101)
			assert_eq(#f.sent, 1, "one answer")
			assert_eq(f.sent[1].to, "192.0.2.11:40000", "to the sender")
			assert_true(response_ok(f.sent[1].data, pkt:sub(5, 20), "srv1"),
				"signed for the sender's own request and secret")
			assert_true(fwd.closed, "the forwarding socket is closed")
			assert_nil(next(srv.pending), "nothing waits")
		end
	},
	{
		name = "das: the same secret on both sides passes the bytes through",
		fn = function()
			local entries = {{bssid = NAS, port = 3801, secret = "same", from = {"192.0.2.11/32 same"}}}
			local pkt = request(43, 6, {attr(32, NAS)}, "same", true)
			local srv, f, fwd = relay(pkt, nil, entries)
			assert_eq(fwd.out[1], pkt, "unchanged towards hostapd")
			local resp = answer(45, 6, {}, pkt:sub(5, 20), "same")
			fwd.queue = {resp}
			das.step(srv, {[fwd] = true}, plan(entries), nas_of, 101)
			assert_eq(f.sent[1].data, resp, "and back")
		end
	},
	{
		name = "das: what the firmware drops is dropped, and said once a minute",
		fn = function()
			local function dropped(pkt, src, why)
				local srv, f, fwd, log = relay(pkt, src)
				assert_nil(fwd, "nothing forwarded: " .. why)
				assert_eq(#f.sent, 0, "nothing answered: " .. why)
				assert_contains(log, why, "logged")
				assert_true(log:find("srv1", 1, true) == nil, "never a secret")
				return srv
			end
			dropped(request(40, 1, {USER}, "srv1"), nil, "without a NAS-Identifier")
			dropped(request(40, 1, {attr(32, "other")}, "srv1"), nil, 'NAS-Identifier "other"')
			dropped(request(40, 1, {attr(32, NAS)}, "srv1"), "203.0.113.5", "from 203.0.113.5")
			dropped(request(40, 1, {attr(32, NAS)}, "wrong"), nil, "with that secret")
			dropped(request(41, 1, {attr(32, NAS)}, "srv1"), nil, "not a Disconnect-Request")
			dropped("garbage", nil, "not a Disconnect-Request")
			-- The same kind again within LOG_EVERY is quiet; after it, said again.
			local srv = das.open(fake_socket(), 3799)
			local pkt = request(40, 1, {USER}, "srv1")
			local function once(now)
				srv.sock.queue = {{pkt, "192.0.2.11", 1}}
				return with_stderr(function()
					das.step(srv, {[srv.sock] = true}, plan(ONE), nas_of, now)
				end)
			end
			assert_contains(once(100), "NAS-Identifier", "first")
			assert_eq(once(130), "", "quiet within the minute")
			assert_contains(once(161), "NAS-Identifier", "said again after it")
		end
	},
	{
		name = "das: an unanswered request expires, an answer that does not fit is dropped",
		fn = function()
			local pkt = request(40, 5, {attr(32, NAS)}, "srv1")
			local srv, f, fwd = relay(pkt)
			local list, soonest = das.sockets(srv)
			assert_eq(#list, 2, "the listener and the forwarding socket")
			assert_eq(soonest, 100 + das.TIMEOUT, "due in the firmware's 5 s")
			das.step(srv, {}, plan(ONE), nas_of, 104)
			assert_false(fwd.closed, "still waiting at 4 s")
			das.step(srv, {}, plan(ONE), nas_of, 105)
			assert_true(fwd.closed, "given up at 5 s")
			assert_nil(next(srv.pending), "forgotten")
			-- Another identifier, or an answer of the wrong kind.
			for _, resp in ipairs({answer(41, 6, {}, ZERO16, "hop"), answer(44, 5, {}, ZERO16, "hop")}) do
				local srv2, f2, fwd2 = relay(pkt)
				fwd2.queue = {resp}
				local log = with_stderr(function()
					das.step(srv2, {[fwd2] = true}, plan(ONE), nas_of, 101)
				end)
				assert_eq(#f2.sent, 0, "not passed on")
				assert_contains(log, "does not fit", "said")
			end
			assert_eq(#f.sent, 0, "the expired one answered nobody")
			-- A closed port: the connected socket reads the ICMP refusal.
			local srv3, f3, fwd3 = relay(pkt)
			fwd3.receive = function() return nil, "connection refused" end
			local log = with_stderr(function()
				das.step(srv3, {[fwd3] = true}, plan(ONE), nas_of, 101)
			end)
			assert_contains(log, "no answer from hostapd: connection refused", "said as such")
			assert_eq(#f3.sent, 0, "nothing sent back")
			assert_nil(next(srv3.pending), "and forgotten")
		end
	},
	{
		name = "das: at most MAX_PENDING requests wait on hostapd",
		fn = function()
			local f = fake_socket()
			local srv = das.open(f, 3799)
			local p = plan(ONE)
			local log = with_stderr(function()
				for i = 1, das.MAX_PENDING + 1 do
					srv.sock.queue = {{request(40, i, {attr(32, NAS)}, "srv1"), "192.0.2.11", i}}
					das.step(srv, {[srv.sock] = true}, p, nas_of, 100)
				end
			end)
			assert_eq(#f.opened, das.MAX_PENDING + 1, "the listener and MAX_PENDING forwards")
			assert_contains(log, "already wait on hostapd", "the next is dropped")
			das.close(srv)
			for _, s in ipairs(f.opened) do assert_true(s.closed, "close closes every socket") end
		end
	},
	{
		name = "das: bssid_nas is hostapd's own NAS-Identifier default",
		fn = function()
			assert_eq(das.bssid_nas("00:00:5E:00:53:0A\n"), NAS, "12 lower-case hex digits")
			assert_nil(das.bssid_nas("00:00:5e"), "too short")
			assert_nil(das.bssid_nas(nil), "nothing read")
		end
	},
}
