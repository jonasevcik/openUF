--[[
	RADIUS Dynamic Authorization dispatcher (RFC 5176 Disconnect-Request and
	CoA-Request): one UDP port for the whole AP, in front of each WLAN's own
	hostapd DAS listener on 127.0.0.1.

	What the controller sends and what UniFi firmware does with it (U7LR
	6.8.2 ubntbox + mcad's radius-da-dispatcher): docs/WIRE-REFERENCE.md,
	"The DAS dispatcher". In short: route by NAS-Identifier, accept a sender
	whose CIDR and secret verify, re-sign towards hostapd on 127.0.0.1 and
	back, wait 5 s. openUF matches a NAS-Identifier exactly (the firmware
	matches a prefix) and relays only Disconnect-Request and CoA-Request.

	Pure apart from the socket and the two digests below.
]]--

local M = {}

-- MD5 and HMAC-MD5 (crypto.md5/hmac_md5), wired in by inform.lua so the
-- binding is loaded once; the tests put their own here.
M._md5      = nil
M._hmac_md5 = nil

M.TIMEOUT     = 5      -- mcad: tv_sec 5 for the hostapd answer
M.MAX_PENDING = 16     -- requests waiting on hostapd at once
M.MAX_LEN     = 4096   -- RFC 2865's largest RADIUS packet
M.LOG_EVERY   = 60     -- seconds between two log lines of the same kind

M.DISCONNECT_REQUEST = 40
M.COA_REQUEST        = 43
local NAS_IDENTIFIER, MESSAGE_AUTHENTICATOR = 32, 80
local ZERO16 = string.rep("\0", 16)

-- The packet as a table, or nil when it is not a well-formed RADIUS packet.
-- Bytes past the declared length are dropped (RFC 2865 3); the first
-- NAS-Identifier and Message-Authenticator are located.
function M.parse(data)
	if type(data) ~= "string" or #data < 20 then return nil end
	local len = data:byte(3) * 256 + data:byte(4)
	if len < 20 or len > #data or len > M.MAX_LEN then return nil end
	data = data:sub(1, len)
	local m = {code = data:byte(1), id = data:byte(2), auth = data:sub(5, 20), data = data}
	local i = 21
	while i <= len do
		if i + 1 > len then return nil end
		local t, l = data:byte(i), data:byte(i + 1)
		if l < 2 or i + l - 1 > len then return nil end
		if t == NAS_IDENTIFIER and not m.nas then
			m.nas = data:sub(i + 2, i + l - 1)
		elseif t == MESSAGE_AUTHENTICATOR and not m.ma then
			if l ~= 18 then return nil end
			m.ma = i
		end
		i = i + l
	end
	return m
end

-- The attributes with the Message-Authenticator's value replaced by mac.
local function body_with(m, mac)
	local d = m.data
	if not m.ma then return d:sub(21) end
	return d:sub(21, m.ma + 1) .. mac .. d:sub(m.ma + 18)
end

-- RFC 5176 3.5 / RFC 3579 3.2: the Request Authenticator is
-- MD5(Code|Identifier|Length|16 zero octets|Attributes|Secret), and a
-- Message-Authenticator is HMAC-MD5 over the packet with both it and the
-- authenticator zeroed (hostapd radius_msg_verify_das_req).
function M.verify_request(m, secret)
	local d = m.data
	local hash = M._md5(d:sub(1, 4) .. ZERO16 .. d:sub(21) .. secret)
	if hash == nil or hash ~= m.auth then return false end
	if m.ma then
		local mac = M._hmac_md5(secret, d:sub(1, 4) .. ZERO16 .. body_with(m, ZERO16))
		if mac == nil or mac ~= d:sub(m.ma + 2, m.ma + 17) then return false end
	end
	return true
end

-- m as a request signed with secret.
function M.sign_request(m, secret)
	local d = m.data
	local body = body_with(m, ZERO16)
	if m.ma then
		body = body_with(m, M._hmac_md5(secret, d:sub(1, 4) .. ZERO16 .. body))
	end
	return d:sub(1, 4) .. M._md5(d:sub(1, 4) .. ZERO16 .. body .. secret) .. body
end

-- m as an answer to a request whose authenticator was req_auth, signed with
-- secret: the Message-Authenticator over the packet holding req_auth, then
-- MD5(Code|Identifier|Length|req_auth|Attributes|Secret)
-- (hostapd radius_msg_finish_das_resp).
function M.sign_response(m, req_auth, secret)
	local d = m.data
	local body = body_with(m, ZERO16)
	if m.ma then
		body = body_with(m, M._hmac_md5(secret, d:sub(1, 4) .. req_auth .. body))
	end
	return d:sub(1, 4) .. M._md5(d:sub(1, 4) .. req_auth .. body .. secret) .. body
end

local function ipv4(s)
	local a, b, c, d = tostring(s):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return nil end
	a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
	if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
	return ((a * 256 + b) * 256 + c) * 256 + d
end

-- "a.b.c.d/n" (a bare address is /32) -> network as a number, prefix
-- length; nil for anything else or n > 32.
function M.cidr(s)
	local addr, bits = tostring(s):match("^([^/]+)/(%d+)$")
	if not addr then addr, bits = s, "32" end
	local net, n = ipv4(addr), tonumber(bits)
	if not net or n > 32 then return nil end
	return net, n
end

local function inside(ip, net, bits)
	if bits == 0 then return true end
	local size = 2 ^ (32 - bits)
	return math.floor(ip / size) == math.floor(net / size)
end

-- The WLANs as the dispatcher keeps them, from ucihelper.das_plan()'s
-- entries ({nas_id, port, secret, from = {"<cidr> <secret>", ...}, ...}):
-- each client parsed once. A client that does not parse is left out.
function M.compile(entries)
	local out = {}
	for _, e in ipairs(entries or {}) do
		local from = {}
		for _, s in ipairs(e.from or {}) do
			local cidr, secret = tostring(s):match("^(%S+) (.+)$")
			local net, bits = M.cidr(cidr)
			if net then from[#from + 1] = {net = net, bits = bits, secret = secret} end
		end
		local c = {}
		for k, v in pairs(e) do c[k] = v end
		c.from = from
		out[#out + 1] = c
	end
	return out
end

-- The WLAN and the client a request from src_ip belongs to, in the
-- firmware's order: WLANs whose NAS-Identifier is the request's
-- (nas_of(entry) gives it; the BSSID one is looked up live), then clients
-- whose CIDR holds the sender and whose secret verifies the packet.
function M.match(plan, src_ip, m, nas_of)
	local ip = ipv4(src_ip)
	if not ip then return nil end
	for _, e in ipairs(plan or {}) do
		if nas_of(e) == m.nas then
			for _, c in ipairs(e.from) do
				if inside(ip, c.net, c.bits) and M.verify_request(m, c.secret) then
					return e, c
				end
			end
		end
	end
	return nil
end

-- The listening side. srv = {sock, port, pending = {[fwd socket] = req}}.
function M.open(socket, port)
	local u = socket.udp()
	if not u then return nil, "no UDP socket" end
	local ok, err = u:setsockname("*", port)
	if not ok then u:close() return nil, err end
	u:settimeout(0)
	return {sock = u, port = port, pending = {}, said = {}, socket = socket}
end

function M.close(srv)
	if not srv then return end
	for f in pairs(srv.pending) do f:close() end
	srv.pending = {}
	srv.sock:close()
end

local function say(srv, kind, now, msg)
	if (srv.said[kind] or -math.huge) > now then return end
	srv.said[kind] = now + M.LOG_EVERY
	io.stderr:write("das: " .. msg .. "\n")
end

-- Every socket the select should watch, and the soonest deadline.
function M.sockets(srv, list)
	list = list or {}
	local soonest
	list[#list + 1] = srv.sock
	for f, req in pairs(srv.pending) do
		list[#list + 1] = f
		if not soonest or req.deadline < soonest then soonest = req.deadline end
	end
	return list, soonest
end

-- One request off the listening socket.
local function on_request(srv, plan, nas_of, now)
	local data, ip, port = srv.sock:receivefrom(M.MAX_LEN)
	if not data then return end
	local m = M.parse(data)
	if not m or (m.code ~= M.DISCONNECT_REQUEST and m.code ~= M.COA_REQUEST) then
		say(srv, "parse", now, "dropping a datagram from " .. tostring(ip)
			.. " that is not a Disconnect-Request or CoA-Request")
		return
	end
	if not m.nas then
		say(srv, "nas", now, "dropping a request from " .. tostring(ip)
			.. " without a NAS-Identifier (needed to pick the WLAN)")
		return
	end
	local e, c = M.match(plan, ip, m, nas_of)
	if not e then
		say(srv, "match", now, ("no WLAN with NAS-Identifier %q takes requests from %s with "
			.. "that secret -- dropped"):format(m.nas, tostring(ip)))
		return
	end
	local n = 0
	for _ in pairs(srv.pending) do n = n + 1 end
	if n >= M.MAX_PENDING then
		say(srv, "busy", now, M.MAX_PENDING .. " requests already wait on hostapd -- dropped")
		return
	end
	local out = (c.secret == e.secret) and m.data or M.sign_request(m, e.secret)
	local f = srv.socket.udp()
	if not f then return end
	f:settimeout(0)
	if not (f:setpeername("127.0.0.1", e.port) and f:send(out)) then
		f:close()
		say(srv, "fwd", now, "cannot reach hostapd on 127.0.0.1:" .. tostring(e.port))
		return
	end
	srv.pending[f] = {ip = ip, port = port, code = m.code, id = m.id, auth = m.auth,
		secret = c.secret, resign = c.secret ~= e.secret, deadline = now + M.TIMEOUT}
end

-- hostapd's answer on a forwarding socket: back to the sender, re-signed.
local function on_answer(srv, f, now)
	local req = srv.pending[f]
	srv.pending[f] = nil
	local data, err = f:receive(M.MAX_LEN)
	f:close()
	if not data then
		say(srv, "silent", now, "no answer from hostapd: " .. tostring(err))
		return
	end
	local m = M.parse(data)
	if not m or m.id ~= req.id or (m.code ~= req.code + 1 and m.code ~= req.code + 2) then
		say(srv, "answer", now, "dropping an answer from hostapd that does not fit its request")
		return
	end
	local out = req.resign and M.sign_response(m, req.auth, req.secret) or m.data
	srv.sock:sendto(out, req.ip, req.port)
end

-- Serve what select found readable (a set of sockets), then drop the
-- requests hostapd left unanswered for M.TIMEOUT.
function M.step(srv, readable, plan, nas_of, now)
	for f in pairs(srv.pending) do
		if readable[f] then on_answer(srv, f, now) end
	end
	if readable[srv.sock] then on_request(srv, plan, nas_of, now) end
	for f, req in pairs(srv.pending) do
		if req.deadline <= now then
			srv.pending[f] = nil
			f:close()
		end
	end
end

-- The NAS-Identifier hostapd uses when none was pushed: its BSSID as 12
-- lower-case hex digits (OpenWrt hostapd.uc; UniFi hostapd's "$bssid").
function M.bssid_nas(mac)
	mac = type(mac) == "string" and mac:match("%S+")
	if not mac then return nil end
	local hex = mac:lower():gsub(":", "")
	return hex:match("^%x+$") and #hex == 12 and hex or nil
end

return M
