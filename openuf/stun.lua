--[[
	STUN wake-up: how the controller makes a managed AP inform now, instead
	of at its next heartbeat, when it has a command or a config change for it.

	THE CONTROLLER (Network 10.6, stun.type=local, the default)

	It runs a classic RFC 3489 STUN server (jstun) on UDP 3478 and puts
	stun_url=stun://<host>:3478/ in every mgmt_cfg. It answers a Binding
	Request that carries a CHANGE-REQUEST attribute (it rejects one without)
	with MAPPED-ADDRESS = the request's source address. Whenever it queues a
	command or a config change for a connected device whose inform carried
	connect_request_ip and connect_request_port, it sends a "connection
	request" from port 3478 to that address: 20 bytes, type 0x8888, length 0,
	the rest zero.

	THE FIRMWARE (mcad stun_init/stun_send/stun_recv, firmware-confirmed
	for 4.0.15)

	One UDP socket bound to 0.0.0.0 on an ephemeral port, used only while the
	AP is managed and stun_url is set. Every 30 s (5 s after a failure) it
	sends a 28-byte Binding Request: a zero transaction id and CHANGE-REQUEST
	0. A Binding Response's MAPPED-ADDRESS becomes connect_request_ip and
	connect_request_port, both JSON strings, sent while the port is non-zero.
	A changed address triggers an inform at once, and so does a 0x8888
	packet. Neither checks the sender or the transaction id.

	Every send resolves the host again (U7LR 6.8.2 mcad: "resolve url for
	STUN", through a DNS cache that honours the TTL) and, when that fails,
	uses the last address that resolved ("use cached dns record"). openUF
	has no TTL to read, so a name costs one lookup per send (7 ms on the
	Archer C5); an IPv4 literal costs none, because LuaSocket's toip would
	send a reverse lookup for it.
]]--

local M = {}

M.PORT = 3478      -- the controller's STUN port, when stun_url names none
M.INTERVAL = 30    -- seconds between Binding Requests
M.RETRY = 5        -- seconds after a failed resolve or send
M.DRAIN = 64       -- packets read per wake-up at most

local T_BINDING_REQUEST  = 0x0001
local T_BINDING_RESPONSE = 0x0101
local T_CONN_REQUEST     = 0x8888
local A_MAPPED_ADDRESS   = 0x0001
local A_CHANGE_REQUEST   = 0x0003

local function u16(s, i) return s:byte(i) * 256 + s:byte(i + 1) end
local function be16(n) return string.char(math.floor(n / 256) % 256, n % 256) end

-- "stun://host:port/" -> host, port. nil for anything else.
function M.parse_url(url)
	if type(url) ~= "string" then return nil end
	local host, port = url:match("^stun://([^/:%[%]]+):?(%d*)/?$")
	if not host then return nil end
	port = tonumber(port) or M.PORT
	if port < 1 or port > 65535 then return nil end
	return host, port
end

-- 16 bytes nobody off the path can guess, or zeros where there is no source.
function M.random_id()
	local f = io.open("/dev/urandom", "rb")
	local id = f and f:read(16)
	if f then f:close() end
	return id or string.rep(string.char(0), 16)
end

-- The firmware's Binding Request, byte for byte but for the transaction id:
-- it sends zeros, openUF one per socket, so that a reply can be told from a
-- forged one whatever address it comes from.
function M.request(id)
	return be16(T_BINDING_REQUEST) .. be16(8) .. (id or string.rep(string.char(0), 16))
		.. be16(A_CHANGE_REQUEST) .. be16(4) .. string.rep(string.char(0), 4)
end

-- One datagram -> "wake", or "mapped", ip, port, or nil for anything else.
function M.parse(pkt)
	if type(pkt) ~= "string" or #pkt < 20 then return nil end
	local t = u16(pkt, 1)
	if t == T_CONN_REQUEST then return "wake" end
	if t ~= T_BINDING_RESPONSE then return nil end
	local i = 21
	while i + 3 <= #pkt do
		local at, len = u16(pkt, i), u16(pkt, i + 2)
		if i + 3 + len > #pkt then return nil end
		-- Family 1 is IPv4. The socket is IPv4, so an IPv6 mapping (family
		-- 2, which the firmware also takes) cannot be this socket's address.
		if at == A_MAPPED_ADDRESS and len >= 8 and pkt:byte(i + 5) == 1 then
			local port = u16(pkt, i + 6)
			local ip = ("%d.%d.%d.%d"):format(pkt:byte(i + 8, i + 11))
			if port == 0 then return nil end
			return "mapped", ip, port
		end
		i = i + 4 + len
	end
	return nil
end

-- A client: c = M.new(socket). socket is LuaSocket (or a test double).
function M.new(socket)
	return {socket = socket}
end

function M.close(c)
	if c.sock then pcall(c.sock.close, c.sock) end
	-- c.ip, the last address the name resolved to, outlives the socket:
	-- a re-initialised socket still has it to fall back on.
	c.sock, c.mapped_ip, c.mapped_port = nil, nil, nil
	c.id, c.peer, c.answered, c.stranger = nil, nil, nil, nil
	c.next_send = nil
end

-- Follow the wanted URL: open on a new one, close when there is none.
-- active is false while the AP is not managed.
function M.sync(c, url, active)
	local host, port = M.parse_url(url)
	if not (active and host) then
		if c.sock then M.close(c) end
		c.url = nil
		return
	end
	if c.url ~= url then
		M.close(c)
		if host ~= c.host then c.ip = nil end
		c.url, c.host, c.port = url, host, port
	end
	if not c.sock then
		local s, err = c.socket.udp()
		if not s then return nil, err end
		local ok, err2 = s:setsockname("*", 0)
		if not ok then pcall(s.close, s) return nil, err2 end
		s:settimeout(0)
		c.sock, c.id = s, M.random_id()
	end
	return true
end

local function is_ipv4(s)
	return type(s) == "string" and s:find("^%d+%.%d+%.%d+%.%d+$") ~= nil
end

-- The server's address for this send: the literal itself, a fresh lookup
-- of the name, or the last address the name resolved to when the lookup
-- fails. nil, err when it has never resolved.
local function resolve(c)
	if is_ipv4(c.host) then return c.host end
	local dns = c.socket.dns
	local ok, ip = false, nil
	if dns then ok, ip = pcall(dns.toip, c.host) end
	if ok and is_ipv4(ip) then
		c.ip = ip
		return ip
	end
	if c.ip then return c.ip, "cannot resolve " .. tostring(c.host) .. ", using " .. c.ip end
	return nil, "cannot resolve " .. tostring(c.host)
end

-- Send the Binding Request when due. now is in seconds. The second return
-- is a failure to report: a send can succeed and still carry one, when it
-- went to the last good address because the lookup failed.
function M.send_due(c, now)
	if not c.sock or (c.next_send and now < c.next_send) then return false end
	local ip, warn = resolve(c)
	if not ip then
		c.next_send = now + M.RETRY
		return false, warn
	end
	local req = M.request(c.id)
	local n, err = c.sock:sendto(req, ip, c.port)
	if n ~= #req then
		c.next_send = now + M.RETRY
		return false, err
	end
	c.peer = ip
	c.next_send = now + M.INTERVAL
	return true, warn
end

-- Read what is queued. Returns wake: true when the controller asked for an
-- inform or this socket's mapped address changed. The firmware checks no
-- sender; here a Binding Response must echo this socket's transaction id,
-- and a connection request (which has none) must come from the address last
-- sent to or from the one that last echoed it. The second return names the
-- first stranger.
function M.receive(c)
	if not c.sock then return false end
	local wake, warn = false, nil
	for _ = 1, M.DRAIN do
		local pkt, from = c.sock:receivefrom()
		if not pkt then
			local err = from
			-- Anything but "nothing queued" ends this socket; sync opens a
			-- new one on the next tick, as the firmware reinits.
			if err ~= "timeout" then M.close(c) end
			break
		end
		local kind, ip, port = M.parse(pkt)
		local heard
		if kind == "mapped" then
			heard = c.id ~= nil and pkt:sub(5, 20) == c.id
			if heard then c.answered = from end
		else
			heard = from ~= nil and (from == c.peer or from == c.answered)
		end
		if kind and not heard then
			if c.peer and not c.stranger then
				c.stranger = true
				warn = "ignoring packets from " .. tostring(from)
					.. " that do not answer " .. tostring(c.peer)
			end
		elseif kind == "wake" then
			wake = true
		elseif kind == "mapped" and (ip ~= c.mapped_ip or port ~= c.mapped_port) then
			c.mapped_ip, c.mapped_port = ip, port
			wake = true
		end
	end
	return wake, warn
end

-- The inform's connect_request_ip and connect_request_port, or nil.
function M.fields(c)
	if not (c and c.sock and c.mapped_port) then return nil end
	return c.mapped_ip, tostring(c.mapped_port)
end

return M
