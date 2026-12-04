--[[
	Guest WLAN enforcement: the controller's guest ebtables rules, replayed in
	nftables, plus the HTTP answer that sends an unauthorized guest to the
	portal. LAB-VALIDATED ONLY: never run against a real guest WLAN on the
	production APs.

	What the controller pushes (PROTOCOL-VALIDATION.md, "Guest portal
	(Hotspot)"; WIRE-REFERENCE.md, "Guest WLAN rules"): for every guest WLAN,
	portal on or off, a GUESTIN chain on each guest VAP's ingress and a
	GUESTOUT chain on its egress. With the portal off GUESTIN's policy is
	ACCEPT and the chains carry only the restrictions: IPv6, other broadcast
	and multicast dropped, the restricted subnets dropped, the DNS allow-list
	(ALLOW_DNS_SERVERS) and the walled garden. With it on the policy is DROP
	and the portal's accepts, redirects and AUTHORIZED_GUESTS come too, plus
	redirector.url and three iptables REDIRECTs for the frames the rules mark.
	The stock firmware (U7LR 6.8.2 ubntbox) replays every pushed rule as is,
	gated only on ebtables.status; it adds the members of AUTHORIZED_GUESTS
	(from authorize-guest) and a local HTTP/DNS answerer for the marked frames.

	openUF does the same: parse() translates each rule into nft, in the chain
	and position the push gives it (-I heads the chain, -A ends it), the
	chain's policy as its last rule, and reconcile() builds them all. A rule
	of a shape it does not know is logged and left out. The device's own
	parts are filled in at reconcile (see there), including a `selfrun`
	chain that lets every guest through while the controller is unreachable
	(set_selfrun); with selfrun_guest_mode=off the guest VAPs go down instead
	(inform._guest_selfrun).

	The walled garden ("Pre-Authorization Access") arrives in two halves, and
	the controller splits them by what the entry looks like
	(`com/ubnt/service/config/hyFnQ`, 10.6.106): every `allowed_subnet_<n>` /
	`restricted_subnet_<n>` that parses as an IP or CIDR becomes an ebtables
	rule, and every one that is a domain name (Guava
	`InternetDomainName.isValid`) becomes a `dnsmasq.walled_garden.1.site.<n>.
	{allowed,restricted}` key:

	- the IP half as port-less `-I GUESTIN -p 0x800 --ip-dst <net> -j ACCEPT`
	  and its `-I GUESTOUT ... --ip-src <net>` twin, replayed like any rule.
	- the domain half as spec.wg_allowed / spec.wg_restricted, names only.
	  Resolving them is the device's job: the firmware's `/bin/walled_action.sh`
	  (U7LR 6.8.2) runs `nslookup` over each name twice, dedupes the IPv4
	  answers and fills three chains (ALLOWED_DOMAIN_IN by --ip-dst,
	  ALLOWED_DOMAIN_OUT by --ip-src, RESTRICTED_DOMAIN_IN by --ip-dst), and
	  the controller pushes a `*/10 * * * *` cron job
	  (`syswrapper.sh refresh-walled-garden 1`) to redo it. openUF resolves
	  through M._resolve, keeps the last good answer per name
	  (state.json's guest_wg_ips) and re-resolves on the same ten minutes
	  (inform._guest_wg_resync), so a name that stops resolving neither opens
	  nor closes the garden on its own.

	Deliberate narrowings, all of them stated in README/USAGE:
	- The garden is IPv4 only, and resolved on the AP: a name whose answer
	  differs from the client's (a CDN, round-robin DNS) can be reachable by an
	  address openUF never saw. The firmware has the same limit.
	- A domain-only `restricted` list never arrives: the controller emits the
	  whole `dnsmasq.walled_garden` block only when the ALLOWED set is
	  non-empty, so restricted domains are dropped on its side (10.6.106).
	- DNS that reaches REDIRECT_DNS passes on to the server the guest asked.
	  The stock firmware answers an unauthorized guest's DNS itself (dnsmasq
	  on br0); openUF runs no resolver, and a captive-portal check needs real
	  answers to reach the HTTP step at all. ALLOW_DNS_SERVERS, when pushed,
	  still comes first: a server off the list is dropped.
	- No HTTPS answer. Marked 443 would need a certificate the client
	  trusts; it is dropped, so the client's HTTP probe is what finds the
	  portal.
	- The local answer needs an IPv4 address on the guest VAP's bridge: the
	  frame is handed to the bridge's own stack (ebtables `redirect`, here
	  `ether daddr set` + `pkttype set host`) and NAT-redirected to M.PORT,
	  and the reply leaves from that bridge. A guest WLAN on a VLAN bridge
	  without an address stays blocked but sees no portal.

	Mechanism as in firewall.lua/l2guard.lua: own tables, rebuilt from
	scratch on every reconcile, kernel state that dies with a reboot and is
	rebuilt at startup from state.json, each rebuild one nft transaction
	(util.nft_apply). The authorized set alone is refreshed in place
	(set_authorized), so an authorize-guest does not open a gap in the rest.
]]--

local M = {}
local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()

M._exec = os.execute

M.BRIDGE_TABLE = "bridge openuf_guest"
M.NAT_TABLE    = "ip openuf_guest"
-- The stock REDIRECT_HTTP mark; the iptables side matches it under
-- 0xc0000000.
M.MARK_HTTP    = "0x40000000"
-- Where the NAT-redirected HTTP is answered. Not 80: uhttpd/LuCI may hold it.
M.PORT         = 8820
-- The shape parse() returns. A stored spec of another shape (an older
-- openUF's) is not rebuilt from: inform asks the controller to push again.
M.SPEC_VERSION = 2

-- Names per list the garden will resolve. Each one costs two blocking
-- nslookups, and a blackholed resolver takes 5 s per lookup (musl's res_msend
-- cap, measured on the Archer C5), so an unbounded list is a stall measured in
-- minutes on a daemon whose heartbeat is 10 s. The controller's own UI offers
-- no such list length; anything past this is dropped with a line in the log.
M.WG_MAX_SITES = 32

-- ─── Parsing ─────────────────────────────────────────────────────────────────

local function is_ipv4(s)
	if type(s) ~= "string" then return false end
	local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return false end
	for _, o in ipairs({a, b, c, d}) do
		if tonumber(o) > 255 then return false end
	end
	return true
end

local function is_cidr(s)
	if type(s) ~= "string" then return false end
	local ip, len = s:match("^([%d%.]+)/(%d+)$")
	if ip then return is_ipv4(ip) and tonumber(len) <= 32 end
	return is_ipv4(s)
end

local function is_port(s)
	local n = tonumber(s)
	return n ~= nil and n >= 1 and n <= 65535 and n == math.floor(n)
end

-- A walled-garden site name, as strictly as the controller validates it before
-- sending it (Guava's InternetDomainName.isValid, read in 10.6.106): up to 253
-- characters of dot-separated labels, each 1-63 of letters, digits, '-' and
-- '_', none starting or ending with '-', and a rightmost label that is not all
-- digits -- which is what keeps an IPv4 literal out of this list, since those
-- entries travel as ebtables rules instead. One trailing dot is a valid
-- absolute name and is kept. Strict because the name reaches a resolver call:
-- no spaces, no shell metacharacters, nothing else.
function M.is_hostname(s)
	if type(s) ~= "string" or #s < 1 or #s > 253 then return false end
	local body = s:gsub("%.$", "")
	if body == "" or body:find("%.%.") then return false end
	local last
	for label in (body .. "."):gmatch("([^%.]*)%.") do
		if #label < 1 or #label > 63 then return false end
		if label:find("[^%w_%-]") then return false end
		if label:sub(1, 1) == "-" or label:sub(-1) == "-" then return false end
		last = label
	end
	return last ~= nil and last:match("^%d+$") == nil
end

local valid_ifname = util.valid_ifname

-- Chains only the guest ruleset uses: a rule naming one of them is the
-- guest ruleset's, whether or not translate() knows its shape.
local GUEST_CHAINS = {"GUESTIN", "GUESTOUT", "GUEST_DNS", "CAPTIVE_PORTAL",
	"REDIRECT_HTTP", "REDIRECT_HTTPS", "REDIRECT_DNS", "AUTHORIZED_GUESTS",
	"ALLOWED_DOMAIN_IN", "ALLOWED_DOMAIN_OUT", "RESTRICTED_DOMAIN_IN",
	"ALLOW_DNS_SERVERS"}

-- Whether an ebtables fragment belongs to the guest ruleset (l2guard leaves
-- these to this module rather than reporting them as unrecognised).
function M.is_guest_rule(v)
	if type(v) ~= "string" then return false end
	for _, c in ipairs(GUEST_CHAINS) do
		if (" " .. v .. " "):find(" " .. c .. " ", 1, true) then return true end
	end
	return false
end

-- The chains whose content is the device's own: the firmware answers the
-- frames they mark itself (see reconcile). Their pushed mark/redirect pair is
-- recognised and not stored.
local OWN = {REDIRECT_HTTP = true, REDIRECT_HTTPS = true, REDIRECT_DNS = true}

local PROTO = {["0x800"] = "ip", ["0x0800"] = "ip", IPv4 = "ip", ["0x806"] = "arp",
	["0x0806"] = "arp", ARP = "arp", arp = "arp", ["0x86dd"] = "ip6", IPv6 = "ip6",
	["0x888e"] = "0x888e"}
local PKTTYPE = {broadcast = "broadcast", multicast = "multicast", host = "host",
	otherhost = "other"}
local L4 = {["1"] = "icmp", ["6"] = "tcp", ["17"] = "udp"}
local ARPOP = {Request = "request", Reply = "reply", ["1"] = "request", ["2"] = "reply"}
local VERDICT = {ACCEPT = "accept", DROP = "drop", RETURN = "return"}

local function port_expr(s)
	local a, b = s:match("^(%d+):(%d+)$")
	if a then
		if is_port(a) and is_port(b) and tonumber(a) <= tonumber(b) then return a .. "-" .. b end
		return nil
	end
	return is_port(s) and s or nil
end

-- One `-t nat -A|-I <chain> <match>... -j <target>` as (chain, op, nft rule
-- body), or nil when any part of it is a shape openUF does not translate.
-- devs: the VAPs hooked into GUESTIN (an --in-interface match names one of
-- them, and every guest VAP is in that chain already). declared: the chains
-- the push declares, the only valid jump targets.
local function translate(v, devs, declared)
	local op, chain, rest = v:match("^%-t nat %-([AI]) ([%w_]+) (.+)$")
	if not op or not declared[chain] then return nil end
	local tok = {}
	for t in rest:gmatch("%S+") do tok[#tok + 1] = t end
	local f, i = {}, 1
	while i <= #tok do
		local k, a = tok[i], tok[i + 1]
		if a == nil then return nil end
		if k == "-j" then
			f.target, f.topts = a, {}
			for j = i + 2, #tok do f.topts[#f.topts + 1] = tok[j] end
			break
		elseif k == "-p" or k == "--proto" then
			f.proto = PROTO[a]
			if not f.proto then
				local n = a:match("^0x(%x%x%x%x)$")
				if not (n and tonumber(n, 16) >= 0x600) then return nil end
				f.proto = "0x" .. n:lower()
			end
		elseif k == "--in-interface" or k == "-i" then
			if not devs[a] then return nil end
		elseif k == "--pkttype-type" then
			f.pkttype = PKTTYPE[a]
			if not f.pkttype then return nil end
		elseif k == "--ip-proto" then
			local n = tonumber(a)
			if not (a:match("^%d+$") and n <= 255) then return nil end
			f.l4 = L4[a] or a
		elseif k == "--ip-sport" or k == "--ip-dport" then
			local p = port_expr(a)
			if not p then return nil end
			f[k == "--ip-sport" and "sport" or "dport"] = p
		elseif k == "--ip-src" or k == "--ip-dst" then
			if not is_cidr(a) then return nil end
			f[k == "--ip-src" and "saddr" or "daddr"] = a
		elseif k == "--arp-opcode" then
			f.arpop = ARPOP[a]
			if not f.arpop then return nil end
		else
			return nil
		end
		i = i + 2
	end
	if not f.target then return nil end
	if (f.l4 or f.saddr or f.daddr) and f.proto ~= "ip" then return nil end
	if (f.sport or f.dport) and f.l4 ~= "tcp" and f.l4 ~= "udp" then return nil end
	if f.arpop and f.proto ~= "arp" then return nil end
	local p = {}
	if f.proto then p[#p + 1] = "ether type " .. f.proto end
	if f.pkttype then p[#p + 1] = "meta pkttype " .. f.pkttype end
	if f.saddr then p[#p + 1] = "ip saddr " .. f.saddr end
	if f.daddr then p[#p + 1] = "ip daddr " .. f.daddr end
	if f.l4 and not (f.sport or f.dport) then p[#p + 1] = "ip protocol " .. f.l4 end
	if f.sport then p[#p + 1] = f.l4 .. " sport " .. f.sport end
	if f.dport then p[#p + 1] = f.l4 .. " dport " .. f.dport end
	if f.arpop then p[#p + 1] = "arp operation " .. f.arpop end
	if VERDICT[f.target] and #f.topts == 0 then
		p[#p + 1] = VERDICT[f.target]
	elseif declared[f.target] and #f.topts == 0 then
		p[#p + 1] = "jump " .. f.target:lower()
	else
		return nil
	end
	return chain, op, table.concat(p, " ")
end

-- A pushed rule inside one of the OWN chains: the controller's mark and its
-- redirect, nothing else.
local function own_rule(v)
	local c, mark = v:match("^%-t nat %-A ([%w_]+) %-j mark %-%-mark%-or (0x%x+) %-%-mark%-target CONTINUE$")
	if c then return OWN[c] and #mark <= 10 end
	c = v:match("^%-t nat %-A ([%w_]+) %-j redirect$")
	return c ~= nil and OWN[c] == true
end

-- The guest ruleset as pushed, or nil when the blob does not say (no
-- redirector.status: a partial push). The controller pushes it for every
-- guest WLAN, with the portal on or off: GUESTIN with policy DROP and the
-- portal's chains when it is on, policy ACCEPT and only the restrictions
-- (IPv6, broadcast, multicast, restricted subnets, the DNS allow-list, the
-- walled garden) when it is off (10.6.106 lab captures). Every rule is kept in
-- the chain and position the push gives it (-I heads the chain, -A ends it);
-- the chain's policy becomes its last rule.
--   enabled: there is a guest VAP hooked into GUESTIN, so something to enforce
--   portal:  the portal is on (redirector.status, a URL), so the HTTP answer
--            runs, guests report `authorized`, and selfrun applies
--   chains:  {{name =, policy = "accept"|"drop"|nil, rules = {nft body, ...},
--            own = true for REDIRECT_*}, ...} in declaration order
function M.parse(sys_raw)
	if type(sys_raw) ~= "string" then return nil end
	local spec = {v = M.SPEC_VERSION, enabled = false, portal = false, devs = {},
		chains = {}, wg_allowed = {}, wg_restricted = {}, unknown = {}}
	local status, wg_status
	local wg_rows = {allowed = {}, restricted = {}}
	local rules = {}
	-- One pattern per line: the key up to the first '=', the value to the end.
	for k, v in (sys_raw .. "\n"):gmatch("([^\n=]+)=([^\n]*)\n") do
		if k == "redirector.status" then
			status = v
		elseif k == "redirector.url" then
			-- Spliced into a Location header: one token, http(s) only.
			if v:match("^https?://[%w%.%-:%[%]]+[%S]*$") and not v:find("[%c\"<>\\]") then
				spec.url = v
			end
		elseif k:find("^ebtables%.%d+%.cmd$") and M.is_guest_rule(v) then
			rules[#rules + 1] = {n = tonumber(k:match("%d+")), v = v}
		elseif k:find("^dnsmasq%.walled_garden%.%d+%.") then
			local g, n, which = k:match("^dnsmasq%.walled_garden%.(%d+)%.site%.(%d+)%.(%a+)$")
			if g and wg_rows[which] then
				local rows = wg_rows[which]
				rows[#rows + 1] = {g = tonumber(g), n = tonumber(n), name = v}
			elseif k:match("^dnsmasq%.walled_garden%.%d+%.status$") then
				-- Only ever index 1 so far; one status for the whole garden.
				wg_status = v
			end
		end
	end
	-- ebtables runs them in index order; the blob is not promised to be.
	table.sort(rules, function(a, b) return a.n < b.n end)

	-- First the declarations and the hooks, so a jump can be checked.
	local declared, by_name, devs, rest = {}, {}, {}, {}
	for _, r in ipairs(rules) do
		local v = r.v
		local name, pol = v:match("^%-t nat %-N ([%w_]+)%s*(.*)$")
		local dev = v:match("^%-t nat %-A PREROUTING %-%-in%-interface (%S+) %-j GUESTIN$")
		local odev = v:match("^%-t nat %-A POSTROUTING %-%-out%-interface (%S+) %-j GUESTOUT$")
		if name then
			local policy = pol:match("^%-P (%u+)$")
			-- Only GUEST_CHAINS names get here, so none is one of reconcile's own.
			if (pol ~= "" and not (policy and VERDICT[policy])) or by_name[name] then
				spec.unknown[#spec.unknown + 1] = v
			else
				declared[name] = true
				-- ebtables' own default for a new chain is ACCEPT.
				local c = {name = name:lower(), policy = VERDICT[policy or "ACCEPT"],
					rules = {}, head = {}, own = OWN[name] or nil}
				if c.policy == "return" then c.policy = nil end
				by_name[name] = c
				spec.chains[#spec.chains + 1] = c
			end
		elseif dev then
			if valid_ifname(dev) then
				if not devs[dev] then spec.devs[#spec.devs + 1] = dev end
				devs[dev] = true
			else
				spec.unknown[#spec.unknown + 1] = v
			end
		elseif not (odev and valid_ifname(odev)) then
			rest[#rest + 1] = v
		end
	end
	for _, v in ipairs(rest) do
		local chain, op, body = translate(v, devs, declared)
		if chain and OWN[chain] then
			-- Only the mark and the redirect belong in these.
			spec.unknown[#spec.unknown + 1] = v
		elseif chain then
			local c = by_name[chain]
			if op == "I" then c.head[#c.head + 1] = body else c.rules[#c.rules + 1] = body end
		elseif not own_rule(v) then
			spec.unknown[#spec.unknown + 1] = v
		end
	end
	-- -I puts a rule at the head of the chain as it stands, so the last one
	-- inserted comes first.
	for _, c in ipairs(spec.chains) do
		local out = {}
		for j = #c.head, 1, -1 do out[#out + 1] = c.head[j] end
		for _, b in ipairs(c.rules) do out[#out + 1] = b end
		c.rules, c.head = out, nil
	end

	-- The garden's domain half, in push order (the controller iterates a Java
	-- Set, so its own order is arbitrary and the index is all there is), with
	-- the two lists indexed independently from 1.
	if wg_status == "enabled" then
		for _, which in ipairs({"allowed", "restricted"}) do
			local wrows = wg_rows[which]
			table.sort(wrows, function(a, b)
				if a.g ~= b.g then return a.g < b.g end
				return a.n < b.n
			end)
			local out, seen = {}, {}
			for _, r in ipairs(wrows) do
				if not M.is_hostname(r.name) then
					io.stderr:write("guestportal: ignoring malformed walled-garden site "
						.. ("%q"):format(tostring(r.name)) .. "\n")
				elseif not seen[r.name] then
					seen[r.name] = true
					if #out >= M.WG_MAX_SITES then
						io.stderr:write(("guestportal: walled garden: more than %d %s "
							.. "sites pushed -- %q and any after it are not enforced\n")
							:format(M.WG_MAX_SITES, which, r.name))
						break
					end
					out[#out + 1] = r.name
				end
			end
			spec[which == "allowed" and "wg_allowed" or "wg_restricted"] = out
		end
	end
	if status == nil then return nil end
	spec.enabled = #spec.devs > 0 and declared.GUESTIN == true
	spec.portal = spec.enabled and status == "enabled" and spec.url ~= nil
		and declared.REDIRECT_HTTP == true
	return spec
end

-- ─── Apply ───────────────────────────────────────────────────────────────────

local is_mac = util.is_mac

M._read = util.read_file

-- ─── The walled garden's domain half ────────────────────────────────────────

-- Every IPv4 a name resolves to, in the resolver's order. The seam the tests
-- replace; the default is the device's own resolver, which is what the UniFi
-- firmware's walled_action.sh uses (U7LR 6.8.2). Addresses are taken only
-- after the first "Name:" line -- the lines before it are the resolver's own
-- address, the same cut walled_action.sh's awk makes. Both output shapes are
-- read: "Address 1: <ip>" (the firmware's busybox) and the repeated
-- "Name:"/"Address: <ip>" pairs of OpenWrt 25.12's nslookup. AAAA answers
-- fall out on is_ipv4, since the chains are IPv4-only on both sides.
M._capture = util.capture
M._resolve = function(name)
	local out = {}
	if not M.is_hostname(name) then return out end
	local named = false
	for line in ((M._capture("nslookup " .. name) or "") .. "\n"):gmatch("([^\n]*)\n") do
		if line:match("^Name:") then
			named = true
		elseif named then
			local a = line:match("^Address%s*%d*:%s*(%S+)")
			if a and is_ipv4(a) then out[#out + 1] = a end
		end
	end
	return out
end

-- Resolve every name in names, keeping prev's answer for one that resolves to
-- nothing: a name that stops resolving must not quietly open the garden (an
-- allowed site) or close it (a restricted one). Names no longer pushed are
-- dropped. Like walled_action.sh, each name is asked twice and the answers
-- merged, so a round-robin record does not shrink the set on alternate runs.
--
-- `budget` is how many seconds of wall clock the whole pass may spend asking:
-- M._resolve blocks, and the daemon that calls this has a heartbeat to keep.
-- Past it no further name is asked; the names already done are kept, the rest
-- fall back on prev exactly as a name that failed to resolve does, and the
-- fourth return value says the pass was cut short so the caller can come back
-- sooner. A budget, not a deadline, so the clock is only ever M._now() --
-- inform.lua's own M._time is a different, test-stubbed one.
--
-- Returns the new {name = {ip, ...}} map, how many names could not be
-- resolved, whether the flattened address set changed, and whether the pass
-- ran out of time.
M._now = os.time
function M.resolve_garden(names, prev, budget)
	prev = type(prev) == "table" and prev or {}
	local map, failed, partial, said = {}, 0, false, false
	local deadline = tonumber(budget) and (M._now() + budget) or nil
	for _, name in ipairs(names or {}) do
		local out_of_time = deadline and M._now() >= deadline
		local ips, seen = {}, {}
		if not out_of_time then
			for n = 1, 2 do
				-- Also between the two asks, so one name can overrun the
				-- deadline by at most a single lookup.
				if n == 2 and deadline and M._now() >= deadline then
					partial = true
					break
				end
				for _, ip in ipairs(M._resolve(name) or {}) do
					if not seen[ip] then
						seen[ip] = true
						ips[#ips + 1] = ip
					end
				end
			end
		end
		if #ips > 0 then
			map[name] = ips
		else
			-- One line for the whole cut-off, not one per name left: the names
			-- after the deadline were never asked, so "did not resolve" would
			-- be wrong about every one of them.
			if out_of_time then
				if not said then
					said = true
					io.stderr:write("guestportal: walled garden: out of time at "
						.. name .. " -- the names from here on keep their last "
						.. "answer until the next refresh\n")
				end
				partial = true
				map[name] = prev[name]
			elseif prev[name] then
				failed = failed + 1
				io.stderr:write("guestportal: walled garden: " .. name
					.. " did not resolve -- keeping the last " .. #prev[name] .. " address(es)\n")
				map[name] = prev[name]
			else
				failed = failed + 1
				io.stderr:write("guestportal: walled garden: " .. name
					.. " did not resolve and has no earlier answer -- not enforced\n")
			end
		end
	end
	local function flat(m)
		local l = {}
		for _, ips in pairs(m) do for _, ip in ipairs(ips) do l[#l + 1] = ip end end
		table.sort(l)
		return table.concat(l, " ")
	end
	return map, failed, flat(map) ~= flat(prev), partial
end

-- A {name = {ip, ...}} map as one sorted, deduplicated address list, which is
-- what the rules are built from: two names behind the same CDN address must
-- not become two identical rules.
function M.garden_ips(map)
	local seen, out = {}, {}
	for _, ips in pairs(type(map) == "table" and map or {}) do
		for _, ip in ipairs(ips) do
			if is_ipv4(ip) and not seen[ip] then
				seen[ip] = true
				out[#out + 1] = ip
			end
		end
	end
	table.sort(out)
	return out
end

-- The MAC of the bridge a VAP is enslaved to, or nil when it is not bridged.
function M.bridge_mac(ifname)
	if not valid_ifname(ifname) then return nil end
	local raw = M._read("/sys/class/net/" .. ifname .. "/master/address")
	local mac = raw and raw:match("^%s*(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
	return mac and mac:lower() or nil
end

-- The statement that puts macs (a list) into the authorized set, or nil when
-- none is valid.
local function authorized_stmt(macs)
	local list = {}
	for _, mac in ipairs(macs or {}) do
		if is_mac(mac) then list[#list + 1] = mac:lower() end
	end
	if #list == 0 then return nil end
	return "add element " .. M.BRIDGE_TABLE .. " authorized { " .. table.concat(list, ", ") .. " }"
end
local SELFRUN_RULE = "add rule %s selfrun accept"

-- Refill the authorized set from macs (a list), flush and refill in one
-- transaction: an authorized guest is never dropped in between. False when
-- the table is not there.
function M.set_authorized(macs)
	local add = authorized_stmt(macs)
	return util.nft_run("flush set " .. M.BRIDGE_TABLE .. " authorized\n"
		.. (add and add .. "\n" or ""), M._exec, true)
end

-- selfrun_guest_mode=pass while the controller is unreachable: the firmware
-- appends an ACCEPT-all to AUTHORIZED_GUESTS, so every guest is let through
-- as an authorized one would be (still not into the restricted subnets),
-- since nobody can log in to the portal meanwhile. An empty chain otherwise.
-- Refreshed in place.
function M.set_selfrun(pass)
	return util.nft_run("flush chain " .. M.BRIDGE_TABLE .. " selfrun\n"
		.. (pass and SELFRUN_RULE:format(M.BRIDGE_TABLE) .. "\n" or ""), M._exec, true)
end

-- Rebuild both tables for spec (parse) on these VAPs ({ifname=, bridge_mac=}),
-- with macs authorized, selfrun (see set_selfrun) applied, and garden
-- ({allowed = {ip, ...}, restricted = {ip, ...}}, the resolved domain half of
-- the walled garden) enforced. Every pushed chain is built with its rules in
-- push order; the device fills its own parts as the firmware does:
--   AUTHORIZED_GUESTS     the authorized set, then the selfrun chain
--   ALLOWED_DOMAIN_IN/OUT the garden's resolved addresses, accepted
--   RESTRICTED_DOMAIN_IN  the restricted ones, dropped
--   REDIRECT_HTTP         the HTTP answer: to the bridge's own stack, marked
--   REDIRECT_HTTPS        dropped (no certificate a client would trust)
--   REDIRECT_DNS          accepted on to the server asked (no local resolver)
-- Returns the number of rules installed (0, tables gone, when there is
-- nothing to enforce or nothing to enforce it on).
function M.reconcile(spec, vaps, macs, selfrun, garden)
	local tables = {M.BRIDGE_TABLE, M.NAT_TABLE}
	if type(spec) ~= "table" or not spec.enabled or type(spec.chains) ~= "table" then
		util.nft_apply(tables, nil, M._exec)
		return 0
	end
	local names, redirect = {}, {}
	for _, v in ipairs(vaps or {}) do
		if valid_ifname(v.ifname) then
			names[#names + 1] = '"' .. v.ifname .. '"'
			if is_mac(v.bridge_mac) then redirect[#redirect + 1] = v end
		else
			io.stderr:write("guestportal: ignoring odd interface name "
				.. ("%q"):format(tostring(v.ifname)) .. "\n")
		end
	end
	if #names == 0 then
		util.nft_apply(tables, nil, M._exec)
		io.stderr:write("guestportal: no guest interfaces up yet -- rules deferred\n")
		return 0
	end
	local T = M.BRIDGE_TABLE
	local set = "{ " .. table.concat(names, ", ") .. " }"
	garden = type(garden) == "table" and garden or {}

	local stmts = {
		"add set " .. T .. " authorized { type ether_addr; }",
		"add chain " .. T .. " pre { type filter hook prerouting priority -300; policy accept; }",
		"add chain " .. T .. " post { type filter hook postrouting priority 0; policy accept; }",
		"add chain " .. T .. " selfrun",
	}
	local have, answers = {}, false
	for _, c in ipairs(spec.chains) do
		stmts[#stmts + 1] = "add chain " .. T .. " " .. c.name
		have[c.name] = true
	end
	local rules = {{"pre", "iifname " .. set .. " jump guestin"}}
	if have.guestout then rules[#rules + 1] = {"post", "oifname " .. set .. " jump guestout"} end
	local function add(chain, rule) rules[#rules + 1] = {chain, rule} end
	for _, c in ipairs(spec.chains) do
		local n = c.name
		if n == "redirect_http" then
			answers = true
			add(n, "meta mark set meta mark or " .. M.MARK_HTTP)
			for _, v in ipairs(redirect) do
				add(n, 'iifname "' .. v.ifname .. '" ether daddr set ' .. v.bridge_mac:lower()
					.. " meta pkttype set host accept")
			end
			add(n, "drop")
		elseif n == "redirect_https" then
			add(n, "drop")
		elseif n == "redirect_dns" then
			add(n, "accept")
		else
			for _, body in ipairs(c.rules or {}) do add(n, body) end
			if n == "authorized_guests" then
				add(n, "ether saddr @authorized accept")
				add(n, "jump selfrun")
			elseif n == "allowed_domain_in" then
				for _, ip in ipairs(garden.allowed or {}) do add(n, "ip daddr " .. ip .. " accept") end
			elseif n == "allowed_domain_out" then
				for _, ip in ipairs(garden.allowed or {}) do add(n, "ip saddr " .. ip .. " accept") end
			elseif n == "restricted_domain_in" then
				for _, ip in ipairs(garden.restricted or {}) do add(n, "ip daddr " .. ip .. " drop") end
			end
			if c.policy == "accept" or c.policy == "drop" then add(n, c.policy) end
		end
	end

	local first = #stmts + 1
	for _, r in ipairs(rules) do
		stmts[#stmts + 1] = "add rule " .. T .. " " .. r[1] .. " " .. r[2]
	end
	local last = #stmts
	stmts[#stmts + 1] = authorized_stmt(macs)
	if selfrun then stmts[#stmts + 1] = SELFRUN_RULE:format(T) end
	-- The marked frames reach the bridge's own stack; send them to M.PORT.
	if answers then
		stmts[#stmts + 1] = "add chain " .. M.NAT_TABLE .. " pre { type nat hook prerouting priority -101; }"
		stmts[#stmts + 1] = "add rule " .. M.NAT_TABLE .. " pre meta mark and 0xc0000000 == " .. M.MARK_HTTP
			.. " meta l4proto tcp redirect to :" .. M.PORT
	else
		-- No portal: nothing to answer, so no NAT table (in the same run).
		stmts[#stmts + 1] = "delete table " .. M.NAT_TABLE
	end
	local _, bad = util.nft_apply(tables, stmts, M._exec)

	local n, failed = 0, 0
	for i = first, last do
		if bad[i] then
			failed = failed + 1
			io.stderr:write("openuf: guestportal: nft rejected " .. ("%q"):format(rules[i - first + 1][2]) .. "\n")
		else
			n = n + 1
		end
	end
	if failed > 0 then
		io.stderr:write("openuf: guestportal: " .. failed .. " rule(s) not installed; iifname/oifname in "
			.. "the bridge family need kmod-nft-bridge. The guest restrictions are NOT fully enforced.\n")
	end
	if answers then
		if bad[#stmts] then
			io.stderr:write("openuf: guestportal: nft rejected the NAT redirect (kmod-nft-nat?). "
				.. "Guests stay blocked but are not shown the portal.\n")
		else
			n = n + 1
		end
		if #redirect < #names then
			io.stderr:write("openuf: guestportal: " .. (#names - #redirect) .. " guest interface(s) not "
				.. "bridged; their guests are blocked but not shown the portal\n")
		end
	end
	return n
end

-- ─── The HTTP answer ────────────────────────────────────────────────────────

local function urlencode(s)
	return (tostring(s):gsub("[^%w%-%._~]", function(c)
		return string.format("%%%02X", c:byte())
	end))
end

-- The station MAC behind an IPv4 address, from /proc/net/arp's text.
function M.arp_mac(ip, text)
	for line in ((text or "") .. "\n"):gmatch("([^\n]*)\n") do
		local a, flags, mac = line:match("^(%S+)%s+%S+%s+(%S+)%s+(%S+)")
		if a == ip and tonumber(flags) and tonumber(flags) % 4 >= 2 and is_mac(mac)
				and mac ~= "00:00:00:00:00:00" then
			return mac:lower()
		end
	end
	return nil
end

-- Where the portal is: the controller's redirect handler takes the guest
-- from id=, the AP from ap=, and refuses a t= more than 60 s from its own
-- clock (PROTOCOL-VALIDATION.md, "Guest portal (Hotspot)").
function M.location(ctx, mac, orig_url, ssid, now)
	local q = {"id=" .. urlencode(mac), "ap=" .. urlencode(ctx.ap or ""), "t=" .. string.format("%.0f", now)}
	if orig_url then q[#q + 1] = "url=" .. urlencode(orig_url) end
	if ssid then q[#q + 1] = "ssid=" .. urlencode(ssid) end
	return ctx.url .. (ctx.url:find("?", 1, true) and "&" or "?") .. table.concat(q, "&")
end

-- The request line and Host header, read with a bound: a guest is not
-- allowed to hold the inform loop.
local function read_request(client)
	local first, host
	for i = 1, 32 do
		local line = client:receive("*l")
		if not line or line == "" then break end
		if i == 1 then
			first = line
		else
			local h = line:match("^[Hh][Oo][Ss][Tt]:%s*([%w%.%-:%[%]]+)%s*$")
			if h then host = h end
		end
	end
	local path = first and first:match("^%u+ (/%S*) HTTP/%d%.%d$")
	if host and path and #path <= 1024 then return "http://" .. host .. path end
	return nil
end

-- Answer one waiting connection, if any. ctx: {url, ap, ssid_for(mac) or nil,
-- arp() -> /proc/net/arp text, now()}. Returns true when it answered.
function M.serve_one(server, ctx)
	local client = server:accept()
	if not client then return false end
	client:settimeout(1)
	local ok, err = pcall(function()
		local ip = client:getpeername()
		local orig = read_request(client)
		local mac = ip and M.arp_mac(ip, ctx.arp())
		if not mac then
			client:send("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\n"
				.. "Content-Length: 0\r\nConnection: close\r\n\r\n")
			return
		end
		local ssid = ctx.ssid_for and ctx.ssid_for(mac) or nil
		client:send("HTTP/1.1 302 Found\r\nLocation: " .. M.location(ctx, mac, orig, ssid, ctx.now())
			.. "\r\nCache-Control: no-cache, no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	end)
	client:close()
	if not ok then io.stderr:write("guestportal: answer failed: " .. tostring(err) .. "\n") end
	return true
end

-- A listening socket on M.PORT, or nil and the error.
function M.listen(socket)
	local server, err = socket.bind("*", M.PORT)
	if not server then return nil, err end
	server:settimeout(0)
	return server
end

return M
