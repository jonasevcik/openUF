--[[
	The controller's `ebtables.*` hardening rules, re-expressed in nftables.

	Every full system_cfg push carries a block of literal ebtables fragments the
	stock firmware replays (captured by the yesrab/openUF fork, 2026-09-15).
	Ten rules, two ideas:

	  -t nat -A PREROUTING  --in-interface  ath<n> -d BGA -j DROP     one per VAP
	  -t nat -A POSTROUTING --out-interface ath<n> -d BGA -j DROP     one per VAP
	  -t broute -A BROUTING -i ath1 -p 802_1Q -j DROP                 the VLAN-tagged SSID's VAP
	  -t broute -A BROUTING --vlan-id 10 -p 802_1Q -j DROP            every bridge port

	BGA is ebtables' name for the Bridge Group Address, 01:80:c2:00:00:00 --
	where STP BPDUs go. With STP off (OpenWrt's default) the kernel bridge
	FORWARDS frames to that address (br_handle_frame: BR_NO_STP -> forward), so
	a wireless client could inject BPDUs into the wired LAN. The 802_1Q rules
	say no client may inject VLAN-tagged frames, i.e. no VLAN hopping from the
	air.

	What is applied, and the one deliberate narrowing: both ideas on every
	AP-mode VAP netdev, in and out -- wireless clients are exactly who the
	controller's rules name. The `--vlan-id <n>` rule with no interface would
	on the stock firmware cover the wired sockets too, because there the tagged
	uplink is an 8021q sub-device (eth0.10) that takes tagged frames BEFORE the
	bridge sees them. On a DSA board openUF's tagged uplink is `br-lan.10`, on
	the bridge itself, so tagged frames DO traverse the bridge from the uplink
	socket -- a bridge-wide "drop VLAN 10" would kill the IoT WLAN's uplink,
	and telling the uplink socket apart from a client socket is a runtime
	detection that is refused when unsure. Refuse rather than guess: the tag
	drop covers the VAPs only, and that is documented as the scope.

	Mechanism as in firewall.lua/bcfilter.lua: its own `bridge` table rebuilt
	from scratch on every reconcile (idempotent, self-healing), kernel state
	that dies with a reboot and is rebuilt at startup from state.json's
	`l2guard` record plus the live VAP list. iifname/oifname in the bridge
	family are meta expressions and need kmod-nft-bridge, like the Blocker's
	rule; a rejected rule is warned about by name for the same reason.

	The VAP list is a snapshot, and VAPs come and go: a push that adds an SSID
	runs `wifi reload` asynchronously, so the netdev may not exist yet when the
	push is handled, and at boot wireless is often not up when the daemon
	starts. inform.lua therefore re-reads the list once a minute
	(_l2guard_resync) and rebuilds the table when it changed, rather than
	leaving a new VAP unguarded until the next push.
]]--

local M = {}
local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()

M._exec = os.execute

M.NFT_TABLE = "bridge openuf_l2guard"
M.BGA       = "01:80:c2:00:00:00"

-- ─── Parsing ─────────────────────────────────────────────────────────────────

-- The ebtables.* block, or nil when the blob carries none. Each recognised
-- shape lands in its list; anything else in `unknown`, verbatim, so a new
-- rule shape is visible rather than silently dropped.
function M.parse(sys_raw)
	if type(sys_raw) ~= "string" then return nil end
	local seen = false
	local out = {enabled = true, bpdu_in = {}, bpdu_out = {}, tag_in = {}, tag_vids = {}, unknown = {}}
	for line in (sys_raw .. "\n"):gmatch("([^\n]*)\n") do
		local k, v = line:match("^([^=]+)=(.*)$")
		if k == "ebtables.status" then
			seen = true
			out.enabled = (v == "enabled")
		elseif k and k:match("^ebtables%.%d+%.cmd$") then
			seen = true
			local dev = v:match("^%-t nat %-A PREROUTING %-%-in%-interface (%S+) %-d BGA %-j DROP$")
			if dev then
				out.bpdu_in[#out.bpdu_in + 1] = dev
			else
				dev = v:match("^%-t nat %-A POSTROUTING %-%-out%-interface (%S+) %-d BGA %-j DROP$")
				if dev then
					out.bpdu_out[#out.bpdu_out + 1] = dev
				else
					dev = v:match("^%-t broute %-A BROUTING %-i (%S+) %-p 802_1Q %-j DROP$")
					if dev then
						out.tag_in[#out.tag_in + 1] = dev
					else
						local vid = v:match("^%-t broute %-A BROUTING %-%-vlan%-id (%d+) %-p 802_1Q %-j DROP$")
						if vid then
							out.tag_vids[#out.tag_vids + 1] = tonumber(vid)
						else
							out.unknown[#out.unknown + 1] = v
						end
					end
				end
			end
		end
	end
	if not seen then return nil end
	return out
end

-- What to enforce, boiled down to the two device-wide booleans state.json
-- keeps: the controller emits the BPDU pair for every VAP and the tag drop
-- for the tagged one plus bridge-wide, so per-VAP bookkeeping adds nothing.
function M.spec_from(parsed)
	if type(parsed) ~= "table" or not parsed.enabled then
		return {bpdu = false, tagdrop = false}
	end
	return {
		bpdu    = (#parsed.bpdu_in > 0 or #parsed.bpdu_out > 0),
		tagdrop = (#parsed.tag_in > 0 or #parsed.tag_vids > 0),
	}
end

-- ─── Apply ───────────────────────────────────────────────────────────────────

local valid_ifname = util.valid_ifname

-- Rebuild the table to match spec on exactly these VAP netdevs. Returns the
-- number of rules installed (0 when there was nothing to enforce or nothing
-- to enforce it on; the table is deleted either way).
function M.reconcile(spec, ifnames)
	local T = M.NFT_TABLE
	if type(spec) ~= "table" or not (spec.bpdu or spec.tagdrop) then
		util.nft_apply(T, nil, M._exec)
		return 0
	end
	local names = {}
	for _, n in ipairs(ifnames or {}) do
		if valid_ifname(n) then
			names[#names + 1] = '"' .. n .. '"'
		else
			io.stderr:write("l2guard: ignoring odd interface name " .. ("%q"):format(tostring(n)) .. "\n")
		end
	end
	if #names == 0 then
		util.nft_apply(T, nil, M._exec)
		io.stderr:write("l2guard: no AP interfaces to protect yet -- rules deferred\n")
		return 0
	end
	local set = "{ " .. table.concat(names, ", ") .. " }"
	local stmts = {
		-- -300 is where ebtables' nat/broute PREROUTING sat; before bridging.
		"add chain " .. T .. " pre { type filter hook prerouting priority -300; policy accept; }",
		"add chain " .. T .. " post { type filter hook postrouting priority 0; policy accept; }",
	}
	local what = {}   -- statement index -> the rule's name, for the warning
	local function rule(chain, r, name)
		stmts[#stmts + 1] = "add rule " .. T .. " " .. chain .. " " .. r
		what[#stmts] = name
	end
	if spec.bpdu then
		rule("pre",  "iifname " .. set .. " ether daddr " .. M.BGA .. " drop", "BPDU drop (in)")
		rule("post", "oifname " .. set .. " ether daddr " .. M.BGA .. " drop", "BPDU drop (out)")
	end
	if spec.tagdrop then
		rule("pre",  "iifname " .. set .. " ether type vlan drop", "VLAN-tag drop")
	end
	local _, failed = util.nft_apply(T, stmts, M._exec)
	local n = 0
	for i = 1, #stmts do
		if what[i] and not failed[i] then
			n = n + 1
		elseif what[i] then
			io.stderr:write("openuf: l2guard: nft rejected the " .. what[i] .. " rule. iifname/oifname in the "
				.. "bridge family need kmod-nft-bridge (apk add kmod-nft-bridge); without it the "
				.. "controller's ebtables rules are NOT enforced.\n")
		end
	end
	return n
end

-- ─── Hairpin on force-isolated BSSes ─────────────────────────────────────────
--
-- OpenWrt forces ap_isolate=1 on any BSS with multicast_to_unicast or
-- proxy_arp (/usr/share/ucode/wifi/ap.uc), whatever UCI `isolate` says --
-- i.e. whenever the controller's Multicast Enhancement or Proxy ARP is on.
-- Station-to-station traffic then has to hairpin through the bridge, and
-- hostapd's x_snoop sets brport/hairpin_mode (and proxyarp_wifi for
-- proxy_arp) once, at BSS setup. A reconfigure that re-enslaves the port
-- after that leaves it with the kernel's defaults (both 0), and every frame
-- between two clients of that BSS -- unicast and mDNS alike -- is dropped
-- without a trace. Seen live 2026-10-07 on the Archer C5's ath10k BSS: a
-- Google Home stereo pair on the same radio could no longer find each
-- other, for eleven days, while every other BSS on both APs was fine.
-- Nothing in OpenWrt re-checks the flags, so this does.
--
-- Where Client Isolation was asked for, hairpin must be off instead, or the
-- bridge hands the clients' frames back to each other. netifd knows this
-- (system-linux.c: hairpin = (mcast2ucast or proxyarp) and not isolate), but
-- hostapd turns hairpin on for proxy_arp regardless, and its config cannot
-- tell a requested ap_isolate from a forced one. So the caller says which
-- netdevs isolate.

M._list_hostapd_confs = function()
	local p = io.popen("ls /var/run/hostapd-phy*.conf 2>/dev/null")
	if not p then return {} end
	local out = {}
	for line in p:lines() do out[#out + 1] = line end
	p:close()
	return out
end

M._read = util.read_file

M._write = function(path, value)
	local f = io.open(path, "w")
	if not f then return false end
	local ok = f:write(value)
	f:close()
	return ok ~= nil
end

-- One entry per BSS of a hostapd config: `interface=` opens the first,
-- each `bss=` the next.
function M.parse_hostapd_bsses(text)
	local out, cur = {}, nil
	for line in ((text or "") .. "\n"):gmatch("([^\n]*)\n") do
		local k, v = line:match("^([%w_]+)=(.*)$")
		if k == "interface" or k == "bss" then
			cur = {ifname = v}
			out[#out + 1] = cur
		elseif cur and k then
			cur[k] = v
		end
	end
	return out
end

-- The brport flags each force-isolated, bridged BSS needs: hairpin_mode
-- always, proxyarp_wifi only with proxy_arp (hostapd sets it for nothing
-- else).
function M.hairpin_wants(bsses)
	local wants = {}
	for _, b in ipairs(bsses or {}) do
		local mc, pa = b.multicast_to_unicast == "1", b.proxy_arp == "1"
		if b.ap_isolate == "1" and (mc or pa) and (b.bridge or "") ~= "" then
			if valid_ifname(b.ifname) then
				wants[#wants + 1] = {ifname = b.ifname, proxyarp = pa}
			else
				io.stderr:write("l2guard: ignoring odd interface name " .. ("%q"):format(tostring(b.ifname)) .. "\n")
			end
		end
	end
	return wants
end

-- Re-assert the flags wherever they read wrong. Writes only such a flag, and
-- says so: a correction is the OpenWrt race having happened, which should
-- stay visible. isolation returns a map of netdev to whether its WLAN asks for
-- Client Isolation (ucihelper.ifname_isolation); it costs a fork, so it is
-- asked only when some BSS needs a flag. For a netdev it does not list, or
-- with no map at all, hairpin_mode is not touched: either value would be a
-- guess. Returns the number of flags rewritten.
function M.reconcile_hairpin(isolation)
	local bsses = {}
	for _, path in ipairs(M._list_hostapd_confs()) do
		for _, b in ipairs(M.parse_hostapd_bsses(M._read(path))) do bsses[#bsses + 1] = b end
	end
	local fixed = 0
	local wants = M.hairpin_wants(bsses)
	local isolated = wants[1] and isolation and isolation()
	for _, w in ipairs(wants) do
		local base = "/sys/class/net/" .. w.ifname .. "/brport/"
		local iso
		if isolated then iso = isolated[w.ifname] end
		local flags = {}
		if iso ~= nil then flags[1] = "hairpin_mode" end
		if w.proxyarp then flags[#flags + 1] = "proxyarp_wifi" end
		for _, flag in ipairs(flags) do
			local clear = iso and flag == "hairpin_mode"
			local want = clear and "0" or "1"
			local cur = M._read(base .. flag)
			-- nil: the port is not enslaved (yet) -- nothing to fix.
			if cur and cur:match("^%s*(%d+)") ~= want then
				if M._write(base .. flag, want) then
					fixed = fixed + 1
					io.stderr:write("openuf: l2guard: " .. (clear and "cleared " or "re-asserted ")
						.. flag .. " on " .. w.ifname .. (clear
						and " (Client Isolation is on; the bridge would hand clients' frames back)\n"
						or " (ap_isolate is forced on; clients of this BSS could not reach each other)\n"))
				else
					io.stderr:write("openuf: l2guard: could not set " .. flag .. " on " .. w.ifname .. "\n")
				end
			end
		end
	end
	return fixed
end

return M
