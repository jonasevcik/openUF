--[[
	Per-port VLAN assignment, driven by the controller's `switch.*` push.

	Wire format mapped live 2026-07-19 (see PROTOCOL-VALIDATION.md's `switch.*`
	section) and parsed by inform.lua's M._parse_switch_system_cfg(), which
	hands this module:

	    {enabled = true,
	     vlans = {[1] = {...}, [20] = {...}},
	     ports = {[2] = {pvid = 20, vlans = {[1]="exclude", [20]="untagged"}}}}

	keyed by UniFi port_idx. The controller's untagged|tagged|exclude vocabulary
	maps 1:1 onto swconfig's port membership syntax ("3", "3t", absent).

	=== SCOPE AND LIMITS -- read before extending ===

	**Two backends, and they are not equally proven.** The ath79/swconfig boards
	(TP-Link WDR3500, Archer C5 v1, WR1043ND v2) get `switch_vlan` sections and
	need a modelmap physical-port map. Modern OpenWrt (21.02+) is DSA, where
	there is no switch table to write: M.dsa_apply moves the assigned socket out
	of br-lan and into that VLAN's bridge instead. `config bridge-vlan` is
	deliberately NOT used -- see PROTOCOL-VALIDATION.md for the netifd reasons.

	**swconfig is not verified against real switch hardware.** The validation
	container has no switch, no swconfig binary, and only a mock UCI. What is
	verified there: the wire format (live, against a real controller), the parse
	layer, and the UCI state this module produces (unit tests with a mock
	cursor). What is NOT: that the generated `switch_vlan` sections actually
	program a switch ASIC, that traffic lands on the right VLAN, or that the
	reload command behaves on real ath79. Same honesty as bcfilter.lua's
	nftables caveat.

	**DSA is verified on real hardware** -- a Xiaomi AX3000T against a real UCG
	Ultra, including the one-address-table hazard in both directions (the
	VLAN-aware VLAN bridge, `learning '0'`), the nft tap that gives the
	reporting back, and the uplink host entries that stop the flood toward
	those hosts.

	**Reversibility.** Assigning a port to a VLAN requires removing it from the
	stock VLAN's port list, so unlike the wireless side this module cannot stay
	entirely inside openuf_-prefixed sections. It therefore snapshots any
	pre-existing section's original `ports` string into openUF's state before
	the first mutation, and restore() puts them back.

	All operations are safe no-ops without dev.conf.vlan (an unknown board's
	switch port map must never be guessed -- that is how you strand a device).
]]--

local M = {}
local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()

-- Injectable, matching netconfig.lua/shaper.lua's convention.
M._exec = os.execute
-- Injectable stdout capture, for read-only switch introspection (the VLAN
-- table size). Same seam name and shape as ucihelper's.
M._popen = util.capture
M._uci  = nil   -- set by callers/tests; falls back to require("uci")

local OPENUF_VLAN_PREFIX = "openuf_swvlan"

local function get_uci()
	if M._uci then return M._uci end
	return require("uci")
end

-- Which switch backend this board uses. Only "swconfig" is actionable.
-- cursor: an open UCI cursor (so tests can drive this without a real system).
function M.detect_backend(cursor)
	local has_switch, has_bridge_vlan = false, false
	cursor:foreach("network", "switch", function() has_switch = true end)
	cursor:foreach("network", "bridge-vlan", function() has_bridge_vlan = true end)
	if has_switch then return "swconfig" end
	if has_bridge_vlan then return "dsa" end
	return "unknown"
end

-- Resolve a modelmap `swport` to a physical switch port number. It may name a
-- key in dev.conf.vlan.ports ("lan1") or be the physical number outright.
-- Returns nil when the board has no switch map or the name is not in it --
-- never a guess. Also used by inform.lua, which needs the mapping for every
-- socket including the uplink one physical_port() below refuses.
function M.resolve_swport(cfg, swport)
	local vlan = cfg and cfg.vlan
	if not (vlan and vlan.ports and swport) then return nil end
	return vlan.ports[swport] or tonumber(swport)
end

-- Does this board's modelmap name its uplink port statically? Boards whose
-- uplink socket is fixed (a dedicated WAN netdev, say) say so with
-- `uplink = true`; boards where the cable can sit in any LAN socket leave it
-- out and the uplink is detected at runtime instead.
local function has_static_uplink(net)
	for _, p in ipairs((net and net.ports) or {}) do
		if p.uplink then return true end
	end
	return false
end

-- Map a UniFi port_idx to this board's physical switch port number.
-- The chain is deliberately explicit and never guessed:
--   controller port_idx -> dev.conf.net.ports[].swport -> dev.conf.vlan.ports[]
-- Returns nil when any link is missing, which callers treat as "skip this port".
--
-- uplink_phys: the physical port the uplink cable is currently in
-- (sysinfo.uplink_phys_port), for modelmaps that do not name one statically.
-- Reassigning the uplink's VLAN strands the device, so that socket is refused
-- here -- and when a dynamic-uplink board cannot say which socket that is, so
-- is every port: fail closed, since the alternative is a coin flip on which
-- one takes the device off the network.
function M.physical_port(cfg, port_idx, uplink_phys)
	local net  = cfg and cfg.net
	local vlan = cfg and cfg.vlan
	if not (net and net.ports and vlan and vlan.ports) then return nil end
	for _, p in ipairs(net.ports) do
		if p.idx == port_idx then
			if p.uplink then return nil, "uplink" end
			if not p.swport then return nil, "no swport in modelmap" end
			local phys = M.resolve_swport(cfg, p.swport)
			if not phys then return nil, "swport not in dev.conf.vlan.ports" end
			if uplink_phys then
				if phys == uplink_phys then return nil, "uplink" end
			elseif not has_static_uplink(net) then
				return nil, "uplink port unknown"
			end
			return phys
		end
	end
	return nil, "no such port_idx"
end

-- Build the desired swconfig port string for one VLAN.
-- members: {[port_idx] = "untagged"|"tagged"|"exclude"}
-- uplink_phys: as for M.physical_port -- the socket that must never be moved.
-- Returns nil when the VLAN ends up with no member beyond the CPU port, so the
-- caller can skip writing an empty section.
function M.build_ports(cfg, vlan_id, members, uplink_phys)
	local cpu = cfg and cfg.vlan and cfg.vlan.cpu_lan
	if not cpu then return nil end
	local parts, any = {}, false
	-- The CPU port is always tagged: it carries every VLAN up to the SoC.
	parts[#parts + 1] = tostring(cpu) .. "t"
	local idxs = {}
	for idx in pairs(members) do idxs[#idxs + 1] = idx end
	table.sort(idxs)   -- stable, comparable output
	for _, idx in ipairs(idxs) do
		local mode = members[idx]
		local phys = M.physical_port(cfg, idx, uplink_phys)
		if phys and mode ~= "exclude" then
			parts[#parts + 1] = tostring(phys) .. (mode == "tagged" and "t" or "")
			any = true
		end
	end
	if not any then return nil end
	return table.concat(parts, " ")
end

-- Port string trunking one VLAN from the SoC out to the gateway: the CPU port
-- and the uplink socket, both tagged. Nothing else.
--
-- A VLAN-tagged SSID is useless without this. The bridge can be perfect and
-- the VAP up, and the switch still drops every VID it has no entry for once
-- `enable_vlan 1` is set -- which is the stock config on both validated
-- boards. Confirmed live: with the bridge in place and no VLAN 20 entry,
-- pinging the IoT gateway over the tagged interface lost 100% of packets;
-- adding a trunk took it to 0%.
--
-- Those two ports are the whole path: VAP -> br-openuf<id> -> eth0.<id> ->
-- CPU port -> uplink socket -> gateway. A LAN socket is never on it.
--
-- This used to tag EVERY LAN socket, on the reasoning that which one carries
-- the uplink is not knowable and `pvid` is untouched so wired clients see no
-- change. Both halves were wrong, and together they broke every untagged
-- wired host behind an AP running a tagged SSID:
--
--   * The uplink socket IS knowable -- sysinfo.uplink_phys_port() reads it out
--     of the switch's own ARL table, and apply() already has the answer.
--   * On the ar8216/ar8226/ar8229/ar8236 driver family, tagging is NOT per
--     (port, VLAN). ar8xxx_sw_set_ports() folds it into one global per-port
--     bitmask, `priv->vlan_tagged`, and __ar8216_setup_port() picks
--     AR8216_OUT_ADD_VLAN vs AR8216_OUT_STRIP_VLAN from that single bitmask
--     for every VLAN at once. So tagging a socket into VLAN 10 makes it
--     egress-tagged in VLAN 1 too, and the untagged host plugged into it
--     stops receiving. Diagnosed live on a TL-WDR3500 (AR8229): UCI held
--     VLAN 1 as "1 2 3 4 0t" while the switch reported "0t 1t 2t 3t 4t", and
--     a printer on socket 2 was transmitting but deaf.
--
-- The Archer C5's AR8327 has a real per-(port, VLAN) tag table -- ar8327.c
-- overrides the get/set-ports ops -- so it showed none of this, which is
-- exactly why the bug shipped: it is invisible on the board it was written
-- against. Trunking only what the VLAN needs is correct on both, and stops
-- the AR8327 boards making every wired socket a tagged member of the IoT
-- VLAN, which it had no business doing either.
--
-- A consequence worth knowing on the global-bitmask chips: a port cannot be
-- untagged in VLAN 1 and tagged in VLAN 10 at the same time, so running a
-- tagged wireless VLAN necessarily leaves the UPLINK socket egress-tagged for
-- VLAN 1 as well. UniFi gateways accept that (it is the live, working state
-- on the WDR3500), and it is confined to the one port facing the gateway.
--
-- Returns nil plus a reason when the uplink socket is not known; the caller
-- must hold rather than guess, since guessing wrong here strands the device.
function M.trunk_ports(cfg, vlan_id, uplink_phys)
	local cpu = cfg and cfg.vlan and cfg.vlan.cpu_lan
	local ports = cfg and cfg.vlan and cfg.vlan.ports
	if not (cpu and ports) then return nil end
	if not uplink_phys then return nil, "uplink unknown" end
	-- A board whose uplink is a netdev off its own PHY (the WDR3500's WAN
	-- socket, say) has no switch port to trunk through; uplink_phys is nil
	-- there and we never reach this line.
	if tonumber(uplink_phys) == tonumber(cpu) then return tostring(cpu) .. "t" end
	return ("%dt %dt"):format(tonumber(cpu), tonumber(uplink_phys))
end

-- What `swconfig dev <sw> help` says about the switch, read once per push.
-- It opens with e.g.
--   switch0: mdio.0:1f(Atheros AR8229), ports: 5 (cpu @ 0), vlans: 16
--
-- cap: the VLAN table size, nil when unknown. A hard limit on the VLAN id,
-- because netifd on these builds has no `vid` option (`strings /sbin/netifd`
-- lists `vlan` and `ports` only): the section's `vlan` is both the table slot
-- and the VLAN id, and netifd skips a section past the end without a word.
--
-- port_tags: the switch may have one "egress tagged" flag per port rather than
-- per (port, VLAN), as the ar8216/8229/8236 family and mt7530 do (see
-- M.trunk_ports). Tagging a socket into one VLAN there tags it in its untagged
-- VLAN too and the host plugged into it stops receiving. Only AR8327/AR8337
-- are known to keep the two apart, so anything else -- an unreadable `help`
-- included -- counts as not.
function M.switch_info(device)
	local out = tostring(M._popen(("swconfig dev %s help"):format(device or "switch0")) or "")
	return {
		cap       = tonumber(out:match("vlans:%s*(%d+)")),
		port_tags = not (out:find("AR8327", 1, true) or out:find("AR8337", 1, true)),
	}
end

-- Switch on the driver's per-port MIB polling, once, at startup.
--
-- port_table's per-socket byte counters come from the switch's MIB, and the
-- ar8xxx driver only maintains them while `ar8xxx_mib_poll_interval` is
-- non-zero. It ships that way on some boards and not others -- an AR9344
-- (TL-WDR3500) had it at 500 ms and reported counters, while an AR8327
-- (Archer C5) had it at 0 and answered "Operation not supported" for every
-- port, so that AP's Ports view showed 0 B on every socket while the other's
-- was populated. Confirmed live: one `swconfig set` produced counters on the
-- next read.
--
-- Only ever turns it ON, and only when the attribute exists and reads 0 --
-- a board that already polls (or a driver with no such knob) is left alone.
-- `dev.conf.vlan.mib_poll_ms = false` opts out; a number sets the interval.
-- Returns true when it changed something.
function M.enable_mib_polling(cfg)
	local vlan = cfg and cfg.vlan
	if not vlan then return false end          -- no switch map: no switch
	if vlan.mib_poll_ms == false then return false end
	local interval = tonumber(vlan.mib_poll_ms) or 500
	local device = vlan.device or "switch0"
	local attr = "ar8xxx_mib_poll_interval"
	local cur = M._popen(("swconfig dev %s get %s"):format(device, attr))
	local n = tostring(cur or ""):match("^%s*(%d+)")
	if not n then return false end             -- unknown attribute / no swconfig
	if tonumber(n) > 0 then return false end   -- already polling
	M._exec(("swconfig dev %s set %s %d"):format(device, attr, interval))
	io.stderr:write(("switchvlan: enabled %s=%d on %s -- per-port counters were off\n")
		:format(attr, interval, device))
	return true
end

-- Apply a parsed switch table.
-- sw:  output of inform.M._parse_switch_system_cfg (may be nil)
-- cfg: device configuration (dev.conf)
-- st:  openUF state table, used as the reversibility ledger
-- wireless_vlans: array of VLAN ids carried by tagged SSIDs on this device.
--   These need a trunk whether or not the controller's per-port VLAN feature
--   is in use, so their presence alone is enough to run this function. Kept
--   here rather than in a module of its own so that ONE place owns every
--   switch_vlan section -- two writers would race to define the same VID.
-- uplink_phys: the physical port the uplink cable is currently in, from
--   sysinfo.uplink_phys_port -- see M.physical_port for why it is refused.
-- uplink_ifname: the same answer on a DSA board, from
--   sysinfo.uplink_bridge_port -- the socket's netdev name rather than a
--   switch port number. Refused for exactly the same reason.
-- Returns true when UCI was changed and a reload was issued.
function M.apply(sw, cfg, st, wireless_vlans, uplink_phys, uplink_ifname)
	local has_wireless = wireless_vlans and #wireless_vlans > 0
	if not (sw and (sw.enabled or sw.disabled)) and not has_wireless then return false end
	if not cfg then return false end
	-- dev.conf.vlan is a SWCONFIG requirement -- it is the physical port-number
	-- map. A DSA board correctly has none (each socket is its own netdev), so
	-- that check waits until the backend is known, below. Checking it here
	-- logged a scary line about a missing map on every single inform of a
	-- board that neither has one nor needs one.
	-- No early return on empty sw.ports: an enabled push whose last per-port
	-- override was removed must still reach the reconcile below, or the
	-- now-orphaned openuf_swvlan* sections would keep programming VLANs the
	-- controller no longer defines.

	local uci = get_uci()
	local cursor = uci.cursor()

	local backend = M.detect_backend(cursor)
	if backend ~= "swconfig" then
		-- DSA needs no trunk for a tagged SSID (the switch passes tags with
		-- vlan_filtering off, and the 8021q device on the uplink bridge port
		-- takes the VID before the bridge sees it), so wireless_vlans has
		-- nothing to do here. Per-port VLAN is a bridge membership move --
		-- see the DSA section below.
		return M.dsa_apply(sw, cfg, st, uplink_ifname)
	end
	if not (cfg.vlan and cfg.vlan.ports and cfg.vlan.cpu_lan) then
		io.stderr:write("switchvlan: no dev.conf.vlan for this swconfig board -- "
			.. "per-port VLAN not applied (a guessed switch port map strands the device)\n")
		return false
	end

	-- On a board that detects its uplink, nothing here can be decided without
	-- knowing it: not which socket to leave alone, nor what carries a VLAN to
	-- the gateway. A transient empty ARP cache is enough, so change nothing.
	if not uplink_phys and not has_static_uplink(cfg.net) then
		io.stderr:write("switchvlan: uplink socket unknown -- switch VLANs left as they are\n")
		return false
	end

	local mgmt_vlan = (cfg.net and cfg.net.lan_vlanid) or 1
	local cpu = tostring(cfg.vlan.cpu_lan)
	local uplink = uplink_phys and tostring(uplink_phys) ~= cpu and tostring(uplink_phys) or nil

	local info = M.switch_info(cfg.vlan.device)

	-- The VLANs the board's own config defines, and among them the ones that
	-- reach its WAN side: a second switch_vlan section with the same number
	-- would replace a stock one, and adding to the WAN's would join the WAN
	-- socket and netdev to a UniFi network.
	local stock, wan = {}, {}
	local wan_cpu = cfg.vlan.cpu_wan and cfg.vlan.cpu_wan ~= cfg.vlan.cpu_lan
		and tostring(cfg.vlan.cpu_wan)
	local wan_port = cfg.vlan.ports.wan and cfg.vlan.ports.wan ~= uplink_phys
		and tostring(cfg.vlan.ports.wan)
	cursor:foreach("network", "switch_vlan", function(s)
		local vid = tonumber(s.vlan)
		if not vid or not s.ports or (s[".name"] or ""):match("^" .. OPENUF_VLAN_PREFIX) then
			return
		end
		stock[vid] = true
		for num in tostring(s.ports):gmatch("%d+") do
			if vid ~= mgmt_vlan and (num == wan_cpu or num == wan_port) then wan[vid] = true end
		end
	end)

	-- Whether openUF can give this VLAN members. An assignment to one it
	-- cannot is ignored whole, so that the port is not taken out of the VLAN
	-- it is in now.
	local told = {}
	local function writable(vid)
		local why
		if wan[vid] then
			why = "is on the board's WAN side"
		elseif not stock[vid] then
			if vid == mgmt_vlan then
				why = "is the management VLAN and the board has no section for it"
			elseif info.cap and vid >= info.cap then
				why = ("exceeds this switch's %d-entry VLAN table (netifd has no `vid` "
					.. "option; a tagged SSID on it may still pass, else use an id "
					.. "below %d)"):format(info.cap, info.cap)
			end
		end
		if why and not told[vid] then
			told[vid] = true
			io.stderr:write(("switchvlan: VLAN %d %s -- left as it is\n"):format(vid, why))
		end
		return why == nil
	end

	-- The push, by physical switch port.
	local members_by_vlan = {}  -- vid -> {[port_idx] = "untagged"|"tagged"}
	local untagged_home = {}    -- phys -> the VLAN it is untagged in
	local excluded = {}         -- vid -> {[phys] = true}
	local off = {}              -- phys the controller has turned off
	local native_only = false
	for port_idx, p in pairs((sw and (sw.enabled or sw.disabled) and sw.ports) or {}) do
		-- With the gates off, VLAN lines are not in force.
		if p.disabled or sw.enabled then
			local phys, why = M.physical_port(cfg, port_idx, uplink_phys)
			if not phys then
				io.stderr:write(("switchvlan: skipping port_idx %d (%s)\n")
					:format(port_idx, why or "unmappable"))
			elseif p.disabled then
				off[phys] = true
			else
				for vid, mode in pairs(p.vlans) do
					if not writable(vid) then
						-- ignored
					elseif mode == "exclude" then
						excluded[vid] = excluded[vid] or {}
						excluded[vid][phys] = true
					elseif mode == "tagged" and info.port_tags then
						native_only = true
					else
						members_by_vlan[vid] = members_by_vlan[vid] or {}
						members_by_vlan[vid][port_idx] = mode
						if mode == "untagged" then untagged_home[phys] = vid end
					end
				end
			end
		end
	end
	if native_only then
		io.stderr:write("switchvlan: this switch may tag a port in all its VLANs or "
			.. "none -- Native VLAN only\n")
	end

	local wireless = {}
	for _, vid in ipairs(wireless_vlans or {}) do
		local n = tonumber(vid)
		if n and writable(n) then wireless[n] = true end
	end

	-- A VLAN the board's own config already defines is edited in place: a
	-- second switch_vlan section with the same number would replace its port
	-- list, uplink included. The rules per section:
	--   * a disabled port goes;
	--   * a member the push names is added, or retagged -- but an untagged
	--     membership is only given up for a tagged one when the port gains an
	--     untagged home elsewhere (swconfig allows one per port);
	--   * an excluded port goes, under the same condition if untagged;
	--   * a port untagged in another VLAN loses its untagged membership here;
	--   * outside the management VLAN, the CPU port and the uplink are added
	--     when a port or SSID needs this VLAN to reach the gateway.
	-- CPU and uplink tokens the board has are never touched.
	--
	-- st.swvlan_stripped / st.swvlan_added: vid -> the tokens openUF took out
	-- of that section and put into it, so it can be rebuilt as the board had
	-- it without overwriting anything else.
	local fixed = {[cpu] = true}
	if cfg.vlan.cpu_wan then fixed[tostring(cfg.vlan.cpu_wan)] = true end
	if uplink then fixed[uplink] = true end

	local stock_edits, stripped, added = {}, {}, {}
	cursor:foreach("network", "switch_vlan", function(s)
		local name = s[".name"]
		if not name or name:match("^" .. OPENUF_VLAN_PREFIX) then return end
		local vid = tonumber(s.vlan)
		if not vid or not s.ports then return end
		local key = tostring(vid)
		-- A ledger from an older openUF has only the backup: what it has
		-- and the section lacks is what was taken.
		local gone = (st.swvlan_stripped or st.swvlan_backup or {})[key]
		local put = (st.swvlan_added or {})[key]
		stripped[key], added[key] = gone, put

		local ours = {}
		for tok in (put or ""):gmatch("%S+") do ours[tok] = true end
		local current, base, have = {}, {}, {}
		for tok in tostring(s.ports):gmatch("%S+") do
			current[#current + 1] = tok
			if not ours[tok] then
				base[#base + 1] = tok
				have[tok:match("^%d+") or tok] = true
			end
		end
		for tok in (gone or ""):gmatch("%S+") do
			if not have[tok:match("^%d+") or tok] then base[#base + 1] = tok end
		end

		local members, order, idxs = {}, {}, {}
		for idx in pairs(members_by_vlan[vid] or {}) do idxs[#idxs + 1] = idx end
		table.sort(idxs)
		for _, idx in ipairs(idxs) do
			local num = tostring((M.physical_port(cfg, idx, uplink_phys)))
			members[num] = members_by_vlan[vid][idx] == "tagged" and "t" or ""
			order[#order + 1] = num
		end

		local out, seen, non_cpu_left = {}, {}, false
		local function keep(tok, num)
			out[#out + 1], seen[num or tok] = tok, true
			if num and not (num == cpu or num == tostring(cfg.vlan.cpu_wan)) then
				non_cpu_left = true
			end
		end
		for _, tok in ipairs(base) do
			local num, tag = tok:match("^(%d+)(t?)$")
			if not num or fixed[num] then
				keep(tok, num)
			elseif not off[tonumber(num)] then
				local home = untagged_home[tonumber(num)]
				local moved = home and home ~= vid
				if members[num] then
					local want = members[num]
					keep(num .. ((want == "t" and tag == "" and not moved) and "" or want), num)
				elseif not ((excluded[vid] and excluded[vid][tonumber(num)]
						and (tag == "t" or moved)) or (tag == "" and moved)) then
					keep(tok, num)
				end
			end
		end
		for _, num in ipairs(order) do
			if not seen[num] then keep(num .. members[num], num) end
		end
		if vid ~= mgmt_vlan and (#order > 0 or (wireless[vid] and uplink)) then
			if not seen[cpu] then keep(cpu .. "t", cpu) end
			if uplink and not seen[uplink] then keep(uplink .. "t", uplink) end
		end

		local function minus(list, other)
			local has, rest = {}, {}
			for _, tok in ipairs(other) do has[tok] = true end
			for _, tok in ipairs(list) do if not has[tok] then rest[#rest + 1] = tok end end
			return #rest > 0 and table.concat(rest, " ") or nil
		end
		local taken = minus(base, out)
		if taken and vid == mgmt_vlan and not non_cpu_left then
			io.stderr:write(("switchvlan: not stripping %s (management "
				.. "VLAN %d) -- it would lose its last downstream port\n")
				:format(name, vid))
			return
		end
		stripped[key], added[key] = taken, minus(out, base)
		-- Order means nothing to swconfig: rewrite only when the set differs.
		if minus(out, current) or minus(current, out) then
			stock_edits[name] = table.concat(out, " ")
		end
	end)
	-- Kept even when empty: an absent ledger means "see the backup".
	st.swvlan_stripped, st.swvlan_added = stripped, added

	-- openUF's own sections: the VLANs the board does not define. Each needs
	-- the uplink, or neither its sockets nor its SSIDs reach the gateway.
	-- `held` are VIDs whose trunk cannot be rendered (no uplink socket to
	-- name): whatever is already there stays.
	local desired, held, vids = {}, {}, {}
	for vid in pairs(members_by_vlan) do vids[vid] = true end
	for vid in pairs(wireless) do vids[vid] = true end
	for vid in pairs(vids) do
		if vid ~= mgmt_vlan and not stock[vid] then
			local ports = members_by_vlan[vid]
				and M.build_ports(cfg, vid, members_by_vlan[vid], uplink_phys)
			if ports then
				desired[vid] = uplink and (ports .. " " .. uplink .. "t") or ports
			elseif wireless[vid] then
				desired[vid] = M.trunk_ports(cfg, vid, uplink_phys)
				held[vid] = desired[vid] == nil or nil
			end
		end
	end

	-- Reconcile: drop every openuf_swvlan* section this push no longer
	-- wants. Without this, removing a VLAN in the controller left its
	-- orphan section programming the switch forever.
	local changed = false
	local doomed = {}
	cursor:foreach("network", "switch_vlan", function(s)
		local vid = s[".name"] and s[".name"]:match("^" .. OPENUF_VLAN_PREFIX .. "(%d+)$")
		if vid and desired[tonumber(vid)] == nil and not held[tonumber(vid)] then
			doomed[#doomed + 1] = s[".name"]
		end
	end)
	for _, name in ipairs(doomed) do
		cursor:delete("network", name)
		changed = true
	end

	if next(desired) or next(stock_edits) then
		-- Snapshot the stock sections' port strings once, before the first
		-- mutation, so restore() can put them back. Only taken when we are
		-- about to write or strip sections -- a reconcile-only pass has no
		-- new mutation to ledger.
		-- Stock sections only. An earlier version snapshotted every
		-- switch_vlan section, so a second push -- by which time openUF's own
		-- openuf_swvlan<vid> existed -- filed openUF's output in the ledger as
		-- if it were the board's original. Inert, because restore() deletes
		-- the openuf sections before replaying the backup and nothing is left
		-- to restore that key onto, but it is a false record of what the board
		-- looked like, and the ledger is the only thing standing between a
		-- forward mutation and an unrecoverable switch config.
		st.swvlan_backup = st.swvlan_backup or (function()
			local snap = {}
			cursor:foreach("network", "switch_vlan", function(s)
				local name = s[".name"]
				if name and name:match("^" .. OPENUF_VLAN_PREFIX) then return end
				if s.vlan and s.ports then snap[tostring(s.vlan)] = s.ports end
			end)
			return snap
		end)()

		for name, ports in pairs(stock_edits) do
			cursor:set("network", name, "ports", ports)
			changed = true
		end

		for vlan_id, ports in pairs(desired) do
			local section = OPENUF_VLAN_PREFIX .. tostring(vlan_id)
			if cursor:get("network", section, "ports") ~= ports then
				cursor:set("network", section, "switch_vlan")
				cursor:set("network", section, "device",
					(cfg.vlan.device) or "switch0")
				-- `vlan` is the switch's VLAN TABLE INDEX, not the VLAN ID --
				-- the single most confusing thing about swconfig, and openUF
				-- had it wrong. Small switches have few entries (the WDR3500's
				-- AR8229 reports "vlans: 16"), so writing vlan='20' names a
				-- slot that does not exist: netifd skips the section in
				-- silence, no log line, and the VLAN is simply never
				-- programmed. It only appeared to work on the Archer because
				-- its AR8327 has a table big enough for index 20 to be real.
				cursor:set("network", section, "vlan", tostring(vlan_id))
				cursor:set("network", section, "ports", ports)
				changed = true
			end
		end
	end

	-- No-op discipline: every steady-state setparam re-carries this block, and
	-- reloading the network on each one would bounce the uplink every inform.
	-- Same class of hazard as the DHCP flush guarded in inform.lua.
	if not changed then return false end

	cursor:commit("network")
	M._exec("/etc/init.d/network reload 2>/dev/null")
	return true
end

-- === DSA: per-port VLAN without touching br-lan ============================
--
-- The swconfig path above programs a switch ASIC's VLAN table. DSA has no such
-- table to write and no `swconfig` to write it with, and the obvious
-- translation -- `config bridge-vlan` sections plus vlan_filtering on br-lan --
-- is the wrong answer here twice over:
--
--   1. br-lan carries the AP's own management address and the uplink socket.
--      Turning vlan_filtering on there means every VLAN, the management one
--      included, must be declared exactly right or the device is stranded at
--      the far end of a cable with no way back. That is the single most
--      dangerous thing this module could do.
--   2. It would silently fight the tagged-SSID path. `wan.10` is an 8021q
--      device on the `wan` BRIDGE PORT, and vlan_do_receive() runs ahead of
--      the bridge's rx_handler in __netif_receive_skb_core -- so VLAN 10
--      frames are claimed by wan.10 before br-lan ever sees them. A
--      bridge-vlan declaring VLAN 10 on br-lan would therefore never receive
--      anything, while looking perfectly correct in UCI.
--
-- What DSA wants instead is the L2 openUF already builds for a tagged SSID.
-- Assigning a socket to VLAN 10 means moving it out of br-lan and into
-- br-openuf10 -- the bridge that already holds `wan.10`. Then:
--
--     device on lan3 --untagged--> lan3 -> br-openuf10 -> wan.10 --tagged--> uplink
--
-- and the return path is the same in reverse. br-lan keeps the uplink, the
-- unassigned sockets and the management address, entirely untouched; nothing
-- anywhere runs with vlan_filtering. A wired device and a wireless client on
-- the same VLAN land in the same bridge, which is not a coincidence but the
-- point -- they are one broadcast domain and the controller models them as
-- one network.
--
-- Verified on a Xiaomi AX3000T (mt7530): the driver accepts a user port in a
-- second bridge while br-lan keeps the rest. It drops that bridge to software
-- forwarding (the port enters promiscuous mode), which costs nothing at the
-- rates an AP's downstream socket carries.
--
-- OWNERSHIP of br-openuf<vid>: ucihelper.ensure_vlan_network guarantees the
-- tagged uplink is a member and never removes anyone else; this module owns
-- the socket members. Neither touches the other's.

local OPENUF_BRDEV_PREFIX = "openuf_brdev"
local OPENUF_BRPORT_PREFIX = "openuf_brport"

-- Which netdev a UniFi port_idx is on a DSA board, or nil plus a reason.
--
-- Same refusals as M.physical_port and for the same reasons: the uplink
-- socket is never reassignable (moving it strands the device), and a board
-- that cannot say which socket that is refuses every port rather than taking
-- a coin flip on it.
function M.dsa_ifname(cfg, port_idx, uplink_ifname)
	local net = cfg and cfg.net
	if not (net and net.ports) then return nil, "no dev.conf.net.ports" end
	for _, p in ipairs(net.ports) do
		if p.idx == port_idx then
			if not p.ifname then return nil, "no ifname in modelmap" end
			if p.uplink then return nil, "uplink" end
			if not uplink_ifname then return nil, "uplink port unknown" end
			if p.ifname == uplink_ifname then return nil, "uplink" end
			return p.ifname
		end
	end
	return nil, "no such port_idx"
end

-- Invert the controller's per-port matrix into {[vid] = {ifname, ...}}, the
-- sockets that should become untagged members of each VLAN's bridge.
--
-- Only "untagged" is honoured. A bridge gives a port exactly one untagged
-- home, which is precisely what a Native VLAN is, and that is the whole of
-- what an AP's downstream socket needs. "tagged" would mean carrying a VID
-- the attached device itself tags -- expressible as a <ifname>.<vid>
-- sub-device, but no UniFi AP port control emits it and it would ship
-- unverified, so it is refused out loud instead of half-done.
--
-- A port whose native VLAN is the management VLAN is deliberately absent from
-- the result: its home is br-lan, which is where it already is.
function M.dsa_members(sw, cfg, uplink_ifname)
	local out = {}
	if not (sw and sw.enabled and sw.ports) then return out end
	local mgmt = (cfg and cfg.net and cfg.net.lan_vlanid) or 1
	local idxs = {}
	for idx in pairs(sw.ports) do idxs[#idxs + 1] = idx end
	table.sort(idxs)
	for _, port_idx in ipairs(idxs) do
		local p = sw.ports[port_idx]
		if p.disabled then p = {} end   -- in no VLAN; see dsa_disabled
		local ifname, why = M.dsa_ifname(cfg, port_idx, uplink_ifname)
		if not ifname then
			io.stderr:write(("switchvlan: skipping port_idx %s (%s)\n")
				:format(tostring(port_idx), why or "unmappable"))
		else
			local native, tagged = nil, {}
			for vid, mode in pairs(p.vlans or {}) do
				local n = tonumber(vid)
				if n and mode == "untagged" and n ~= mgmt then
					native = n
				elseif n and mode == "tagged" and n ~= mgmt then
					tagged[#tagged + 1] = n
				end
			end
			if native then
				out[native] = out[native] or {}
				out[native][#out[native] + 1] = ifname
			elseif #tagged > 0 then
				-- Only worth saying when tagged membership is ALL the port was
				-- given. The controller's default Tagged VLAN Management is
				-- "Allow All", which marks every VLAN the port is not native
				-- to as tagged -- so warning per tagged VID logged a line per
				-- VLAN per inform about a default nobody chose. A port with a
				-- native VLAN got what it asked for; only one with nothing but
				-- tagged VLANs is actually being refused something.
				table.sort(tagged)
				io.stderr:write(("switchvlan: port %s is tagged-only (VLAN %s) "
					.. "-- not applied. DSA per-port VLAN implements the "
					.. "native/untagged assignment; set a Native VLAN on the "
					.. "port instead\n"):format(ifname, table.concat(tagged, ", ")))
			end
		end
	end
	for _, list in pairs(out) do table.sort(list) end
	return out
end

-- {[ifname] = true} for the sockets the controller has turned off. The uplink,
-- and every socket while it is unknown, is refused as dsa_ifname refuses it.
function M.dsa_disabled(sw, cfg, uplink_ifname)
	local out = {}
	for port_idx, p in pairs((sw and sw.ports) or {}) do
		if p.disabled then
			local ifname, why = M.dsa_ifname(cfg, port_idx, uplink_ifname)
			-- announce's address and the uplink lookup are read through this
			-- interface's bridge.
			if ifname and ifname == (cfg.net and cfg.net.lan_cpueth) then
				ifname, why = nil, "the AP's own interface"
			end
			if ifname then out[ifname] = true
			else
				io.stderr:write(("switchvlan: cannot disable port_idx %s (%s)\n")
					:format(tostring(port_idx), why or "unmappable"))
			end
		end
	end
	return out
end

-- The bridge device section a VLAN's L2 lives in, matching the names
-- ucihelper.ensure_vlan_network writes.
local function brdev_section(vid) return OPENUF_BRDEV_PREFIX .. tostring(vid) end

-- The `config device` section carrying one moved SOCKET's bridge-port options.
--
-- Deliberately a different shape from ucihelper's `openuf_brport<vid>`, which
-- names the tagged UPLINK sub-device: that one is per-VLAN and there is exactly
-- one of it, this one is per-socket and there may be several in the same VLAN.
-- The `_` keeps the two apart under ucihelper's `^openuf_brport(%d+)$` sweep.
--
-- UCI section names accept only [A-Za-z0-9_], and libuci discards a section
-- with an invalid name while reporting success on both set() and commit() --
-- silently, which is how an SSID with a hyphen once provisioned nothing at all.
-- Socket netdevs here are `lan2`/`wan`-shaped, but sanitise rather than trust.
local function brport_section(vid, ifname)
	return OPENUF_BRPORT_PREFIX .. tostring(vid) .. "_"
		.. tostring(ifname):gsub("[^%w_]", "_")
end

-- Read a UCI list option that may come back as a bare string.
local function as_list(v)
	if type(v) == "table" then return v end
	if type(v) == "string" and v ~= "" then return {v} end
	return {}
end

-- The `config device` section that defines br-lan, and its port list. Found by
-- the bridge's NAME rather than by a section name, because it is the board's
-- own anonymous section (network.@device[0]) and openUF must not assume where
-- in the file it sits.
local function find_lan_bridge(cursor, br_name)
	local found
	cursor:foreach("network", "device", function(s)
		if s.name == br_name and s.type == "bridge" then found = s[".name"] end
	end)
	return found
end

local function link_set(ifname, state)
	if util.valid_ifname(ifname) then M._exec("ip link set dev " .. ifname .. " " .. state) end
end

-- Apply a parsed switch table on a DSA board.
--
-- Moves each assigned socket out of br-lan and into its VLAN's bridge, and
-- reconciles both directions: a socket the controller no longer assigns comes
-- back to br-lan, and a bridge left with no sockets keeps only its uplink.
--
-- st.dsa_brlan_ports is the reversibility ledger -- br-lan's port list exactly
-- as the board shipped it, snapshotted once before the first mutation. It is
-- the only record of what to put back, so it is written before anything else
-- changes and cleared only by dsa_restore.
--
-- Returns true when UCI changed and a reload was issued.
function M.dsa_apply(sw, cfg, st, uplink_ifname)
	local uci = get_uci()
	local cursor = uci.cursor()

	local lan_name = "br-" .. ((cfg and cfg.net and cfg.net.lan_name) or "lan")
	local lan_sec  = find_lan_bridge(cursor, lan_name)
	if not lan_sec then
		io.stderr:write(("switchvlan: no `config device` for %s -- per-port VLAN "
			.. "not applied (nothing to move sockets out of)\n"):format(lan_name))
		return false
	end

	-- No socket can be told apart from the uplink: change nothing, rather
	-- than tear down what holds the ones already moved.
	if not uplink_ifname then
		io.stderr:write("switchvlan: uplink socket unknown -- per-port VLAN left as it is\n")
		return false
	end

	local members = M.dsa_members(sw, cfg, uplink_ifname)
	local off = M.dsa_disabled(sw, cfg, uplink_ifname)

	-- Every socket openUF is entitled to move: the modelmap's ports, minus the
	-- uplink and anything unmappable. Anything outside this set is the user's
	-- and is never added to or removed from br-lan.
	local managed = {}
	for _, p in ipairs((cfg and cfg.net and cfg.net.ports) or {}) do
		if M.dsa_ifname(cfg, p.idx, uplink_ifname) then managed[p.ifname] = true end
	end

	local assigned = {}   -- ifname -> vid
	for vid, list in pairs(members) do
		for _, ifname in ipairs(list) do assigned[ifname] = vid end
	end

	local changed = false

	-- br-lan: it keeps every port that is not assigned elsewhere. Ports
	-- outside `managed` pass through untouched whatever the push says.
	local lan_ports = as_list(cursor:get("network", lan_sec, "ports"))
	local keep, dropped = {}, false
	for _, ifname in ipairs(lan_ports) do
		if (assigned[ifname] or off[ifname]) and managed[ifname] then
			dropped = true
		else
			keep[#keep + 1] = ifname
		end
	end
	-- ...and takes back any managed socket this push no longer assigns. With
	-- Port VLAN off (only disabled ports here) that is only what openUF itself
	-- took out: a socket the user moved elsewhere stays theirs.
	local ours = {}
	for _, ifname in ipairs(as_list(st and st.dsa_brlan_ports)) do ours[ifname] = true end
	local back = {}   -- sockets returning to br-lan
	for _, p in ipairs((cfg and cfg.net and cfg.net.ports) or {}) do
		local ifname = p.ifname
		if ifname and managed[ifname] and not assigned[ifname] and not off[ifname]
				and ((sw and sw.enabled) or ours[ifname]) then
			local present = false
			for _, k in ipairs(keep) do if k == ifname then present = true end end
			if not present then
				keep[#keep + 1], back[#back + 1], dropped = ifname, ifname, true
			end
		end
	end
	if dropped or #keep ~= #lan_ports then
		-- Ledger first, always, and only ever the pristine list: taking the
		-- snapshot after a mutation would file openUF's own output as the
		-- board's original and make restore() a no-op that looks like a
		-- success. Same discipline as swvlan_backup above.
		if st and st.dsa_brlan_ports == nil then st.dsa_brlan_ports = lan_ports end
		cursor:set("network", lan_sec, "ports", keep)
		changed = true
	end

	-- Each VLAN bridge: openUF's socket members, leaving the tagged uplink
	-- sub-device (ucihelper's) and anything else alone.
	local vids = {}
	cursor:foreach("network", "device", function(s)
		local vid = s[".name"] and s[".name"]:match("^" .. OPENUF_BRDEV_PREFIX .. "(%d+)$")
		if vid then vids[tonumber(vid)] = true end
	end)
	for vid in pairs(members) do vids[vid] = true end

	for vid in pairs(vids) do
		local sec = brdev_section(vid)
		if cursor:get("network", sec, "name") then
			local want = {}
			for _, ifname in ipairs(members[vid] or {}) do want[ifname] = true end
			local cur, out, diff = as_list(cursor:get("network", sec, "ports")), {}, false
			for _, ifname in ipairs(cur) do
				-- Drop only sockets openUF manages and this push dropped;
				-- the uplink sub-device and any hand-added member survive.
				if managed[ifname] and not want[ifname] then diff = true
				else out[#out + 1] = ifname; want[ifname] = nil end
			end
			for _, ifname in ipairs(members[vid] or {}) do
				if want[ifname] then out[#out + 1] = ifname; diff = true end
			end
			if diff then
				cursor:set("network", sec, "ports", out)
				changed = true
			end

			-- VLAN filtering ON while the bridge holds a moved socket.
			--
			-- The socket is still a port on the same ASIC as the uplink, and
			-- with every bridge VLAN-unaware they share one address table
			-- keyed on VID 0: the uplink (`wan`, learning on in br-lan) files
			-- the gateway there. A frame the attached device sends to the
			-- gateway then HITS that entry, `wan` is outside the socket's
			-- port matrix, and the switch drops it in hardware -- the
			-- mirror image of the learning hazard below, and just as
			-- invisible: the port's own MIB counted RxFiltering ==
			-- RxUnicast, every unicast frame the device ever sent, while
			-- the CPU saw only its broadcasts and multicasts.
			--
			-- A VLAN-aware bridge makes the socket classify frames on its
			-- PVID (1, the kernel default), and mt7530 learns per VLAN
			-- (IVL_MAC), so the lookup misses the uplink's VID-0 entries,
			-- floods within the port matrix to the CPU, and the software
			-- bridge delivers it. br-lan and the uplink stay VLAN-unaware
			-- (mt7530 sets the mode per port), and with no `bridge-vlan`
			-- sections netifd leaves VLAN 1 on every member -- including the
			-- VAPs wpad recreates -- so none of the bridge-vlan hazards
			-- PROTOCOL-VALIDATION.md records apply.
			--
			-- A bridge with no socket stays VLAN-unaware: a tagged SSID alone
			-- never touches the ASIC and needs nothing. The price of the
			-- VLAN-aware one is paid toward its hosts, and reconcile_host_fdb
			-- below pays it back.
			local has_socket = false
			for _, ifname in ipairs(out) do
				if managed[ifname] then has_socket = true break end
			end
			local vf = tostring(cursor:get("network", sec, "vlan_filtering") or "")
			if has_socket and vf ~= "1" then
				cursor:set("network", sec, "vlan_filtering", "1")
				changed = true
			elseif not has_socket and vf ~= "" then
				cursor:delete("network", sec, "vlan_filtering")
				changed = true
			end
		end
	end

	-- MAC learning OFF on every socket openUF moves into a VLAN bridge.
	--
	-- Same hardware fact as the tagged uplink's override in
	-- ucihelper.ensure_vlan_network, reached from the other side. On a DSA
	-- board br-openuf<vid> is a SOFTWARE bridge: `wan.10` is an 8021q device
	-- the switch knows nothing about, so the VLAN bridge exists only above the
	-- CPU port. The moved socket, though, is still a real port on the same
	-- ASIC as the uplink, and that ASIC has ONE address table. With learning
	-- on it files the attached device against `lan2`:
	--     00:00:5e:00:53:03 dev lan2 self
	-- A reply arriving VLAN-tagged on the physical uplink port then HITS that
	-- entry, and `lan2` is not in the uplink's bridge port matrix any more --
	-- so the switch resolves the frame in hardware and drops it instead of
	-- punting it to the CPU, where the software bridge would have delivered
	-- it. With no entry the same frame is unknown unicast, floods to the CPU,
	-- and arrives.
	--
	-- Measured on an AX3000T (2026-09-12) with an IKEA Trådfri hub on port 2,
	-- captured at all three points at once. Learning ON: four DHCP DISCOVERs
	-- leave `lan2`, reach `wan.10`, leave the uplink correctly tagged, and
	-- NOTHING comes back -- not even on the physical port, because a
	-- hardware-dropped frame never reaches the CPU to be captured. Learning
	-- OFF: DISCOVER -> OFFER -> REQUEST -> ACK in 2 ms. Outbound is perfect in
	-- both, which is what makes this so hard to see: every counter and every
	-- log line says the port move worked.
	--
	-- Cost: the socket's hosts stop appearing in `bridge fdb show dev <sock>`.
	-- That was priced here as "an attribution row" and it is not -- the bridge
	-- FDB is the ONLY wired-host source on a DSA board, so the port reports no
	-- clients at all and the controller credits them to the gateway. Paid for
	-- by M.reconcile_mac_taps below, which observes the socket where the FDB
	-- no longer can. Only assigned sockets need it.
	--
	-- NOTE a live reassignment still converges slowly: an entry learned while
	-- the socket was in br-lan is already in the ASIC, cannot be deleted
	-- (`bridge fdb del ... self` answers ENOENT, `bridge fdb flush` EOPNOTSUPP)
	-- and does not clear on a link bounce. It ages out on its own -- measured
	-- at ~140 s -- and the port works from that moment. Nothing to do but wait.
	--
	-- Since the bridge went VLAN-aware (above) the socket learns under VID 1
	-- and the uplink looks up under VID 0, so learning ON was measured to work
	-- as well: 111/111 gateway-to-device pings with the device filed as
	-- `dev lan2 vlan 1 self`. The override stays because the tap below keys on
	-- it and is still the only source of the device's IP.
	for vid in pairs(vids) do
		for _, p in ipairs((cfg and cfg.net and cfg.net.ports) or {}) do
			local ifname = p.ifname
			if ifname and managed[ifname] then
				local sec = brport_section(vid, ifname)
				if assigned[ifname] == vid then
					if cursor:get("network", sec, "name") ~= ifname
						or tostring(cursor:get("network", sec, "learning") or "") ~= "0" then
						cursor:set("network", sec, "device")
						cursor:set("network", sec, "name", ifname)
						cursor:set("network", sec, "learning", "0")
						changed = true
					end
				elseif cursor:get("network", sec, "name") then
					-- Going home to br-lan, or to a different VLAN: the
					-- override must not outlive the assignment that needed
					-- it, or the socket returns with learning still off and
					-- silently stops reporting its hosts.
					cursor:delete("network", sec)
					changed = true
				end
			end
		end
	end

	if not changed then return false end
	cursor:commit("network")
	M._exec("/etc/init.d/network reload 2>/dev/null")
	-- A socket in no bridge is configured by nothing, so say it outright --
	-- and only for one openUF took out, which it will also bring back up.
	for _, ifname in ipairs(as_list(st and st.dsa_brlan_ports)) do
		if off[ifname] then link_set(ifname, "down") end
	end
	for _, ifname in ipairs(back) do link_set(ifname, "up") end
	-- After the commit, so tapped_sockets reads what was just written.
	M.reconcile_mac_taps(cursor)
	return true
end

-- === Getting the hosts back that `learning '0'` took away ==================
--
-- dsa_apply has to turn MAC learning off on every socket it moves into a VLAN
-- bridge, or the ASIC hardware-drops the replies (the measurement is in the
-- comment above). The bill for that arrives in the inform payload: the socket's
-- hosts vanish from `bridge fdb`, port_table publishes an empty mac_table, and
-- the controller credits the client to whoever else saw the MAC -- the gateway,
-- which sees everything. Seen in production: a wired IoT device on an assigned
-- socket listed under the gateway at the gateway's link speed.
--
-- There is no way to keep the software half of learning and drop the hardware
-- half. One BR_LEARNING flag per bridge port, mirrored into the driver by DSA;
-- the ASIC entry cannot be deleted (ENOENT) or flushed (EOPNOTSUPP) and is
-- re-learned on the client's next frame anyway. Even with learning back on
-- (possible since the VLAN bridge is VLAN-aware), the FDB never knows the
-- device's IP, and the AP holds no address on that VLAN to ARP with.
--
-- So openUF observes the socket somewhere the FDB is not: a bridge-family
-- prerouting rule that files each frame's source address into a dynamic set.
-- The socket is in a bridge whose other member is a software device, so it
-- cannot be hardware-offloaded and every one of its frames reaches the CPU --
-- which is the same fact that makes this tap see everything the FDB used to.
--
-- Two sets, one rule each, covering every tapped socket at once; a flat element
-- list beats one set per socket to parse, and sysinfo reads both in a single
-- `nft list table`. The 5m timeouts mirror the bridge's own FDB ageing so an
-- unplugged client expires the way it used to.
--
--   portmacs  ifname . ether_addr                WHO is behind the socket.
--   portips   ifname . ether_addr . ipv4_addr    and WHICH ADDRESS they have.
--
-- portips is not a nicety. The controller classifies a wired client into a
-- network by the IP the reporting device puts in `mac_table[].ip`, NOT by the
-- port's native VLAN -- verified against a live UCG Ultra, where every wired
-- client carrying a reported IP landed in that IP's subnet and the one without
-- fell back to the reporting AP's own network. An assigned socket is on a VLAN
-- the AP holds no address on, so /proc/net/arp can never answer for it and the
-- IP would be absent: the port would be right and the network label wrong.
--
-- Sources are ARP and IPv4 alike, because either one identifies the sender and
-- a device that only ever ARPs still has to be reported. 0.0.0.0 is excluded on
-- both: a DHCP DISCOVER and an ARP probe both carry it, and neither is an
-- address the host actually holds.
local NFT_LEARN_TABLE = "bridge openuf_learn"
local NFT_LEARN_CHAIN = "learn"
local NFT_LEARN_SET   = "portmacs"
local NFT_LEARN_IPSET = "portips"
local NFT_LEARN_TTL   = "5m"

-- Which sockets currently have learning off, read back from the `config device`
-- sections dsa_apply writes rather than from a second record of openUF's own.
-- Those sections ARE the record: they exist exactly while the override does, so
-- this is safe to call at startup with no state to consult.
function M.tapped_sockets(cursor)
	local out = {}
	cursor:foreach("network", "device", function(s)
		local sec = s[".name"]
		if sec and sec:match("^" .. OPENUF_BRPORT_PREFIX .. "%d+_")
			and tostring(s.learning or "") == "0"
			and type(s.name) == "string" and s.name ~= "" then
			out[#out + 1] = s.name
		end
	end)
	table.sort(out)
	return out
end

-- Rebuild the tap to exactly match the sockets that have learning off.
--
-- Same delete-and-recreate shape as firewall.reconcile: idempotent, and the
-- teardown path is this function with nothing to tap (the table goes and
-- nothing replaces it). Called after every dsa_apply/dsa_restore and once at
-- startup, because nftables state does not survive a reboot and a tap that is
-- not reinstalled fails silently -- as an empty mac_table, which is precisely
-- the bug it exists to fix.
--
-- Returns true when the whole tap is now installed.
function M.reconcile_mac_taps(cursor)
	local c = cursor or get_uci().cursor()
	local sockets = M.tapped_sockets(c)

	-- Leave a tap that already covers exactly these sockets alone. Everything
	-- the sets hold was learned from traffic that has already happened, so
	-- rebuilding empties them and the socket reports NO clients until each host
	-- next speaks -- and a host reported before its address is known is a host
	-- the controller files under the wrong network. openUF restarts far more
	-- often than an assignment changes, and the startup reconcile exists for
	-- the reboot case, where there is nothing to preserve anyway.
	local live = tostring(M._popen("nft list chain " .. NFT_LEARN_TABLE
		.. " " .. NFT_LEARN_CHAIN) or "")
	if #sockets > 0 and live:find("@" .. NFT_LEARN_SET, 1, true)
		and live:find("@" .. NFT_LEARN_IPSET, 1, true) then
		local have, n = {}, 0
		for line in live:gmatch("[^\n]+") do
			-- Each rule reads `iifname <selector> ... update @<set> {...}`, and
			-- nft prints the selector as a bare "lan2" for one socket or as
			-- { "lan2", "lan3" } for several. Taking the text before the first
			-- `update` covers both without caring which.
			local sel = line:match("^%s*iifname%s+(.-)%s+update")
			if sel then
				for ifn in sel:gmatch('"([^"]+)"') do
					if not have[ifn] then have[ifn] = true; n = n + 1 end
				end
			end
		end
		if n == #sockets then
			local same = true
			for _, ifn in ipairs(sockets) do
				if not have[ifn] then same = false break end
			end
			if same then return true end
		end
	end

	if #sockets == 0 then
		util.nft_apply(NFT_LEARN_TABLE, nil, M._exec)
		return false
	end

	-- Socket names reach here from the modelmap by way of UCI. They are
	-- `lan2`/`wan`-shaped and always have been, but they are spliced into an
	-- nft script, so sanitise rather than trust -- the same discipline
	-- brport_section applies for libuci's sake.
	local quoted = {}
	for _, ifname in ipairs(sockets) do
		quoted[#quoted + 1] = '"' .. ifname:gsub("[^%w._-]", "_") .. '"'
	end

	local T, C = NFT_LEARN_TABLE, NFT_LEARN_CHAIN
	local rule = "add rule " .. T .. " " .. C .. " iifname { " .. table.concat(quoted, ", ") .. " }"
	local ok = util.nft_apply(T, {
		"add set " .. T .. " " .. NFT_LEARN_SET
			.. " { type ifname . ether_addr; flags dynamic,timeout; timeout " .. NFT_LEARN_TTL .. "; }",
		"add set " .. T .. " " .. NFT_LEARN_IPSET
			.. " { type ifname . ether_addr . ipv4_addr; flags dynamic,timeout; timeout " .. NFT_LEARN_TTL .. "; }",
		-- priority -300 (dstnat) puts this ahead of anything else openUF hooks
		-- in the bridge family; policy accept and rules with no verdict mean
		-- it observes and never decides.
		"add chain " .. T .. " " .. C .. " { type filter hook prerouting priority -300; policy accept; }",
		rule .. " update @" .. NFT_LEARN_SET .. " { iifname . ether saddr }",
		rule .. " arp saddr ip != 0.0.0.0 update @" .. NFT_LEARN_IPSET .. " { iifname . ether saddr . arp saddr ip }",
		rule .. " ip saddr != 0.0.0.0 update @" .. NFT_LEARN_IPSET .. " { iifname . ether saddr . ip saddr }",
	}, M._exec)
	return ok
end

-- === Keeping the uplink's unicast off the other sockets ====================
--
-- The VLAN-aware VLAN bridge (dsa_apply) fixes the moved socket's own frames
-- and leaves the other direction flooding. The uplink socket sits in the
-- VLAN-unaware management bridge, so the ASIC looks up every frame arriving on
-- it under VID 0 -- including the VLAN's tagged frames, which only software
-- (`<uplink>.<vid>`) sees as a separate network. The VLAN's hosts are never
-- known under VID 0: the moved socket learns nothing (learning '0'), and the
-- VLAN bridge's WiFi stations are offloaded by DSA under that bridge's PVID
-- (VID 1) now that it is VLAN-aware. So the gateway's unicast to any of them
-- is unknown unicast, flooded still tagged to every socket in the uplink's
-- port matrix as well as the CPU. Measured on the AX3000T: one frame on lan4
-- per ping to a host on an assigned socket or to a station on that VLAN's
-- SSID. The station half came with the VLAN-aware bridge; while the bridge was
-- VLAN-unaware its stations were offloaded under VID 0 and did not flood.
--
-- The fix is a host entry for each such MAC on the uplink bridge:
-- `bridge fdb replace <mac> dev <bridge> self local`, which DSA programs as a
-- static VID-0 entry pointing at the CPU port -- the one place those frames
-- need to go. Measured: the flood drops to background, and the host still
-- answers.
--
-- The cost is the software half. The uplink bridge now treats that MAC as its
-- own, so were the host to show up on the management network of this switch
-- (a phone that keeps its MAC across SSIDs), frames to it from the uplink
-- bridge's ports would be consumed by the AP until the entry goes. inform.lua
-- therefore asks only for MACs it can see on the VLAN side right now -- live
-- stations and tap entries of a socket with carrier -- and never one the
-- uplink bridge has learned itself; a roam or unplug clears it within one
-- heartbeat.
--
-- The ledger (a tmpfs file, so it survives a daemon restart exactly as long as
-- the kernel entries do) records what openUF installed. Only those are ever
-- deleted; a MAC leaves the ledger once the kernel no longer has it.
M.HOST_FDB_LEDGER = "/tmp/openuf-hostfdb"
M._host_fdb = nil   -- {[mac] = bridge}, loaded from the ledger on first use

local function host_fdb_load()
	if M._host_fdb then return M._host_fdb end
	local led = {}
	for line in tostring(util.read_file(M.HOST_FDB_LEDGER) or ""):gmatch("[^\n]+") do
		local br, mac = line:match("^(%S+)%s+(%S+)$")
		if br and util.valid_ifname(br) and util.is_mac(mac) then led[mac:lower()] = br end
	end
	M._host_fdb = led
	return led
end

local function host_fdb_save(led)
	local rows = {}
	for mac, br in pairs(led) do rows[#rows + 1] = br .. " " .. mac end
	table.sort(rows)
	local f = io.open(M.HOST_FDB_LEDGER, "w")
	if f then f:write(table.concat(rows, "\n"), #rows > 0 and "\n" or ""); f:close() end
end

-- Make the host entries on `bridge` match `want` ({[mac] = true}). `present`
-- is what the kernel holds now ({[mac] = true}, sysinfo.bridge_host_macs).
-- Forks only when something differs: one shell line for every change.
-- Returns the number of commands run.
function M.reconcile_host_fdb(bridge, want, present)
	if not util.valid_ifname(bridge) then return 0 end
	local led = host_fdb_load()
	want, present = want or {}, present or {}
	local cmds, next_led, changed = {}, {}, false
	for mac in pairs(want) do
		if util.is_mac(mac) then
			if not present[mac] then
				cmds[#cmds + 1] = "bridge fdb replace " .. mac .. " dev " .. bridge .. " self local"
			end
			next_led[mac] = bridge
		end
	end
	for mac, br in pairs(led) do
		if next_led[mac] == nil then
			if br == bridge and present[mac] then
				cmds[#cmds + 1] = "bridge fdb del " .. mac .. " dev " .. bridge .. " self"
				-- Stays recorded until a later pass sees it gone, so a failed
				-- delete is retried rather than orphaned.
				next_led[mac] = br
			elseif br ~= bridge then
				next_led[mac] = br
			end
		end
	end
	for mac, br in pairs(next_led) do if led[mac] ~= br then changed = true break end end
	if not changed then
		for mac in pairs(led) do if next_led[mac] == nil then changed = true break end end
	end
	if #cmds > 0 then
		table.sort(cmds)
		M._exec(table.concat(cmds, " 2>/dev/null; ") .. " 2>/dev/null")
	end
	if changed then
		M._host_fdb = next_led
		host_fdb_save(next_led)
	end
	return #cmds
end

-- Remove every host entry the ledger records. The init script's stop path:
-- a stopped daemon cannot withdraw an entry when its host moves.
function M.host_fdb_clear()
	local led = host_fdb_load()
	local cmds = {}
	for mac, br in pairs(led) do
		cmds[#cmds + 1] = "bridge fdb del " .. mac .. " dev " .. br .. " self"
	end
	if #cmds > 0 then
		table.sort(cmds)
		M._exec(table.concat(cmds, " 2>/dev/null; ") .. " 2>/dev/null")
	end
	M._host_fdb = {}
	os.remove(M.HOST_FDB_LEDGER)
	return #cmds
end

-- Undo dsa_apply: put br-lan's original port list back and drop openUF's
-- socket members from the VLAN bridges. The bridges themselves belong to
-- ucihelper (a tagged SSID may still need them) and are left standing.
function M.dsa_restore(st, cfg)
	if not (st and st.dsa_brlan_ports) then return false end
	local uci = get_uci()
	local cursor = uci.cursor()
	local orig = as_list(st.dsa_brlan_ports)

	local was = {}
	for _, ifname in ipairs(orig) do was[ifname] = true end

	local changed = false
	cursor:foreach("network", "device", function(s)
		local vid = s[".name"] and s[".name"]:match("^" .. OPENUF_BRDEV_PREFIX .. "(%d+)$")
		if not vid then return end
		local out, diff = {}, false
		for _, ifname in ipairs(as_list(s.ports)) do
			-- A socket that br-lan originally owned goes home; the tagged
			-- uplink sub-device (which br-lan never had) stays.
			if was[ifname] then diff = true else out[#out + 1] = ifname end
		end
		if diff then cursor:set("network", s[".name"], "ports", out); changed = true end
		-- VLAN filtering went on for the sockets (dsa_apply); with them gone
		-- the bridge goes back to VLAN-unaware.
		if s.vlan_filtering ~= nil then
			cursor:delete("network", s[".name"], "vlan_filtering")
			changed = true
		end
	end)

	-- The per-socket learning overrides go with the assignment that needed
	-- them. Collected first and deleted after the walk: deleting inside
	-- cursor:foreach mutates the list being iterated.
	local doomed = {}
	cursor:foreach("network", "device", function(s)
		local name = s[".name"]
		if name and name:match("^" .. OPENUF_BRPORT_PREFIX .. "%d+_") then
			doomed[#doomed + 1] = name
		end
	end)
	for _, name in ipairs(doomed) do
		cursor:delete("network", name)
		changed = true
	end

	-- Derived, not hardcoded: dsa_apply names this bridge from the modelmap,
	-- and a restore that looked for a different one would silently put nothing
	-- back while reporting success. Falls back to "lan" only when cfg is
	-- absent, which is what every board here uses anyway.
	local lan_name = "br-" .. ((cfg and cfg.net and cfg.net.lan_name) or "lan")
	local lan_sec  = find_lan_bridge(cursor, lan_name)
	local back = {}
	if lan_sec then
		local here = {}
		for _, ifname in ipairs(as_list(cursor:get("network", lan_sec, "ports"))) do here[ifname] = true end
		for _, ifname in ipairs(orig) do
			if not here[ifname] then back[#back + 1] = ifname end
		end
		cursor:set("network", lan_sec, "ports", orig)
		changed = true
	end
	st.dsa_brlan_ports = nil

	if changed then
		cursor:commit("network")
		M._exec("/etc/init.d/network reload 2>/dev/null")
		for _, ifname in ipairs(back) do link_set(ifname, "up") end
		-- The overrides are gone, so the tap has nothing left to watch and
		-- this tears the table down.
		M.reconcile_mac_taps(cursor)
	end
	return changed
end

-- Undo everything apply() wrote: drop openUF's sections and put the stock
-- sections' port strings back. cfg is needed only on the DSA path, which has
-- to name the same bridge dsa_apply moved sockets out of.
function M.restore(st, cfg)
	local uci = get_uci()
	local cursor = uci.cursor()
	-- A DSA board has no switch_vlan sections to drop and a different thing to
	-- put back; the presence of its ledger is what says so.
	if st and st.dsa_brlan_ports then return M.dsa_restore(st, cfg) end
	local removed = false
	local doomed = {}
	cursor:foreach("network", "switch_vlan", function(s)
		if s[".name"] and s[".name"]:match("^" .. OPENUF_VLAN_PREFIX) then
			doomed[#doomed + 1] = s[".name"]
		end
	end)
	for _, name in ipairs(doomed) do
		cursor:delete("network", name)
		removed = true
	end
	if st and st.swvlan_backup then
		cursor:foreach("network", "switch_vlan", function(s)
			local orig = s.vlan and st.swvlan_backup[tostring(s.vlan)]
			if orig and s.ports ~= orig then
				cursor:set("network", s[".name"], "ports", orig)
				removed = true
			end
		end)
		st.swvlan_backup, st.swvlan_stripped, st.swvlan_added = nil, nil, nil
	end
	if removed then
		cursor:commit("network")
		M._exec("/etc/init.d/network reload 2>/dev/null")
	end
	return removed
end

return M
