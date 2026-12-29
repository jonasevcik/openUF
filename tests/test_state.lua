-- Tests for openuf/state.lua (state persistence).
-- Run from project root: lua tests/run_tests.lua

local state = dofile("openuf/state.lua")
local TMP = "/tmp/openuf_test_state.json"
local DEFKEY = state.DEFAULT_KEY

-- Helper: redirect state file to temp path for isolation
local function with_tmp(fn)
	state._state_file = TMP
	os.remove(TMP)
	local ok, err = pcall(fn)
	os.remove(TMP)
	state._state_file = "/etc/openuf/state.json"  -- restore
	if not ok then error(err, 2) end
end

-- Capture what the module writes to stderr while fn runs.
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

return {
	{
		name = "state: load from missing file returns defaults",
		fn = function()
			with_tmp(function()
				local st = state.load()
				assert_eq(st.authkey,    DEFKEY,                      "authkey default")
				assert_eq(st.adopted,    false,                       "adopted default")
				assert_eq(st.cfgversion, "",                          "cfgversion default")
				assert_eq(st.inform_url, "http://unifi:8080/inform",  "inform_url default")
			end)
		end
	},
	{
		name = "state: save + load round-trip preserves all fields",
		fn = function()
			with_tmp(function()
				local saved = {
					authkey    = "aabbccddeeff00112233445566778899",
					adopted    = true,
					cfgversion = "abc123",
					inform_url = "http://10.0.0.1:8080/inform",
				}
				state.save(saved)
				local loaded = state.load()
				assert_eq(loaded.authkey,    saved.authkey,    "authkey round-trip")
				assert_eq(loaded.adopted,    saved.adopted,    "adopted round-trip")
				assert_eq(loaded.cfgversion, saved.cfgversion, "cfgversion round-trip")
				assert_eq(loaded.inform_url, saved.inform_url, "inform_url round-trip")
			end)
		end
	},
	{
		name = "state: load resets authkey to default when adopted=false",
		fn = function()
			with_tmp(function()
				-- Save a state that claims not-adopted but has a custom key
				state.save({
					authkey    = "deadbeefdeadbeefdeadbeefdeadbeef",
					adopted    = false,
					cfgversion = "",
					inform_url = "http://unifi:8080/inform",
				})
				local loaded = state.load()
				assert_eq(loaded.authkey, DEFKEY, "authkey reset to default when not adopted")
				assert_eq(loaded.adopted, false,  "adopted still false")
			end)
		end
	},
	{
		-- Every writer validates the key, so this is a hand-edited or damaged
		-- file. Encrypting with it fails on every inform, with no way for the
		-- controller to re-adopt while `adopted` stands.
		name = "state: load drops an authkey that is not 32 hex digits, and the adoption",
		fn = function()
			with_tmp(function()
				local orig = io.stderr
				for _, bad in ipairs({"", "aabb", string.rep("g", 32), string.rep("a", 33)}) do
					state.save({authkey = bad, adopted = true, cfgversion = "v1",
						inform_url = "http://unifi:8080/inform"})
					local said = {}
					state._warned_authkey = nil
					io.stderr = {write = function(_, s) said[#said + 1] = s end}
					local loaded = state.load()
					io.stderr = orig
					assert_eq(loaded.authkey, DEFKEY, "default key for " .. bad)
					assert_eq(loaded.adopted, false, "shows up as pending for " .. bad)
					assert_eq(loaded.cfgversion, "", "and is provisioned again")
					assert_true(#said == 1 and (bad == "" or not said[1]:find(bad, 1, true)),
						"said once, without the key")
				end
				-- announce loads state on every tick: one line, not one per load
				state.save({authkey = "aabb", adopted = true})
				local lines = 0
				state._warned_authkey = nil
				io.stderr = {write = function() lines = lines + 1 end}
				state.load(); state.load()
				io.stderr = orig
				assert_eq(lines, 1, "said once for one bad key")
				state.save({authkey = string.rep("A", 32), adopted = true})
				assert_eq(state.load().adopted, true, "upper case is hex too")
			end)
		end
	},
	{
		-- Both writers of `adopted` write a key with it, so this is a damaged
		-- file: with the well-known key it would inform as adopted for ever.
		name = "state: load drops an adoption that has no authkey",
		fn = function()
			with_tmp(function()
				local f = io.open(state._state_file, "w")
				f:write('{"adopted":true,"cfgversion":"v1"}')
				f:close()
				local orig = io.stderr
				state._warned_authkey = nil
				io.stderr = {write = function() end}
				local loaded = state.load()
				io.stderr = orig
				assert_eq(loaded.adopted, false)
				assert_eq(loaded.cfgversion, "")
			end)
		end
	},
	{
		name = "state: a bad key drops GCM with the adoption, and ledgers keep only strings",
		fn = function()
			with_tmp(function()
				local f = io.open(state._state_file, "w")
				f:write('{"adopted":true,"authkey":"aabb","use_gcm":true,'
					.. '"swvlan_added":{"1":5,"2":"3t"}}')
				f:close()
				local orig = io.stderr
				state._warned_authkey = nil
				io.stderr = {write = function() end}
				local loaded, damaged = state.load()
				io.stderr = orig
				assert_eq(loaded.use_gcm, false, "a reset device informs in CBC")
				assert_eq(damaged, true)
				assert_nil(loaded.swvlan_added["1"])
				assert_eq(loaded.swvlan_added["2"], "3t")
				state.save({authkey = DEFKEY, adopted = false})
				assert_nil(select(2, state.load()), "a sound file is not damaged")
			end)
		end
	},
	{
		name = "state: load preserves custom authkey when adopted=true",
		fn = function()
			with_tmp(function()
				local custom = "aabbccddeeff00112233445566778899"
				state.save({
					authkey    = custom,
					adopted    = true,
					cfgversion = "v1",
					inform_url = "http://unifi:8080/inform",
				})
				local loaded = state.load()
				assert_eq(loaded.authkey, custom, "custom authkey preserved when adopted")
				assert_eq(loaded.adopted, true,   "adopted preserved")
			end)
		end
	},
	{
		name = "state: reset sets adopted=false and clears authkey",
		fn = function()
			with_tmp(function()
				-- First save a custom adopted state
				state.save({
					authkey = "aabbccddeeff00112233445566778899",
					adopted = true,
					cfgversion = "v5",
					inform_url = "http://controller/inform",
				})
				-- Now reset
				local st = state.reset()
				assert_eq(st.authkey,    DEFKEY,                     "authkey reset")
				assert_eq(st.adopted,    false,                      "adopted reset")
				assert_eq(st.cfgversion, "",                         "cfgversion reset")
				assert_eq(st.inform_url, "http://unifi:8080/inform", "inform_url reset")
				-- Verify the file was also written
				local loaded = state.load()
				assert_eq(loaded.authkey, DEFKEY, "persisted authkey after reset")
			end)
		end
	},
	{
		name = "state: use_gcm field defaults to false and round-trips",
		fn = function()
			with_tmp(function()
				local st = state.load()
				assert_false(st.use_gcm, "use_gcm defaults to false")
				st.use_gcm = true
				st.adopted = true  -- need adopted=true to keep custom authkey
				state.save(st)
				local loaded = state.load()
				assert_true(loaded.use_gcm, "use_gcm round-trips as true")
				-- reset() must also clear use_gcm
				local fresh = state.reset()
				assert_false(fresh.use_gcm, "use_gcm cleared by reset")
			end)
		end
	},
	{
		name = "state: load from malformed JSON returns defaults",
		fn = function()
			with_tmp(function()
				local f = io.open(TMP, "w")
				f:write("this is not json {{{")
				f:close()
				local st
				with_stderr(function() st = state.load() end)
				assert_eq(st.authkey, DEFKEY, "defaults on bad JSON")
				assert_eq(st.adopted, false,  "defaults on bad JSON")
			end)
		end
	},
	{
		name = "state: sched_vaps_down (the WiFi Blackout Schedule's ledger) round-trips",
		fn = function()
			with_tmp(function()
				local st = state.load()
				st.adopted = true
				st.sched_vaps_down = {"phy0-ap1", "phy1-ap1"}
				state.save(st)
				local loaded = state.load()
				assert_eq(table.concat(loaded.sched_vaps_down or {}, " "), "phy0-ap1 phy1-ap1",
					"kept for a restart")
			end)
		end
	},
	{
		name = "state: sta_rates (per-client WiFi Speed Limits) round-trips",
		fn = function()
			with_tmp(function()
				local st = state.load()
				st.adopted = true
				st.sta_rates = {["de:ad:be:ef:00:02"] = {up = 2048, down = -1}}
				state.save(st)
				local loaded = state.load()
				local r = (loaded.sta_rates or {})["de:ad:be:ef:00:02"] or {}
				assert_eq(r.up, 2048, "kept for a restart")
				assert_eq(r.down, -1, "-1 too: it lifts the WLAN's cap")
			end)
		end
	},
	{
		name = "state: blocked_stas and upgrade_requested_* round-trip type-checked",
		fn = function()
			-- These load() type-checks existed but were never exercised: a
			-- valid table/string round-trips, a wrong-typed value on disk
			-- falls back to the default instead of poisoning the state.
			with_tmp(function()
				local st = state.load()
				st.adopted = true
				st.blocked_stas = {"aa:bb:cc:dd:ee:ff"}
				st.upgrade_requested_version = "6.8.2"
				st.upgrade_requested_url = "http://x/fw.bin"
				state.save(st)
				local loaded = state.load()
				assert_eq(loaded.blocked_stas[1], "aa:bb:cc:dd:ee:ff", "block list round-trips")
				assert_eq(loaded.upgrade_requested_version, "6.8.2", "version round-trips")
				assert_eq(loaded.upgrade_requested_url, "http://x/fw.bin", "url round-trips")

				local f = io.open(TMP, "w")
				f:write('{"adopted":false,"blocked_stas":"not-a-table",'
					.. '"upgrade_requested_version":42}')
				f:close()
				local bad = state.load()
				assert_eq(type(bad.blocked_stas), "table", "wrong-typed block list -> default table")
				assert_eq(#bad.blocked_stas, 0, "default block list is empty")
				assert_eq(bad.upgrade_requested_version, "", "wrong-typed version -> default")
			end)
		end
	},
	{
		name = "state: a block list saved as an object loads back as a list",
		fn = function()
			-- The lab image's cjson keeps decoded {} tagged as an object, so
			-- {} + one append was saved as {"1":mac}. Loaded raw, that is a
			-- string key ipairs never sees: nft came up empty after a restart.
			with_tmp(function()
				local f = io.open(TMP, "w")
				f:write('{"adopted":true,"blocked_stas":{"2":"aa:bb:cc:dd:ee:02",'
					.. '"1":"aa:bb:cc:dd:ee:01","x":"junk","3":7}}')
				f:close()
				local st = state.load()
				local got = {}
				for _, m in ipairs(st.blocked_stas) do got[#got + 1] = m end
				assert_eq(table.concat(got, ","), "aa:bb:cc:dd:ee:01,aa:bb:cc:dd:ee:02",
					"numbered entries come back in order; junk dropped")
				st.blocked_stas[#st.blocked_stas + 1] = "aa:bb:cc:dd:ee:03"
				state.save(st)
				f = io.open(TMP, "r")
				local raw = f:read("*a")
				f:close()
				assert_true(raw:find('"blocked_stas":["aa:bb:cc:dd:ee:01","aa:bb:cc:dd:ee:02","aa:bb:cc:dd:ee:03"]', 1, true) ~= nil,
					"saved back as a JSON array")
			end)
		end
	},
	{
		name = "state: every field any module writes survives a save/load round trip",
		fn = function()
			-- The invariant, checked against the SOURCE rather than a list
			-- kept in step by hand: save() encodes the whole table, load()
			-- copies back only what M.FIELDS names, so a field a caller sets
			-- and nobody registered is written to disk, looks persisted, and
			-- returns nil on the next start. Ten had accumulated that way --
			-- the per-port VLAN reversibility ledger, the LED toggle, the
			-- locate flag, the static-vs-DHCP guard, and the identity MAC the
			-- IDENTITY MAC CHANGED diagnostic compares against, which could
			-- therefore never fire at all.
			local writers = {}
			local h = io.popen(
				"grep -rhoE 'st\\.[a-z_]+ *=[^=]' openuf/*.lua 2>/dev/null")
			if not h then return end
			for line in h:lines() do
				local f = line:match("^st%.([a-z_]+)")
				if f then writers[f] = true end
			end
			h:close()
			assert_true(next(writers) ~= nil, "found state writers to check")

			local missing = {}
			for f in pairs(writers) do
				if not state.FIELDS[f] then missing[#missing + 1] = f end
			end
			table.sort(missing)
			assert_eq(table.concat(missing, ", "), "",
				"fields written to state but not registered in state.FIELDS "
					.. "(they persist to disk and load back as nil)")
		end
	},
	{
		name = "state: a failed write or close keeps the old state.json and no temp",
		fn = function()
			-- A full overlay: stdio buffers the body, so ENOSPC can surface at
			-- the write or only at the close. Either way the short temp file
			-- must not be renamed over the good one, which load() would read
			-- as "not adopted, default key".
			with_tmp(function()
				state.save({adopted = true, authkey = string.rep("f00d", 8)})
				local orig_open = state._open
				for _, fail in ipairs({"write", "close"}) do
					local opened
					state._open = function(path, mode)
						local real = orig_open(path, mode)
						opened = path
						return {
							write = function(_, s)
								if fail == "write" then return nil, "No space left on device" end
								return real:write(s)
							end,
							close = function()
								real:close()
								if fail == "close" then return nil, "No space left on device" end
								return true
							end,
						}
					end
					local ok, err = pcall(state.save, {adopted = true, authkey = string.rep("beef", 8)})
					state._open = orig_open
					assert_false(ok, fail .. " failure raises")
					assert_true(tostring(err):find("No space left", 1, true) ~= nil,
						fail .. ": the error names the cause")
					local left = io.open(opened, "r")
					if left then left:close() end
					assert_nil(left, fail .. ": the temp file is removed")
					local st = state.load()
					assert_true(st.adopted, fail .. ": still adopted")
					assert_eq(st.authkey, string.rep("f00d", 8), fail .. ": the old key survives")
				end
			end)
		end
	},
	{
		name = "state: the temp file is per process, not one shared name",
		fn = function()
			-- inform and syswrapper both save; with one shared ".tmp" one
			-- process's truncate-and-write could be renamed in by the other.
			with_tmp(function()
				local orig_open, seen = state._open, nil
				state._open = function(path, mode)
					seen = path
					return orig_open(path, mode)
				end
				local ok, err = pcall(state.save, {adopted = false})
				state._open = orig_open
				assert_true(ok, tostring(err))
				local suffix = seen:sub(#TMP + 1)
				assert_true(suffix:find("^%.tmp%.%w+$") ~= nil,
					"temp name carries a process id, got " .. tostring(suffix))
			end)
		end
	},
	{
		name = "state: state.json is restricted before the authkey is written",
		fn = function()
			with_tmp(function()
				local orig_open, orig_exec = state._open, state._execute
				local events = {}
				state._execute = function(cmd)
					events[#events + 1] = "exec:" .. cmd
					return orig_exec(cmd)
				end
				state._open = function(path, mode)
					local real = orig_open(path, mode)
					return {
						write = function(_, s)
							events[#events + 1] = "write"
							return real:write(s)
						end,
						close = function() return real:close() end,
					}
				end
				local ok, err = pcall(state.save, {adopted = true, authkey = string.rep("f00d", 8)})
				state._open, state._execute = orig_open, orig_exec
				assert_true(ok, tostring(err))
				assert_eq(#events, 2, "one command, one write")
				assert_true(events[1]:find("^exec:chmod 600 '") ~= nil,
					"owner-only by default, got " .. events[1])
				assert_nil(events[1]:find("chgrp", 1, true), "no group without the bootstrap account")
				assert_eq(events[2], "write", "the body goes into an already-restricted file")

				-- The real mode, read back after the rename.
				local h = io.popen("ls -l '" .. TMP .. "'")
				local line = h:read("*l") or ""
				h:close()
				assert_eq(line:sub(1, 10), "-rw-------", "state.json ends up 0600")
			end)
		end
	},
	{
		name = "state: with the bootstrap account the file is 0660 to its group, 0600 if chgrp fails",
		fn = function()
			with_tmp(function()
				local orig_exec, cmd = state._execute, nil
				state._execute = function(c) cmd = c return 0 end
				state.share_group = state.SHARE_GROUP
				local ok, err = pcall(state.save, {adopted = false})
				local cmd1 = cmd
				state.share_group = "bad; rm -rf /"
				local ok2 = pcall(state.save, {adopted = false})
				local cmd2 = cmd
				state.share_group, state._execute = nil, orig_exec
				assert_true(ok and ok2, tostring(err))
				local q = "'" .. TMP:gsub("%p", "%%%0") .. "%.tmp%.%w+'"
				-- chmod 600 FIRST: a chgrp that fails stops the chain with the
				-- file owner-only, never wider.
				assert_true(cmd1:find("^chmod 600 " .. q .. " && chgrp openuf " .. q
					.. " && chmod 660 " .. q .. " 2>/dev/null$") ~= nil,
					"0600, then group openuf, then 0660, got " .. tostring(cmd1))
				assert_true(cmd2:find("^chmod 600 " .. q .. " 2>/dev/null$") ~= nil,
					"a group name that is not a plain word is ignored, got " .. cmd2)
			end)
		end
	},
	{
		name = "state: save replaces the file atomically and leaves no temp behind",
		fn = function()
			with_tmp(function()
				state.save({adopted = true, authkey = string.rep("f00d", 8)})
				local h = io.popen("ls '" .. TMP .. "'.tmp* 2>/dev/null")
				local left = h:read("*a")
				h:close()
				assert_eq(left, "", "the sibling temp file is renamed away, not left behind")

				-- The observable half of writing via rename(2): replacing a
				-- file needs permission on the DIRECTORY, not on the file. The
				-- old in-place io.open(path, "w") failed outright here, and
				-- since a truncated state.json reads back as "not adopted",
				-- the same property is what stops a power cut mid-write from
				-- costing the adoption.
				os.execute("chmod 0444 '" .. TMP .. "'")
				local ok = pcall(state.save, {adopted = true, authkey = string.rep("beef", 8)})
				os.execute("chmod 0644 '" .. TMP .. "' 2>/dev/null")
				assert_true(ok, "an unwritable-but-replaceable state file is still saved")
				assert_eq(state.load().authkey, string.rep("beef", 8), "and it holds the new contents")
			end)
		end
	},
	{
		name = "state: a corrupt state.json says so instead of quietly un-adopting",
		fn = function()
			with_tmp(function()
				local f = io.open(TMP, "w")
				f:write('{"adopted":true,"authkey":"f00df00df00df00df00df00df00df00d"')   -- truncated
				f:close()
				local warned = with_stderr(function()
					local st = state.load()
					assert_false(st.adopted, "unparseable state falls back to defaults")
					assert_eq(st.authkey, DEFKEY, "and to the well-known key")
				end)
				assert_true(warned:find("not valid JSON") ~= nil,
					"the fallback is announced -- from the controller's side it is "
						.. "indistinguishable from a factory reset")

				-- An empty file is the normal bootstrap case (install.sh
				-- --bootstrap-adopt pre-creates one) and must stay quiet.
				local e = io.open(TMP, "w"); e:write("\n"); e:close()
				local quiet = with_stderr(function() state.load() end)
				assert_eq(quiet, "", "an empty state file warns about nothing")
			end)
		end
	},
	{
		name = "state: a registered field round-trips, and a wrong type is refused",
		fn = function()
			local path = os.tmpname()
			local orig = state._state_file
			state._state_file = path
			local ok, err = pcall(function()
				state.save({
					adopted = true, authkey = string.rep("f00d", 8),
					mac = "00:00:5e:00:53:16", led_enabled = false,
					locating = true, locate_prev_trigger = "phy0tpt",
					ip_mode = "static", swvlan_backup = {["10"] = "0t 2 3"},
					atf_enabled = false,
				})
				local st = state.load()
				assert_eq(st.mac, "00:00:5e:00:53:16", "identity mac survives")
				assert_false(st.led_enabled, "led_enabled survives as false, not nil")
				assert_true(st.locating, "locating survives")
				assert_eq(st.locate_prev_trigger, "phy0tpt", "the LED's trigger survives")
				assert_eq(st.ip_mode, "static", "the static-vs-DHCP guard survives")
				assert_eq(st.swvlan_backup["10"], "0t 2 3", "the VLAN ledger survives")
				assert_false(st.atf_enabled, "a pushed ATF off survives as false, not nil")

				-- Absent stays absent: readers test `~= nil` for "never set",
				-- so a field must not materialise out of nowhere.
				state.save({adopted = true, authkey = string.rep("f00d", 8)})
				local bare = state.load()
				assert_nil(bare.led_enabled, "an unset field loads as nil, not false")
				assert_nil(bare.swvlan_backup, "and not as an empty table")

				-- state.json is hand-editable and syswrapper-written; a wrong
				-- type must be dropped at the boundary rather than reaching a
				-- caller that will index it.
				local f = io.open(path, "w")
				f:write('{"adopted":true,"authkey":"f00df00df00df00df00df00df00df00d","blocked_stas":"not-a-table",'
					.. '"led_enabled":"yes","mac":42}')
				f:close()
				local bad = state.load()
				assert_eq(type(bad.blocked_stas), "table", "bad blocked_stas falls to the default")
				assert_nil(bad.led_enabled, "a string led_enabled is refused")
				assert_nil(bad.mac, "a numeric mac is refused")
				assert_true(bad.adopted, "the rest of the file was read")
			end)
			state._state_file = orig
			os.remove(path)
			if not ok then error(err, 0) end
		end
	},
	{
		-- B1: conf.lua's inform_url was documented as the first-boot URL and
		-- read by nothing -- defaults() carried its own hardcoded copy, so
		-- editing conf.lua moved no traffic, while install.sh parsed that key
		-- to decide whether an https:// controller needed luasec.
		name = "state: DEFAULT_INFORM_URL supplies the first-boot URL and yields to state.json",
		fn = function()
			local orig_default = state.DEFAULT_INFORM_URL
			with_tmp(function()
				local path = TMP
				state.DEFAULT_INFORM_URL = "https://unifi.example.com:8443/inform"

				-- No file at all: the conf.lua-supplied default is what a fresh
				-- device informs to.
				os.remove(path)
				assert_eq(state.load().inform_url,
					"https://unifi.example.com:8443/inform",
					"first boot uses the configured URL")

				-- A file with no inform_url is the same case.
				local f = io.open(path, "w")
				f:write('{"adopted":false}')
				f:close()
				assert_eq(state.load().inform_url,
					"https://unifi.example.com:8443/inform",
					"a state file without a URL still falls back to it")

				-- An adopted device keeps whatever the controller assigned:
				-- the default must never override a stored URL.
				f = io.open(path, "w")
				f:write('{"adopted":true,"authkey":"'
					.. string.rep("a", 32) .. '","inform_url":"http://10.0.0.5:8080/inform"}')
				f:close()
				assert_eq(state.load().inform_url, "http://10.0.0.5:8080/inform",
					"a controller-assigned URL wins over the default")
			end)
			state.DEFAULT_INFORM_URL = orig_default
		end
	},
}
