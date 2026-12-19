-- Pure Lua 5.1 test runner. Run from project root: lua tests/run_tests.lua
-- The runner itself has no external deps, but most test files require cjson --
-- see the preflight below. Exit code 0 = all pass, 1 = any failure.
-- Each test file must return a list of {name=..., fn=...} tables.

-- Dependency preflight. Most test files require("cjson") at LOAD time; when it
-- is unresolvable each such file dies with a single "ERROR running <file>"
-- line and ALL of its tests silently never run -- a past incident made "182
-- passed, 7 failed" look plausible while ~200 tests in 5 files had not
-- executed at all. Fail fast and loudly instead.
do
	local ok = pcall(require, "cjson")
	if not ok then
		print("FATAL: lua-cjson is not resolvable from this interpreter.")
		print("       Without it most test files would silently not run at all.")
		print("       Run the suite as:")
		print("           eval $(luarocks path --local) && lua tests/run_tests.lua")
		os.exit(1)
	end
end

local passed = 0
local failed = 0

-- Global assert helpers available to all test files

function assert_eq(got, expected, label)
	if got ~= expected then
		error(string.format("%s\n  expected: %s\n  got:      %s",
			label or "(no label)", tostring(expected), tostring(got)), 2)
	end
end

function assert_neq(got, notexpected, label)
	if got == notexpected then
		error(string.format("%s: expected a different value, both are %s",
			label or "(no label)", tostring(got)), 2)
	end
end

function assert_true(val, label)
	if not val then
		error(string.format("%s: expected true, got %s",
			label or "(no label)", tostring(val)), 2)
	end
end

function assert_false(val, label)
	if val then
		error(string.format("%s: expected false, got %s",
			label or "(no label)", tostring(val)), 2)
	end
end

function assert_nil(val, label)
	if val ~= nil then
		error(string.format("%s: expected nil, got %s",
			label or "(no label)", tostring(val)), 2)
	end
end

function assert_not_nil(val, label)
	if val == nil then
		error(string.format("%s: expected non-nil", label or "(no label)"), 2)
	end
end

function assert_error(fn, label)
	local ok = pcall(fn)
	if ok then
		error(string.format("%s: expected an error but none was raised",
			label or "(no label)"), 2)
	end
end

function assert_contains(str, sub, label)
	if type(str) ~= "string" or not str:find(sub, 1, true) then
		error(string.format("%s: expected %q to contain %q",
			label or "(no label)", tostring(str), tostring(sub)), 2)
	end
end

function assert_bytes_eq(got, expected, label)
	-- Compare two binary strings; show hex diff on failure
	if got ~= expected then
		local function to_hex(s)
			return s:gsub(".", function(c)
				return string.format("%02x ", string.byte(c))
			end)
		end
		error(string.format("%s\n  expected (%d bytes): %s\n  got      (%d bytes): %s",
			label or "(no label)", #expected, to_hex(expected), #got, to_hex(got)), 2)
	end
end

-- A stand-in nft for a module's os.execute seam (util.nft_run writes a script
-- and runs `nft -f <file>`). Returns exec and r: r.cmds lists every statement
-- nft accepted as "nft <statement>" (a rejected script, being one
-- transaction, adds none of its statements), r.runs counts nft invocations,
-- r.other lists every command that was not an nft script. fail(stmt) -> true
-- makes nft reject a script holding that statement.
function fake_nft(fail)
	local r = {cmds = {}, runs = 0, other = {}}
	local function exec(cmd)
		local path = cmd:match("^nft %-f (%S+)")
		if not path then
			r.other[#r.other + 1] = cmd
			return 0
		end
		r.runs = r.runs + 1
		local lines = {}
		for line in io.lines(path) do
			if fail and fail(line) then return 1 end
			lines[#lines + 1] = "nft " .. line
		end
		for _, l in ipairs(lines) do r.cmds[#r.cmds + 1] = l end
		return 0
	end
	return exec, r
end

-- Run a list of {name, fn} test entries. Returns the file's own pass/fail
-- counts so the per-file summary can make a silently-vanished file visible.
local seen_names = {}
local function run_suite(tests)
	local file_passed, file_failed = 0, 0
	for _, t in ipairs(tests) do
		-- A copy-pasted duplicate name makes two results indistinguishable in
		-- the output (and hides one of them from anyone grepping a name).
		if seen_names[t.name] then
			print("WARN  duplicate test name: " .. tostring(t.name))
		end
		seen_names[t.name] = true
		local ok, err = pcall(t.fn)
		if ok then
			file_passed = file_passed + 1
			print("PASS  " .. t.name)
		else
			file_failed = file_failed + 1
			print("FAIL  " .. t.name)
			print("      " .. tostring(err):gsub("\n", "\n      "))
		end
	end
	passed = passed + file_passed
	failed = failed + file_failed
	return file_passed, file_failed
end

-- Test files to run in order.
-- Files that don't exist yet are silently skipped so the runner
-- remains useful during incremental development.
local test_files = {
	"tests/test_lib.lua",
	"tests/test_util.lua",
	"tests/test_announce.lua",
	"tests/test_state.lua",
	"tests/test_crypto.lua",
	"tests/test_inflate.lua",
	"tests/test_inform_packet.lua",
	"tests/test_sysinfo.lua",
	"tests/test_lldp.lua",
	"tests/test_syswrapper.lua",
	"tests/test_sysconf.lua",
	"tests/test_l2guard.lua",
	"tests/test_guestportal.lua",
	"tests/test_satisfaction.lua",
	"tests/test_minrssi.lua",
	"tests/test_loadbalance.lua",
	"tests/test_wlansched.lua",
	"tests/test_stun.lua",
	"tests/test_das.lua",
	"tests/test_inform_json.lua",
	"tests/test_led.lua",
	"tests/test_airtime.lua",
	"tests/test_ucihelper.lua",
	"tests/test_roamassist.lua",
	"tests/test_rrbguard.lua",
	"tests/test_usteer.lua",
	"tests/test_netconfig.lua",
	"tests/test_firewall.lua",
	"tests/test_bcfilter.lua",
	"tests/test_dnsassist.lua",
	"tests/test_rrmscan.lua",
	"tests/test_assoctrack.lua",
	"tests/test_shaper.lua",
	"tests/test_switchvlan.lua",
	"tests/test_modelmap.lua",
	"tests/test_install_wpad.lua",
	"tests/test_install_shells.lua",
	"tests/test_install_deps.lua",
	"tests/test_plugins.lua",
}

for _, filepath in ipairs(test_files) do
	local fn, err = loadfile(filepath)
	if not fn then
		-- Missing file during incremental development — skip silently
		if err and not err:find("No such file") and not err:find("cannot open") then
			print("ERROR loading " .. filepath .. ": " .. tostring(err))
			failed = failed + 1
		end
	else
		local ok, result = pcall(fn)
		if not ok then
			-- Loud on purpose: one counted failure, but the real damage is
			-- every test in the file silently not running.
			print("ERROR running " .. filepath .. ": " .. tostring(result))
			print("      ALL of this file's tests were SKIPPED and did not run")
			failed = failed + 1
		elseif type(result) ~= "table" then
			-- A file that forgets `return {...}` (or returns a function) used
			-- to vanish with ZERO failures recorded -- strictly worse than a
			-- load error, since there was no signal at all.
			print("ERROR " .. filepath .. " returned " .. type(result)
				.. " instead of a test table -- its tests did not run")
			failed = failed + 1
		else
			local fp, ff = run_suite(result)
			print(("      %s: %d passed, %d failed"):format(filepath, fp, ff))
		end
	end
end

print(string.format("\nResults: %d passed, %d failed", passed, failed))
os.exit(failed == 0 and 0 or 1)
