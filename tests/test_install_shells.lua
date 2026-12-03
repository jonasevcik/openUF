-- Tests for install.sh's shells_add / shells_remove: the bootstrap account's
-- adopt-shell.sh is listed in /etc/shells, without which dropbear refuses the
-- ubnt login before asking for the password.
-- Run from project root: lua tests/run_tests.lua
--
-- install.sh is sourced (OPENUF_INSTALL_SOURCE_ONLY) by a real sh, with
-- OPENUF_SHELLS pointing at a scratch file.

local function sh_quote(s) return "'" .. s:gsub("'", "'\\''") .. "'" end

local HOOK = "/opt/openuf/hook/adopt-shell.sh"

-- run(initial file text or nil for no file, shell commands) -> file after, output
local function run(initial, cmds)
	local dir = os.tmpname()
	os.remove(dir)
	assert(os.execute("mkdir -p " .. sh_quote(dir)))
	local file = dir .. "/shells"
	if initial then
		local f = assert(io.open(file, "w"))
		f:write(initial)
		f:close()
	end
	local h0 = io.popen("pwd")
	local root = h0:read("*l")
	h0:close()
	local h = io.popen("OPENUF_INSTALL_SOURCE_ONLY=1 OPENUF_SHELLS=" .. sh_quote(file)
		.. " sh -c " .. sh_quote(". " .. sh_quote(root .. "/install.sh") .. "\n" .. cmds) .. " 2>&1")
	local out = h:read("*a")
	h:close()
	local f = io.open(file, "r")
	local after = f and f:read("*a")
	if f then f:close() end
	os.execute("rm -rf " .. sh_quote(dir))
	return after, out
end

return {
	{ name = "install shells: adopt-shell.sh is appended to OpenWrt's /etc/shells", fn = function()
		local after = run("/bin/ash\n", "shells_add " .. HOOK)
		assert_eq(after, "/bin/ash\n" .. HOOK .. "\n", "root's shell stays, ours follows")
	end },

	{ name = "install shells: adding twice lists it once", fn = function()
		local after = run("/bin/ash\n", "shells_add " .. HOOK .. "\nshells_add " .. HOOK)
		assert_eq(after, "/bin/ash\n" .. HOOK .. "\n", "a re-install adds nothing")
	end },

	{ name = "install shells: a last line without a newline is not joined to ours", fn = function()
		local after = run("/bin/ash", "shells_add " .. HOOK)
		assert_eq(after, "/bin/ash\n" .. HOOK .. "\n", "two separate lines")
	end },

	{ name = "install shells: a missing file keeps musl's default shells", fn = function()
		-- musl reads no /etc/shells as /bin/sh; a file holding only ours
		-- would refuse root.
		local after = run(nil, "shells_add " .. HOOK)
		assert_eq(after, "/bin/sh\n/bin/ash\n" .. HOOK .. "\n", "sh and ash stay valid")
	end },

	{ name = "install shells: uninstall removes our line and only ours", fn = function()
		local after = run("/bin/ash\n" .. HOOK .. "\n/bin/bash\n" .. HOOK .. ".bak\n",
			"shells_remove " .. HOOK .. "; echo rc=$?")
		assert_eq(after, "/bin/ash\n/bin/bash\n" .. HOOK .. ".bak\n",
			"whole-line match: a longer path that starts the same stays")
	end },

	{ name = "install shells: uninstall without our line leaves the file untouched", fn = function()
		local after, out = run("/bin/ash\n", "shells_remove " .. HOOK .. "; echo rc=$?")
		assert_eq(after, "/bin/ash\n", "nothing to remove")
		assert_contains(out, "rc=0", "and nothing failed")
	end },

	{ name = "install shells: the path is matched literally, not as a pattern", fn = function()
		local after = run("/bin/ash\n/opt/openuf/hook/adopt-shellXsh\n",
			"shells_add " .. HOOK .. "\nshells_remove " .. HOOK)
		assert_eq(after, "/bin/ash\n/opt/openuf/hook/adopt-shellXsh\n",
			"'.' in our path matches only a dot")
	end },
}
