-- Tests for install.sh's required_missing and start_openuf: iw-full counts as
-- iw, and a re-install restarts a running daemon instead of leaving the old
-- code in memory.
-- Run from project root: lua tests/run_tests.lua
--
-- install.sh is sourced (OPENUF_INSTALL_SOURCE_ONLY) by a real sh with stub
-- apk/opkg, iw and init scripts first on PATH.

local function sh_quote(s) return "'" .. s:gsub("'", "'\\''") .. "'" end

local function write(path, s, mode)
	local f = assert(io.open(path, "w"))
	f:write(s)
	f:close()
	if mode then os.execute("chmod " .. mode .. " " .. sh_quote(path)) end
end

local function read(path)
	local f = io.open(path, "r")
	if not f then return "" end
	local s = f:read("*a")
	f:close()
	return s
end

local APK_STUB = [[#!/bin/sh
[ "$1" = info ] && grep -qx "$3" "$(dirname "$0")/../installed"
]]
local OPKG_STUB = [[#!/bin/sh
[ "$1" = list-installed ] && grep -qx "$2" "$(dirname "$0")/../installed" && echo "$2 - 1"
]]
-- Logs its verb; `running` answers from a marker file, as procd would.
local INIT_STUB = [[#!/bin/sh
D=$(dirname "$0")
echo "$1" >> "$D/initlog"
[ "$1" = running ] && { [ -f "$D/running" ]; exit; }
exit 0
]]

local ALL = {"lua", "lua-cjson", "luasocket", "lua-openssl", "luabitop", "libuci-lua"}

-- run(opts, shell commands) -> output, init log
-- opts.manager "apk"|"opkg", opts.installed {names}, opts.iw (an iw command
-- on PATH), opts.running (the daemon runs).
local function run(opts, cmds)
	local dir = os.tmpname()
	os.remove(dir)
	assert(os.execute("mkdir -p " .. sh_quote(dir .. "/bin")))
	local m = opts.manager or "apk"
	write(dir .. "/bin/" .. m, m == "apk" and APK_STUB or OPKG_STUB, "+x")
	write(dir .. "/installed", table.concat(opts.installed or {}, "\n") .. "\n")
	if opts.iw then write(dir .. "/bin/iw", "#!/bin/sh\n", "+x") end
	write(dir .. "/openuf-init", INIT_STUB, "+x")
	write(dir .. "/initlog", "")
	if opts.running then write(dir .. "/running", "") end
	local h0 = io.popen("pwd")
	local root = h0:read("*l")
	h0:close()
	local h = io.popen("PATH=" .. sh_quote(dir .. "/bin") .. ":/usr/bin:/bin"
		.. " OPENUF_INSTALL_SOURCE_ONLY=1 OPENUF_INIT_SCRIPT=" .. sh_quote(dir .. "/openuf-init")
		.. " sh -c " .. sh_quote(". " .. sh_quote(root .. "/install.sh") .. "\n" .. cmds) .. " 2>&1")
	local out = h:read("*a")
	h:close()
	local initlog = read(dir .. "/initlog")
	os.execute("rm -rf " .. sh_quote(dir))
	return out, initlog
end

-- An iw on the host's own /usr/bin or /bin would answer for the stub.
local function host_has_iw()
	local h = io.popen("PATH=/usr/bin:/bin command -v iw 2>/dev/null")
	local s = h:read("*a")
	h:close()
	return s ~= ""
end

return {
	{ name = "install deps: everything present is nothing missing", fn = function()
		for _, m in ipairs({"apk", "opkg"}) do
			local out = run({manager = m, installed = ALL, iw = true}, "required_missing")
			assert_eq(out, "", m .. ": no package to install")
		end
	end },

	{ name = "install deps: iw-full's iw counts, though no package is named iw", fn = function()
		-- opkg 24.10.8 lists no `iw` under iw-full and refuses to install one
		-- over it (file clash), which failed the whole dependency install.
		local installed = {"iw-full"}
		for _, p in ipairs(ALL) do installed[#installed + 1] = p end
		local out = run({manager = "opkg", installed = installed, iw = true}, "required_missing")
		assert_eq(out, "", "iw is there")
	end },

	{ name = "install deps: no iw command is missing iw, whatever is listed", fn = function()
		if host_has_iw() then return end
		local installed = {"iw"}
		for _, p in ipairs(ALL) do installed[#installed + 1] = p end
		local out = run({manager = "apk", installed = installed}, "required_missing")
		assert_eq(out, "iw", "the binary decides")
	end },

	{ name = "install deps: the missing ones, space-separated, in order", fn = function()
		if host_has_iw() then return end
		local out = run({manager = "apk", installed = {"lua", "luabitop"}}, "required_missing")
		assert_eq(out, "lua-cjson luasocket lua-openssl libuci-lua iw", "every absent one, no leading space")
	end },

	{ name = "install service: a running daemon is restarted, so the new code runs", fn = function()
		-- procd ignores a start whose instances did not change; openUF's
		-- command line never does (checked under procd on 25.12.0).
		local _, initlog = run({running = true}, "start_openuf")
		assert_eq(initlog, "running\nrestart\n", "restart, not start")
	end },

	{ name = "install service: a stopped daemon is started", fn = function()
		local _, initlog = run({}, "start_openuf")
		assert_eq(initlog, "running\nstart\n", "start: restart prints a ubus error when nothing runs")
	end },
}
