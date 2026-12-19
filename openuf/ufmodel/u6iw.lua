--[[
	U6-InWall device identity.

	fw.ver may need adjustment to match the firmware versions accepted by your
	controller version. Identify a compatible range by checking the controller's
	device firmware list or by capturing announce packets from a real U6-InWall.
]]--

local uap = {}

uap = {
	platform		= "U6IW",
	model			= "U6IW",
	fw				= {
		pre			= "U6IW.",
		-- Matches the real U6IW release firmware (v8.8.16+20189, the
		-- fw-update.ui.com catalog's newest "release" build as of 2026-12;
		-- ubnt_version tag BZ.ipq50xx_8.8.16+20189.261123.0858). The
		-- controller compares this string with its own catalog; an older
		-- ver makes it show a spurious "device has an update" offer for a
		-- fake AP with no real firmware to install (seen 2026-12-19, when
		-- 8.8.14/8.8.16 replaced 6.8.2 as the U6IW catalog's newest).
		-- Bump it whenever the catalog moves.
		ver			= "8.8.16.20189",	-- format M.m.p.build — tune for your controller
		buildtime	= "261123.0858",	-- format YYMMDD.HHMM
		factoryver	= "6.5.28"
	},
	bootver			= "",
	required_version = "6.0.0",			-- minimum controller version
}

return uap
