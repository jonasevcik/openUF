-- Tests for openuf/led.lua (locate LED sysfs control).
-- Run from project root: lua tests/run_tests.lua

local led = dofile("openuf/led.lua")

local function with_capture(fn, trigger)
	local writes = {}
	local orig_w, orig_r = led._write_file, led._read_file
	led._write_file = function(path, contents)
		writes[#writes + 1] = {path = path, contents = contents}
		return true
	end
	-- What sysfs really returns: every available trigger, the active one in
	-- brackets. `trigger` nil means the file could not be read at all.
	led._read_file = function(path)
		if trigger and path:find("/trigger", 1, true) then return trigger end
		return nil
	end
	led._saved_trigger = {}
	local ok, err = pcall(fn, writes)
	led._write_file, led._read_file = orig_w, orig_r
	led._saved_trigger = {}
	if not ok then error(err, 2) end
end

return {
	{
		name = "led: locate_start returns false with nil led_path (no-op)",
		fn = function()
			assert_false(led.locate_start(nil), "no-op without led_path")
		end
	},
	{
		name = "led: locate_stop returns false with nil led_path (no-op)",
		fn = function()
			assert_false(led.locate_stop(nil), "no-op without led_path")
		end
	},
	{
		name = "led: locate_start writes timer trigger and blink delays",
		fn = function()
			with_capture(function(writes)
				local ok = led.locate_start("/sys/class/leds/test")
				assert_true(ok, "locate_start returns true")
				assert_eq(#writes, 3, "three sysfs writes")
				assert_eq(writes[1].path, "/sys/class/leds/test/trigger", "trigger path")
				assert_eq(writes[1].contents, "timer", "trigger set to timer")
				assert_eq(writes[2].path, "/sys/class/leds/test/delay_on", "delay_on path")
				assert_eq(writes[2].contents, "250", "blink on-phase is 250ms")
				assert_eq(writes[3].path, "/sys/class/leds/test/delay_off", "delay_off path")
				assert_eq(writes[3].contents, "250", "blink off-phase is 250ms")
			end)
		end
	},
	{
		-- A second set-locate while blinking reads "timer" back. That is the
		-- blink itself, not what the LED was doing before the first one.
		name = "led: a second locate_start keeps the first one's snapshot",
		fn = function()
			local current = "[phy0tpt] none timer"
			local orig_w, orig_r = led._write_file, led._read_file
			led._write_file = function(path, v)
				if path:find("/trigger", 1, true) then current = "[" .. v .. "]" end
				return true
			end
			led._read_file = function() return current end
			led._saved_trigger = {}
			local _, first = led.locate_start("x")
			local _, second = led.locate_start("x")
			led.locate_stop("x")
			led._write_file, led._read_file = orig_w, orig_r
			led._saved_trigger = {}
			assert_eq(first, "phy0tpt", "the first snapshot")
			assert_eq(second, "phy0tpt", "handed back again, not the blink")
			assert_eq(current, "[phy0tpt]", "and restored")
		end
	},
	{
		name = "led: locate_stop writes trigger=none",
		fn = function()
			with_capture(function(writes)
				local ok = led.locate_stop("/sys/class/leds/test")
				assert_true(ok, "locate_stop returns true")
				assert_eq(#writes, 1, "one sysfs write")
				assert_eq(writes[1].path, "/sys/class/leds/test/trigger", "trigger path")
				assert_eq(writes[1].contents, "none", "trigger cleared")
			end)
		end
	},
	{
		name = "led: set_enabled returns false with nil led_path (no-op)",
		fn = function()
			assert_false(led.set_enabled(nil, true), "no-op without led_path")
		end
	},
	{
		name = "led: set_enabled(true) writes trigger=none and brightness=1",
		fn = function()
			with_capture(function(writes)
				local ok = led.set_enabled("/sys/class/leds/test", true)
				assert_true(ok, "set_enabled returns true")
				assert_eq(#writes, 2, "two sysfs writes")
				assert_eq(writes[1].path, "/sys/class/leds/test/trigger", "trigger path")
				assert_eq(writes[1].contents, "none", "trigger cleared")
				assert_eq(writes[2].path, "/sys/class/leds/test/brightness", "brightness path")
				assert_eq(writes[2].contents, "1", "brightness on")
			end)
		end
	},
	{
		name = "led: set_enabled(false) writes brightness=0",
		fn = function()
			with_capture(function(writes)
				led.set_enabled("/sys/class/leds/test", false)
				assert_eq(writes[2].contents, "0", "brightness off")
			end)
		end
	},

	-- dev.conf.led shapes. The modelmaps disagreed historically (one nil, one
	-- a {name, desc, sysfs} table) while led.lua concatenated the value
	-- directly, so a Locate click threw "attempt to concatenate a table
	-- value" out of handle_response -- which inform.lua does not pcall, so it
	-- killed the daemon. All shapes now resolve, and an unusable one no-ops.
	{
		name = "led: bare LED name resolves under /sys/class/leds",
		fn = function()
			with_capture(function(writes)
				assert_true(led.locate_start("tp-link:green:system"), "resolves")
				assert_eq(writes[1].path,
					"/sys/class/leds/tp-link:green:system/trigger",
					"bare name gets the sysfs root prefix")
			end)
		end
	},
	{
		name = "led: full sysfs path is used as-is",
		fn = function()
			with_capture(function(writes)
				led.locate_start("/sys/class/leds/x:green:y")
				assert_eq(writes[1].path, "/sys/class/leds/x:green:y/trigger",
					"path passed through unchanged")
			end)
		end
	},
	{
		name = "led: legacy {sysfs=...} modelmap table is accepted",
		fn = function()
			with_capture(function(writes)
				local t = {name = "uf_status", desc = "UF Status LED",
					sysfs = "tp-link:green:system"}
				assert_true(led.set_enabled(t, true), "table resolves")
				assert_eq(writes[1].path,
					"/sys/class/leds/tp-link:green:system/trigger",
					"sysfs field extracted and prefixed")
			end)
		end
	},
	{
		name = "led: unusable led config no-ops instead of throwing",
		fn = function()
			for _, bad in ipairs({42, true, "", {}, {sysfs = 7}}) do
				assert_false(led.locate_start(bad), "locate_start no-op")
				assert_false(led.locate_stop(bad), "locate_stop no-op")
				assert_false(led.set_enabled(bad, true), "set_enabled no-op")
			end
		end
	},
	{
		name = "led: locate restores the trigger the LED was already driving",
		fn = function()
			-- On a board whose only driveable LED belongs to a radio -- the
			-- AX3000T has nothing but mt76-phy0/mt76-phy1 -- ending Locate
			-- with a blanket "none" permanently kills the throughput blink.
			-- A transient identify action must not make a one-way change.
			with_capture(function(writes)
				led.locate_start("/sys/class/leds/mt76-phy0")
				assert_eq(writes[1].contents, "timer", "Locate still blinks")
				led.locate_stop("/sys/class/leds/mt76-phy0")
				assert_eq(writes[#writes].path,
					"/sys/class/leds/mt76-phy0/trigger", "trigger written back")
				assert_eq(writes[#writes].contents, "phy0tpt",
					"and it is the trigger the LED had, not none")
			end, "none timer heartbeat netdev [phy0tpt] phy1tpt\n")
		end
	},
	{
		name = "led: locate_stop falls back to none when the trigger is unreadable",
		fn = function()
			-- Unknown previous state is the one case where the old blanket
			-- write is still the right answer: leaving the LED on the timer
			-- would blink forever.
			with_capture(function(writes)
				led.locate_start("/sys/class/leds/test")
				led.locate_stop("/sys/class/leds/test")
				assert_eq(writes[#writes].contents, "none", "falls back to none")
			end)   -- no trigger file
			-- Present but with nothing bracketed: same fallback.
			with_capture(function(writes)
				led.locate_start("/sys/class/leds/test")
				led.locate_stop("/sys/class/leds/test")
				assert_eq(writes[#writes].contents, "none", "no active trigger -> none")
			end, "none timer heartbeat\n")
		end
	},
	{
		name = "led: a second locate_stop does not re-restore a stale trigger",
		fn = function()
			-- The snapshot is consumed by the stop that uses it. A stop with
			-- no preceding start (a restart mid-Locate, a duplicate response)
			-- must not write back whatever the last Locate happened to see.
			with_capture(function(writes)
				led.locate_start("/sys/class/leds/mt76-phy0")
				led.locate_stop("/sys/class/leds/mt76-phy0")
				led.set_enabled("/sys/class/leds/mt76-phy0", false)
				local before = #writes
				led.locate_stop("/sys/class/leds/mt76-phy0")
				assert_eq(#writes, before + 1, "one write")
				assert_eq(writes[#writes].contents, "none",
					"and it is none, not the trigger from the earlier Locate")
			end, "none timer [phy0tpt]\n")
		end
	},
	{
		name = "led: the snapshot is handed back to the caller to persist",
		fn = function()
			-- set-locate and unset-locate are two independent commands with
			-- nothing bounding the gap, so a restart lands between them
			-- easily. The process that stops the blink is then not the one
			-- that started it and has nothing remembered -- only the caller's
			-- persisted copy knows what the LED was on.
			with_capture(function(writes)
				local ok, prev = led.locate_start("/sys/class/leds/mt76-phy0")
				assert_true(ok, "locate_start still reports success")
				assert_eq(prev, "phy0tpt", "and hands back what it snapshotted")

				-- A fresh process: no in-memory snapshot at all.
				led._saved_trigger = {}
				led.locate_stop("/sys/class/leds/mt76-phy0", prev)
				assert_eq(writes[#writes].contents, "phy0tpt",
					"the persisted trigger restores it across the gap")
			end, "none timer [phy0tpt] phy1tpt\n")
		end
	},
	{
		name = "led: a snapshot of the blink itself is refused, from either source",
		fn = function()
			-- What a locate_start finds when an earlier Locate is still
			-- running: "timer" is the blink, not a thing to restore.
			-- Observed on real hardware -- an AX3000T's radio LED stayed on
			-- the identify blink across three Locate cycles, each one
			-- faithfully restoring what the last had left behind.
			with_capture(function(writes)
				local _, prev = led.locate_start("/sys/class/leds/mt76-phy0")
				assert_nil(prev, "the blink is not a snapshot")
				led.locate_stop("/sys/class/leds/mt76-phy0")
				assert_eq(writes[#writes].contents, "none",
					"but stopping falls back to none rather than re-blinking")
			end, "none [timer] phy0tpt\n")

			-- Same refusal for a persisted one, which is where a stale
			-- snapshot actually survives long enough to do damage.
			with_capture(function(writes)
				led.locate_stop("/sys/class/leds/mt76-phy0", "timer")
				assert_eq(writes[#writes].contents, "none", "persisted 'timer' refused too")
			end, "none timer [phy0tpt]\n")
		end
	},
	{
		name = "led: locate_active tells a caller whether there is a blink to undo",
		fn = function()
			-- The question a restarting daemon has to answer before touching
			-- anything: state says "locating", but did the DEVICE reboot (the
			-- kernel already restored the LED's own trigger) or only the
			-- daemon (the blink is still running)? Writing none in the first
			-- case destroys a perfectly good activity light.
			with_capture(function()
				assert_true(led.locate_active("/sys/class/leds/mt76-phy0"),
					"still blinking -> there is something to undo")
			end, "none [timer] phy0tpt\n")
			with_capture(function()
				assert_false(led.locate_active("/sys/class/leds/mt76-phy0"),
					"back on its own trigger -> leave it alone")
			end, "none timer [phy0tpt]\n")
			-- Unreadable, and no LED configured at all.
			with_capture(function()
				assert_false(led.locate_active("/sys/class/leds/mt76-phy0"),
					"unreadable trigger -> do not touch")
			end)
			assert_false(led.locate_active(nil), "no LED configured -> false, not a crash")
		end
	},
}
