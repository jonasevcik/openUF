--[[
	AES-128-CBC and AES-128-GCM wrappers.

	Backend selection (in priority order):
	  1. lua-openssl (require "openssl") — preferred. apk package "lua-openssl"
	     on OpenWrt 25.12+. In-process, supports both CBC and GCM.
	  2. luacrypto  (require "crypto")   — legacy. Only on older OpenWrt where the
	     "luacrypto" package still exists (dropped from the 25.12 feeds).
	  3. openssl(1) CLI                  — last resort when neither binding is
	     present. CBC only; GCM is unavailable on this path.

	All keys and IVs are passed as 32-char hex strings (16 raw bytes).
	Plaintext and ciphertext are Lua binary strings.
]]--

local M = {}

local util = package.loaded["openuf.util"]
	or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()

local unpack = unpack or table.unpack  -- 5.1 / the 5.2+ dev box

M.DEFAULT_KEY = "ba86f2bbe107c7c57eb5f2690775c712"

-- Injectable for tests: override to return deterministic IVs
M._random_bytes = nil

-- Convert 32-char hex string → 16-byte binary string
function M.hex_to_bin(hex)
	return (hex:gsub("..", function(h) return string.char(tonumber(h, 16)) end))
end

-- Convert binary string → hex string
function M.bin_to_hex(bin)
	return (bin:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end

M._urandom = "/dev/urandom"

-- Generate a random binary string of `len` bytes (default 16)
function M.random_iv(len)
	len = len or 16
	if M._random_bytes then
		return M._random_bytes(len)
	end
	local f = io.open(M._urandom, "rb")
	local bytes = f and f:read(len)
	if f then f:close() end
	-- No weaker fallback: a repeated GCM IV gives away the key.
	if not bytes or #bytes ~= len then error("crypto: cannot read " .. M._urandom) end
	return bytes
end

-- PKCS#7 pad to block boundary
local function pkcs7_pad(data, blocksize)
	blocksize = blocksize or 16
	local pad = blocksize - (#data % blocksize)
	return data .. string.rep(string.char(pad), pad)
end

-- Strip PKCS#7 padding; raises error on invalid padding
local function pkcs7_unpad(data)
	if #data == 0 then error("pkcs7_unpad: empty input") end
	local pad = string.byte(data, #data)
	if pad < 1 or pad > 16 then
		error("pkcs7_unpad: invalid padding byte " .. tostring(pad))
	end
	for i = #data - pad + 1, #data do
		if string.byte(data, i) ~= pad then
			error("pkcs7_unpad: padding mismatch at byte " .. i)
		end
	end
	return data:sub(1, #data - pad)
end

-- Backend detection. lua-openssl is preferred; luacrypto is a legacy fallback.
--
-- luacrypto is only looked for without lua-openssl, and only as the C module
-- it is: Lua's default package.path includes "./?.lua", and the daemons run
-- from /opt/openuf, so require("crypto") resolved right back to this file and
-- loaded a second copy of it into package.loaded for the life of the process.
-- package.path is emptied for that one require. The shape check stays as a
-- belt: this module's own table has no `encrypt`.
local _ossl_ok,   _ossl    = pcall(require, "openssl")
local _crypto_ok, _lcrypto = false, nil
if not _ossl_ok then
	local path = package.path
	package.path = ""
	_crypto_ok, _lcrypto = pcall(require, "crypto")
	package.path = path
	_crypto_ok = _crypto_ok and type(_lcrypto) == "table" and type(_lcrypto.encrypt) == "function"
end

-- Internal: unpredictable temp path for the openssl(1) CLI fallback. Names in
-- the old code were "/tmp/uf_cbc_in_<os.time()>" — guessable to any local user,
-- inviting symlink pre-creation and disclosure of the plaintext inform payload
-- written there. The normal path is now lua-openssl (in-process, no temp file);
-- this CLI branch only runs when no binding is present at all.
local function _tmp_path(tag)
	local rnd = M.bin_to_hex(M.random_iv(8))
	return "/tmp/uf_" .. tag .. "_" .. rnd
end

-- Internal: AES-128-CBC via openssl CLI (fallback when no Lua binding is present)
local function _openssl_cbc(decrypt, key_hex, iv_hex, data)
	local tmpIn  = _tmp_path("cbc_in")
	local tmpOut = _tmp_path("cbc_out")
	local fIn = io.open(tmpIn, "wb")
	if not fIn then error("crypto: cannot write temp file") end
	fIn:write(data)
	fIn:close()
	local dcflag = decrypt and "-d " or ""
	local cmd = string.format(
		"openssl enc -aes-128-cbc %s-K %s -iv %s -nopad -nosalt -in %s -out %s 2>/dev/null",
		dcflag, key_hex, iv_hex, tmpIn, tmpOut
	)
	local rc = os.execute(cmd)
	local result
	if rc == 0 or rc == true then
		local fOut = io.open(tmpOut, "rb")
		if fOut then
			result = fOut:read("*a")
			fOut:close()
		end
	end
	os.remove(tmpIn)
	os.remove(tmpOut)
	if not result then error("crypto: openssl enc failed") end
	return result
end

-- AES-128-CBC encrypt
-- key_hex: 32-char hex string
-- iv: 16-byte binary string (from M.random_iv())
-- plaintext: binary string
-- returns: ciphertext binary string (PKCS#7 padded)
function M.aes_cbc_encrypt(key_hex, iv, plaintext)
	local padded = pkcs7_pad(plaintext, 16)
	local key = M.hex_to_bin(key_hex)
	if _ossl_ok then
		-- lua-openssl: pad ourselves (padding(false)) so the wire format matches
		-- the controller, which PKCS#7-pads then encrypts with no extra padding.
		local ctx = _ossl.cipher.get("aes-128-cbc"):new(true, key, iv)
		ctx:padding(false)
		return ctx:update(padded) .. ctx:final()
	elseif _crypto_ok then
		-- luacrypto: encrypt(algo, data, key, iv[, raw])
		-- Pass raw=true (or omit for raw binary output depending on version)
		local ok, result = pcall(_lcrypto.encrypt, "aes-128-cbc", padded, key, iv, true)
		if not ok then
			-- Some versions don't take the raw flag; try without
			result = _lcrypto.encrypt("aes-128-cbc", padded, key, iv)
			-- Decode base64 if returned as base64
			if result and result:find("[A-Za-z0-9+/=]") and not result:find("[\0-\31]") then
				local ok2, dec = pcall(require("mime").unb64, result)
				if ok2 then result = dec end
			end
		end
		return result
	else
		return _openssl_cbc(false, key_hex, M.bin_to_hex(iv), padded)
	end
end

-- AES-128-CBC decrypt
-- key_hex: 32-char hex string
-- iv: 16-byte binary string
-- ciphertext: binary string
-- returns: plaintext binary string (PKCS#7 stripped)
function M.aes_cbc_decrypt(key_hex, iv, ciphertext)
	local key = M.hex_to_bin(key_hex)
	if _ossl_ok then
		local ctx = _ossl.cipher.get("aes-128-cbc"):new(false, key, iv)
		ctx:padding(false)
		return pkcs7_unpad(ctx:update(ciphertext) .. ctx:final())
	elseif _crypto_ok then
		local ok, result = pcall(_lcrypto.decrypt, "aes-128-cbc", ciphertext, key, iv, true)
		if not ok then
			result = _lcrypto.decrypt("aes-128-cbc", ciphertext, key, iv)
		end
		return pkcs7_unpad(result)
	else
		local raw = _openssl_cbc(true, key_hex, M.bin_to_hex(iv), ciphertext)
		return pkcs7_unpad(raw)
	end
end

-- ─── GCM where lua-openssl cannot pass AAD ──────────────────────────────────
-- ctx:update(data, true) marks data as AAD only on newer lua-openssl. 0.8.5,
-- which OpenWrt 24.10 ships, ignores the flag and encrypts the header as
-- plaintext: ciphertext and tag are both wrong, and the controller drops every
-- inform. There OpenSSL runs GCM with no AAD, which leaves the ciphertext as
-- it should be, and the tag is corrected by what the header contributes to
-- GHASH (NIST SP 800-38D):
--     tag(A, C) = tag(none, C) xor (A(H) * H^blocks(C) xor [len(A), 0]) * H
-- where A(H) is GHASH over the header alone and H = AES_K(0). That is about 20
-- multiplications in GF(2^128) for a full inform, whatever its size, so it
-- needs no tables. OpenSSL still does the tag comparison.

-- Tests set this to take the fallback on a lua-openssl that does pass AAD.
M._no_aad_flag = nil

local _aad_flag  -- probed once: does update(data, true) mean AAD here?
function M._aad_supported()
	if M._no_aad_flag then return false end
	if _aad_flag == nil then
		local C = _ossl.cipher
		local ctx = C.get("aes-128-gcm"):encrypt_new()
		ctx:init(string.rep("k", 16), string.rep("i", 12))
		-- AAD produces no output; a byte of plaintext produces one.
		_aad_flag = ctx:update("x", true) == ""
	end
	return _aad_flag
end

-- Multiply two GF(2^128) elements, each four big-endian 32-bit words.
local function _gmul(bit, x1, x2, x3, x4, v1, v2, v3, v4)
	local band, bxor, rshift, lshift = bit.band, bit.bxor, bit.rshift, bit.lshift
	local z1, z2, z3, z4 = 0, 0, 0, 0
	local x = {x1, x2, x3, x4}
	for w = 1, 4 do
		local xw = x[w]
		for b = 31, 0, -1 do
			if band(rshift(xw, b), 1) ~= 0 then
				z1, z2, z3, z4 = bxor(z1, v1), bxor(z2, v2), bxor(z3, v3), bxor(z4, v4)
			end
			local carry = band(v4, 1)
			v4 = bxor(rshift(v4, 1), lshift(band(v3, 1), 31))
			v3 = bxor(rshift(v3, 1), lshift(band(v2, 1), 31))
			v2 = bxor(rshift(v2, 1), lshift(band(v1, 1), 31))
			v1 = rshift(v1, 1)
			if carry ~= 0 then v1 = bxor(v1, 0xe1000000) end
		end
	end
	return z1, z2, z3, z4
end

local function _word(s, i)
	local a, b, c, d = string.byte(s, i, i + 3)
	return ((a * 256 + b) * 256 + c) * 256 + d
end

-- H^(2^i), i from 0, for the last key seen: the authkey changes only on
-- adoption, so H and its squarings are derived once, not twice per inform.
local _h_key, _h_pow
local function _h_powers(key)
	if _h_key == key then return _h_pow end
	local ecb = _ossl.cipher.get("aes-128-ecb"):encrypt_new()
	ecb:init(key)
	ecb:padding(false)
	local hs = ecb:update(string.rep("\0", 16)) .. ecb:final()
	_h_key, _h_pow = key, {{_word(hs, 1), _word(hs, 5), _word(hs, 9), _word(hs, 13)}}
	return _h_pow
end

-- What to xor into the no-AAD tag of a ctlen-byte ciphertext to get the tag
-- with aad.
local function _aad_delta(key, aad, ctlen)
	local bit = util.bit()
	local bxor, band, rshift = bit.bxor, bit.band, bit.rshift
	local pow = _h_powers(key)
	local h1, h2, h3, h4 = unpack(pow[1])

	local y1, y2, y3, y4 = 0, 0, 0, 0
	local padded = aad .. string.rep("\0", (16 - #aad % 16) % 16)
	for i = 1, #padded, 16 do
		y1, y2, y3, y4 = _gmul(bit, bxor(y1, _word(padded, i)), bxor(y2, _word(padded, i + 4)),
			bxor(y3, _word(padded, i + 8)), bxor(y4, _word(padded, i + 12)), h1, h2, h3, h4)
	end
	-- times H^n, n the ciphertext's block count, by square-and-multiply
	local n = math.floor((ctlen + 15) / 16)
	local i = 1
	while n > 0 do
		if n % 2 == 1 then
			y1, y2, y3, y4 = _gmul(bit, y1, y2, y3, y4, unpack(pow[i]))
		end
		n = math.floor(n / 2)
		i = i + 1
		if n > 0 and not pow[i] then
			local p1, p2, p3, p4 = unpack(pow[i - 1])
			pow[i] = {_gmul(bit, p1, p2, p3, p4, p1, p2, p3, p4)}
		end
	end
	-- the length block's AAD half (the ciphertext half is in the no-AAD tag)
	y2 = bxor(y2, #aad * 8)
	y1, y2, y3, y4 = _gmul(bit, y1, y2, y3, y4, h1, h2, h3, h4)

	local out = {}
	for _, w in ipairs({y1, y2, y3, y4}) do
		out[#out + 1] = string.char(band(rshift(w, 24), 255), band(rshift(w, 16), 255),
			band(rshift(w, 8), 255), band(w, 255))
	end
	return table.concat(out)
end

local function _xor(a, b)
	local bxor = util.bit().bxor
	local out = {}
	for i = 1, #a do out[i] = string.char(bxor(a:byte(i), b:byte(i))) end
	return table.concat(out)
end

-- luacrypto's GCM is usable only where its context takes AAD: without it the
-- header is left out of the tag and nothing openUF sends is accepted.
local _legacy_gcm
local function legacy_gcm()
	if _legacy_gcm == nil then
		local ok, takes = false, false
		if _crypto_ok and _lcrypto.aead then
			ok, takes = pcall(function()
				local ctx = _lcrypto.aead("aes-128-gcm", string.rep("k", 16),
					string.rep("i", 16), true)
				return type(ctx.updateAAD) == "function"
			end)
		end
		_legacy_gcm = ok and takes
	end
	return _legacy_gcm
end

-- AES-128-GCM encrypt (lua-openssl, or a luacrypto with updateAAD)
-- aad: optional binary string for authenticated additional data (the 40-byte
--      TNBU header per amd989/unifi-gateway; nil = no AAD)
-- Returns: ciphertext (binary string), auth_tag (16-byte binary string)
function M.aes_gcm_encrypt(key_hex, iv, plaintext, aad)
	local key = M.hex_to_bin(key_hex)
	if _ossl_ok then
		-- The TNBU IV field is 16 bytes; OpenSSL GCM defaults to a 12-byte
		-- nonce, so SET_IVLEN must precede init to accept the full IV.
		local C   = _ossl.cipher
		local ctx = C.get("aes-128-gcm"):encrypt_new()
		ctx:ctrl(C.EVP_CTRL_GCM_SET_IVLEN, #iv)
		ctx:init(key, iv)
		ctx:padding(false)
		local by_hand
		if aad and #aad > 0 then
			if M._aad_supported() then
				ctx:update(aad, true)  -- true = AAD, not plaintext
			else
				by_hand = true
			end
		end
		local ct  = ctx:update(plaintext) .. ctx:final()
		local tag = ctx:ctrl(C.EVP_CTRL_GCM_GET_TAG, 16)
		if by_hand then tag = _xor(tag, _aad_delta(key, aad, #ct)) end
		return ct, tag
	elseif legacy_gcm() then
		local ctx = _lcrypto.aead("aes-128-gcm", key, iv, true)
		if aad and #aad > 0 then
			ctx:updateAAD(aad)
		end
		local ct = ctx:update(plaintext)
		ct = ct .. ctx:final()
		local tag = ctx:getTag(16)
		return ct, tag
	end
	error("aes_gcm_encrypt: no GCM backend (install lua-openssl); use CBC instead")
end

-- AES-128-GCM decrypt
-- aad: optional binary string for AAD verification (must match what was used to encrypt)
-- Raises an error if authentication tag verification fails
function M.aes_gcm_decrypt(key_hex, iv, ciphertext, tag, aad)
	local key = M.hex_to_bin(key_hex)
	if _ossl_ok then
		local C   = _ossl.cipher
		local ctx = C.get("aes-128-gcm"):decrypt_new()
		ctx:ctrl(C.EVP_CTRL_GCM_SET_IVLEN, #iv)
		ctx:init(key, iv)
		ctx:padding(false)
		if aad and #aad > 0 then
			if M._aad_supported() then
				ctx:update(aad, true)
			else
				-- the tag OpenSSL, given no AAD, has to find
				if #tag ~= 16 then error("aes_gcm_decrypt: tag must be 16 bytes") end
				tag = _xor(tag, _aad_delta(key, aad, #ciphertext))
			end
		end
		local pt = ctx:update(ciphertext)
		ctx:ctrl(C.EVP_CTRL_GCM_SET_TAG, tag)
		local final = ctx:final()  -- verifies the tag; falsy on mismatch
		if not final then error("aes_gcm_decrypt: authentication tag verification failed") end
		return pt .. final
	elseif legacy_gcm() then
		local ctx = _lcrypto.aead("aes-128-gcm", key, iv, false)
		if aad and #aad > 0 then
			ctx:updateAAD(aad)
		end
		ctx:setTag(tag)
		local pt = ctx:update(ciphertext)
		pt = pt .. ctx:final()  -- final() verifies the tag; throws on mismatch
		return pt
	end
	error("aes_gcm_decrypt: no GCM backend (install lua-openssl)")
end

-- MD5 and HMAC-MD5 of data as 16 raw bytes, for RADIUS authenticators
-- (das.lua). nil without a binding: no CLI fallback, since a secret on a
-- command line is visible to every local user.
function M.md5(data)
	if _ossl_ok then return _ossl.digest.digest("md5", data, true) end
	if _crypto_ok and _lcrypto.digest then return _lcrypto.digest("md5", data, true) end
	return nil
end

function M.hmac_md5(key, data)
	if _ossl_ok then return _ossl.hmac.hmac("md5", data, key, true) end
	if _crypto_ok and _lcrypto.hmac then return _lcrypto.hmac.digest("md5", data, key, true) end
	return nil
end

-- Returns true if GCM is supported by the available backend
function M.gcm_available()
	return (_ossl_ok and _ossl.cipher ~= nil)
		or legacy_gcm()
end

return M
