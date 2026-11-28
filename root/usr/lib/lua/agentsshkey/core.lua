-- Agent SSH Keys core library
local M = {}

package.path = "/usr/lib/lua/?.lua;/usr/lib/lua/?/init.lua;" .. package.path
package.cpath = "/usr/lib/lua/?.so;" .. package.cpath

local jsonc = require "luci.jsonc"
local fs = require "nixio.fs"
local nixio = require "nixio"

M.data_dir = "/etc/agentsshkey"
M.data_file = "/etc/agentsshkey/keys.json"
M.auth_file = "/etc/dropbear/authorized_keys"
M.lock_dir = "/var/run/agentsshkey.lock"
M.max_lifetime = 365 * 24 * 60 * 60

local b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local b64rev = {}
for i = 1, #b64chars do b64rev[b64chars:byte(i)] = i - 1 end

local function b64encode(data)
  local out = {}
  for i = 1, #data, 3 do
    local a, b, c = data:byte(i, i + 2)
    local n = a * 65536 + (b or 0) * 256 + (c or 0)
    local c1 = math.floor(n / 262144) % 64 + 1
    local c2 = math.floor(n / 4096) % 64 + 1
    local c3 = math.floor(n / 64) % 64 + 1
    local chunk = b64chars:sub(c1, c1) .. b64chars:sub(c2, c2)
    chunk = chunk .. (b and b64chars:sub(c3, c3) or "=")
    chunk = chunk .. (c and b64chars:sub(n % 64 + 1, n % 64 + 1) or "=")
    out[#out + 1] = chunk
  end
  return table.concat(out)
end

local function b64decode(text)
  local out, acc, bits = {}, 0, 0
  for i = 1, #text do
    local ch = text:sub(i, i)
    if ch == "=" then break end
    local value = b64rev[ch:byte()]
    if not value then return nil end
    acc = acc * 64 + value
    bits = bits + 6
    while bits >= 8 do
      bits = bits - 8
      out[#out + 1] = string.char(math.floor(acc / 2 ^ bits) % 256)
    end
    acc = acc % 2 ^ bits
  end
  return table.concat(out)
end

local function u32(value)
  return string.char(
    math.floor(value / 16777216) % 256,
    math.floor(value / 65536) % 256,
    math.floor(value / 256) % 256,
    value % 256)
end

local function sstr(text) return u32(#text) .. text end

local function wire_strings(data)
  local pos, out = 1, {}
  while pos + 3 <= #data do
    local size = 0
    for i = 0, 3 do size = size * 256 + data:byte(pos + i) end
    pos = pos + 4
    if size < 0 or pos + size - 1 > #data then return nil end
    out[#out + 1] = data:sub(pos, pos + size - 1)
    pos = pos + size
  end
  return out
end

local function random_bytes(count)
  local source = io.open("/dev/urandom", "rb")
  if not source then return nil end
  local raw = source:read(count)
  source:close()
  if not raw or #raw ~= count then return nil end
  return raw
end

local function random_uint32()
  local raw = random_bytes(4)
  if not raw then return 0 end
  return ((raw:byte(1) * 256 + raw:byte(2)) * 256 + raw:byte(3)) * 256 + raw:byte(4)
end

local function read_binary(path)
  local handle = io.open(path, "rb")
  if not handle then return nil end
  local data = handle:read("*a")
  handle:close()
  return data
end

local function capture(command)
  local handle = io.popen(command .. " 2>/dev/null", "r")
  if not handle then return "" end
  local out = handle:read("*a") or ""
  handle:close()
  return out
end

local function has_command(name)
  return capture("command -v " .. name) ~= ""
end

local function build_openssh_private(seed, pub, comment)
  local check = random_uint32()
  local body = u32(check) .. u32(check)
    .. sstr("ssh-ed25519") .. sstr(pub) .. sstr(seed .. pub) .. sstr(comment or "")
  local padlen = 8 - (#body % 8)
  if padlen == 0 then padlen = 8 end
  local padding = {}
  for i = 1, padlen do padding[i] = string.char(i) end
  local blob = "openssh-key-v1\0"
    .. sstr("none") .. sstr("none") .. sstr("")
    .. u32(1)
    .. sstr(sstr("ssh-ed25519") .. sstr(pub))
    .. sstr(body .. table.concat(padding))
  local encoded = b64encode(blob)
  local lines = {}
  for i = 1, #encoded, 70 do lines[#lines + 1] = encoded:sub(i, i + 69) end
  return "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    .. table.concat(lines, "\n")
    .. "\n-----END OPENSSH PRIVATE KEY-----\n"
end

local function to_openssh_private(raw, pub, comment)
  if type(raw) ~= "string" then return nil end
  if raw:sub(1, 36) == "-----BEGIN OPENSSH PRIVATE KEY-----" then return raw end
  local parts = wire_strings(raw)
  if not parts or parts[1] ~= "ssh-ed25519" or not parts[2] or #parts[2] ~= 64 then return nil end
  local seed = parts[2]:sub(1, 32)
  if parts[2]:sub(33, 64) ~= pub then return nil end
  return build_openssh_private(seed, pub, comment)
end

local function fingerprint_of(pub_path, priv_path)
  local found = capture("ssh-keygen -l -f " .. pub_path):match("(SHA256:[%w%+/=]+)")
  if found then return found end
  found = capture("ssh-keygen -y -f " .. priv_path):match("(SHA256:[%w%+/=]+)")
  if found then return found end
  found = capture("dropbearkey -y -f " .. priv_path):match("(SHA256:[%w%+/=]+)")
  return found
end

function M.lock()
  for _ = 1, 50 do
    if fs.mkdir(M.lock_dir) then return true end
    local info = fs.stat(M.lock_dir)
    if info and info.mtime and (os.time() - info.mtime) > 30 then
      fs.rmdir(M.lock_dir)
    else
      nixio.nanosleep(0, 100000000)
    end
  end
  return nil, "another operation is in progress"
end

function M.unlock() fs.rmdir(M.lock_dir) end

function M.load_keys()
  local raw = fs.readfile(M.data_file)
  if not raw then return {} end
  local keys = jsonc.parse(raw)
  if type(keys) ~= "table" then return nil, "key metadata is invalid" end
  for _, key in ipairs(keys) do
    if type(key) ~= "table" or type(key.id) ~= "string"
      or type(key.public_key) ~= "string" or type(key.status) ~= "string" then
      return nil, "key metadata entry is invalid"
    end
  end
  return keys
end

function M.save_keys(keys)
  if not fs.stat(M.data_dir) then
    if not fs.mkdir(M.data_dir) then return nil, "cannot create key metadata directory" end
    fs.chmod(M.data_dir, "0700")
  end
  local tmp = M.data_file .. ".tmp"
  local handle = io.open(tmp, "w")
  if not handle then return nil, "cannot write key metadata" end
  handle:write(jsonc.stringify(keys))
  handle:close()
  fs.chmod(tmp, "0600")
  if not fs.rename(tmp, M.data_file) then
    fs.unlink(tmp)
    return nil, "cannot commit key metadata"
  end
  return true
end

function M.sync_authorized_keys(keys, now)
  local rows = {}
  for _, key in ipairs(keys) do
    if key.status == "active" and tonumber(key.expires) and key.expires > now then
      rows[#rows + 1] = key.public_key .. " agentsshkey:" .. key.id
    end
  end
  local tmp = M.auth_file .. ".agentsshkey.tmp"
  local handle = io.open(tmp, "w")
  if not handle then return nil, "cannot write authorized keys" end
  for line in (fs.readfile(M.auth_file) or ""):gmatch("[^\r\n]+") do
    if not line:find(" agentsshkey:", 1, true) then handle:write(line .. "\n") end
  end
  for _, line in ipairs(rows) do handle:write(line .. "\n") end
  handle:close()
  fs.chmod(tmp, "0600")
  if not fs.rename(tmp, M.auth_file) then
    fs.unlink(tmp)
    return nil, "cannot install authorized keys"
  end
  return true
end

function M.expire(now)
  local keys, err = M.load_keys()
  if not keys then return nil, err end
  now = now or os.time()
  local changed = false
  for _, key in ipairs(keys) do
    if key.status == "active" and tonumber(key.expires) and key.expires <= now then
      key.status = "expired"
      changed = true
    end
  end
  if not changed then return 0 end
  local ok
  ok, err = M.sync_authorized_keys(keys, now)
  if ok then ok, err = M.save_keys(keys) end
  if not ok then return nil, err end
  return 1
end

function M.list()
  local expired, err = M.expire()
  if not expired then return nil, err end
  local keys = M.load_keys()
  if not keys then return nil, err end
  local items = {}
  for _, key in ipairs(keys) do
    items[#items + 1] = {
      id = key.id, label = key.label, fingerprint = key.fingerprint,
      created = key.created, expires = key.expires, status = key.status,
      last_used = key.last_used }
  end
  return { keys = items }
end

function M.safe_id()
  local raw = random_bytes(16)
  if not raw then return nil end
  local hex = {}
  for i = 1, #raw do hex[i] = string.format("%02x", raw:byte(i)) end
  return table.concat(hex)
end

function M.valid_id(id)
  return type(id) == "string" and #id == 32 and id:match("^[%da-f]+$") ~= nil
end

function M.create(payload)
  local label = type(payload.label) == "string" and payload.label:match("^%s*(.-)%s*$") or ""
  if #label < 1 or #label > 64 or label:find("[%c]") then
    return nil, "Name must be 1-64 characters and contain no control characters"
  end
  local lifetime = tonumber(payload.lifetime)
  if not lifetime or lifetime < 3600 or lifetime > M.max_lifetime then
    return nil, "Validity must be between 1 hour and 365 days"
  end
  local locked, lock_err = M.lock()
  if not locked then return nil, lock_err end
  local function fail(message)
    M.unlock()
    return nil, message
  end
  local keys, load_err = M.load_keys()
  if not keys then return fail(load_err) end
  local id = M.safe_id()
  if not id then return fail("secure random source unavailable") end
  local dir = "/tmp/agentsshkey-" .. id
  if not fs.mkdir(dir) then return fail("cannot create temporary key directory") end
  fs.chmod(dir, "0700")
  local path = dir .. "/id_ed25519"
  local comment = "agentsshkey:" .. id
  local function cleanup()
    fs.unlink(path)
    fs.unlink(path .. ".pub")
    fs.rmdir(dir)
  end
  local public_text, generated
  if has_command("ssh-keygen") then
    local rc = os.execute("umask 077; ssh-keygen -q -t ed25519 -N '' -C " .. comment .. " -f " .. path .. " >/dev/null 2>&1")
    generated = (rc == 0 or rc == true)
    if generated then
      local raw = fs.readfile(path .. ".pub")
      public_text = raw and raw:match("^[^\r\n]+")
    end
  end
  if not generated and has_command("dropbearkey") then
    local rc = os.execute("umask 077; dropbearkey -t ed25519 -f " .. path .. " >/dev/null 2>&1")
    generated = (rc == 0 or rc == true)
    if generated then
      public_text = capture("dropbearkey -y -f " .. path):match("ssh%-ed25519%s+[A-Za-z0-9+/=]+")
    end
  end
  if not generated or not public_text then
    cleanup()
    return fail("SSH key generation failed")
  end
  local key_type, key_blob = public_text:match("^(%S+)%s+(%S+)")
  local pub_wire = key_blob and b64decode(key_blob)
  local pub_parts = pub_wire and wire_strings(pub_wire)
  local pub = pub_parts and pub_parts[1] == "ssh-ed25519" and pub_parts[2]
  if not key_type or key_type ~= "ssh-ed25519" or not pub or #pub ~= 32 then
    cleanup()
    return fail("Generated SSH key is invalid")
  end
  local private_text = to_openssh_private(read_binary(path), pub, comment)
  if not private_text then
    cleanup()
    return fail("Generated SSH key format is not supported")
  end
  local fingerprint = fingerprint_of(path .. ".pub", path)
  cleanup()
  local now = os.time()
  local key = { id = id, label = label, created = now, expires = now + lifetime,
    status = "active", public_key = "ssh-ed25519 " .. key_blob, fingerprint = fingerprint }
  keys[#keys + 1] = key
  local ok, err = M.sync_authorized_keys(keys, now)
  if not ok then return fail(err) end
  ok, err = M.save_keys(keys)
  if not ok then
    key.status = "revoked"
    M.sync_authorized_keys(keys, now)
    return fail(err)
  end
  M.unlock()
  return { id = id, label = label, fingerprint = fingerprint, expires = key.expires,
    private_key = private_text }
end

function M.revoke(payload)
  local id = payload.id
  if not M.valid_id(id) then return nil, "invalid key id" end
  local locked, lock_err = M.lock()
  if not locked then return nil, lock_err end
  local keys, err = M.load_keys()
  if not keys then M.unlock(); return nil, err end
  local found = false
  for _, key in ipairs(keys) do
    if key.id == id and key.status == "active" then
      key.status = "revoked"
      found = true
    end
  end
  if not found then M.unlock(); return nil, "active key not found" end
  local ok
  ok, err = M.sync_authorized_keys(keys, os.time())
  if ok then ok, err = M.save_keys(keys) end
  M.unlock()
  if not ok then return nil, err end
  return { ok = true }
end

return M