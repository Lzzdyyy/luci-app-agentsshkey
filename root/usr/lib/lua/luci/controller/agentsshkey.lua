module("luci.controller.agentsshkey", package.seeall)

local http = require "luci.http"
local jsonc = require "luci.jsonc"
local fs = require "nixio.fs"

local data_dir = "/etc/agentsshkey"
local data_file = data_dir .. "/keys.json"
local auth_file = "/etc/dropbear/authorized_keys"
local max_lifetime = 365 * 24 * 60 * 60

function index()
  entry({ "admin", "services", "agentsshkey" }, view("agentsshkey/keys"), _("Agent SSH Keys"), 80)
  entry({ "admin", "services", "agentsshkey", "api" }, call("action_api")).leaf = true
end

local function respond(status, value)
  http.status(status)
  http.prepare_content("application/json")
  http.write(jsonc.stringify(value))
end

local function load_keys()
  local raw = fs.readfile(data_file)
  if not raw then return {} end
  local keys = jsonc.parse(raw)
  if type(keys) ~= "table" then return nil, "key metadata is invalid" end
  for _, key in ipairs(keys) do
    if type(key) ~= "table" or type(key.id) ~= "string" or
       type(key.public_key) ~= "string" or type(key.status) ~= "string" then
      return nil, "key metadata entry is invalid"
    end
  end
  return keys
end

local function save_keys(keys)
  if not fs.stat(data_dir) then
    if not fs.mkdir(data_dir) then return nil, "cannot create key metadata directory" end
    fs.chmod(data_dir, 448)
  end
  local tmp = data_file .. ".tmp"
  local f = io.open(tmp, "w")
  if not f then return nil, "cannot write key metadata" end
  f:write(jsonc.stringify(keys))
  f:close()
  fs.chmod(tmp, 384)
  if not fs.rename(tmp, data_file) then
    fs.unlink(tmp)
    return nil, "cannot commit key metadata"
  end
  return true
end

local function sync_authorized_keys(keys, now)
  local rows = {}
  for _, key in ipairs(keys) do
    if key.status == "active" and tonumber(key.expires) and key.expires > now then
      rows[#rows + 1] = key.public_key .. " agentsshkey:" .. key.id
    end
  end
  local tmp = auth_file .. ".agentsshkey.tmp"
  local f = io.open(tmp, "w")
  if not f then return nil, "cannot write authorized keys" end
  local current = fs.readfile(auth_file) or ""
  for line in current:gmatch("[^\r\n]+") do
    if not line:find(" agentsshkey:", 1, true) then f:write(line .. "\n") end
  end
  for _, line in ipairs(rows) do f:write(line .. "\n") end
  f:close()
  fs.chmod(tmp, 384)
  if not fs.rename(tmp, auth_file) then
    fs.unlink(tmp)
    return nil, "cannot install authorized keys"
  end
  return true
end

local function safe_id()
  local source = io.open("/dev/urandom", "rb")
  if not source then return nil end
  local random = source:read(16)
  source:close()
  if not random or #random ~= 16 then return nil end
  local hex = {}
  for i = 1, #random do
    hex[i] = string.format("%02x", string.byte(random, i))
  end
  return table.concat(hex)
end

local function create_key(payload)
  local label = type(payload.label) == "string" and payload.label:match("^%s*(.-)%s*$") or ""
  if #label < 1 or #label > 64 or label:find("[%c]") then
    return nil, "Name must be 1-64 characters and contain no control characters"
  end
  local lifetime = tonumber(payload.lifetime)
  if not lifetime or lifetime < 3600 or lifetime > max_lifetime then
    return nil, "Validity must be between 1 hour and 365 days"
  end
  local keys, load_err = load_keys()
  if not keys then return nil, load_err end
  local id = safe_id()
  if not id then return nil, "secure random source unavailable" end
  local dir = "/tmp/agentsshkey-" .. id
  if not fs.mkdir(dir) then return nil, "cannot create temporary key directory" end
  fs.chmod(dir, 448)
  local path = dir .. "/id_ed25519"
  local rc = os.execute("umask 077; ssh-keygen -q -t ed25519 -N '' -C 'agentsshkey:" .. id .. "' -f " .. path .. " >/dev/null 2>&1")
  local generated = rc == 0 or rc == true
  local private = generated and fs.readfile(path) or nil
  local public = generated and fs.readfile(path .. ".pub") or nil
  local fpout = public and io.popen("ssh-keygen -lf " .. path .. ".pub 2>/dev/null", "r")
  local fptext = fpout and fpout:read("*a") or ""
  if fpout then fpout:close() end
  fs.unlink(path)
  fs.unlink(path .. ".pub")
  fs.rmdir(dir)
  if not private or not public then return nil, "SSH key generation failed" end
  local key_type, key_blob = public:match("^(%S+)%s+(%S+)")
  local fingerprint = fptext:match("^%d+%s+(%S+)")
  if not key_type or not key_blob or not fingerprint then return nil, "Generated SSH key is invalid" end
  local now = os.time()
  local key = {
    id = id, label = label, created = now, expires = now + lifetime,
    status = "active", public_key = key_type .. " " .. key_blob,
    fingerprint = fingerprint
  }
  keys[#keys + 1] = key
  local ok, err = sync_authorized_keys(keys, now)
  if not ok then return nil, err end
  ok, err = save_keys(keys)
  if not ok then
    key.status = "revoked"
    sync_authorized_keys(keys, now)
    return nil, err
  end
  return { id = id, label = label, fingerprint = fingerprint, expires = key.expires, private_key = private }
end

local function valid_id(id)
  return type(id) == "string" and #id == 32 and id:match("^[%da-f]+$") ~= nil
end

function action_api()
  local method = http.getenv("REQUEST_METHOD") or "GET"
  local keys, load_err = load_keys()
  if not keys then respond(500, { error = load_err }); return end
  local now = os.time()
  local changed = false
  for _, key in ipairs(keys) do
    if key.status == "active" and tonumber(key.expires) and key.expires <= now then
      key.status = "expired"
      changed = true
    end
  end
  if changed then
    local ok, err = sync_authorized_keys(keys, now)
    if ok then ok, err = save_keys(keys) end
    if not ok then respond(500, { error = err }); return end
  end
  if method == "GET" then
    local items = {}
    for _, key in ipairs(keys) do
      items[#items + 1] = {
        id = key.id, label = key.label, fingerprint = key.fingerprint,
        created = key.created, expires = key.expires, status = key.status,
        last_used = key.last_used
      }
    end
    respond(200, { keys = items })
    return
  end
  if method ~= "POST" then respond(405, { error = "method not allowed" }); return end
  local payload = jsonc.parse(http.content() or "{}")
  if type(payload) ~= "table" then respond(400, { error = "invalid request" }); return end
  if payload.action == "create" then
    local result, err = create_key(payload)
    if not result then respond(400, { error = err }); return end
    respond(201, result)
    return
  end
  if payload.action == "revoke" and valid_id(payload.id) then
    local found = false
    for _, key in ipairs(keys) do
      if key.id == payload.id and key.status == "active" then
        key.status = "revoked"
        found = true
      end
    end
    if not found then respond(404, { error = "active key not found" }); return end
    local ok, err = sync_authorized_keys(keys, now)
    if ok then ok, err = save_keys(keys) end
    if not ok then respond(500, { error = err }); return end
    respond(200, { ok = true })
    return
  end
  respond(400, { error = "unknown action" })
end
