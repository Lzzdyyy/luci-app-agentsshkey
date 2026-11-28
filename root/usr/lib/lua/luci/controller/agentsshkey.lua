-- Agent SSH Keys: LuCI page and JSON API for the Lua LuCI flavour.
module("luci.controller.agentsshkey", package.seeall)

package.path = "/usr/lib/lua/?.lua;/usr/lib/lua/?/init.lua;" .. package.path
package.cpath = "/usr/lib/lua/?.so;" .. package.cpath

local http = require "luci.http"
local dispatcher = require "luci.dispatcher"

function index()
	local page = entry({"admin", "services", "agentsshkey"}, template("agentsshkey/keys"), _("Agent SSH Keys"), 80)
	page.dependent = false
	page.acl_depends = { "luci-app-agentsshkey" }

	entry({"admin", "services", "agentsshkey", "api"}, call("api")).leaf = true
end

local function json(t)
	http.prepare_content("application/json")
	http.write_json(t)
end

function api()
	local core = require "agentsshkey.core"
	local action = http.formvalue("action") or "list"

	if action ~= "list" then
		if http.getenv("REQUEST_METHOD") ~= "POST" then
			http.status(405, "Method Not Allowed")
			return json({ error = "POST required" })
		end
		if http.formvalue("token") ~= dispatcher.context.authtoken then
			http.status(403, "Forbidden")
			return json({ error = "invalid security token" })
		end
	end

	local result, err
	if action == "list" then
		result, err = core.list()
	elseif action == "create" then
		result, err = core.create({
			label = http.formvalue("label") or "",
			lifetime = http.formvalue("lifetime") })
	elseif action == "revoke" then
		result, err = core.revoke({ id = http.formvalue("id") or "" })
	else
		http.status(400, "Bad Request")
		return json({ error = "unknown action" })
	end

	if not result then
		return json({ error = err or "request failed" })
	end

	json(result)
end