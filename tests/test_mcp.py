"""/mcp: the MCP server (Streamable HTTP, JSON answers) for assistants, by API key, tools per scope."""
import json

import pytest

import satmuxctl as ctl
from test_api_keys import api, auth, request_for  # noqa: F401  (fixtures)

VIEW_TOOLS = {"get_status", "list_devices", "list_servers", "list_vpns", "list_regions", "get_settings"}


def rpc(api, key, method, params=None, mid=1, headers=None):  # noqa: F811
    msg = {"jsonrpc": "2.0", "method": method}
    if mid is not None:
        msg["id"] = mid
    if params is not None:
        msg["params"] = params
    return api.key("POST", "/mcp", key, msg, headers)


def call(api, key, name, args=None):  # noqa: F811
    code, doc = rpc(api, key, "tools/call", {"name": name, "arguments": args or {}})
    assert code == 200
    return doc


def test_initialize_and_ping(api):  # noqa: F811
    key = api.new_key()
    code, doc = rpc(api, key, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                             "clientInfo": {"name": "test", "version": "1"}})
    assert code == 200 and doc["jsonrpc"] == "2.0" and doc["id"] == 1
    r = doc["result"]
    assert r["protocolVersion"] == "2025-06-18" and r["serverInfo"] == {"name": "satmux", "version": ctl.VERSION}
    assert "tools" in r["capabilities"]
    code, doc = rpc(api, key, "notifications/initialized", mid=None)
    assert code == 202 and doc == {}
    assert rpc(api, key, "ping", mid="p")[1] == {"jsonrpc": "2.0", "id": "p", "result": {}}
    assert rpc(api, key, "resources/list")[1]["error"]["code"] == -32601


def test_tools_per_scope(api):  # noqa: F811
    names = lambda key: {t["name"] for t in rpc(api, key, "tools/list")[1]["result"]["tools"]}  # noqa: E731
    assert names(api.new_key()) == VIEW_TOOLS
    dev = names(api.new_key(["devices"]))
    assert dev == VIEW_TOOLS | {"add_device", "device_link", "rename_device", "set_device_exit", "remove_device"}
    srv = names(api.new_key(["servers"]))
    assert srv == VIEW_TOOLS | {"add_server", "approve_server", "decline_server", "rename_server", "remove_server"}
    vpn = names(api.new_key(["vpns"]))
    assert {"add_vpn", "remove_vpn", "set_device_vpn", "set_vpn_server", "set_vpn_on"} <= vpn and "add_device" not in vpn
    assert names(api.new_key(["settings"])) == VIEW_TOOLS | {"change_settings"}
    every = names(api.new_key(list(ctl.API_SCOPES)))
    assert every == {t[0] for t in ctl.MCP_TOOLS}


def test_tool_schemas(api):  # noqa: F811
    tools = rpc(api, api.new_key(list(ctl.API_SCOPES)), "tools/list")[1]["result"]["tools"]
    for t in tools:
        assert set(t) == {"name", "description", "inputSchema"} and t["description"]
        assert t["inputSchema"]["type"] == "object"
    by = {t["name"]: t for t in tools}
    assert by["add_device"]["inputSchema"]["required"] == ["label"]
    assert by["device_link"]["inputSchema"]["required"] == ["device"]
    assert by["approve_server"]["inputSchema"]["required"] == ["request"]
    assert by["set_device_vpn"]["inputSchema"]["required"] == ["vpn", "device", "on"]


def test_add_device_returns_link(api):  # noqa: F811
    key = api.new_key(["devices"])
    doc = call(api, key, "add_device", {"label": "Anna’s iPhone", "kind": "iphone"})
    r = doc["result"]
    assert r["isError"] is False
    out = r["structuredContent"]
    assert out["link"] == api.auth.profile(out["name"]) and json.loads(r["content"][0]["text"]) == out
    assert call(api, key, "device_link", {"device": out["name"]})["result"]["structuredContent"]["link"] == out["link"]
    listed = call(api, key, "list_devices")["result"]["structuredContent"]["devices"]
    assert [d["label"] for d in listed] == ["Anna’s iPhone"]
    assert call(api, key, "remove_device", {"device": out["name"]})["result"]["isError"] is False
    assert api.auth.devices() == {}


def test_add_and_approve_server(api):  # noqa: F811
    key = api.new_key(["servers"])
    out = call(api, key, "add_server", {"label": "Cabin"})["result"]["structuredContent"]
    assert out["command"].startswith("curl -fsSL ") and f"--pair {out['code']}@home.example" in out["command"]
    rid = request_for(api.auth, out["code"], out["name"])
    pending = call(api, key, "list_servers")["result"]["structuredContent"]["pairing"]
    assert pending[0]["id"] == rid
    assert call(api, key, "approve_server", {"request": rid})["result"]["structuredContent"]["name"] == "cabin.home.example"
    r = call(api, key, "remove_server", {"server": "home.example"})["result"]
    assert r["isError"] is True and "can't be removed" in r["structuredContent"]["error"]


def test_set_device_vpn(api):  # noqa: F811
    from test_vpns import WG_CONF
    api.auth.add_device("phone")
    api.auth.add_device("laptop")
    key = api.new_key(["vpns"])
    vid = call(api, key, "add_vpn", {"label": "Office", "conf": WG_CONF, "server": "home.example",
                                     "devices": ["laptop"]})["result"]["structuredContent"]["id"]
    out = lambda doc: doc["result"]["structuredContent"]  # noqa: E731
    assert out(call(api, key, "set_device_vpn", {"vpn": vid, "device": "phone", "on": True}))["devices"] == ["laptop", "phone"]
    assert out(call(api, key, "set_device_vpn", {"vpn": vid, "device": "laptop", "on": False}))["devices"] == ["phone"]
    r = call(api, key, "set_device_vpn", {"vpn": vid, "device": "ghost", "on": True})["result"]
    assert r["isError"] is True
    assert call(api, key, "set_device_vpn", {"vpn": "nope", "device": "phone", "on": True})["result"]["isError"] is True


@pytest.mark.parametrize("tool,args", [
    ("add_device", {"label": "Phone"}), ("device_link", {"device": "phone"}), ("add_server", {"label": "Cabin"}),
    ("change_settings", {"SATMUX_MAX_RELAYS": "3"}), ("set_device_vpn", {"vpn": "x", "device": "phone", "on": True}),
    ("no_such_tool", {}),
])
def test_forbidden_tool_is_an_error(api, tool, args):  # noqa: F811
    api.auth.add_device("phone")
    doc = call(api, api.new_key(), tool, args)
    assert "result" not in doc and doc["error"]["code"] == -32602 and tool in doc["error"]["message"]
    assert list(api.auth.devices()) == ["phone"] and api.auth.open_pairings() == {}


def test_bad_auth(api):  # noqa: F811
    api.new_key()
    for key in ("smx_" + "a" * 52, "nope"):
        code, doc = rpc(api, key, "initialize", {})
        assert code == 401 and doc == {"error": "Key not valid."}
    code, doc = api.raw("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert code == 401


def test_bad_messages(api):  # noqa: F811
    key = api.new_key()
    code, doc = api.raw("POST", "/mcp", None, {"Authorization": f"Bearer {key}", "Content-Length": "0"})
    assert code == 200 and doc["error"]["code"] == -32600
    assert api.key("POST", "/mcp", key, [{"jsonrpc": "2.0", "id": 1, "method": "ping"}])[1]["error"]["code"] == -32600
    assert api.key("GET", "/mcp", key)[0] == 405
    assert rpc(api, key, "tools/call", {"name": 3})[1]["error"]["code"] == -32602
