"""The Rust router API (rust/satmux-routerapi) behind routerapi.py's names, for tests/test_routerapi.py
(SATMUX_ROUTERAPI=<binary>). Each call runs the binary's `fake` command on the test's FakeSys, sent as
JSON, and takes the router back, so one set of tests drives both."""
import json
import subprocess
import types


def load(api, binary):
    m = types.ModuleType("routerapi_rust")
    m.__dict__.update(api.__dict__)

    def state_of(fs):
        return {"u": fs.u, "files": fs.files, "modes": getattr(fs, "modes", {}),
                "cmds": [[k, rc, out] for k, (rc, out) in fs.cmds.items()],
                "seq": [[k, [[rc, out] for rc, out in q]] for k, q in getattr(fs, "seq", {}).items()],
                "now": fs.t, "ran": fs.ran, "ran_inputs": list(getattr(fs, "ran_inputs", [])),
                "spawned": fs.spawned, "lists": [list(x) for x in getattr(fs, "lists", [])],
                "slept": list(getattr(fs, "slept", [])), "locks": list(getattr(fs, "locks", [])),
                "at": [[t, dict(files)] for t, files in getattr(fs, "at", [])]}

    def call(fs, name, *args, **kwargs):
        doc = {"state": state_of(fs) if fs else {}, "call": name, "args": list(args), "kwargs": kwargs}
        p = subprocess.run([binary, "fake"], input=json.dumps(doc), capture_output=True, text=True, check=True)
        out = json.loads(p.stdout)
        if fs:
            st = out["state"]
            fs.u.clear()
            fs.u.update(st["u"])
            fs.files.clear()
            fs.files.update(st["files"])
            fs.modes.clear()
            fs.modes.update(st.get("modes", {}))
            fs.seq.clear()
            fs.seq.update({k: [(rc, o) for rc, o in q] for k, q in st.get("seq", [])})
            fs.ran[:] = st["ran"]
            fs.ran_inputs[:] = st.get("ran_inputs", [])
            fs.spawned[:] = st["spawned"]
            fs.lists = [tuple(x) for x in st["lists"]]
            fs.t = st["now"]
            fs.slept[:] = st["slept"]
            fs.locks[:] = st["locks"]
            fs.at[:] = [(t, dict(files)) for t, files in st["at"]]
        e = out["error"]
        if e and e["kind"] == "api":
            raise api.ApiError(e["msg"], e["status"])
        if e and e["kind"] == "value":
            raise ValueError(e["msg"])
        if e:
            raise RuntimeError(f"{name}: {e}")
        return out["result"]

    class Router:
        def __init__(self, sysobj):
            self.s = sysobj

        def __getattr__(self, name):
            return lambda *a, **kw: call(self.s, name, *a, **kw)

    def handle(env, body, router):
        status, headers, out = call(router.s, "handle", env, body)
        return status, headers, out

    def read_request(f):
        p = subprocess.run([binary, "fake-read-request"], input=f.read(), capture_output=True, check=True)
        out = json.loads(p.stdout)
        if isinstance(out, dict):
            raise ValueError(out["error"])
        return None if out is None else (out[0], out[1])

    def serve_one(conn, fs=None):
        try:
            subprocess.run([binary, "fake-serve-one", json.dumps(state_of(fs) if fs else {})], stdin=conn, stdout=conn, check=True)
        finally:
            conn.close()

    m.Router = Router
    m.handle = handle
    m.parse_uci_show = lambda text: call(None, "parse_uci_show", text)
    m.read_request = read_request
    m.serve_one = serve_one
    m.RUST = True
    return m
