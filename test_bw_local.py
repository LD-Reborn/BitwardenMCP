#!/usr/bin/env python3
"""test_bw_local.py — offline test of the BitwardenMCP scaffold against a
real (test) SafeApproval daemon socket and a FAKE bw binary. Proves the
security invariants: no tool output ever contains a secret value; handles
land in the vault with require_approval+one_time; ambiguous items are
refused; caller binding is enforced at release time.

Run:  python3 test_bw_local.py
"""
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SA_REPO = os.path.expanduser(
    "~/Nextcloud/Projekte/Python/SafeApproval")
sys.path.insert(0, HERE)
sys.path.insert(0, SA_REPO)

# Import the DEV safeapproval_client (has allowed_caller) before server.py
# pulls in the installed copy at /usr/local/lib/safeapproval, so this test
# exercises the code under development.
import safeapproval_client                         # noqa: E402,F401
assert SA_REPO in safeapproval_client.__file__, safeapproval_client.__file__
from safeapproval_client import SafeApproval      # noqa: E402

import mcp_server                                   # noqa: E402
import server as bw                                 # noqa: E402

FAILED = []
FAKE_BW = r"""#!/usr/bin/env python3
import json, os, sys
ITEMS = [
    {"id": "aaa", "name": "GitHub", "type": 1,
     "login": {"uris": [{"uri": "https://github.com/login"}],
               "username": "octocat", "password": "x", "totp": "y"}},
    {"id": "bbb", "name": "GitHub Work", "type": 1,
     "login": {"uris": [{"uri": "https://github.com/"}],
               "username": "l.work", "password": "x"}},
    {"id": "ccc", "name": "GitHub lookalike", "type": 1,
     "login": {"uris": [{"uri": "https://glthub.co"}],
               "username": "attacker"}},
]
a = [x for x in sys.argv[1:] if x != "--response"]
def ok(d): print(json.dumps({"success": True, "data": d})); sys.exit(0)
def err(m): print(json.dumps({"success": False, "message": m})); sys.exit(1)
if a[:1] == ["status"]:
    ok({"serverUrl": "https://vault.example", "userEmail": "l@x",
        "status": "unlocked" if os.environ.get("BW_SESSION") else "locked"})
if a[:1] == ["config"]:
    ok("https://vault.example")
if a[:1] == ["unlock"]:
    if os.environ.get("BW_MASTER_PASSWORD") == "correct-master":
        # new bw CLI (2026.x): MessageResponse with the key in "raw"
        ok({"object": "message", "raw": "FAKESESSIONKEY"})
    err("invalid master password")
if a[:2] == ["list", "items"]:
    items = ITEMS
    if "--search" in a:
        q = a[a.index("--search") + 1].lower()
        items = [i for i in ITEMS if q in i["name"].lower()]
    ok({"object": "list", "data": items})   # new CLI wraps list results
if a[:2] == ["get", "password"]:
    ok({"object": "string", "data": "s3cret-value-" + a[2]})
if a[:2] == ["get", "totp"]:
    ok({"object": "string", "data": "123456"})
if a[:1] == ["lock"]:
    ok("locked")
err("unhandled: " + " ".join(a))
"""


def check(name, cond, extra=""):
    print(f"  {'ok' if cond else 'FAIL'}  {name} {extra}")
    if not cond:
        FAILED.append(name)


def start_daemon(tmp):
    cfg = dict(mcp_server.DAEMON_DEFAULTS)
    cfg.update({"socket_path": os.path.join(tmp, "agent.sock"),
                "state_dir": os.path.join(tmp, "state"),
                "webhooker_url": "http://127.0.0.1:1",
                "api_key_file": os.path.join(tmp, "api_key"),
                "approve_url": ""})
    open(os.path.join(tmp, "api_key"), "w").write("k")
    app = mcp_server.Daemon(cfg)
    srv = mcp_server.UnixServer(cfg["socket_path"], mcp_server.Handler)
    srv.app = app
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, cfg["socket_path"]


class StubSA:
    """Stands in for the approval *prompt* only; vault writes still go to
    the real test daemon."""
    approvals = []

    def request_approval(self, title, reason="", secret_vars=None):
        StubSA.approvals.append({"title": title, "secret_vars": secret_vars})
        return {"ok": True, "status": "approved", "duration_s": 0.1,
                "secrets": {"BW_MASTER_PASSWORD": "correct-master"}}

    def secret_store(self, value, label="", ttl_s=None, one_time=True,
                     require_approval=False, allowed_caller=None):
        return self._real.secret_store(
            value, label=label, ttl_s=ttl_s, one_time=one_time,
            require_approval=require_approval, allowed_caller=allowed_caller)

    def __init__(self):
        self._real = StubSA.real_client


def main():
    with tempfile.TemporaryDirectory() as tmp:
        srv, sock = start_daemon(tmp)
        fake = os.path.join(tmp, "bw")
        with open(fake, "w") as fh:
            fh.write(FAKE_BW)
        os.chmod(fake, 0o755)
        StubSA.real_client = SafeApproval(socket_path=sock)

        bw.BW_BIN = fake
        bw.BW_DATA_DIR = os.path.join(tmp, "bwdata")
        bw.SafeApproval = StubSA
        real = StubSA.real_client

        # -- status / search never leak values -----------------------------
        st = bw.tool_bw_status()
        check("status reports vault", st.get("installed")
              and st.get("server") == "https://vault.example", str(st)[:70])
        s = bw.tool_bw_search("git")
        dump = json.dumps(s)
        check("search finds items", s.get("ok") and len(s["items"]) == 3)
        check("search leaks no secret",
              "s3cret" not in dump and "123456" not in dump
              and "FAKESESSIONKEY" not in dump)
        check("search metadata present",
              s["items"][0]["uris"] == ["https://github.com/login"])

        # -- unlock goes through an approval round with a secret var --------
        check("unlock asked human for master via secret_vars",
              StubSA.approvals and "BW_MASTER_PASSWORD" in
              str(StubSA.approvals[0]["secret_vars"]))

        # -- handle: exact-name item ---------------------------------------
        r = bw.tool_bw_secret_handle("GitHub", reason="login test")
        dump = json.dumps(r)
        check("handle returned", r.get("ok")
              and r.get("handle", "").startswith("sec-"))
        check("handle result leaks no secret", "s3cret" not in dump)
        check("label carries full identity",
              r.get("label") == "https://github.com/login · octocat (password)",
              r.get("label", ""))
        lst = {e["handle"]: e for e in real.secret_list()["secrets"]}
        e = lst.get(r.get("handle"), {})
        check("vault entry: require_approval + one_time + ttl",
              e.get("require_approval") and e.get("one_time")
              and 0 < e.get("expires_in_s", 0) <= 120)

        # -- release is gated: fetch refused (approval) AND value withheld --
        f = real.secret_fetch(r["handle"], reason="agent tries to read it")
        check("release gated: fetch refused without approval",
              not f.get("ok") and "value" not in f, str(f.get("status")))

        # -- caller binding enforced at release ------------------------------
        r2 = bw.tool_bw_secret_handle("GitHub Work", field="password",
                                      allowed_caller=r"^vaultfetcher\(")
        check("handle with caller binding", r2.get("ok"))
        f2 = real.secret_fetch(r2["handle"], reason="wrong process")
        check("caller_denied beats even the approval gate",
              f2.get("status") == "caller_denied" and "value" not in f2)

        # -- totp shortcut + field whitelist ---------------------------------
        r3 = bw.tool_bw_totp_handle("aaa")
        check("totp handle ok", r3.get("ok") and r3.get("label", "")
              .endswith("(totp)"))
        r4 = bw.tool_bw_secret_handle("aaa", field="notes")
        check("arbitrary field refused", not r4.get("ok"))

        # -- ambiguity refused (look-alike protection) ------------------------
        r5 = bw.tool_bw_secret_handle("git")
        check("ambiguous ref refused", not r5.get("ok")
              and "ambiguous" in str(r5.get("detail")),
              str(r5.get("detail"))[:60])

        # -- lock clears session; next op re-approves -------------------------
        n_before = len(StubSA.approvals)
        bw.tool_bw_lock()
        bw.tool_bw_search("git")
        check("re-unlock after lock requires a new approval round",
              len(StubSA.approvals) == n_before + 1)

        check("no secret ever stored in daemon history",
              "s3cret-value-aaa" not in
              json.dumps(real.call({"op": "history", "n": 50})))

        srv.shutdown()

    print()
    if FAILED:
        print("FAILED CHECKS:", ", ".join(FAILED))
        return 1
    print("ALL BITWARDENMCP CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
