#!/usr/bin/env python3
"""test_bw_local.py — offline test of the BitwardenMCP scaffold against a
real (test) SafeApproval daemon socket and a FAKE bw binary. Proves the
security invariants: no tool output ever contains a secret value; handles
land in the vault with require_approval+one_time; ambiguous items are
refused; caller binding is enforced at release time. Plus the hardening
round (audit K-2/M-1/M-2/N-1/N-5/N-7): the master password reaches bw via
a pipe and never via the child environment; the child environment is a
whitelist; the session key has an absolute cap and every dead key gets a
real `bw lock`; malformed item ids and http server URLs are refused.

Run:  python3 test_bw_local.py
"""
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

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
# real bw item ids are GUIDs — the server validates the shape
ID_A = "11111111-1111-4111-8111-111111111111"
ID_B = "22222222-2222-4222-8222-222222222222"
ID_C = "33333333-3333-4333-8333-333333333333"
FAKE_BW = r"""#!/usr/bin/env python3
import json, os, sys
ITEMS = [
    {"id": "11111111-1111-4111-8111-111111111111", "name": "GitHub",
     "type": 1,
     "login": {"uris": [{"uri": "https://github.com/login"}],
               "username": "octocat", "password": "x", "totp": "y"},
     "notes": "topsecret note body", "fields": [{"name": "cf", "value": "cv"}]},
    {"id": "22222222-2222-4222-8222-222222222222", "name": "GitHub Work",
     "type": 1,
     "login": {"uris": [{"uri": "https://github.com/"}],
               "username": "l.work", "password": "x"}},
    {"id": "33333333-3333-4333-8333-333333333333", "name": "GitHub lookalike",
     "type": 1,
     "login": {"uris": [{"uri": "https://glthub.co"}],
               "username": "attacker"}},
]
a = [x for x in sys.argv[1:] if x != "--response"]
AD = os.environ.get("BITWARDENCLI_APPDATA_DIR") or "."
os.makedirs(AD, exist_ok=True)
# audit trail for the tests: every call + the FULL environment it ran with
with open(os.path.join(AD, "calls.log"), "a") as fh:
    fh.write(json.dumps({"cmd": " ".join(a[:2]),
                         "env": dict(os.environ)}) + "\n")
def master_from(argv):
    if "--passwordfile" in argv:
        with open(argv[argv.index("--passwordfile") + 1]) as fh:
            return fh.read()
    return os.environ.get("BW_MASTER_PASSWORD")
def ok(d): print(json.dumps({"success": True, "data": d})); sys.exit(0)
def err(m): print(json.dumps({"success": False, "message": m})); sys.exit(1)
server_url = "https://vault.example"
su = os.path.join(AD, "serverurl")
if os.path.exists(su):
    server_url = open(su).read().strip()
if a[:1] == ["status"]:
    ok({"serverUrl": server_url, "userEmail": "l@x",
        "status": "unlocked" if os.environ.get("BW_SESSION") else "locked"})
if a[:1] == ["unlock"]:
    if master_from(a) == "correct-master":
        # new bw CLI (2026.x): MessageResponse with the key in "raw"
        ok({"object": "message", "raw": "FAKESESSIONKEY"})
    err("invalid master password")
if a[:1] == ["login"]:
    if a[1] == "l@x" and master_from(a) == "correct-master":
        ok({"object": "message", "raw": "FAKESESSIONKEY"})
    err("invalid login credentials")
if a[:2] == ["list", "items"]:
    items = ITEMS
    sq = [x for x in a if x.startswith("--search=")]
    if sq:
        q = sq[0][len("--search="):].lower()
        items = [i for i in ITEMS if q in i["name"].lower()]
    ok({"object": "list", "data": items})   # new CLI wraps list results
if a[:2] == ["get", "password"]:
    ok({"object": "string", "data": "s3cret-value-" + a[2]})
if a[:2] == ["get", "totp"]:
    ok({"object": "string", "data": "123456"})
if a[:1] == ["lock"]:
    if os.path.exists(os.path.join(AD, "FAIL_LOCK")):
        err("could not write key file")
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


def calls(ad, cmd=None):
    p = os.path.join(ad, "calls.log")
    if not os.path.exists(p):
        return []
    out = []
    for line in open(p):
        rec = json.loads(line)
        if cmd is None or rec["cmd"].startswith(cmd):
            out.append(rec)
    return out


def main():
    with tempfile.TemporaryDirectory() as tmp:
        srv, sock = start_daemon(tmp)
        fake = os.path.join(tmp, "bw")
        with open(fake, "w") as fh:
            fh.write(FAKE_BW)
        os.chmod(fake, 0o755)
        StubSA.real_client = SafeApproval(socket_path=sock)
        ad = os.path.join(tmp, "bwdata")

        bw.BW_BIN = fake
        bw.BW_DATA_DIR = ad
        bw.SafeApproval = StubSA
        real = StubSA.real_client

        # hostile host-environment noise that must NEVER ride into bw (M-2)
        os.environ["NODE_OPTIONS"] = "--require /evil.js"
        os.environ["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
        os.environ["BW_SESSION"] = "shell-leak-should-not-pass"

        # -- status / search never leak values -----------------------------
        st = bw.tool_bw_status()
        check("status reports vault", st.get("installed")
              and st.get("server") == "https://vault.example", str(st)[:70])
        check("status: no extension abuse (peek) + caps reported",
              st.get("session_idle_ttl_s") == bw.SESSION_TTL_S
              and st.get("session_max_age_s") == bw.SESSION_MAX_S)
        env_st = calls(ad, "status")[-1]["env"]
        check("child env is a whitelist (M-2)",
              "NODE_OPTIONS" not in env_st
              and "NODE_TLS_REJECT_UNAUTHORIZED" not in env_st
              and "BW_SESSION" not in env_st,
              str(sorted(env_st))[:80])

        s = bw.tool_bw_search("git")
        dump = json.dumps(s)
        check("search finds items", s.get("ok") and len(s["items"]) == 3)
        check("search leaks no secret",
              "s3cret" not in dump and "123456" not in dump
              and "FAKESESSIONKEY" not in dump)
        check("search metadata present",
              s["items"][0]["uris"] == ["https://github.com/login"])
        check("search marks metadata untrusted (M-5)",
              s.get("untrusted_metadata") is True)
        check("shell BW_SESSION never reaches a child (M-2)",
              "shell-leak-should-not-pass"
              not in json.dumps([c["env"] for c in calls(ad)]))
        check("plaintext item fields stripped after parse (N-3)",
              "topsecret note body" not in dump and "cv" not in dump
              and s["items"][0]["has_password"] is True
              and s["items"][0]["has_totp"] is True)

        # -- unlock goes through an approval round with a secret var --------
        check("unlock asked human for master via secret_vars",
              StubSA.approvals and "BW_MASTER_PASSWORD" in
              str(StubSA.approvals[0]["secret_vars"]))
        unlock_recs = calls(ad, "unlock")
        check("master password via pipe, never in child env (K-2)",
              unlock_recs
              and "BW_MASTER_PASSWORD" not in unlock_recs[0]["env"]
              and "correct-master" not in json.dumps(unlock_recs[0]["env"]))

        # -- peek does not extend, get does (M-1) ---------------------------
        t0 = bw._SESSION.touch
        bw._SESSION.get(extend=False)
        check("peek does not extend the session", bw._SESSION.touch == t0)
        bw._SESSION.get()
        check("get extends the session", bw._SESSION.touch >= t0)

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
        r3 = bw.tool_bw_totp_handle(ID_A)
        check("totp handle ok", r3.get("ok") and r3.get("label", "")
              .endswith("(totp)"))
        r4 = bw.tool_bw_secret_handle(ID_A, field="notes")
        check("arbitrary field refused", not r4.get("ok"))

        # -- ambiguity refused (look-alike protection) ------------------------
        r5 = bw.tool_bw_secret_handle("git")
        check("ambiguous ref refused", not r5.get("ok")
              and "ambiguous" in str(r5.get("detail")),
              str(r5.get("detail"))[:60])

        # -- malformed item id from a hostile server refused (N-1) -----------
        _orig_resolve = bw._resolve_item
        bw._resolve_item = lambda session, ref: {"id": "-rf", "name": "x"}
        try:
            r6 = bw.tool_bw_secret_handle("whatever")
            check("malformed item id refused before argv (N-1)",
                  not r6.get("ok") and "malformed" in str(r6.get("detail")),
                  str(r6.get("detail"))[:60])
        finally:
            bw._resolve_item = _orig_resolve

        # -- http server URL refuses unlock (N-7) ----------------------------
        with open(os.path.join(ad, "serverurl"), "w") as fh:
            fh.write("http://insecure.example")
        n_before = len(StubSA.approvals)
        bw.tool_bw_lock()
        r7 = bw.tool_bw_search("git")
        check("http server URL refused, no master prompt (N-7)",
              not r7.get("ok") and "https" in str(r7.get("detail"))
              and len(StubSA.approvals) == n_before,
              str(r7.get("detail"))[:60])
        os.remove(os.path.join(ad, "serverurl"))

        # -- lock clears session; next op re-approves -------------------------
        n_before = len(StubSA.approvals)
        lock_before = len(calls(ad, "lock"))
        res_lock = bw.tool_bw_lock()
        check("bw_lock really runs bw lock and reports true state (M-1)",
              res_lock.get("ok") and len(calls(ad, "lock")) == lock_before + 1)
        bw.tool_bw_search("git")
        check("re-unlock after lock requires a new approval round",
              len(StubSA.approvals) == n_before + 1)

        # -- bw_lock reports failure honestly (M-1) ---------------------------
        open(os.path.join(ad, "FAIL_LOCK"), "w").write("x")
        res_fail = bw.tool_bw_lock()
        os.remove(os.path.join(ad, "FAIL_LOCK"))
        check("bw_lock failure is NOT reported as success (M-1)",
              res_fail.get("ok") is False and res_fail.get("locked") is False,
              str(res_fail)[:70])
        bw.tool_bw_search("git")          # re-unlock for the next checks

        # -- absolute session cap kills key AND locks the vault (M-1) ---------
        bw._SESSION.created -= bw.SESSION_MAX_S + 5
        check("absolute max age expires the key",
              bw._SESSION.get() is None)
        for _ in range(50):               # the lock runs in a helper thread
            if calls(ad, "lock"):
                break
            time.sleep(0.05)
        check("expiry triggers a real bw lock (M-1)",
              len(calls(ad, "lock")) >= 2, str(len(calls(ad, "lock"))))

        # -- idle TTL still works and locks ----------------------------------
        bw.tool_bw_search("git")          # fresh unlock
        n_before = len(calls(ad, "lock"))
        bw._SESSION.touch -= bw.SESSION_TTL_S + 5
        check("idle TTL expires the key", bw._SESSION.get() is None)
        for _ in range(50):
            if len(calls(ad, "lock")) > n_before:
                break
            time.sleep(0.05)
        check("idle expiry triggers bw lock", len(calls(ad, "lock")) > n_before)

        # -- shutdown path locks a live key (M-1) ------------------------------
        bw.tool_bw_search("git")
        n_before = len(calls(ad, "lock"))
        bw._shutdown_lock()
        check("shutdown locks a live key", len(calls(ad, "lock")) > n_before
              and bw._SESSION.get() is None)

        # -- TTL knobs are clamped (N-5) ---------------------------------------
        os.environ["BW_SESSION_TTL_S"] = "999999999"
        check("TTL knob clamps high (N-5)", bw._clamp_env("BW_SESSION_TTL_S", 600, 60, 1800) == 1800)
        os.environ["BW_SESSION_TTL_S"] = "-5"
        check("TTL knob clamps low (N-5)", bw._clamp_env("BW_SESSION_TTL_S", 600, 60, 1800) == 60)
        del os.environ["BW_SESSION_TTL_S"]

        check("no secret ever stored in daemon history",
              "s3cret-value-" + ID_A not in
              json.dumps(real.call({"op": "history", "n": 50})))

        for v in ("NODE_OPTIONS", "NODE_TLS_REJECT_UNAUTHORIZED", "BW_SESSION"):
            del os.environ[v]
        srv.shutdown()

    print()
    if FAILED:
        print("FAILED CHECKS:", ", ".join(FAILED))
        return 1
    print("ALL BITWARDENMCP CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
