#!/usr/bin/env python3
"""BitwardenMCP — look up Bitwarden/Vaultwarden items for agents WITHOUT
ever handing a secret to the agent.

Design (see README.md for the full security rationale)
------------------------------------------------------
The agent may search and see metadata, but NO tool ever returns a password,
TOTP or secure note. Instead the value is dropped into SafeApproval's
RAM-only vault and only an opaque handle ('sec-…') comes back — which the
agent forwards to a consumer (e.g. desktopMCP's keyboard_type). Releasing
the value to that consumer runs a human approval round (require_approval),
so a compromised agent cannot read or leak the secret: only you hold the
password.

Trust boundary
--------------
The agent also has a shell as YOUR user, so anything it could read from
disk or from this process's environment it could just `bw get` itself. The
hard boundary is therefore NOT this server — it is the human approval in
SafeApproval (you type the password). This server's job is to (a) never put
secrets in the chat/context so they cannot be leaked by the model, and
(b) make the release decision a human one. Keep the Bitwarden data dir OFF
synced/backed-up paths and set a short session timeout.

Tools (stdio MCP):
  bw_status()                 Lock/unlock + server + counts (metadata only).
  bw_search(query)            Item summaries: id, name, uri, username. Never
                              the password/totp/note fields.
  bw_secret_handle(item,      Resolve item -> fetch field -> store in
      field="password",        SafeApproval vault (require_approval,
      reason="",                one_time, optional allowed_caller) ->
      allowed_caller="")       return {handle, label}. The value never
                              leaves this process.
  bw_totp_handle(item, ...)   Sugar for field="totp" (short TTL, one-time).
  bw_lock()                   Clear the in-RAM session key immediately.

Unlock is on demand: the master password is captured via a SafeApproval
approval round (typed in the browser, E2EE, returned to THIS process over
the daemon socket only), used once as an env var for `bw unlock`, then
wiped. The session key lives in RAM only and expires.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

# --- locate the SafeApproval client library (deployed by its install.sh) ---
_SA_LIB = os.environ.get("SAFEAPPROVAL_LIB", "/usr/local/lib/safeapproval")
if _SA_LIB not in sys.path:
    sys.path.insert(0, _SA_LIB)
try:
    from safeapproval_client import SafeApproval  # noqa: E402
except ImportError as _exc:  # pragma: no cover - exercised only when absent
    SafeApproval = None
    _SA_IMPORT_ERROR = str(_exc)

PROJECT_DIR = Path(__file__).resolve().parent
BW_BIN = os.environ.get("BW_BIN", "bw")
# Default = the bw CLI's own default dir, so `bw` in a terminal and this
# server share one vault file. Keep it OFF synced/backed-up paths.
BW_DATA_DIR = os.environ.get(
    "BW_DATA_DIR", str(Path.home() / ".config" / "Bitwarden CLI"))
# Session key auto-clears after this much idleness (seconds).
SESSION_TTL_S = int(os.environ.get("BW_SESSION_TTL_S", "600"))
# Default TTL of a stored vault handle; TOTP uses the shorter one.
HANDLE_TTL_S = int(os.environ.get("BW_HANDLE_TTL_S", "120"))
TOTP_TTL_S = int(os.environ.get("BW_TOTP_TTL_S", "45"))
# Fields we are willing to hand on as a handle. Anything else is refused:
# arbitrary item JSON must never be exfiltrated.
SECRET_FIELDS = {"password", "totp"}


class BwError(RuntimeError):
    pass


class _Session:
    """In-RAM holder for the bw session key. Never written to disk/env."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.key: str | None = None
        self.touch = 0.0

    def set(self, key: str) -> None:
        with self.lock:
            self.key = key
            self.touch = time.time()

    def get(self) -> str | None:
        with self.lock:
            if self.key is None:
                return None
            if time.time() - self.touch > SESSION_TTL_S:
                self.key = None          # idle-expire
                return None
            self.touch = time.time()
            return self.key

    def clear(self) -> None:
        with self.lock:
            self.key = None


_SESSION = _Session()


def _run_bw(args: list[str], session: str | None = None,
            stdin: str | None = None, timeout: int = 30) -> dict:
    """Run the bw CLI with --response (structured JSON). Returns parsed
    dict; raises BwError on transport/JSON failure. Never logs secrets."""
    if SafeApproval is None:
        raise BwError(f"SafeApproval client not importable ({_SA_IMPORT_ERROR})")
    env = dict(os.environ)
    env["BITWARDENCLI_APPDATA_DIR"] = BW_DATA_DIR
    if session:
        env["BW_SESSION"] = session
    try:
        proc = subprocess.run(
            [BW_BIN, "--response", *args], input=stdin, env=env,
            capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise BwError(
            f"Bitwarden CLI '{BW_BIN}' not found — install it "
            "(snap install bw / npm i -g @bitwarden/cli) or set BW_BIN") from exc
    except subprocess.TimeoutExpired as exc:
        raise BwError(f"bw {' '.join(args[:2])} timed out") from exc
    out = (proc.stdout or "").strip()
    try:
        data = json.loads(out) if out else {}
    except json.JSONDecodeError:
        # bw prints raw values for some subcommands without --response, but
        # every call here uses --response, so garbage == error. Sanitise.
        raise BwError(f"unexpected bw output for {' '.join(args[:2])}")
    if not data.get("success", False):
        msg = str(data.get("message") or "bw error")[:200]
        raise BwError(msg)
    # newer CLI wraps list results: {"data":{"object":"list","data":[…]}}
    inner = data.get("data")
    if isinstance(inner, dict) and inner.get("object") == "list":
        data = dict(data, data=inner.get("data"))
    return data


def _extract_session_key(data: dict) -> str:
    """Pull the session key out of a `bw unlock`/`bw login` response.

    Older CLI versions: data.sessionKey. Newer versions (2026.x) return a
    MessageResponse whose 'raw' field carries the key. --raw mode returns
    it as a bare string."""
    d = data.get("data")
    if isinstance(d, str) and d.strip():
        return d.strip()
    if isinstance(d, dict):
        for k in ("raw", "sessionKey"):
            v = d.get(k)
            if isinstance(v, str) and v:
                return v
    return ""


def _unlock() -> str:
    """Ensure an unlocked session; capture the master password via a
    SafeApproval approval round (typed in the browser, E2EE). Returns the
    session key. The password never touches argv/logs/chat."""
    cur = _SESSION.get()
    if cur:
        return cur
    sa = SafeApproval()
    v = sa.request_approval(
        "Unlock the Bitwarden vault so the agent can look up one item",
        reason=("The master password is typed on the approval page "
                "(end-to-end encrypted), used once for 'bw unlock', then "
                "discarded. It never enters chat or the agent's context."),
        secret_vars=["BW_MASTER_PASSWORD: your Bitwarden master password"])
    if not v.get("ok"):
        raise BwError(f"vault unlock not approved ({v.get('status')})")
    master = str((v.get("secrets") or {}).get("BW_MASTER_PASSWORD") or "")
    if not master:
        raise BwError("no master password returned from the approval")
    try:
        env_key = "BW_MASTER_PASSWORD"
        env = dict(os.environ)
        env["BITWARDENCLI_APPDATA_DIR"] = BW_DATA_DIR
        env[env_key] = master                 # env only — never argv/logs
        proc = subprocess.run(
            [BW_BIN, "--response", "unlock", "--passwordenv", env_key],
            env=env, capture_output=True, text=True, timeout=30)
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            data = {}
        if not data.get("success"):
            raise BwError(str(data.get("message") or "unlock failed")[:200])
        key = _extract_session_key(data)
        if not key:
            raise BwError("bw unlock returned no session key")
        _SESSION.set(key)
        return key
    finally:
        master = None            # drop the reference promptly


def _resolve_item(session: str, ref: str) -> dict:
    """Resolve an id or a (unique) name to an item WITHOUT exposing secret
    fields. Ambiguous names are refused to block look-alike confusion."""
    data = _run_bw(["list", "items"], session=session)
    items = data.get("data") or []
    by_id = next((it for it in items if it.get("id") == ref), None)
    if by_id:
        return by_id
    ref_l = ref.lower()
    matches = [it for it in items
               if ref_l == str(it.get("name") or "").lower()]
    if not matches:
        matches = [it for it in items if ref_l in str(it.get("name") or "").lower()]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise BwError(f"no item matches {ref!r}")
    names = ", ".join(sorted({str(m.get("id")) for m in matches}))[:200]
    raise BwError(f"{ref!r} is ambiguous across {len(matches)} items "
                  f"(ids: {names}) — pass an exact id")


def _public_summary(it: dict) -> dict:
    login = it.get("login") or {}
    uris = [u.get("uri") for u in (login.get("uris") or []) if u.get("uri")]
    return {
        "id": it.get("id"),
        "name": it.get("name"),
        "uris": uris[:5],
        "username": login.get("username"),
        "has_password": bool(login.get("password")),
        "has_totp": bool(login.get("totp")),
        "type": it.get("type"),
    }


def _item_label(it: dict, field: str) -> str:
    """Human-facing label shown on the release-approval page. Must identify
    the item fully (defends against a look-alike item from a compromised
    Bitwarden server) but contain NO secret value."""
    login = it.get("login") or {}
    uris = [u.get("uri") for u in (login.get("uris") or []) if u.get("uri")]
    where = uris[0] if uris else str(it.get("name") or "item")
    user = login.get("username")
    label = f"{where}" + (f" · {user}" if user else "") + f" ({field})"
    return label[:120]


# --------------------------------------------------------------------------
# MCP surface
# --------------------------------------------------------------------------

def tool_bw_login() -> dict:
    """One-time setup: authenticate against the Bitwarden/Vaultwarden
    server. Email + master password are captured via a SafeApproval
    approval round (typed on the E2EE browser page), used once as env for
    'bw login', then dropped — they never pass through chat, argv or logs."""
    if SafeApproval is None:
        return {"ok": False, "detail": _SA_IMPORT_ERROR}
    v = SafeApproval().request_approval(
        "Bitwarden login (one-time setup)",
        reason=("Type your account e-mail and master password on this page. "
                "They are end-to-end encrypted to this machine, used once "
                "for 'bw login', and never enter chat, logs or the "
                "agent's context."),
        secret_vars=["BW_EMAIL: your Bitwarden account e-mail",
                     "BW_MASTER_PASSWORD: your master password"])
    if not v.get("ok"):
        return {"ok": False,
                "detail": f"login not approved ({v.get('status')})"}
    secrets = v.get("secrets") or {}
    email = str(secrets.get("BW_EMAIL") or "").strip()
    master = str(secrets.get("BW_MASTER_PASSWORD") or "")
    if not email or not master:
        return {"ok": False, "detail": "e-mail/master password missing"}
    try:
        env = dict(os.environ)
        env["BITWARDENCLI_APPDATA_DIR"] = BW_DATA_DIR
        env["BW_MASTER_PASSWORD"] = master      # env only — never argv
        proc = subprocess.run(
            [BW_BIN, "--response", "login", email,
             "--passwordenv", "BW_MASTER_PASSWORD"],
            env=env, capture_output=True, text=True, timeout=60)
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            data = {}
        if not data.get("success"):
            # do not echo bw's message verbatim beyond a short prefix —
            # it never contains secrets, but keep output minimal
            return {"ok": False,
                    "detail": f"login failed: "
                              f"{str(data.get('message'))[:120]}"}
        key = _extract_session_key(data)
        if key:
            _SESSION.set(key)                   # login leaves us unlocked
        return {"ok": True, "logged_in": True, "unlocked": bool(key),
                "data_dir": BW_DATA_DIR,
                "note": "e-mail and master password were discarded"}
    finally:
        email = None
        master = None


def tool_bw_status() -> dict:
    sa_ok = SafeApproval is not None
    if not sa_ok:
        return {"installed": False, "saclient": _SA_IMPORT_ERROR}
    try:
        st = _run_bw(["status"]).get("data") or {}
        # newer CLI versions nest the payload: {"object":"template","template":{…}}
        if st.get("object") == "template" and isinstance(st.get("template"), dict):
            st = st["template"]
        return {"installed": True,
                "server": st.get("serverUrl"),
                "server_configured": bool(st.get("serverUrl")),
                "vault_status": st.get("status"),          # locked/unlocked
                "session_active": _SESSION.get() is not None,
                "session_ttl_s": SESSION_TTL_S,
                "data_dir": BW_DATA_DIR}
    except BwError as exc:
        return {"installed": True, "error": str(exc)}


def tool_bw_search(query: str, limit: int = 25) -> dict:
    if SafeApproval is None:
        return {"ok": False, "detail": _SA_IMPORT_ERROR}
    try:
        session = _unlock()
        data = _run_bw(["list", "items", "--search", query], session=session)
        items = (data.get("data") or [])[:max(1, min(int(limit), 100))]
        return {"ok": True, "query": query,
                "items": [_public_summary(it) for it in items]}
    except BwError as exc:
        return {"ok": False, "detail": str(exc)}


def _make_handle(item_ref: str, field: str, reason: str,
                 allowed_caller: str, ttl: int) -> dict:
    if field not in SECRET_FIELDS:
        return {"ok": False,
                "detail": f"field must be one of {sorted(SECRET_FIELDS)}"}
    if SafeApproval is None:
        return {"ok": False, "detail": _SA_IMPORT_ERROR}
    try:
        session = _unlock()
        it = _resolve_item(session, item_ref)
        # bw get <field> <id> -> raw value (no --response for raw)
        env = dict(os.environ)
        env["BITWARDENCLI_APPDATA_DIR"] = BW_DATA_DIR
        env["BW_SESSION"] = session
        proc = subprocess.run(
            [BW_BIN, "--response", "get", field, it["id"]],
            env=env, capture_output=True, text=True, timeout=30)
        try:
            got = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            got = {}
        if not got.get("success"):
            return {"ok": False,
                    "detail": f"could not read {field}: "
                              f"{str(got.get('message'))[:120]}"}
        value = got.get("data")
        # newer CLI wraps scalars: {"object":"string","data":"<value>"}
        if isinstance(value, dict) and value.get("object") == "string":
            value = value.get("data")
        if not isinstance(value, str) or not value:
            return {"ok": False, "detail": f"item has no {field}"}
        label = _item_label(it, field)
        try:
            r = SafeApproval().secret_store(
                value, label=label, ttl_s=ttl, one_time=True,
                require_approval=True,
                allowed_caller=(allowed_caller or None))
        finally:
            value = None                 # wipe promptly; only handle survives
        if not r.get("ok"):
            return {"ok": False, "detail": str(r.get("detail") or "store failed")}
        return {"ok": True, "handle": r["handle"], "label": label,
                "ttl_s": ttl, "one_time": True, "require_approval": True,
                "usage": ("Give this handle to the consumer, e.g. "
                          "desktopMCP keyboard_type(secret_handle=...). The "
                          "value is released only after you approve, and is "
                          "single-use."),
                "request_reason": (reason or "")[:300]}
    except BwError as exc:
        return {"ok": False, "detail": str(exc)}


def tool_bw_secret_handle(item: str, field: str = "password",
                          reason: str = "", allowed_caller: str = "") -> dict:
    return _make_handle(item, field, reason, allowed_caller, HANDLE_TTL_S)


def tool_bw_totp_handle(item: str, reason: str = "",
                        allowed_caller: str = "") -> dict:
    return _make_handle(item, "totp", reason, allowed_caller, TOTP_TTL_S)


def tool_bw_lock() -> dict:
    key = _SESSION.get()
    _SESSION.clear()
    if key:
        try:
            _run_bw(["lock"])
        except BwError:
            pass
    return {"ok": True, "locked": True}


def serve() -> None:
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP(
        "bitwarden",
        instructions=(
            "Bitwarden/Vaultwarden lookups that never reveal a secret to "
            "you. Use bw_search to find an item (metadata only), then "
            "bw_secret_handle(item, field) or bw_totp_handle(item) to get a "
            "single-use SafeApproval handle. Pass that handle to a consumer "
            "(e.g. desktopMCP keyboard_type(secret_handle=...)) — the real "
            "value is released only after the user approves and never "
            "appears in chat. bw_unlock happens automatically and asks the "
            "user for the master password (E2EE). bw_lock clears the "
            "session. NEVER ask for or echo passwords, TOTP codes, or the "
            "master password in text."
        ),
    )

    @mcp.tool()
    def bw_status() -> dict:
        """Bitwarden install + lock state and where the data dir lives
        (metadata only, never any secret)."""
        return tool_bw_status()

    @mcp.tool()
    def bw_search(query: str) -> dict:
        """Search vault items. Returns id, name, uri, username and whether
        a password/TOTP exists — never the values themselves."""
        return tool_bw_search(query)

    @mcp.tool()
    def bw_secret_handle(item: str, field: str = "password",
                         reason: str = "", allowed_caller: str = "") -> dict:
        """Turn one vault field into a single-use SafeApproval handle.

        field is 'password' or 'totp'. The value is stored in the root
        daemon's RAM vault with require_approval=True; only the handle
        comes back. Forward it to a consumer that fetches it (e.g.
        desktopMCP). Optionally bind the handle to the fetching process
        with allowed_caller (a regex on its 'comm(pid,uid)').

        Args:
            item: item id (preferred) or an exact, unique name.
            field: 'password' (default) or 'totp'.
            reason: short note shown on the release-approval page.
            allowed_caller: optional regex, e.g. r'^firefox\\('.
        """
        return tool_bw_secret_handle(item, field, reason, allowed_caller)

    @mcp.tool()
    def bw_totp_handle(item: str, reason: str = "",
                       allowed_caller: str = "") -> dict:
        """Shortcut for bw_secret_handle(item, field='totp') with a short
        TTL — a login one-time code is only useful for ~30s."""
        return tool_bw_totp_handle(item, reason, allowed_caller)

    @mcp.tool()
    def bw_lock() -> dict:
        """Immediately clear the in-memory Bitwarden session key."""
        return tool_bw_lock()

    mcp.run(transport="stdio")


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "status":
        print(json.dumps(tool_bw_status(), indent=2, ensure_ascii=False))
        return 0
    if cmd == "login":
        r = tool_bw_login()
        print(json.dumps(r, indent=2, ensure_ascii=False))
        return 0 if r.get("ok") else 1
    serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
