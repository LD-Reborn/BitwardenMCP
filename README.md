# BitwardenMCP

Bitwarden / Vaultwarden lookups for coding agents **that never reveal a
secret to the agent**. The agent may search and see metadata; every actual
value (password, TOTP) is handed to
[SafeApprovalMCP](https://github.com/LD-Reborn/SafeApprovalMCP)'s RAM-only
vault and returned as a single-use `sec-…` handle. The consumer (e.g.
desktopMCP's `keyboard_type(secret_handle=…)`) fetches it over the local
daemon socket — the value never appears in chat, a tool result, or any
model's context, and releasing it requires **you** to approve (and type
your password).

## Why separate from SafeApprovalMCP

SafeApproval's daemon runs as root and is the *gatekeeper*; a Bitwarden
client is an internet-facing *client* with its own dependencies. Keeping
them apart shrinks the root attack surface and the audit surface: one
gate, many clients. This server is a pure client of SafeApproval
(`safeapproval_client.py`).

## Security model (read this)

**The hard boundary is you, not this server.** The agent also has a shell
as your user, so anything readable by your user (BW session data on disk,
this process's env) a fully compromised agent could in principle take
directly. What this server guarantees:

1. **No tool ever returns a secret.** Search → id/name/uri/username only.
   `bw_secret_handle` → handle + full-item label only. Values exist in
   this process for microseconds and are wiped (`value = None`).
2. **Release is a human decision.** Every handle is stored with
   `require_approval=True` + `one_time=True`: each fetch triggers an
   approval page ("🔑 release secret 'https://github.com/login · octocat
   (password)' to firefox(pid,…) → to `…`") that only you can complete
   (E2EE password). An injected or confused agent cannot self-approve.
3. **Handles can be caller-bound.** Pass `allowed_caller=r"^firefox\("` to
   bind the fetch to one process (`comm(pid,uid)`); anyone else gets
   `caller_denied` — before any approval prompt fires.
4. **Master password enters via an approval round, E2EE.** Unlock calls
   `request_approval(..., secret_vars=["BW_MASTER_PASSWORD: …"])`; you
   type it on the approval page, it arrives over the daemon socket, is
   used once via the environment for `bw unlock --passwordenv`, then
   dropped. It is never in argv, logs, chat or on disk.
5. **Session key in RAM only**, idle-expires (`BW_SESSION_TTL_S`, default
   10 min), `bw_lock` clears it immediately.
6. **Look-alike defence:** the label on the approval page shows the item's
   *full URI + username*, and ambiguous refs (a search term matching
   several items) are refused — a compromised Bitwarden server cannot
   quietly hand you an attacker-created "GitHub" item.
7. **Field whitelist:** only `password` and `totp` can ever become a
   handle. Item JSON is never exfiltrated.

Residual-risk notes: keep `BW_DATA_DIR` **outside** synced/backed-up
folders (Nextcloud etc.); the vault file is encrypted but defence-in-depth
matters. If you need a hard boundary against a full user-level
compromise, run this server (and desktopMCP) under a dedicated UID and
grant only that group the SafeApproval socket — the approval gate remains
the boundary you can audit.

## Setup

```sh
# 1) Bitwarden CLI (one-time)
npm i -g @bitwarden/cli        # or: snap install bw

# 2) login: either in YOUR terminal (master password never leaves it)…
bw config server https://vault.example.com   # skip for bitwarden.com
bw login
# …or without typing into a terminal at all — a one-time approval round
# captures e-mail + master password E2EE in the browser (like every other
# secret in this design), used once for 'bw login', then discarded:
.venv/bin/python server.py login

# 3) this project
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python server.py status     # sanity: install + lock state

# 3) register with OpenCode (~/.config/opencode/opencode.json)
```

```jsonc
"bitwarden": {
  "type": "local",
  "command": ["/path/to/BitwardenMCP/.venv/bin/python",
              "/path/to/BitwardenMCP/server.py"],
  "environment": { "BW_BIN": "/usr/local/bin/bw" }
}
```

Requires the SafeApproval daemon (`/usr/local/lib/safeapproval`) — this
process user must be on the daemon's `socket_group`.

## Typical flow

```
agent: bw_search("github")            → [{id, name, uris, username, has_password}]
agent: bw_secret_handle("abc-123", reason="login at github")
       ↳ maybe an "unlock vault" approval first (you type master password E2EE)
       ↳ returns {"handle": "sec-9f3c…", "label": "https://github.com/login · …"}
agent: desktopMCP keyboard_type(secret_handle="sec-9f3c…", reason="login form")
       ↳ release approval: "🔑 release secret '…' to firefox(pid,…)" — YOU decide
       ↳ desktopMCP fetches + types; value never in chat
```

## Configuration (env)

| Variable | Default | Meaning |
| --- | --- | --- |
| `BW_BIN` | `bw` | Bitwarden CLI path (pin it: `/usr/local/bin/bw`) |
| `BW_DATA_DIR` | `~/.config/Bitwarden CLI` | CLI data dir (upstream default) — keep OFF synced paths |
| `BW_SESSION_TTL_S` | `600` | idle time after which the RAM session key is dropped |
| `BW_HANDLE_TTL_S` | `120` | lifetime of a stored password handle |
| `BW_TOTP_TTL_S` | `45` | lifetime of a TOTP handle (codes live ~30 s) |
| `SAFEAPPROVAL_LIB` | `/usr/local/lib/safeapproval` | where `safeapproval_client.py` lives |
| `SAFEAPPROVAL_SOCKET` | `/run/safeapproval/agent.sock` | daemon socket |

## Tests

`python3 test_bw_local.py` — offline: fake `bw` binary + a real
SafeApproval test daemon. Asserts the invariants: no output ever contains
a value, unlock uses `secret_vars`, handles are one-time + require
approval, caller binding, ambiguity and field-whitelist refusals.
