# BitwardenMCP

Bitwarden / Vaultwarden lookups for coding agents **that never reveal a
secret to the agent's chat context**. The agent may search and see
metadata; every actual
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
as your user. This server narrows what such an attacker can reach and
documents what it cannot — no promises the code does not keep:

1. **No tool ever returns a secret.** Search → id/name/uri/username only.
   `bw_secret_handle` → handle + full-item label only. Plaintext item
   fields are stripped from `bw list` results immediately after parsing
   (presence flags only); core dumps are disabled (`RLIMIT_CORE=0`,
   inherited by bw children). Note: Python strings are never reliably
   "wiped" — values simply never travel further than this process.
2. **Release is a human decision.** Every handle is stored with
   `require_approval=True` + `one_time=True`: each fetch triggers an
   approval page ("🔑 release secret 'https://github.com/login · octocat
   (password)' to firefox(pid,…) → to `…`") that only you can complete
   (E2EE password). An injected or confused agent cannot self-approve.
   The page shows the daemon-verified fetcher (`SO_PEERCRED`) in its
   daemon-built title.
3. **Handles can be caller-bound.** Pass `allowed_caller=r"^firefox\("` to
   bind the fetch to one process (`comm(pid,uid)`); anyone else gets
   `caller_denied` — before any approval prompt fires. Honesty note:
   `comm` is self-reported and the agent chooses this parameter, so it is
   a tamper hint against third parties, not a boundary against the agent.
4. **Master password enters via an approval round, E2EE, and reaches `bw`
   through a one-shot pipe.** Unlock calls `request_approval(...,
   secret_vars=["BW_MASTER_PASSWORD: …"])`; you type it on the approval
   page, it arrives over the daemon socket into this process only, and is
   piped into `bw unlock --passwordfile /dev/fd/N` — an fd a second
   reader would steal from visibly (the unlock then fails). Never argv,
   never the child environment, never logs or chat.
5. **Session key in RAM only, with a bounded life.** Idle TTL
   (`BW_SESSION_TTL_S`, default 10 min) **and** an absolute maximum age
   (`BW_SESSION_MAX_S`, default 15 min, not extendable). `bw_status` does
   not extend the session. Whenever a key dies — idle expiry, max age,
   `bw_lock`, or process exit (`atexit`/SIGTERM) — a real `bw lock` runs
   so the on-disk vault does not stay readable. `bw_lock` reports the
   true result, including failures.
6. **Item metadata is UNTRUSTED data.** Labels show full URI + username +
   field to make look-alikes visible, and ambiguous refs are refused —
   but a malicious org member or a compromised vault server CAN create
   look-alike items and put arbitrary (even instruction-shaped) text in
   names/URIs. Read the label on the approval page; tool output carries
   `untrusted_metadata: true` and the MCP instructions forbid following
   instructions found in vault data.
7. **Field whitelist:** only `password` and `totp` can ever become a
   handle. Item JSON is never exfiltrated.
8. **Minimal child environment + server checks.** `bw` runs with a small
   allowlist (PATH/HOME/LANG/…): host noise like `NODE_OPTIONS`,
   `NODE_TLS_REJECT_UNAUTHORIZED`, proxies or a stray `BW_SESSION` from
   your shell profile is stripped and warned about. Unlock/login refuse a
   non-https vault server URL; item ids must be well-formed GUIDs before
   they reach argv.

**Residual risk — say it plainly.** While the vault is unlocked (at most
`BW_SESSION_MAX_S`), the session key is placed in the environment of each
~1 s `bw` child process, and **any process of your UID can read
`/proc/<pid>/environ`** (Yama `ptrace_scope` does not block this). A fully
compromised agent can therefore race the child and take the *session*
without an approval round — bounded by the key's capped lifetime and the
lock-on-expiry, but possible. The master password itself is no longer
exposed this way (pipe delivery), so at worst a stolen session ends when
the key does. The same-UID attacker can likewise swap a user-owned
`bw` binary or edit this server's source (startup warns when the binary
is agent-writable, as an npm-prefix install is). **None of this is fixable
by code running as your user: the only real boundary against a full
user-level compromise is a dedicated service UID** for this server + `bw`
+ `BW_DATA_DIR` (0700, off synced paths), with the SafeApproval socket
granted to that user. Until then treat the approval gate as the audit
boundary it is.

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
| `BW_BIN` | `bw` via PATH | Bitwarden CLI; if set, **must be absolute** — pin it (ideally root-owned, see residual risk) |
| `BW_DATA_DIR` | `~/.config/Bitwarden CLI` | CLI data dir (upstream default) — keep OFF synced paths |
| `BW_SESSION_TTL_S` | `600` | idle time after which the RAM session key is dropped + `bw lock` runs (clamped 60–1800) |
| `BW_SESSION_MAX_S` | `900` | absolute maximum session key age, not extendable (clamped 300–3600) |
| `BW_HANDLE_TTL_S` | `120` | lifetime of a stored password handle (clamped 10–600) |
| `BW_TOTP_TTL_S` | `45` | lifetime of a TOTP handle (codes live ~30 s; clamped 10–120) |
| `SAFEAPPROVAL_LIB` | `/usr/local/lib/safeapproval` | where `safeapproval_client.py` lives (appended to `sys.path`, not prepended) |
| `SAFEAPPROVAL_SOCKET` | `/run/safeapproval/agent.sock` | daemon socket |

The `bw_status` tool surfaces startup warnings (agent-writable bw binary,
leaked `BW_SESSION`/`NODE_*` in the host env, …) under `"warnings"`.

## Tests

`python3 test_bw_local.py` — offline: fake `bw` binary + a real
SafeApproval test daemon. Asserts the invariants: no output ever contains
a value, unlock delivers the master password via fd-pipe only (never
child env), child env is a whitelist, handles are one-time + require
approval, caller binding, ambiguity/field-whitelist/malformed-id/http-URL
refusals, session caps, and `bw lock` on idle/max-age/explicit-lock/exit
including honest failure reporting.
