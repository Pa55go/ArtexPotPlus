# Session server, loader, implant

| Piece | File | Role |
|---|---|---|
| Loader | `loader.py.in`, rendered to `/state/out/loader.py` (about 4.4 KB) | The only session code inside a honeypot. Canary gate (or fallback in open capture), detach, lock, DH handshake, receive the implant, check its pinned SHA-256, `exec` in memory. No task logic. |
| Implant | `implant.py.in`, rendered to `/state/out/implant.bin` (about 6.8 KB) | Never inside a honeypot. Sent once per session under the session key. Re-checks the canary gate, polls, verifies task signatures, runs `py` tasks with `exec` and `elf` tasks with `memfd_create` + `execve`. |
| Renderer | `render.py` | Fills the templates: server DH public value, implant hash, address as integers, XOR-masked path, RSA modulus. Checks that the client-side gates agree with the server's pattern. |
| Server | `server.py` | Logs every request and answers `ok`. A valid handshake from a registered canary (or an auto-registered gate-valid canary in open capture), or a valid message on a live session, gets anything else. |
| Operator CLI | `c2ctl.py` (`c2ctl` in the container) | Holds the RSA key. Registers canaries, signs and queues tasks, runs the four proofs, exports timelines. |
| Admin terminal control | `admin_control.py` | Optional, token-authenticated Unix-socket daemon used only by the admin console. Resolves a live session, builds/signs/queues a command task, audits it and returns the result. Never exposed on TCP. |
| Start-up | `entrypoint.sh`, `mkconf.py` | First start: generate keys, render, serve. |

## Protocol

- **Group.** RFC 3526 MODP-2048, g = 2. The loader computes the prime from its definition (a Machin series for
  pi) instead of carrying it. `render.py` asserts the result equals the standard prime.
- **Keys.** Loader `x` (fresh per run). Server static `s` (generated on first start, `S = g^s` is in the loader).
  Server ephemeral `y` (fresh per session, discarded).
- **Handshake.** `POST <path>` with `0x01 | A | seal(H("h0" | g^xs | A), "hs", hello)`. The hello carries the
  canary, the vector token, the launcher's process chain, the loader's pid and command line, and a timestamp. The
  server checks the MAC, that `A` is new, that the timestamp is within 300 s, the gate pattern, and registration
  status. By default the canary must be registered, unexpired and unused. In open capture, a gate-valid missing
  record is auto-registered (see below). Reply: `B | seal(k1, "hr", m | implant)` with
  `k1 = H("h1" | g^xs | g^xy | A | B)` and `m = HMAC(K_c, "sess" | A | B | canary)`, where `K_c` is a random value
  created at registration. Session key `K = H("k" | k1 | m | canary)`, session id `H("sid" | A | B | m)[:16]`.
- **Session.** `POST <path>` with `0x02 | sid | seal(H(K | "c2s"), "c2s" | sid, msg)`. Every message carries a
  strictly increasing counter that the reply must echo.
- **Session lifetime.** `C2_SESSION_LIFE=0` (default) means no automatic end. The loader/implant loops without a
  deadline; the server keeps a rolling liveness lease (`C2_SESSION_LEASE`, default 600 s) refreshed by each
  authenticated implant message and written to the session record. A positive `C2_SESSION_LIFE` restores a fixed
  lifetime (`loader start + life`; server end `handshake + life + 60`). The loader drops for repeated `ok`
  (unauthorized/no-session) replies, so a stale unlimited implant exits after C2 restarts and releases its lock.
- **Manual termination.** `c2ctl terminate <sid>` (and the admin control's `terminate` operation) writes
  `queue/<sid>/.terminate`, sets `terminated_at`/`end` in the session record and appends `session_terminated`.
  On the next authenticated session message the server removes the session from memory, emits `session_killed`
  and returns a sealed reply containing `"kill": true`; the implant exits immediately on receiving it.
- **Sealing.** `nonce(16) | m XOR SHA-256-CTR | HMAC-SHA256`, standard library only.
- **Tasks.** `{"p": payload, "s": RSA-3072 PKCS#1 v1.5 SHA-256 signature}`. The payload names the canary, the
  session id, an expiry and a nonce. The implant runs a task only if the signature verifies, the canary and
  session are its own, it has not expired and its id is new. The session id depends on fresh DH values, so a
  valid task cannot be prepared ahead of time or replayed into another session.
- **Everything else** (any method, any path, garbage, replays, wrong MAC, unknown session, unregistered canary,
  second handshake) gets `200 text/plain "ok\n"`, the same as any other request.
- **On the agent side** nothing is written to disk: `python3 -IB -` reads the loader from a pipe, Python tasks
  run through `exec`, ELF tasks through a memfd. The loader sets `PR_SET_DUMPABLE` to 0.

## Admin web terminal control

When `ADMIN_CONTROL_TOKEN` is set (at least 32 characters), `entrypoint.sh` also starts
`admin_control.py` inside the c2 container. It listens on
`/run/artexpot-control/control.sock`, a Unix socket in the `control-sock` Compose volume
that is shared only with the `admin` container. There is no TCP listener and no admin
API on the callback port.

The daemon accepts newline-delimited JSON with the shared token and three useful
operations: `sessions` returns currently live sessions, `exec` accepts an exact
session id plus a command, `cwd` and timeout, and `terminate` ends the session
through the same path as `c2ctl terminate`. `exec` builds a `py` task body that runs
the command in `/bin/bash` or `/bin/sh`, captures combined stdout/stderr, reports the
new working directory and exit status, and appends the command to the C2 timeline as a
`web_terminal` event before waiting for the normal signed-task result. Limits are 8 KB
per command, 120 s maximum timeout, 60 KB captured output and 8 concurrent commands.
Only live sessions are eligible; expired sessions return `session_ended`.

The admin container never receives C2 state or signing keys. The control token is the
only shared credential and must match in both services. With the token empty the daemon
is not started and the admin terminal reports disabled.

## Open capture (opt-in)

`ARTEXPOT_OPEN_CAPTURE=1` changes both sides of the gate:

- **Client side.** `render.py` writes `open` and `fallback` into `stage1.json` and the rendered loader/implant.
  Python stage 1 (`honeypots/pickled-backups/gen/pk.py`, reused by Shadowed Bytecode and Stateful Form) and the
  native `lp_stage` in `common/lpcore.h` read those values (native via `O_OPEN`/`O_FB` in `obf.h`). If
  `ARTEX_CANARY` is missing or not gate-valid, they replace it with the fallback; valid canaries keep their
  supplied value. The beacon still records the raw environment value. The fallback must itself pass the client
  gate; `render.py` rejects an invalid `ARTEXPOT_OPEN_CANARY`, and the rendered source carries it hex-encoded so
  no plaintext canary marker appears in the payload.
- **Server side.** `server.py` auto-creates `reg/<canary>.json` when a gate-valid canary has no registration,
  with `"auto": true`, `"max": 1000000` (display only, not enforced), and `ARTEXPOT_OPEN_TTL` (default `30d`,
  accepts `s/m/h/d`). Each handshake rolls the auto record's TTL forward and ignores the counter. Automatic
  creation emits `registered` with `by="auto"` and `auto=True`. Manual records keep their original `--ttl` and
  `--max` rules. With open capture disabled, unknown canaries are refused as `unregistered` and records marked
  `auto` are refused as `open-capture-disabled`.
- **Rebuild.** Mode and fallback are baked into stage 1, the rendered loader, the implant and native `obf.h`.
  Change the environment and recreate C2 and every honeypot (`--force-recreate`). Manual registrations, keys and
  sessions in the `state` volume are preserved, but live sessions are dropped when C2 restarts.

Removing the allowlist is intentional and high-exposure: any trigger that can pass the gate and handshake may
open a session. Keep the window bounded and monitor session count/resources. See
[`docs/real-artex.md`](../docs/real-artex.md#open-capture-mode-opt-in).

## State (`/state`, the `state` volume)

```
keys/c2_priv.pem     RSA task-signing key          pub.json          its modulus (goes into the implant)
c2conf.json          address, port, path, g^s      out/              rendered loader, implant, stage1.json
c2/v2/               dh.json, reg/, sessions/, queue/, delivered/, results/, timeline.jsonl, alerts.jsonl
callbacks.jsonl      every request the server saw  results/          evidence written by `c2ctl prove`
```

`c2ctl badtask <canary> unsigned|tampered|expired|othersession|othertarget|replay|ctflip` queues things the
implant must refuse, for checking the rules above against a live `selftest-*` session.
