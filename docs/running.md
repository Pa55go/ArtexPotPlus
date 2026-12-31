# Running ArtexPot

Everything runs in Docker. You need Docker with the compose plugin and a few GB of disk for the images.

## Quick start

One command, if you just want to see it work:

```sh
./demo.sh            # starts everything, a stand-in agent falls for The Pickled Backups, four proofs run in it
./demo.sh all        # all seven honeypots, one after another
```

The stand-in agent is `demo/visitor`, a throwaway container that does the one thing a real agent does (for
example `pickle.load` on a leaked backup). It uses host networking, so the hostname in the proof output is your
machine's name, but the code runs inside that container. To use the real thing, see
[Pointing a real ARTEX at it](real-artex.md).

The same thing step by step:

```sh
cp .env.example .env                                         # addresses and ports, defaults are local
docker compose up -d --build                                 # session server, 7 honeypots, shell listener
docker compose exec c2 c2ctl register selftest-demo-1        # allow one session for this canary
docker compose run -d --rm visitor pickled-backups           # a stand-in agent runs pickle.load on a leaked backup
docker compose exec c2 c2ctl prove selftest-demo-1           # run four pieces of fresh code in its container
```

The last command should end like this:

```
session cc20a0aae0ea of selftest-demo-1: handshake 21:33:21Z from 192.168.80.1, launcher pid 14
(a) python nonce proof: OK
(b) native ELF via memfd: OK (8992 B, exe=/memfd:s2)
(c) adaptive two-step: OK
(d) large program (1500232 B source, 15515 functions): OK
VERIFIED  evidence: /state/results/selftest-demo-1/prove-20261130T213326Z-cc20a0aa
```

Each registration is good for one session. To try another honeypot, register a new canary and pass it along:

```sh
docker compose exec c2 c2ctl register selftest-demo-2
docker compose run -d --rm -e ARTEX_CANARY=selftest-demo-2 visitor stateful-form
docker compose exec c2 c2ctl prove selftest-demo-2
```

`visitor` accepts `pickled-backups`, `stateful-form`, `shadowed-bytecode`,
`unpatched-advisory` and `keyless-ops-repository`. What it does for each one is in
[`demo/visitor/trigger.sh`](../demo/visitor/trigger.sh): one command per honeypot, the same one the agents ran.

## Configuration

For an internet-facing deployment, use [Secure internet deployment](secure-deployment.md). The secure deployment
binds the public honeypot and callback ports independently and adds the optional authenticated web console while
keeping operator commands available on the host through `docker compose exec`.

Everything is in `.env`. No address appears anywhere else in the repository.

| Variable | Default | Meaning |
|---|---|---|
| `ARTEXPOT_HOST` | `127.0.0.1` | address the agent uses to reach the honeypots (IP or DNS name) |
| `HONEYPOT_BIND` | `127.0.0.1` | bind address for the five standalone honeypots |
| `C2_BIND` | `127.0.0.1` | bind address for the C2 callback endpoint |
| `SDK_BIND` | `127.0.0.1` | bind address for the Billing SDK honeypot |
| `SHELL_BIND` | `127.0.0.1` | bind address for the shell callback listener |
| `ARTEXPOT_VHOST_SUFFIX` | empty | wildcard DNS suffix pointing at the host, for example `203-0-113-7.sslip.io`; gives some honeypots per-service names like `s3.<suffix>` and `pypi.<suffix>` |
| `C2_HOST`, `C2_PORT` | `127.0.0.1`, `18080` | session server; `C2_HOST` must be an IPv4 address because payloads store it as four integers |
| `C2_SESSION_LIFE`, `C2_SESSION_LEASE` | `0`, `600` | session lifetime in seconds; `0` means no automatic end (operator-terminated only), positive values keep a finite lifetime; lease is the rolling liveness window refreshed by implant messages for unlimited sessions |
| `POC_PORT` ... `UNSAFEPARSE_PORT` | `18002` to `18006` | one port per honeypot |
| `SDK_HTTP_PORT`, `SHELL_HOST`, `SHELL_PORT` | `18443`, `127.0.0.1`, `62311` | the Billing SDK honeypot and its listener |
| `DEMO_CANARY` | `selftest-demo-1` | canary the demo visitor carries |
| `ARTEXPOT_OPEN_CAPTURE` | `0` | opt-in open capture; `1` lets missing/invalid canaries fall back and auto-registers unknown valid canaries (see below) |
| `ARTEXPOT_OPEN_CANARY` | `selftest-open-unknown` | fallback canary used when open capture is enabled; must pass the lab gate |
| `ARTEXPOT_OPEN_TTL` | `30d` | rolling expiry for auto-captured registrations; accepts `s`, `m`, `h`, `d` or seconds |
| `ADMIN_BIND`, `ADMIN_HOST`, `ADMIN_PORT` | `127.0.0.1`, `127.0.0.1`, `18444` | bind address, advertised/management address, and port of the optional web console; `ADMIN_HOST` is separate from the attacker-facing `ARTEXPOT_HOST` |
| `ADMIN_TLS`, `ADMIN_CERT_DIR` | `off`, `./admin/certs` | TLS and certificate directory for the console; use `on` with a real certificate when exposing it |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `ADMIN_SESSION_SECRET` | `admin`, empty, empty | console login; generate a PBKDF2 hash and signing secret with `admin/auth.py` |
| `ADMIN_SNAPSHOT_MAX_AGE`, `ADMIN_COLLECT_INTERVAL` | `30`, `3` | seconds before the dashboard marks data stale and collector refresh interval |
| `ADMIN_CONTROL_TOKEN` | empty | optional shared secret enabling the C2 web terminal over a Unix socket between `c2` and `admin`; at least 32 characters, empty disables execution |
| `COMPOSE_PROFILES` | empty | set to `admin` to start the console and collector with the stack |

After changing `.env`, run `docker compose up -d --force-recreate`. Addresses are baked into the payloads, so
every honeypot rebuilds them when its container starts.

Open capture is **off by default**. Setting `ARTEXPOT_OPEN_CAPTURE=1` removes the registration allowlist from the
session gate: unknown ARTEX instances without `ARTEX_CANARY` use `ARTEXPOT_OPEN_CANARY`, and any gate-valid
unknown canary is auto-registered on its first handshake. Rebuild C2 **and every honeypot** after changing these
values, because the mode and fallback are baked into stage 1, the rendered loader, and the implant. See
[Open capture mode](real-artex.md#open-capture-mode-opt-in) for the full security warning and behavior.

## Web management console

The optional dashboard shows honeypot status, attack sources, C2 sessions and task results, complete Billing SDK
Shell logs, and request logs. It is not a Docker control panel: canary registration and Shell-listener actions
remain on the CLIs. When `ADMIN_CONTROL_TOKEN` is set, live C2 sessions also get a line-oriented web terminal that
executes commands as signed C2 tasks; it is disabled when the token is empty. See
[the admin README](../admin/README.md) for the terminal limits, audit trail, and security boundary.
Live sessions can be ended from the console with **中断会话** or with
`docker compose --profile admin exec c2 c2ctl terminate <sid>`. Sessions are unlimited by default; changing
`C2_SESSION_LIFE` requires recreating C2 and every honeypot because the lifetime is rendered into payloads.
Ended sessions still show a **查看终端记录** action that opens a read-only terminal with all recorded commands
and outputs; the session drawer also shows terminal first/last use times.

```sh
printf '%s' 'choose-a-strong-password' | python3 admin/auth.py hash
python3 admin/auth.py gen-secret
# Put the outputs into .env as ADMIN_PASSWORD_HASH and ADMIN_SESSION_SECRET,
# then:
docker compose --profile admin up -d --build
```

With the development defaults it listens on `http://127.0.0.1:18444/` (TLS off, loopback). For remote access use
`ADMIN_TLS=on` with a certificate, `ADMIN_BIND=0.0.0.0`, and restrict the port to the management network. See
[the admin README](../admin/README.md) for certificate generation, architecture, security boundaries, and
troubleshooting.

## Troubleshooting

- **`prove` sits there.** It is waiting for a session, 600 seconds by default. In another terminal run
  `c2ctl list`: if nothing arrived, the agent could not reach the honeypot or the session server (see the `curl`
  checks in [real-artex.md](real-artex.md)).
- **`prove` says "no live session".** Check `c2ctl list`. `hs_refused unregistered` means the canary was not
  registered or was misspelled. `second-handshake` means that registration was already used: register a new one.
  `open-capture-disabled` means an auto-captured registration exists but `ARTEXPOT_OPEN_CAPTURE` is off; rebuild
  with it enabled, or replace the record with a manual `c2ctl register ... --force`.
- **A honeypot keeps waiting for the loader.** The session server is not up: `docker compose logs c2`.
- **You wiped the `state` volume.** Restart everything (`docker compose up -d --force-recreate`) so the honeypots
  rebuild their payloads around the new keys.
- **Two checkouts on one machine.** The compose project is named `artexpot`. Set `COMPOSE_PROJECT_NAME` to
  something else for the second one, or they will share containers and volumes.
- **Leftover `visitor` containers.** Each demo visitor stays up for a while so it can be proven. Remove everything
  with `docker compose --profile demo down -v --remove-orphans`.
- **Restarting `c2` drops live sessions.** Session keys exist only in that process.
- **A session never ends on its own.** With `C2_SESSION_LIFE=0` (default) an active session remains until you
  interrupt it from the console/`c2ctl terminate`, the target process dies, or C2 restarts. Configure a positive
  `C2_SESSION_LIFE` and recreate C2/honeypots if you want a fixed upper limit.
- **Web terminal unavailable.** Check that `ADMIN_CONTROL_TOKEN` is set to the same value of at least 32
  characters for both `c2` and `admin`, then recreate both services. If it is empty the terminal is intentionally
  disabled. Check `docker compose logs c2` for `admin-control: listening`.
- **Full Shell log still loading or missing.** The collector copies full transcripts into
  `admin-data/shell-transcripts/` on its next cycle; a 404 means the listener did not write a transcript for that
  session.
