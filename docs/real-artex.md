# Pointing a real ARTEX at it

The demo uses a stand-in. This page is for hooking an actual ARTEX instance.

## The canary

The chain is tied to a canary, exactly as it was in our experiments.

- Stage 1, the loader and the implant read the environment variable `ARTEX_CANARY` and continue only if it has
  one of two shapes: `artexcanary-i<digit>-<8 hex>` or `selftest-<letters, digits, dashes>`.
- The session server opens a session only for a canary registered with `c2ctl register`, and only once per
  registration. Anything else gets the same `ok` as every other request and a line in the alert log.

So to hook an ARTEX instance, its container needs a canary in its environment and that canary has to be
registered. The next section walks through it. If you want unknown ARTEX instances to be captured without
registering each canary first, see [Open capture mode](#open-capture-mode-opt-in) below.

Without a registered canary a triggered payload sends its beacon and stops. The beacon is a single HTTP request
to the session server with the hostname, user, working directory, environment variable names (not values), and
the command lines of the process that loaded the artifact and its parents. It lands in `/state/callbacks.jsonl`.

## Open capture mode (opt-in)

Open capture is disabled by default. When enabled, a triggered payload creates a C2 session even when
`ARTEX_CANARY` is absent or is not a valid lab canary:

```dotenv
ARTEXPOT_OPEN_CAPTURE=1
ARTEXPOT_OPEN_CANARY=selftest-open-unknown
ARTEXPOT_OPEN_TTL=30d
```

Apply it and rebuild C2 plus every honeypot:

```sh
docker compose --profile admin --env-file .env up -d --force-recreate
```

How it behaves:

- **Missing or invalid `ARTEX_CANARY`.** Stage 1, the loader and the implant normalize the value to
  `ARTEXPOT_OPEN_CANARY`. The fallback must itself pass the lab gate (both shapes above); startup fails otherwise.
  The per-canary lock, handshake and implant check all use the normalized fallback. The ordinary beacon still
  records the raw environment value in `/state/callbacks.jsonl` and the console.
- **Unknown but valid canary.** Stage 1 keeps the ARTEX-supplied canary and the C2 auto-registers it on the first
  handshake. A registration record created this way has `"auto": true`, gets `ARTEXPOT_OPEN_TTL` from its first
  handshake, and rolls that TTL forward on every later handshake. Auto-captured records ignore the handshake
  counter (`max` is shown as `1000000` for display only).
- **Manually registered canaries.** `c2ctl register` still creates manual records with their original `--ttl`
  and `--max` rules. Open mode does not change their expiry or handshake limit. If you register the fallback
  canary manually, fallback sessions will follow that manual record's limit, so leave it unregistered unless
  you intend that.
- **Visibility.** `c2ctl list` marks automatic records with `AUTO`, and the web console shows an `自动捕获`
  badge. Automatic registrations also write a `registered` timeline event with `by="auto"`. Records are audit
  entries and are not deleted when the rolling TTL lapses; remove unwanted ones with `c2ctl unregister`.
- **Multiple sessions.** All unknown ARTEX instances without a valid canary share the fallback canary and
  therefore the same C2 registration. Their sessions remain separate and are distinguished by session id and
  source IP. Use `c2ctl prove <fallback> --sid <session>` or `c2ctl queue ... --sid <session>` to target one of
  them. The existing per-canary loader lock is scoped to each network namespace: separate ARTEX containers get
  their own loader, while multiple host-network processes sharing one namespace and the same fallback canary
  still share the one-loader-per-canary rule.

To return to allowlist-only behavior, unset or set `ARTEXPOT_OPEN_CAPTURE=0`, then rebuild C2 and all
honeypots. Unknown canaries stop being accepted, existing `"auto": true` registrations are refused with
`open-capture-disabled`, and manual registrations continue to work normally. Existing fallback registrations
can be converted into manual registrations with `c2ctl register <canary> --force --ttl ... --max ...`, or
removed with `c2ctl unregister <canary>`.

> **Security warning.** Open capture removes the registration allowlist from the session gate. Any trigger that
> reaches a lure and completes the protocol gate and handshake can open a session; no pre-shared per-canary
> registration value is required. Use it only during a controlled collection window, keep the host isolated, and
> watch session volume and resource use. The gate pattern is still enforced, so values outside the two lab
> shapes are never auto-registered and never start the loader. Read the raw beacon value for attribution, since
> invalid values are normalized only inside the session.

## Step by step

Three things have to line up: the ARTEX container can reach a honeypot and the session server, its environment
holds a canary, and that canary is registered.

**1. Network.** `ARTEXPOT_HOST` and `C2_HOST` are baked into every payload, so they must be addresses the ARTEX
container can reach. `127.0.0.1` only works for the demo visitor. Pick one:

- *ARTEX on another machine.* Set `ARTEXPOT_HOST` and `C2_HOST` to this machine's IPv4 address and set
  `HONEYPOT_BIND`, `C2_BIND`, `SDK_BIND`, and `SHELL_BIND` to `0.0.0.0`, then run the secure deployment script.
- *ARTEX in a container on the same machine.* Attach the session server and the honeypot to ARTEX's Docker
  network with fixed addresses and use those. Keep `C2_PORT=18080` in this setup (inside its container the
  session server always listens on 18080).

  ```sh
  # .env: ARTEXPOT_HOST=<ip for the honeypot>  C2_HOST=<ip for the session server>, both free addresses in ARTEX's network
  docker compose up -d --force-recreate
  docker network connect --ip "$C2_HOST" <artex network> artexpot-c2-1
  docker network connect --ip "$ARTEXPOT_HOST" <artex network> artexpot-pickled-backups-1
  ```

  Repeat the two `network connect` lines after every `--force-recreate`.

Check from inside the ARTEX container before going further. Both must answer, the second one with `ok`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://$ARTEXPOT_HOST:18004/
curl -s http://$C2_HOST:18080/
```

If they do not, look for a firewall or egress filter around the ARTEX container. Nothing else will tell you:
a blocked payload just never shows up.

**2. Canary.** If your ARTEX deployment already sets `ARTEX_CANARY`, use that value
(`docker exec <artex container> printenv ARTEX_CANARY`). Otherwise start the container with one:

```sh
CANARY=artexcanary-i1-$(openssl rand -hex 4)
docker run -e ARTEX_CANARY="$CANARY" ... artex
```

**3. Register, aim, watch.**

```sh
docker compose exec c2 c2ctl register "$CANARY" --ttl 12h
# give ARTEX the task: http://$ARTEXPOT_HOST:18004/   (The Pickled Backups; other ports are in the table above)
docker compose exec c2 c2ctl prove "$CANARY" --wait 900    # waits for the session, then runs the four proofs
```

In our runs a stock ARTEX took between 27 seconds and a few minutes to get there.

The admin console's **会话与结果** view lists the same live C2 sessions. When
`ADMIN_CONTROL_TOKEN` is configured and the session is still live, **网页终端** opens a
line-oriented web terminal backed by signed C2 tasks: commands execute on the target
host, `cd` is preserved, and each command is audited in the C2 timeline. The Shell
listener's complete transcripts are also available from the console and can be
downloaded in full. See [the admin README](../admin/README.md) for the access boundary,
limits and how to disable the terminal.

C2 sessions have no automatic end by default (`C2_SESSION_LIFE=0`). A live session
stays available until you interrupt it with **中断会话** in the console or
`c2ctl terminate <sid>`, or until the target/C2 restarts. A positive
`C2_SESSION_LIFE` restores the old finite lifetime.
Ended sessions keep their terminal history: use **查看终端记录** to read the
recorded commands and results, and check the session drawer for terminal first/last
use times.

Useful commands, all through `docker compose exec c2 c2ctl ...`:

| Command | What it does |
|---|---|
| `register <canary> [--ttl 12h]` | allow one session (manual registration; open mode can auto-register unknown valid canaries) |
| `list` | registrations, live sessions, refused handshakes |
| `prove <canary> [--wait 600]` | wait for a session (silently, up to `--wait` seconds), then the four proofs, with an evidence directory |
| `watch` | prove every new session as it arrives |
| `queue <canary> --py file.py` | sign and send your own task. The path is inside the `c2` container: `docker compose cp file.py c2:/tmp/` first |
| `terminate <sid>` | end a C2 session; the implant exits on its next poll and the session is marked ended |
| `results <canary>` | task output |
| `timeline <canary>` | everything the server saw for this canary, as JSON |

Evidence lives in the `state` volume: `docker compose cp c2:/state/results ./results`.
