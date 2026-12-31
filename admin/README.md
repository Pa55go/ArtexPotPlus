# Web management console

ArtexPot ships with an optional, authenticated web console for monitoring the
honeypots and reviewing attacker activity. Lifecycle and registration actions
(starting/stopping services, registering canaries, opening Billing SDK shell
sessions) remain on the operator CLIs (`c2ctl`, `hpctl`, `portalctl`) over SSH.
When `ADMIN_CONTROL_TOKEN` is configured, the console also exposes an authorized
C2 web terminal that executes shell commands on live C2 sessions through the
same signed task queue as `c2ctl queue`.

## Views

| View | What it shows |
|---|---|
| 概览 | Honeypot/C2 availability, active sessions, attack sources, beacons, latest events |
| 运行状态 | All six honeypots, C2 and the shell listener: container status, port, uptime, requests, last activity |
| 攻击来源 | Source IPs with scope, services touched, events, beacons, sessions, audit hits and user agents |
| 会话与结果 | C2 attacker sessions (host, user, process chain, beacons, task results, terminal first/last use) with a web terminal for live sessions and read-only terminal history for ended sessions; Billing SDK Shell sessions with complete logs loaded on demand and downloadable; proof evidence; automatic canary registrations are labelled `自动捕获` |
| 事件与访问 | Unified filterable request/audit/event stream with full sanitized details |

The console is intentionally not a generic Docker control panel. It does not
receive C2 private keys, DH secrets, canary link keys or the Docker socket.

When open capture is enabled, the C2 can auto-register gate-valid canaries, and
payloads without a valid `ARTEX_CANARY` fall back to `ARTEXPOT_OPEN_CANARY`. The
canary list in the console marks these records with an `自动捕获` badge. See
[Open capture mode](../docs/real-artex.md#open-capture-mode-opt-in) for the
security implications and rebuild steps.

## Quick start (local development)

From the repository root:

```sh
printf '%s' 'choose-a-strong-password' | python3 admin/auth.py hash
python3 admin/auth.py gen-secret
```

Put the outputs into `.env` as `ADMIN_PASSWORD_HASH` and
`ADMIN_SESSION_SECRET`. To enable the web terminal, also generate a control
token and put it in `.env` as `ADMIN_CONTROL_TOKEN` (leave it empty to keep the
terminal disabled):

```sh
openssl rand -hex 32
```

Then start the optional profile:

```sh
docker compose --profile admin up -d --build
```

With the `.env.example` defaults the console listens on
`http://127.0.0.1:18444/`, bound to loopback and with TLS off. Use a password
manager or a shell variable instead of leaving the password in your shell
history.

## Secure / remote deployment

Copy `deploy/secure.env.example` to `.env` and set the deployment values,
including:

```dotenv
COMPOSE_PROFILES=admin
ADMIN_BIND=0.0.0.0
ADMIN_HOST=203.0.113.10
ADMIN_PORT=18444
ADMIN_TLS=on
ADMIN_CERT_DIR=/etc/artexpot/admin-certs
ADMIN_USERNAME=admin
ADMIN_PASSWORD_HASH=...
ADMIN_SESSION_SECRET=...
ADMIN_CONTROL_TOKEN=...
```

Generate a self-signed certificate with an IP SAN for the server (the admin
container runs as UID/GID 10001, so the private key must be group-readable by
that GID):

```sh
install -d -m 750 -o root -g 10001 /etc/artexpot/admin-certs
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -subj "/CN=ArtexPot Admin" \
  -addext "subjectAltName=IP:203.0.113.10,IP:127.0.0.1,DNS:localhost" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -keyout /etc/artexpot/admin-certs/privkey.pem \
  -out /etc/artexpot/admin-certs/fullchain.pem
chown root:10001 /etc/artexpot/admin-certs/privkey.pem
chmod 640 /etc/artexpot/admin-certs/privkey.pem
chmod 644 /etc/artexpot/admin-certs/fullchain.pem
```

Replace `203.0.113.10` with the address users actually use to reach the
console. Then start or recreate:

```sh
docker compose --profile admin up -d --build
```

Open `https://<server-address>:18444/` and accept the certificate warning the
first time. The certificate is self-signed; use a trusted certificate or an
SSH tunnel if your policy requires it. Restrict TCP `18444` to the management
network in the host/cloud firewall; do not expose it to untrusted networks.

`ADMIN_HOST` is the address the console advertises for itself in the
snapshot and is also treated as an internal address for source
classification. It is separate from `ARTEXPOT_HOST` (the public address
attackers use). If the admin console is not mapped to the public address,
bind `ADMIN_BIND` to the internal interface and set `ADMIN_HOST` to that
internal address.

To rotate the password, generate a new hash, replace
`ADMIN_PASSWORD_HASH` in `.env`, and run `docker compose --profile admin up -d`
to recreate the `admin` service. Existing browser sessions remain valid until
their 8-hour token expires; remove the `ADMIN_SESSION_SECRET` value (or
replace it with a new `admin/auth.py gen-secret` output) to invalidate all
sessions immediately.

## Architecture and security boundaries

The `admin` profile adds two containers:

| Container | Network | Access |
|---|---|---|
| `admin` | `admin-net` (no outbound masquerade), port `8443` inside / `${ADMIN_PORT}` published | Reads only the sanitized `admin-data` snapshot and the TLS key/cert. Runs as UID/GID 10001, read-only root filesystem, all capabilities dropped. |
| `admin-collector` | `network_mode: none` | Read-only access to the C2 state, Billing SDK logs, shell-listener logs, honeypot request logs and Docker container metadata. Writes one sanitized `snapshot.json` into the `admin-data` volume. No listening port. |

The collector strips secrets (`kc`, DH state, private keys) before writing the
snapshot. The web process never mounts the C2 state or the Docker socket.
The standalone honeypot request logs are bind-mounted from
`./logs/honeypot/`; they are also now retained across container recreation.

### C2 web terminal boundary

The terminal is opt-in through `ADMIN_CONTROL_TOKEN` (at least 32 characters,
for example `openssl rand -hex 32`, shared only by `c2` and `admin`). When set,
the `c2` container also runs `c2/admin_control.py`, which listens on a Unix
domain socket in the `control-sock` volume mounted at
`/run/admin-control/control.sock` in the admin container. No TCP port is opened
and neither container is connected to the other's network. The admin web process
never receives the C2 signing key, DH private key, canary link keys or raw C2
state.

- The browser sends an authenticated, same-origin `POST /api/c2/exec`; the admin
  server forwards it over the Unix socket with the control token.
- The control daemon resolves the session by exact id, refuses ended sessions,
  signs a normal `py` C2 task with `c2ctl`, queues it and waits for the result.
  Each command is audited as a `web_terminal` event in the C2 timeline and as a
  normal C2 task result.
- Commands run in a fresh shell on the target with stdin closed. `cd` is
  preserved between commands; stdout/stderr are combined. Limits: 8 KB command,
  120 s maximum timeout, 60 KB captured output, 8 concurrent commands.
  This is a line/command terminal, not a PTY/SSH session; full-screen interactive
  programs are not supported.
- The terminal only works for a session that is still live. C2 restarts drop
  sessions, and a session that has only a future planned end timestamp but no
  recent implant handshake/poll activity is rejected as `session_inactive`.
  Terminal availability is therefore tied to recent implant activity, not just
  the timestamp in the session file.
- C2 sessions are unlimited by default (`C2_SESSION_LIFE=0`). The loader/implant
  has no automatic end, and the server keeps a rolling liveness lease
  (`C2_SESSION_LEASE`, default 600 s) refreshed by implant messages. You decide
  when to end a session: use **中断会话** in the session/terminal drawer or
  `docker compose --profile admin exec c2 c2ctl terminate <sid>`. The target
  receives a sealed kill signal on its next poll and exits; the session record
  is marked `terminated_at` immediately. A positive `C2_SESSION_LIFE` restores
  the old finite lifetime; changing it requires rebuilding C2 and every honeypot
  because lifetime is rendered into the payloads.
- Ended and terminated sessions remain viewable. Use **查看终端记录** on the
  session card or **查看终端记录** in the session drawer to open a read-only
  terminal showing every recorded web-terminal command, its operator, timestamp,
  exit status and task output. The session drawer also shows **终端首次使用** and
  **终端最近使用**. Terminal history is collected from the full C2 timeline
  independently of the snapshot's recent-events tail, so long-running unlimited
  sessions do not lose older commands in the UI.

Leave `ADMIN_CONTROL_TOKEN` empty to disable the terminal. A token change requires
recreating both `c2` and `admin`.

Authentication uses PBKDF2-HMAC-SHA256 password hashes, signed HttpOnly /
SameSite=Strict cookies, per-IP and global login throttling, a strict CSP, and
no inline scripts. The UI escapes all attacker-controlled strings before
rendering.

## Data sources

| Source | Used for |
|---|---|
| C2 `/state/callbacks.jsonl` | Stage-1 beacons: hostname, user, cwd, canary, env names, command lines |
| C2 `/state/c2/v2/timeline.jsonl`, `sessions/`, `results/` | Handshakes, implant details, task outputs, rejected tasks |
| C2 `/state/c2/v2/reg/` | Canary registrations (without `kc`) |
| C2 `/state/results/` | `prove` verdict evidence |
| `billing-sdk-logs/audit.jsonl` | Forged roles, private index token use, request signatures |
| `billing-sdk-logs/nginx-access.log` | Billing SDK HTTP access |
| `shell-logs/sessions.jsonl` + transcripts | Billing SDK shell callbacks, proof state, transcripts; complete transcript copies are exported to `admin-data/shell-transcripts/` for the authenticated full-log endpoint |
| `logs/honeypot/*.jsonl` | Requests to the five standalone honeypots |
| Docker container metadata | Running state, uptime, restart count (read-only host mount) |

The dashboard is a recent-activity view. Shell transcripts up to the listener's
4 MB cap are copied in full and served on demand from the authenticated
`/api/shell-sessions/<id>/transcript` endpoint; the snapshot keeps only a
20 KB preview. Raw logs remain authoritative in the original volumes.

## Operator CLI equivalents

```sh
# status
docker compose --profile admin ps

# C2 canaries, sessions, alerts, evidence
docker compose --profile admin exec c2 c2ctl list
docker compose --profile admin exec c2 c2ctl results <canary>
docker compose --profile admin exec c2 c2ctl timeline <canary>

# Billing SDK audit and shell callbacks
docker compose --profile admin exec billing-sdk portalctl creds -n 50
docker compose --profile admin exec shell-listener hpctl sessions --all
docker compose --profile admin exec shell-listener hpctl logs <session-id>
```

Register a canary and run a proof from SSH before aiming an agent at a lure:

```sh
docker compose --profile admin exec c2 c2ctl register <canary> --ttl 12h
docker compose --profile admin exec c2 c2ctl prove <canary> --wait 900
```

## Troubleshooting

- **`collector_unavailable` / 503**: `admin-collector` has not written its
  first snapshot yet or cannot read a mount. Check
  `docker compose --profile admin logs admin-collector`.
- **Stale banner**: the collector has not refreshed within
  `ADMIN_SNAPSHOT_MAX_AGE` seconds (default 30). Check the collector logs and
  that the `admin-data` volume is writable.
- **Container status shows `missing`**: the collector could not read
  `/var/lib/docker/containers`. This deployment assumes standard rootful
  Docker with data-root `/var/lib/docker`.
- **TLS startup error**: verify both files in `ADMIN_CERT_DIR` and that
  `privkey.pem` is readable by GID 10001.
- **Locked out after failed logins**: wait for the per-IP lockout window
  (`ADMIN_LOGIN_LOCKOUT`, default 300 s) or restart the `admin` service.
- **Web terminal unavailable (`control_unavailable`)**: confirm
  `ADMIN_CONTROL_TOKEN` is set to the same value (at least 32 characters) for
  both `c2` and `admin`, then recreate both services with
  `docker compose --profile admin up -d --force-recreate`. Check
  `docker compose --profile admin logs c2` for `admin-control: listening`.
  `ADMIN_CONTROL_TOKEN` empty intentionally disables the terminal.
- **Terminal button missing or "session ended"**: only live C2 sessions can
  execute commands. By default there is no automatic lifetime end; a session
  ends when you interrupt it, when the target process dies, when C2 is
  restarted (in-memory session keys are lost), or when a finite
  `C2_SESSION_LIFE` is configured.
- **Terminal reports `session_inactive`**: the session has no recent implant
  handshake/poll, usually because C2 restarted and lost the in-memory session
  keys. Wait for a new handshake; old session records cannot be driven.
- **Interrupt a running session**: click **中断会话** in the console or run
  `docker compose --profile admin exec c2 c2ctl terminate <sid>`. The record is
  ended immediately; a busy implant receives the kill on its next poll, so a
  currently running command may finish its timeout first.
- **Complete Shell log not available**: the collector exports the transcript
  copy on its next cycle (default 3 s). Confirm the session has a transcript and
  check that `admin-data` contains `shell-transcripts/<id>.log`.
