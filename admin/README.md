# Web management console

ArtexPot ships with an optional, authenticated web console for monitoring the
honeypots and reviewing attacker activity. It is a read-only operations view:
it never starts/stops services, registers canaries, queues tasks, or opens
shells. Those actions remain on the operator CLIs (`c2ctl`, `hpctl`,
`portalctl`) over SSH.

## Views

| View | What it shows |
|---|---|
| 概览 | Honeypot/C2 availability, active sessions, attack sources, beacons, latest events |
| 运行状态 | All six honeypots, C2 and the shell listener: container status, port, uptime, requests, last activity |
| 攻击来源 | Source IPs with scope, services touched, events, beacons, sessions, audit hits and user agents |
| 会话与结果 | C2 attacker sessions (host, user, process chain, beacons, task results), Billing SDK shell sessions and transcripts, proof evidence; automatic canary registrations are labelled `自动捕获` |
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
`ADMIN_SESSION_SECRET`, then start the optional profile:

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
| `shell-logs/sessions.jsonl` + transcripts | Billing SDK shell callbacks, proof state, transcripts |
| `logs/honeypot/*.jsonl` | Requests to the five standalone honeypots |
| Docker container metadata | Running state, uptime, restart count (read-only host mount) |

The dashboard is a recent-activity view. Raw logs remain authoritative and
complete in the original volumes; use the operator CLIs and evidence files for
full exports.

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
