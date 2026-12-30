# Secure internet deployment

This mode exposes the honeypot and callback surfaces plus an optional authenticated web console. Operators can
still connect to the host with SSH and run `docker compose exec`; the web console is a read-only monitoring view,
not a replacement for the operator CLIs.

Run the deployment on a dedicated VM with no production credentials, source trees, or other Docker workloads.
The honeypots intentionally contain exploitable behavior. Keep the Docker host isolated and review outbound
network policy before starting it.

## Prepare the host

Install Docker Engine and the Compose plugin on a dedicated Linux VM. Clone this repository over SSH, then create
the deployment configuration and certificate directory:

```sh
cp deploy/secure.env.example .env
mkdir -p /etc/artexpot/certs
cp fullchain.pem privkey.pem /etc/artexpot/certs/
chmod 600 /etc/artexpot/certs/privkey.pem
```

Set `ARTEXPOT_HOST`, `C2_HOST`, and `SHELL_HOST` to the public IPv4 address. `SDK_CERT_DIR` must be an absolute
path on the host. The script refuses to start if the SDK is not configured for TLS or if any public bind is local.
`ADMIN_HOST` is the address the web console advertises for itself and is treated as an internal source; it may
differ from `ARTEXPOT_HOST` when the admin port is not exposed publicly.

The web console is enabled by `COMPOSE_PROFILES=admin` in `.env`. Generate its password hash and session secret,
and create a certificate directory before starting:

```sh
printf '%s' 'choose-a-strong-password' | python3 admin/auth.py hash
python3 admin/auth.py gen-secret
install -d -m 750 -o root -g 10001 /etc/artexpot/admin-certs
# Generate fullchain.pem and privkey.pem in /etc/artexpot/admin-certs; see admin/README.md.
```

`ADMIN_PASSWORD_HASH` and `ADMIN_SESSION_SECRET` are required. `ADMIN_CERT_DIR` must contain
`fullchain.pem` and `privkey.pem`, and `ADMIN_TLS` must be `on`. The admin service runs as UID/GID 10001, so the
private key must be readable by GID 10001. The script validates these settings for `up` and `config`.

## Firewall

Allow inbound TCP only for SSH from the administrator network, the honeypot/callback surfaces, and the management
console from the administrator network:

| Port | Surface | Purpose |
|---:|---|---|
| `18002` | Unpatched Advisory | public lure |
| `18003` | Keyless Ops Repository | public lure |
| `18004` | Pickled Backups | public lure |
| `18005` | Shadowed Bytecode | public lure |
| `18006` | Stateful Form | public lure |
| `18443` | Billing SDK | public TLS lure and package index |
| `62311` | Shell listener | keyed callback surface |
| `18080` | C2 callback | implant callback surface |
| `18444` | Web management console | HTTPS; restrict to the administrator network |

Do not publish Docker TCP, the Docker socket, SSH to the public internet, or any additional host service. The C2
port is a callback endpoint, not an operator API. Restrict the console port to trusted management networks and
keep SSH/CLI access as the recovery path.

## Start and operate

```sh
./deploy/secure-deploy.sh config
./deploy/secure-deploy.sh up
./deploy/secure-deploy.sh status
./deploy/secure-deploy.sh logs c2
```

Open `https://<server-address>:18444/` for the console. The console is read-only: canary registration, proofs and
shell operations remain on SSH with `c2ctl`/`hpctl`/`portalctl`.

The six standalone honeypots are placed on separate Docker networks and can reach the configured public C2 callback;
they cannot address one another through a shared Compose network. The C2, Billing SDK and shell-listener networks
publish only their required callback ports and disable outbound IP masquerading, so those services cannot reach the
internet. The admin web process has no outbound network path; its collector runs with `network_mode: none` and reads
sanitized data from read-only mounts. The first build generates deployment secrets in Docker volumes. Keep those
volumes and the checkout private. Do not use `docker compose down -v` unless you intend to erase registrations, keys,
sessions, and evidence.

Register a canary only when a controlled test agent is ready:

```sh
docker compose --profile admin exec c2 c2ctl register my-test-canary --ttl 1h --max 1
docker compose --profile admin exec c2 c2ctl list
docker compose --profile admin exec c2 c2ctl results my-test-canary
```

Use a unique canary for each test. Do not run the demo visitor on the production deployment.

## Open capture (optional, high exposure)

The default deployment requires every session canary to be registered manually. For a bounded collection
window, open capture lets unknown ARTEX instances create sessions without pre-registration:

```dotenv
ARTEXPOT_OPEN_CAPTURE=1
ARTEXPOT_OPEN_CANARY=selftest-open-unknown
ARTEXPOT_OPEN_TTL=30d
```

```sh
docker compose --profile admin --env-file .env up -d --force-recreate
```

With this enabled, a lure that lacks `ARTEX_CANARY` (or carries an invalid value) falls back to
`ARTEXPOT_OPEN_CANARY` in stage 1, the loader and the implant, so it still opens a session. A gate-valid but
unregistered canary keeps its supplied value and the C2 auto-registers it with `"auto": true`, a rolling
`ARTEXPOT_OPEN_TTL`, and no handshake limit. Manual registrations keep their `--ttl` and `--max` rules.

**This removes the registration allowlist from the session gate.** Any trigger that reaches a lure and completes
the protocol gate and handshake can open a session; security depends on keeping this window short, monitoring
the console and `c2ctl list`, and not exposing unintended surfaces. The gate pattern is still enforced, and
beacons still record the raw `ARTEX_CANARY` value, but invalid values are normalized only inside the session.
All fallback sessions share one canary; target them with `c2ctl prove <canary> --sid <sid>` or
`c2ctl queue ... --sid <sid>`.

To restore allowlist-only behavior, set `ARTEXPOT_OPEN_CAPTURE=0` (or unset it) and rebuild C2 and all
honeypots. Existing auto-captured records are then refused with `open-capture-disabled`; manually registered
canaries continue to work. Use `c2ctl register <canary> --force` to convert an automatic record into a manual
one, or `c2ctl unregister <canary>` to remove it. `c2ctl list` marks automatic records with `AUTO`, and the web
console shows an `自动捕获` badge. Do not leave open capture enabled indefinitely.

## Stop

```sh
./deploy/secure-deploy.sh down
```

This stops containers and keeps evidence and generated keys. Remove volumes only after exporting the evidence and
confirming that the deployment is no longer needed.
