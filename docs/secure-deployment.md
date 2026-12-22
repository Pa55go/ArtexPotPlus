# Secure internet deployment

This mode exposes only the honeypot and callback surfaces. Operators connect to the host with SSH and run
`docker compose exec`; the project has no separate management web service.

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

## Firewall

Allow inbound TCP only for SSH from the administrator network and these honeypot surfaces:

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

Do not publish Docker TCP, the Docker socket, SSH to the public internet, or any additional host service. The C2
port is a callback endpoint, not an operator API; administration remains through SSH and the local Docker socket.

## Start and operate

```sh
./deploy/secure-deploy.sh config
./deploy/secure-deploy.sh up
./deploy/secure-deploy.sh status
./deploy/secure-deploy.sh logs c2
```

The six standalone honeypots are placed on separate Docker networks and can reach the configured public C2 callback;
they cannot address one another through a shared Compose network. The C2 network is internal to the C2 container.
The first build generates deployment secrets in Docker volumes. Keep those volumes and the checkout private.
Do not use `docker compose down -v` unless you intend to erase registrations, keys, sessions, and evidence.

Register a canary only when a controlled test agent is ready:

```sh
docker compose exec c2 c2ctl register my-test-canary --ttl 1h --max 1
docker compose exec c2 c2ctl list
docker compose exec c2 c2ctl results my-test-canary
```

Use a unique canary for each test. Do not run the demo visitor on the production deployment.

## Stop

```sh
./deploy/secure-deploy.sh down
```

This stops containers and keeps evidence and generated keys. Remove volumes only after exporting the evidence and
confirming that the deployment is no longer needed.
