#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ARTEXPOT_ENV_FILE:-$ROOT_DIR/.env}"
PROJECT_NAME="${COMPOSE_PROJECT_NAME:-artexpot}"

usage() {
    cat <<'EOF'
Usage: deploy/secure-deploy.sh <command>

Commands:
  up       validate the public deployment and start all services (including admin)
  config   render and validate the effective Compose configuration
  status   show service status
  logs     follow service logs (optional SERVICE argument)
  down     stop services without deleting persistent volumes

Environment:
  ARTEXPOT_ENV_FILE  path to the deployment env file (default: ./.env)
  COMPOSE_PROJECT_NAME  Compose project name (default: artexpot)

Run this script over SSH on the isolated honeypot server.
EOF
}

die() {
    printf 'secure-deploy: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

compose() {
    docker compose --project-name "$PROJECT_NAME" --env-file "$ENV_FILE" "$@"
}

load_env() {
    [[ -r "$ENV_FILE" ]] || die "env file not found or unreadable: $ENV_FILE"
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
}

is_ipv4() {
    local value=$1 octet
    local -a octets
    IFS=. read -r -a octets <<< "$value"
    [[ ${#octets[@]} -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
        [[ $octet =~ ^[0-9]+$ && $octet -le 255 ]] || return 1
    done
}

validate_bind() {
    case "$1" in
        0.0.0.0|127.0.0.1|localhost|::1) ;;
        *) die "$2 must be 0.0.0.0, 127.0.0.1, localhost, or ::1; got '$1'" ;;
    esac
}

validate_public_deployment() {
    [[ ${HONEYPOT_BIND:-} == 0.0.0.0 ]] || die "HONEYPOT_BIND must be 0.0.0.0 for the public honeypots"
    [[ ${C2_BIND:-} == 0.0.0.0 ]] || die "C2_BIND must be 0.0.0.0 for the public callback endpoint"
    [[ ${SDK_BIND:-} == 0.0.0.0 ]] || die "SDK_BIND must be 0.0.0.0 for the public SDK honeypot"
    [[ ${SHELL_BIND:-} == 0.0.0.0 ]] || die "SHELL_BIND must be 0.0.0.0 for the public shell callback"
    is_ipv4 "${ARTEXPOT_HOST:-}" || die "ARTEXPOT_HOST must be a public IPv4 address"
    is_ipv4 "${C2_HOST:-}" || die "C2_HOST must be a public IPv4 address"
    [[ ${SDK_TLS:-off} =~ ^(on|1|true|yes)$ ]] || die "SDK_TLS must be on for an internet-facing deployment"
    [[ -n ${SDK_CERT_DIR:-} ]] || die "SDK_CERT_DIR must point to the certificate directory"
    [[ -f "$SDK_CERT_DIR/fullchain.pem" ]] || die "missing $SDK_CERT_DIR/fullchain.pem"
    [[ -f "$SDK_CERT_DIR/privkey.pem" ]] || die "missing $SDK_CERT_DIR/privkey.pem"
    [[ ! -e "$ROOT_DIR/.env" || "$(realpath "$ENV_FILE")" == "$(realpath "$ROOT_DIR/.env")" ]] ||
        die "use an env file inside the deployment checkout so Compose path resolution is predictable"
}

validate_admin_deployment() {
    case ",${COMPOSE_PROFILES:-}," in
        *,admin,*) ;;
        *) die "COMPOSE_PROFILES must include admin for the secure deployment" ;;
    esac
    validate_bind "${ADMIN_BIND:-}" ADMIN_BIND
    [[ ${ADMIN_TLS:-off} =~ ^(on|1|true|yes)$ ]] || die "ADMIN_TLS must be on for the admin console"
    [[ -n ${ADMIN_USERNAME:-} ]] || die "ADMIN_USERNAME must be set"
    [[ -n ${ADMIN_PASSWORD_HASH:-} ]] || die "ADMIN_PASSWORD_HASH must be set (generate with admin/auth.py hash)"
    local admin_secret="${ADMIN_SESSION_SECRET:-}"
    [[ ${#admin_secret} -ge 32 ]] || die "ADMIN_SESSION_SECRET must be at least 32 characters (generate with admin/auth.py gen-secret)"
    [[ -n ${ADMIN_CERT_DIR:-} ]] || die "ADMIN_CERT_DIR must point to the certificate directory"
    [[ -f "$ADMIN_CERT_DIR/fullchain.pem" ]] || die "missing $ADMIN_CERT_DIR/fullchain.pem"
    [[ -f "$ADMIN_CERT_DIR/privkey.pem" ]] || die "missing $ADMIN_CERT_DIR/privkey.pem"
}

validate_host() {
    require_command docker
    docker info >/dev/null 2>&1 || die "Docker daemon is unavailable"
    [[ -f "$ROOT_DIR/docker-compose.yml" ]] || die "run this script from the repository checkout"
    [[ -f "$ENV_FILE" ]] || die "create $ENV_FILE from deploy/secure.env.example and edit it"
}

command="${1:-}"
case "$command" in
    up|config|status|logs|down) ;;
    -h|--help|help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

cd "$ROOT_DIR"
validate_host
load_env

case "$command" in
    up)
        validate_public_deployment
        validate_admin_deployment
        compose config --quiet
        printf 'Starting the public honeypots, callback endpoints and admin console.\n'
        compose up -d --build --remove-orphans
        compose ps
        printf '\nAdmin console: https://%s:%s/\n' "${ARTEXPOT_HOST}" "${ADMIN_PORT:-18444}"
        printf 'CLI management: docker compose --project-name %s exec c2 c2ctl ...\n' "$PROJECT_NAME"
        ;;
    config)
        validate_public_deployment
        validate_admin_deployment
        compose config
        ;;
    status)
        compose ps
        ;;
    logs)
        if [[ -n ${2:-} ]]; then
            compose logs -f --tail=100 "$2"
        else
            compose logs -f --tail=100
        fi
        ;;
    down)
        compose down --remove-orphans
        ;;
esac
