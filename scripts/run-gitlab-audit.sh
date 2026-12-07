#!/usr/bin/env bash
#
# Start the GitLab audit lab and the SentinelCI dashboard.
#
# Usage:
#   ./scripts/run-gitlab-audit.sh host     # Start GitLab + bridge + dashboard on :3000
#   ./scripts/run-gitlab-audit.sh docker   # Start GitLab + bridge + dashboard container on :3001
#   ./scripts/run-gitlab-audit.sh all      # Start both dashboard modes
#   ./scripts/run-gitlab-audit.sh stop     # Stop bridge, host dev server and dashboard container
#
# Environment overrides:
#   HOST_DASHBOARD_PORT=3000
#   DOCKER_DASHBOARD_PORT=3001
#   SCAN_BRIDGE_PORT=8787
#   SCAN_TOKEN=sentinelci-gitlab-scan
#   WAIT_FOR_GITLAB=1
#   GITLAB_WAIT_SECONDS=300
#   SKIP_DASHBOARD_BUILD=0
#   GITLAB_URL=https://localhost:8443              # GitLab HTTPS endpoint
#   GITLAB_REGISTRY_URL=https://localhost:5050     # registry HTTPS endpoint
#   GITLAB_TLS_TARGET=https://gitlab.example:443   # optional override for testssl/sslyze
#   GITLAB_SCAN_TIMEOUT_MS=0                      # 0 = wait for the full audit
#
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DASH_DIR="$ROOT_DIR/sentinelci-devsecops-audit-dashboard"
BRIDGE_PID_FILE="$DASH_DIR/.gitlab-scan-bridge.pid"
BRIDGE_LOG="$DASH_DIR/.gitlab-scan-bridge.log"
HOST_PID_FILE="$DASH_DIR/.dashboard-host.pid"
HOST_LOG="$DASH_DIR/.dashboard-host.log"
PAUSED_CONTAINERS_FILE="$DASH_DIR/.gitlab-audit-paused-containers"
DOCKER_CONTAINER="sentinelci-dashboard"
DOCKER_IMAGE="sentinelci-dashboard:latest"

MODE="${1:-all}"
HOST_DASHBOARD_PORT="${HOST_DASHBOARD_PORT:-3000}"
DOCKER_DASHBOARD_PORT="${DOCKER_DASHBOARD_PORT:-3001}"
SCAN_BRIDGE_PORT="${SCAN_BRIDGE_PORT:-8787}"
SCAN_TOKEN="${SCAN_TOKEN:-sentinelci-gitlab-scan}"
WAIT_FOR_GITLAB="${WAIT_FOR_GITLAB:-1}"
GITLAB_WAIT_SECONDS="${GITLAB_WAIT_SECONDS:-300}"
SKIP_DASHBOARD_BUILD="${SKIP_DASHBOARD_BUILD:-0}"
AUTO_STOP_PORT_CONFLICT="${AUTO_STOP_PORT_CONFLICT:-0}"
# Use 127.0.0.1 rather than localhost: localhost can resolve to ::1, where
# GitLab is not bound, causing false "connection refused" from whatweb/nikto.
GITLAB_URL="${GITLAB_URL:-https://127.0.0.1:8443}"
GITLAB_REGISTRY_URL="${GITLAB_REGISTRY_URL:-https://127.0.0.1:5050}"

export SCAN_TOKEN GITLAB_URL GITLAB_REGISTRY_URL
if [ -n "${GITLAB_TLS_TARGET:-}" ]; then
  export GITLAB_TLS_TARGET
fi

usage() {
  cat <<'EOF'
Usage:
  ./scripts/run-gitlab-audit.sh host     # Start GitLab + bridge + dashboard on :3000
  ./scripts/run-gitlab-audit.sh docker   # Start GitLab + bridge + dashboard container on :3001
  ./scripts/run-gitlab-audit.sh all      # Start both dashboard modes
  ./scripts/run-gitlab-audit.sh stop     # Stop bridge, host dev server and dashboard container

Environment overrides:
  HOST_DASHBOARD_PORT=3000
  DOCKER_DASHBOARD_PORT=3001
  SCAN_BRIDGE_PORT=8787
  SCAN_TOKEN=sentinelci-gitlab-scan
  WAIT_FOR_GITLAB=1
  GITLAB_WAIT_SECONDS=300
  SKIP_DASHBOARD_BUILD=0
  AUTO_STOP_PORT_CONFLICT=0   # 1 = stop a conflicting Docker container and restore it on stop
  GITLAB_URL=https://localhost:8443              # GitLab HTTPS endpoint
  GITLAB_REGISTRY_URL=https://localhost:5050     # registry HTTPS endpoint
  GITLAB_TLS_TARGET=https://gitlab.example:443   # optional override for testssl/sslyze
  GITLAB_SCAN_TIMEOUT_MS=0                      # 0 = wait for the full audit
EOF
}

log() {
  printf '[gitlab-audit] %s\n' "$*"
}

die() {
  printf '[gitlab-audit] ERROR: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "missing command: $1"
}

port_open() {
  curl -fsS --max-time 2 "http://127.0.0.1:$1" >/dev/null 2>&1
}

wait_for_url() {
  local url="$1"
  local label="$2"
  local seconds="${3:-60}"
  local elapsed=0

  log "Waiting for $label at $url ..."
  while [ "$elapsed" -lt "$seconds" ]; do
    if curl -kfsS --max-time 3 "$url" >/dev/null 2>&1; then
      log "$label is ready: $url"
      return 0
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done

  log "WARNING: $label did not become ready within ${seconds}s"
  return 1
}

ensure_dashboard_deps() {
  if [ ! -d "$DASH_DIR/node_modules" ]; then
    log "Installing dashboard dependencies ..."
    (cd "$DASH_DIR" && npm install)
  fi
}

port_in_use() {
  ss -ltn 2>/dev/null | awk 'NR > 1 { print $4 }' | grep -qE "[:.]${1}$"
}

find_container_on_port() {
  local port="$1"
  local name

  name="$(docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null | awk -v needle=":$port->" 'index($0, needle) { split($0, a, "|"); print a[1]; exit }')"
  if [ -n "$name" ]; then
    printf '%s\n' "$name"
    return 0
  fi

  # Host-network containers do not publish ports, so inspect their command.
  for c in $(docker ps -q 2>/dev/null); do
    local network cmd
    network="$(docker inspect "$c" --format '{{.HostConfig.NetworkMode}}' 2>/dev/null || true)"
    [ "$network" = "host" ] || continue
    cmd="$(docker inspect "$c" --format '{{json .Config.Cmd}} {{json .Config.Entrypoint}}' 2>/dev/null || true)"
    case "$cmd" in
      *"$port"*)
        docker inspect "$c" --format '{{.Name}}' | sed 's#^/##'
        return 0
        ;;
    esac
  done
}

restart_paused_containers() {
  [ -f "$PAUSED_CONTAINERS_FILE" ] || return 0

  log "Restarting containers paused for the GitLab audit ..."
  sort -u "$PAUSED_CONTAINERS_FILE" | while IFS= read -r container; do
    [ -n "$container" ] || continue
    if docker start "$container" >/dev/null 2>&1; then
      log "Restarted $container"
    else
      log "WARNING: could not restart $container"
    fi
  done
  rm -f "$PAUSED_CONTAINERS_FILE"
}

check_gitlab_ports() {
  need ss

  local spec port label container
  local gitlab_container=""
  gitlab_container="$(cd "$ROOT_DIR" && docker compose ps -q gitlab 2>/dev/null | head -n1)"
  if [ -n "$gitlab_container" ]; then
    gitlab_container="$(docker inspect "$gitlab_container" --format '{{.Name}}' 2>/dev/null | sed 's#^/##')"
  fi

  for spec in "8443:GitLab HTTPS" "5050:GitLab registry HTTPS"; do
    port="${spec%%:*}"
    label="${spec#*:}"

    if ! port_in_use "$port"; then
      continue
    fi

    container="$(find_container_on_port "$port")"
    if [ -n "$container" ] && [ "$container" = "$gitlab_container" ]; then
      log "Port $port ($label) is already served by the GitLab container ($container); reusing it."
      continue
    fi
    if [ -n "$container" ]; then
      log "Port $port ($label) is already used by container: $container"
      if [ "$AUTO_STOP_PORT_CONFLICT" = "1" ]; then
        log "Stopping $container temporarily so GitLab can bind port $port ..."
        docker stop "$container" >/dev/null
        printf '%s\n' "$container" >>"$PAUSED_CONTAINERS_FILE"
      else
        die "Port $port is busy. Run: docker stop $container   or rerun with AUTO_STOP_PORT_CONFLICT=1"
      fi
    else
      die "Port $port ($label) is in use by a non-Docker process. Inspect with: ss -ltnp 'sport = :$port'"
    fi
  done
}

start_gitlab() {
  need docker
  need curl

  check_gitlab_ports

  if [ ! -s "$ROOT_DIR/gitlab/config/ssl/gitlab.local.crt" ]; then
    "$ROOT_DIR/scripts/generate-gitlab-tls.sh"
  fi

  log "Starting GitLab, registry and GitLab Runner ..."
  (cd "$ROOT_DIR" && docker compose up -d gitlab docker gitlab-runner)

  if [ "$WAIT_FOR_GITLAB" = "1" ]; then
    if ! wait_for_url "${GITLAB_URL:-https://127.0.0.1:8443}/users/sign_in" "GitLab" "$GITLAB_WAIT_SECONDS"; then
      log "Continuing without a ready GitLab. Live HTTP checks may fail; inspect:"
      log "  docker compose logs -f gitlab"
    fi
  fi
}

start_bridge() {
  local bind_host="${1:-127.0.0.1}"
  need node

  if curl -fsS --max-time 2 "http://127.0.0.1:$SCAN_BRIDGE_PORT/health" >/dev/null 2>&1; then
    if [ "$bind_host" = "0.0.0.0" ] && [ -f "$BRIDGE_PID_FILE" ]; then
      log "Restarting scan bridge so Docker can reach it on 0.0.0.0 ..."
      stop_bridge
    else
      log "Scan bridge is already running on :$SCAN_BRIDGE_PORT"
      return 0
    fi
  fi

  if [ -f "$BRIDGE_PID_FILE" ]; then
    local old_pid
    old_pid="$(cat "$BRIDGE_PID_FILE" 2>/dev/null || true)"
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
      log "Stopping stale scan bridge PID $old_pid"
      kill "$old_pid" 2>/dev/null || true
    fi
  fi

  log "Starting scan bridge on $bind_host:$SCAN_BRIDGE_PORT ..."
  (
    cd "$DASH_DIR"
    SCAN_BRIDGE_HOST="$bind_host" SCAN_BRIDGE_PORT="$SCAN_BRIDGE_PORT" SCAN_TOKEN="$SCAN_TOKEN" \
      GITLAB_URL="$GITLAB_URL" GITLAB_REGISTRY_URL="$GITLAB_REGISTRY_URL" \
      nohup node scripts/gitlab-scan-bridge.js >"$BRIDGE_LOG" 2>&1 &
    echo $! >"$BRIDGE_PID_FILE"
  )

  if ! wait_for_url "http://127.0.0.1:$SCAN_BRIDGE_PORT/health" "scan bridge" 30; then
    tail -n 40 "$BRIDGE_LOG" 2>/dev/null || true
    die "scan bridge failed to start"
  fi

  if [ "$bind_host" = "0.0.0.0" ]; then
    log "Bridge is listening on all interfaces so the container can reach it."
    log "It still requires the scan token; do not expose port $SCAN_BRIDGE_PORT publicly."
  fi
}

start_host_foreground() {
  ensure_dashboard_deps

  log "Starting host dashboard on http://localhost:$HOST_DASHBOARD_PORT ..."
  trap 'stop_bridge; restart_paused_containers' EXIT INT TERM
  (cd "$DASH_DIR" && npm run dev -- -p "$HOST_DASHBOARD_PORT")
}

start_host_background() {
  ensure_dashboard_deps

  if port_open "$HOST_DASHBOARD_PORT"; then
    log "Port $HOST_DASHBOARD_PORT is already serving; leaving it running"
    return 0
  fi

  log "Starting host dashboard in background on :$HOST_DASHBOARD_PORT ..."
  (
    cd "$DASH_DIR"
    nohup node node_modules/next/dist/bin/next dev -p "$HOST_DASHBOARD_PORT" \
      >"$HOST_LOG" 2>&1 &
    echo $! >"$HOST_PID_FILE"
  )

  if ! wait_for_url "http://127.0.0.1:$HOST_DASHBOARD_PORT" "host dashboard" 90; then
    tail -n 40 "$HOST_LOG" 2>/dev/null || true
    die "host dashboard failed to start"
  fi
}

start_docker_dashboard() {
  need docker

  if [ "$SKIP_DASHBOARD_BUILD" != "1" ]; then
    log "Building dashboard image $DOCKER_IMAGE ..."
    docker build -t "$DOCKER_IMAGE" "$DASH_DIR"
  fi

  log "Replacing container $DOCKER_CONTAINER ..."
  docker rm -f "$DOCKER_CONTAINER" >/dev/null 2>&1 || true

  log "Starting dashboard container on http://localhost:$DOCKER_DASHBOARD_PORT ..."
  # Host networking is required because this host blocks container -> host loopback.
  # The bridge stays bound to 127.0.0.1 and still requires SCAN_TOKEN.
  docker run -d --name "$DOCKER_CONTAINER" \
    --network host \
    -v "$DASH_DIR/data:/app/data" \
    -e PORT="$DOCKER_DASHBOARD_PORT" \
    -e GITLAB_SCAN_BRIDGE_URL="http://127.0.0.1:$SCAN_BRIDGE_PORT" \
    -e SCAN_TOKEN="$SCAN_TOKEN" \
    "$DOCKER_IMAGE" npm start -- -p "$DOCKER_DASHBOARD_PORT" >/dev/null

  if ! wait_for_url "http://127.0.0.1:$DOCKER_DASHBOARD_PORT" "dashboard container" 90; then
    docker logs --tail 60 "$DOCKER_CONTAINER" 2>&1 || true
    die "dashboard container failed to start"
  fi
}

stop_bridge() {
  if [ -f "$BRIDGE_PID_FILE" ]; then
    local pid
    pid="$(cat "$BRIDGE_PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      log "Stopping scan bridge PID $pid"
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$BRIDGE_PID_FILE"
  fi
}

stop_host() {
  if [ -f "$HOST_PID_FILE" ]; then
    local pid
    pid="$(cat "$HOST_PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      log "Stopping host dashboard PID $pid"
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$HOST_PID_FILE"
  fi
}

stop_docker() {
  if docker inspect "$DOCKER_CONTAINER" >/dev/null 2>&1; then
    log "Removing dashboard container $DOCKER_CONTAINER"
    docker rm -f "$DOCKER_CONTAINER" >/dev/null 2>&1 || true
  fi
}

print_summary() {
  local host_line=""
  local docker_line=""

  if [ "$MODE" = "host" ] || [ "$MODE" = "all" ]; then
    host_line="  Host dashboard:      http://localhost:$HOST_DASHBOARD_PORT"
  fi
  if [ "$MODE" = "docker" ] || [ "$MODE" = "all" ]; then
    docker_line="  Docker dashboard:    http://localhost:$DOCKER_DASHBOARD_PORT"
  fi

  cat <<EOF

[gitlab-audit] Ready.

  GitLab:              https://localhost:8443
  GitLab registry:     https://localhost:5050
$host_line
$docker_line
  Scan bridge health:  http://127.0.0.1:$SCAN_BRIDGE_PORT/health

  Reports:             $ROOT_DIR/reports/gitlab/

  Login credentials:   $DASH_DIR/data/.initial-admin-password

  Use the "GitLab Audit" item in the sidebar, then click "Run GitLab Audit".

  Stop everything with:
    ./scripts/run-gitlab-audit.sh stop

EOF
}

case "$MODE" in
  host)
    start_gitlab
    start_bridge 127.0.0.1
    print_summary
    start_host_foreground
    ;;
  docker)
    start_gitlab
    start_bridge 127.0.0.1
    start_docker_dashboard
    print_summary
    ;;
  all)
    start_gitlab
    start_bridge 127.0.0.1
    start_host_background
    start_docker_dashboard
    print_summary
    ;;
  stop)
    stop_host
    stop_bridge
    stop_docker
    restart_paused_containers
    log "Stopped."
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    die "unknown mode '$MODE'. Use: host | docker | all | stop"
    ;;
esac
