#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="/tmp/delegbench-dev"
API_PID_FILE="$STATE_DIR/api.pid"
UI_PID_FILE="$STATE_DIR/ui.pid"
API_LOG="$STATE_DIR/api.log"
UI_LOG="$STATE_DIR/ui.log"
API_PORT=8000
UI_PORT=5173

mkdir -p "$STATE_DIR"

is_running() {
  local pid_file="$1"
  if [[ ! -f "$pid_file" ]]; then
    return 1
  fi
  local pid
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

port_pids() {
  local port="$1"
  lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true
}

stop_process() {
  local name="$1"
  local pid_file="$2"
  local port="$3"
  local stopped=0

  if is_running "$pid_file"; then
    local pid
    pid="$(cat "$pid_file")"
    kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
    for _ in {1..20}; do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 -- "-$pid" 2>/dev/null || kill -9 "$pid" 2>/dev/null || true
    fi
    stopped=1
  fi
  rm -f "$pid_file"

  local extra
  extra="$(port_pids "$port")"
  if [[ -n "$extra" ]]; then
    echo "$extra" | xargs kill 2>/dev/null || true
    sleep 0.2
    extra="$(port_pids "$port")"
    if [[ -n "$extra" ]]; then
      echo "$extra" | xargs kill -9 2>/dev/null || true
    fi
    stopped=1
  fi

  if [[ "$stopped" -eq 1 ]]; then
    echo "Stopped $name (port $port)"
  else
    echo "$name was not running"
  fi
}

start_api() {
  if is_running "$API_PID_FILE" || [[ -n "$(port_pids "$API_PORT")" ]]; then
    echo "Backend already running on http://127.0.0.1:$API_PORT"
    return 0
  fi
  cd "$ROOT_DIR"
  nohup uv run uvicorn delegbench.api.app:app --port "$API_PORT" --reload >"$API_LOG" 2>&1 &
  echo $! >"$API_PID_FILE"
  echo "Starting backend on http://127.0.0.1:$API_PORT (log: $API_LOG)"
}

start_ui() {
  if is_running "$UI_PID_FILE" || [[ -n "$(port_pids "$UI_PORT")" ]]; then
    echo "Frontend already running on http://localhost:$UI_PORT"
    return 0
  fi
  cd "$ROOT_DIR"
  nohup pnpm -C ui dev >"$UI_LOG" 2>&1 &
  echo $! >"$UI_PID_FILE"
  echo "Starting frontend on http://localhost:$UI_PORT (log: $UI_LOG)"
}

wait_for_port() {
  local name="$1"
  local port="$2"
  local log_file="$3"
  for _ in {1..40}; do
    if [[ -n "$(port_pids "$port")" ]]; then
      echo "  ✓ $name ready on port $port"
      return 0
    fi
    sleep 0.25
  done
  echo "  ✗ $name did not open port $port in time. Check $log_file"
  return 1
}

cmd_start() {
  start_api
  start_ui
  wait_for_port "Backend" "$API_PORT" "$API_LOG" || true
  wait_for_port "Frontend" "$UI_PORT" "$UI_LOG" || true
  echo ""
  echo "Backend:  http://127.0.0.1:$API_PORT"
  echo "Frontend: http://localhost:$UI_PORT"
}

cmd_stop() {
  stop_process "Frontend" "$UI_PID_FILE" "$UI_PORT"
  stop_process "Backend" "$API_PID_FILE" "$API_PORT"
}

cmd_status() {
  local api_pids ui_pids
  api_pids="$(port_pids "$API_PORT")"
  ui_pids="$(port_pids "$UI_PORT")"
  if [[ -n "$api_pids" ]]; then
    echo "Backend:  RUNNING (port $API_PORT, pid: $(echo "$api_pids" | tr '\n' ' ')) -> http://127.0.0.1:$API_PORT"
  else
    echo "Backend:  STOPPED"
  fi
  if [[ -n "$ui_pids" ]]; then
    echo "Frontend: RUNNING (port $UI_PORT, pid: $(echo "$ui_pids" | tr '\n' ' ')) -> http://localhost:$UI_PORT"
  else
    echo "Frontend: STOPPED"
  fi
}

cmd_logs() {
  touch "$API_LOG" "$UI_LOG"
  tail -f "$API_LOG" "$UI_LOG"
}

case "${1:-}" in
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart)
    cmd_stop
    cmd_start
    ;;
  status) cmd_status ;;
  logs) cmd_logs ;;
  *)
    echo "Usage: ./scripts/dev.sh {start|stop|restart|status|logs}"
    exit 1
    ;;
esac
