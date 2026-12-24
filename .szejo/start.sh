#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

ready() {
  docker info >/dev/null 2>&1 || sudo -n docker info >/dev/null 2>&1
}

start_dockerd() {
  sudo dockerd >>/tmp/dockerd.log 2>&1 &
}

wait_ready() {
  local seconds="$1"
  local i
  for i in $(seq 1 "$seconds"); do
    if ready; then
      return 0
    fi
    sleep 1
  done
  return 1
}

ensure_docker() {
  if ready; then
    return 0
  fi

  sudo rm -f /var/run/docker.pid

  : >/tmp/dockerd.log
  start_dockerd
  if wait_ready 20; then
    return 0
  fi

  sudo pkill -x dockerd >/dev/null 2>&1 || true
  sleep 1
  sudo rm -f /var/run/docker.pid
  sudo mkdir -p /etc/docker
  printf '%s\n' '{' '  "storage-driver": "fuse-overlayfs"' '}' | sudo tee /etc/docker/daemon.json >/dev/null
  start_dockerd
  wait_ready 40
}

ensure_docker

if [ "${SZEJO_IN_START:-}" = 1 ]; then
  exit 0
fi

bash scripts/cloud-setup

if [ -f ../szejo-bot/scripts/cloud-setup ]; then
  bash ../szejo-bot/scripts/cloud-setup
  line="if [ -d '$root/.venv/bin' ]; then export PATH='$root/.venv/bin':\"\$PATH\"; fi"
  grep -qxF "$line" "$HOME/.bashrc" 2>/dev/null || echo "$line" >>"$HOME/.bashrc"
fi
