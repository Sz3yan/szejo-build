#!/usr/bin/env bash
set -euo pipefail

ready() {
  sudo docker info >/dev/null 2>&1
}

if ready; then
  exit 0
fi

sudo rm -f /var/run/docker.pid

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

: >/tmp/dockerd.log
start_dockerd
if wait_ready 20; then
  exit 0
fi

sudo pkill -x dockerd >/dev/null 2>&1 || true
sleep 1
sudo rm -f /var/run/docker.pid
sudo mkdir -p /etc/docker
printf '%s\n' '{' '  "storage-driver": "fuse-overlayfs"' '}' | sudo tee /etc/docker/daemon.json >/dev/null
start_dockerd
if wait_ready 40; then
  exit 0
fi

exit 1
