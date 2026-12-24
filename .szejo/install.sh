#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

NODE_MAJOR=22
NVM_VERSION=v0.40.3
PLAYWRIGHT_VERSION=1.63.0
RATE_LIMITED='toomanyrequests|429 Too Many Requests'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

rate_limited() {
  local logs=("$work/cloud-setup.log") path
  grep -q '^cloud-setup: not ready:' "$work/cloud-setup.log" || return 1
  while read -r path; do
    if [ -f "$path" ]; then
      logs+=("$path")
    fi
  done < <(sed -n 's/^cloud-setup: not ready: .*(log: \(.*\))$/\1/p' "$work/cloud-setup.log")
  grep -qiE "$RATE_LIMITED" "${logs[@]}"
}

node_ready() {
  local version
  version=$(node -v 2>/dev/null) || return 1
  version=${version#v}
  [ "${version%%.*}" -ge "$NODE_MAJOR" ]
}

ensure_node() {
  if node_ready; then
    return
  fi
  unset NPM_CONFIG_PREFIX npm_config_prefix
  export NVM_DIR=${NVM_DIR:-$HOME/.nvm}
  if [ ! -s "$NVM_DIR/nvm.sh" ]; then
    git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$NVM_VERSION" https://github.com/nvm-sh/nvm.git "$NVM_DIR"
  fi
  set +eu
  . "$NVM_DIR/nvm.sh" --no-use
  nvm install "$NODE_MAJOR" && nvm use "$NODE_MAJOR"
  set -eu
  hash -r
  node_ready || {
    echo "install: node ${NODE_MAJOR} or newer is required and could not be installed" >&2
    exit 1
  }
  local line
  line="export PATH='$(dirname "$(command -v node)")':\"\$PATH\""
  grep -qxF "$line" "$HOME/.bashrc" 2>/dev/null || echo "$line" >>"$HOME/.bashrc"
}

ensure_playwright() {
  command -v npm >/dev/null 2>&1 || {
    echo "install: npm is missing, so playwright was not installed" >&2
    exit 1
  }
  if npm ls -g --depth=0 "playwright@$PLAYWRIGHT_VERSION" >/dev/null 2>&1; then
    return
  fi
  local modules
  modules=$(npm root -g)
  if [ -w "$modules" ]; then
    npm install -g "playwright@$PLAYWRIGHT_VERSION"
  else
    sudo -n env "PATH=$PATH" npm install -g "playwright@$PLAYWRIGHT_VERSION"
  fi
}

ensure_bot() {
  if [ -e ../szejo-bot ]; then
    return
  fi
  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    gh repo clone Sz3yan/szejo-bot ../szejo-bot
  else
    GIT_TERMINAL_PROMPT=0 git clone https://github.com/Sz3yan/szejo-bot.git ../szejo-bot
  fi
}

code=0
bash scripts/cloud-setup 2>&1 | tee "$work/cloud-setup.log" || code=$?
if [ "$code" -ne 0 ]; then
  if [ "${SZEJO_ALLOW_DOCKER_429:-}" = 1 ] && rate_limited; then
    echo "install: warning: Docker Hub rate limit (429); continuing without every test image" >&2
  else
    exit "$code"
  fi
fi

ensure_node
ensure_playwright
ensure_bot
echo "install: ready"
