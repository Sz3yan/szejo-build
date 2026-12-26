#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

NODE_MAJOR=22
NVM_VERSION=v0.40.3
PLAYWRIGHT_VERSION=1.63.0

sudo_cmd=()
[ "$(id -u)" = 0 ] || sudo_cmd=(sudo -n)

ensure_fetch_tools() {
  if command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
    return
  fi
  "${sudo_cmd[@]}" apt-get update -qq
  "${sudo_cmd[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates curl tar
}

only_ours_can_write() {
  local path=$1 me info owner mode
  me=$(id -u)
  while :; do
    info=$(stat -c '%u %a' -- "$path" 2>/dev/null) || info=$(stat -f '%u %Lp' -- "$path") || return 1
    read -r owner mode <<<"$info"
    if [ "$owner" != 0 ] && [ "$owner" != "$me" ]; then
      return 1
    fi
    if ((8#$mode & 8#022)); then
      return 1
    fi
    [ "$path" != / ] || return 0
    path=$(dirname -- "$path")
  done
}

link_node() {
  local bin=$1 tool real home i
  local tools=() reals=()
  home=$(readlink -f -- "$HOME") || return 1
  for tool in node npm npx corepack; do
    [ -x "$bin/$tool" ] || continue
    real=$(readlink -f -- "$bin/$tool") || return 1
    if [[ $real != "$home/.nvm/versions/node/"* ]] || ! only_ours_can_write "$real"; then
      echo "install: refusing to link $bin/$tool: $real must be under $home/.nvm/versions/node with every parent owned by this user or root and not group or world writable" >&2
      return 1
    fi
    tools+=("$tool")
    reals+=("$real")
  done
  for ((i = 0; i < ${#tools[@]}; i++)); do
    "${sudo_cmd[@]}" ln -sfn "${reals[i]}" "/usr/local/bin/${tools[i]}"
  done
}

node_ready() {
  local version
  version=$(node -v 2>/dev/null) || return 1
  version=${version#v}
  [ "${version%%.*}" -ge "$NODE_MAJOR" ]
}

ensure_node() {
  export NVM_DIR=$HOME/.nvm
  if node_ready; then
    local current
    current=$(command -v node)
    if [[ $current == "$NVM_DIR/"* ]]; then
      link_node "$(dirname "$current")"
    fi
    return
  fi
  unset NPM_CONFIG_PREFIX npm_config_prefix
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
  local bin line
  bin=$(dirname "$(command -v node)")
  link_node "$bin"
  line="export PATH='$bin':\"\$PATH\""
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

ensure_fetch_tools
bash scripts/cloud-setup
bash scripts/gate gitleaks

ensure_node
ensure_playwright
ensure_bot
echo "install: ready"
