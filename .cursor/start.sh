#!/usr/bin/env bash
set -euo pipefail

SZEJO_IN_START=1 exec bash "$(dirname "${BASH_SOURCE[0]}")/../.szejo/start.sh"
