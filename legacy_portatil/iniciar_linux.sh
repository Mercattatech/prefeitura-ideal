#!/bin/sh
set -eu
cd "$(dirname "$0")"
export BAURUTRAC_NO_BROWSER=1
export BAURUTRAC_LAN_IP=127.0.0.1
exec python3 server.py
