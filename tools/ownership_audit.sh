#!/bin/sh
set -eu
exec "${PARALLAX_PYTHON:-python3}" "$(dirname "$0")/ownership_audit.py" "$@"
