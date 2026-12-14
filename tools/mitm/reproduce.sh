#!/bin/sh
# Canonical one-command reproduction entry point for the active MITM
# downgrade proof. It intentionally uses the same default acceptance matrix
# as CI; PICR_MITM_* environment overrides are for debugging only.
set -eu

if [ "$#" -ne 0 ]; then
    echo "usage: $0" >&2
    echo "run from anywhere; debugging overrides are documented in tools/mitm/README.md" >&2
    exit 2
fi

exec "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/run.sh"
