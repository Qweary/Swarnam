#!/usr/bin/env bash
# Gate for sw-necro-fwd (slice 5). Rootless, loopback only.
#   dev/necro-fwd-smoke.sh --necro DIR [--work DIR]
# DIR is an export of the NECROMANCER tree, never a clone:
#   git -C <necromancer> archive <commit> | tar -x -C DIR
# Last line: NECRO-FWD-SMOKE verdict=PASS|FAIL arms=<n> gored=<n> mismatches=<n>
HERE="$(cd "$(dirname "$0")" && pwd)"
exec python3 -I "$HERE/necro-fwd-smoke.py" "$@"
