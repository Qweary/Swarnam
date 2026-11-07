#!/usr/bin/env bash
# Operator-run sudo script for T6 (addendum A4 test arm): tracer and flow
# logger arms need the real kernel process-event feed and conntrack events.
# STUB in slice 1: the recorders (C6) are built in s4e3. It prints its
# success-signal line with verdict=SKIP so it is never read as a pass.
#   usage: sudo tools/tests/guard/root/t6-recorders.sh
#   success signal once built: SW-T6 verdict=PASS arms=<n>
echo "SW-T6 verdict=SKIP arms=0 reason=recorders-not-built-until-s4e3"
exit 0
