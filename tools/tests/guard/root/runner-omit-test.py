#!/usr/bin/env python3
"""
runner-omit-test.py -- TEST BUILD of the runner for the selective-omission arm
of t6-tracer.sh (PROTOCOL 4b). NEVER INSTALLED AND NEVER SHIPPED: the knob
exists only in this file, under tools/tests/, and no unit names it except the
temporary drop-in t6-tracer.sh writes and removes. The shipped sw-runner.py
contains no knob at all; this file imports it unchanged and wraps one method.

    runner-omit-test.py GUARD_DIR --config RUNNER_JSON
    env SW_TEST_OMIT_NTH=<n>   the n-th START (1-based) and every record of
                               that request are dropped BEFORE an rseq is
                               assigned, and reported to the runner as landed

That is exactly the uniform self-consistent omission of PROTOCOL 4a: no hole
in the rseq run, no tail cut, the anchor agrees with the chain, every slice-1
instrument reads clean. The command still runs, so only the tracer join can
see it, and verify must FAIL naming exec_unclaimed.

It announces itself on stderr at start, so a journal never hides that a test
build ran.
"""

import importlib.util
import os
import sys


def main():
    if len(sys.argv) < 2:
        print("usage: runner-omit-test.py GUARD_DIR --config RUNNER_JSON", file=sys.stderr)
        return 2
    g = sys.argv[1]
    sys.path.insert(0, g)
    spec = importlib.util.spec_from_file_location("sw_runner_test_build", os.path.join(g, "sw-runner.py"))
    R = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(R)
    nth = int(os.environ.get("SW_TEST_OMIT_NTH", "0"))
    st = {"starts": 0, "omit": None}
    orig = R.Recorder.record

    def record(self, kind, fields, req_id=None, input_bearing=False):
        if kind == "start":
            st["starts"] += 1
            if st["starts"] == nth:
                st["omit"] = req_id
        if req_id is not None and req_id == st["omit"]:
            return "sink"                    # nothing written, no rseq used: the omission
        return orig(self, kind, fields, req_id=req_id, input_bearing=input_bearing)
    R.Recorder.record = record
    print("SW-RUNNER-TEST-BUILD knob=omit_nth value=%d (never a shipped runner)" % nth,
          file=sys.stderr, flush=True)
    return R.main(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
