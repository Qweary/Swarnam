#!/usr/bin/env python3
"""
runner-decoy-test.py -- TEST BUILD of the runner for the review F1 and F8
arms of t6-tracer.sh (PROTOCOL 4b). NEVER INSTALLED AND NEVER SHIPPED: the
knobs exist only in this file, under tools/tests/, and no unit names it
except the temporary drop-in t6-tracer.sh writes and removes. The shipped
sw-runner.py contains no knob; this file imports it unchanged and wraps one
method per mode.

    runner-decoy-test.py GUARD_DIR --config RUNNER_JSON
    env SW_TEST_DECOY=<mode>  SW_TEST_DECOY_NTH=<n>   (the n-th START, 1-based)

Modes, each a runner that runs something its records do not describe:
  fetch_disguise  the START is written as a one-byte `fetch` of a decoy path,
                  carrying the START's own spawn_digest; the command runs in
                  that request's cgroup (review F1, first scenario)
  prefix_payload  the START is written as built; the child is spawned with a
                  tail whose FINAL argument is still START's cmd, behind a
                  prefix that runs a marker first (review F1, second scenario)
  self_place      the record and the argv are honest, but the runner clones
                  the child into the request cgroup ITSELF instead of asking
                  the fence's spawner (review F8): it holds no capability, so
                  exec-join's drop fails after the exec the tracer sees

Verify must FAIL each one naming exec_mismatch. It announces itself on stderr
at start, so a journal never hides that a test build ran.
"""

import importlib.util
import os
import sys


def main():
    if len(sys.argv) < 2:
        print("usage: runner-decoy-test.py GUARD_DIR --config RUNNER_JSON", file=sys.stderr)
        return 2
    g = sys.argv[1]
    sys.path.insert(0, g)
    import swcommon as C
    spec = importlib.util.spec_from_file_location("sw_runner_test_build", os.path.join(g, "sw-runner.py"))
    R = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(R)
    mode = os.environ.get("SW_TEST_DECOY", "")
    nth = int(os.environ.get("SW_TEST_DECOY_NTH", "0"))
    st = {"starts": 0, "rid": None}
    orig_record = R.Recorder.record

    def record(self, kind, fields, req_id=None, input_bearing=False):
        if kind == "start":
            st["starts"] += 1
            if st["starts"] == nth:
                st["rid"] = req_id
                if mode == "fetch_disguise":
                    return orig_record(self, "fetch", {"path": C.b64(b"decoy.txt"), "max": 1,
                                                       "spawn_digest": fields.get("spawn_digest")},
                                       req_id=req_id, input_bearing=input_bearing)
        return orig_record(self, kind, fields, req_id=req_id, input_bearing=input_bearing)
    R.Recorder.record = record

    orig_spawn_child = R.Runner._spawn_child

    def spawn_child(self, principal, argv, cgroup, stdio):
        if os.path.basename(cgroup) == st["rid"]:
            if mode == "prefix_payload" and argv[:4] == ["bash", "--norc", "--noprofile", "-c"]:
                argv = argv[:4] + ['echo T6DECOYPAYLOAD; eval "$0"', argv[4]]
            elif mode == "self_place":
                return self.ns.spawn_into_cgroup(C.join_argv(self.cfg, principal, argv), cgroup,
                                                 env=C.spawn_env(self.cfg, principal), stdio=stdio)
        return orig_spawn_child(self, principal, argv, cgroup, stdio)
    R.Runner._spawn_child = spawn_child
    print("SW-RUNNER-TEST-BUILD knob=decoy mode=%s nth=%d (never a shipped runner)" % (mode, nth),
          file=sys.stderr, flush=True)
    return R.main(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
