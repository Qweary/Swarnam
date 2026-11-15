#!/usr/bin/env python3
"""
gen-tcponly.py -- dev harness: run sw-guard-gen.py `gen` in mode TCP-ONLY
while the shipped generator still refuses that mode (MODES_BUILT).

    python3 -I gen-tcponly.py <sw-guard-gen.py> gen <gen args...>

It loads the generator as a module and widens MODES_BUILT IN THIS PROCESS
ONLY, then calls its own main(). The file on disk is not changed, no
environment variable or config key is read, and nothing the shipped code
honours is added (Shielding A2 gate B7: no production knob may switch a
control off). The shipped generator's refusal is pinned separately
(gen-smoke arm `tcponly`). s4e8 W1: arms T23 and T14 generate through this.
"""

import importlib.util
import sys


def main():
    if len(sys.argv) < 3:
        print("SW-GEN verdict=USAGE gen-tcponly.py <sw-guard-gen.py> gen ...")
        return 3
    spec = importlib.util.spec_from_file_location("sw_guard_gen_tcponly", sys.argv[1])
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.MODES_BUILT = tuple(gen.MODES_ALL)
    return gen.main(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
