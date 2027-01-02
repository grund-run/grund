#!/bin/sh
# Bound concurrent Rust compilations on ratchet's 31 GiB host (agent 1),
# for every event. Agent 5 keeps its default job count. A step sets
# RATCHET_JOBS when its own rustc processes need a lower bound: each step
# container has 14 GiB, one workflow at a time.
if [ "${CI_MACHINE:-}" = 0c1ad77f1697 ]; then
    CARGO_BUILD_JOBS="${RATCHET_JOBS:-4}"
    export CARGO_BUILD_JOBS
fi
