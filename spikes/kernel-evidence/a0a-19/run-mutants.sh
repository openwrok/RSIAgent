#!/bin/sh
# usage: run-mutants.sh name...
R=/tmp/claude-0/s/679736282002/scratchpad/clean19
. $R/env.sh
export CARGO_TARGET_DIR=$R/target-alt
mkdir -p $R/mutant-logs
for m in "$@"; do
  python3 -I $R/mutants.py $m || exit 1
  cd $R/alt
  L=$R/mutant-logs/$m.log
  cargo test --locked --offline -j 1 --no-fail-fast -p evo-storage --test cleanup_candidate_bundle --test control_plane_facts > $L 2>&1
  echo "storage exit $?" >> $L
  cargo test --locked --offline -j 1 --no-fail-fast -p evo-engine --test formal_candidate_dependency_binding_v42 -- compiled_bundle skill_text >> $L 2>&1
  echo "engine exit $?" >> $L
  echo "== $m"; grep -E "^test .*FAILED|^test result|exit [0-9]|^error" $L
done
