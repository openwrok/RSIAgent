. /tmp/claude-0/s/679736282002/scratchpad/d20/env.sh
mkdir -p $D/mut $D/logs/mut
cp -a $S/wt/prov/. $D/mut/ 2>/dev/null; rm -f $D/mut/.git
for m in closure ticket prepare s1 s2 s3 s1+s2+s3 s4 s5 s4+s5 s6 h1 h2; do
  cp $S/wt/prov/crates/evo-engine/src/*.rs $D/mut/crates/evo-engine/src/
  python3 -I $D/mutants.py $D/mut $m || { echo "$m APPLY-FAILED"; continue; }
  (cd $D/mut && CARGO_TARGET_DIR=$D/target-wt nice cargo test -j 2 --locked -p evo-engine --lib --test provider_source_history_v42 --no-fail-fast -- current_source_test_support another_builds an_edge_added a_consistently ticket_issue_refuses formal_task_and > $D/logs/mut/$m.log 2>&1)
  echo "== $m rc=$?"; grep -E "^test .*FAILED|^error(\[|:)|test result" $D/logs/mut/$m.log
done
echo MUT-DONE
