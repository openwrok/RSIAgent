. /tmp/claude-0/s/679736282002/scratchpad/d20/env.sh
unset RUST_MIN_STACK
run() { tree=$1; tdir=$2; out=$3; n=$4; if [ $n = lib ]; then a="--lib"; else a="--test $n"; fi; (cd $tree && CARGO_TARGET_DIR=$D/$tdir nice cargo test -j 2 --locked -p evo-engine $a > $D/logs/$out/$n.log 2>&1); }
mkdir -p $D/logs/final $D/logs/base2
find $S/wt/prov/crates -name '*.rs' -exec touch {} +
cd $S/wt/prov
CARGO_TARGET_DIR=$D/target-wt nice cargo clippy -j 2 --locked -p evo-engine --all-targets -- -D warnings > $D/logs/final/clippy.log 2>&1; echo "clippy rc=$?"
cargo fmt --all -- --check > $D/logs/final/fmt.log 2>&1; echo "fmt rc=$?"
python3 scripts/check_build_inputs.py > $D/logs/final/build-inputs.log 2>&1; echo "build-inputs rc=$?"
python3 scripts/gen_ledger.py --check > $D/logs/final/ledger.log 2>&1; echo "ledger rc=$?"
for n in $(cat $D/failing.txt) provider_source_history_v42; do run $S/wt/prov target-wt final $n; echo "wt $n rc=$? $(grep -h '^test result' $D/logs/final/$n.log | tail -1)"; done
for n in $(cat $D/failing.txt); do
  run $D/base target-base base2 $n
  a=$(grep -E '^test .* FAILED$' $D/logs/final/$n.log | sort); b=$(grep -E '^test .* FAILED$' $D/logs/base2/$n.log | sort)
  [ "$a" = "$b" ] && echo "$n SAME $(printf '%s\n' "$a" | wc -l)" || { echo "$n DIFFER"; echo "wt: $a"; echo "base: $b"; }
done
echo FINAL-DONE
