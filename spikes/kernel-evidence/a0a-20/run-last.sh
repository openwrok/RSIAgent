. /tmp/claude-0/s/679736282002/scratchpad/d20/env.sh
for db in nb-activated pb-activated; do AG095_RESEAL=$D/dbs/$db t new c_resealed_binding > $D/logs/reseal-$db.log 2>&1; echo "== reseal $db rc=$?"; grep "^STEP" $D/logs/reseal-$db.log | cut -c1-220; done
cp $D/new/$FA $D/fa.orig
python3 -I $D/mutants.py $D/new s1+s2+s3 && {
  AG095_PHASE=ms AG095_PROVIDER=source AG095_CONTROL_DIR=$D/dbs AG095_SNAPSHOT=$D/dbs/ms-snapshot t new complete_host_chain > $D/logs/chain-ms.log 2>&1; echo "chain ms rc=$?"
  AG095_REREGISTER_DB=$D/dbs/ms-activated t new a_reregister > $D/logs/reregister-mutant.log 2>&1; echo "mutant reregister rc=$?"; grep "^STEP" $D/logs/reregister-mutant.log
}
cp $D/fa.orig $D/new/$FA
echo LAST-DONE
