. /tmp/claude-0/s/679736282002/scratchpad/d20/env.sh
chain() { AG095_PHASE=$2 AG095_PROVIDER=$3 AG095_CONTROL_DIR=$D/dbs AG095_SNAPSHOT=$D/dbs/$2-snapshot t $1 complete_host_chain > $D/logs/chain-$2.log 2>&1; echo "chain $2 rc=$?"; }
chain v10 kv source
chain v10 kvv1 legacy
# reads
rd() { AG095_A_DB=$D/dbs/$2 t $1 a_read > $D/logs/read-$2-by-$3.log 2>&1; echo "== $2 read by $3 rc=$?"; grep "^STEP \[A\]" $D/logs/read-$2-by-$3.log | cut -c1-200; }
iss() { AG095_ISSUE_DB=$D/dbs/$2 t $1 a_issue > $D/logs/issue-$2-by-$3.log 2>&1; echo "== issue on $2 by $3 rc=$?"; grep "^STEP \[issue\]" $D/logs/issue-$2-by-$3.log; }
tsk() { AG095_TASK_DB=$D/dbs/$2 t $1 a_task > $D/logs/task-$2-by-$3.log 2>&1; echo "== task on $2 by $3 rc=$?"; grep "^STEP \[task\]" $D/logs/task-$2-by-$3.log | cut -c1-200; }
rd v10 kv-activated v10
rd new kv-activated a20
rd new kvv1-activated a20
rd new nb-activated a20
rd new nbv1-activated a20
rd new pb-activated a20
rd new pbv1-activated a20
iss new nb-staged a20
tsk new nb-ticket a20
tsk new pb-ticket a20
iss new pb-staged a20
AG095_REREGISTER_DB=$D/dbs/nb-activated t new a_reregister > $D/logs/reregister.log 2>&1; echo "== reregister rc=$?"; grep "^STEP \[reregister\]" $D/logs/reregister.log
patch_on
rd new nb-activated patched-fa
rd new nbv1-activated patched-fa
rd new pb-activated patched-fa
iss new nb-staged patched-fa
iss new nbv1-staged patched-fa
tsk new nb-ticket patched-fa
tsk new nbv1-ticket patched-fa
patch_off
HS="crates/evo-engine/src/hosts.rs crates/evo-storage/src/lib.rs"
for f in $HS; do cp $D/new/$f $D/$(basename $(dirname $(dirname $f)))-$(basename $f).orig; echo '// build probe' >> $D/new/$f; done
rd new nb-activated patched-hosts
rd new nbv1-activated patched-hosts
iss new nb-staged patched-hosts
for f in $HS; do cp $D/$(basename $(dirname $(dirname $f)))-$(basename $f).orig $D/new/$f; done
echo RUN-DONE
