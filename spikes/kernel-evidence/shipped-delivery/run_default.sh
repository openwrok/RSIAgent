for k in current legacy-http legacy-mcp; do
  mkdir -p -m 700 $R/chain/$k
  REV_RECORDS=$k REV_DEFAULT_OUT=$R/chain/$k REV_NEWREG_DB=$S/d20/dbs/nb-activated timeout 1200 $A r_default --exact --nocapture > $R/chain/default-$k.log 2>&1; echo rc=$? >> $R/chain/default-$k.log
done
echo all done > $R/chain/default.done
