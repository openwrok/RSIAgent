import sys, pathlib
root = pathlib.Path('/tmp/claude-0/s/679736282002/scratchpad/clean19')
src = (root/'lifecycle.fixed.rs').read_text()
def sub(s, old, new):
    assert s.count(old) == 1, (old, s.count(old))
    return s.replace(old, new)
start = src.index('async fn redact_candidate_bundle(')
end = src.index('async fn mark_unknown_scope(')
head, fn, tail = src[:start], src[start:end], src[end:]
live = '''        let digest = value["bundle_digest"].as_str();
        Box::pin(redact_candidate_bundle(tx, ctx, job_id, digest, now)).await?;'''
old = '''                let digest = value["metadata"]["bundle_digest"].as_str();
                Box::pin(redact_candidate_bundle(tx, ctx, job_id, digest, now)).await?;'''
shared_start = fn.index('    let shared: bool = sqlx::query_scalar(')
shared_end = fn.index('    if shared {')
by_edge = '''    let shared: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM dependencies d JOIN objects o
         ON o.namespace=d.namespace AND o.kind=d.src_kind AND o.id=d.src_id
         WHERE d.namespace=? AND d.dst_kind='artifact' AND d.dst_id=?
           AND json_extract(o.body,'$.schema_version') IN (
             'rsia.release_candidate.v1','rsia.release_candidate.v2'))",
    )
    .bind(ctx.namespace())
    .bind(&bundle.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
'''
m = {
 'trigger1-removed': head + fn + tail if False else sub(src, live, '        let _ = ();'),
 'trigger2-removed': sub(src, old, '                let _ = ();'),
 'shared-removed': head + sub(fn, '    if shared {', '    if shared && false {') + tail,
 'shared-by-edge-only': head + fn[:shared_start] + by_edge + fn[shared_end:] + tail,
 'digest-lookup-removed': head + sub(fn, "\"SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?\"",
     "\"SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=? AND EXISTS(SELECT 1 FROM dependencies d WHERE d.namespace=objects.namespace AND d.dst_kind='artifact' AND d.dst_id=objects.id)\"") + tail,
 'unknown-schema-skipped': head + sub(fn, '        _ => {\n            return mark_unknown_scope(', '        _ => {\n            return Ok(());\n            #[allow(unreachable_code)]\n            return mark_unknown_scope(') + tail,
 'namespace-dropped-shared': head + sub(fn, "WHERE namespace=? AND kind IN ('artifact','candidate')", "WHERE ? IS NOT NULL AND kind IN ('artifact','candidate')") + tail,
 'namespace-dropped-select': head + sub(fn, "\"SELECT body FROM objects WHERE namespace=? AND", "\"SELECT body FROM objects WHERE ? IS NOT NULL AND") + tail,
 'namespace-dropped-update': head + sub(fn, "WHERE namespace=? AND kind='artifact' AND id=?\",\n    )\n    .bind(redacted", "WHERE ? IS NOT NULL AND kind='artifact' AND id=?\",\n    )\n    .bind(redacted") + tail if False else None,
 'candidate-kind-not-shared': head + sub(fn, "kind IN ('artifact','candidate')", "kind IN ('artifact')") + tail,
}
u = "\"UPDATE objects SET body=?,revision=revision+1\n         WHERE namespace=? AND kind='artifact' AND id=?\""
m['namespace-dropped-update'] = head + sub(fn, u, u.replace("WHERE namespace=?", "WHERE ? IS NOT NULL")) + tail
m['capture-classified'] = sub(src, '            | "rsia.registered_formal_host.v2"\n', '            | "rsia.registered_formal_host.v2"\n            | "rsia.actual_formal_provider_capture.v1"\n')
m['control'] = None
if len(sys.argv) > 1:
    out = root/'alt/crates/evo-storage/src/lifecycle.rs'
    import subprocess
    out.write_text(m[sys.argv[1]] or subprocess.check_output(['git','-C',str(root.parent/'wt/clean'),'show','8b65e08:crates/evo-storage/src/lifecycle.rs'],text=True))
else:
    print('\n'.join(m))
