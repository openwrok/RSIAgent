import sys
root=sys.argv[1]; name=sys.argv[2]
fa=root+'/crates/evo-engine/src/formal_authority.rs'
se=root+'/crates/evo-engine/src/streaming_evaluator.rs'
def sub(path,old,new,n=1,k=1):
    # replace the k-th (1-based) of exactly n occurrences
    s=open(path).read()
    assert s.count(old)==n,(name,old,s.count(old))
    i=-1
    for _ in range(k): i=s.index(old,i+1)
    open(path,'w').write(s[:i]+new+s[i+len(old):])
C='require_current_source'; R='check_recorded_source'
def closure():
    l='    verify_typed_closure(s, ctx, &record.closure_roots, &record.closure).await?;\n'
    sub(fa,l,'',n=2,k=2)
def ticket():
    sub(se,'''        crate::formal_authority::require_current_provider_sources(
            &mut session,
            ctx,
            &candidate_binding.nodes,
        )
        .await?;
''','')
def prepare():
    sub(fa,'''    // A prepared task is dispatched through this registration.
    provider.require_profile_source(&mut s, ctx).await?;
''','')
def s1(): sub(fa,'submitted.require_current_source(ctx)','submitted.check_recorded_source(ctx)')
def s2(): sub(fa,'self.record.require_current_source(self.ctx)','self.record.check_recorded_source(self.ctx)')
def s3(): sub(fa,'stored.require_current_source(self.ctx)','stored.check_recorded_source(self.ctx)')
def s4(): sub(fa,'source.require_current_source(ctx)','source.check_recorded_source(ctx)')
def s5(): sub(fa,'        stored.require_current_source(ctx)?;','        stored.check_recorded_source(ctx)?;')
def s6(): sub(fa,'provider.require_current_source(ctx)?;','provider.check_recorded_source(ctx)?;')
def h1(): sub(fa,'p.check_recorded_source(ctx)?;\n    let host','p.require_current_source(ctx)?;\n    let host')
def h2(): sub(fa,'            p.check_recorded_source(ctx)?;','            p.require_current_source(ctx)?;')
for f in name.split('+'): globals()[f]()
