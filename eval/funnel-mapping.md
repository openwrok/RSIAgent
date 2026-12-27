# Funnel objects and their v4.7 counterparts

Where each v4.7 evaluation object lives in an L1 or L2 funnel run
(plan2:P2-1, plan2:D-55). `reg:` marks a field of
`eval/registrations/<registration_id>.json`, whose structure is
`eval/schema/rsia.funnel_registration.v1.json`. The plan text takes precedence;
a change that makes this table disagree with it is not merged.

| v4.7 object | Carried by | Correspondence |
| --- | --- | --- |
| ExperimentPlan | One registration file for one L1 or one L2 run | Hypotheses: `reg:hypotheses`. Data split: `reg:dev_repositories`, `reg:holdout_repositories`, `reg:pools`, `reg:sampler_commitment`. Statistical unit: `reg:unit`. Primary measure: the per-cluster outcomes of plan2:D-32. Threshold and alpha: `reg:alpha` (one-sided); `reg:descriptive` means no share of the research-family allowance is used. Query budget: arms × `reg:n` × `reg:k`, bound by `reg:budget_authorization_sha256`. Control origin: `reg:baseline.kind` and `reg:arms.origin`. Stopping: `reg:stopping`. |
| HoldoutManifest | The cluster list of the registration: `reg:clusters`, `reg:clusters_sha256` | Epoch or slice: `reg:registration_id`. Order of independent units: the sampler's `order` ranking. Sampler: `reg:sampler_commitment.algorithm`. Grader version: `reg:grader.tree_sha`. Anchor version: none, a descriptive run has no anchor gate. Private seed commitment: `reg:sampler_commitment.seed_sha256`. Exposure record: the exposure ledger below. |
| EvaluationTicket | One ticket per registration and cluster, identified as `<registration_id>/<cluster_id>` | Binds the digest of the registration file, `reg:clusters_sha256`, and per arm `reg:arms.bundle_digest` and `reg:arms.eval_arm_sha256`. Every attempt at the cluster runs under it, including reruns after infrastructure failures (at most two per run, plan2:D-44); it is never issued again. |
| ExposureLedger | `eval/exposure/<registration_id>.json` | One entry per arm run, written before the executor starts. |
