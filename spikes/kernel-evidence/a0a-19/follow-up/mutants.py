import pathlib, sys
R = pathlib.Path('/tmp/claude-0/s/679736282002/scratchpad/clean19')
lib = 'crates/evo-storage/src/lifecycle.rs'
cpf = 'crates/evo-storage/tests/control_plane_facts.rs'
def sub(path, start, old, new):
    s = (R.parent / 'wt/clean' / path).read_text()
    i = s.index(start)
    assert old in s[i:i + 2500], old
    return s[:i] + s[i:].replace(old, new, 1)
F = 'fn closure_candidate_bundle('
mutants = {
    'strict-parse-question-mark': (lib, 'async fn redact_candidate_bundle(',
        'parse_strict_json(&body).unwrap_or_default()', 'parse_strict_json(&body)?'),
    'exception-no-scope': (cpf, F, '''&& scope.contains(&(
                        text(column(objects, row, "kind")),
                        text(column(objects, row, "id")),
                    ))''', ''),
    'exception-no-schema': (cpf, F, '''&& matches!(
                        body["schema_version"].as_str(),
                        Some("rsia.release_candidate.v1" | "rsia.release_candidate.v2")
                    )''', ''),
    'exception-no-namespace': (cpf, F, 'text(column(objects, row, "namespace")) == namespace\n                    && ', ''),
    'exception-no-kind': (cpf, F, 'kind == "artifact"', 'true'),
}
alt = R / 'alt'
for path in (lib, cpf):
    (alt / path).write_text((R.parent / 'wt/clean' / path).read_text())
if len(sys.argv) > 1:
    path, start, old, new = mutants[sys.argv[1]]
    (alt / path).write_text(sub(path, start, old, new))
else:
    print('\n'.join(mutants))
