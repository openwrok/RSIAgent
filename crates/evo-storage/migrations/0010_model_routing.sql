-- Draft, not frozen: may still change until the first Phase-2 exit.
CREATE TABLE model_routing_policies (
 namespace TEXT NOT NULL CHECK(length(namespace) BETWEEN 1 AND 128),
 policy_digest TEXT NOT NULL CHECK(length(policy_digest) = 64),
 policy_json TEXT NOT NULL CHECK(json_valid(policy_json) AND length(CAST(policy_json AS BLOB)) <= 16384),
 created_by TEXT NOT NULL,
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 PRIMARY KEY(namespace, policy_digest)
);
CREATE TABLE model_routing_bindings (
 namespace TEXT NOT NULL,
 binding_seq INTEGER NOT NULL CHECK(binding_seq > 0),
 policy_digest TEXT NOT NULL,
 bound_by TEXT NOT NULL,
 bound_at_ms INTEGER NOT NULL CHECK(bound_at_ms >= 0),
 request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 1 AND 128),
 request_sha256 TEXT NOT NULL CHECK(length(request_sha256) = 64),
 PRIMARY KEY(namespace, binding_seq),
 UNIQUE(namespace, bound_by, request_key),
 FOREIGN KEY(namespace, policy_digest) REFERENCES model_routing_policies(namespace, policy_digest) ON DELETE RESTRICT
);
CREATE TABLE model_service_registrations (
 namespace TEXT NOT NULL CHECK(length(namespace) BETWEEN 1 AND 128),
 service_id TEXT NOT NULL CHECK(length(service_id) BETWEEN 1 AND 64),
 revision INTEGER NOT NULL CHECK(revision IN (1, 2)),
 state TEXT NOT NULL CHECK(state IN ('active','retired')),
 registration_json TEXT NOT NULL CHECK(json_valid(registration_json) AND length(CAST(registration_json AS BLOB)) <= 16384),
 registration_digest TEXT NOT NULL CHECK(length(registration_digest) = 64),
 registered_by TEXT NOT NULL,
 registered_at_ms INTEGER NOT NULL CHECK(registered_at_ms >= 0),
 request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 1 AND 128),
 request_sha256 TEXT NOT NULL CHECK(length(request_sha256) = 64),
 PRIMARY KEY(namespace, service_id, revision),
 UNIQUE(namespace, registered_by, request_key),
 CHECK((revision = 1 AND state = 'active') OR (revision = 2 AND state = 'retired'))
);
