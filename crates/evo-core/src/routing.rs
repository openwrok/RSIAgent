//! Model routing policy (plan2:AM-29, plan2:AM-49): the closed policy shape,
//! its bind-time checks and the digests derived from it. Pure functions only;
//! storage and dispatch supply the service facts.
use crate::{Error, Result, canonical_fingerprint};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

pub const POLICY_SCHEMA: &str = "rsia.model_routing_policy.v1";
pub const MAX_POLICY_BYTES: usize = 16 * 1024;
const PRICE_SET_SCHEMA: &str = "rsia.routing_price_set.v1";
const SERVICE_PROTOCOL: &str = "chat_completions_nonstream_v1";
const CREDENTIAL_KINDS: [&str; 3] = ["console_api_key", "cloud_provider", "local_loopback"];

/// The routable ledger stages, named as in the budget ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingStage {
    HistoryCollection,
    Reflection,
    Merge,
    Ranking,
    DevelopmentExecution,
    DevelopmentScoring,
    Practice,
    Consolidation,
    Guidance,
    Curriculum,
    CandidateGeneration,
}

impl RoutingStage {
    pub const ALL: [Self; 11] = [
        Self::HistoryCollection,
        Self::Reflection,
        Self::Merge,
        Self::Ranking,
        Self::DevelopmentExecution,
        Self::DevelopmentScoring,
        Self::Practice,
        Self::Consolidation,
        Self::Guidance,
        Self::Curriculum,
        Self::CandidateGeneration,
    ];
    /// Ledger stages that no policy may route.
    pub const NOT_ROUTABLE: [&'static str; 6] = [
        "formal_evaluation",
        "task_execution",
        "meta_evaluation",
        "gray_operations",
        "storage_cpu",
        "human_review",
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::HistoryCollection => "history_collection",
            Self::Reflection => "reflection",
            Self::Merge => "merge",
            Self::Ranking => "ranking",
            Self::DevelopmentExecution => "development_execution",
            Self::DevelopmentScoring => "development_scoring",
            Self::Practice => "practice",
            Self::Consolidation => "consolidation",
            Self::Guidance => "guidance",
            Self::Curriculum => "curriculum",
            Self::CandidateGeneration => "candidate_generation",
        }
    }

    /// Whether this phase has an implemented slot behind the stage.
    pub fn has_slot(self) -> bool {
        matches!(
            self,
            Self::Reflection
                | Self::Merge
                | Self::Ranking
                | Self::Consolidation
                | Self::DevelopmentExecution
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SamplingProfile {
    VendorDefaultV1,
    TemperatureZeroV1,
}

impl SamplingProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VendorDefaultV1 => "vendor_default_v1",
            Self::TemperatureZeroV1 => "temperature_zero_v1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum StageRoute {
    None,
    Service { service_id: String },
}

/// Why a policy is refused. The message is the wire code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyRejection {
    #[error("routing_stage_missing")]
    StageMissing,
    #[error("stage_not_routable")]
    StageNotRoutable,
    #[error("invalid_routing_policy")]
    InvalidPolicy,
    #[error("routing_stage_unimplemented")]
    StageUnimplemented,
    #[error("routing_service_invalid")]
    ServiceInvalid,
    #[error("sampling_profile_unsupported")]
    SamplingUnsupported,
}

/// What a bind needs to know about one registered service.
#[derive(Debug, Clone)]
pub struct ServiceFacts {
    pub active: bool,
    pub protocol: String,
    pub credential_kind: String,
    pub endpoint: String,
    pub sampling_support: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicePrice {
    pub input_micros_per_mtok: u64,
    pub output_micros_per_mtok: u64,
}

/// A structurally valid policy. It can only be built by [`RoutingPolicy::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutingPolicy {
    schema: &'static str,
    namespace: String,
    sampling_profile: SamplingProfile,
    stages: BTreeMap<RoutingStage, StageRoute>,
}

impl RoutingPolicy {
    /// Judges the canonical length first, then shape and values. Referenced
    /// services are judged afterwards by [`RoutingPolicy::check_services`].
    pub fn parse(
        policy: &Value,
        caller_namespace: &str,
    ) -> std::result::Result<Self, PolicyRejection> {
        use PolicyRejection::InvalidPolicy;
        // `Value` objects are sorted maps, so this is the canonical byte form
        // of every policy that can pass the checks below.
        let canonical = serde_json::to_vec(policy).map_err(|_| InvalidPolicy)?;
        if canonical.len() > MAX_POLICY_BYTES {
            return Err(InvalidPolicy);
        }
        let top = closed(
            policy,
            &["schema", "namespace", "sampling_profile", "stages"],
        )?;
        if top["schema"] != POLICY_SCHEMA || top["namespace"] != caller_namespace {
            return Err(InvalidPolicy);
        }
        let sampling_profile = [
            SamplingProfile::VendorDefaultV1,
            SamplingProfile::TemperatureZeroV1,
        ]
        .into_iter()
        .find(|p| top["sampling_profile"] == p.as_str())
        .ok_or(InvalidPolicy)?;
        Ok(Self {
            schema: POLICY_SCHEMA,
            namespace: caller_namespace.to_owned(),
            sampling_profile,
            stages: parse_stages(&top["stages"])?,
        })
    }

    /// Every referenced service must be bindable before any of them is judged
    /// for the sampling profile. A service absent from `services` is unknown.
    pub fn check_services(
        &self,
        services: &BTreeMap<String, ServiceFacts>,
    ) -> std::result::Result<(), PolicyRejection> {
        let mut referenced = Vec::new();
        for id in self.service_ids() {
            match services.get(id) {
                Some(facts) if bindable(facts) => referenced.push(facts),
                _ => return Err(PolicyRejection::ServiceInvalid),
            }
        }
        let profile = self.sampling_profile.as_str();
        if referenced
            .iter()
            .any(|f| !f.sampling_support.iter().any(|s| s == profile))
        {
            return Err(PolicyRejection::SamplingUnsupported);
        }
        Ok(())
    }

    pub fn sampling_profile(&self) -> SamplingProfile {
        self.sampling_profile
    }

    pub fn route(&self, stage: RoutingStage) -> &StageRoute {
        // `parse` stores every routable stage.
        &self.stages[&stage]
    }

    /// The distinct referenced services, in ascending `service_id` order.
    pub fn service_ids(&self) -> BTreeSet<&str> {
        self.routed().map(|(_, id)| id).collect()
    }

    fn routed(&self) -> impl Iterator<Item = (RoutingStage, &str)> {
        self.stages.iter().filter_map(|(stage, route)| match route {
            StageRoute::Service { service_id } => Some((*stage, service_id.as_str())),
            StageRoute::None => None,
        })
    }

    /// The `routing_policy_digest` of this policy.
    pub fn digest(&self) -> Result<String> {
        canonical_fingerprint(self)
    }
}

/// An object holding exactly `keys`.
fn closed<'a>(
    value: &'a Value,
    keys: &[&str],
) -> std::result::Result<&'a Map<String, Value>, PolicyRejection> {
    value
        .as_object()
        .filter(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
        .ok_or(PolicyRejection::InvalidPolicy)
}

fn parse_stages(
    value: &Value,
) -> std::result::Result<BTreeMap<RoutingStage, StageRoute>, PolicyRejection> {
    let object = value.as_object().ok_or(PolicyRejection::InvalidPolicy)?;
    for key in object.keys() {
        if RoutingStage::NOT_ROUTABLE.contains(&key.as_str()) {
            return Err(PolicyRejection::StageNotRoutable);
        }
        if !RoutingStage::ALL.iter().any(|s| s.as_str() == key) {
            return Err(PolicyRejection::InvalidPolicy);
        }
    }
    let mut entries = Vec::new();
    for stage in RoutingStage::ALL {
        let entry = object
            .get(stage.as_str())
            .ok_or(PolicyRejection::StageMissing)?;
        entries.push((stage, entry));
    }
    let mut stages = BTreeMap::new();
    for (stage, entry) in entries {
        stages.insert(stage, parse_route(entry)?);
    }
    if stages
        .iter()
        .any(|(stage, route)| *route != StageRoute::None && !stage.has_slot())
    {
        return Err(PolicyRejection::StageUnimplemented);
    }
    Ok(stages)
}

fn parse_route(value: &Value) -> std::result::Result<StageRoute, PolicyRejection> {
    if value["mode"] == "none" {
        closed(value, &["mode"])?;
        return Ok(StageRoute::None);
    }
    let object = closed(value, &["mode", "service_id"])?;
    match object["service_id"].as_str() {
        Some(id) if object["mode"] == "service" => Ok(StageRoute::Service {
            service_id: id.to_owned(),
        }),
        _ => Err(PolicyRejection::InvalidPolicy),
    }
}

fn bindable(facts: &ServiceFacts) -> bool {
    facts.active
        && facts.protocol == SERVICE_PROTOCOL
        && CREDENTIAL_KINDS.contains(&facts.credential_kind.as_str())
        && plain_loopback(&facts.endpoint)
            .is_some_and(|plain| plain == (facts.credential_kind == "local_loopback"))
}

/// Whether an allowed endpoint is plain loopback `http`: `http` to the literal
/// `127.0.0.1` or `[::1]` with a port (`true`), or `https` (`false`). The host
/// is a name of ASCII letters, digits, `-` and `.`, or a bracketed IPv6
/// address; a port is 1 to 65535 and only `https` may omit it. `None` for
/// anything else, including user information, a query, a fragment, and
/// whitespace or a control character anywhere.
fn plain_loopback(endpoint: &str) -> Option<bool> {
    if endpoint.contains(|c: char| matches!(c, '?' | '#') || c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (rest, plain) = match endpoint.split_once("://") {
        Some(("https", rest)) => (rest, false),
        Some(("http", rest)) => (rest, true),
        _ => return None,
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (address, after) = bracketed.split_once(']')?;
            address.parse::<Ipv6Addr>().ok()?;
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':')?),
            };
            (&authority[..authority.len() - after.len()], port)
        }
        None => {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            let named = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.');
            if host.is_empty() || !host.bytes().all(named) {
                return None;
            }
            (host, port)
        }
    };
    if port.is_some_and(|port| {
        !port.bytes().all(|b| b.is_ascii_digit()) || !port.parse::<u16>().is_ok_and(|n| n > 0)
    }) {
        return None;
    }
    if plain && (port.is_none() || !["127.0.0.1", "[::1]"].contains(&host)) {
        return None;
    }
    Some(plain)
}

#[derive(Serialize)]
struct PriceRow<'a> {
    service_id: &'a str,
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
}

/// `pricing_version` of the configured slots: each referenced service once,
/// keyed by `service_id`, so a same-priced replacement still changes it.
pub fn price_set_version(
    policy: &RoutingPolicy,
    prices: &BTreeMap<String, ServicePrice>,
) -> Result<String> {
    let services = policy
        .service_ids()
        .into_iter()
        .map(|service_id| {
            let price = prices.get(service_id).ok_or(Error::NotFound)?;
            Ok(PriceRow {
                service_id,
                input_micros_per_mtok: price.input_micros_per_mtok,
                output_micros_per_mtok: price.output_micros_per_mtok,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    canonical_fingerprint(&json!({"schema": PRICE_SET_SCHEMA, "services": services}))
}

/// `routing_component_sha256`: the policy digest and the registration digest of
/// every referenced service.
pub fn component_sha256(
    policy: &RoutingPolicy,
    registration_digests: &BTreeMap<String, String>,
) -> Result<String> {
    let services = policy
        .service_ids()
        .into_iter()
        .map(|id| {
            let digest = registration_digests.get(id).ok_or(Error::NotFound)?;
            Ok(json!({"service_id": id, "registration_digest": digest}))
        })
        .collect::<Result<Vec<_>>>()?;
    canonical_fingerprint(&json!({"policy_digest": policy.digest()?, "services": services}))
}

/// `routing_model_digest`: the model behind every stage routed to a service,
/// ordered by routing key name.
pub fn model_digest(
    policy: &RoutingPolicy,
    model_digests: &BTreeMap<String, String>,
) -> Result<String> {
    let rows = policy
        .routed()
        .map(|(stage, id)| {
            let digest = model_digests.get(id).ok_or(Error::NotFound)?;
            let row = json!({"stage": stage, "service_id": id, "model_digest": digest});
            Ok((stage.as_str(), row))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    canonical_fingerprint(&rows.into_values().collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTING: &str =
        include_str!("../../../docs/phase2/norms/n6-control-plane/vectors/routing.json");
    const PRICE_SET: &str =
        include_str!("../../../docs/phase2/norms/n6-control-plane/vectors/routing-price-set.json");
    const STAGES: &str = include_str!("../../../docs/phase2/norms/n6-control-plane/stages.json");

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn cases(file: &str, group: &str) -> Vec<Value> {
        let file = parsed(file);
        let found = file["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == group)
            .unwrap();
        let cases = found["cases"].as_array().unwrap().clone();
        assert!(!cases.is_empty());
        cases
    }

    fn policy() -> Value {
        let mut stages = serde_json::Map::new();
        for stage in RoutingStage::ALL {
            stages.insert(stage.as_str().into(), json!({"mode": "none"}));
        }
        json!({
            "schema": POLICY_SCHEMA,
            "namespace": "default",
            "sampling_profile": "vendor_default_v1",
            "stages": stages,
        })
    }

    fn service(id: &str) -> Value {
        json!({"mode": "service", "service_id": id})
    }

    fn refused(policy: &Value) -> PolicyRejection {
        RoutingPolicy::parse(policy, "default").unwrap_err()
    }

    fn accepted(policy: &Value) -> RoutingPolicy {
        RoutingPolicy::parse(policy, "default").unwrap()
    }

    fn map(value: &Value) -> BTreeMap<String, String> {
        value
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
            .collect()
    }

    fn prices(value: &Value) -> BTreeMap<String, ServicePrice> {
        value
            .as_object()
            .unwrap()
            .iter()
            .map(|(id, p)| {
                let price = ServicePrice {
                    input_micros_per_mtok: p["input_micros_per_mtok"].as_u64().unwrap(),
                    output_micros_per_mtok: p["output_micros_per_mtok"].as_u64().unwrap(),
                };
                (id.clone(), price)
            })
            .collect()
    }

    fn facts() -> ServiceFacts {
        ServiceFacts {
            active: true,
            protocol: "chat_completions_nonstream_v1".into(),
            credential_kind: "console_api_key".into(),
            endpoint: "https://api.example.test/v1".into(),
            sampling_support: vec!["vendor_default_v1".into()],
        }
    }

    #[test]
    fn stage_partition_matches_the_stage_table() {
        let table = parsed(STAGES);
        let rows = table["stages"].as_array().unwrap();
        assert_eq!(rows.len(), 17);
        for row in rows {
            let name = row["stage"].as_str().unwrap();
            let routable = RoutingStage::ALL.into_iter().find(|s| s.as_str() == name);
            assert_eq!(
                routable.is_some(),
                row["routable"].as_bool().unwrap(),
                "{name}"
            );
            assert_eq!(
                RoutingStage::NOT_ROUTABLE.contains(&name),
                routable.is_none(),
                "{name}"
            );
            if let Some(stage) = routable {
                assert_eq!(stage.has_slot(), row["slot_in_phase2"].as_bool().unwrap());
                assert_eq!(serde_json::to_value(stage).unwrap(), name);
            }
        }
    }

    #[test]
    fn policy_digest_matches_the_vectors() {
        for case in cases(ROUTING, "policy_digest") {
            let policy = accepted(&case["input"]);
            assert_eq!(
                serde_json::to_string(&serde_json::to_value(&policy).unwrap()).unwrap(),
                case["jcs"].as_str().unwrap()
            );
            assert_eq!(policy.digest().unwrap(), case["sha256"].as_str().unwrap());
        }
    }

    #[test]
    fn component_and_model_digests_match_the_vectors() {
        let policy_case = cases(ROUTING, "policy_digest").remove(0);
        for case in cases(ROUTING, "routing_component_sha256") {
            let policy = accepted(&policy_case["input"]);
            assert_eq!(case["input"]["policy_digest"], policy.digest().unwrap());
            let registrations = case["input"]["services"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| {
                    (
                        s["service_id"].as_str().unwrap().into(),
                        s["registration_digest"].as_str().unwrap().into(),
                    )
                })
                .collect();
            assert_eq!(
                component_sha256(&policy, &registrations).unwrap(),
                case["sha256"].as_str().unwrap()
            );
        }
        for case in cases(ROUTING, "routing_model_digest") {
            let policy = accepted(&case["input"]["policy"]);
            let digests = map(&case["input"]["model_digests"]);
            assert_eq!(
                model_digest(&policy, &digests).unwrap(),
                case["sha256"].as_str().unwrap()
            );
            assert!(matches!(
                model_digest(&policy, &BTreeMap::new()),
                Err(Error::NotFound)
            ));
        }
    }

    #[test]
    fn price_set_version_matches_the_vectors() {
        for case in cases(PRICE_SET, "routing_price_set") {
            let policy = accepted(&case["input"]["policy"]);
            let prices = prices(&case["input"]["prices"]);
            assert_eq!(
                price_set_version(&policy, &prices).unwrap(),
                case["sha256"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn swapping_a_service_at_the_same_price_changes_the_price_version() {
        let price = ServicePrice {
            input_micros_per_mtok: 1,
            output_micros_per_mtok: 2,
        };
        let prices: BTreeMap<String, ServicePrice> =
            [("svc-a".into(), price), ("svc-b".into(), price)].into();
        let version = |id: &str| {
            let mut p = policy();
            p["stages"]["reflection"] = service(id);
            price_set_version(&accepted(&p), &prices).unwrap()
        };
        assert_ne!(version("svc-a"), version("svc-b"));
        let mut p = policy();
        p["stages"]["reflection"] = service("svc-c");
        assert!(matches!(
            price_set_version(&accepted(&p), &prices),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn every_slot_stage_accepts_a_service() {
        let mut p = policy();
        for stage in RoutingStage::ALL.into_iter().filter(|s| s.has_slot()) {
            p["stages"][stage.as_str()] = service("svc-a");
        }
        p["sampling_profile"] = json!("temperature_zero_v1");
        let accepted = accepted(&p);
        assert_eq!(
            accepted.route(RoutingStage::Merge),
            &StageRoute::Service {
                service_id: "svc-a".into()
            }
        );
        assert_eq!(accepted.route(RoutingStage::Practice), &StageRoute::None);
    }

    #[test]
    fn a_missing_stage_is_refused() {
        for stage in RoutingStage::ALL {
            let mut p = policy();
            p["stages"].as_object_mut().unwrap().remove(stage.as_str());
            assert_eq!(refused(&p), PolicyRejection::StageMissing);
        }
    }

    #[test]
    fn a_non_routable_stage_is_refused() {
        for stage in RoutingStage::NOT_ROUTABLE {
            let mut p = policy();
            p["stages"][stage] = json!({"mode": "none"});
            assert_eq!(refused(&p), PolicyRejection::StageNotRoutable, "{stage}");
        }
    }

    #[test]
    fn a_stage_without_a_slot_cannot_name_a_service() {
        let without: Vec<_> = RoutingStage::ALL
            .into_iter()
            .filter(|s| !s.has_slot())
            .collect();
        assert_eq!(without.len(), 6);
        for stage in without {
            let mut p = policy();
            p["stages"][stage.as_str()] = service("svc-a");
            assert_eq!(refused(&p), PolicyRejection::StageUnimplemented);
        }
    }

    #[test]
    fn removed_fallback_fields_are_refused_everywhere() {
        for field in ["fallbacks", "fallback_on"] {
            for path in ["", "/stages", "/stages/reflection", "/stages/practice"] {
                let mut p = policy();
                p["stages"]["reflection"] = service("svc-a");
                p.pointer_mut(path).unwrap()[field] = json!([]);
                assert_eq!(
                    refused(&p),
                    PolicyRejection::InvalidPolicy,
                    "{path} {field}"
                );
            }
        }
    }

    #[test]
    fn another_namespace_is_refused() {
        assert_eq!(
            RoutingPolicy::parse(&policy(), "other"),
            Err(PolicyRejection::InvalidPolicy)
        );
    }

    #[test]
    fn values_and_types_outside_the_shape_are_refused() {
        let bad = [
            ("/schema", json!("rsia.model_routing_policy.v2")),
            ("/namespace", json!(1)),
            ("/sampling_profile", json!("temperature_one_v1")),
            ("/stages", json!([])),
            ("/stages/reflection", json!("none")),
            ("/stages/reflection", json!({})),
            ("/stages/reflection", json!({"mode": "auto"})),
            ("/stages/reflection", json!({"mode": "service"})),
            (
                "/stages/reflection",
                json!({"mode": "service", "service_id": 1}),
            ),
            (
                "/stages/reflection",
                json!({"mode": "none", "service_id": "svc-a"}),
            ),
        ];
        for (path, value) in bad {
            let mut p = policy();
            *p.pointer_mut(path).unwrap() = value.clone();
            assert_eq!(
                refused(&p),
                PolicyRejection::InvalidPolicy,
                "{path} {value}"
            );
        }
        for key in ["schema", "namespace", "sampling_profile", "stages"] {
            let mut p = policy();
            p.as_object_mut().unwrap().remove(key);
            assert_eq!(refused(&p), PolicyRejection::InvalidPolicy, "{key}");
        }
        assert_eq!(refused(&json!(null)), PolicyRejection::InvalidPolicy);
    }

    #[test]
    fn canonical_length_is_bounded_and_judged_first() {
        let sized = |bytes: usize| {
            let mut p = policy();
            p["stages"]["reflection"] = service("");
            let base = serde_json::to_vec(&p).unwrap().len();
            p["stages"]["reflection"] = service(&"a".repeat(bytes - base));
            assert_eq!(serde_json::to_vec(&p).unwrap().len(), bytes);
            p
        };
        accepted(&sized(MAX_POLICY_BYTES));
        assert_eq!(
            refused(&sized(MAX_POLICY_BYTES + 1)),
            PolicyRejection::InvalidPolicy
        );
        let mut long_and_incomplete = sized(MAX_POLICY_BYTES * 2);
        long_and_incomplete["stages"]
            .as_object_mut()
            .unwrap()
            .remove("merge");
        assert_eq!(
            refused(&long_and_incomplete),
            PolicyRejection::InvalidPolicy
        );
    }

    #[test]
    fn shape_is_judged_before_the_referenced_services() {
        let mut p = policy();
        p["stages"]["reflection"] = service("unregistered");
        p["stages"].as_object_mut().unwrap().remove("merge");
        assert_eq!(refused(&p), PolicyRejection::StageMissing);
    }

    fn check(facts_of: ServiceFacts, profile: &str) -> std::result::Result<(), PolicyRejection> {
        let mut p = policy();
        p["sampling_profile"] = json!(profile);
        p["stages"]["ranking"] = service("svc-a");
        accepted(&p).check_services(&[("svc-a".to_owned(), facts_of)].into())
    }

    #[test]
    fn a_referenced_service_must_be_bindable() {
        for (endpoint, kind) in [
            ("https://api.example.test/v1", "console_api_key"),
            ("https://127.0.0.1:8443", "cloud_provider"),
            ("http://127.0.0.1:8080", "local_loopback"),
            ("http://[::1]:8080/v1/chat", "local_loopback"),
        ] {
            let mut f = facts();
            f.endpoint = endpoint.into();
            f.credential_kind = kind.into();
            assert_eq!(check(f, "vendor_default_v1"), Ok(()), "{endpoint} {kind}");
        }
        let mutations: [fn(&mut ServiceFacts); 11] = [
            |f| f.active = false,
            |f| f.protocol = "responses_v1".into(),
            |f| f.credential_kind = "oauth".into(),
            |f| f.endpoint = "http://api.example.test".into(),
            |f| f.endpoint = "http://localhost:8080".into(),
            |f| f.endpoint = "http://127.0.0.1.example.test:80".into(),
            |f| f.endpoint = "http://127.0.0.1:8080@example.test".into(),
            |f| f.endpoint = "http://127.0.0.1".into(),
            |f| f.endpoint = "http://[::1]:70000".into(),
            |f| f.endpoint = "https://user@api.example.test".into(),
            |f| f.endpoint = "https://".into(),
        ];
        for (index, mutate) in mutations.into_iter().enumerate() {
            let mut f = facts();
            mutate(&mut f);
            assert_eq!(
                check(f, "vendor_default_v1"),
                Err(PolicyRejection::ServiceInvalid),
                "{index}"
            );
        }
        let mut p = policy();
        p["stages"]["ranking"] = service("svc-a");
        assert_eq!(
            accepted(&p).check_services(&BTreeMap::new()),
            Err(PolicyRejection::ServiceInvalid)
        );
    }

    #[test]
    fn the_credential_kind_must_pair_with_the_endpoint() {
        let with = |endpoint: &str, kind: &str| {
            let mut f = facts();
            f.endpoint = endpoint.into();
            f.credential_kind = kind.into();
            check(f, "vendor_default_v1")
        };
        // `https` to a loopback address is not a loopback endpoint.
        assert_eq!(with("https://127.0.0.1:8443", "console_api_key"), Ok(()));
        for (endpoint, kind) in [
            ("https://api.example.test", "local_loopback"),
            ("https://127.0.0.1:8443", "local_loopback"),
            ("http://127.0.0.1:80", "console_api_key"),
            ("http://[::1]:80", "cloud_provider"),
        ] {
            assert_eq!(
                with(endpoint, kind),
                Err(PolicyRejection::ServiceInvalid),
                "{endpoint} {kind}"
            );
        }
    }

    #[test]
    fn a_malformed_endpoint_is_refused_with_its_paired_kind() {
        // Each kind is the one the scheme calls for, so only the endpoint is wrong.
        for (endpoint, kind) in [
            ("https://api.example.test/v1?key=1", "console_api_key"),
            ("https://api.example.test/v1#part", "console_api_key"),
            ("http://127.0.0.1:8080/v1?key=1", "local_loopback"),
            ("http://api.example.test", "local_loopback"),
            ("http://localhost:8080", "local_loopback"),
            ("http://127.0.0.1.example.test:80", "local_loopback"),
            ("http://127.0.0.1:8080@example.test", "local_loopback"),
            ("http://127.0.0.1", "local_loopback"),
            ("http://[::1]:70000", "local_loopback"),
        ] {
            let mut f = facts();
            f.endpoint = endpoint.into();
            f.credential_kind = kind.into();
            assert_eq!(
                check(f, "vendor_default_v1"),
                Err(PolicyRejection::ServiceInvalid),
                "{endpoint} {kind}"
            );
        }
    }

    #[test]
    fn an_endpoint_needs_a_well_formed_host_and_port() {
        let judged = |endpoint: &str, kind: &str| {
            let mut f = facts();
            f.endpoint = endpoint.into();
            f.credential_kind = kind.into();
            check(f, "vendor_default_v1")
        };
        for endpoint in [
            "https://:443",
            "https://[",
            "https://[::1",
            "https://[zz]:443",
            "https://[127.0.0.1]",
            "https://[::1]x",
            "https://[::1]:",
            "https://a b",
            "https://exa\nmple.com",
            "https://example.com/a b",
            "https://example.com/a\nb",
            "https://example.com/\u{7f}",
            "https://example.com/\u{3000}",
            "https://exa_mple.com",
            "https://a\\b",
            "https://example.com:abc",
            "https://example.com:+443",
            "https://:99999",
            "https://example.com:99999",
            "https://example.com:0",
            "https://example.com:",
        ] {
            assert_eq!(
                judged(endpoint, "console_api_key"),
                Err(PolicyRejection::ServiceInvalid),
                "{endpoint:?}"
            );
        }
        for endpoint in ["http://127.0.0.1:0", "http://[::1]:0", "http://[::1]"] {
            assert_eq!(
                judged(endpoint, "local_loopback"),
                Err(PolicyRejection::ServiceInvalid),
                "{endpoint:?}"
            );
        }
        for (endpoint, kind) in [
            (
                "https://api.example.com/v1/chat/completions",
                "console_api_key",
            ),
            (
                "http://127.0.0.1:8080/v1/chat/completions",
                "local_loopback",
            ),
            ("https://example.com", "console_api_key"),
            ("https://example.com:443/v1", "console_api_key"),
            ("https://[::1]:8443/x", "console_api_key"),
            ("http://[::1]:1/v1", "local_loopback"),
        ] {
            assert_eq!(judged(endpoint, kind), Ok(()), "{endpoint}");
        }
    }

    #[test]
    fn every_referenced_service_must_support_the_sampling_profile() {
        assert_eq!(
            check(facts(), "temperature_zero_v1"),
            Err(PolicyRejection::SamplingUnsupported)
        );
        let mut p = policy();
        p["stages"]["reflection"] = service("svc-a");
        p["stages"]["ranking"] = service("svc-b");
        let mut other = facts();
        other.sampling_support = vec!["temperature_zero_v1".into()];
        let mut services: BTreeMap<String, ServiceFacts> =
            [("svc-a".into(), facts()), ("svc-b".into(), other)].into();
        assert_eq!(
            accepted(&p).check_services(&services),
            Err(PolicyRejection::SamplingUnsupported)
        );
        // An unbindable service outranks a profile gap on an earlier one.
        p["sampling_profile"] = json!("temperature_zero_v1");
        services.get_mut("svc-b").unwrap().active = false;
        assert_eq!(
            accepted(&p).check_services(&services),
            Err(PolicyRejection::ServiceInvalid)
        );
    }

    #[test]
    fn rejections_carry_the_wire_codes() {
        for (rejection, code) in [
            (PolicyRejection::StageMissing, "routing_stage_missing"),
            (PolicyRejection::StageNotRoutable, "stage_not_routable"),
            (PolicyRejection::InvalidPolicy, "invalid_routing_policy"),
            (
                PolicyRejection::StageUnimplemented,
                "routing_stage_unimplemented",
            ),
            (PolicyRejection::ServiceInvalid, "routing_service_invalid"),
            (
                PolicyRejection::SamplingUnsupported,
                "sampling_profile_unsupported",
            ),
        ] {
            assert_eq!(rejection.to_string(), code);
        }
    }
}
