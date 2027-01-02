//! Read-only views: not wired yet. What follows the dispatch stub is what every
//! view shares (plan2:H1-04): request bounds, `page_size`, cursors and the byte
//! limits of a page.
// Remove when the first view is wired; until then only the tests call these.
#![cfg_attr(not(test), allow(dead_code))]
use super::*;
use serde_json::Map;

mod candidate_diff;
mod candidates;
pub(super) mod findings;
mod jobs_budget;
mod releases;
mod reports;
mod skills;

pub(super) const OPERATIONS: [&str; 13] = [
    "view.budget.summary",
    "view.candidate.diff",
    "view.candidates.list",
    "view.candidates.pending",
    "view.findings.list",
    "view.jobs.list",
    "view.memory.banks",
    "view.memory.recall",
    "view.memory.records",
    "view.releases.chain",
    "view.reports.list",
    "view.skills.list",
    "view.skills.search",
];

/// Read-only view execution context carrying only the validated namespace
/// (`plan2:H1-09`). Never carries actor, role, credentials, or write handles.
///
/// Compile-time boundary checks (`plan2:H1-09`):
///
/// Positive twin (constructs a validated [`ViewContext`] and reads its namespace):
/// ```no_run
/// # fn check() -> evo_core::Result<()> {
/// let ctx = evo_engine::dispatch::ViewContext::new("ns_a")?;
/// let _ns: &str = ctx.namespace();
/// # Ok(()) }
/// ```
///
/// Forbidden: reading `actor()` on [`ViewContext`]:
/// ```compile_fail
/// # fn check(ctx: &evo_engine::dispatch::ViewContext) {
/// let _ = ctx.actor();
/// # }
/// ```
///
/// Forbidden: reading `role()` on [`ViewContext`]:
/// ```compile_fail
/// # fn check(ctx: &evo_engine::dispatch::ViewContext) {
/// let _ = ctx.role();
/// # }
/// ```
///
/// Forbidden: dereferencing [`ViewContext`] into [`evo_core::Context`]:
/// ```compile_fail
/// # fn check(ctx: &evo_engine::dispatch::ViewContext) {
/// let _: &evo_core::Context = &*ctx;
/// # }
/// ```
///
/// Forbidden: converting [`ViewContext`] into [`evo_core::Context`]:
/// ```compile_fail
/// # fn check(ctx: evo_engine::dispatch::ViewContext) {
/// let _: evo_core::Context = ctx.into();
/// # }
/// ```
///
/// Forbidden: constructing [`ViewContext`] with struct literal bypassing validation:
/// ```compile_fail
/// # fn check() {
/// let _ = evo_engine::dispatch::ViewContext { namespace: "ns_a".into() };
/// # }
/// ```
///
/// Forbidden: destructuring private `namespace` field on [`ViewContext`] outside its module:
/// ```compile_fail
/// # fn check(ctx: evo_engine::dispatch::ViewContext) {
/// let evo_engine::dispatch::ViewContext { namespace: _ } = ctx;
/// # }
/// ```
///
/// Forbidden: opening a write `session()` directly from [`ViewContext`]:
/// ```compile_fail
/// # fn check(ctx: &evo_engine::dispatch::ViewContext) {
/// let _ = ctx.session();
/// # }
/// ```
///
/// Positive twin (opens a read-only transaction through [`ViewContext::begin_read`]):
/// ```no_run
/// # async fn check(ctx: &evo_engine::dispatch::ViewContext, ro: &evo_storage::views::ReadOnlyStore) -> evo_core::Result<()> {
/// let tx = ctx.begin_read(ro).await?;
/// tx.close().await?;
/// # Ok(()) }
/// ```
///
/// Forbidden: calling `put()` on the transaction returned by [`ViewContext::begin_read`]:
/// ```compile_fail
/// # async fn check(ctx: &evo_engine::dispatch::ViewContext, ro: &evo_storage::views::ReadOnlyStore, c: &evo_core::Context) -> evo_core::Result<()> {
/// let mut tx = ctx.begin_read(ro).await?;
/// tx.put(c, "artifact", "id", "admin", &serde_json::json!({"id": "id"})).await?;
/// # Ok(()) }
/// ```
///
/// Forbidden: calling `commit()` on the transaction returned by [`ViewContext::begin_read`]:
/// ```compile_fail
/// # async fn check(ctx: &evo_engine::dispatch::ViewContext, ro: &evo_storage::views::ReadOnlyStore) -> evo_core::Result<()> {
/// let tx = ctx.begin_read(ro).await?;
/// tx.commit().await?;
/// # Ok(()) }
/// ```
///
/// Positive twin (exhaustive match over all five [`evo_core::Role`] variants):
/// ```no_run
/// # fn check(role: evo_core::Role) {
/// match role {
///     evo_core::Role::Agent
///     | evo_core::Role::Host
///     | evo_core::Role::Evaluator
///     | evo_core::Role::Admin
///     | evo_core::Role::Worker => {}
/// }
/// # }
/// ```
///
/// Forbidden: referencing `evo_core::Role::Observer` (Observer exists only at HTTP layer):
/// ```compile_fail
/// # fn check() {
/// let _ = evo_core::Role::Observer;
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewContext {
    namespace: String,
}

impl ViewContext {
    pub fn new(namespace: impl Into<String>) -> Result<Self> {
        let namespace = namespace.into();
        evo_core::identifier(&namespace)?;
        Ok(Self { namespace })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub async fn begin_read(
        &self,
        store: &evo_storage::views::ReadOnlyStore,
    ) -> Result<evo_storage::views::ReadOnlyTx> {
        store.begin_read(self.namespace()).await
    }
}

/// Maximum accepted raw request size for synchronous read-only views (16 KiB, `plan2:H1-04`).
pub const VIEW_REQUEST_MAX_BYTES: usize = REQUEST_MAX_BYTES;

/// Reports whether a registered `view.*` operation has a live handler wired.
#[must_use]
pub fn is_view_wired(operation: &str) -> bool {
    matches!(
        operation,
        "view.jobs.list"
            | "view.budget.summary"
            | "view.skills.list"
            | "view.skills.search"
            | "view.findings.list"
            | "view.candidates.list"
            | "view.candidates.pending"
            | "view.candidate.diff"
            | "view.releases.chain"
            | "view.reports.list"
    )
}

/// Executes a wired synchronous read-only view strictly against a
/// [`evo_storage::views::ReadOnlyStore`] under [`ViewContext`] (`plan2:H1-02`, `plan2:H1-09`).
pub(super) async fn execute_view(
    ctx: &ViewContext,
    store: &evo_storage::views::ReadOnlyStore,
    operation: &str,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    match operation {
        "view.jobs.list" => {
            jobs_budget::jobs_list(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.budget.summary" => {
            jobs_budget::budget_summary(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.skills.list" => {
            skills::skills_list(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.skills.search" => {
            skills::skills_search(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.findings.list" => {
            findings::findings_list(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.candidates.list" => {
            candidates::candidates_list(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.candidates.pending" => {
            candidates::candidates_pending(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.candidate.diff" => {
            candidates::candidate_diff(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.releases.chain" => {
            releases::releases_chain(ctx, store, request, request_bytes, as_of_ms).await
        }
        "view.reports.list" => {
            reports::reports_list(ctx, store, request, request_bytes, as_of_ms).await
        }
        op if OPERATIONS.contains(&op) => {
            Err(Error::Invalid("management_operation_not_wired".into()))
        }
        _ => Err(Error::Invalid("unknown_management_operation".into())),
    }
}

pub(super) fn dispatch(_ctx: &Context, _operation: &str) -> Result<()> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}

pub(super) const REQUEST_MAX_BYTES: usize = 16 * 1024;
pub(super) const CURSOR_MAX_BYTES: usize = 512;
pub(super) const RESPONSE_MAX_BYTES: usize = 448 * 1024;
pub(super) const ITEM_MAX_BYTES: usize = 446 * 1024;
pub(super) const DEFAULT_PAGE_SIZE: usize = 25;
const CURSOR_VERSION: &str = "rsia.view_cursor.v1";
/// Strings up to this long are never cut: identifiers and digests stay whole.
const UNCUT_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyKind {
    Int,
    Text,
}

/// One sort key value, as the response item holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(super) enum Key {
    Int(i64),
    Text(String),
}

/// A paginated view: its largest page and the types of its sort keys.
#[derive(Debug)]
pub(super) struct Paged {
    pub name: &'static str,
    pub max_page: usize,
    pub key: &'static [KeyKind],
}

const fn paged(name: &'static str, max_page: usize, key: &'static [KeyKind]) -> Paged {
    Paged {
        name,
        max_page,
        key,
    }
}

const INT_INT: &[KeyKind] = &[KeyKind::Int, KeyKind::Int];
const INT_TEXT: &[KeyKind] = &[KeyKind::Int, KeyKind::Text];
const TEXT: &[KeyKind] = &[KeyKind::Text];

pub(super) const PAGED: [Paged; 11] = [
    paged("view.candidates.list", 100, INT_INT),
    paged("view.candidates.pending", 100, INT_INT),
    paged("view.reports.list", 100, INT_INT),
    paged("view.skills.list", 50, TEXT),
    paged("view.skills.search", 50, INT_TEXT),
    paged("view.jobs.list", 100, INT_TEXT),
    paged("view.budget.summary", 100, TEXT),
    paged("view.memory.banks", 100, TEXT),
    paged("view.memory.records", 50, &[KeyKind::Int]),
    paged("view.memory.recall", 100, INT_TEXT),
    paged("view.findings.list", 50, &[KeyKind::Text, KeyKind::Text]),
];

/// The checked paging fields of one request.
#[derive(Debug)]
pub(super) struct PageRequest {
    pub page_size: usize,
    /// The last key of the page before; rows after it are wanted.
    pub after: Option<Vec<Key>>,
    pub filter_sha256: String,
}

/// One item in view order with its sort key, taken before any cut.
pub(super) struct Row {
    pub item: Value,
    pub key: Vec<Key>,
}

fn bound_exceeded() -> Error {
    Error::Invalid("view_bound_exceeded".into())
}

fn invalid_cursor() -> Error {
    Error::Invalid("invalid_cursor".into())
}

fn invalid_input() -> Error {
    Error::Invalid("invalid_input".into())
}

/// Canonical bytes: `serde_json` objects are sorted maps.
fn canonical(value: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Internal)
}

/// SHA-256 of the request without `cursor` and `page_size`, as it was sent.
pub(super) fn filter_sha256(request: &Value) -> Result<String> {
    let mut filter = request.as_object().ok_or_else(invalid_input)?.clone();
    filter.remove("cursor");
    filter.remove("page_size");
    evo_core::canonical_fingerprint(&filter)
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(bits >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// Unpadded base64url; `None` for anything `base64url` would not write.
fn from_base64url(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let mut bits = 0u32;
    let mut held = 0;
    for byte in text.bytes() {
        let value = ALPHABET.iter().position(|&symbol| symbol == byte)?;
        bits = bits << 6 | value as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // A lone final character, or set bits past the last byte, encode nothing.
    (held < 6 && bits == 0).then_some(out)
}

/// The cursor naming `last_key`. One too long to be accepted back is an error.
pub(super) fn encode_cursor(view: &Paged, filter: &str, last_key: &[Key]) -> Result<String> {
    let payload = serde_json::json!({
        "v": CURSOR_VERSION,
        "view": view.name,
        "filter_sha256": filter,
        "last_key": last_key,
    });
    let cursor = base64url(&canonical(&payload)?);
    if cursor.len() > CURSOR_MAX_BYTES {
        return Err(Error::Internal);
    }
    Ok(cursor)
}

/// The last key of a cursor that `encode_cursor` wrote for this view and filter.
pub(super) fn decode_cursor(view: &Paged, filter: &str, cursor: &str) -> Result<Vec<Key>> {
    if cursor.len() > CURSOR_MAX_BYTES {
        return Err(bound_exceeded());
    }
    let bytes = from_base64url(cursor).ok_or_else(invalid_cursor)?;
    let payload: Value = serde_json::from_slice(&bytes).map_err(|_| invalid_cursor())?;
    let values = payload
        .get("last_key")
        .and_then(Value::as_array)
        .filter(|values| values.len() == view.key.len())
        .ok_or_else(invalid_cursor)?;
    let last_key = view
        .key
        .iter()
        .zip(values)
        .map(|(kind, value)| match kind {
            KeyKind::Int => value.as_i64().map(Key::Int),
            KeyKind::Text => value.as_str().map(|text| Key::Text(text.into())),
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid_cursor)?;
    // Encoding it again must give the same text: that fixes the version, view,
    // filter, the four keys and the canonical form at once.
    match encode_cursor(view, filter, &last_key) {
        Ok(expected) if expected == cursor => Ok(last_key),
        _ => Err(invalid_cursor()),
    }
}

/// The request as an object holding only the paging fields and `own_keys`.
fn closed_object<'a>(
    request: &'a Value,
    request_bytes: usize,
    own_keys: &[&str],
) -> Result<&'a Map<String, Value>> {
    if request_bytes > REQUEST_MAX_BYTES {
        return Err(bound_exceeded());
    }
    let object = request.as_object().ok_or_else(invalid_input)?;
    let known =
        |key: &String| key == "cursor" || key == "page_size" || own_keys.contains(&key.as_str());
    if !object.keys().all(known) {
        return Err(invalid_input());
    }
    Ok(object)
}

/// `page_size` as an integer of any size, and `cursor` as a string; both may be
/// left out, neither may be `null`.
fn paging_fields(object: &Map<String, Value>) -> Result<(Option<i128>, Option<&str>)> {
    let page_size = match object.get("page_size") {
        None => None,
        Some(value) => Some(
            value
                .as_i64()
                .map(i128::from)
                .or_else(|| value.as_u64().map(i128::from))
                .ok_or_else(invalid_input)?,
        ),
    };
    let cursor = match object.get("cursor") {
        None => None,
        Some(value) => Some(value.as_str().ok_or_else(invalid_input)?),
    };
    Ok((page_size, cursor))
}

/// Checks a paginated view's request. `request_bytes` is the size as received;
/// the values of `own_keys` are the view's to check.
pub(super) fn page_request(
    view: &Paged,
    request: &Value,
    request_bytes: usize,
    own_keys: &[&str],
) -> Result<PageRequest> {
    let object = closed_object(request, request_bytes, own_keys)?;
    let (page_size, cursor) = paging_fields(object)?;
    let page_size = match page_size {
        None => DEFAULT_PAGE_SIZE,
        Some(size) => usize::try_from(size)
            .ok()
            .filter(|size| (1..=view.max_page).contains(size))
            .ok_or_else(bound_exceeded)?,
    };
    let filter_sha256 = filter_sha256(request)?;
    let after = cursor
        .map(|cursor| decode_cursor(view, &filter_sha256, cursor))
        .transpose()?;
    Ok(PageRequest {
        page_size,
        after,
        filter_sha256,
    })
}

/// Checks a request to a view that has one page: `page_size` is only checked
/// for its type and no cursor is accepted.
pub(super) fn single_request(
    request: &Value,
    request_bytes: usize,
    own_keys: &[&str],
) -> Result<()> {
    let object = closed_object(request, request_bytes, own_keys)?;
    match paging_fields(object)?.1 {
        None => Ok(()),
        Some(cursor) if cursor.len() > CURSOR_MAX_BYTES => Err(bound_exceeded()),
        Some(_) => Err(invalid_cursor()),
    }
}

/// Bytes a character takes inside a canonical JSON string.
fn escaped_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\u{8}' | '\t' | '\n' | '\u{c}' | '\r' => 2,
        '\0'..='\u{1f}' => 6,
        _ => c.len_utf8(),
    }
}

/// The string longer than `UNCUT_BYTES` that takes the most bytes.
fn longest_string(value: &mut Value) -> Option<(usize, &mut String)> {
    let children: Box<dyn Iterator<Item = &mut Value>> = match value {
        Value::String(text) if text.len() > UNCUT_BYTES => {
            return Some((text.chars().map(escaped_len).sum(), text));
        }
        Value::Array(items) => Box::new(items.iter_mut()),
        Value::Object(object) => Box::new(object.values_mut()),
        _ => return None,
    };
    children
        .filter_map(longest_string)
        .max_by_key(|(bytes, _)| *bytes)
}

/// Cuts the longest strings, at character boundaries, until the item fits, and
/// marks it `item_truncated`.
fn truncate_item(item: &mut Value) -> Result<()> {
    if canonical(item)?.len() <= ITEM_MAX_BYTES {
        return Ok(());
    }
    item.as_object_mut()
        .ok_or(Error::Internal)?
        .insert("item_truncated".into(), Value::Bool(true));
    loop {
        let excess = canonical(item)?.len().saturating_sub(ITEM_MAX_BYTES);
        if excess == 0 {
            return Ok(());
        }
        let (bytes, text) = longest_string(item).ok_or(Error::Internal)?;
        let budget = bytes.saturating_sub(excess);
        let mut used = 0;
        let mut end = 0;
        for (at, c) in text.char_indices() {
            used += escaped_len(c);
            if used > budget && end >= UNCUT_BYTES {
                break;
            }
            end = at + c.len_utf8();
        }
        if end == text.len() {
            return Err(Error::Internal);
        }
        text.truncate(end);
    }
}

/// The response for one page. `rows` follow the cursor in view order; the
/// caller reads one more than `page_size` so that a further page is known.
/// `extra` holds a view's own top-level fields. The page ends early rather than
/// pass the byte limit, always holds an item when there is one, and its cursor
/// names the last item it holds.
pub(super) fn assemble_page(
    view: &Paged,
    request: &PageRequest,
    rows: Vec<Row>,
    as_of_ms: i64,
    extra: Map<String, Value>,
) -> Result<Value> {
    let mut response = extra;
    response.insert("items".into(), Value::Array(Vec::new()));
    response.insert("next_cursor".into(), Value::Null);
    response.insert("as_of_ms".into(), as_of_ms.into());
    let mut response = Value::Object(response);
    // Everything but the items and the cursor value (`null` is four bytes).
    let mut size = canonical(&response)?.len() - 4;

    let available = rows.len();
    let mut items = Vec::new();
    let mut last_cursor = None;
    for (index, mut row) in rows.into_iter().take(request.page_size).enumerate() {
        truncate_item(&mut row.item)?;
        let cursor = encode_cursor(view, &request.filter_sha256, &row.key)?;
        let added = canonical(&row.item)?.len() + usize::from(index > 0);
        // The last row there is needs no cursor; any other may have to name itself.
        let tail = if index + 1 == available {
            4
        } else {
            cursor.len() + 2
        };
        if size + added + tail > RESPONSE_MAX_BYTES {
            break;
        }
        size += added;
        items.push(row.item);
        last_cursor = Some(cursor);
    }
    if items.is_empty() && available > 0 {
        return Err(Error::Internal);
    }
    if items.len() < available {
        response["next_cursor"] = last_cursor.map_or(Value::Null, Value::String);
    }
    response["items"] = Value::Array(items);
    Ok(response)
}

/// All that is shown of a withdrawn object.
pub(super) fn revoked_stub(id: &str) -> Value {
    serde_json::json!({"id": id, "state": "revoked"})
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn norms(path: &str) -> Value {
        let root = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/phase2/norms/n7-views-findings/"
        );
        serde_json::from_slice(&std::fs::read(format!("{root}{path}")).unwrap()).unwrap()
    }

    fn paged(name: &str) -> &'static Paged {
        PAGED.iter().find(|view| view.name == name).unwrap()
    }

    fn code<T: std::fmt::Debug>(result: Result<T>) -> String {
        match result {
            Err(Error::Invalid(code)) => code,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn text_key(value: &str) -> Key {
        Key::Text(value.into())
    }

    fn keys(value: &Value) -> Vec<Key> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|key| match key.as_i64() {
                Some(number) => Key::Int(number),
                None => text_key(key.as_str().unwrap()),
            })
            .collect()
    }

    fn request(view: &'static Paged, body: Value) -> Result<PageRequest> {
        let bytes = body.to_string().len();
        page_request(view, &body, bytes, &["state", "profile_id", "bank_id"])
    }

    #[test]
    fn view_table_matches_the_frozen_definitions() {
        let frozen = norms("views.json");
        let listed: Vec<&Value> = frozen["views"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|view| view["paginated"] == true)
            .collect();
        assert_eq!(listed.len(), PAGED.len());
        for view in listed {
            let name = view["name"].as_str().unwrap();
            let entry = paged(name);
            assert_eq!(entry.max_page, view["page_size"]["max"], "{name}");
            assert_eq!(view["page_size"]["default"], DEFAULT_PAGE_SIZE);
            assert_eq!(entry.key.len(), view["order"].as_array().unwrap().len());
            assert!(OPERATIONS.contains(&entry.name));
        }
        let common = &frozen["common_rules"];
        assert_eq!(common["request_max_bytes"], REQUEST_MAX_BYTES);
        assert_eq!(common["response_max_bytes"], RESPONSE_MAX_BYTES);
        assert_eq!(common["item_max_bytes"], ITEM_MAX_BYTES);
        assert_eq!(common["cursor_max_bytes"], CURSOR_MAX_BYTES);
    }

    #[test]
    fn cursor_vectors_round_trip() {
        let vectors = norms("vectors/view-cursor.json");
        let cases = vectors["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for case in cases {
            let view = paged(case["input"]["view"].as_str().unwrap());
            let filter = filter_sha256(&case["request"]).unwrap();
            assert_eq!(filter, case["input"]["filter_sha256"], "{}", case["id"]);
            let last = keys(&case["input"]["last_key"]);
            let cursor = encode_cursor(view, &filter, &last).unwrap();
            assert_eq!(cursor, case["base64url_unpadded"], "{}", case["id"]);
            assert_eq!(cursor.len(), case["encoded_bytes_unpadded"]);
            assert_eq!(decode_cursor(view, &filter, &cursor).unwrap(), last);
            let mut body = case["request"].clone();
            body["cursor"] = json!(cursor);
            assert_eq!(request(view, body).unwrap().after, Some(last));
        }
    }

    #[test]
    fn cursor_vectors_are_refused() {
        let vectors = norms("vectors/view-cursor.json");
        let rejected = vectors["rejected"].as_array().unwrap();
        assert_eq!(rejected.len(), 4);
        let empty = filter_sha256(&json!({})).unwrap();
        for case in rejected {
            let cursor = case["cursor"].as_str().unwrap();
            let refused = decode_cursor(paged("view.jobs.list"), &empty, cursor);
            assert_eq!(code(refused), case["error_code"], "{}", case["id"]);
        }
    }

    #[test]
    fn a_cursor_is_bound_to_its_view_filter_and_key_shape() {
        let jobs = paged("view.jobs.list");
        let filter = filter_sha256(&json!({"state": "queued"})).unwrap();
        let last = vec![Key::Int(7), text_key("job-1")];
        let good = encode_cursor(jobs, &filter, &last).unwrap();
        assert_eq!(decode_cursor(jobs, &filter, &good).unwrap(), last);

        let other = filter_sha256(&json!({})).unwrap();
        assert_eq!(code(decode_cursor(jobs, &other, &good)), "invalid_cursor");
        let recall = paged("view.memory.recall");
        assert_eq!(
            code(decode_cursor(recall, &filter, &good)),
            "invalid_cursor"
        );

        let forged = |text: String| base64url(text.as_bytes());
        let body = |v: &str, key: &str| {
            format!(
                "{{\"filter_sha256\":\"{filter}\",\"last_key\":{key},\"v\":\"{v}\",\"view\":\"view.jobs.list\"}}"
            )
        };
        let cursors = [
            forged(body("rsia.view_cursor.v2", "[7,\"job-1\"]")),
            forged(body("rsia.view_cursor.v1", "[]")),
            forged(body("rsia.view_cursor.v1", "[7]")),
            forged(body("rsia.view_cursor.v1", "[\"7\",\"job-1\"]")),
            forged(body("rsia.view_cursor.v1", "[7,8]")),
            forged(body("rsia.view_cursor.v1", "[7,\"job-1\",1]")),
            forged(body("rsia.view_cursor.v1", "[7.0,\"job-1\"]")),
            forged(body(
                "rsia.view_cursor.v1",
                "[9223372036854775808,\"job-1\"]",
            )),
            forged(body("rsia.view_cursor.v1", "[null,\"job-1\"]")),
            forged("[]".into()),
            forged("not json".into()),
            base64url(&[0xff, 0xfe]),
            String::new(),
            "a".into(),
            format!("{good}="),
            format!("{good}A"),
            format!("+{}", &good[1..]),
            format!("{} {}", &good[..4], &good[4..]),
        ];
        for cursor in cursors {
            let refused = decode_cursor(jobs, &filter, &cursor);
            assert_eq!(code(refused), "invalid_cursor", "{cursor}");
        }
        // Unused low bits in the last character must be zero.
        assert_eq!(base64url(b"a"), "YQ");
        assert_eq!(from_base64url("YQ"), Some(b"a".to_vec()));
        assert_eq!(from_base64url("YR"), None);
        for length in 0..70 {
            let bytes: Vec<u8> = (0..length).map(|i| (i * 37 + 250) as u8).collect();
            assert_eq!(from_base64url(&base64url(&bytes)), Some(bytes));
        }
    }

    #[test]
    fn the_longest_legal_keys_fit_the_cursor_limit() {
        let long = "r".repeat(128);
        for view in &PAGED {
            let mut last: Vec<Key> = view
                .key
                .iter()
                .map(|kind| match kind {
                    KeyKind::Int => Key::Int(i64::MIN),
                    KeyKind::Text => text_key(&long),
                })
                .collect();
            // Its keys are a severity word and a 32-digit finding key.
            if view.name == "view.findings.list" {
                last = vec![text_key("critical"), text_key(&"f".repeat(32))];
            }
            let cursor = encode_cursor(view, &"f".repeat(64), &last).unwrap();
            assert!(cursor.len() <= CURSOR_MAX_BYTES, "{}", view.name);
        }
        // A key that would not fit is never handed out.
        let oversized = [text_key(&"r".repeat(600))];
        let skills = paged("view.skills.list");
        assert!(matches!(
            encode_cursor(skills, &"f".repeat(64), &oversized),
            Err(Error::Internal)
        ));
    }

    #[test]
    fn request_bytes_and_page_size_are_bounded() {
        let jobs = paged("view.jobs.list");
        let body = json!({});
        assert!(page_request(jobs, &body, REQUEST_MAX_BYTES, &[]).is_ok());
        let over = page_request(jobs, &body, REQUEST_MAX_BYTES + 1, &[]);
        assert_eq!(code(over), "view_bound_exceeded");

        assert_eq!(request(jobs, json!({})).unwrap().page_size, 25);
        for view in &PAGED {
            let at = request(view, json!({ "page_size": view.max_page })).unwrap();
            assert_eq!(at.page_size, view.max_page);
            assert_eq!(request(view, json!({"page_size": 1})).unwrap().page_size, 1);
            let over = request(view, json!({ "page_size": view.max_page + 1 }));
            assert_eq!(code(over), "view_bound_exceeded", "{}", view.name);
        }
        for size in [json!(0), json!(-1), json!(u64::MAX)] {
            let refused = request(jobs, json!({ "page_size": size }));
            assert_eq!(code(refused), "view_bound_exceeded");
        }
    }

    #[test]
    fn misshapen_requests_are_invalid_input() {
        let jobs = paged("view.jobs.list");
        for body in [
            json!(null),
            json!([]),
            json!("x"),
            json!({"unknown": 1}),
            json!({"page_size": null}),
            json!({"page_size": "5"}),
            json!({"page_size": 1.5}),
            json!({"page_size": true}),
            json!({"cursor": null}),
            json!({"cursor": 7}),
        ] {
            assert_eq!(code(request(jobs, body.clone())), "invalid_input", "{body}");
        }
        let long = json!({"cursor": "A".repeat(CURSOR_MAX_BYTES + 1)});
        assert_eq!(code(request(jobs, long)), "view_bound_exceeded");
        let full = json!({"cursor": "A".repeat(CURSOR_MAX_BYTES)});
        assert_eq!(code(request(jobs, full)), "invalid_cursor");
    }

    #[test]
    fn the_filter_digest_ignores_cursor_and_page_size_only() {
        let base = filter_sha256(&json!({"state": "queued"})).unwrap();
        let paged_request = json!({"state": "queued", "page_size": 9, "cursor": "x"});
        assert_eq!(filter_sha256(&paged_request).unwrap(), base);
        assert_ne!(filter_sha256(&json!({})).unwrap(), base);
        assert_ne!(filter_sha256(&json!({"state": "failed"})).unwrap(), base);
    }

    #[test]
    fn views_without_pages_take_no_cursor() {
        let single = |body: Value| single_request(&body, body.to_string().len(), &["profile_id"]);
        assert!(single(json!({"profile_id": "p"})).is_ok());
        assert!(single(json!({"profile_id": "p", "page_size": 1})).is_ok());
        assert!(single(json!({"page_size": 100000})).is_ok());
        assert!(single(json!({"page_size": -3})).is_ok());
        assert_eq!(code(single(json!({"cursor": "x"}))), "invalid_cursor");
        let long = json!({"cursor": "A".repeat(513)});
        assert_eq!(code(single(long)), "view_bound_exceeded");
        for body in [
            json!({"cursor": null}),
            json!({"page_size": "1"}),
            json!({"page_size": 1.5}),
            json!({"state": "x"}),
            json!(1),
        ] {
            assert_eq!(code(single(body.clone())), "invalid_input", "{body}");
        }
        let over = single_request(&json!({}), REQUEST_MAX_BYTES + 1, &[]);
        assert_eq!(code(over), "view_bound_exceeded");
    }

    fn rows(sizes: &[usize]) -> Vec<Row> {
        sizes
            .iter()
            .enumerate()
            .map(|(i, size)| Row {
                item: json!({"job_id": format!("job-{i:03}"), "body": "x".repeat(*size)}),
                key: vec![Key::Int(1_000 - i as i64), text_key(&format!("job-{i:03}"))],
            })
            .collect()
    }

    fn page(page_size: usize, rows: Vec<Row>) -> Value {
        let jobs = paged("view.jobs.list");
        let request = request(jobs, json!({ "page_size": page_size })).unwrap();
        let response = assemble_page(jobs, &request, rows, 5, Map::new()).unwrap();
        assert!(response.to_string().len() <= RESPONSE_MAX_BYTES);
        response
    }

    fn ids(response: &Value) -> Vec<String> {
        let items = response["items"].as_array().unwrap();
        items
            .iter()
            .map(|item| item["job_id"].as_str().unwrap().to_owned())
            .collect()
    }

    fn next(response: &Value) -> Vec<Key> {
        let filter = filter_sha256(&json!({})).unwrap();
        let cursor = response["next_cursor"].as_str().unwrap();
        decode_cursor(paged("view.jobs.list"), &filter, cursor).unwrap()
    }

    #[test]
    fn a_page_ends_at_its_size_and_names_its_last_item() {
        let response = page(2, rows(&[1, 1, 1]));
        assert_eq!(ids(&response), ["job-000", "job-001"]);
        assert_eq!(next(&response), [Key::Int(999), text_key("job-001")]);
        assert_eq!(response["as_of_ms"], 5);
        // Exactly a page, or less: nothing follows.
        for count in [0, 1, 2] {
            let last = page(2, rows(&vec![1; count]));
            assert_eq!(ids(&last).len(), count);
            assert!(last["next_cursor"].is_null());
        }
    }

    #[test]
    fn a_page_ends_before_the_byte_limit_without_loss() {
        let response = page(5, rows(&[200_000, 200_000, 200_000]));
        assert_eq!(ids(&response), ["job-000", "job-001"]);
        assert_eq!(next(&response), [Key::Int(999), text_key("job-001")]);
        assert!(response["items"][0].get("item_truncated").is_none());

        // Walking every page returns each row once.
        let sizes = [300_000, 10, 446_000, 500_000, 100_000, 100_000, 300_000, 1];
        let mut seen = Vec::new();
        while seen.len() < sizes.len() {
            let start = seen.len();
            let response = page(3, rows(&sizes).split_off(start));
            let got = ids(&response);
            assert!(!got.is_empty(), "a page is never empty");
            seen.extend(got);
            assert_eq!(response["next_cursor"].is_null(), seen.len() == sizes.len());
        }
        let expected: Vec<String> = (0..sizes.len()).map(|i| format!("job-{i:03}")).collect();
        assert_eq!(seen, expected);
    }

    #[test]
    fn the_response_limit_is_exact() {
        // Two items fill the response to the byte; one more byte splits them.
        let filled = page(2, rows(&[229_000, 229_000])).to_string().len();
        let spare = RESPONSE_MAX_BYTES - filled;
        let exact = page(2, rows(&[229_000, 229_000 + spare]));
        assert_eq!(ids(&exact).len(), 2);
        assert_eq!(exact.to_string().len(), RESPONSE_MAX_BYTES);
        let over = page(2, rows(&[229_000, 229_000 + spare + 1]));
        assert_eq!(ids(&over), ["job-000"]);
        assert_eq!(next(&over), [Key::Int(1_000), text_key("job-000")]);
    }

    #[test]
    fn an_oversized_item_is_cut_at_a_character_boundary() {
        let empty = json!({"job_id": "job-000", "body": ""}).to_string().len();
        let at = page(25, rows(&[ITEM_MAX_BYTES - empty]));
        assert_eq!(at["items"][0].to_string().len(), ITEM_MAX_BYTES);
        assert!(at["items"][0].get("item_truncated").is_none());

        // One byte, three bytes, and six bytes once escaped.
        for unit in ["x", "\u{4e2d}", "\u{1}", "\"", "\u{1f600}"] {
            let body = unit.repeat(ITEM_MAX_BYTES / unit.len() + 1);
            let digest = "d".repeat(64);
            let mut row = rows(&[0]);
            row[0].item = json!({"job_id": "job-000", "digest": digest, "nested": {"body": body}});
            let response = page(25, row);
            let item = &response["items"][0];
            assert_eq!(item["item_truncated"], true, "{unit:?}");
            assert_eq!(item["digest"], digest);
            assert_eq!(item["job_id"], "job-000");
            let kept = item["nested"]["body"].as_str().unwrap();
            assert!(body.starts_with(kept));
            let length = item.to_string().len();
            assert!(
                length <= ITEM_MAX_BYTES && length > ITEM_MAX_BYTES - 8,
                "{unit:?} {length}"
            );
        }

        // Several long strings are cut until the item fits.
        let mut row = rows(&[0]);
        let half = "y".repeat(400_000);
        row[0].item = json!({"job_id": "job-000", "a": half, "b": half, "c": [half]});
        let response = page(25, row);
        assert!(response["items"][0].to_string().len() <= ITEM_MAX_BYTES);
        assert_eq!(response["items"][0]["item_truncated"], true);
    }

    #[test]
    fn an_item_that_cannot_be_cut_is_an_error_not_an_empty_page() {
        let jobs = paged("view.jobs.list");
        let request = request(jobs, json!({})).unwrap();
        // Only short strings, far too many of them.
        let mut row = rows(&[0]);
        row[0].item = json!({"job_id": "job-000", "many": vec!["z".repeat(100); 5_000]});
        let refused = assemble_page(jobs, &request, row, 5, Map::new());
        assert!(matches!(refused, Err(Error::Internal)));
        // Extra response fields that leave no room for one item.
        let mut extra = Map::new();
        extra.insert(
            "routing_binding".into(),
            json!("x".repeat(RESPONSE_MAX_BYTES)),
        );
        let refused = assemble_page(jobs, &request, rows(&[1]), 5, extra);
        assert!(matches!(refused, Err(Error::Internal)));
    }

    #[test]
    fn extra_fields_are_carried_and_counted() {
        let budget = paged("view.budget.summary");
        let request = request(budget, json!({})).unwrap();
        let mut extra = Map::new();
        extra.insert("routing_binding".into(), Value::Null);
        let response = assemble_page(budget, &request, Vec::new(), 9, extra).unwrap();
        assert_eq!(
            response,
            json!({"items": [], "next_cursor": null, "as_of_ms": 9, "routing_binding": null})
        );
    }

    #[test]
    fn a_withdrawn_object_keeps_only_its_id() {
        assert_eq!(
            revoked_stub("c-1"),
            json!({"id": "c-1", "state": "revoked"})
        );
    }

    #[test]
    fn view_context_has_only_namespace_and_role_has_no_observer() {
        let ctx = ViewContext::new("ns_a").unwrap();
        assert_eq!(ctx.namespace(), "ns_a");
        // Size equality with `String` plus exhaustive destructuring prove `ViewContext`
        // carries only its single `namespace` field (plan2:H1-09).
        assert_eq!(
            std::mem::size_of::<ViewContext>(),
            std::mem::size_of::<String>()
        );
        let ViewContext { namespace } = ctx;
        assert_eq!(namespace, "ns_a");

        for bad in ["", "ns/bad", "ns\0a", &"a".repeat(129)] {
            assert!(
                matches!(ViewContext::new(bad), Err(Error::Invalid(_))),
                "expected refusal for {bad:?}"
            );
        }

        // Exhaustive match fails to compile if Role gains an Observer variant (plan2:H1-09).
        for role in [
            Role::Agent,
            Role::Host,
            Role::Evaluator,
            Role::Admin,
            Role::Worker,
        ] {
            match role {
                Role::Agent | Role::Host | Role::Evaluator | Role::Admin | Role::Worker => {}
            }
        }
    }

    #[tokio::test]
    async fn view_context_opens_namespace_scoped_snapshot_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite3");
        let reader_store = Store::open(&db).await.unwrap();
        let writer_store = Store::open(&db).await.unwrap();

        let admin_a = Context::new("ns_a", "admin_1", Role::Admin).unwrap();
        let admin_b = Context::new("ns_b", "admin_1", Role::Admin).unwrap();
        let mut s = writer_store.session().await.unwrap();
        s.put(
            &admin_a,
            "artifact",
            "a1",
            "admin_1",
            &json!({"id": "a1", "v": 1}),
        )
        .await
        .unwrap();
        s.put(
            &admin_b,
            "artifact",
            "b1",
            "admin_1",
            &json!({"id": "b1", "v": 1}),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        let ro = evo_storage::views::ReadOnlyStore::from_store(&reader_store);
        let ctx = ViewContext::new("ns_a").unwrap();
        let mut tx = ctx.begin_read(&ro).await.unwrap();
        assert_eq!(tx.namespace(), "ns_a");
        assert!(tx.object_row("artifact", "a1").await.unwrap().is_some());
        assert!(tx.object_row("artifact", "b1").await.unwrap().is_none());

        // Concurrent write while tx is open must not leak into the active snapshot.
        let mut s2 = writer_store.session().await.unwrap();
        s2.put(
            &admin_a,
            "artifact",
            "a2",
            "admin_1",
            &json!({"id": "a2", "v": 2}),
        )
        .await
        .unwrap();
        s2.commit().await.unwrap();

        assert!(tx.object_row("artifact", "a2").await.unwrap().is_none());
        tx.close().await.unwrap();

        writer_store.close().await;
        reader_store.close().await;
    }
}
