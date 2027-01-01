//! The one bounded, non-streaming chat call shared by engine transports.
//!
//! Only sending code lives here: a registration that pins this file pins how a
//! request leaves the process and how its response is accepted and priced
//! (plan2:D-124).
use evo_core::{Error, Result, identifier};
use serde_json::Value;

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

pub(crate) struct BoundedChatCall<'a> {
    pub endpoint: &'a str,
    pub credential: &'a str,
    pub wire: &'a [u8],
    pub timeout_ms: u64,
    pub expected_model: &'a str,
    pub input_micros_per_million_tokens: u64,
    pub output_micros_per_million_tokens: u64,
    pub allow_empty_output: bool,
}

pub(crate) struct BoundedChatResponse {
    pub id: String,
    pub output: String,
    pub usage: Value,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub actual_cost_micros: i64,
    pub body: String,
}

pub(crate) fn append_bounded_body(body: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<()> {
    if body
        .len()
        .checked_add(chunk.len())
        .is_none_or(|n| n > limit)
    {
        return Err(Error::Conflict(
            "response body exceeds bound; capture incomplete".into(),
        ));
    }
    body.try_reserve(chunk.len()).map_err(|_| Error::Internal)?;
    body.extend_from_slice(chunk);
    Ok(())
}

pub(crate) fn bounded_chat_request(
    endpoint: &str,
    credential: &str,
    wire: &[u8],
    timeout_ms: u64,
) -> Result<reqwest::Request> {
    let mut request = reqwest::Request::new(
        reqwest::Method::POST,
        reqwest::Url::parse(endpoint).map_err(|_| Error::Forbidden)?,
    );
    request.headers_mut().insert(
        reqwest::header::CONTENT_TYPE,
        reqwest::header::HeaderValue::from_static("application/json"),
    );
    let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {credential}"))
        .map_err(|_| Error::Forbidden)?;
    authorization.set_sensitive(true);
    request
        .headers_mut()
        .insert(reqwest::header::AUTHORIZATION, authorization);
    *request.body_mut() = Some(wire.to_vec().into());
    *request.timeout_mut() = Some(std::time::Duration::from_millis(timeout_ms));
    Ok(request)
}

pub(crate) fn is_loopback_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback();
    }
    let ipv6_candidate = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = ipv6_candidate.parse::<std::net::Ipv6Addr>() {
        return ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
    }
    let domain = host.strip_suffix('.').unwrap_or(host);
    domain.eq_ignore_ascii_case("localhost")
        || (domain.len() > ".localhost".len()
            && domain[domain.len() - ".localhost".len()..].eq_ignore_ascii_case(".localhost"))
}

pub(crate) async fn send_bounded_chat(call: BoundedChatCall<'_>) -> Result<BoundedChatResponse> {
    let request = bounded_chat_request(call.endpoint, call.credential, call.wire, call.timeout_ms)?;
    let mut client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if is_loopback_url(request.url()) {
        client = client.no_proxy();
    }
    let client = client.build().map_err(|_| Error::Internal)?;
    let mut response = client.execute(request).await.map_err(|_| Error::Internal)?;
    if !response.status().is_success() {
        return Err(Error::Conflict(
            "registered provider rejected request; usage unresolved".into(),
        ));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(Error::Conflict(
            "provider response exceeds capture bound; usage unresolved".into(),
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Error::Conflict("provider body interrupted; usage unresolved".into()))?
    {
        append_bounded_body(&mut body, &chunk, MAX_RESPONSE_BYTES)?;
    }
    let value: Value = serde_json::from_slice(&body)
        .map_err(|_| Error::Conflict("provider response unreadable; usage unresolved".into()))?;
    let id = value["id"].as_str().ok_or(Error::Internal)?.to_string();
    identifier(&id)?;
    let actual_model = value["model"].as_str().ok_or(Error::Internal)?;
    if actual_model != call.expected_model {
        return Err(Error::Conflict(
            "provider actual model differs; retain unknown usage".into(),
        ));
    }
    let input = value["usage"]["prompt_tokens"]
        .as_u64()
        .ok_or(Error::Internal)?;
    let out = value["usage"]["completion_tokens"]
        .as_u64()
        .ok_or(Error::Internal)?;
    let micros = u128::from(input)
        .checked_mul(u128::from(call.input_micros_per_million_tokens))
        .and_then(|n| {
            n.checked_add(u128::from(out) * u128::from(call.output_micros_per_million_tokens))
        })
        .and_then(|n| n.checked_add(999_999))
        .ok_or(Error::Budget)?
        / 1_000_000;
    let actual_cost_micros = i64::try_from(micros).map_err(|_| Error::Budget)?;
    let output = if call.allow_empty_output {
        let message = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
            .and_then(|choice| choice.get("message"))
            .and_then(Value::as_object)
            .ok_or(Error::Internal)?;
        match message.get("content") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(text)) => {
                if text.len() > 256 * 1024 || text.contains('\0') {
                    return Err(Error::Invalid(
                        "actual provider output: expected text <= 262144 bytes".into(),
                    ));
                }
                text.clone()
            }
            Some(_) => return Err(Error::Internal),
        }
    } else {
        let output = value["choices"][0]["message"]["content"]
            .as_str()
            .ok_or(Error::Internal)?
            .to_string();
        evo_core::text(&output, "actual provider output", 256 * 1024)?;
        output
    };
    Ok(BoundedChatResponse {
        id,
        output,
        usage: value["usage"].clone(),
        input_tokens: input,
        output_tokens: out,
        actual_cost_micros,
        body: String::from_utf8(body).map_err(|_| Error::Internal)?,
    })
}
