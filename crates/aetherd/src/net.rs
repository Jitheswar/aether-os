use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aether_kernel::secret::{
    max_scrub_needle_len, scrub_secret_header_name, scrub_secret_text, MAX_SECRET_VALUE_BYTES,
};
use aether_proto::{CapabilityScope, ErrorCode, HttpMethod, ProtocolError};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, COOKIE, LOCATION};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Url};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub const NET_OP_PERMITS: usize = 8;
pub const MAX_REDIRECTS: usize = 5;
pub const MAX_NET_RESPONSE_BYTES: usize = 512 * 1024;
pub const MAX_NET_REQUEST_BODY_BYTES: usize = 256 * 1024;
pub const DEFAULT_NET_TIMEOUT_MS: u64 = 15_000;
pub const MAX_NET_TIMEOUT_MS: u64 = 60_000;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetFetchOutput {
    pub status: u16,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body_utf8: String,
    pub bytes: usize,
    pub truncated: bool,
}

/// Checks whether an IPv4 address is non-global / SSRF-unsafe.
fn is_blocked_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let o = ip.octets();
    // Loopback 127.0.0.0/8
    if o[0] == 127 {
        return !allow_loopback;
    }
    // Unspecified / "this network" 0.0.0.0/8
    if o[0] == 0 {
        return true;
    }
    // Private 10.0.0.0/8
    if o[0] == 10 {
        return true;
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return true;
    }
    // Link-local / cloud IMDS 169.254.0.0/16
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // Private 172.16.0.0/12
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return true;
    }
    // IETF Protocol Assignments 192.0.0.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return true;
    }
    // TEST-NET-1 192.0.2.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return true;
    }
    // 6to4 Relay Anycast 192.88.99.0/24
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return true;
    }
    // Private 192.168.0.0/16
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // Benchmarking 198.18.0.0/15
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    // TEST-NET-2 198.51.100.0/24
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    // TEST-NET-3 203.0.113.0/24
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // Multicast 224.0.0.0/4 and Reserved/Broadcast 240.0.0.0/4
    if o[0] >= 224 {
        return true;
    }
    false
}

/// Checks whether an IPv6 address is non-global / SSRF-unsafe using a strict
/// global-unicast (`2000::/3`) allowlist plus explicit embedded-IPv4 inspection.
fn is_blocked_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return !allow_loopback;
    }
    if ip.is_unspecified() {
        return true;
    }
    let seg = ip.segments();
    // IPv4-mapped ::ffff:0:0/96
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4, allow_loopback);
    }
    // Deprecated IPv4-compatible ::/96
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4, allow_loopback);
    }
    // NAT64 well-known prefix 64:ff9b::/96 (also blocked by global-unicast check below, explicit for clarity).
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        return true;
    }
    // Site-local fec0::/10, ULA fc00::/7, link-local fe80::/10, multicast ff00::/8
    // all fail the strict global unicast 2000::/3 allowlist.
    if (seg[0] & 0xe000) != 0x2000 {
        return true;
    }
    // Teredo 2001:0000::/32
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return true;
    }
    // Documentation 2001:db8::/32
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return true;
    }
    // 6to4 2002::/16 (can encode private IPv4)
    if seg[0] == 0x2002 {
        return true;
    }
    // Documentation 3fff::/20
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000 {
        return true;
    }
    false
}

/// Returns `true` if `ip` must be blocked from outbound agent HTTP egress.
pub fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_blocked_ipv6(v6, allow_loopback),
    }
}

/// Concrete marker error returned by [`SsrfSafeResolver`] so `reqwest::Error`'s
/// `source()` chain can be reliably classified as [`ErrorCode::SandboxDenied`]
/// even though `reqwest::Error::fmt` omits its inner source.
#[derive(Debug, Clone)]
pub struct SsrfDeniedError(pub String);

impl std::fmt::Display for SsrfDeniedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SsrfDeniedError {}

/// Walks the full `std::error::Error::source()` chain looking for [`SsrfDeniedError`].
fn find_ssrf_denied(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(ssrf) = e.downcast_ref::<SsrfDeniedError>() {
            return Some(ssrf.0.clone());
        }
        cur = e.source();
    }
    None
}

/// Custom DNS resolver that enforces the SSRF IP blocklist on every resolved address
/// before reqwest connects, preserving dual-stack address order.
pub struct SsrfSafeResolver {
    allow_loopback: bool,
}

impl SsrfSafeResolver {
    pub fn new(allow_loopback: bool) -> Self {
        Self { allow_loopback }
    }
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            // Check literal IP hosts directly too.
            let stripped = host.trim_matches(['[', ']']);
            if let Ok(ip) = stripped.parse::<IpAddr>() {
                if is_blocked_ip(ip, allow_loopback) {
                    return Err(
                        Box::new(SsrfDeniedError(format!("blocked target IP address {ip}")))
                            as Box<dyn std::error::Error + Send + Sync>,
                    );
                }
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }

            let resolved =
                tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host.as_str(), 0)))
                    .await
                    .map_err(|_| {
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("DNS resolution timed out for {host}"),
                        )) as Box<dyn std::error::Error + Send + Sync>
                    })?
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            let mut addrs: Vec<SocketAddr> = Vec::new();
            for sa in resolved {
                if is_blocked_ip(sa.ip(), allow_loopback) {
                    return Err(Box::new(SsrfDeniedError(format!(
                        "host {host} resolved to blocked IP {}",
                        sa.ip()
                    )))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                addrs.push(sa);
            }
            if addrs.is_empty() {
                return Err(Box::new(SsrfDeniedError(format!(
                    "DNS resolution returned no addresses for {host}"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Builds the single shared SSRF-safe `reqwest::Client` stored on `DaemonCtx`.
pub fn build_net_client(allow_loopback: bool) -> Result<Client, reqwest::Error> {
    Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .dns_resolver(Arc::new(SsrfSafeResolver::new(allow_loopback)))
        .build()
}

fn parse_canonical_host(parsed: &Url) -> Result<(String, Option<IpAddr>), ProtocolError> {
    let raw = parsed.host_str().ok_or_else(|| ProtocolError {
        code: ErrorCode::SandboxDenied,
        message: "URL missing host".to_string(),
    })?;
    let stripped = raw.trim_matches(['[', ']']);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return Ok((ip.to_string(), Some(ip)));
    }
    if raw.ends_with('.') {
        return Err(ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: "trailing dot in domain name is rejected".to_string(),
        });
    }
    Ok((raw.to_ascii_lowercase(), None))
}

/// Extracts canonical `(_scheme, _host, _port)` for `resolve_tool_cap("http_fetch")`.
pub fn normalize_url_for_cap(raw_url: &str) -> Result<(String, String, u16), ProtocolError> {
    let parsed = Url::parse(raw_url).map_err(|e| ProtocolError {
        code: ErrorCode::SandboxDenied,
        message: format!("invalid URL '{raw_url}': {e}"),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: "URL userinfo is forbidden".to_string(),
        });
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: format!("unsupported URL scheme '{scheme}' (only http/https allowed)"),
        });
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: "URL missing port".to_string(),
        })?;
    let raw_host = parsed.host_str().ok_or_else(|| ProtocolError {
        code: ErrorCode::SandboxDenied,
        message: "URL missing host".to_string(),
    })?;
    let stripped = raw_host.trim_matches(['[', ']']);
    let host = if let Ok(ip) = stripped.parse::<IpAddr>() {
        ip.to_string()
    } else {
        if raw_host.ends_with('.') {
            return Err(ProtocolError {
                code: ErrorCode::SandboxDenied,
                message: "trailing dot in domain name is rejected".to_string(),
            });
        }
        raw_host.to_ascii_lowercase()
    };
    Ok((scheme, host, port))
}

fn origin_tuple(parsed: &Url) -> Result<(String, String, u16), ProtocolError> {
    let scheme = parsed.scheme().to_ascii_lowercase();
    let (host, _) = parse_canonical_host(parsed)?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: "URL missing port".to_string(),
        })?;
    Ok((scheme, host, port))
}

fn check_url_against_net_cap(
    parsed: &Url,
    allowed_hosts: &[String],
    allowed_ports: &[u16],
    allow_http: bool,
    allow_loopback: bool,
) -> Result<(), ProtocolError> {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: "URL userinfo is forbidden".to_string(),
        });
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "https" => {}
        "http" if allow_http => {}
        "http" => {
            return Err(ProtocolError {
                code: ErrorCode::CapabilityDenied,
                message: "http:// is not permitted by this Net capability".to_string(),
            });
        }
        other => {
            return Err(ProtocolError {
                code: ErrorCode::SandboxDenied,
                message: format!("unsupported URL scheme '{other}'"),
            });
        }
    }

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: "URL missing port".to_string(),
        })?;
    if !allowed_ports.contains(&port) {
        return Err(ProtocolError {
            code: ErrorCode::CapabilityDenied,
            message: format!("port {port} is not permitted by this Net capability"),
        });
    }

    // Check literal IP hosts before consulting allowlist or making any socket calls.
    let (canon_host, literal_ip) = parse_canonical_host(parsed)?;
    if let Some(ip) = literal_ip {
        if is_blocked_ip(ip, allow_loopback) {
            return Err(ProtocolError {
                code: ErrorCode::SandboxDenied,
                message: format!("blocked target IP address {ip}"),
            });
        }
    }

    if !allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&canon_host))
    {
        return Err(ProtocolError {
            code: ErrorCode::CapabilityDenied,
            message: format!("host '{canon_host}' is not permitted by this Net capability"),
        });
    }

    Ok(())
}

/// Headers callers may never set (Host, framing, hop-by-hop).
fn is_forbidden_request_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

/// Returns `true` when `host` is a literal loopback address (127.0.0.0/8, `::1`,
/// IPv4-mapped loopback) or the name `localhost` (ASCII case-insensitive).
/// Brackets around IPv6 literals are accepted.
pub fn is_loopback_target(host: &str) -> bool {
    let stripped = host.trim_matches(['[', ']']);
    if stripped.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match stripped.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// A secret to inject into one outbound request header. `raw` is never logged:
/// the manual `Debug` impl omits it.
pub struct InjectedSecret<'a> {
    pub header_name: &'a str,
    pub scheme_prefix: Option<&'a str>,
    pub raw: &'a str,
}

impl std::fmt::Debug for InjectedSecret<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InjectedSecret")
            .field("header_name", &self.header_name)
            .field("scheme_prefix", &self.scheme_prefix)
            .field("raw", &"[REDACTED]")
            .finish()
    }
}

fn build_header_map(headers: &[(String, String)]) -> Result<HeaderMap, ProtocolError> {
    let mut map = HeaderMap::new();
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.trim().as_bytes()).map_err(|e| ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("invalid header name '{k}': {e}"),
        })?;
        // Never let callers override Host, framing, or hop-by-hop headers.
        if is_forbidden_request_header(name.as_str()) {
            continue;
        }
        let val = HeaderValue::from_str(v.trim()).map_err(|e| ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("invalid header value for '{k}': {e}"),
        })?;
        map.append(name, val);
    }
    Ok(map)
}

fn strip_sensitive_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(COOKIE);
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_http_fetch(
    client: &Client,
    net_ops: &Arc<Semaphore>,
    cap_scope: &CapabilityScope,
    method: HttpMethod,
    raw_url: &str,
    headers: &[(String, String)],
    body_utf8: Option<&str>,
    timeout_ms: u64,
    allow_loopback: bool,
    cancel: &CancellationToken,
    injected_secret: Option<InjectedSecret<'_>>,
) -> Result<NetFetchOutput, ProtocolError> {
    let raw = injected_secret.as_ref().map(|s| s.raw);
    let res = execute_http_fetch_inner(
        client,
        net_ops,
        cap_scope,
        method,
        raw_url,
        headers,
        body_utf8,
        timeout_ms,
        allow_loopback,
        cancel,
        injected_secret,
    )
    .await;
    match (res, raw) {
        (Err(mut e), Some(raw)) => {
            e.message = scrub_secret_text(&e.message, raw);
            Err(e)
        }
        (res, _) => res,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_http_fetch_inner(
    client: &Client,
    net_ops: &Arc<Semaphore>,
    cap_scope: &CapabilityScope,
    method: HttpMethod,
    raw_url: &str,
    headers: &[(String, String)],
    body_utf8: Option<&str>,
    timeout_ms: u64,
    allow_loopback: bool,
    cancel: &CancellationToken,
    injected_secret: Option<InjectedSecret<'_>>,
) -> Result<NetFetchOutput, ProtocolError> {
    let (allowed_hosts, allowed_ports, allow_http, cap_max_bytes, allowed_methods) = match cap_scope
    {
        CapabilityScope::Net {
            allowed_hosts,
            allowed_ports,
            allow_http,
            max_response_bytes,
            allowed_methods,
        } => (
            allowed_hosts,
            allowed_ports,
            *allow_http,
            (*max_response_bytes).min(MAX_NET_RESPONSE_BYTES),
            allowed_methods,
        ),
        _ => {
            return Err(ProtocolError {
                code: ErrorCode::CapabilityDenied,
                message: "capability is not Net".to_string(),
            });
        }
    };

    if !allowed_methods.contains(&method) {
        return Err(ProtocolError {
            code: ErrorCode::CapabilityDenied,
            message: format!(
                "HTTP method {} is not permitted by this Net capability",
                method.as_str()
            ),
        });
    }

    let normalized_body: Option<&str> = match (method, body_utf8) {
        (HttpMethod::Get | HttpMethod::Head, Some("")) => None,
        (HttpMethod::Get | HttpMethod::Head, Some(_)) => {
            return Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!("HTTP {} must not include a request body", method.as_str()),
            });
        }
        (_, Some(b)) => {
            if b.len() > MAX_NET_REQUEST_BODY_BYTES {
                return Err(ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: format!(
                        "HTTP request body exceeds MAX_NET_REQUEST_BODY_BYTES={MAX_NET_REQUEST_BODY_BYTES} bytes"
                    ),
                });
            }
            Some(b)
        }
        (_, None) => None,
    };

    let mut current_url = Url::parse(raw_url).map_err(|e| ProtocolError {
        code: ErrorCode::SandboxDenied,
        message: format!("invalid URL '{raw_url}': {e}"),
    })?;
    if injected_secret.is_some() {
        let https = current_url.scheme().eq_ignore_ascii_case("https");
        let loopback_ok = allow_loopback && current_url.host_str().is_some_and(is_loopback_target);
        if !https && !loopback_ok {
            return Err(ProtocolError {
                code: ErrorCode::SandboxDenied,
                message: "secret injection requires an https:// URL (plain http is allowed only \
                          for loopback targets when loopback is enabled)"
                    .to_string(),
            });
        }
    }
    check_url_against_net_cap(
        &current_url,
        allowed_hosts,
        allowed_ports,
        allow_http,
        allow_loopback,
    )?;

    let mut current_headers = build_header_map(headers)?;
    if let Some(inj) = injected_secret.as_ref() {
        let name = HeaderName::from_bytes(inj.header_name.trim().as_bytes()).map_err(|_| {
            ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: "invalid injection header name".to_string(),
            }
        })?;
        if is_forbidden_request_header(name.as_str()) {
            return Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!("header '{}' cannot carry an injected secret", name.as_str()),
            });
        }
        // Drop every caller-supplied value for this header (HeaderName is lowercase).
        current_headers.remove(&name);
        let value = match inj.scheme_prefix {
            Some(prefix) => format!("{prefix} {}", inj.raw),
            None => inj.raw.to_string(),
        };
        let mut hv = HeaderValue::from_str(&value).map_err(|_| ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: "injected secret is not a valid HTTP header value".to_string(),
        })?;
        hv.set_sensitive(true);
        current_headers.insert(name, hv);
    }
    let req_method = match method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Head => Method::HEAD,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
    };
    let timeout = Duration::from_millis(timeout_ms.clamp(1, MAX_NET_TIMEOUT_MS));

    let _permit = net_ops
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ProtocolError {
            code: ErrorCode::Internal,
            message: "net_ops semaphore closed".to_string(),
        })?;

    let mut redirects = 0usize;
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(ProtocolError {
                code: ErrorCode::Internal,
                message: "HTTP request timed out".to_string(),
            });
        }
        let rem = deadline - now;

        let mut req = client
            .request(req_method.clone(), current_url.clone())
            .headers(current_headers.clone())
            .timeout(rem);
        if let Some(body) = normalized_body {
            req = req.body(body.to_string());
        }

        let mut resp = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(ProtocolError {
                    code: ErrorCode::CapabilityRevoked,
                    message: "HTTP fetch cancelled".to_string(),
                });
            }
            res = req.send() => {
                match res {
                    Ok(r) => r,
                    Err(e) => {
                        if let Some(ssrf_msg) = find_ssrf_denied(&e) {
                            return Err(ProtocolError {
                                code: ErrorCode::SandboxDenied,
                                message: ssrf_msg,
                            });
                        }
                        return Err(ProtocolError {
                            code: ErrorCode::Internal,
                            message: format!("HTTP fetch failed: {e}"),
                        });
                    }
                }
            }
        };

        let status = resp.status();
        if injected_secret.is_some() && (300..=399).contains(&status.as_u16()) {
            return Err(ProtocolError {
                code: ErrorCode::SandboxDenied,
                message: format!(
                    "redirect ({}) refused for request with injected secret",
                    status.as_u16()
                ),
            });
        }
        if status.is_redirection() {
            if method.is_mutating() {
                return Err(ProtocolError {
                    code: ErrorCode::SandboxDenied,
                    message: format!(
                        "redirect ({}) refused for mutating HTTP method {}",
                        status.as_u16(),
                        method.as_str()
                    ),
                });
            }
            if redirects >= MAX_REDIRECTS {
                return Err(ProtocolError {
                    code: ErrorCode::SandboxDenied,
                    message: format!("too many redirects (limit {MAX_REDIRECTS})"),
                });
            }
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| ProtocolError {
                    code: ErrorCode::SandboxDenied,
                    message: "redirect response missing valid Location header".to_string(),
                })?;
            let next_url = current_url.join(loc).map_err(|e| ProtocolError {
                code: ErrorCode::SandboxDenied,
                message: format!("invalid redirect Location '{loc}': {e}"),
            })?;

            // Deny https -> http downgrade explicitly.
            if current_url.scheme() == "https" && next_url.scheme() == "http" {
                return Err(ProtocolError {
                    code: ErrorCode::SandboxDenied,
                    message: "redirect downgrade from https to http is forbidden".to_string(),
                });
            }

            check_url_against_net_cap(
                &next_url,
                allowed_hosts,
                allowed_ports,
                allow_http,
                allow_loopback,
            )?;

            if origin_tuple(&current_url)? != origin_tuple(&next_url)? {
                strip_sensitive_headers(&mut current_headers);
            }

            current_url = next_url;
            redirects += 1;
            continue;
        }

        let resp_headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.to_string(), s.to_string())))
            .collect();

        let mut body = Vec::new();
        let mut truncated = false;
        // With an injected secret, read ahead by `max_scrub_needle_len - 1` so raw,
        // JSON-escaped (2x), or percent-encoded (3x) secrets straddling the cap boundary
        // are still seen whole by the scrubber.
        let read_limit = match injected_secret.as_ref() {
            Some(inj) => {
                let extra = max_scrub_needle_len(inj.raw).saturating_sub(1);
                cap_max_bytes
                    .saturating_add(extra)
                    .min(MAX_NET_RESPONSE_BYTES + 3 * MAX_SECRET_VALUE_BYTES)
            }
            None => cap_max_bytes,
        };
        if req_method != Method::HEAD && cap_max_bytes > 0 {
            loop {
                let chunk_opt = tokio::select! {
                    _ = cancel.cancelled() => {
                        return Err(ProtocolError {
                            code: ErrorCode::CapabilityRevoked,
                            message: "HTTP fetch cancelled".to_string(),
                        });
                    }
                    res = tokio::time::timeout_at(deadline, resp.chunk()) => {
                        res.map_err(|_| ProtocolError {
                            code: ErrorCode::Internal,
                            message: "HTTP response read timed out".to_string(),
                        })?
                        .map_err(|e| ProtocolError {
                            code: ErrorCode::Internal,
                            message: format!("HTTP response read failed: {e}"),
                        })?
                    }
                };
                let Some(chunk) = chunk_opt else {
                    break;
                };
                let remaining = read_limit.saturating_sub(body.len());
                if chunk.len() > remaining {
                    body.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
        }

        if let Some(inj) = injected_secret.as_ref() {
            let raw = inj.raw;
            let mut truncated = truncated || body.len() > cap_max_bytes;
            let mut body_utf8 = scrub_secret_text(&String::from_utf8_lossy(&body), raw);
            // Header names are unconditionally lowercased by `http::HeaderName`, so scrub them
            // ASCII case-insensitively across all needle encodings.
            let resp_headers = resp_headers
                .into_iter()
                .map(|(k, v)| {
                    (
                        scrub_secret_header_name(&k, raw),
                        scrub_secret_text(&v, raw),
                    )
                })
                .collect();
            // Truncate unconditionally if scrub expansion pushed `body_utf8` past `cap_max_bytes`
            // so responses never exceed `Net.max_response_bytes` or `MAX_FRAME_BYTES`.
            if body_utf8.len() > cap_max_bytes {
                let mut end = cap_max_bytes;
                while !body_utf8.is_char_boundary(end) {
                    end -= 1;
                }
                body_utf8.truncate(end);
                truncated = true;
            }
            return Ok(NetFetchOutput {
                status: status.as_u16(),
                final_url: scrub_secret_text(current_url.as_str(), raw),
                headers: resp_headers,
                bytes: body_utf8.len(),
                body_utf8,
                truncated,
            });
        }

        let bytes = body.len();
        let body_utf8 = String::from_utf8_lossy(&body).into_owned();
        return Ok(NetFetchOutput {
            status: status.as_u16(),
            final_url: current_url.to_string(),
            headers: resp_headers,
            body_utf8,
            bytes,
            truncated,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn ssrf_blocklist_covers_ipv4_ipv6_and_embedded_forms() {
        let blocked = [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "3fff::1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_blocked_ip(ip, false), "{s} must be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_blocked_ip(ip, false), "{s} must be allowed");
        }

        assert!(!is_blocked_ip("127.0.0.1".parse().unwrap(), true));
        assert!(!is_blocked_ip("::1".parse().unwrap(), true));
        assert!(!is_blocked_ip("::ffff:127.0.0.1".parse().unwrap(), true));
        assert!(is_blocked_ip("169.254.169.254".parse().unwrap(), true));
    }

    #[tokio::test]
    async fn loopback_redirect_strips_auth_and_blocks_escape() {
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();

        let s1 = tokio::spawn(async move {
            let (mut sock, _) = listener1.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{addr2}/dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let s2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let has_auth = raw.contains("authorization:");
            let has_cookie = raw.contains("cookie:");
            let body = "ok-after-redirect";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            (has_auth, has_cookie)
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![addr1.port(), addr2.port()],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: aether_proto::default_net_allowed_methods(),
        };

        let out = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr1}/start"),
            &[
                ("Authorization".into(), "Bearer secret".into()),
                ("Cookie".into(), "sid=abc".into()),
            ],
            None,
            5000,
            true,
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(out.status, 200);
        assert_eq!(out.body_utf8, "ok-after-redirect");
        s1.await.unwrap();
        let (has_auth, has_cookie) = s2.await.unwrap();
        assert!(
            !has_auth,
            "Authorization must be stripped on cross-origin redirect"
        );
        assert!(
            !has_cookie,
            "Cookie must be stripped on cross-origin redirect"
        );

        // Without allow_loopback, 127.0.0.1 is rejected immediately as SandboxDenied.
        let blocked_client = build_net_client(false).unwrap();
        let err = execute_http_fetch(
            &blocked_client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr1}/start"),
            &[],
            None,
            5000,
            false,
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);
    }

    #[tokio::test]
    async fn dns_resolved_private_ip_via_reqwest_returns_sandbox_denied() {
        let client = build_net_client(false).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["localhost".into()],
            allowed_ports: vec![8080],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: aether_proto::default_net_allowed_methods(),
        };

        let err = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            "http://localhost:8080/",
            &[],
            None,
            5000,
            false,
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::SandboxDenied,
            "expected SandboxDenied for DNS-resolved loopback, got {err:?}"
        );
        assert!(
            err.message.contains("resolved to blocked IP"),
            "unexpected message: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn mutating_http_method_body_and_redirect_rejection() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /ok ") {
                    let body = "accepted";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap_post = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![addr.port()],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get, HttpMethod::Post],
        };

        let out = execute_http_fetch(
            &client,
            &sem,
            &cap_post,
            HttpMethod::Post,
            &format!("http://{addr}/ok"),
            &[
                ("Content-Type".into(), "application/json".into()),
                ("Connection".into(), "keep-alive".into()),
            ],
            Some("{\"ping\":1}"),
            5000,
            true,
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body_utf8, "accepted");

        let err = execute_http_fetch(
            &client,
            &sem,
            &cap_post,
            HttpMethod::Post,
            &format!("http://{addr}/redir"),
            &[],
            Some("{}"),
            5000,
            true,
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);

        let oversized = "x".repeat(MAX_NET_REQUEST_BODY_BYTES + 1);
        let err = execute_http_fetch(
            &client,
            &sem,
            &cap_post,
            HttpMethod::Post,
            &format!("http://{addr}/ok"),
            &[],
            Some(&oversized),
            5000,
            true,
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);

        let cap_ro = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![addr.port()],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get, HttpMethod::Head],
        };
        let err = execute_http_fetch(
            &client,
            &sem,
            &cap_ro,
            HttpMethod::Post,
            &format!("http://{addr}/ok"),
            &[],
            Some("{}"),
            5000,
            true,
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);

        srv.await.unwrap();
    }
    fn extract_header(raw_req: &str, name: &str) -> Option<String> {
        for line in raw_req.split("\r\n").skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(name) {
                    return Some(v.strip_prefix(' ').unwrap_or(v).to_string());
                }
            }
        }
        None
    }

    #[test]
    fn injected_secret_debug_and_is_loopback_target() {
        let secret = InjectedSecret {
            header_name: "Authorization",
            scheme_prefix: Some("Bearer"),
            raw: "super-secret-token-value",
        };
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("super-secret-token-value"));
        assert!(dbg.contains("[REDACTED]"));

        for host in [
            "127.0.0.1",
            "127.42.0.9",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::ffff:7f00:1",
            "localhost",
            "LOCALHOST",
        ] {
            assert!(is_loopback_target(host), "expected loopback for {host}");
        }
        for host in [
            "93.184.216.34",
            "example.com",
            "10.0.0.1",
            "::2",
            "::ffff:10.0.0.1",
        ] {
            assert!(
                !is_loopback_target(host),
                "expected non-loopback for {host}"
            );
        }
    }

    #[tokio::test]
    async fn injected_secret_raw_prefixed_replaces_caller_and_preserves_whitespace() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut received = Vec::new();
            for _ in 0..3 {
                let (mut sock, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let auth = extract_header(&req, "authorization");
                let api_key = extract_header(&req, "x-api-key");
                let auth_count = req
                    .split("\r\n")
                    .skip(1)
                    .take_while(|line| !line.is_empty())
                    .filter(|line| {
                        line.split_once(':')
                            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("authorization"))
                    })
                    .count();
                received.push((auth, api_key, auth_count));
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            received
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![addr.port()],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get],
        };

        // 1. Prefixed Authorization replaces caller-supplied mixed-case headers.
        let out = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/1"),
            &[
                ("AUTHORIZATION".into(), "Bearer caller-old-1".into()),
                ("authorization".into(), "Basic caller-old-2".into()),
            ],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: "injected-tok-1234",
            }),
        )
        .await
        .unwrap();
        assert_eq!(out.status, 200);

        // 2. Raw header without scheme prefix.
        let out = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/2"),
            &[("X-Api-Key".into(), "caller-key".into())],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "x-api-key",
                scheme_prefix: None,
                raw: "raw-key-value-99",
            }),
        )
        .await
        .unwrap();
        assert_eq!(out.status, 200);

        // 3. Leading and trailing spaces on secret value must NOT be trimmed.
        let out = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/3"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "X-Api-Key",
                scheme_prefix: None,
                raw: "  padded-secret-12  ",
            }),
        )
        .await
        .unwrap();
        assert_eq!(out.status, 200);

        // Invalid HeaderValue -> InvalidRequest without echoing secret.
        let bad_raw = "bad-secret-value\r\nInjected: 1";
        let err = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/bad"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: bad_raw,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert!(!err.message.contains("bad-secret-value"));

        let received = srv.await.unwrap();
        assert_eq!(
            received[0],
            (Some("Bearer injected-tok-1234".into()), None, 1)
        );
        assert_eq!(received[1], (None, Some("raw-key-value-99".into()), 0));
        assert_eq!(received[2], (None, Some("  padded-secret-12  ".into()), 0));
    }

    #[tokio::test]
    async fn injected_secret_scrubs_all_forms_in_body_and_headers() {
        // Contains quote, backslash, slash, and space so raw, trimmed,
        // JSON-escaped, and percent-encoded forms all differ.
        let raw_secret = "  tok\"a/b\\c+d  ";
        let trimmed = raw_secret.trim();
        let json_escaped = serde_json::to_string(raw_secret).unwrap();
        let json_inner = &json_escaped[1..json_escaped.len() - 1];
        let pct_upper = "%20%20tok%22a%2Fb%5Cc%2Bd%20%20";
        let pct_lower = "%20%20tok%22a%2fb%5cc%2bd%20%20";

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let body = format!(
            "raw={raw_secret}\ntrim={trimmed}\njson={json_inner}\npctU={pct_upper}\npctL={pct_lower}\n"
        );
        let body_clone = body.clone();
        let hdr_val = format!("echo {trimmed}");
        let srv = tokio::spawn(async move {
            let (mut sock, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nX-Echo: {hdr_val}\r\nX-Pct: {pct_upper}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_clone}",
                body_clone.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![addr.port()],
            allow_http: true,
            max_response_bytes: 4096,
            allowed_methods: vec![HttpMethod::Get],
        };

        let out = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/echo"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: raw_secret,
            }),
        )
        .await
        .unwrap();

        let expected = "raw=[REDACTED_SECRET]\ntrim=[REDACTED_SECRET]\njson=[REDACTED_SECRET]\npctU=[REDACTED_SECRET]\npctL=[REDACTED_SECRET]\n";
        assert_eq!(out.body_utf8, expected);
        assert_eq!(out.bytes, out.body_utf8.len());
        assert!(!out.truncated);
        assert!(out
            .headers
            .iter()
            .any(|(k, v)| k == "x-echo" && v == "echo [REDACTED_SECRET]"));
        assert!(out
            .headers
            .iter()
            .any(|(k, v)| k == "x-pct" && v == "[REDACTED_SECRET]"));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn injected_secret_scrubs_boundary_split_and_truncates_on_char_boundary() {
        let raw_secret = "SECRET_TOKEN_XYZ"; // 16 bytes
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            // Request 1: secret straddles cap_max_bytes=16 (10 prefix + 16 secret + 10 suffix).
            let (mut sock, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body1 = format!("0123456789{raw_secret}abcdefghij");
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
                body1.len()
            );
            sock.write_all(resp1.as_bytes()).await.unwrap();

            // Request 2: multibyte UTF-8 right at cap_max_bytes=16 after scrubbing.
            // 15 ASCII bytes + 4-byte emoji = 19 bytes; extra padding triggers truncation.
            let (mut sock, _) = l.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let body2 = format!("aaaaaaaaaaaaaaa\u{1F600}{raw_secret}");
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                body2.len()
            );
            sock.write_all(resp2.as_bytes()).await.unwrap();
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![addr.port()],
            allow_http: true,
            max_response_bytes: 16,
            allowed_methods: vec![HttpMethod::Get],
        };

        let out1 = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/split"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: raw_secret,
            }),
        )
        .await
        .unwrap();
        assert!(out1.truncated);
        assert!(out1.body_utf8.len() <= 16);
        assert_eq!(out1.bytes, out1.body_utf8.len());
        assert!(!out1.body_utf8.contains("SECRET"));
        assert!(!out1.body_utf8.contains("TOKEN"));
        assert_eq!(out1.body_utf8, "0123456789[REDAC");

        let out2 = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/utf8"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: raw_secret,
            }),
        )
        .await
        .unwrap();
        assert!(out2.truncated);
        assert_eq!(out2.body_utf8, "aaaaaaaaaaaaaaa");
        assert_eq!(out2.bytes, 15);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn injected_secret_scrubs_response_header_name_and_value() {
        let raw_secret = "hdrsecret1234";
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nx-{raw_secret}: val-{raw_secret}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![addr.port()],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get],
        };

        let out = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{addr}/hdr"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: raw_secret,
            }),
        )
        .await
        .unwrap();
        assert!(out
            .headers
            .iter()
            .any(|(k, v)| k == "x-[REDACTED_SECRET]" && v == "val-[REDACTED_SECRET]"));
        assert!(out
            .headers
            .iter()
            .all(|(k, v)| !k.contains(raw_secret) && !v.contains(raw_secret)));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn injected_secret_rejects_302_without_following() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();

        let target_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let target_hits_bg = target_hits.clone();
        let target_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = target_listener.accept().await {
                target_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp =
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nleaked";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let secret = "redirect-secret-9876";
        let redir_srv = tokio::spawn(async move {
            let (mut sock, _) = redir_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/leak?t={secret}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![redir_addr.port(), target_addr.port()],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get],
        };

        let err = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://{redir_addr}/start"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: secret,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);
        assert!(!err.message.contains(secret));

        redir_srv.await.unwrap();
        // Give the target task a brief moment to prove no follow-up request arrived.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(target_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        target_srv.abort();
    }

    #[tokio::test]
    async fn injected_secret_requires_https_unless_loopback_enabled() {
        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(NET_OP_PERMITS));
        let secret = InjectedSecret {
            header_name: "Authorization",
            scheme_prefix: Some("Bearer"),
            raw: "https-only-secret",
        };

        // 1. Non-loopback http:// rejected even when allow_loopback = true (before connecting).
        let cap_ext = CapabilityScope::Net {
            allowed_hosts: vec!["93.184.216.34".into()],
            allowed_ports: vec![80],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get],
        };
        let err = execute_http_fetch(
            &client,
            &sem,
            &cap_ext,
            HttpMethod::Get,
            "http://93.184.216.34/",
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret { ..secret }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);
        assert!(!err.message.contains(secret.raw));

        // 2. Loopback http:// rejected when allow_loopback = false.
        let cap_lo = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![8080],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get],
        };
        let err = execute_http_fetch(
            &client,
            &sem,
            &cap_lo,
            HttpMethod::Get,
            "http://127.0.0.1:8080/",
            &[],
            None,
            5000,
            false,
            &CancellationToken::new(),
            Some(InjectedSecret { ..secret }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);

        // 3. localhost http:// rejected when allow_loopback = false.
        let cap_lh = CapabilityScope::Net {
            allowed_hosts: vec!["localhost".into()],
            allowed_ports: vec![8080],
            allow_http: true,
            max_response_bytes: 1024,
            allowed_methods: vec![HttpMethod::Get],
        };
        let err = execute_http_fetch(
            &client,
            &sem,
            &cap_lh,
            HttpMethod::Get,
            "http://localhost:8080/",
            &[],
            None,
            5000,
            false,
            &CancellationToken::new(),
            Some(InjectedSecret { ..secret }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);

        // 4. Non-loopback http:// rejected when allow_loopback = false.
        let err = execute_http_fetch(
            &client,
            &sem,
            &cap_ext,
            HttpMethod::Get,
            "http://93.184.216.34/",
            &[],
            None,
            5000,
            false,
            &CancellationToken::new(),
            Some(InjectedSecret { ..secret }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);
    }

    #[tokio::test]
    async fn injected_secret_header_name_case_insensitive_and_encoded_boundary_and_expansion() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Uppercase secret echoed in response header name is lowercased by http::HeaderName
        // and MUST still be scrubbed.
        let secret_upper = "AKIAIOSFODNN7EXAMPLE";
        // 2. Symbol-heavy secret whose percent-encoded form is 32B (2x raw 16B).
        let secret_sym = "tok/a+b=c/d+e=f!";
        let pct_sym = "tok%2Fa%2Bb%3Dc%2Fd%2Be%3Df%21";
        // 3. Repeated 8B secret expanding from 40B -> 85B (> cap_max_bytes=64).
        let secret_8 = "sec12345";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (hdrs, body) = if req.starts_with("GET /hdr ") {
                        (format!("X-Echo-{secret_upper}: 1\r\n"), "ok".to_string())
                    } else if req.starts_with("GET /pct ") {
                        // cap_max_bytes=64 -> place 16B of pct_sym before 64 and 16B after.
                        let prefix = "A".repeat(48);
                        (String::new(), format!("{prefix}{pct_sym}tail"))
                    } else {
                        // 5 * 8 = 40B (<= 64B cap), expands to 5 * 17 = 85B (> 64B cap).
                        (String::new(), secret_8.repeat(5))
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = build_net_client(true).unwrap();
        let sem = Arc::new(Semaphore::new(4));
        let cap = CapabilityScope::Net {
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![port],
            allow_http: true,
            max_response_bytes: 64,
            allowed_methods: vec![HttpMethod::Get],
        };

        // Case 1: header name scrubbing (ASCII case-insensitive).
        let out_hdr = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://127.0.0.1:{port}/hdr"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: secret_upper,
            }),
        )
        .await
        .unwrap();
        assert!(
            out_hdr
                .headers
                .iter()
                .any(|(k, _)| k.contains("[REDACTED_SECRET]")),
            "expected redacted header name, got {:?}",
            out_hdr.headers
        );
        assert!(
            !format!("{:?}", out_hdr.headers)
                .to_ascii_lowercase()
                .contains(&secret_upper.to_ascii_lowercase()),
            "header name leaked secret: {:?}",
            out_hdr.headers
        );

        // Case 2: percent-encoded secret straddling cap_max_bytes=64 (16B before, 16B after).
        let out_pct = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://127.0.0.1:{port}/pct"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: secret_sym,
            }),
        )
        .await
        .unwrap();
        assert!(out_pct.truncated);
        assert!(!out_pct.body_utf8.contains("tok%2F"));
        assert!(out_pct.body_utf8.len() <= 64);
        assert_eq!(out_pct.bytes, out_pct.body_utf8.len());

        // Case 3: scrub expansion past cap_max_bytes forces truncation.
        let out_exp = execute_http_fetch(
            &client,
            &sem,
            &cap,
            HttpMethod::Get,
            &format!("http://127.0.0.1:{port}/exp"),
            &[],
            None,
            5000,
            true,
            &CancellationToken::new(),
            Some(InjectedSecret {
                header_name: "Authorization",
                scheme_prefix: Some("Bearer"),
                raw: secret_8,
            }),
        )
        .await
        .unwrap();
        assert!(out_exp.truncated);
        assert!(out_exp.body_utf8.len() <= 64);
        assert_eq!(out_exp.bytes, out_exp.body_utf8.len());
        assert!(!out_exp.body_utf8.contains(secret_8));

        srv.abort();
    }
}
