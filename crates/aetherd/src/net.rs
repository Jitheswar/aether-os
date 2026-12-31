use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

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

fn build_header_map(headers: &[(String, String)]) -> Result<HeaderMap, ProtocolError> {
    let mut map = HeaderMap::new();
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.trim().as_bytes()).map_err(|e| ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("invalid header name '{k}': {e}"),
        })?;
        // Never let callers override Host, framing, or hop-by-hop headers.
        let lower = name.as_str();
        if matches!(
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
        ) {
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
    check_url_against_net_cap(
        &current_url,
        allowed_hosts,
        allowed_ports,
        allow_http,
        allow_loopback,
    )?;

    let mut current_headers = build_header_map(headers)?;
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
                let remaining = cap_max_bytes.saturating_sub(body.len());
                if chunk.len() > remaining {
                    body.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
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
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);

        srv.await.unwrap();
    }
}
