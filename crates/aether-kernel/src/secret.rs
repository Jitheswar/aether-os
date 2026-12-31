use crate::KernelError;
use std::collections::HashSet;

pub const MAX_SECRETS: usize = 64;
pub const MIN_SECRET_VALUE_BYTES: usize = 8;
pub const MAX_SECRET_VALUE_BYTES: usize = 8_192;
pub const MAX_SECRET_NAME_LEN: usize = 64;
pub const MAX_SECRET_HEADER_NAME_LEN: usize = 64;
pub const MAX_SECRET_SCHEME_PREFIX_LEN: usize = 32;
pub const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED_SECRET]";

pub const DISALLOWED_SECRET_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "via",
    "content-type",
    "content-encoding",
    "origin",
    "referer",
    "cookie",
    "set-cookie",
];

/// Validates a secret name: `1..=64` ASCII bytes matching `[A-Za-z0-9._-]`.
pub fn validate_secret_name(name: &str) -> Result<(), KernelError> {
    if name.is_empty() || name.len() > MAX_SECRET_NAME_LEN {
        return Err(KernelError::InvalidInput(format!(
            "secret name must be 1..={MAX_SECRET_NAME_LEN} bytes"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(KernelError::InvalidInput(format!(
            "secret name contains invalid characters: '{name}'"
        )));
    }
    Ok(())
}

/// Validates a secret value: `8..=8_192` printable ASCII bytes (`0x20..=0x7E`),
/// with trimmed length also at least `MIN_SECRET_VALUE_BYTES`.
pub fn validate_secret_value(value: &str) -> Result<(), KernelError> {
    if value.len() < MIN_SECRET_VALUE_BYTES || value.len() > MAX_SECRET_VALUE_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "secret value must be {MIN_SECRET_VALUE_BYTES}..={MAX_SECRET_VALUE_BYTES} bytes"
        )));
    }
    if value.trim().len() < MIN_SECRET_VALUE_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "secret value trimmed length must be at least {MIN_SECRET_VALUE_BYTES} bytes"
        )));
    }
    if !value.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(KernelError::InvalidInput(
            "secret value must contain only printable ASCII bytes (0x20..=0x7E)".to_string(),
        ));
    }
    Ok(())
}

/// Validates an HTTP header name used for secret injection.
pub fn validate_secret_header_name(header: &str) -> Result<(), KernelError> {
    if header.is_empty() || header.len() > MAX_SECRET_HEADER_NAME_LEN {
        return Err(KernelError::InvalidInput(format!(
            "secret header name must be 1..={MAX_SECRET_HEADER_NAME_LEN} bytes"
        )));
    }
    let bytes = header.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(KernelError::InvalidInput(format!(
            "secret header name must start and end with ASCII alphanumeric: '{header}'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return Err(KernelError::InvalidInput(format!(
            "secret header name contains invalid characters: '{header}'"
        )));
    }
    let lower = header.to_ascii_lowercase();
    if DISALLOWED_SECRET_HEADERS.contains(&lower.as_str()) {
        return Err(KernelError::InvalidInput(format!(
            "secret header name '{header}' is disallowed"
        )));
    }
    Ok(())
}

/// Validates an optional auth scheme prefix (e.g. `"Bearer"`): `1..=32` bytes in `0x21..=0x7E`.
pub fn validate_secret_scheme_prefix(prefix: &str) -> Result<(), KernelError> {
    if prefix.is_empty() || prefix.len() > MAX_SECRET_SCHEME_PREFIX_LEN {
        return Err(KernelError::InvalidInput(format!(
            "secret scheme prefix must be 1..={MAX_SECRET_SCHEME_PREFIX_LEN} bytes"
        )));
    }
    if !prefix.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(KernelError::InvalidInput(
            "secret scheme prefix must contain only non-whitespace printable ASCII (0x21..=0x7E)"
                .to_string(),
        ));
    }
    Ok(())
}

fn percent_encode_rfc3986(input: &str, uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex_chars = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_chars[(b >> 4) as usize] as char);
            out.push(hex_chars[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn json_escape_inner(input: &str) -> Option<String> {
    let encoded = serde_json::to_string(input).ok()?;
    if encoded.len() >= 2 && encoded.starts_with('"') && encoded.ends_with('"') {
        Some(encoded[1..encoded.len() - 1].to_string())
    } else {
        None
    }
}

fn collect_scrub_needles(raw_secret: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut needles = Vec::new();
    let mut push_needle = |candidate: String| {
        if candidate.len() >= MIN_SECRET_VALUE_BYTES && seen.insert(candidate.clone()) {
            needles.push(candidate);
        }
    };

    let mut base_forms = Vec::with_capacity(2);
    base_forms.push(raw_secret);
    let trimmed = raw_secret.trim();
    if trimmed != raw_secret {
        base_forms.push(trimmed);
    }

    for form in base_forms {
        if form.len() < MIN_SECRET_VALUE_BYTES {
            continue;
        }
        push_needle(form.to_string());
        if let Some(escaped) = json_escape_inner(form) {
            push_needle(escaped);
        }
        push_needle(percent_encode_rfc3986(form, true));
        push_needle(percent_encode_rfc3986(form, false));
    }

    needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    needles
}

fn replace_ascii_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() || needle_bytes.len() > input.len() {
        return input.to_string();
    }
    let input_bytes = input.as_bytes();
    let nlen = needle_bytes.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;
    while i + nlen <= input_bytes.len() {
        if input.is_char_boundary(i)
            && input.is_char_boundary(i + nlen)
            && input_bytes[i..i + nlen].eq_ignore_ascii_case(needle_bytes)
        {
            out.push_str(&input[last..i]);
            out.push_str(replacement);
            i += nlen;
            last = i;
        } else {
            i += 1;
        }
    }
    if last == 0 {
        return input.to_string();
    }
    out.push_str(&input[last..]);
    out
}

/// Returns the exact byte length of the longest needle generated by `scrub_secret_text`
/// (raw, trimmed, JSON-escaped, and RFC 3986 percent-encoded; up to `3 * raw_secret.len()`).
pub fn max_scrub_needle_len(raw_secret: &str) -> usize {
    collect_scrub_needles(raw_secret)
        .first()
        .map_or(0, String::len)
}

/// Replaces raw, trimmed (`>= 8` bytes), JSON-escaped, and RFC 3986 percent-encoded
/// (uppercase and lowercase `%XX`) occurrences of `raw_secret` with
/// `REDACTED_SECRET_PLACEHOLDER`, longest needle first.
pub fn scrub_secret_text(input: &str, raw_secret: &str) -> String {
    let mut out = input.to_string();
    for needle in collect_scrub_needles(raw_secret) {
        if out.contains(&needle) {
            out = out.replace(&needle, REDACTED_SECRET_PLACEHOLDER);
        }
    }
    out
}

/// ASCII case-insensitive variant of `scrub_secret_text` for HTTP header names
/// (since `http::HeaderName` unconditionally lowercases header names).
pub fn scrub_secret_header_name(header_name: &str, raw_secret: &str) -> String {
    let mut seen_lower = HashSet::new();
    let mut out = header_name.to_string();
    for needle in collect_scrub_needles(raw_secret) {
        if seen_lower.insert(needle.to_ascii_lowercase()) {
            out = replace_ascii_case_insensitive(&out, &needle, REDACTED_SECRET_PLACEHOLDER);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_name_validation() {
        assert!(validate_secret_name("api_tok-1.prod").is_ok());
        assert!(validate_secret_name(&"a".repeat(MAX_SECRET_NAME_LEN)).is_ok());
        assert!(validate_secret_name("").is_err());
        assert!(validate_secret_name(&"a".repeat(MAX_SECRET_NAME_LEN + 1)).is_err());
        assert!(validate_secret_name("bad name").is_err());
        assert!(validate_secret_name("bad/name").is_err());
        assert!(validate_secret_name("bad:name").is_err());
    }

    #[test]
    fn secret_value_validation() {
        assert!(validate_secret_value("12345678").is_ok());
        assert!(validate_secret_value("  12345678  ").is_ok());
        assert!(validate_secret_value(&"x".repeat(MAX_SECRET_VALUE_BYTES)).is_ok());
        assert!(validate_secret_value("1234567").is_err());
        assert!(validate_secret_value(&"x".repeat(MAX_SECRET_VALUE_BYTES + 1)).is_err());
        // OWS-trimmed shorter than 8 bytes must fail.
        assert!(validate_secret_value("   abc   ").is_err());
        assert!(validate_secret_value("  1234567  ").is_err());
        // Control chars / CRLF / NUL / non-ASCII forbidden.
        assert!(validate_secret_value("abcd\r\nefgh").is_err());
        assert!(validate_secret_value("abcd\nefgh").is_err());
        assert!(validate_secret_value("abcd\0efgh").is_err());
        assert!(validate_secret_value("abcd\tefgh").is_err());
        assert!(validate_secret_value("abcdéfg1").is_err());
    }

    #[test]
    fn secret_header_and_scheme_validation() {
        assert!(validate_secret_header_name("Authorization").is_ok());
        assert!(validate_secret_header_name("X-API-Key").is_ok());
        assert!(validate_secret_header_name("X-Custom-1").is_ok());
        assert!(validate_secret_header_name("").is_err());
        assert!(validate_secret_header_name("-X-Bad").is_err());
        assert!(validate_secret_header_name("X-Bad-").is_err());
        assert!(validate_secret_header_name("X_Bad").is_err());
        assert!(validate_secret_header_name(&"A".repeat(MAX_SECRET_HEADER_NAME_LEN + 1)).is_err());

        for disallowed in DISALLOWED_SECRET_HEADERS {
            assert!(
                validate_secret_header_name(disallowed).is_err(),
                "expected {disallowed} to be rejected"
            );
            assert!(
                validate_secret_header_name(&disallowed.to_ascii_uppercase()).is_err(),
                "expected uppercase {disallowed} to be rejected"
            );
        }

        assert!(validate_secret_scheme_prefix("Bearer").is_ok());
        assert!(validate_secret_scheme_prefix("Token").is_ok());
        assert!(validate_secret_scheme_prefix("").is_err());
        assert!(validate_secret_scheme_prefix("Bear er").is_err());
        assert!(validate_secret_scheme_prefix("Bear\ner").is_err());
        assert!(
            validate_secret_scheme_prefix(&"B".repeat(MAX_SECRET_SCHEME_PREFIX_LEN + 1)).is_err()
        );
    }

    #[test]
    fn scrub_secret_text_multi_form() {
        let raw = r#"  sk_"live"\0123+ab  "#;
        let trimmed = raw.trim();
        let json_escaped = json_escape_inner(trimmed).unwrap();
        let pct_upper = percent_encode_rfc3986(trimmed, true);
        let pct_lower = percent_encode_rfc3986(trimmed, false);

        let body = format!(
            "raw=[{raw}] trim=[{trimmed}] json=[{json_escaped}] up=[{pct_upper}] lo=[{pct_lower}] ok=true"
        );
        let scrubbed = scrub_secret_text(&body, raw);
        assert!(!scrubbed.contains(raw));
        assert!(!scrubbed.contains(trimmed));
        assert!(!scrubbed.contains(&json_escaped));
        assert!(!scrubbed.contains(&pct_upper));
        assert!(!scrubbed.contains(&pct_lower));
        assert_eq!(
            scrubbed,
            format!(
                "raw=[{p}] trim=[{p}] json=[{p}] up=[{p}] lo=[{p}] ok=true",
                p = REDACTED_SECRET_PLACEHOLDER
            )
        );

        // Input with no match is unchanged.
        assert_eq!(scrub_secret_text("hello world", raw), "hello world");
    }

    #[test]
    fn max_scrub_needle_len_tracks_percent_and_json_expansion() {
        // Plain alphanumeric secret: no expansion.
        assert_eq!(max_scrub_needle_len("abcdefgh"), 8);
        // Too short: no needles generated.
        assert_eq!(max_scrub_needle_len("short"), 0);
        // All-symbol secret: every byte percent-encodes to 3 bytes (%XX).
        let all_symbols = "!@#$%^&*";
        assert_eq!(max_scrub_needle_len(all_symbols), all_symbols.len() * 3);
        // Mixed secret matches longest generated form exactly.
        let mixed = "tok/a+b=c/d+e=f!";
        let expected_pct = percent_encode_rfc3986(mixed, true).len();
        assert!(expected_pct > mixed.len());
        assert_eq!(max_scrub_needle_len(mixed), expected_pct);
        assert_eq!(expected_pct, 30);
    }

    #[test]
    fn scrub_secret_header_name_ascii_case_insensitive() {
        let upper = "AKIAIOSFODNN7EXAMPLE";
        let lower_hdr = format!("x-echo-{}", upper.to_ascii_lowercase());
        assert_eq!(
            scrub_secret_header_name(&lower_hdr, upper),
            format!("x-echo-{REDACTED_SECRET_PLACEHOLDER}")
        );

        // Mixed-case raw, trimmed, and percent-encoded forms lowercased by HeaderName.
        let padded = "  GhP_Ab+Cd=Ef/12  ";
        let trimmed = padded.trim();
        let pct_lower = percent_encode_rfc3986(trimmed, false).to_ascii_lowercase();
        let hdr = format!(
            "x-a-{}-b-{}-c-{}",
            padded.to_ascii_lowercase(),
            trimmed.to_ascii_lowercase(),
            pct_lower
        );
        assert_eq!(
            scrub_secret_header_name(&hdr, padded),
            format!("x-a-{p}-b-{p}-c-{p}", p = REDACTED_SECRET_PLACEHOLDER)
        );

        // Non-matching header name preserves original casing.
        assert_eq!(
            scrub_secret_header_name("X-Safe-Header", upper),
            "X-Safe-Header"
        );
        // Case-sensitive body scrubber stays case-sensitive.
        assert_eq!(scrub_secret_text(&lower_hdr, upper), lower_hdr);
    }
}
