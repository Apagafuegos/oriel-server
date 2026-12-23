use std::io::{self, Write};

use http::Uri;
use serde_json::Value;
use thiserror::Error;
use tracing_subscriber::{
    EnvFilter, fmt::MakeWriter, layer::SubscriberExt, util::SubscriberInitExt,
};

use crate::config::LogFormat;

pub const REDACTED: &str = "[REDACTED]";

/// Keys (matched case-insensitively) whose values MUST NEVER appear in logs.
const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "password",
    "master_password",
    "passphrase",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "ws_ticket",
    "ticket",
    "opaque",
    "opaque_record",
    "registration_request",
    "registration_response",
    "registration_upload",
    "ke1",
    "ke2",
    "ke3",
    "mlkem_ek",
    "mlkem_ct",
    "mlkem_ss",
    "export_key",
    "session_key",
    "client_confirm",
    "server_confirm",
    "ciphertext",
    "wrapped_dek",
    "wrapped_key",
    "envelope",
    "encrypted_payload",
    "recovery_code",
    "recovery_codes",
    "totp_code",
    "totp_secret",
    "proof",
    "account_wrap",
    "wrapped_keypair",
];

/// Query parameter keys that must be redacted whenever a URI is logged.
const SENSITIVE_QUERY_KEYS: &[&str] = &["ticket", "token", "access_token", "refresh_token", "code"];

#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("invalid ORIEL_LOG_LEVEL filter: {0}")]
    InvalidFilter(String),

    #[error("failed to install global tracing subscriber: {0}")]
    SubscriberInit(String),
}

/// Initialize global tracing subscriber with mandatory scrubbing writer.
pub fn init_tracing(log_level: &str, format: LogFormat) -> Result<(), TelemetryError> {
    let filter = EnvFilter::try_new(log_level)
        .map_err(|err| TelemetryError::InvalidFilter(err.to_string()))?;

    let writer = ScrubbingMakeWriter::new(io::stdout);

    match format {
        LogFormat::Json => {
            let layer = tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(false)
                .with_writer(writer);
            tracing_subscriber::registry()
                .with(filter)
                .with(layer)
                .try_init()
                .map_err(|err| TelemetryError::SubscriberInit(err.to_string()))?;
        }
        LogFormat::Pretty => {
            let layer = tracing_subscriber::fmt::layer()
                .pretty()
                .with_writer(writer);
            tracing_subscriber::registry()
                .with(filter)
                .with(layer)
                .try_init()
                .map_err(|err| TelemetryError::SubscriberInit(err.to_string()))?;
        }
    }

    Ok(())
}

/// Build a sanitized URI string for HTTP request tracing, redacting sensitive query params.
pub fn sanitize_uri_for_logs(uri: &Uri) -> String {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return path.to_owned();
    };

    let sanitized_pairs: Vec<String> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => {
                if is_sensitive_query_key(k) {
                    format!("{k}={REDACTED}")
                } else {
                    format!("{k}={}", scrub_free_text(v))
                }
            }
            None => pair.to_owned(),
        })
        .collect();

    if sanitized_pairs.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", sanitized_pairs.join("&"))
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS
        .iter()
        .any(|needle| lower == *needle || lower.ends_with(&format!("_{needle}")))
}

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS.iter().any(|needle| lower == *needle)
}

/// Scrub sensitive tokens embedded inside free-form log strings.
pub fn scrub_free_text(input: &str) -> String {
    let mut out = input.to_owned();

    // Redact Bearer / Basic auth credentials wherever they appear.
    for scheme in ["Bearer ", "bearer ", "Basic ", "basic "] {
        out = redact_after_prefix(&out, scheme);
    }

    // Redact sensitive key=value pairs embedded in messages or URLs.
    for key in [
        "ticket=",
        "token=",
        "access_token=",
        "refresh_token=",
        "authorization=",
        "cookie=",
        "password=",
        "ciphertext=",
        "ke1=",
        "ke2=",
        "ke3=",
    ] {
        out = redact_case_insensitive_kv(&out, key);
    }

    out
}

fn redact_after_prefix(input: &str, prefix: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(pos) = input[cursor..].find(prefix) {
        let abs = cursor + pos;
        result.push_str(&input[cursor..abs]);
        result.push_str(prefix);
        result.push_str(REDACTED);

        let val_start = abs + prefix.len();
        let val_end = input[val_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&' | '}'))
            .map_or(input.len(), |rel| val_start + rel);
        cursor = val_end;
    }

    result.push_str(&input[cursor..]);
    result
}

fn redact_case_insensitive_kv(input: &str, needle_lower: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(pos) = lower[cursor..].find(needle_lower) {
        let abs = cursor + pos;
        let boundary_ok = abs == 0
            || !input.as_bytes()[abs - 1].is_ascii_alphanumeric()
                && input.as_bytes()[abs - 1] != b'_';
        if !boundary_ok {
            let next = abs + needle_lower.len();
            result.push_str(&input[cursor..next]);
            cursor = next;
            continue;
        }

        result.push_str(&input[cursor..abs + needle_lower.len()]);
        result.push_str(REDACTED);

        let val_start = abs + needle_lower.len();
        let val_end = input[val_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&' | '}'))
            .map_or(input.len(), |rel| val_start + rel);
        cursor = val_end;
    }

    result.push_str(&input[cursor..]);
    result
}

fn scrub_json_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = Value::String(REDACTED.to_owned());
                } else {
                    scrub_json_value(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_json_value(item);
            }
        }
        Value::String(s) => {
            let scrubbed = scrub_free_text(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Scrub a single log record (JSON object or plain text line).
pub fn scrub_log_line(line: &str) -> String {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let trailing_newline = line.ends_with('\n');

    let mut scrubbed = if trimmed.starts_with('{') && trimmed.ends_with('}') {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(mut val) => {
                scrub_json_value(&mut val);
                serde_json::to_string(&val).unwrap_or_else(|_| scrub_free_text(trimmed))
            }
            Err(_) => scrub_free_text(trimmed),
        }
    } else {
        scrub_free_text(trimmed)
    };

    if trailing_newline {
        scrubbed.push('\n');
    }
    scrubbed
}

/// `MakeWriter` wrapper that scrubs every emitted tracing record before writing to the sink.
#[derive(Clone)]
pub struct ScrubbingMakeWriter<M> {
    inner: M,
}

impl<M> ScrubbingMakeWriter<M> {
    pub const fn new(inner: M) -> Self {
        Self { inner }
    }
}

impl<'a, M> MakeWriter<'a> for ScrubbingMakeWriter<M>
where
    M: MakeWriter<'a>,
{
    type Writer = ScrubbingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        ScrubbingWriter {
            inner: self.inner.make_writer(),
            buf: Vec::with_capacity(256),
        }
    }
}

pub struct ScrubbingWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> ScrubbingWriter<W> {
    fn flush_buffer(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let raw = String::from_utf8_lossy(&self.buf);
        let scrubbed = scrub_log_line(&raw);
        self.buf.clear();
        self.inner.write_all(scrubbed.as_bytes())
    }
}

impl<W: Write> Write for ScrubbingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        if self.buf.contains(&b'\n') {
            self.flush_buffer()?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buffer()?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for ScrubbingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush_buffer();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_sensitive_query_params_and_preserves_safe_ones()
    -> Result<(), http::uri::InvalidUri> {
        let uri: Uri = "/api/v1/sync/ws?ticket=secret-ws-ticket-123&since=42".parse()?;
        let sanitized = sanitize_uri_for_logs(&uri);
        assert_eq!(sanitized, "/api/v1/sync/ws?ticket=[REDACTED]&since=42");
        assert!(!sanitized.contains("secret-ws-ticket-123"));
        Ok(())
    }

    #[test]
    fn scrubs_json_fields_and_embedded_bearer_tokens() -> Result<(), serde_json::Error> {
        let raw = r#"{"level":"INFO","fields":{"authorization":"Bearer eyJ.secret.jwt","cookie":"session=abc","ke1":"deadbeef","ciphertext":"aabbcc","message":"proxied Bearer tok_999 and ticket=xyz123"}}"#;
        let out = scrub_log_line(raw);
        for forbidden in [
            "eyJ.secret.jwt",
            "session=abc",
            "deadbeef",
            "aabbcc",
            "tok_999",
            "xyz123",
        ] {
            assert!(!out.contains(forbidden), "leaked {forbidden} in {out}");
        }
        let parsed: Value = serde_json::from_str(&out)?;
        assert_eq!(parsed["fields"]["authorization"], REDACTED);
        assert_eq!(parsed["fields"]["cookie"], REDACTED);
        assert_eq!(parsed["fields"]["ke1"], REDACTED);
        assert_eq!(parsed["fields"]["ciphertext"], REDACTED);
        Ok(())
    }
}
