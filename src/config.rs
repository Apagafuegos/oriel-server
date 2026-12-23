use std::{collections::BTreeMap, fmt, net::SocketAddr, path::PathBuf, time::Duration};

use ipnet::IpNet;
use thiserror::Error;

pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8443";
pub const DEFAULT_DATABASE_URL: &str = "sqlite:///data/pk.db?mode=rwc";
pub const DEFAULT_DATA_DIR: &str = "/data";
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const DEFAULT_MAX_ATTACHMENT_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
pub const DEFAULT_USER_QUOTA_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 900; // 15 min max per spec
pub const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 900;
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 60 * 60; // 30 days
pub const DEFAULT_BACKUP_INTERVAL_HOURS: u64 = 24;
pub const DEFAULT_BACKUP_KEEP: usize = 14;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("invalid value for {key}: {reason}")]
    InvalidValue { key: &'static str, reason: String },

    #[error("TLS requires both ORIEL_TLS_CERT_PATH and ORIEL_TLS_KEY_PATH to be set together")]
    IncompleteTlsConfig,

    #[error(
        "refusing to bind non-loopback address {addr} without TLS; set ORIEL_TLS_CERT_PATH/ORIEL_TLS_KEY_PATH or ORIEL_ALLOW_INSECURE_HTTP=true behind a TLS-terminating reverse proxy"
    )]
    InsecureNonLoopbackBind { addr: SocketAddr },

    #[error(
        "ORIEL_ACCESS_TOKEN_TTL_SECS ({secs}) must be between 60 and {MAX_ACCESS_TOKEN_TTL_SECS} seconds"
    )]
    InvalidAccessTokenTtl { secs: u64 },

    #[error("ORIEL_DATABASE_URL must start with sqlite:// or postgres:// / postgresql://")]
    UnsupportedDatabaseUrl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Pretty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseBackend {
    Sqlite,
    Postgres,
}

impl fmt::Display for DatabaseBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite => f.write_str("sqlite"),
            Self::Postgres => f.write_str("postgres"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobBackend {
    Fs,
    S3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub listen_addr: SocketAddr,
    pub database_url: String,
    pub data_dir: PathBuf,
    pub tls: Option<TlsConfig>,
    pub allow_insecure_http: bool,
    pub trusted_proxies: Vec<IpNet>,
    pub cors_allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub blob_backend: BlobBackend,
    pub max_attachment_bytes: u64,
    pub user_quota_bytes: u64,
    pub icon_proxy_enabled: bool,
    pub hibp_proxy_enabled: bool,
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    /// Whether new accounts can be created.
    pub registration_enabled: bool,
    pub backup_dir: PathBuf,
    /// `None` turns automatic backups off.
    pub backup_interval: Option<Duration>,
    pub backup_keep: usize,
    pub log_level: String,
    pub log_format: LogFormat,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("listen_addr", &self.listen_addr)
            .field("database_url", &redact_database_url(&self.database_url))
            .field("data_dir", &self.data_dir)
            .field("tls", &self.tls)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("blob_backend", &self.blob_backend)
            .field("max_attachment_bytes", &self.max_attachment_bytes)
            .field("user_quota_bytes", &self.user_quota_bytes)
            .field("icon_proxy_enabled", &self.icon_proxy_enabled)
            .field("hibp_proxy_enabled", &self.hibp_proxy_enabled)
            .field("access_token_ttl", &self.access_token_ttl)
            .field("refresh_token_ttl", &self.refresh_token_ttl)
            .field("registration_enabled", &self.registration_enabled)
            .field("backup_dir", &self.backup_dir)
            .field("backup_interval", &self.backup_interval)
            .field("backup_keep", &self.backup_keep)
            .field("log_level", &self.log_level)
            .field("log_format", &self.log_format)
            .finish()
    }
}

impl Config {
    /// Load configuration from process environment variables (`ORIEL_*`).
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_map(&accept_former_names(std::env::vars().collect()))
    }

    /// Parse and validate configuration from an arbitrary key-value map (deterministic in tests).
    pub fn from_map(vars: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let listen_addr: SocketAddr =
            get_or_default(vars, "ORIEL_LISTEN_ADDR", DEFAULT_LISTEN_ADDR)
                .parse()
                .map_err(|err| ConfigError::InvalidValue {
                    key: "ORIEL_LISTEN_ADDR",
                    reason: format!("{err}"),
                })?;

        let database_url = get_or_default(vars, "ORIEL_DATABASE_URL", DEFAULT_DATABASE_URL);
        if !database_url.starts_with("sqlite:")
            && !database_url.starts_with("postgres://")
            && !database_url.starts_with("postgresql://")
        {
            return Err(ConfigError::UnsupportedDatabaseUrl);
        }

        let data_dir = PathBuf::from(get_or_default(vars, "ORIEL_DATA_DIR", DEFAULT_DATA_DIR));

        let tls = match (
            get_non_empty(vars, "ORIEL_TLS_CERT_PATH"),
            get_non_empty(vars, "ORIEL_TLS_KEY_PATH"),
        ) {
            (Some(cert), Some(key)) => Some(TlsConfig {
                cert_path: PathBuf::from(cert),
                key_path: PathBuf::from(key),
            }),
            (None, None) => None,
            _ => return Err(ConfigError::IncompleteTlsConfig),
        };

        let allow_insecure_http = parse_bool(vars, "ORIEL_ALLOW_INSECURE_HTTP", false)?;
        if tls.is_none() && !listen_addr.ip().is_loopback() && !allow_insecure_http {
            return Err(ConfigError::InsecureNonLoopbackBind { addr: listen_addr });
        }

        let trusted_proxies = parse_trusted_proxies(vars, "ORIEL_TRUSTED_PROXIES")?;
        let cors_allowed_origins = parse_csv(vars, "ORIEL_CORS_ALLOWED_ORIGINS");

        let max_body_bytes = parse_usize(vars, "ORIEL_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES)?;
        if max_body_bytes < 1024 {
            return Err(ConfigError::InvalidValue {
                key: "ORIEL_MAX_BODY_BYTES",
                reason: "must be at least 1024 bytes".to_owned(),
            });
        }

        let blob_backend = match get_or_default(vars, "ORIEL_BLOB_BACKEND", "fs")
            .to_ascii_lowercase()
            .as_str()
        {
            "fs" => BlobBackend::Fs,
            "s3" => BlobBackend::S3,
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "ORIEL_BLOB_BACKEND",
                    reason: format!("expected 'fs' or 's3', got '{other}'"),
                });
            }
        };

        let max_attachment_bytes = parse_u64(
            vars,
            "ORIEL_MAX_ATTACHMENT_BYTES",
            DEFAULT_MAX_ATTACHMENT_BYTES,
        )?;
        let user_quota_bytes = parse_u64(vars, "ORIEL_USER_QUOTA_BYTES", DEFAULT_USER_QUOTA_BYTES)?;

        let icon_proxy_enabled = parse_bool(vars, "ORIEL_ICON_PROXY_ENABLED", false)?;
        let hibp_proxy_enabled = parse_bool(vars, "ORIEL_HIBP_PROXY_ENABLED", false)?;

        let access_token_ttl_secs = parse_u64(
            vars,
            "ORIEL_ACCESS_TOKEN_TTL_SECS",
            DEFAULT_ACCESS_TOKEN_TTL_SECS,
        )?;
        if !(60..=MAX_ACCESS_TOKEN_TTL_SECS).contains(&access_token_ttl_secs) {
            return Err(ConfigError::InvalidAccessTokenTtl {
                secs: access_token_ttl_secs,
            });
        }

        let refresh_token_ttl_secs = parse_u64(
            vars,
            "ORIEL_REFRESH_TOKEN_TTL_SECS",
            DEFAULT_REFRESH_TOKEN_TTL_SECS,
        )?;
        if refresh_token_ttl_secs < access_token_ttl_secs {
            return Err(ConfigError::InvalidValue {
                key: "ORIEL_REFRESH_TOKEN_TTL_SECS",
                reason: "must be >= ORIEL_ACCESS_TOKEN_TTL_SECS".to_owned(),
            });
        }

        let registration_enabled = parse_bool(vars, "ORIEL_REGISTRATION_ENABLED", true)?;

        let backup_dir = get_non_empty(vars, "ORIEL_BACKUP_DIR")
            .map_or_else(|| data_dir.join("backups"), PathBuf::from);
        let backup_interval = match parse_u64(
            vars,
            "ORIEL_BACKUP_INTERVAL_HOURS",
            DEFAULT_BACKUP_INTERVAL_HOURS,
        )? {
            0 => None,
            hours => Some(Duration::from_secs(hours.saturating_mul(60 * 60))),
        };
        let backup_keep = parse_usize(vars, "ORIEL_BACKUP_KEEP", DEFAULT_BACKUP_KEEP)?;
        if backup_keep == 0 {
            return Err(ConfigError::InvalidValue {
                key: "ORIEL_BACKUP_KEEP",
                reason: "must be at least 1; ORIEL_BACKUP_INTERVAL_HOURS=0 turns backups off"
                    .to_owned(),
            });
        }

        let log_level = get_or_default(vars, "ORIEL_LOG_LEVEL", "info");
        let log_format = match get_or_default(vars, "ORIEL_LOG_FORMAT", "json")
            .to_ascii_lowercase()
            .as_str()
        {
            "json" => LogFormat::Json,
            "pretty" => LogFormat::Pretty,
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "ORIEL_LOG_FORMAT",
                    reason: format!("expected 'json' or 'pretty', got '{other}'"),
                });
            }
        };

        Ok(Self {
            listen_addr,
            database_url,
            data_dir,
            tls,
            allow_insecure_http,
            trusted_proxies,
            cors_allowed_origins,
            max_body_bytes,
            blob_backend,
            max_attachment_bytes,
            user_quota_bytes,
            icon_proxy_enabled,
            hibp_proxy_enabled,
            access_token_ttl: Duration::from_secs(access_token_ttl_secs),
            refresh_token_ttl: Duration::from_secs(refresh_token_ttl_secs),
            registration_enabled,
            backup_dir,
            backup_interval,
            backup_keep,
            log_level,
            log_format,
        })
    }

    pub fn database_backend(&self) -> DatabaseBackend {
        if self.database_url.starts_with("sqlite:") {
            DatabaseBackend::Sqlite
        } else {
            DatabaseBackend::Postgres
        }
    }
}

/// The server was called `pk-server` and read `PK_*`. Those settings still count, because ignoring
/// one such as `PK_REGISTRATION_ENABLED=false` would open a server that its owner had closed.
fn accept_former_names(mut vars: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let former: Vec<(String, String)> = vars
        .iter()
        .filter_map(|(key, value)| {
            Some((format!("ORIEL_{}", key.strip_prefix("PK_")?), value.clone()))
        })
        .collect();
    for (key, value) in former {
        vars.entry(key).or_insert(value);
    }
    vars
}

fn get_non_empty<'a>(vars: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    vars.get(key).map(|v| v.trim()).filter(|v| !v.is_empty())
}

fn get_or_default(vars: &BTreeMap<String, String>, key: &str, default: &str) -> String {
    get_non_empty(vars, key).unwrap_or(default).to_owned()
}

fn parse_bool(
    vars: &BTreeMap<String, String>,
    key: &'static str,
    default: bool,
) -> Result<bool, ConfigError> {
    match get_non_empty(vars, key) {
        None => Ok(default),
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            other => Err(ConfigError::InvalidValue {
                key,
                reason: format!("expected boolean, got '{other}'"),
            }),
        },
    }
}

fn parse_u64(
    vars: &BTreeMap<String, String>,
    key: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    match get_non_empty(vars, key) {
        None => Ok(default),
        Some(v) => v.parse::<u64>().map_err(|err| ConfigError::InvalidValue {
            key,
            reason: format!("{err}"),
        }),
    }
}

fn parse_usize(
    vars: &BTreeMap<String, String>,
    key: &'static str,
    default: usize,
) -> Result<usize, ConfigError> {
    match get_non_empty(vars, key) {
        None => Ok(default),
        Some(v) => v.parse::<usize>().map_err(|err| ConfigError::InvalidValue {
            key,
            reason: format!("{err}"),
        }),
    }
}

fn parse_csv(vars: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    get_non_empty(vars, key)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_trusted_proxies(
    vars: &BTreeMap<String, String>,
    key: &'static str,
) -> Result<Vec<IpNet>, ConfigError> {
    let mut nets = Vec::new();
    for entry in parse_csv(vars, key) {
        let net = if entry.contains('/') {
            entry.parse::<IpNet>()
        } else {
            entry
                .parse::<std::net::IpAddr>()
                .map(IpNet::from)
                .map_err(|_| ipnet::AddrParseError::from_str_err())
        };
        match net {
            Ok(parsed) => nets.push(parsed),
            Err(_) => {
                return Err(ConfigError::InvalidValue {
                    key,
                    reason: format!("invalid IP or CIDR '{entry}'"),
                });
            }
        }
    }
    Ok(nets)
}

trait IpNetParseHelper {
    fn from_str_err() -> Self;
}

impl IpNetParseHelper for ipnet::AddrParseError {
    fn from_str_err() -> Self {
        match "invalid".parse::<IpNet>() {
            Err(e) => e,
            Ok(_) => unreachable!(),
        }
    }
}

/// Redact credentials embedded in PostgreSQL connection strings before Debug/logging.
pub fn redact_database_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_owned();
    };
    let rest = &url[scheme_end + 3..];
    let Some(at_pos) = rest.find('@') else {
        return url.to_owned();
    };
    let authority = &rest[..at_pos];
    let after_at = &rest[at_pos..];
    let redacted_auth = match authority.find(':') {
        Some(colon) => format!("{}:[REDACTED]", &authority[..colon]),
        None => authority.to_owned(),
    };
    format!("{}{}{}", &url[..scheme_end + 3], redacted_auth, after_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn former_names_still_count_unless_the_new_one_is_set() -> Result<(), ConfigError> {
        let vars = |pairs: &[(&str, &str)]| {
            accept_former_names(
                pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            )
        };
        let former = Config::from_map(&vars(&[("PK_REGISTRATION_ENABLED", "false")]))?;
        assert!(!former.registration_enabled);
        let both = Config::from_map(&vars(&[
            ("PK_REGISTRATION_ENABLED", "true"),
            ("ORIEL_REGISTRATION_ENABLED", "false"),
        ]))?;
        assert!(!both.registration_enabled);
        Ok(())
    }

    #[test]
    fn default_config_is_valid_loopback_sqlite() -> Result<(), ConfigError> {
        let vars = BTreeMap::new();
        let cfg = Config::from_map(&vars)?;
        assert_eq!(cfg.database_backend(), DatabaseBackend::Sqlite);
        assert!(cfg.listen_addr.ip().is_loopback());
        assert_eq!(cfg.access_token_ttl, Duration::from_secs(900));
        assert!(!cfg.icon_proxy_enabled);
        assert!(!cfg.hibp_proxy_enabled);
        Ok(())
    }

    #[test]
    fn rejects_non_loopback_without_tls_unless_explicitly_allowed() {
        let mut vars = BTreeMap::new();
        vars.insert("ORIEL_LISTEN_ADDR".into(), "0.0.0.0:8443".into());
        assert!(matches!(
            Config::from_map(&vars),
            Err(ConfigError::InsecureNonLoopbackBind { .. })
        ));

        vars.insert("ORIEL_ALLOW_INSECURE_HTTP".into(), "true".into());
        assert!(Config::from_map(&vars).is_ok());
    }

    #[test]
    fn rejects_partial_tls_and_excessive_access_ttl() {
        let mut vars = BTreeMap::new();
        vars.insert("ORIEL_TLS_CERT_PATH".into(), "/tmp/cert.pem".into());
        assert_eq!(
            Config::from_map(&vars),
            Err(ConfigError::IncompleteTlsConfig)
        );

        vars.clear();
        vars.insert("ORIEL_ACCESS_TOKEN_TTL_SECS".into(), "901".into());
        assert_eq!(
            Config::from_map(&vars),
            Err(ConfigError::InvalidAccessTokenTtl { secs: 901 })
        );
    }

    #[test]
    fn backups_are_on_unless_turned_off() -> Result<(), ConfigError> {
        let mut vars = BTreeMap::new();
        let cfg = Config::from_map(&vars)?;
        assert_eq!(cfg.backup_dir, PathBuf::from("/data/backups"));
        assert_eq!(cfg.backup_interval, Some(Duration::from_secs(86_400)));
        assert_eq!(cfg.backup_keep, 14);

        vars.insert("ORIEL_BACKUP_INTERVAL_HOURS".into(), "0".into());
        assert_eq!(Config::from_map(&vars)?.backup_interval, None);
        vars.insert("ORIEL_BACKUP_KEEP".into(), "0".into());
        assert!(Config::from_map(&vars).is_err());
        Ok(())
    }

    #[test]
    fn debug_redacts_postgres_password() -> Result<(), ConfigError> {
        let mut vars = BTreeMap::new();
        vars.insert(
            "ORIEL_DATABASE_URL".into(),
            "postgres://pkuser:super-secret-pw@db.internal:5432/pk".into(),
        );
        let cfg = Config::from_map(&vars)?;
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-pw"));
        assert!(rendered.contains("pkuser:[REDACTED]@db.internal:5432/pk"));
        Ok(())
    }
}
