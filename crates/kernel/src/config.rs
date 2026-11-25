use std::{
    env, fmt, fs,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use url::Url;

use crate::Secret;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Development,
    Test,
    Production,
}

impl FromStr for Environment {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "development" => Ok(Self::Development),
            "test" => Ok(Self::Test),
            "production" => Ok(Self::Production),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub environment: Environment,
    pub http_addr: SocketAddr,
    pub metrics_addr: SocketAddr,
    pub public_origin: String,
    pub trusted_proxies: Vec<Network>,
    pub product_name: String,
    pub database_url: String,
    pub database_password: Option<Secret>,
    pub database_max_connections: u32,
    pub vault_database_url: Option<String>,
    pub vault_database_password: Option<Secret>,
    pub master_key: Option<[u8; 32]>,
    pub blind_index_key: Option<[u8; 32]>,
    pub audit_retention_days: u32,
    pub request_timeout: Duration,
    pub body_limit: usize,
    pub concurrency_limit: usize,
    pub job_concurrency: usize,
    pub log_json: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing variable {0}")]
    Missing(&'static str),
    #[error("invalid variable {0}")]
    Invalid(&'static str),
    #[error("insecure production setting {0}: {1}")]
    Insecure(&'static str, &'static str),
    #[error("cannot read secret file for {0}")]
    SecretFile(&'static str, #[source] std::io::Error),
}

impl Config {
    pub fn from_env(source: &Env) -> Result<Self, ConfigError> {
        let environment: Environment = source.required("APP_ENV")?;
        let production = environment == Environment::Production;
        let public_origin = origin(&source.required::<String>("APP_PUBLIC_ORIGIN")?, production)?;
        let database_url: String = source.required("APP_DATABASE_URL")?;
        let database_url_parsed =
            Url::parse(&database_url).map_err(|_| ConfigError::Invalid("APP_DATABASE_URL"))?;
        if production && database_url_parsed.password().is_some() {
            return Err(ConfigError::Insecure(
                "APP_DATABASE_URL",
                "use APP_DATABASE_PASSWORD_FILE for the password",
            ));
        }
        Ok(Self {
            environment,
            http_addr: source.or("APP_HTTP_ADDR", SocketAddr::from(([0, 0, 0, 0], 8080)))?,
            metrics_addr: source.or("APP_METRICS_ADDR", SocketAddr::from(([0, 0, 0, 0], 9090)))?,
            public_origin,
            trusted_proxies: networks(
                &source.or::<String>("APP_TRUSTED_PROXIES", "127.0.0.1/32,::1/128".into())?,
            )?,
            product_name: source.or("APP_PRODUCT_NAME", "App".to_owned())?,
            database_url,
            database_password: source.secret("APP_DATABASE_PASSWORD")?,
            database_max_connections: source.or("APP_DATABASE_MAX_CONNECTIONS", 16)?,
            vault_database_url: vault_url(source, production)?,
            vault_database_password: source.secret("APP_VAULT_DATABASE_PASSWORD")?,
            master_key: key(source, "APP_MASTER_KEY")?,
            blind_index_key: key(source, "APP_BLIND_INDEX_KEY")?,
            audit_retention_days: source.or("APP_AUDIT_RETENTION_DAYS", 365)?,
            request_timeout: Duration::from_millis(source.or("APP_REQUEST_TIMEOUT_MS", 10_000)?),
            body_limit: source.or("APP_BODY_LIMIT_BYTES", 1_048_576)?,
            concurrency_limit: source.or("APP_CONCURRENCY_LIMIT", 1024)?,
            job_concurrency: source.or("APP_JOB_CONCURRENCY", 8)?,
            log_json: source.or::<String>("APP_LOG_FORMAT", "json".into())? != "pretty",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        let (network, ip, width) = match (self.address, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                (u128::from(network.to_bits()), u128::from(ip.to_bits()), 32)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => (network.to_bits(), ip.to_bits(), 128),
            _ => return false,
        };
        let shift = width - u32::from(self.prefix);
        shift >= width || network >> shift == ip >> shift
    }
}

impl FromStr for Network {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value.trim().split_once('/').ok_or(())?;
        let address: IpAddr = address.parse().map_err(|_| ())?;
        let prefix: u8 = prefix.parse().map_err(|_| ())?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        if prefix > width {
            return Err(());
        }
        Ok(Self { address, prefix })
    }
}

fn networks(value: &str) -> Result<Vec<Network>, ConfigError> {
    value
        .split(',')
        .filter(|part| !part.trim().is_empty())
        .map(|part| part.parse().map_err(|()| ConfigError::Invalid("APP_TRUSTED_PROXIES")))
        .collect()
}

fn key(source: &Env, name: &'static str) -> Result<Option<[u8; 32]>, ConfigError> {
    source.secret(name)?.map(|secret| crate::vault::parse_key(name, &secret)).transpose()
}

fn vault_url(source: &Env, production: bool) -> Result<Option<String>, ConfigError> {
    let url: Option<String> = source.optional("APP_VAULT_DATABASE_URL")?;
    match &url {
        None if production => Err(ConfigError::Missing("APP_VAULT_DATABASE_URL")),
        Some(value)
            if production
                && Url::parse(value)
                    .map_err(|_| ConfigError::Invalid("APP_VAULT_DATABASE_URL"))?
                    .password()
                    .is_some() =>
        {
            Err(ConfigError::Insecure(
                "APP_VAULT_DATABASE_URL",
                "use APP_VAULT_DATABASE_PASSWORD_FILE for the password",
            ))
        }
        _ => Ok(url),
    }
}

fn origin(value: &str, production: bool) -> Result<String, ConfigError> {
    let key = "APP_PUBLIC_ORIGIN";
    let url = Url::parse(value).map_err(|_| ConfigError::Invalid(key))?;
    if url.path() != "/" || url.query().is_some() {
        return Err(ConfigError::Invalid(key));
    }
    if production && url.scheme() != "https" {
        return Err(ConfigError::Insecure(key, "https is required"));
    }
    Ok(url.origin().ascii_serialization())
}

type Lookup = dyn Fn(&str) -> Option<String> + Send + Sync;

#[derive(Clone)]
pub struct Env(Arc<Lookup>);

impl Env {
    #[must_use]
    pub fn process() -> Self {
        Self::new(|key| env::var(key).ok())
    }

    pub fn new(get: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        Self(Arc::new(get))
    }

    #[must_use]
    pub fn production(&self) -> bool {
        (self.0)("APP_ENV").as_deref() == Some("production")
    }

    pub fn optional<T: FromStr>(&self, key: &'static str) -> Result<Option<T>, ConfigError> {
        (self.0)(key).map(|value| value.parse().map_err(|_| ConfigError::Invalid(key))).transpose()
    }

    pub fn required<T: FromStr>(&self, key: &'static str) -> Result<T, ConfigError> {
        self.optional(key)?.ok_or(ConfigError::Missing(key))
    }

    pub fn or<T: FromStr>(&self, key: &'static str, default: T) -> Result<T, ConfigError> {
        Ok(self.optional(key)?.unwrap_or(default))
    }

    pub fn secret(&self, key: &'static str) -> Result<Option<Secret>, ConfigError> {
        if let Some(path) = (self.0)(&format!("{key}_FILE")) {
            let value = fs::read_to_string(path).map_err(|error| ConfigError::SecretFile(key, error))?;
            return Ok(Some(Secret::new(value.trim_end_matches(['\r', '\n']).to_owned())));
        }
        match (self.0)(key) {
            Some(_) if self.production() => {
                Err(ConfigError::Insecure(key, "secrets must be read from _FILE"))
            }
            value => Ok(value.map(Secret::new)),
        }
    }
}

impl fmt::Debug for Env {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Env")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn networks_match_their_prefix() {
        let edge: Network = "172.30.0.0/24".parse().unwrap();
        assert!(edge.contains("172.30.0.9".parse().unwrap()));
        assert!(edge.contains("::ffff:172.30.0.9".parse().unwrap()));
        assert!(!edge.contains("172.31.0.9".parse().unwrap()));
        assert!(!edge.contains("::1".parse().unwrap()));
        let any: Network = "0.0.0.0/0".parse().unwrap();
        assert!(any.contains("8.8.8.8".parse().unwrap()));
        let loopback: Network = "::1/128".parse().unwrap();
        assert!(loopback.contains("::1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Network>().is_err());
        assert!("10.0.0.0".parse::<Network>().is_err());
    }

    fn load(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let map: HashMap<String, String> =
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Config::from_env(&Env::new(move |key| map.get(key).cloned()))
    }

    const KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    const BASE: [(&str, &str); 5] = [
        ("APP_PUBLIC_ORIGIN", "https://app.example.com"),
        ("APP_DATABASE_URL", "postgres://app@localhost/app"),
        ("APP_VAULT_DATABASE_URL", "postgres://app@localhost/vault"),
        ("APP_MASTER_KEY", KEY),
        ("APP_BLIND_INDEX_KEY", KEY),
    ];

    fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        BASE.iter().chain(extra).copied().collect()
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_values_never_panic(key in "APP_[A-Z_]{1,30}", value in ".{0,100}") {
            let _ = load(&with(&[("APP_ENV", "production"), (Box::leak(key.into_boxed_str()), Box::leak(value.into_boxed_str()))]));
        }
    }

    #[test]
    fn requires_explicit_environment() {
        assert!(matches!(load(&BASE), Err(ConfigError::Missing("APP_ENV"))));
    }

    #[test]
    fn applies_defaults() {
        let config = load(&with(&[("APP_ENV", "development")])).unwrap();
        assert_eq!(config.http_addr.port(), 8080);
        assert_eq!(config.public_origin, "https://app.example.com");
        assert!(config.log_json);
    }

    #[test]
    fn production_rejects_inline_secrets() {
        let result = load(&with(&[("APP_ENV", "production"), ("APP_DATABASE_PASSWORD", "x")]));
        assert!(matches!(result, Err(ConfigError::Insecure("APP_DATABASE_PASSWORD", _))));
        let result = load(&[
            ("APP_ENV", "production"),
            ("APP_PUBLIC_ORIGIN", "https://app.example.com"),
            ("APP_DATABASE_URL", "postgres://app@localhost/app"),
            ("APP_VAULT_DATABASE_URL", "postgres://app@localhost/vault"),
            ("APP_MASTER_KEY", KEY),
        ]);
        assert!(matches!(result, Err(ConfigError::Insecure("APP_MASTER_KEY", _))));
        let result = load(&with(&[("APP_ENV", "production"), ("APP_DATABASE_PASSWORD", "x")]));
        assert!(matches!(result, Err(ConfigError::Insecure("APP_DATABASE_PASSWORD", _))));
    }

    #[test]
    fn production_rejects_password_in_url() {
        let result = load(&[
            ("APP_ENV", "production"),
            ("APP_PUBLIC_ORIGIN", "https://app.example.com"),
            ("APP_DATABASE_URL", "postgres://app:pw@localhost/app"),
            ("APP_MASTER_KEY_FILE", "/nonexistent"),
        ]);
        assert!(matches!(result, Err(ConfigError::Insecure("APP_DATABASE_URL", _))));
    }

    #[test]
    fn production_requires_https_origin() {
        let result = load(&[
            ("APP_ENV", "production"),
            ("APP_PUBLIC_ORIGIN", "http://app.example.com"),
            ("APP_DATABASE_URL", "postgres://app@localhost/app"),
        ]);
        assert!(matches!(result, Err(ConfigError::Insecure("APP_PUBLIC_ORIGIN", _))));
    }

    #[test]
    fn rejects_origin_with_path() {
        let result = load(&[
            ("APP_ENV", "development"),
            ("APP_PUBLIC_ORIGIN", "https://app.example.com/api"),
            ("APP_DATABASE_URL", "postgres://app@localhost/app"),
            ("APP_MASTER_KEY", KEY),
            ("APP_BLIND_INDEX_KEY", KEY),
        ]);
        assert!(matches!(result, Err(ConfigError::Invalid("APP_PUBLIC_ORIGIN"))));
    }

    #[test]
    fn reads_secret_files() {
        let path = env::temp_dir().join(format!("secret-{}", std::process::id()));
        fs::write(&path, "s3cret\n").unwrap();
        let file = path.to_string_lossy().into_owned();
        let key_path = env::temp_dir().join(format!("key-{}", std::process::id()));
        fs::write(&key_path, format!("{KEY}\n")).unwrap();
        let key_file = key_path.to_string_lossy().into_owned();
        let map: HashMap<&str, String> = with(&[("APP_ENV", "production")])
            .into_iter()
            .filter(|(k, _)| !k.ends_with("_KEY"))
            .map(|(k, v)| (k, v.to_owned()))
            .chain([
                ("APP_DATABASE_PASSWORD_FILE", file.clone()),
                ("APP_MASTER_KEY_FILE", key_file.clone()),
                ("APP_BLIND_INDEX_KEY_FILE", key_file.clone()),
            ])
            .collect();
        let config = Config::from_env(&Env::new(move |key| map.get(key).cloned())).unwrap();
        assert_eq!(config.database_password.unwrap().expose(), "s3cret");
        assert_eq!(config.master_key.unwrap()[31], 1);
        fs::remove_file(path).unwrap();
        fs::remove_file(key_path).unwrap();
    }
}
