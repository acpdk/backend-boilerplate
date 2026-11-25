use std::{env, fmt, fs, net::SocketAddr, str::FromStr, sync::Arc, time::Duration};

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
    pub product_name: String,
    pub database_url: String,
    pub database_password: Option<Secret>,
    pub database_max_connections: u32,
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
            product_name: source.or("APP_PRODUCT_NAME", "App".to_owned())?,
            database_url,
            database_password: source.secret("APP_DATABASE_PASSWORD")?,
            database_max_connections: source.or("APP_DATABASE_MAX_CONNECTIONS", 16)?,
            request_timeout: Duration::from_millis(source.or("APP_REQUEST_TIMEOUT_MS", 10_000)?),
            body_limit: source.or("APP_BODY_LIMIT_BYTES", 1_048_576)?,
            concurrency_limit: source.or("APP_CONCURRENCY_LIMIT", 1024)?,
            job_concurrency: source.or("APP_JOB_CONCURRENCY", 8)?,
            log_json: source.or::<String>("APP_LOG_FORMAT", "json".into())? != "pretty",
        })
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

    fn load(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let map: HashMap<String, String> =
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Config::from_env(&Env::new(move |key| map.get(key).cloned()))
    }

    const BASE: [(&str, &str); 2] = [
        ("APP_PUBLIC_ORIGIN", "https://app.example.com"),
        ("APP_DATABASE_URL", "postgres://app@localhost/app"),
    ];

    fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        BASE.iter().chain(extra).copied().collect()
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
    }

    #[test]
    fn production_rejects_password_in_url() {
        let result = load(&[
            ("APP_ENV", "production"),
            ("APP_PUBLIC_ORIGIN", "https://app.example.com"),
            ("APP_DATABASE_URL", "postgres://app:pw@localhost/app"),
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
        ]);
        assert!(matches!(result, Err(ConfigError::Invalid("APP_PUBLIC_ORIGIN"))));
    }

    #[test]
    fn reads_secret_files() {
        let path = env::temp_dir().join(format!("secret-{}", std::process::id()));
        fs::write(&path, "s3cret\n").unwrap();
        let file = path.to_string_lossy().into_owned();
        let map: HashMap<&str, String> = with(&[("APP_ENV", "production")])
            .into_iter()
            .map(|(k, v)| (k, v.to_owned()))
            .chain([("APP_DATABASE_PASSWORD_FILE", file)])
            .collect();
        let config = Config::from_env(&Env::new(move |key| map.get(key).cloned())).unwrap();
        assert_eq!(config.database_password.unwrap().expose(), "s3cret");
        fs::remove_file(path).unwrap();
    }
}
