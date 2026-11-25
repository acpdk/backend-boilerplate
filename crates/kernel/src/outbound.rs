use std::{sync::Arc, time::Duration};

use reqwest::{Client, Method, RequestBuilder};
use url::Url;

use crate::AppError;

#[derive(Debug, Clone)]
pub struct Outbound {
    client: Client,
    allowed_hosts: Arc<[&'static str]>,
}

impl Outbound {
    pub fn new(allowed_hosts: &[&'static str]) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("backend")
            .build()?;
        Ok(Self { client, allowed_hosts: allowed_hosts.into() })
    }

    pub fn request(&self, method: Method, url: &str) -> Result<RequestBuilder, AppError> {
        let parsed = Url::parse(url).map_err(AppError::internal)?;
        let allowed = parsed.scheme() == "https"
            && parsed.host_str().is_some_and(|host| self.allowed_hosts.contains(&host));
        if !allowed {
            return Err(AppError::internal(format!("outbound host not allowed: {url}")));
        }
        Ok(self.client.request(method, parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_allowlist() {
        let outbound = Outbound::new(&["api.example.com"]).unwrap();
        assert!(outbound.request(Method::GET, "https://api.example.com/x").is_ok());
        assert!(outbound.request(Method::GET, "https://evil.example.com/x").is_err());
        assert!(outbound.request(Method::GET, "http://api.example.com/x").is_err());
        assert!(outbound.request(Method::GET, "https://api.example.com.evil.io/x").is_err());
    }
}
